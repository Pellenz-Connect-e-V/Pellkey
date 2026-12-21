//! A small activity log for troubleshooting. It must never contain secrets:
//!
//! * Only texts written on purpose end up here: events ("Tresor geöffnet") and error messages.
//!   Command arguments (passwords, keys, plain text, passphrases) are never passed in.
//! * Every line goes through `scrub`, which removes key blocks and long base64/hex runs, replaces
//!   the user's profile folder, flattens line breaks and caps the length. That catches a library
//!   error that quotes more than expected.
//! * The file lives in the local (not roaming) app folder and is capped at about 2 x 1 MiB.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

const MAX_BYTES: u64 = 1024 * 1024;
const MAX_CHARS: usize = 400;

static DIR: OnceLock<Option<PathBuf>> = OnceLock::new();
static WRITE: Mutex<()> = Mutex::new(());

/// `%LOCALAPPDATA%\PellKey\logs`, or `PellKey-data\logs` next to the exe in debug builds.
pub fn dir() -> Option<PathBuf> {
    DIR.get_or_init(|| {
        let base = if cfg!(debug_assertions) {
            std::env::current_exe().ok()?.parent()?.join("PellKey-data")
        } else {
            PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("PellKey")
        };
        let d = base.join("logs");
        fs::create_dir_all(&d).ok()?;
        Some(d)
    })
    .clone()
}

pub fn file() -> Option<PathBuf> {
    dir().map(|d| d.join("pellkey.log"))
}

pub fn info(msg: impl AsRef<str>) {
    write("INFO ", msg.as_ref());
}
pub fn warn(msg: impl AsRef<str>) {
    write("WARN ", msg.as_ref());
}
pub fn error(msg: impl AsRef<str>) {
    write("ERROR", msg.as_ref());
}

fn write(level: &str, msg: &str) {
    if cfg!(test) {
        return; // unit tests must not fill a log next to the test binary
    }
    let Some(path) = file() else { return };
    let _g = WRITE.lock().unwrap_or_else(|e| e.into_inner());
    if fs::metadata(&path).map(|m| m.len() > MAX_BYTES).unwrap_or(false) {
        let _ = fs::rename(&path, path.with_file_name("pellkey.1.log"));
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{} {level} {}", timestamp(), scrub(msg));
    }
}

/// Makes a text safe for the log. See the module comment.
pub fn scrub(msg: &str) -> String {
    let mut s: String = msg.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    if let Some(i) = s.find("-----BEGIN") {
        s.truncate(i);
        s.push_str("[Schlüsselblock entfernt]");
    }
    if let Some(home) = std::env::var_os("USERPROFILE").map(|h| h.to_string_lossy().into_owned()).filter(|h| h.len() > 3) {
        // Paths also show up with doubled backslashes or with forward slashes.
        for form in [home.replace('\\', "\\\\"), home.replace('\\', "/"), home] {
            s = replace_ignore_case(&s, &form, "%USERPROFILE%");
        }
    }
    let s = strip_long_runs(&s);
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() > MAX_CHARS {
        s.chars().take(MAX_CHARS).collect::<String>() + " […]"
    } else {
        s
    }
}

/// Runs of 24 or more base64/hex characters look like key material, signatures or hashes.
/// Key IDs (16 hex) stay readable, they are public and help to tell keys apart.
fn strip_long_runs(s: &str) -> String {
    let is_b64 = |c: char| c.is_ascii_alphanumeric() || "+/=_-".contains(c);
    let mut out = String::with_capacity(s.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        let looks_like_data = run.chars().count() >= 24 && run.chars().any(|c| c.is_ascii_digit());
        if looks_like_data { out.push_str("[…]") } else { out.push_str(run) }
        run.clear();
    };
    for c in s.chars() {
        if is_b64(c) {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    out
}

fn replace_ignore_case(s: &str, needle: &str, with: &str) -> String {
    let (ls, ln) = (s.to_lowercase(), needle.to_lowercase());
    if ls.len() != s.len() || ln.len() != needle.len() {
        return s.replace(needle, with); // lowercasing changed byte offsets: fall back to exact case
    }
    let mut out = String::new();
    let mut i = 0;
    while let Some(p) = ls[i..].find(&ln) {
        out.push_str(&s[i..i + p]);
        out.push_str(with);
        i += p + ln.len();
    }
    out.push_str(&s[i..]);
    out
}

#[cfg(windows)]
fn timestamp() -> String {
    #[repr(C)]
    struct SystemTime([u16; 8]);
    extern "system" {
        fn GetLocalTime(t: *mut SystemTime);
    }
    let mut t = SystemTime([0; 8]);
    unsafe { GetLocalTime(&mut t) };
    let [y, mo, _, d, h, mi, s, _] = t.0;
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}")
}

#[cfg(not(windows))]
fn timestamp() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    format!("{secs} (UTC)")
}

#[cfg(test)]
mod tests {
    use super::scrub;

    #[test]
    fn removes_key_material() {
        let armored = "Fehler beim Import: -----BEGIN PGP PRIVATE KEY BLOCK-----\nxcLYBGWz…\n-----END PGP PRIVATE KEY BLOCK-----";
        assert_eq!(scrub(armored), "Fehler beim Import: [Schlüsselblock entfernt]");
        let ssh = "ungültig: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq8u0vMkT3Gx7yQ2b4Lw9pZ lena@pc";
        assert_eq!(scrub(ssh), "ungültig: ssh-ed25519 […] lena@pc");
        let sig = "RWQ5EapPtFij3Xc0Yh3U2Q8aPZ1sGfXk3mB7nVv9 passt nicht";
        assert_eq!(scrub(sig), "[…] passt nicht");
    }

    #[test]
    fn keeps_normal_text_and_key_ids() {
        assert_eq!(scrub("Tresor geöffnet: D:\\Tresore\\Verein"), "Tresor geöffnet: D:\\Tresore\\Verein");
        assert_eq!(scrub("Schlüssel-ID 9DA358B478AA3911"), "Schlüssel-ID 9DA358B478AA3911");
        assert_eq!(scrub("Updateprüfung fehlgeschlagen: error sending request"), "Updateprüfung fehlgeschlagen: error sending request");
    }

    #[test]
    fn flattens_and_caps() {
        assert_eq!(scrub("Zeile 1\nZeile 2\r\n\tZeile 3"), "Zeile 1 Zeile 2 Zeile 3");
        assert!(scrub(&"wort ".repeat(200)).ends_with(" […]"));
    }

    #[test]
    fn hides_profile_folder() {
        if let Some(home) = std::env::var_os("USERPROFILE") {
            let home = home.to_string_lossy().to_uppercase();
            assert_eq!(scrub(&format!("{home}\\Documents\\x.asc: nicht gefunden")), "%USERPROFILE%\\Documents\\x.asc: nicht gefunden");
            for form in [home.replace('\\', "\\\\"), home.replace('\\', "/")] {
                assert_eq!(scrub(&format!("{form} fehlt")), "%USERPROFILE% fehlt");
            }
        }
    }
}
