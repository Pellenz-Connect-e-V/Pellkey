//! Backup: one ZIP file with the vault's encrypted files, exactly as they lie in the folder.
//! Nothing is decrypted, so the master password (or recovery code) from the time of the
//! backup opens it again.

use crate::vault::{self, Probe, Vault, HEADER, INDEX, ITEMS};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use zip::write::SimpleFileOptions;

/// Far above any real vault, but it stops a crafted archive from filling the disk.
const MAX_FILE: u64 = 64 * 1024 * 1024;
const MAX_FILES: usize = 20_000;

/// Writes the backup and reads it back. Returns the number of entries. Call with the vault locked
/// against changes (`Vault::begin`).
pub fn create(v: &Vault, out: &Path) -> Result<usize, String> {
    // A backup with unreadable entries would only look like one.
    let bad: Vec<_> = v.list().iter().filter(|m| v.get(&m.id).is_err()).map(|m| m.name.clone()).collect();
    if !bad.is_empty() {
        return Err(format!("Sicherung abgebrochen, diese Einträge sind nicht lesbar: {}", bad.join(", ")));
    }
    let mut names = vec![HEADER.to_string(), INDEX.to_string()];
    names.extend(v.list().iter().map(|m| format!("{ITEMS}/{}.enc", m.id)));

    let tmp = out.with_extension("teil");
    let write = || -> Result<(), String> {
        let mut z = zip::ZipWriter::new(fs::File::create(&tmp).map_err(|e| e.to_string())?);
        let opt = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for n in &names {
            z.start_file(n.as_str(), opt).map_err(|e| e.to_string())?;
            z.write_all(&fs::read(v.dir().join(n)).map_err(|e| format!("{n}: {e}"))?).map_err(|e| e.to_string())?;
        }
        z.finish().map_err(|e| e.to_string())?.sync_all().map_err(|e| e.to_string())?;
        for (n, data) in read(&tmp)? {
            if fs::read(v.dir().join(&n)).ok().as_deref() != Some(&data[..]) {
                return Err(format!("Prüfung fehlgeschlagen: {n}"));
            }
        }
        fs::rename(&tmp, out).map_err(|e| e.to_string())
    };
    write().map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("Sicherung nicht geschrieben: {e}")
    })?;
    Ok(v.list().len())
}

fn allowed(name: &str) -> bool {
    name == HEADER || name == INDEX || name.strip_prefix("items/").and_then(|n| n.strip_suffix(".enc"))
        .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok_and(|u| u.hyphenated().to_string() == id))
}

/// All files of a backup. Only names a vault really has are accepted: no paths out of the folder.
fn read(file: &Path) -> Result<Vec<(String, Vec<u8>)>, String> {
    let not = |e: String| format!("Das ist keine lesbare PellKey-Sicherung: {e}");
    let mut z = zip::ZipArchive::new(fs::File::open(file).map_err(|e| not(e.to_string()))?).map_err(|e| not(e.to_string()))?;
    if z.len() > MAX_FILES { return Err(not("zu viele Dateien".into())); }
    let mut out = Vec::new();
    for i in 0..z.len() {
        let f = z.by_index(i).map_err(|e| not(e.to_string()))?;
        let name = f.name().map_err(|e| not(e.to_string()))?.into_owned();
        if !allowed(&name) { return Err(not(format!("unerwartete Datei {name}"))); }
        let mut data = Vec::new();
        f.take(MAX_FILE + 1).read_to_end(&mut data).map_err(|e| not(e.to_string()))?;
        if data.len() as u64 > MAX_FILE { return Err(not(format!("{name} ist zu groß"))); }
        out.push((name, data));
    }
    for n in [HEADER, INDEX] {
        if !out.iter().any(|(x, _)| x == n) { return Err(not(format!("{n} fehlt"))); }
    }
    Ok(out)
}

/// Unpacks a backup into an empty folder. An existing vault is never touched.
pub fn restore(file: &Path, dir: &Path) -> Result<(), String> {
    let files = read(file)?;
    match vault::probe(dir) {
        Probe::Empty => {}
        Probe::Missing => fs::create_dir_all(dir).map_err(|e| e.to_string())?,
        Probe::Vault => return Err("In diesem Ordner liegt bereits ein Tresor. Bitte einen leeren Ordner wählen.".into()),
        Probe::Other => return Err("Der Ordner ist nicht leer. Bitte einen leeren Ordner wählen.".into()),
    }
    fs::create_dir_all(dir.join(ITEMS)).map_err(|e| e.to_string())?;
    fs::write(dir.join(ITEMS).join(".gitkeep"), b"").map_err(|e| e.to_string())?;
    fs::write(dir.join(".gitattributes"), "*.enc binary\n").map_err(|e| e.to_string())?;
    // The header comes last: only then does the folder count as a vault.
    let (header, rest): (Vec<_>, Vec<_>) = files.into_iter().partition(|(n, _)| n == HEADER);
    for (n, data) in rest.into_iter().chain(header) {
        vault::write_atomic(&dir.join(n), &data)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const PW: &str = "korrekt pferd batterie";

    #[test]
    fn roundtrip_and_refusals() {
        let base = std::env::temp_dir().join(format!("pellkey-test-{}", uuid::Uuid::new_v4()));
        let (src, dst, zip_file) = (base.join("a"), base.join("b"), base.join("s.pellkey-backup"));
        let (mut v, _) = Vault::create(&src, PW).unwrap();
        let m = v.put(None, "ssh", "Laptop", vec![], &json!({"x": "geheim"})).unwrap();
        v.folder_create("Arbeit").unwrap();
        assert_eq!(create(&v, &zip_file).unwrap(), 1);
        assert!(!fs::read(&zip_file).unwrap().windows(6).any(|w| w == b"geheim" || w == b"Laptop"));

        restore(&zip_file, &dst).unwrap();
        let r = Vault::unlock(&dst, PW).unwrap();
        assert_eq!(r.index(), v.index());
        assert_eq!(r.get(&m.id).unwrap()["x"], "geheim");

        assert!(restore(&zip_file, &src).is_err(), "never into an existing vault");
        // Damaged entry: no backup, and the old one stays.
        let before = fs::read(&zip_file).unwrap();
        fs::write(src.join(ITEMS).join(format!("{}.enc", m.id)), b"kaputt").unwrap();
        assert!(create(&v, &zip_file).is_err());
        assert_eq!(fs::read(&zip_file).unwrap(), before);
        // Not a backup, or one with foreign paths.
        fs::write(base.join("x.zip"), b"nein").unwrap();
        assert!(restore(&base.join("x.zip"), &base.join("c")).is_err());
        for n in ["../x", "items/../../x.enc", "items\\x.enc", "C:/x", "items/x.enc"] { assert!(!allowed(n), "{n}"); }
        fs::remove_dir_all(base).ok();
    }
}
