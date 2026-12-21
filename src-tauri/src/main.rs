#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod backup;
mod clipboard;
mod git;
mod log;
mod pgp;
mod msign;
mod ssh;
mod vault;

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::{Emitter, Manager};
use vault::Vault;
use sequoia_openpgp as openpgp;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// State: at most one unlocked vault. Locking drops it, which wipes the key.
// ---------------------------------------------------------------------------

struct VaultState {
    vault: Mutex<Option<Vault>>,
    started: Instant,
    /// Seconds since `started` of the last user activity.
    last_use: AtomicU64,
    /// Auto-lock after this many seconds of inactivity; 0 = never.
    autolock: AtomicU64,
}

impl VaultState {
    fn touch(&self) {
        self.last_use.store(self.started.elapsed().as_secs(), Ordering::Relaxed);
    }
    fn with<T>(&self, f: impl FnOnce(&mut Vault) -> Result<T, String>) -> Result<T, String> {
        self.touch();
        let mut g = self.vault.lock().unwrap();
        let v = g.as_mut().ok_or("Der Tresor ist gesperrt.")?;
        let _lock = v.begin()?;
        f(v)
    }
}

fn data_dir() -> Option<PathBuf> {
    let (dir, old) = if cfg!(debug_assertions) {
        let base = std::env::current_exe().ok()?.parent()?.to_path_buf();
        (base.join("PellKey-data"), base.join("KeyMark-data"))
    } else {
        let base = PathBuf::from(std::env::var_os("APPDATA")?);
        (base.join("PellKey"), base.join("KeyMark"))
    };
    fs::create_dir_all(&dir).ok()?;
    // The app was called KeyMark before: take its settings along once. Only the file is
    // copied, the old folder may still be in use by a WebView.
    let (new_settings, old_settings) = (dir.join("settings.json"), old.join("settings.json"));
    if !new_settings.exists() && old_settings.is_file() {
        let _ = fs::copy(&old_settings, &new_settings);
    }
    Some(dir)
}

/// Argon2 takes about half a second: run it off the async workers.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| e.to_string())?
}

// ---------------------------------------------------------------------------
// Settings (not secret: recent vault folders, auto-lock, theme)
// ---------------------------------------------------------------------------

#[tauri::command]
async fn get_settings() -> serde_json::Value {
    data_dir()
        .and_then(|d| fs::read_to_string(d.join("settings.json")).ok())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(serde_json::json!({}))
}

#[tauri::command]
async fn set_settings(settings: serde_json::Value, state: tauri::State<'_, VaultState>) -> Result<(), String> {
    if let Some(m) = settings.get("autoLockMinutes").and_then(|v| v.as_u64()) {
        state.autolock.store(m * 60, Ordering::Relaxed);
    }
    let d = data_dir().ok_or("Einstellungsordner ist nicht beschreibbar")?;
    let s = serde_json::to_string_pretty(&settings).map_err(|e| e.to_string())?;
    vault::write_atomic(&d.join("settings.json"), s.as_bytes())
}

// ---------------------------------------------------------------------------
// Vault
// ---------------------------------------------------------------------------

#[tauri::command]
async fn vault_probe(path: String) -> vault::Probe {
    vault::probe(&PathBuf::from(path))
}

#[tauri::command]
async fn vault_status(state: tauri::State<'_, VaultState>) -> Result<Option<String>, String> {
    Ok(state.vault.lock().unwrap().as_ref().map(|v| v.dir().display().to_string()))
}

/// Creates a vault and returns the recovery code (shown once, never stored).
#[tauri::command]
async fn vault_create(app: tauri::AppHandle, path: String, password: String) -> Result<String, String> {
    let password = Zeroizing::new(password);
    let (v, code) = blocking(move || Vault::create(&PathBuf::from(path), &password)).await?;
    log::info(format!("Tresor angelegt: {}", v.dir().display()));
    let st = app.state::<VaultState>();
    *st.vault.lock().unwrap() = Some(v);
    st.touch();
    Ok(code.to_string())
}

#[tauri::command]
async fn vault_unlock(app: tauri::AppHandle, path: String, password: String) -> Result<(), String> {
    let password = Zeroizing::new(password);
    let v = blocking(move || Vault::unlock(&PathBuf::from(path), &password)).await?;
    log::info(format!("Tresor entsperrt: {} ({} Einträge)", v.dir().display(), v.list().len()));
    let st = app.state::<VaultState>();
    *st.vault.lock().unwrap() = Some(v);
    st.touch();
    Ok(())
}

#[tauri::command]
async fn vault_recover(app: tauri::AppHandle, path: String, code: String, password: String) -> Result<(), String> {
    let (code, password) = (Zeroizing::new(code), Zeroizing::new(password));
    let v = blocking(move || Vault::recover(&PathBuf::from(path), &code, &password)).await?;
    log::warn(format!("Tresor mit Wiederherstellungscode geöffnet, neues Master-Passwort gesetzt: {}", v.dir().display()));
    let st = app.state::<VaultState>();
    *st.vault.lock().unwrap() = Some(v);
    st.touch();
    Ok(())
}

#[tauri::command]
async fn vault_change_password(app: tauri::AppHandle, old: String, new: String) -> Result<(), String> {
    let (old, new) = (Zeroizing::new(old), Zeroizing::new(new));
    blocking(move || app.state::<VaultState>().with(|v| v.change_password(&old, &new))).await?;
    log::info("Master-Passwort geändert");
    Ok(())
}

#[tauri::command]
async fn vault_new_recovery_code(app: tauri::AppHandle, password: String) -> Result<String, String> {
    let password = Zeroizing::new(password);
    let code = blocking(move || app.state::<VaultState>().with(|v| v.new_recovery_code(&password).map(|c| c.to_string()))).await?;
    log::info("Neuer Wiederherstellungscode erstellt, der alte gilt nicht mehr");
    Ok(code)
}

#[tauri::command]
async fn vault_lock(state: tauri::State<'_, VaultState>) -> Result<(), String> {
    if lock_vault(&state) {
        log::info("Tresor gesperrt");
    }
    Ok(())
}

/// Called by the UI on user activity, so reading counts as use for the auto-lock.
#[tauri::command]
async fn vault_touch(state: tauri::State<'_, VaultState>) -> Result<(), String> {
    state.touch();
    Ok(())
}

// ---------------------------------------------------------------------------
// Items
// ---------------------------------------------------------------------------

#[tauri::command]
async fn items_list(state: tauri::State<'_, VaultState>) -> Result<vault::Index, String> {
    state.with(|v| Ok(v.index().clone()))
}

#[tauri::command]
async fn item_delete(id: String, state: tauri::State<'_, VaultState>) -> Result<(), String> {
    state.with(|v| v.delete(&id))
}

/// How many entries have a file in the vault but are missing in the list.
#[tauri::command]
async fn orphans_count(state: tauri::State<'_, VaultState>) -> Result<usize, String> {
    state.with(|v| Ok(v.orphans().len()))
}

/// Puts them back into the list: (added, unreadable).
#[tauri::command]
async fn orphans_adopt(app: tauri::AppHandle) -> Result<(usize, usize), String> {
    let r = blocking(move || app.state::<VaultState>().with(|v| v.adopt_orphans(describe))).await?;
    log::info(format!("Fehlende Einträge wieder aufgenommen: {}, unlesbar: {}", r.0, r.1));
    Ok(r)
}

/// Kind, name and tags of an entry from its content alone.
fn describe(d: &serde_json::Value) -> Option<(String, String, Vec<String>)> {
    let secret = |mut tags: Vec<String>, yes: bool| { if yes { tags.push("secret".into()); } tags };
    if let Some(t) = d["cert"].as_str() {
        let c = pgp::parse_one(t).ok()?;
        return Some((PGP.into(), pgp::display_name(&c), secret(vec![fpr_tag(&c)], c.is_tsk())));
    }
    if let Some(t) = d["private"].as_str() {
        let k = ssh::from_vault(t).ok()?;
        let tag = ssh_tag(&k);
        return Some((SSH.into(), ssh_name(&k, &tag), vec![tag]));
    }
    let pk = msign::public_from_vault(d["public"].as_str()?).ok()?;
    let id = msign::key_id(pk.keynum());
    Some((MINISIGN.into(), format!("minisign {id}"), secret(vec![ms_tag(&id)], d["secret"].is_string())))
}

// ---------------------------------------------------------------------------
// Backup and Git
// ---------------------------------------------------------------------------

#[tauri::command]
async fn backup_create(app: tauri::AppHandle, path: String) -> Result<usize, String> {
    let n = blocking(move || app.state::<VaultState>().with(|v| backup::create(v, &PathBuf::from(path)))).await?;
    log::info(format!("Sicherung geschrieben und geprüft ({n} Einträge)"));
    Ok(n)
}

#[tauri::command]
async fn backup_restore(file: String, dir: String) -> Result<(), String> {
    blocking(move || backup::restore(&PathBuf::from(file), &PathBuf::from(dir))).await?;
    log::info("Tresor aus Sicherung wiederhergestellt");
    Ok(())
}

fn vault_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    app.state::<VaultState>().with(|v| Ok(v.dir().to_path_buf()))
}

#[tauri::command]
async fn git_status(app: tauri::AppHandle) -> Result<git::Status, String> {
    blocking(move || Ok(git::status(&vault_dir(&app)?))).await
}

#[tauri::command]
async fn git_setup(app: tauri::AppHandle, url: String) -> Result<(), String> {
    blocking(move || git::setup(&vault_dir(&app)?, &url)).await?;
    log::info("Git-Abgleich eingerichtet");
    Ok(())
}

#[tauri::command]
async fn git_clone(url: String, dir: String) -> Result<(), String> {
    blocking(move || git::clone(&url, &PathBuf::from(dir))).await?;
    log::info("Tresor aus Git geholt");
    Ok(())
}

/// Commit, fetch, merge, push. The vault is only held while files change, not during transfers.
#[tauri::command]
async fn git_sync(app: tauri::AppHandle) -> Result<git::Merged, String> {
    let r = blocking(move || {
        let st = app.state::<VaultState>();
        let dir = vault_dir(&app)?;
        let branch = git::branch(&dir)?;
        let mut total = git::Merged::default();
        for _ in 0..4 {
            st.with(|v| git::commit_local(v))?;
            git::fetch(&dir)?;
            let m = st.with(|v| git::integrate(v, &branch))?;
            total.received |= m.received;
            total.copies += m.copies;
            total.header_conflict |= m.header_conflict;
            if git::push(&dir, &branch)? { return Ok(total); }
        }
        Err("Das Repository ändert sich gerade ständig. Bitte gleich noch einmal abgleichen.".into())
    }).await?;
    log::info(format!("Git-Abgleich fertig (empfangen: {}, doppelt geändert: {})", if r.received { "ja" } else { "nein" }, r.copies));
    Ok(r)
}

/// Copies to the clipboard and clears it after `secs` seconds (0 = never).
#[tauri::command]
async fn clipboard_copy(text: String, secs: u64) -> Result<(), String> {
    blocking(move || clipboard::copy(text, secs)).await
}

// ---------------------------------------------------------------------------
// Folders
// ---------------------------------------------------------------------------

#[tauri::command]
async fn folder_create(name: String, state: tauri::State<'_, VaultState>) -> Result<String, String> {
    state.with(|v| v.folder_create(&name))
}

#[tauri::command]
async fn folder_rename(old: String, new: String, state: tauri::State<'_, VaultState>) -> Result<String, String> {
    state.with(|v| v.folder_rename(&old, &new))
}

#[tauri::command]
async fn folder_delete(name: String, state: tauri::State<'_, VaultState>) -> Result<(), String> {
    state.with(|v| v.folder_delete(&name))
}

#[tauri::command]
async fn item_rename(id: String, name: String, state: tauri::State<'_, VaultState>) -> Result<vault::ItemMeta, String> {
    state.with(|v| v.item_rename(&id, &name))
}

#[tauri::command]
async fn item_move(id: String, folder: Option<String>, state: tauri::State<'_, VaultState>) -> Result<vault::ItemMeta, String> {
    state.with(|v| v.item_move(&id, folder.as_deref()))
}

// ---------------------------------------------------------------------------
// OpenPGP
// ---------------------------------------------------------------------------

const PGP: &str = "pgp";

fn fpr_tag(cert: &openpgp::Cert) -> String { format!("fpr:{}", cert.fingerprint().to_hex()) }

fn pgp_cert(v: &Vault, id: &str) -> Result<openpgp::Cert, String> {
    let data = v.get(id)?;
    pgp::parse_one(data["cert"].as_str().ok_or("Eintrag enthält keinen OpenPGP-Schlüssel")?)
}

/// All OpenPGP keys in the vault (for decrypting and verifying). An unreadable entry must not
/// block the others; opening it in the list shows what is wrong.
fn pgp_all(v: &Vault) -> Result<Vec<openpgp::Cert>, String> {
    Ok(v.list().iter().filter(|m| m.kind == PGP).filter_map(|m| {
        pgp_cert(v, &m.id).map_err(|e| log::warn(format!("OpenPGP-Eintrag {} übersprungen: {e}", vault::short_id(&m.id)))).ok()
    }).collect())
}

/// Saves a key; a key with the same fingerprint is merged into its existing entry.
fn pgp_store(v: &mut Vault, cert: openpgp::Cert, revocation: Option<String>) -> Result<vault::ItemMeta, String> {
    let tag = fpr_tag(&cert);
    let existing = v.list().iter().find(|m| m.kind == PGP && m.tags.contains(&tag)).map(|m| m.id.clone());
    let (cert, revocation) = match &existing {
        Some(id) => {
            let old = v.get(id)?;
            let merged = pgp::merge(pgp::parse_one(old["cert"].as_str().unwrap_or_default())?, cert)?;
            (merged, revocation.or_else(|| old["revocation"].as_str().map(String::from)))
        }
        None => (cert, revocation),
    };
    let data = serde_json::json!({ "cert": pgp::armored_tsk(&cert)?, "revocation": revocation });
    // Tags live in the (encrypted) index so the list can show them without opening every item.
    let mut tags = vec![tag];
    if cert.is_tsk() { tags.push("secret".into()); }
    v.put(existing.as_deref(), PGP, &pgp::display_name(&cert), tags, &data)
}

#[tauri::command]
async fn pgp_generate(app: tauri::AppHandle, name: String, email: String, suite: String, years: u32) -> Result<vault::ItemMeta, String> {
    // RSA 4096 can take a few seconds.
    blocking(move || {
        let (cert, rev) = pgp::generate(&name, &email, &suite, years)?;
        app.state::<VaultState>().with(|v| pgp_store(v, cert, Some(rev)))
    })
    .await
}

/// New expiry date for one of the user's own keys; `years` from now, 0 = never.
#[tauri::command]
async fn pgp_set_validity(app: tauri::AppHandle, id: String, years: u32) -> Result<vault::ItemMeta, String> {
    blocking(move || app.state::<VaultState>().with(|v| {
        let cert = pgp::set_validity(&pgp_cert(v, &id)?, years)?;
        let text = pgp::armored_tsk(&cert)?;
        v.update_data(&id, |d| d["cert"] = serde_json::Value::String(text))
    }))
    .await
}

/// Imports keys from pasted text or a file. A passphrase-protected secret key fails with
/// "NEEDS_PASSPHRASE:<name>" until the passphrase is given.
#[tauri::command]
async fn pgp_import(app: tauri::AppHandle, text: Option<String>, path: Option<String>, passphrase: Option<String>) -> Result<Vec<vault::ItemMeta>, String> {
    let passphrase = passphrase.map(Zeroizing::new);
    blocking(move || {
        let data = match (text, path) {
            (Some(t), _) => t.into_bytes(),
            (None, Some(p)) => fs::read(&p).map_err(|e| format!("{p}: {e}"))?,
            _ => return Err("Nichts zum Importieren".into()),
        };
        let mut certs = Vec::new();
        for c in pgp::parse_many(&data)? {
            certs.push(if pgp::needs_passphrase(&c) {
                match &passphrase {
                    Some(pw) => pgp::unlock_secrets(c, pw)?,
                    None => return Err(format!("NEEDS_PASSPHRASE:{}", pgp::display_name(&c))),
                }
            } else {
                c
            });
        }
        app.state::<VaultState>().with(|v| certs.into_iter().map(|c| pgp_store(v, c, None)).collect())
    })
    .await
}

#[derive(serde::Serialize)]
struct PgpDetails {
    #[serde(flatten)]
    info: pgp::CertInfo,
    has_revocation: bool,
}

#[tauri::command]
async fn pgp_info(id: String, state: tauri::State<'_, VaultState>) -> Result<PgpDetails, String> {
    state.with(|v| {
        let data = v.get(&id)?;
        let cert = pgp::parse_one(data["cert"].as_str().unwrap_or_default())?;
        Ok(PgpDetails { info: pgp::info(&cert), has_revocation: data["revocation"].is_string() })
    })
}

#[tauri::command]
async fn pgp_export_public(id: String, state: tauri::State<'_, VaultState>) -> Result<String, String> {
    state.with(|v| pgp::armored_public(&pgp_cert(v, &id)?))
}

#[tauri::command]
async fn pgp_export_secret(id: String, passphrase: String, state: tauri::State<'_, VaultState>) -> Result<String, String> {
    let passphrase = Zeroizing::new(passphrase);
    state.with(|v| pgp::export_secret(&pgp_cert(v, &id)?, &passphrase))
}

#[tauri::command]
async fn pgp_revocation(id: String, state: tauri::State<'_, VaultState>) -> Result<String, String> {
    state.with(|v| v.get(&id)?["revocation"].as_str().map(String::from).ok_or("Für diesen Schlüssel liegt kein Widerrufszertifikat vor.".into()))
}

/// Writes an export chosen with the save dialog.
#[tauri::command]
async fn write_text_file(path: String, text: String) -> Result<(), String> {
    fs::write(&path, text).map_err(|e| format!("{path}: {e}"))
}

/// `name.ext` -> `name (2).ext` ... so nothing is ever overwritten.
fn unique_path(p: PathBuf) -> PathBuf {
    if !p.exists() { return p; }
    let stem = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let ext = p.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
    (2..).map(|n| p.with_file_name(format!("{stem} ({n}){ext}"))).find(|c| !c.exists()).unwrap()
}

fn open_in(path: &str) -> Result<std::io::BufReader<fs::File>, String> {
    fs::File::open(path).map(std::io::BufReader::new).map_err(|e| format!("{path}: {e}"))
}

/// Runs `f` writing to a fresh output file; removes the half-written file on error.
fn write_out(out: &PathBuf, f: impl FnOnce(&mut std::io::BufWriter<fs::File>) -> Result<(), String>) -> Result<(), String> {
    let file = fs::File::create(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let mut w = std::io::BufWriter::new(file);
    let r = f(&mut w).and_then(|_| std::io::Write::flush(&mut w).map_err(|e| e.to_string()));
    if r.is_err() { drop(w); let _ = fs::remove_file(out); }
    r
}

#[tauri::command]
async fn pgp_encrypt_file(app: tauri::AppHandle, path: String, recipients: Vec<String>, armor: bool) -> Result<String, String> {
    blocking(move || {
        let certs = app.state::<VaultState>().with(|v| recipients.iter().map(|id| pgp_cert(v, id)).collect::<Result<Vec<_>, _>>())?;
        let out = unique_path(PathBuf::from(format!("{path}.{}", if armor { "asc" } else { "gpg" })));
        write_out(&out, |w| pgp::encrypt(open_in(&path)?, w, &certs, armor))?;
        Ok(out.display().to_string())
    })
    .await
}

#[derive(serde::Serialize)]
struct Decrypted {
    out: String,
    #[serde(flatten)]
    result: pgp::DecryptResult,
}

#[tauri::command]
async fn pgp_decrypt_file(app: tauri::AppHandle, path: String) -> Result<Decrypted, String> {
    blocking(move || {
        let certs = app.state::<VaultState>().with(|v| pgp_all(v))?;
        let p = PathBuf::from(&path);
        let known = matches!(p.extension().and_then(|e| e.to_str()).map(|e| e.to_lowercase()).as_deref(), Some("gpg" | "pgp" | "asc"));
        let out = unique_path(if known { p.with_extension("") } else { PathBuf::from(format!("{path}.entschluesselt")) });
        let mut result = None;
        write_out(&out, |w| { result = Some(pgp::decrypt(open_in(&path)?, w, &certs)?); Ok(()) })?;
        Ok(Decrypted { out: out.display().to_string(), result: result.unwrap() })
    })
    .await
}

#[tauri::command]
async fn pgp_sign_file(app: tauri::AppHandle, path: String, signer: String, armor: bool) -> Result<String, String> {
    blocking(move || {
        let cert = app.state::<VaultState>().with(|v| pgp_cert(v, &signer))?;
        let out = unique_path(PathBuf::from(format!("{path}.{}", if armor { "asc" } else { "sig" })));
        write_out(&out, |w| pgp::sign_detached(open_in(&path)?, w, &cert, armor))?;
        Ok(out.display().to_string())
    })
    .await
}

#[tauri::command]
async fn pgp_encrypt_text(app: tauri::AppHandle, text: String, recipients: Vec<String>, signer: Option<String>) -> Result<String, String> {
    blocking(move || {
        let (certs, signer) = app.state::<VaultState>().with(|v| {
            let certs = recipients.iter().map(|id| pgp_cert(v, id)).collect::<Result<Vec<_>, _>>()?;
            let signer = signer.as_deref().map(|id| pgp_cert(v, id)).transpose()?;
            Ok((certs, signer))
        })?;
        pgp::encrypt_text(&text, &certs, signer.as_ref())
    })
    .await
}

#[tauri::command]
async fn pgp_sign_text(app: tauri::AppHandle, text: String, signer: String) -> Result<String, String> {
    blocking(move || {
        let cert = app.state::<VaultState>().with(|v| pgp_cert(v, &signer))?;
        pgp::sign_text(&text, &cert)
    })
    .await
}

#[tauri::command]
async fn pgp_read_text(app: tauri::AppHandle, text: String) -> Result<pgp::TextResult, String> {
    blocking(move || {
        let certs = app.state::<VaultState>().with(|v| pgp_all(v))?;
        pgp::read_text(&text, &certs)
    })
    .await
}

#[derive(serde::Serialize)]
struct Verified {
    data: String,
    signature: String,
    results: Vec<pgp::SigResult>,
}

/// `path` may be the signature (`x.sig` / `x.asc`, data `x`) or the data file
/// (signature found next to it).
#[tauri::command]
async fn pgp_verify_file(app: tauri::AppHandle, path: String) -> Result<Verified, String> {
    blocking(move || {
        let p = PathBuf::from(&path);
        let is_sig = matches!(p.extension().and_then(|e| e.to_str()).map(|e| e.to_lowercase()).as_deref(), Some("sig" | "asc" | "minisig"));
        let (data, sig) = if is_sig && p.with_extension("").is_file() {
            (p.with_extension(""), p.clone())
        } else {
            let sig = ["sig", "asc", "minisig"].iter().map(|e| PathBuf::from(format!("{path}.{e}"))).find(|s| s.is_file())
                .ok_or("Keine Signaturdatei gefunden. Erwartet wird die Datei mit .sig, .asc oder .minisig daneben.")?;
            (p.clone(), sig)
        };
        let sig_bytes = fs::read(&sig).map_err(|e| e.to_string())?;
        // minisign and Tauri updater signatures are text; everything else is OpenPGP.
        if let Some(ms) = std::str::from_utf8(&sig_bytes).ok().and_then(|t| msign::parse_signature(t).ok()) {
            let result = app.state::<VaultState>().with(|v| ms_verify(v, &ms, &data))?;
            return Ok(Verified { data: data.display().to_string(), signature: sig.display().to_string(), results: vec![result] });
        }
        let certs = app.state::<VaultState>().with(|v| pgp_all(v))?;
        let results = pgp::verify_detached(open_in(&data.display().to_string())?, &sig_bytes, &certs)?;
        Ok(Verified { data: data.display().to_string(), signature: sig.display().to_string(), results })
    })
    .await
}

// ---------------------------------------------------------------------------
// minisign (also the Tauri updater keys of PellKey and GitMark)
// ---------------------------------------------------------------------------

const MINISIGN: &str = "minisign";

fn ms_tag(id: &str) -> String { format!("fpr:{id}") }

fn ms_secret(v: &Vault, id: &str) -> Result<minisign::SecretKey, String> {
    let data = v.get(id)?;
    msign::secret_from_vault(data["secret"].as_str().ok_or("Zu diesem Schlüssel gibt es nur den öffentlichen Teil.")?)
}

fn ms_public(v: &Vault, id: &str) -> Result<minisign::PublicKey, String> {
    msign::public_from_vault(v.get(id)?["public"].as_str().ok_or("Eintrag enthält keinen minisign-Schlüssel")?)
}

/// Stores a key; a secret key upgrades an existing public-only entry with the same ID.
fn ms_store(v: &mut Vault, pk: &minisign::PublicKey, sk: Option<&minisign::SecretKey>, name: &str) -> Result<vault::ItemMeta, String> {
    let keyid = msign::key_id(pk.keynum());
    let tag = ms_tag(&keyid);
    let existing = v.list().iter().find(|m| m.kind == MINISIGN && m.tags.contains(&tag)).cloned();
    if let Some(m) = &existing {
        if sk.is_none() || m.tags.iter().any(|t| t == "secret") {
            return Err(format!("Dieser Schlüssel liegt schon im Tresor: {}", m.name));
        }
    }
    let name = match (name.trim(), &existing) {
        ("", Some(m)) => m.name.clone(),
        ("", None) => format!("minisign {keyid}"),
        (n, _) => n.to_string(),
    };
    let mut data = serde_json::json!({ "public": msign::public_box(pk, &format!("minisign public key {keyid}"))? });
    let mut tags = vec![tag];
    if let Some(sk) = sk {
        data["secret"] = serde_json::Value::String(msign::secret_to_vault(sk)?.to_string());
        tags.push("secret".into());
    }
    v.put(existing.as_ref().map(|m| m.id.as_str()), MINISIGN, &name, tags, &data)
}

fn ms_verify(v: &Vault, sig: &minisign::SignatureBox, data: &PathBuf) -> Result<pgp::SigResult, String> {
    let keyid = msign::signature_key_id(sig);
    let tag = ms_tag(&keyid);
    let created = sig.trusted_comment().ok().and_then(|c| {
        c.split('\t').find_map(|p| p.strip_prefix("timestamp:")).and_then(|t| t.trim().parse().ok())
    });
    let Some(meta) = v.list().iter().find(|m| m.kind == MINISIGN && m.tags.contains(&tag)).cloned() else {
        return Ok(pgp::SigResult { good: false, signer: None, fingerprint: Some(format!("minisign {keyid}")), created, problem: Some("Der Schlüssel dieser Signatur ist nicht im Tresor. Importiere seinen öffentlichen Schlüssel.".into()) });
    };
    let pk = ms_public(v, &meta.id)?;
    let r = msign::verify(&pk, sig, open_in(&data.display().to_string())?);
    Ok(pgp::SigResult { good: r.is_ok(), signer: Some(meta.name), fingerprint: Some(format!("minisign {keyid}")), created, problem: r.err() })
}

#[tauri::command]
async fn ms_generate(app: tauri::AppHandle, name: String) -> Result<vault::ItemMeta, String> {
    blocking(move || {
        let (pk, sk) = msign::generate()?;
        app.state::<VaultState>().with(|v| ms_store(v, &pk, Some(&sk), &name))
    })
    .await
}

/// Imports a minisign/Tauri private key (asks for the password via "NEEDS_PASSPHRASE:"),
/// or else a public key.
#[tauri::command]
async fn ms_import(app: tauri::AppHandle, text: Option<String>, path: Option<String>, name: Option<String>, passphrase: Option<String>) -> Result<vault::ItemMeta, String> {
    let passphrase = passphrase.map(Zeroizing::new);
    blocking(move || {
        let data = Zeroizing::new(match (text, &path) {
            (Some(t), _) => t,
            (None, Some(p)) => fs::read_to_string(&p).map_err(|e| format!("{p}: {e}"))?,
            _ => return Err("Nichts zum Importieren".into()),
        });
        // Without a name, "pellkey.key" becomes "pellkey" instead of "minisign <ID>".
        let name = match name.filter(|n| !n.trim().is_empty()) {
            Some(n) => n,
            None => path.as_deref().map(name_from_file).unwrap_or_default(),
        };
        match msign::import_secret(&data, passphrase.as_deref().map(|s| s.as_str())) {
            Ok(sk) => {
                let pk = msign::public_of(&sk)?;
                app.state::<VaultState>().with(|v| ms_store(v, &pk, Some(&sk), &name))
            }
            Err(e) if e.starts_with("NEEDS_PASSPHRASE") || e.starts_with("Falsches") || e.starts_with("Nur ") => Err(e),
            Err(_) => {
                let pk = msign::import_public(&data)?;
                app.state::<VaultState>().with(|v| ms_store(v, &pk, None, &name))
            }
        }
    })
    .await
}

/// "...\\pellkey.key.pub" -> "pellkey"
fn name_from_file(path: &str) -> String {
    let mut n = std::path::Path::new(path).file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
    while let Some(stem) = [".pub", ".key", ".sec", ".minisign", ".txt"].iter().find_map(|ext| {
        n.len().checked_sub(ext.len()).filter(|&i| n.is_char_boundary(i) && n[i..].eq_ignore_ascii_case(ext)).map(|i| n[..i].to_string())
    }) {
        n = stem;
    }
    n.trim().to_string()
}

#[derive(serde::Serialize)]
struct MsInfo {
    keyid: String,
    secret: bool,
    public_file: String,
    public_line: String,
    tauri_pubkey: String,
}

#[tauri::command]
async fn ms_info(id: String, state: tauri::State<'_, VaultState>) -> Result<MsInfo, String> {
    state.with(|v| {
        let data = v.get(&id)?;
        let pk = ms_public(v, &id)?;
        let keyid = msign::key_id(pk.keynum());
        let comment = format!("minisign public key {keyid}");
        Ok(MsInfo {
            secret: data.get("secret").and_then(|s| s.as_str()).is_some(),
            public_file: msign::public_box(&pk, &comment)?,
            public_line: pk.to_base64(),
            tauri_pubkey: msign::tauri_pubkey(&pk, &comment)?,
            keyid,
        })
    })
}

#[tauri::command]
async fn ms_export_secret(app: tauri::AppHandle, id: String, password: String, tauri_format: bool) -> Result<String, String> {
    let password = Zeroizing::new(password);
    blocking(move || {
        let sk = app.state::<VaultState>().with(|v| ms_secret(v, &id))?;
        msign::export_secret(&sk, &password, tauri_format).map(|s| s.to_string())
    })
    .await
}

/// Signs a file: `.minisig` (minisign) or `.sig` (Tauri updater, base64).
#[tauri::command]
async fn ms_sign_file(app: tauri::AppHandle, path: String, id: String, tauri_format: bool) -> Result<String, String> {
    blocking(move || {
        let sk = app.state::<VaultState>().with(|v| ms_secret(v, &id))?;
        let file = PathBuf::from(&path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let sig = msign::sign(&sk, open_in(&path)?, &format!("timestamp:{now}\tfile:{file}"), tauri_format)?;
        let out = unique_path(PathBuf::from(format!("{path}.{}", if tauri_format { "sig" } else { "minisig" })));
        fs::write(&out, sig).map_err(|e| format!("{}: {e}", out.display()))?;
        Ok(out.display().to_string())
    })
    .await
}

// ---------------------------------------------------------------------------
// SSH
// ---------------------------------------------------------------------------

const SSH: &str = "ssh";

fn ssh_key_of(v: &Vault, id: &str) -> Result<ssh_key::PrivateKey, String> {
    let data = v.get(id)?;
    ssh::from_vault(data["private"].as_str().ok_or("Eintrag enthält keinen SSH-Schlüssel")?)
}

fn ssh_tag(key: &ssh_key::PrivateKey) -> String { format!("fpr:{}", key.fingerprint(ssh_key::HashAlg::Sha256)) }

/// The key's comment, or part of its fingerprint.
fn ssh_name(key: &ssh_key::PrivateKey, tag: &str) -> String {
    match key.comment().to_string().trim() {
        "" => format!("SSH-Schlüssel {}", &tag[11..19]),
        c => c.to_string(),
    }
}

/// A saved SSH destination. It is part of the key's entry, so it is encrypted like the key.
#[derive(serde::Serialize, serde::Deserialize, Clone, PartialEq, Debug)]
struct Target { user: String, host: String, port: u16 }

impl Target {
    /// Only plain names reach the command line: no quotes, spaces or shell characters.
    fn checked(self) -> Result<Target, String> {
        let t = Target { user: self.user.trim().into(), host: self.host.trim().into(), port: self.port };
        let ok = |s: &str, extra: &str| !s.is_empty() && s.len() <= 253 && s.chars().all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c) || extra.contains(c));
        if !ok(&t.host, ":[]%") || t.host.starts_with('-') {
            return Err("Ungültiger Server. Erlaubt sind Hostname oder IP-Adresse, z. B. server.example.org.".into());
        }
        if !ok(&t.user, "@\\") || t.user.starts_with('-') {
            return Err("Ungültiger Benutzername.".into());
        }
        if t.port == 0 {
            return Err("Ungültiger Port.".into());
        }
        Ok(t)
    }
}

fn targets_of(data: &serde_json::Value) -> Vec<Target> {
    serde_json::from_value(data["targets"].clone()).unwrap_or_default()
}

/// Remembers (or forgets) a destination for this key.
#[tauri::command]
async fn ssh_target_set(id: String, target: Target, keep: bool, state: tauri::State<'_, VaultState>) -> Result<(), String> {
    // Forgetting must also work for an entry that today's check would refuse.
    let target = if keep { target.checked()? } else { target };
    state.with(|v| {
        let mut list = targets_of(&v.get(&id)?);
        if keep == list.contains(&target) { return Ok(()); }
        if keep { list.push(target); } else { list.retain(|t| *t != target); }
        list.sort_by(|a, b| (a.host.to_lowercase(), &a.user, a.port).cmp(&(b.host.to_lowercase(), &b.user, b.port)));
        v.update_data(&id, |d| d["targets"] = serde_json::json!(list)).map(|_| ())
    })
}

fn ssh_store(v: &mut Vault, key: &ssh_key::PrivateKey, name: &str) -> Result<vault::ItemMeta, String> {
    let tag = ssh_tag(key);
    if let Some(m) = v.list().iter().find(|m| m.kind == SSH && m.tags.contains(&tag)) {
        return Err(format!("Dieser Schlüssel liegt schon im Tresor: {}", m.name));
    }
    let name = if name.trim().is_empty() { ssh_name(key, &tag) } else { name.trim().to_string() };
    let private = ssh::to_vault(key)?;
    v.put(None, SSH, &name, vec![tag], &serde_json::json!({ "private": &*private }))
}

#[tauri::command]
async fn ssh_generate(app: tauri::AppHandle, name: String, comment: String, algo: String) -> Result<vault::ItemMeta, String> {
    blocking(move || {
        let key = ssh::generate(&algo, &comment)?;
        app.state::<VaultState>().with(|v| ssh_store(v, &key, &name))
    })
    .await
}

/// Imports an OpenSSH or PuTTY private key. A protected key fails with "NEEDS_PASSPHRASE:..."
/// until the passphrase is given.
#[tauri::command]
async fn ssh_import(app: tauri::AppHandle, text: Option<String>, path: Option<String>, name: Option<String>, passphrase: Option<String>) -> Result<vault::ItemMeta, String> {
    let passphrase = passphrase.map(Zeroizing::new);
    blocking(move || {
        let data = Zeroizing::new(match (text, path) {
            (Some(t), _) => t,
            (None, Some(p)) => fs::read_to_string(&p).map_err(|e| format!("{p}: {e}"))?,
            _ => return Err("Nichts zum Importieren".into()),
        });
        let key = ssh::import(&data, passphrase.as_deref().map(|s| s.as_str()))?;
        app.state::<VaultState>().with(|v| ssh_store(v, &key, name.as_deref().unwrap_or("")))
    })
    .await
}

#[derive(serde::Serialize)]
struct SshDetails {
    #[serde(flatten)]
    info: ssh::KeyInfo,
    ca: bool,
    targets: Vec<Target>,
}

#[tauri::command]
async fn ssh_info(id: String, state: tauri::State<'_, VaultState>) -> Result<SshDetails, String> {
    state.with(|v| {
        let ca = v.list().iter().any(|m| m.id == id && m.tags.iter().any(|t| t == "ca"));
        Ok(SshDetails { info: ssh::info(&ssh_key_of(v, &id)?)?, ca, targets: targets_of(&v.get(&id)?) })
    })
}

#[tauri::command]
async fn ssh_export_private(id: String, passphrase: Option<String>, state: tauri::State<'_, VaultState>) -> Result<String, String> {
    let passphrase = passphrase.map(Zeroizing::new);
    let key = state.with(|v| ssh_key_of(v, &id))?;
    // bcrypt-pbkdf takes a moment; keep the vault lock free meanwhile.
    blocking(move || ssh::export_private(&key, passphrase.as_deref().map(|s| s.as_str())).map(|s| s.to_string())).await
}

/// Marks a key as certificate authority (only changes how the UI offers it).
#[tauri::command]
async fn ssh_set_ca(id: String, ca: bool, state: tauri::State<'_, VaultState>) -> Result<vault::ItemMeta, String> {
    state.with(|v| {
        let meta = v.list().iter().find(|m| m.id == id).cloned().ok_or("Eintrag nicht gefunden")?;
        let mut tags: Vec<String> = meta.tags.into_iter().filter(|t| t != "ca").collect();
        if ca { tags.push("ca".into()); }
        let data = v.get(&id)?;
        v.put(Some(&id), &meta.kind, &meta.name, tags, &data)
    })
}

#[tauri::command]
async fn ssh_sign_cert(
    app: tauri::AppHandle,
    ca: String,
    public_key: String,
    host: bool,
    key_id: String,
    principals: Vec<String>,
    valid_days: u32,
) -> Result<String, String> {
    blocking(move || {
        let ca_key = app.state::<VaultState>().with(|v| ssh_key_of(v, &ca))?;
        let principals: Vec<String> = principals.into_iter().map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect();
        ssh::sign_certificate(&ca_key, &ssh::CertRequest { public_key: &public_key, host, key_id: &key_id, principals: &principals, valid_days })
    })
    .await
}

/// Public key line of a vault SSH key (to sign it with a CA from the list).
#[tauri::command]
async fn ssh_public(id: String, state: tauri::State<'_, VaultState>) -> Result<String, String> {
    state.with(|v| ssh::public_line(&ssh_key_of(v, &id)?))
}

// ---------------------------------------------------------------------------
// SSH: open a terminal with `ssh` and a vault key
// ---------------------------------------------------------------------------
//
// ssh can only read keys from files. The key is written to a private folder (local, never
// roaming), readable only by the user, and deleted when the terminal closes, when the vault
// locks, and on every start (in case PellKey crashed).

fn ssh_temp_dir() -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("PellKey").join("ssh-temp"))
}

fn clear_ssh_temp() {
    if let Some(d) = ssh_temp_dir() {
        if let Ok(entries) = fs::read_dir(&d) {
            for e in entries.flatten() {
                let _ = fs::remove_file(e.path());
            }
        }
    }
}

fn lock_vault(state: &VaultState) -> bool {
    let was_open = state.vault.lock().unwrap().take().is_some();
    clear_ssh_temp();
    was_open
}

#[cfg(windows)]
fn ssh_exe() -> Result<PathBuf, String> {
    let sys = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into())).join("System32\\OpenSSH\\ssh.exe");
    if sys.is_file() {
        return Ok(sys);
    }
    std::env::var_os("PATH")
        .and_then(|p| std::env::split_paths(&p).map(|d| d.join("ssh.exe")).find(|c| c.is_file()))
        .ok_or_else(|| "ssh wurde nicht gefunden. In Windows unter Einstellungen, System, Optionale Features den „OpenSSH-Client“ hinzufügen.".into())
}

#[tauri::command]
async fn ssh_connect(app: tauri::AppHandle, id: String, host: String, user: String, port: u16) -> Result<(), String> {
    #[cfg(not(windows))]
    { let _ = (app, id, host, user, port); return Err("Nur unter Windows verfügbar.".into()); }
    #[cfg(windows)]
    blocking(move || {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let Target { user, host, port } = Target { user, host, port }.checked()?;
        let ssh_path = ssh_exe()?;
        let key = app.state::<VaultState>().with(|v| ssh_key_of(v, &id))?;
        let text = ssh::to_vault(&key)?;

        let dir = ssh_temp_dir().ok_or("Kein lokaler App-Ordner gefunden.")?;
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let file = dir.join(uuid::Uuid::new_v4().simple().to_string());
        fs::write(&file, b"").map_err(|e| e.to_string())?;
        // ssh refuses keys that others can read: only this user, no inherited rights.
        let me = format!("{}\\{}", std::env::var("USERDOMAIN").unwrap_or_default(), std::env::var("USERNAME").unwrap_or_default());
        let acl = std::process::Command::new("icacls")
            .arg(&file).args(["/inheritance:r", "/grant:r", &format!("{me}:F")])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("icacls: {e}"))?;
        if !acl.status.success() {
            let _ = fs::remove_file(&file);
            return Err(format!("Zugriffsrechte ließen sich nicht setzen: {}", String::from_utf8_lossy(&acl.stdout).trim()));
        }
        if let Err(e) = fs::write(&file, text.as_bytes()) {
            let _ = fs::remove_file(&file);
            return Err(e.to_string());
        }

        let target = format!("{user}@{host}");
        let line = format!(
            "/S /C \"title SSH {target} & \"{ssh}\" -i \"{key}\" -o IdentitiesOnly=yes -p {port} -l \"{user}\" {host} || (echo. & echo Die Verbindung wurde mit einem Fehler beendet. & pause & exit 1)\"",
            ssh = ssh_path.display(),
            key = file.display(),
        );
        let child = std::process::Command::new("cmd.exe").raw_arg(line).creation_flags(CREATE_NEW_CONSOLE).spawn();
        let mut child = match child {
            Ok(c) => c,
            Err(e) => { let _ = fs::remove_file(&file); return Err(format!("Terminal ließ sich nicht öffnen: {e}")); }
        };
        log::info(format!("SSH-Verbindung geöffnet: {target}, Port {port}"));
        std::thread::spawn(move || {
            let status = child.wait();
            let _ = fs::remove_file(&file);
            match status {
                Ok(s) if s.success() => log::info(format!("SSH-Verbindung beendet: {target}")),
                Ok(s) => log::warn(format!("SSH-Verbindung mit Fehler beendet: {target}, Code {}", s.code().unwrap_or(-1))),
                Err(e) => log::warn(format!("SSH-Terminal: {e}")),
            }
        });
        Ok(())
    })
    .await
}

// ---------------------------------------------------------------------------
// Updates (same flow as GitMark: signed GitHub releases)
// ---------------------------------------------------------------------------

struct PendingUpdate(Mutex<Option<tauri_plugin_updater::Update>>);

#[tauri::command]
fn app_version(app: tauri::AppHandle) -> String {
    app.package_info().version.to_string()
}

/// CHANGELOG.md from the repository, built into the app so "Was ist neu" works offline.
const CHANGELOG: &str = include_str!("../../CHANGELOG.md");

#[tauri::command]
fn changelog() -> &'static str {
    CHANGELOG
}

/// Error messages from the UI. Only `level` and `msg` reach the log, and `msg` is scrubbed.
/// The UI sends command names and error texts here, never the arguments of a command.
#[tauri::command]
fn log_ui(level: String, msg: String) {
    match level.as_str() {
        "error" => log::error(msg),
        "warn" => log::warn(msg),
        _ => log::info(msg),
    }
}

/// Path of the log file, for "Im Explorer zeigen".
#[tauri::command]
fn log_file() -> Option<String> {
    let f = log::file()?;
    if !f.exists() {
        log::info("Protokoll angelegt");
    }
    Some(f.display().to_string())
}

#[tauri::command]
async fn check_update(app: tauri::AppHandle, pending: tauri::State<'_, PendingUpdate>) -> Result<serde_json::Value, String> {
    use tauri_plugin_updater::UpdaterExt;
    #[allow(unused_mut)]
    let mut b = app.updater_builder();
    #[cfg(debug_assertions)]
    {
        if let Ok(u) = std::env::var("PELLKEY_UPDATE_URL") {
            let url = u.parse().map_err(|e| format!("{e}"))?;
            b = b.endpoints(vec![url]).map_err(|e| e.to_string())?;
        }
        if let Ok(k) = std::env::var("PELLKEY_UPDATE_PUBKEY") {
            b = b.pubkey(k);
        }
    }
    let up = b.build().map_err(|e| e.to_string())?.check().await.map_err(|e| format!("Updateprüfung fehlgeschlagen: {e}"))?;
    let Some(u) = up else {
        log::info("Updateprüfung: PellKey ist aktuell");
        return Ok(serde_json::Value::Null);
    };
    log::info(format!("Update gefunden: {} (installiert: {})", u.version, u.current_version));
    let info = serde_json::json!({
        "version": u.version, "current": u.current_version,
        "notes": u.body, "date": u.date.map(|d| d.to_string()),
    });
    *pending.0.lock().unwrap() = Some(u);
    Ok(info)
}

#[tauri::command]
async fn install_update(app: tauri::AppHandle, pending: tauri::State<'_, PendingUpdate>) -> Result<(), String> {
    let u = pending.0.lock().unwrap().take().ok_or("Kein Update vorgemerkt")?;
    let a = app.clone();
    let mut got = 0usize;
    // download() checks the signature against the compiled-in public key.
    let bytes = u
        .download(move |n, total| { got += n; let _ = a.emit("update-progress", (got, total)); }, || {})
        .await
        .map_err(|e| format!("Update verworfen: {e}"))?;
    log::info(format!("Update {} geladen, Signatur gültig, Installation startet", u.version));
    lock_vault(&app.state::<VaultState>());
    u.install(bytes).map_err(|e| format!("Installation fehlgeschlagen: {e}"))?;
    app.restart();
}

// ---------------------------------------------------------------------------

/// Starting PellKey twice brings the open window to the front. Not in the test app, which has the
/// same identifier and may run next to the installed one.
fn builder() -> tauri::Builder<tauri::Wry> {
    let b = tauri::Builder::default();
    if cfg!(debug_assertions) && std::env::var_os("PELLKEY_SINGLE_INSTANCE").is_none() { return b; }
    b.plugin(tauri_plugin_single_instance::init(|app, _, _| {
        if let Some(w) = app.get_webview_window("main") {
            let _ = w.unminimize();
            let _ = w.show();
            let _ = w.set_focus();
        }
    }))
}

fn main() {
    builder()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(VaultState {
            vault: Mutex::new(None),
            started: Instant::now(),
            last_use: AtomicU64::new(0),
            autolock: AtomicU64::new(5 * 60),
        })
        .manage(PendingUpdate(Default::default()))
        .invoke_handler(tauri::generate_handler![
            get_settings,
            set_settings,
            vault_probe,
            vault_status,
            vault_create,
            vault_unlock,
            vault_recover,
            vault_change_password,
            vault_new_recovery_code,
            vault_lock,
            vault_touch,
            items_list,
            item_delete,
            folder_create,
            folder_rename,
            folder_delete,
            item_move,
            item_rename,
            pgp_generate,
            pgp_import,
            pgp_set_validity,
            pgp_info,
            pgp_export_public,
            pgp_export_secret,
            pgp_revocation,
            write_text_file,
            pgp_encrypt_file,
            pgp_decrypt_file,
            pgp_sign_file,
            pgp_verify_file,
            pgp_encrypt_text,
            pgp_sign_text,
            pgp_read_text,
            ms_generate,
            ms_import,
            ms_info,
            ms_export_secret,
            ms_sign_file,
            ssh_generate,
            ssh_import,
            ssh_info,
            ssh_export_private,
            ssh_set_ca,
            ssh_sign_cert,
            ssh_public,
            ssh_connect,
            ssh_target_set,
            orphans_count,
            orphans_adopt,
            backup_create,
            backup_restore,
            git_status,
            git_setup,
            git_clone,
            git_sync,
            clipboard_copy,
            app_version,
            changelog,
            log_ui,
            log_file,
            check_update,
            install_update
        ])
        .setup(|app| {
            log::info(format!("PellKey {} gestartet ({})", app.package_info().version, if cfg!(debug_assertions) { "Test-App" } else { "installiert" }));
            let default_hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |p| {
                log::error(format!("Absturz: {p}"));
                default_hook(p);
            }));
            clear_ssh_temp(); // leftovers from a crash
            // Auto-lock runs in the backend, so a hung or closed UI cannot keep the vault open.
            let h = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(5));
                let st = h.state::<VaultState>();
                let limit = st.autolock.load(Ordering::Relaxed);
                let idle = st.started.elapsed().as_secs().saturating_sub(st.last_use.load(Ordering::Relaxed));
                if limit > 0 && idle >= limit && st.vault.lock().unwrap().is_some() && lock_vault(&st) {
                    log::info(format!("Tresor automatisch gesperrt nach {} Minuten ohne Aktivität", limit / 60));
                    let _ = h.emit("vault-locked", "auto");
                }
            });

            #[allow(unused_mut)]
            let mut b = tauri::WebviewWindowBuilder::new(app, "main", tauri::WebviewUrl::App("index.html".into()))
                .title("PellKey")
                .inner_size(1100.0, 740.0)
                .min_inner_size(720.0, 480.0)
                .on_navigation(|url| {
                    matches!(url.host_str(), Some("tauri.localhost") | Some("localhost")) || url.scheme() == "tauri"
                });
            #[cfg(debug_assertions)]
            if let Some(d) = data_dir() {
                b = b.data_directory(d.join("webview"));
            }
            b.build()?;
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("PellKey konnte nicht gestartet werden")
        .run(|_, e| {
            if let tauri::RunEvent::Exit = e {
                clear_ssh_temp();
                clipboard::clear_pending();
                log::info("PellKey beendet");
            }
        });
}

#[cfg(test)]
mod tests {
    /// The release script runs the tests after setting the new version: a release without its
    /// changelog entry stops here.
    #[test]
    fn changelog_has_current_version() {
        let head = format!("## [{}] - ", env!("CARGO_PKG_VERSION"));
        let section = super::CHANGELOG.split("\n## [").find(|s| format!("## [{s}").starts_with(&head));
        let section = section.unwrap_or_else(|| panic!("CHANGELOG.md braucht einen Abschnitt \"{head}JJJJ-MM-TT\""));
        assert!(section.lines().any(|l| l.trim_start().starts_with("- ")), "Der Abschnitt in CHANGELOG.md ist leer.");
    }

    #[test]
    fn describes_entries_and_checks_targets() {
        let d = std::env::temp_dir().join(format!("pellkey-test-{}", uuid::Uuid::new_v4()));
        let (mut v, _) = super::Vault::create(&d, "korrekt pferd batterie").unwrap();
        let (cert, rev) = super::pgp::generate("Anna", "anna@example.org", "cv25519", 1).unwrap();
        super::pgp_store(&mut v, cert, Some(rev)).unwrap();
        let broken = v.put(None, super::PGP, "Kaputt", vec![], &serde_json::json!({ "cert": "nein" })).unwrap();
        assert_eq!(super::pgp_all(&v).unwrap().len(), 1, "one unreadable key must not block the others");
        v.delete(&broken.id).unwrap();
        super::ssh_store(&mut v, &super::ssh::generate("ed25519", "anna@laptop").unwrap(), "").unwrap();
        let (pk, sk) = super::msign::generate().unwrap();
        super::ms_store(&mut v, &pk, Some(&sk), "").unwrap();
        for m in v.list() {
            assert_eq!(super::describe(&v.get(&m.id).unwrap()).unwrap(), (m.kind.clone(), m.name.clone(), m.tags.clone()));
        }
        let t = |user: &str, host: &str, port| super::Target { user: user.into(), host: host.into(), port }.checked();
        assert_eq!(t(" root ", "server.example.org ", 22).unwrap().user, "root");
        for (u, h, p) in [("root", "-oProxyCommand=x", 22), ("a b", "x", 22), ("a", "x&calc", 22), ("a", "x\"", 22), ("a", "x", 0)] { assert!(t(u, h, p).is_err()); }
        std::fs::remove_dir_all(d).ok();
    }

    #[test]
    fn name_from_file() {
        assert_eq!(super::name_from_file(r"C:\Users\x\.tauri\pellkey.key"), "pellkey");
        assert_eq!(super::name_from_file(r"C:\keys\PellPad.KEY.pub"), "PellPad");
        assert_eq!(super::name_from_file("release-2026.minisign.pub"), "release-2026");
        assert_eq!(super::name_from_file("schlüssel.txt"), "schlüssel");
    }
}
