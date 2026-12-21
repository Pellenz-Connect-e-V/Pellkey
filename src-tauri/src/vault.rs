//! The PellKey vault: a folder of encrypted files, unlocked with a master password.
//!
//! ```text
//! pellkey.json        header: format, KDF parameters, the vault key wrapped twice
//!                     (once by the master password, once by the recovery code)
//! index.enc           encrypted list of items (name, kind, tags, dates)
//! items/<uuid>.enc    one encrypted file per item
//! ```
//!
//! Master password -> Argon2id -> key-encryption key, which unwraps a random 256-bit
//! vault key. Every file is XChaCha20-Poly1305 with its own random nonce; the file's
//! role ("index" / "item:<uuid>") is bound as associated data, so files cannot be
//! swapped or renamed unnoticed. Changing the password only rewrites the header.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const HEADER: &str = "pellkey.json";
/// Header name from when the app was called KeyMark; renamed on first open.
const LEGACY_HEADER: &str = "keymark.json";
const INDEX: &str = "index.enc";
const ITEMS: &str = "items";
const MAGIC: &[u8; 4] = b"KMv1";
const FORMAT: u32 = 1;
// Internal format identifiers from the KeyMark days. Changing them would lock out
// existing vaults, so they stay.
const AD_VAULT_KEY: &[u8] = b"keymark/vault-key";
pub const MIN_PASSWORD: usize = 12;

type Key = Zeroizing<[u8; 32]>;

#[derive(Serialize, Deserialize, Clone)]
struct Kdf {
    alg: String,
    m_kib: u32,
    t: u32,
    p: u32,
    salt: String,
}

#[derive(Serialize, Deserialize)]
struct Wrapped {
    kdf: Kdf,
    nonce: String,
    ct: String,
}

#[derive(Serialize, Deserialize)]
struct Header {
    format: u32,
    app: String,
    created: u64,
    password: Wrapped,
    recovery: Wrapped,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ItemMeta {
    pub id: String,
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub created: u64,
    pub updated: u64,
    /// Folder the item is sorted into; None = top level.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

/// The encrypted index: item metadata plus the user's folders (also empty ones).
#[derive(Serialize, Deserialize, Default, Clone)]
pub struct Index {
    pub items: Vec<ItemMeta>,
    #[serde(default)]
    pub folders: Vec<String>,
}

pub struct Vault {
    dir: PathBuf,
    key: Key,
    index: Index,
}

/// What a folder holds, for the "open or create" screen.
#[derive(Serialize, PartialEq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Probe {
    Vault,
    Empty,
    Other,
    Missing,
}

// ---------------------------------------------------------------------------
// Primitives
// ---------------------------------------------------------------------------

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

fn new_kdf() -> Kdf {
    // 64 MiB, 3 passes: about half a second on a desktop. Tests use cheap parameters.
    let (m_kib, t, p) = if cfg!(test) { (1024, 1, 1) } else { (64 * 1024, 3, 4) };
    Kdf { alg: "argon2id".into(), m_kib, t, p, salt: B64.encode(random::<16>()) }
}

fn derive(secret: &[u8], kdf: &Kdf) -> Result<Key, String> {
    if kdf.alg != "argon2id" {
        return Err(format!("Unbekanntes Verfahren: {}", kdf.alg));
    }
    // Refuse absurd parameters from a tampered header instead of eating all memory.
    if kdf.m_kib > 4 * 1024 * 1024 || kdf.t > 64 || kdf.p > 64 {
        return Err("Ungültige Tresor-Parameter".into());
    }
    let salt = B64.decode(&kdf.salt).map_err(|_| "Ungültiger Tresor-Kopf")?;
    let params = Params::new(kdf.m_kib, kdf.t, kdf.p, Some(32)).map_err(|e| e.to_string())?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(secret, &salt, out.as_mut())
        .map_err(|e| e.to_string())?;
    Ok(out)
}

fn cipher(key: &Key) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(key.as_ref().into())
}

fn wrap(secret: &[u8], vault_key: &Key) -> Result<Wrapped, String> {
    let kdf = new_kdf();
    let kek = derive(secret, &kdf)?;
    let nonce = random::<24>();
    let ct = cipher(&kek)
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: vault_key.as_ref(), aad: AD_VAULT_KEY })
        .map_err(|_| "Verschlüsselung fehlgeschlagen")?;
    Ok(Wrapped { kdf, nonce: B64.encode(nonce), ct: B64.encode(ct) })
}

fn unwrap(secret: &[u8], w: &Wrapped, wrong: &str) -> Result<Key, String> {
    let kek = derive(secret, &w.kdf)?;
    let nonce = B64.decode(&w.nonce).map_err(|_| "Ungültiger Tresor-Kopf")?;
    let ct = B64.decode(&w.ct).map_err(|_| "Ungültiger Tresor-Kopf")?;
    if nonce.len() != 24 {
        return Err("Ungültiger Tresor-Kopf".into());
    }
    let plain = Zeroizing::new(
        cipher(&kek)
            .decrypt(XNonce::from_slice(&nonce), Payload { msg: &ct, aad: AD_VAULT_KEY })
            .map_err(|_| wrong.to_string())?,
    );
    let mut key = Zeroizing::new([0u8; 32]);
    if plain.len() != 32 {
        return Err("Ungültiger Tresor-Schlüssel".into());
    }
    key.copy_from_slice(&plain);
    Ok(key)
}

fn seal(key: &Key, ad: &[u8], plain: &[u8]) -> Result<Vec<u8>, String> {
    let nonce = random::<24>();
    let ct = cipher(key)
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad: ad })
        .map_err(|_| "Verschlüsselung fehlgeschlagen")?;
    let mut out = Vec::with_capacity(4 + 24 + ct.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open(key: &Key, ad: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if data.len() < 4 + 24 + 16 || &data[..4] != MAGIC {
        return Err("Datei ist kein PellKey-Eintrag".into());
    }
    cipher(key)
        .decrypt(XNonce::from_slice(&data[4..28]), Payload { msg: &data[28..], aad: ad })
        .map(Zeroizing::new)
        .map_err(|_| "Datei ist beschädigt oder wurde verändert".into())
}

/// Writes via a temp file and rename, so a crash never leaves half a file behind.
fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data).map_err(|e| format!("{}: {e}", path.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

// ---------------------------------------------------------------------------
// Recovery code: 160 random bits, 32 characters without look-alikes (0/O, 1/I).
// ---------------------------------------------------------------------------

const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

fn new_recovery_code() -> Zeroizing<String> {
    let bytes = Zeroizing::new(random::<20>());
    let mut s = Zeroizing::new(String::with_capacity(39));
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes.iter() {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            if !s.is_empty() && (s.len() + 1) % 9 == 0 {
                s.push('-');
            }
            s.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    s
}

/// Upper case, without dashes and spaces: what the KDF sees.
fn normalize_code(code: &str) -> Zeroizing<String> {
    Zeroizing::new(code.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect())
}

fn check_password(pw: &str) -> Result<(), String> {
    if pw.chars().count() < MIN_PASSWORD {
        return Err(format!("Das Master-Passwort braucht mindestens {MIN_PASSWORD} Zeichen."));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Vault
// ---------------------------------------------------------------------------

pub fn probe(dir: &Path) -> Probe {
    if dir.join(HEADER).is_file() || dir.join(LEGACY_HEADER).is_file() {
        return Probe::Vault;
    }
    match fs::read_dir(dir) {
        Err(_) => Probe::Missing,
        Ok(rd) => {
            // A fresh Git repository (only .git, README, LICENSE ...) counts as empty.
            let other = rd.flatten().any(|e| {
                let n = e.file_name().to_string_lossy().to_lowercase();
                !(n.starts_with(".git") || n.starts_with("readme") || n.starts_with("license"))
            });
            if other { Probe::Other } else { Probe::Empty }
        }
    }
}

fn short_id(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

impl Vault {
    /// Creates a vault in an empty folder. Returns it unlocked, plus the recovery code
    /// that must be shown to the user exactly once.
    pub fn create(dir: &Path, password: &str) -> Result<(Vault, Zeroizing<String>), String> {
        check_password(password)?;
        match probe(dir) {
            Probe::Vault => return Err("In diesem Ordner liegt bereits ein Tresor.".into()),
            Probe::Other => return Err("Der Ordner ist nicht leer. Bitte einen leeren Ordner wählen.".into()),
            Probe::Missing => fs::create_dir_all(dir).map_err(|e| e.to_string())?,
            Probe::Empty => {}
        }
        let key: Key = Zeroizing::new(random::<32>());
        let code = new_recovery_code();
        let header = Header {
            format: FORMAT,
            app: format!("PellKey {}", env!("CARGO_PKG_VERSION")),
            created: now(),
            password: wrap(password.as_bytes(), &key)?,
            recovery: wrap(normalize_code(&code).as_bytes(), &key)?,
        };
        fs::create_dir_all(dir.join(ITEMS)).map_err(|e| e.to_string())?;
        fs::write(dir.join(ITEMS).join(".gitkeep"), b"").map_err(|e| e.to_string())?;
        fs::write(dir.join(".gitattributes"), "*.enc binary\n").map_err(|e| e.to_string())?;
        let v = Vault { dir: dir.to_path_buf(), key, index: Index::default() };
        v.save_index()?;
        v.save_header(&header)?;
        Ok((v, code))
    }

    pub fn unlock(dir: &Path, password: &str) -> Result<Vault, String> {
        let header = read_header(dir)?;
        let key = unwrap(password.as_bytes(), &header.password, "Falsches Master-Passwort")?;
        Vault::load(dir, key)
    }

    /// Unlocks with the recovery code and sets a new master password.
    pub fn recover(dir: &Path, code: &str, new_password: &str) -> Result<Vault, String> {
        check_password(new_password)?;
        let mut header = read_header(dir)?;
        let key = unwrap(normalize_code(code).as_bytes(), &header.recovery, "Falscher Wiederherstellungscode")?;
        let v = Vault::load(dir, key)?;
        header.password = wrap(new_password.as_bytes(), &v.key)?;
        v.save_header(&header)?;
        Ok(v)
    }

    pub fn change_password(&self, old: &str, new: &str) -> Result<(), String> {
        check_password(new)?;
        let mut header = read_header(&self.dir)?;
        let key = unwrap(old.as_bytes(), &header.password, "Das bisherige Passwort stimmt nicht")?;
        if *key != *self.key {
            return Err("Tresor-Schlüssel passt nicht zum Kopf".into());
        }
        header.password = wrap(new.as_bytes(), &self.key)?;
        self.save_header(&header)
    }

    /// Replaces the recovery code; the old one stops working.
    pub fn new_recovery_code(&self, password: &str) -> Result<Zeroizing<String>, String> {
        let mut header = read_header(&self.dir)?;
        unwrap(password.as_bytes(), &header.password, "Falsches Master-Passwort")?;
        let code = new_recovery_code();
        header.recovery = wrap(normalize_code(&code).as_bytes(), &self.key)?;
        self.save_header(&header)?;
        Ok(code)
    }

    fn load(dir: &Path, key: Key) -> Result<Vault, String> {
        let data = fs::read(dir.join(INDEX)).map_err(|e| format!("Index fehlt: {e}"))?;
        let plain = open(&key, b"index", &data)?;
        // Early test vaults stored a bare list of items.
        let index = serde_json::from_slice::<Index>(&plain)
            .or_else(|_| serde_json::from_slice::<Vec<ItemMeta>>(&plain).map(|items| Index { items, folders: vec![] }))
            .map_err(|e| format!("Index unlesbar: {e}"))?;
        Ok(Vault { dir: dir.to_path_buf(), key, index })
    }

    fn save_header(&self, h: &Header) -> Result<(), String> {
        let s = serde_json::to_string_pretty(h).map_err(|e| e.to_string())?;
        write_atomic(&self.dir.join(HEADER), s.as_bytes())
    }

    fn save_index(&self) -> Result<(), String> {
        let plain = Zeroizing::new(serde_json::to_vec(&self.index).map_err(|e| e.to_string())?);
        write_atomic(&self.dir.join(INDEX), &seal(&self.key, b"index", &plain)?)
    }

    fn item_path(&self, id: &str) -> Result<(PathBuf, String), String> {
        // Only canonical UUIDs reach the file system: no path tricks possible.
        let id = uuid::Uuid::parse_str(id).map_err(|_| "Ungültige Eintrags-ID")?.hyphenated().to_string();
        Ok((self.dir.join(ITEMS).join(format!("{id}.enc")), id))
    }

    pub fn dir(&self) -> &Path { &self.dir }

    pub fn list(&self) -> &[ItemMeta] { &self.index.items }

    pub fn index(&self) -> &Index { &self.index }

    pub fn get(&self, id: &str) -> Result<serde_json::Value, String> {
        let (path, id) = self.item_path(id)?;
        let data = fs::read(&path).map_err(|e| format!("Eintrag fehlt: {e}"))?;
        let plain = open(&self.key, format!("item:{id}").as_bytes(), &data)?;
        serde_json::from_slice(&plain).map_err(|e| e.to_string())
    }

    /// Creates (id = None) or updates an item. Returns its metadata.
    pub fn put(&mut self, id: Option<&str>, kind: &str, name: &str, tags: Vec<String>, data: &serde_json::Value) -> Result<ItemMeta, String> {
        let name = name.trim();
        if name.is_empty() {
            return Err("Der Eintrag braucht einen Namen.".into());
        }
        let t = now();
        let (path, id) = match id {
            Some(id) => self.item_path(id)?,
            None => self.item_path(&uuid::Uuid::new_v4().to_string())?,
        };
        let plain = Zeroizing::new(serde_json::to_vec(data).map_err(|e| e.to_string())?);
        write_atomic(&path, &seal(&self.key, format!("item:{id}").as_bytes(), &plain)?)?;
        let action = if self.index.items.iter().any(|m| m.id == id) { "geändert" } else { "angelegt" };
        let meta = match self.index.items.iter_mut().find(|m| m.id == id) {
            Some(m) => {
                m.kind = kind.into();
                m.name = name.into();
                m.tags = tags;
                m.updated = t;
                m.clone()
            }
            None => {
                let m = ItemMeta { id, kind: kind.into(), name: name.into(), tags, created: t, updated: t, folder: None };
                self.index.items.push(m.clone());
                m
            }
        };
        self.save_index()?;
        // Names are encrypted in the vault, so the log only gets the start of the random ID.
        crate::log::info(format!("Eintrag {action}: {kind} {}", short_id(&meta.id)));
        Ok(meta)
    }

    pub fn delete(&mut self, id: &str) -> Result<(), String> {
        let (path, id) = self.item_path(id)?;
        let before = self.index.items.len();
        let label = self.index.items.iter().find(|m| m.id == id).map(|m| format!("{} {}", m.kind, short_id(&m.id))).unwrap_or_default();
        self.index.items.retain(|m| m.id != id);
        if self.index.items.len() == before {
            return Err("Eintrag nicht gefunden".into());
        }
        self.save_index()?;
        crate::log::info(format!("Eintrag gelöscht: {label}"));
        let _ = fs::remove_file(path);
        Ok(())
    }

    // -- Folders ------------------------------------------------------------

    pub fn folder_create(&mut self, name: &str) -> Result<String, String> {
        let name = folder_name(name)?;
        if self.index.folders.iter().any(|f| f.eq_ignore_ascii_case(&name)) {
            return Err(format!("Den Ordner „{name}“ gibt es schon."));
        }
        self.index.folders.push(name.clone());
        self.index.folders.sort_by_key(|f| f.to_lowercase());
        self.save_index()?;
        Ok(name)
    }

    pub fn folder_rename(&mut self, old: &str, new: &str) -> Result<String, String> {
        let new = folder_name(new)?;
        if !self.index.folders.iter().any(|f| f == old) {
            return Err("Ordner nicht gefunden".into());
        }
        if self.index.folders.iter().any(|f| f != old && f.eq_ignore_ascii_case(&new)) {
            return Err(format!("Den Ordner „{new}“ gibt es schon."));
        }
        for f in self.index.folders.iter_mut().filter(|f| *f == old) { *f = new.clone(); }
        for m in self.index.items.iter_mut().filter(|m| m.folder.as_deref() == Some(old)) { m.folder = Some(new.clone()); }
        self.index.folders.sort_by_key(|f| f.to_lowercase());
        self.save_index()?;
        Ok(new)
    }

    /// Removes the folder; its items move to the top level (nothing is deleted).
    pub fn folder_delete(&mut self, name: &str) -> Result<(), String> {
        self.index.folders.retain(|f| f != name);
        for m in self.index.items.iter_mut().filter(|m| m.folder.as_deref() == Some(name)) { m.folder = None; }
        self.save_index()
    }

    pub fn item_rename(&mut self, id: &str, name: &str) -> Result<ItemMeta, String> {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 200 {
            return Err("Der Name muss 1 bis 200 Zeichen lang sein.".into());
        }
        let m = self.index.items.iter_mut().find(|m| m.id == id).ok_or("Eintrag nicht gefunden")?;
        m.name = name.to_string();
        m.updated = now();
        let m = m.clone();
        self.save_index()?;
        crate::log::info(format!("Eintrag umbenannt: {} {}", m.kind, short_id(&m.id)));
        Ok(m)
    }

    pub fn item_move(&mut self, id: &str, folder: Option<&str>) -> Result<ItemMeta, String> {
        if let Some(f) = folder {
            if !self.index.folders.iter().any(|x| x == f) {
                return Err("Ordner nicht gefunden".into());
            }
        }
        let m = self.index.items.iter_mut().find(|m| m.id == id).ok_or("Eintrag nicht gefunden")?;
        m.folder = folder.map(String::from);
        let m = m.clone();
        self.save_index()?;
        Ok(m)
    }
}

fn folder_name(name: &str) -> Result<String, String> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 60 {
        return Err("Der Ordnername muss 1 bis 60 Zeichen lang sein.".into());
    }
    Ok(n.to_string())
}

fn read_header(dir: &Path) -> Result<Header, String> {
    let (new, old) = (dir.join(HEADER), dir.join(LEGACY_HEADER));
    if !new.is_file() && old.is_file() {
        fs::rename(&old, &new).map_err(|e| format!("Tresor-Kopf konnte nicht umbenannt werden: {e}"))?;
    }
    let s = fs::read_to_string(&new).map_err(|_| "Hier liegt kein PellKey-Tresor.")?;
    let h: Header = serde_json::from_str(&s).map_err(|e| format!("Tresor-Kopf unlesbar: {e}"))?;
    if h.format != FORMAT {
        return Err(format!("Tresor-Format {} wird von dieser Version nicht unterstützt.", h.format));
    }
    Ok(h)
}

// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("pellkey-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    const PW: &str = "korrekt pferd batterie";

    #[test]
    fn legacy_keymark_vault_opens() {
        let d = tmp();
        let (v, _) = Vault::create(&d, PW).unwrap();
        drop(v);
        fs::rename(d.join(HEADER), d.join(LEGACY_HEADER)).unwrap();
        assert!(matches!(probe(&d), Probe::Vault));
        Vault::unlock(&d, PW).unwrap();
        assert!(d.join(HEADER).is_file() && !d.join(LEGACY_HEADER).exists());
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn create_unlock_roundtrip() {
        let d = tmp();
        let (mut v, code) = Vault::create(&d, PW).unwrap();
        assert_eq!(code.len(), 35);
        let m = v.put(None, "note", "Test", vec![], &json!({"secret": "geheim"})).unwrap();
        drop(v);

        assert!(Vault::unlock(&d, "falsches passwort").is_err());
        let v = Vault::unlock(&d, PW).unwrap();
        assert_eq!(v.list(), &[m.clone()]);
        assert!(v.index().folders.is_empty());
        assert_eq!(v.get(&m.id).unwrap()["secret"], "geheim");

        // Nothing readable on disk.
        let raw = fs::read(d.join(ITEMS).join(format!("{}.enc", m.id))).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"geheim"));
        assert!(!fs::read(d.join(INDEX)).unwrap().windows(4).any(|w| w == b"Test"));
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn recovery_and_password_change() {
        let d = tmp();
        let (v, code) = Vault::create(&d, PW).unwrap();
        v.change_password(PW, "ein ganz neues passwort").unwrap();
        assert!(Vault::unlock(&d, PW).is_err());
        Vault::unlock(&d, "ein ganz neues passwort").unwrap();

        let messy = code.to_lowercase().replace('-', " ");
        Vault::recover(&d, &messy, "nach dem vergessen").unwrap();
        Vault::unlock(&d, "nach dem vergessen").unwrap();
        assert!(Vault::recover(&d, "AAAA-AAAA", "nach dem vergessen").is_err());
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn tampering_and_swapping_detected() {
        let d = tmp();
        let (mut v, _) = Vault::create(&d, PW).unwrap();
        let a = v.put(None, "note", "A", vec![], &json!({"x": 1})).unwrap();
        let b = v.put(None, "note", "B", vec![], &json!({"x": 2})).unwrap();
        let pa = d.join(ITEMS).join(format!("{}.enc", a.id));
        let pb = d.join(ITEMS).join(format!("{}.enc", b.id));
        fs::copy(&pb, &pa).unwrap();
        assert!(v.get(&a.id).is_err(), "swapped file must not decrypt");
        let mut raw = fs::read(&pb).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 1;
        fs::write(&pb, raw).unwrap();
        assert!(v.get(&b.id).is_err(), "flipped bit must be detected");
        assert!(v.get("../../keymark").is_err());
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn folders() {
        let d = tmp();
        let (mut v, _) = Vault::create(&d, PW).unwrap();
        let a = v.put(None, "pgp", "A", vec![], &json!({})).unwrap();
        v.folder_create("Arbeit").unwrap();
        assert!(v.folder_create("arbeit").is_err());
        v.item_move(&a.id, Some("Arbeit")).unwrap();
        assert!(v.item_move(&a.id, Some("Gibtsnicht")).is_err());
        v.folder_rename("Arbeit", "Kunden").unwrap();
        let renamed = v.item_rename(&a.id, "  Neuer Name ").unwrap();
        assert_eq!(renamed.name, "Neuer Name");
        assert!(v.item_rename(&a.id, " ").is_err());
        // Updating an item keeps its folder.
        v.put(Some(&a.id), "pgp", "A2", vec![], &json!({})).unwrap();
        drop(v);
        let mut v = Vault::unlock(&d, PW).unwrap();
        assert_eq!(v.index().folders, vec!["Kunden"]);
        assert_eq!(v.list()[0].folder.as_deref(), Some("Kunden"));
        v.folder_delete("Kunden").unwrap();
        assert_eq!(v.list()[0].folder, None);
        assert!(v.index().folders.is_empty());
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn refuses_short_password_and_non_empty_folder() {
        let d = tmp();
        assert!(Vault::create(&d, "kurz").is_err());
        fs::write(d.join("datei.txt"), "x").unwrap();
        assert!(Vault::create(&d, PW).is_err());
        assert_eq!(probe(&d), Probe::Other);
        fs::remove_dir_all(d).ok();
    }
}
