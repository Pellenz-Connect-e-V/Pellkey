//! minisign keys and signatures, including the formats of the Tauri updater.
//!
//! Tauri wraps minisign files in one more layer of base64: its private key file is
//! base64(secret key box), `pubkey` in tauri.conf.json is base64(public key box) and an
//! updater `.sig` is base64(signature box). Only Ed25519 keys are used, since that is what
//! Tauri and minisign 0.12 understand.
//!
//! In the vault the secret key is stored unencrypted (the vault encrypts it). On export it is
//! encrypted again with scrypt exactly like minisign does it; the `minisign` crate only does
//! that when generating a key, so the few lines are done here and checked against the crate
//! in the tests.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use minisign::{KeyAlgorithm, KeyPair, PublicKey, PublicKeyBox, SecretKey, SecretKeyBox, SignatureBox};
use std::io::{Read, Seek};
use zeroize::Zeroizing;

fn e(x: impl std::fmt::Display) -> String { x.to_string() }

/// Error text that makes the UI ask for the key's password.
pub const NEEDS_PASSPHRASE: &str = "NEEDS_PASSPHRASE:minisign-Schlüssel";

pub fn generate() -> Result<(PublicKey, SecretKey), String> {
    let kp = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).map_err(e)?;
    Ok((kp.pk, kp.sk))
}

/// Key ID as minisign prints it.
pub fn key_id(keynum: &[u8]) -> String {
    let mut b = [0u8; 8];
    b.copy_from_slice(&keynum[..8]);
    format!("{:016X}", u64::from_le_bytes(b))
}

/// Unwraps Tauri's extra base64 layer if present.
fn unwrap_tauri(text: &str) -> (Zeroizing<String>, bool) {
    let t = text.trim();
    if t.starts_with("untrusted comment:") {
        return (Zeroizing::new(t.to_string()), false);
    }
    let compact: String = t.split_whitespace().collect();
    match B64.decode(compact.as_bytes()).ok().and_then(|b| String::from_utf8(b).ok()) {
        Some(s) if s.trim_start().starts_with("untrusted comment:") => (Zeroizing::new(s), true),
        _ => (Zeroizing::new(t.to_string()), false),
    }
}

// --- secret keys ------------------------------------------------------------

/// Raw bytes of a secret key box (its second line is the base64 key).
fn box_bytes(text: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let line = text.lines().nth(1).ok_or("Kein minisign-Schlüssel erkannt.")?;
    B64.decode(line.trim()).map(Zeroizing::new).map_err(|_| "Kein minisign-Schlüssel erkannt.".to_string())
}

pub fn secret_to_vault(sk: &SecretKey) -> Result<Zeroizing<String>, String> {
    Ok(Zeroizing::new(sk.to_box(Some("PellKey minisign secret key")).map_err(e)?.into_string()))
}

pub fn secret_from_vault(text: &str) -> Result<SecretKey, String> {
    let b = SecretKeyBox::from_string(text).map_err(e)?;
    decode_plain(b).map_err(|err| format!("minisign-Schlüssel unlesbar: {err}"))
}

/// A box that is unencrypted, or encrypted and already decrypted (minisign keeps the
/// scrypt tag then, so `into_unencrypted_secret_key` refuses it).
fn decode_plain(b: SecretKeyBox) -> Result<SecretKey, String> {
    let sk = SecretKey::from_bytes(&box_bytes(&b.into_string())?).map_err(e)?;
    if sk.is_encrypted() {
        return Err("verschlüsselt".into());
    }
    Ok(sk)
}

/// Reads a minisign or Tauri private key file. Tauri keys without password use an empty one.
pub fn import_secret(text: &str, password: Option<&str>) -> Result<SecretKey, String> {
    let (inner, tauri) = unwrap_tauri(text);
    let b = SecretKeyBox::from_string(&inner).map_err(|_| "Kein minisign-Schlüssel erkannt.".to_string())?;
    drop(b);
    let raw = SecretKey::from_bytes(&box_bytes(&inner)?).map_err(|err| format!("Kein gültiger minisign-Schlüssel: {err}"))?;
    if raw.algorithm() != KeyAlgorithm::Ed25519 {
        return Err("Nur Ed25519-Schlüssel werden unterstützt (wie bei Tauri und minisign 0.12).".into());
    }
    if !raw.is_encrypted() {
        return Ok(raw);
    }
    let attempt = |pw: &str| SecretKey::from_box(SecretKeyBox::from_string(&inner).ok()?, Some(pw.to_string())).ok();
    if let Some(pw) = password {
        return attempt(pw).ok_or_else(|| "Falsches Passwort für diesen Schlüssel.".to_string());
    }
    // `tauri signer generate` without -p encrypts with an empty password.
    if tauri {
        if let Some(sk) = attempt("") {
            return Ok(sk);
        }
    }
    Err(NEEDS_PASSPHRASE.into())
}

// scrypt settings minisign uses for new keys (opslimit 2^20, memlimit 32 MiB => N=2^15, r=8, p=1).
const OPSLIMIT: u64 = 1_048_576;
const MEMLIMIT: u64 = 33_554_432;

/// Secret key encrypted with `password`, as minisign writes it.
fn encrypt(sk: &SecretKey, password: &str) -> Result<SecretKey, String> {
    let mut bytes = Zeroizing::new(sk.to_bytes());
    if bytes.len() != 158 {
        return Err("Unerwartetes Schlüsselformat".into());
    }
    bytes[2..4].copy_from_slice(b"Sc");
    let mut salt = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut salt);
    bytes[6..38].copy_from_slice(&salt);
    bytes[38..46].copy_from_slice(&OPSLIMIT.to_le_bytes());
    bytes[46..54].copy_from_slice(&MEMLIMIT.to_le_bytes());
    let params = scrypt::Params::new(15, 8, 1).map_err(e)?;
    let mut stream = Zeroizing::new([0u8; 104]);
    scrypt::scrypt(password.as_bytes(), &salt, &params, &mut stream[..]).map_err(e)?;
    for (b, s) in bytes[54..158].iter_mut().zip(stream.iter()) {
        *b ^= s;
    }
    SecretKey::from_bytes(&bytes).map_err(e)
}

/// Private key for use outside PellKey: minisign format or Tauri's base64 file.
pub fn export_secret(sk: &SecretKey, password: &str, tauri: bool) -> Result<Zeroizing<String>, String> {
    if password.chars().count() < 8 {
        return Err("Das Passwort braucht mindestens 8 Zeichen.".into());
    }
    let enc = encrypt(sk, password)?;
    let text = Zeroizing::new(
        enc.to_box(Some(if tauri { "rsign encrypted secret key" } else { "minisign encrypted secret key" }))
            .map_err(e)?
            .into_string(),
    );
    Ok(if tauri { Zeroizing::new(B64.encode(text.as_bytes())) } else { text })
}

// --- public keys ------------------------------------------------------------

pub fn public_of(sk: &SecretKey) -> Result<PublicKey, String> {
    PublicKey::from_secret_key(sk).map_err(e)
}

/// minisign public key file (`.pub`) with the given comment.
pub fn public_box(pk: &PublicKey, comment: &str) -> Result<String, String> {
    let s = pk.to_box().map_err(e)?.into_string();
    // Replace the default "minisign public key <ID>" comment.
    let key_line = s.lines().nth(1).unwrap_or_default();
    let comment = comment.replace(['\r', '\n'], " ");
    Ok(format!("untrusted comment: {comment}\n{key_line}\n"))
}

/// Value for `plugins.updater.pubkey` in tauri.conf.json.
pub fn tauri_pubkey(pk: &PublicKey, comment: &str) -> Result<String, String> {
    Ok(B64.encode(public_box(pk, comment)?))
}

/// Reads a public key: `.pub` file, the bare base64 line, or Tauri's pubkey value.
pub fn import_public(text: &str) -> Result<PublicKey, String> {
    let (inner, _) = unwrap_tauri(text);
    let pk = if inner.trim_start().starts_with("untrusted comment:") {
        PublicKeyBox::from_string(&inner).and_then(|b| b.into_public_key())
    } else {
        PublicKey::from_base64(inner.trim())
    }
    .map_err(|_| "Kein minisign-Schlüssel erkannt. Erwartet wird eine .pub-Datei, die Zeile „RW…“ oder der pubkey-Wert aus tauri.conf.json.".to_string())?;
    if pk.algorithm() != KeyAlgorithm::Ed25519 {
        return Err("Nur Ed25519-Schlüssel werden unterstützt.".into());
    }
    Ok(pk)
}

pub fn public_from_vault(text: &str) -> Result<PublicKey, String> {
    PublicKeyBox::from_string(text).and_then(|b| b.into_public_key()).map_err(|err| format!("Öffentlicher Schlüssel unlesbar: {err}"))
}

// --- signatures -------------------------------------------------------------

/// Signs `data`. Returns the signature file text (minisign) or its Tauri form.
pub fn sign(sk: &SecretKey, data: impl Read, trusted_comment: &str, tauri: bool) -> Result<String, String> {
    let pk = public_of(sk)?;
    let tc = trusted_comment.replace(['\r', '\n'], " ");
    let sig = minisign::sign(Some(&pk), sk, data, Some(&tc), None).map_err(|err| format!("Signieren fehlgeschlagen: {err}"))?;
    let text = sig.into_string();
    Ok(if tauri { B64.encode(text) } else { text })
}

pub fn parse_signature(text: &str) -> Result<SignatureBox, String> {
    let (inner, _) = unwrap_tauri(text);
    SignatureBox::from_string(&inner).map_err(|_| "Keine minisign-Signatur erkannt.".to_string())
}

pub fn signature_key_id(sig: &SignatureBox) -> String {
    key_id(sig.keynum())
}

pub fn verify(pk: &PublicKey, sig: &SignatureBox, data: impl Read + Seek) -> Result<(), String> {
    minisign::verify(pk, sig, data, true, false, true).map_err(|_| "Die Signatur passt nicht zur Datei. Die Datei wurde verändert oder mit einem anderen Schlüssel signiert.".to_string())
}

// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn vault_roundtrip_and_ids() {
        let (pk, sk) = generate().unwrap();
        let back = secret_from_vault(&secret_to_vault(&sk).unwrap()).unwrap();
        assert_eq!(public_of(&back).unwrap(), pk);
        assert_eq!(key_id(pk.keynum()).len(), 16);
        let pubfile = public_box(&pk, "PellKey Test").unwrap();
        assert!(pubfile.starts_with("untrusted comment: PellKey Test\nRW"));
        assert_eq!(import_public(&pubfile).unwrap(), pk);
        assert_eq!(import_public(&tauri_pubkey(&pk, "x").unwrap()).unwrap(), pk);
        assert_eq!(import_public(pubfile.lines().nth(1).unwrap()).unwrap(), pk);
    }

    #[test]
    fn encrypted_export_matches_minisign() {
        let (pk, sk) = generate().unwrap();
        for tauri in [false, true] {
            let file = export_secret(&sk, "korrekt-pferd", tauri).unwrap();
            // The crate itself must be able to decrypt what we wrote.
            let inner = if tauri { String::from_utf8(B64.decode(file.as_bytes()).unwrap()).unwrap() } else { file.to_string() };
            let dec = SecretKey::from_box(SecretKeyBox::from_string(&inner).unwrap(), Some("korrekt-pferd".into())).unwrap();
            assert_eq!(public_of(&dec).unwrap(), pk);
            // And our import path too.
            assert!(matches!(import_secret(&file, None), Err(m) if m == NEEDS_PASSPHRASE));
            assert!(import_secret(&file, Some("falsch")).is_err());
            assert_eq!(public_of(&import_secret(&file, Some("korrekt-pferd")).unwrap()).unwrap(), pk);
        }
        assert!(export_secret(&sk, "kurz", false).is_err());
    }

    #[test]
    fn tauri_empty_password_and_crate_generated_keys() {
        // Like `tauri signer generate` without a password.
        let kp = KeyPair::generate_encrypted_keypair(KeyAlgorithm::Ed25519, Some(String::new())).unwrap();
        let tauri_file = B64.encode(kp.sk.to_box(None).unwrap().into_string());
        assert_eq!(public_of(&import_secret(&tauri_file, None).unwrap()).unwrap(), kp.pk);
        // A minisign file with a real password.
        let kp = KeyPair::generate_encrypted_keypair(KeyAlgorithm::Ed25519, Some("geheim123".into())).unwrap();
        let file = kp.sk.to_box(None).unwrap().into_string();
        assert!(import_secret(&file, None).is_err());
        assert_eq!(public_of(&import_secret(&file, Some("geheim123")).unwrap()).unwrap(), kp.pk);
    }

    #[test]
    fn sign_and_verify() {
        let (pk, sk) = generate().unwrap();
        let data = b"PellKey 0.1.0 Installer".to_vec();
        for tauri in [false, true] {
            let sig_text = sign(&sk, Cursor::new(&data), "file:PellKey_0.1.0_x64-setup.exe", tauri).unwrap();
            let sig = parse_signature(&sig_text).unwrap();
            assert_eq!(signature_key_id(&sig), key_id(pk.keynum()));
            assert_eq!(sig.trusted_comment().unwrap(), "file:PellKey_0.1.0_x64-setup.exe");
            verify(&pk, &sig, Cursor::new(&data)).unwrap();
            assert!(verify(&pk, &sig, Cursor::new(b"anders".to_vec())).is_err());
        }
    }
}
