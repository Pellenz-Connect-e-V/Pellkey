//! SSH keys and certificates with the RustCrypto `ssh-key` crate.
//!
//! Private keys are kept in the vault in OpenSSH format without a passphrase (the vault
//! encrypts them). Any key can act as a certificate authority and sign user or host
//! certificates for other public keys.

use serde::Serialize;
use ssh_key::certificate::{Builder, CertType};
use ssh_key::getrandom::SysRng;
use ssh_key::private::{KeypairData, RsaKeypair};
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, LineEnding, PrivateKey, PublicKey};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

fn e(x: impl std::fmt::Display) -> String { x.to_string() }

fn now() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) }

pub fn generate(algo: &str, comment: &str) -> Result<PrivateKey, String> {
    let mut rng = UnwrapErr(SysRng);
    let mut key = match algo {
        "rsa4096" | "rsa3072" => {
            let bits = if algo == "rsa4096" { 4096 } else { 3072 };
            PrivateKey::from(RsaKeypair::random(&mut rng, bits).map_err(e)?)
        }
        "ecdsa" => PrivateKey::random(&mut rng, Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 }).map_err(e)?,
        _ => PrivateKey::random(&mut rng, Algorithm::Ed25519).map_err(e)?,
    };
    key.set_comment(comment.trim());
    Ok(key)
}

/// OpenSSH private key text as stored in the vault (never passphrase-protected here).
pub fn to_vault(key: &PrivateKey) -> Result<Zeroizing<String>, String> {
    if key.is_encrypted() {
        return Err("Der Schlüssel ist noch verschlüsselt.".into());
    }
    key.to_openssh(LineEnding::LF).map_err(e)
}

pub fn from_vault(text: &str) -> Result<PrivateKey, String> {
    PrivateKey::from_openssh(text).map_err(|err| format!("SSH-Schlüssel unlesbar: {err}"))
}

/// Error text that makes the UI ask for the key's passphrase.
pub const NEEDS_PASSPHRASE: &str = "NEEDS_PASSPHRASE:SSH-Schlüssel";

/// Reads an OpenSSH or PuTTY (.ppk) private key, removing its passphrase.
pub fn import(text: &str, passphrase: Option<&str>) -> Result<PrivateKey, String> {
    let t = text.trim();
    if t.starts_with("PuTTY-User-Key-File") {
        return PrivateKey::from_ppk(t, passphrase.map(String::from)).map_err(|err| {
            if passphrase.is_none() { NEEDS_PASSPHRASE.to_string() } else { format!("PuTTY-Schlüssel unlesbar oder falsche Passphrase: {err}") }
        });
    }
    if t.starts_with("ssh-") || t.starts_with("ecdsa-") {
        return Err("Das ist ein öffentlicher Schlüssel. Importiert werden private Schlüssel (id_ed25519, id_rsa, .ppk).".into());
    }
    let key = PrivateKey::from_openssh(t).map_err(|err| format!("Kein privater SSH-Schlüssel erkannt: {err}"))?;
    if !key.is_encrypted() {
        return Ok(key);
    }
    match passphrase {
        None => Err(NEEDS_PASSPHRASE.into()),
        Some(p) => key.decrypt(p).map_err(|_| "Falsche Passphrase für diesen Schlüssel.".into()),
    }
}

/// Private key for use outside PellKey, optionally protected with a passphrase.
pub fn export_private(key: &PrivateKey, passphrase: Option<&str>) -> Result<Zeroizing<String>, String> {
    match passphrase.filter(|p| !p.is_empty()) {
        None => to_vault(key),
        Some(p) => {
            if p.chars().count() < 8 {
                return Err("Die Passphrase braucht mindestens 8 Zeichen.".into());
            }
            key.encrypt(&mut SysRng, p).map_err(e)?.to_openssh(LineEnding::LF).map_err(e)
        }
    }
}

pub fn public_line(key: &PrivateKey) -> Result<String, String> {
    key.public_key().to_openssh().map_err(e)
}

#[derive(Serialize)]
pub struct KeyInfo {
    pub algo: String,
    pub fingerprint: String,
    pub comment: String,
    pub public: String,
}

pub fn info(key: &PrivateKey) -> Result<KeyInfo, String> {
    let algo = match key.key_data() {
        KeypairData::Rsa(k) => format!("RSA {}", k.public().key_size()),
        KeypairData::Ed25519(_) => "Ed25519".into(),
        KeypairData::Ecdsa(k) => format!("ECDSA {}", k.curve()),
        _ => key.algorithm().to_string(),
    };
    Ok(KeyInfo {
        algo,
        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        comment: key.comment().to_string(),
        public: public_line(key)?,
    })
}

/// What a certificate should allow.
pub struct CertRequest<'a> {
    pub public_key: &'a str,
    pub host: bool,
    pub key_id: &'a str,
    pub principals: &'a [String],
    pub valid_days: u32,
}

/// Signs `req.public_key` with the CA key. Returns the certificate line (`*-cert.pub`).
pub fn sign_certificate(ca: &PrivateKey, req: &CertRequest) -> Result<String, String> {
    let subject = PublicKey::from_openssh(req.public_key.trim())
        .map_err(|err| format!("Öffentlicher Schlüssel unlesbar (erwartet eine Zeile wie „ssh-ed25519 AAAA…“): {err}"))?;
    if req.key_id.trim().is_empty() {
        return Err("Eine Kennung (Key-ID) angeben, z. B. den Namen der Person oder des Servers.".into());
    }
    if req.principals.is_empty() {
        return Err(if req.host { "Mindestens einen Hostnamen angeben." } else { "Mindestens einen Benutzernamen angeben." }.into());
    }
    if req.valid_days == 0 || req.valid_days > 3650 {
        return Err("Gültigkeit muss zwischen 1 und 3650 Tagen liegen.".into());
    }
    // Five minutes back for clock skew between machines.
    let from = now().saturating_sub(300);
    let until = now() + req.valid_days as u64 * 86_400;
    let mut b = Builder::new_with_random_nonce(&mut UnwrapErr(SysRng), subject.key_data().clone(), from, until).map_err(e)?;
    b.serial(rand::RngCore::next_u64(&mut rand::rngs::OsRng)).map_err(e)?;
    b.cert_type(if req.host { CertType::Host } else { CertType::User }).map_err(e)?;
    b.key_id(req.key_id.trim()).map_err(e)?;
    for p in req.principals {
        b.valid_principal(p.trim()).map_err(e)?;
    }
    if !req.host {
        // What `ssh-keygen -s` grants user certificates by default.
        for ext in ["permit-X11-forwarding", "permit-agent-forwarding", "permit-port-forwarding", "permit-pty", "permit-user-rc"] {
            b.extension(ext, "").map_err(e)?;
        }
    }
    b.comment(subject.comment().to_string()).map_err(e)?;
    let cert = b.sign(ca).map_err(|err| format!("Signieren fehlgeschlagen: {err}"))?;
    cert.to_openssh().map_err(e)
}

// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_roundtrip_and_info() {
        for algo in ["ed25519", "ecdsa"] {
            let k = generate(algo, "jonas@laptop").unwrap();
            let back = from_vault(&to_vault(&k).unwrap()).unwrap();
            assert_eq!(back.fingerprint(HashAlg::Sha256), k.fingerprint(HashAlg::Sha256));
            let i = info(&k).unwrap();
            assert!(i.fingerprint.starts_with("SHA256:"));
            assert!(i.public.ends_with("jonas@laptop"), "{}", i.public);
        }
    }

    #[test]
    fn passphrase_import_export() {
        let k = generate("ed25519", "x").unwrap();
        let protected = export_private(&k, Some("geheim123")).unwrap();
        assert!(matches!(import(&protected, None), Err(m) if m == NEEDS_PASSPHRASE));
        assert!(import(&protected, Some("falsch")).is_err());
        let open = import(&protected, Some("geheim123")).unwrap();
        assert_eq!(open.fingerprint(HashAlg::Sha256), k.fingerprint(HashAlg::Sha256));
        assert!(export_private(&k, Some("kurz")).is_err());
        assert!(import(&public_line(&k).unwrap(), None).is_err());
    }

    #[test]
    fn certificate() {
        let ca = generate("ed25519", "PellKey CA").unwrap();
        let user = generate("ed25519", "mara@pc").unwrap();
        let req = CertRequest { public_key: &public_line(&user).unwrap(), host: false, key_id: "mara", principals: &["mara".into(), "deploy".into()], valid_days: 30 };
        let line = sign_certificate(&ca, &req).unwrap();
        assert!(line.starts_with("ssh-ed25519-cert-v01@openssh.com "), "{line}");
        let cert = ssh_key::Certificate::from_openssh(&line).unwrap();
        assert_eq!(cert.key_id(), "mara");
        assert_eq!(cert.valid_principals(), &["mara".to_string(), "deploy".to_string()]);
        assert!(cert.validate(&[ca.fingerprint(HashAlg::Sha256)]).is_ok());
        let bad = CertRequest { principals: &[], ..req };
        assert!(sign_certificate(&ca, &bad).is_err());
    }
}
