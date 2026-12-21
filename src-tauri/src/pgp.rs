//! OpenPGP with Sequoia: generate, import, export keys; encrypt, decrypt, sign, verify.
//!
//! Certificates live in the vault as armored text. Secret keys are stored without an
//! OpenPGP passphrase (the vault already encrypts them); a passphrase is only asked
//! for when importing a protected key and when exporting a secret key.

use openpgp::armor;
use openpgp::cert::prelude::*;
use openpgp::crypto::{Password, SessionKey};
use openpgp::packet::{Packet, PKESK, SKESK};
use openpgp::parse::stream::*;
use openpgp::parse::Parse;
use openpgp::policy::StandardPolicy;
use openpgp::serialize::stream::*;
use openpgp::serialize::SerializeInto;
use openpgp::types::{KeyFlags, RevocationStatus, SymmetricAlgorithm};
use openpgp::{Cert, KeyHandle};
use sequoia_openpgp as openpgp;
use serde::Serialize;
use std::io::{self, Read, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static POLICY: StandardPolicy = StandardPolicy::new();


fn e(x: impl std::fmt::Display) -> String { x.to_string() }

fn secs(t: SystemTime) -> u64 { t.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) }

fn enc_flags() -> KeyFlags { KeyFlags::empty().set_transport_encryption().set_storage_encryption() }

/// "Name <mail>" of the primary user ID, or the fingerprint when there is none.
pub fn display_name(cert: &Cert) -> String {
    cert.with_policy(&POLICY, None)
        .ok()
        .and_then(|vc| vc.primary_userid().ok().map(|u| String::from_utf8_lossy(u.userid().value()).into_owned()))
        .or_else(|| cert.userids().next().map(|u| String::from_utf8_lossy(u.userid().value()).into_owned()))
        .unwrap_or_else(|| cert.fingerprint().to_hex())
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// New key with signing and encryption subkeys. Returns the key and its revocation certificate.
pub fn generate(name: &str, email: &str, suite: &str, years: u32) -> Result<(Cert, String), String> {
    let (name, email) = (name.trim(), email.trim());
    if name.is_empty() && email.is_empty() {
        return Err("Name oder E-Mail-Adresse angeben.".into());
    }
    if !email.is_empty() && !email.contains('@') {
        return Err("Die E-Mail-Adresse sieht nicht gültig aus.".into());
    }
    let uid = match (name.is_empty(), email.is_empty()) {
        (false, false) => format!("{name} <{email}>"),
        (true, _) => format!("<{email}>"),
        (_, true) => name.to_string(),
    };
    let cs = match suite {
        "rsa4096" => CipherSuite::RSA4k,
        "rsa3072" => CipherSuite::RSA3k,
        _ => CipherSuite::Cv25519,
    };
    let validity = (years > 0).then(|| Duration::from_secs(years as u64 * 365 * 24 * 3600));
    let (cert, rev) = CertBuilder::general_purpose([uid])
        .set_cipher_suite(cs)
        .set_validity_period(validity)
        .generate()
        .map_err(e)?;
    let revocation = revocation_cert(&cert, rev)?;
    Ok((cert, revocation))
}

/// A revocation certificate as GnuPG and others import it: the public key plus the revocation.
fn revocation_cert(cert: &Cert, rev: openpgp::packet::Signature) -> Result<String, String> {
    let (revoked, _) = cert.clone().strip_secret_key_material().insert_packets([Packet::from(rev)]).map_err(e)?;
    armored_public(&revoked)
}

pub fn armored_public(cert: &Cert) -> Result<String, String> {
    String::from_utf8(cert.armored().to_vec().map_err(e)?).map_err(e)
}

/// Full key for the vault (secret parts unprotected; the vault encrypts them).
pub fn armored_tsk(cert: &Cert) -> Result<String, String> {
    String::from_utf8(cert.as_tsk().armored().to_vec().map_err(e)?).map_err(e)
}

pub fn parse_one(text: &str) -> Result<Cert, String> {
    Cert::from_bytes(text.as_bytes()).map_err(|err| format!("Schlüssel unlesbar: {err}"))
}

/// All certificates in a file or pasted text (a keyring can hold several).
pub fn parse_many(data: &[u8]) -> Result<Vec<Cert>, String> {
    let certs: Vec<Cert> = CertParser::from_bytes(data)
        .map_err(|err| format!("Keine OpenPGP-Schlüssel erkannt: {err}"))?
        .collect::<openpgp::Result<_>>()
        .map_err(|err| format!("Schlüssel unlesbar: {err}"))?;
    if certs.is_empty() {
        return Err("Keine OpenPGP-Schlüssel erkannt.".into());
    }
    Ok(certs)
}

pub fn needs_passphrase(cert: &Cert) -> bool {
    cert.keys().secret().any(|ka| !ka.key().has_unencrypted_secret())
}

/// Removes the OpenPGP passphrase from every protected secret key.
pub fn unlock_secrets(cert: Cert, passphrase: &str) -> Result<Cert, String> {
    let pw = Password::from(passphrase);
    let mut packets: Vec<Packet> = Vec::new();
    for ka in cert.keys().secret() {
        if ka.key().has_unencrypted_secret() { continue; }
        let k = ka.key().clone().decrypt_secret(&pw).map_err(|_| "Falsche Passphrase für diesen Schlüssel.")?;
        packets.push(if ka.primary() { k.role_into_primary().into() } else { k.role_into_subordinate().into() });
    }
    Ok(cert.insert_packets(packets).map_err(e)?.0)
}

/// Armored secret key protected with a passphrase, for use outside PellKey.
pub fn export_secret(cert: &Cert, passphrase: &str) -> Result<String, String> {
    if passphrase.chars().count() < 8 {
        return Err("Die Passphrase für den Export braucht mindestens 8 Zeichen.".into());
    }
    let pw = Password::from(passphrase);
    let mut packets: Vec<Packet> = Vec::new();
    for ka in cert.keys().secret() {
        let k = ka.key().clone().encrypt_secret(&pw).map_err(e)?;
        packets.push(if ka.primary() { k.role_into_primary().into() } else { k.role_into_subordinate().into() });
    }
    if packets.is_empty() {
        return Err("Zu diesem Schlüssel liegt kein geheimer Teil im Tresor.".into());
    }
    armored_tsk(&cert.clone().insert_packets(packets).map_err(e)?.0)
}

/// Sets a new expiry (years from now, 0 = never) for the key and its subkeys. The key itself and
/// its fingerprint stay the same; others need the new public key to see the change.
pub fn set_validity(cert: &Cert, years: u32) -> Result<Cert, String> {
    let until = (years > 0).then(|| SystemTime::now() + Duration::from_secs(years as u64 * 365 * 24 * 3600));
    let vc = cert.with_policy(&POLICY, None).map_err(e)?;
    if matches!(vc.revocation_status(), RevocationStatus::Revoked(_)) {
        return Err("Der Schlüssel ist widerrufen und lässt sich nicht verlängern.".into());
    }
    let missing = |_| "Zum Verlängern wird der geheime Schlüssel gebraucht.".to_string();
    let mut primary = vc.primary_key().key().clone().parts_into_secret().map_err(missing)?.into_keypair().map_err(e)?;
    let mut packets: Vec<Packet> = vc.primary_key().set_expiration_time(&mut primary, until).map_err(e)?.into_iter().map(Packet::from).collect();
    let subkeys: Vec<_> = vc.keys().subkeys().filter(|k| !matches!(k.revocation_status(), RevocationStatus::Revoked(_))).collect();
    for k in &subkeys {
        // Without its own date a subkey follows the primary key.
        if k.key_expiration_time().is_none() { continue; }
        // An old subkey that was replaced on purpose stays expired.
        let replaced = k.alive().is_err() && subkeys.iter().any(|o| o.alive().is_ok() && o.key_flags() == k.key_flags());
        if replaced { continue; }
        // A signing subkey has to confirm that it belongs to the primary key.
        let mut own = if k.for_signing() { Some(k.key().clone().parts_into_secret().map_err(missing)?.into_keypair().map_err(e)?) } else { None };
        let sigs = k.set_expiration_time(&mut primary, own.as_mut().map(|s| s as &mut dyn openpgp::crypto::Signer), until).map_err(e)?;
        packets.extend(sigs.into_iter().map(Packet::from));
    }
    drop(subkeys);
    Ok(cert.clone().insert_packets(packets).map_err(e)?.0)
}

/// Adds what `new` knows (secret parts, new signatures, user IDs) to `old`.
pub fn merge(old: Cert, new: Cert) -> Result<Cert, String> {
    if old.fingerprint() != new.fingerprint() {
        return Err("Unterschiedliche Schlüssel".into());
    }
    old.merge_public_and_secret(new).map_err(e)
}

// ---------------------------------------------------------------------------
// Info for the UI
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct SubkeyInfo {
    pub fingerprint: String,
    pub algo: String,
    pub usage: Vec<&'static str>,
    pub created: u64,
    pub expires: Option<u64>,
    pub secret: bool,
}

#[derive(Serialize)]
pub struct CertInfo {
    pub fingerprint: String,
    pub keyid: String,
    pub name: String,
    pub userids: Vec<String>,
    pub algo: String,
    pub created: u64,
    pub expires: Option<u64>,
    /// "ok", "expired", "revoked" or "invalid"
    pub status: &'static str,
    pub secret: bool,
    pub subkeys: Vec<SubkeyInfo>,
}

fn algo_of<P: openpgp::packet::key::KeyParts, R: openpgp::packet::key::KeyRole>(k: &openpgp::packet::Key<P, R>) -> String {
    match k.mpis().bits() {
        Some(b) if matches!(k.pk_algo(), openpgp::types::PublicKeyAlgorithm::RSAEncryptSign) => format!("RSA {b}"),
        _ => k.pk_algo().to_string(),
    }
}

fn usage(flags: Option<KeyFlags>) -> Vec<&'static str> {
    let Some(f) = flags else { return vec![] };
    let mut u = vec![];
    if f.for_certification() { u.push("zertifizieren"); }
    if f.for_signing() { u.push("signieren"); }
    if f.for_transport_encryption() || f.for_storage_encryption() { u.push("verschlüsseln"); }
    if f.for_authentication() { u.push("authentifizieren"); }
    u
}

pub fn info(cert: &Cert) -> CertInfo {
    let fp = cert.fingerprint();
    let vc = cert.with_policy(&POLICY, None);
    let (status, expires) = match &vc {
        Err(_) => ("invalid", None),
        Ok(vc) => {
            let exp = vc.primary_key().key_expiration_time().map(secs);
            let st = if matches!(vc.revocation_status(), RevocationStatus::Revoked(_)) {
                "revoked"
            } else if vc.alive().is_err() {
                "expired"
            } else {
                "ok"
            };
            (st, exp)
        }
    };
    let subkeys = cert
        .keys()
        .subkeys()
        .map(|ka| {
            let valid = ka.clone().with_policy(&POLICY, None).ok();
            SubkeyInfo {
                fingerprint: ka.key().fingerprint().to_spaced_hex(),
                algo: algo_of(ka.key()),
                usage: usage(valid.as_ref().and_then(|v| v.key_flags())),
                created: secs(ka.key().creation_time()),
                expires: valid.and_then(|v| v.key_expiration_time()).map(secs),
                secret: ka.key().has_secret(),
            }
        })
        .collect();
    CertInfo {
        fingerprint: fp.to_spaced_hex(),
        keyid: openpgp::KeyID::from(&fp).to_hex(),
        name: display_name(cert),
        userids: cert.userids().map(|u| String::from_utf8_lossy(u.userid().value()).into_owned()).collect(),
        algo: algo_of(cert.primary_key().key()),
        created: secs(cert.primary_key().key().creation_time()),
        expires,
        status,
        secret: cert.is_tsk(),
        subkeys,
    }
}

// ---------------------------------------------------------------------------
// Messages and files
// ---------------------------------------------------------------------------

/// Encrypts to all recipients. Every recipient must have a usable encryption key.
pub fn encrypt<R: Read, W: Write + Send + Sync>(mut input: R, output: W, recipients: &[Cert], armor: bool) -> Result<(), String> {
    if recipients.is_empty() {
        return Err("Mindestens einen Empfänger auswählen.".into());
    }
    let keys = encryption_keys(recipients)?;
    let mut m = Message::new(output);
    if armor {
        m = Armorer::new(m).build().map_err(e)?;
    }
    let m = Encryptor::for_recipients(m, keys).build().map_err(e)?;
    let mut w = LiteralWriter::new(m).build().map_err(e)?;
    io::copy(&mut input, &mut w).map_err(e)?;
    w.finalize().map_err(e)
}

fn encryption_keys(recipients: &[Cert]) -> Result<Vec<openpgp::cert::amalgamation::key::ValidErasedKeyAmalgamation<'_, openpgp::packet::key::PublicParts>>, String> {
    let mut keys = Vec::new();
    for c in recipients {
        let found: Vec<_> = c
            .keys()
            .with_policy(&POLICY, None)
            .supported()
            .alive()
            .revoked(false)
            .key_flags(enc_flags())
            .collect();
        if found.is_empty() {
            return Err(format!("{} hat keinen gültigen Verschlüsselungsschlüssel (abgelaufen oder widerrufen?).", display_name(c)));
        }
        keys.extend(found);
    }
    Ok(keys)
}

// --- text (e-mail bodies) ---------------------------------------------------

/// Encrypts text to an ASCII-armored message, optionally signed inside the encryption.
pub fn encrypt_text(text: &str, recipients: &[Cert], signer: Option<&Cert>) -> Result<String, String> {
    if recipients.is_empty() {
        return Err("Mindestens einen Empfänger auswählen.".into());
    }
    let keys = encryption_keys(recipients)?;
    let mut out = Vec::new();
    {
        let m = Armorer::new(Message::new(&mut out)).build().map_err(e)?;
        let mut m = Encryptor::for_recipients(m, keys).build().map_err(e)?;
        if let Some(s) = signer {
            m = Signer::new(m, signing_keypair(s)?).map_err(e)?.build().map_err(e)?;
        }
        let mut w = LiteralWriter::new(m).build().map_err(e)?;
        w.write_all(text.as_bytes()).map_err(e)?;
        w.finalize().map_err(e)?;
    }
    String::from_utf8(out).map_err(e)
}

/// Cleartext signature ("-----BEGIN PGP SIGNED MESSAGE-----"), readable without OpenPGP.
pub fn sign_text(text: &str, signer: &Cert) -> Result<String, String> {
    let mut out = Vec::new();
    {
        let mut s = Signer::new(Message::new(&mut out), signing_keypair(signer)?).map_err(e)?.cleartext().build().map_err(e)?;
        s.write_all(text.as_bytes()).map_err(e)?;
        s.finalize().map_err(e)?;
    }
    String::from_utf8(out).map_err(e)
}

#[derive(Serialize, Debug)]
pub struct TextResult {
    pub text: String,
    pub encrypted: bool,
    pub recipient: Option<String>,
    pub signatures: Vec<SigResult>,
}

/// The first OpenPGP block in `input`, so a whole pasted e-mail (with greeting, quote
/// markers "> " or a signature) works too.
fn armored_block(input: &str) -> Option<String> {
    let lines: Vec<&str> = input.lines().map(|l| l.trim_start_matches(|c| c == '>' || c == ' ').trim_end()).collect();
    let start = lines.iter().position(|l| l.starts_with("-----BEGIN PGP MESSAGE-----") || l.starts_with("-----BEGIN PGP SIGNED MESSAGE-----"))?;
    let end_marker = if lines[start].contains("SIGNED") { "-----END PGP SIGNATURE-----" } else { "-----END PGP MESSAGE-----" };
    let end = start + lines[start..].iter().position(|l| l.starts_with(end_marker))?;
    Some(lines[start..=end].join("\n") + "\n")
}

/// Decrypts an encrypted message or checks a cleartext-signed one.
pub fn read_text(input: &str, certs: &[Cert]) -> Result<TextResult, String> {
    let block = armored_block(input).ok_or("Kein OpenPGP-Text gefunden. Erwartet wird ein Block, der mit „-----BEGIN PGP MESSAGE-----“ oder „-----BEGIN PGP SIGNED MESSAGE-----“ beginnt.")?;
    let mut out = Vec::new();
    if block.starts_with("-----BEGIN PGP SIGNED MESSAGE-----") {
        let h = Helper { certs, sigs: vec![], recipient: None };
        let mut v = VerifierBuilder::from_bytes(block.as_bytes())
            .map_err(|err| format!("Signierter Text unlesbar: {err}"))?
            .with_policy(&POLICY, None, h)
            .map_err(e)?;
        io::copy(&mut v, &mut out).map_err(e)?;
        let h = v.into_helper();
        return Ok(TextResult { text: String::from_utf8_lossy(&out).into_owned(), encrypted: false, recipient: None, signatures: h.sigs });
    }
    let r = decrypt(block.as_bytes(), &mut out, certs)?;
    Ok(TextResult { text: String::from_utf8_lossy(&out).into_owned(), encrypted: true, recipient: r.recipient, signatures: r.signatures })
}

/// Detached signature with the first usable signing key of `signer`.
fn signing_keypair(signer: &Cert) -> Result<openpgp::crypto::KeyPair, String> {
    let ka = signer
        .keys()
        .with_policy(&POLICY, None)
        .supported()
        .alive()
        .revoked(false)
        .for_signing()
        .secret()
        .next()
        .ok_or_else(|| format!("{} hat keinen gültigen geheimen Signaturschlüssel.", display_name(signer)))?;
    ka.key().clone().into_keypair().map_err(e)
}

pub fn sign_detached<R: Read, W: Write + Send + Sync>(mut input: R, output: W, signer: &Cert, armor: bool) -> Result<(), String> {
    let kp = signing_keypair(signer)?;
    let mut m = Message::new(output);
    if armor {
        m = Armorer::new(m).kind(armor::Kind::Signature).build().map_err(e)?;
    }
    let mut s = Signer::new(m, kp).map_err(e)?.detached().build().map_err(e)?;
    io::copy(&mut input, &mut s).map_err(e)?;
    s.finalize().map_err(e)
}

#[derive(Serialize, Debug, Clone)]
pub struct SigResult {
    pub good: bool,
    /// Signer name and fingerprint, when the key is known.
    pub signer: Option<String>,
    pub fingerprint: Option<String>,
    pub created: Option<u64>,
    pub problem: Option<String>,
}

#[derive(Serialize, Debug)]
pub struct DecryptResult {
    /// Who the message was decrypted for (name of the vault key).
    pub recipient: Option<String>,
    pub signatures: Vec<SigResult>,
}

struct Helper<'a> {
    certs: &'a [Cert],
    sigs: Vec<SigResult>,
    recipient: Option<String>,
}

impl VerificationHelper for Helper<'_> {
    fn get_certs(&mut self, _ids: &[KeyHandle]) -> openpgp::Result<Vec<Cert>> {
        Ok(self.certs.to_vec())
    }

    // Collects every result instead of failing: the UI shows good and bad signatures.
    fn check(&mut self, structure: MessageStructure) -> openpgp::Result<()> {
        for layer in structure.into_iter() {
            if let MessageLayer::SignatureGroup { results } = layer {
                for r in results {
                    self.sigs.push(match r {
                        Ok(GoodChecksum { sig, ka, .. }) => SigResult {
                            good: true,
                            signer: Some(display_name(ka.cert())),
                            fingerprint: Some(ka.cert().fingerprint().to_spaced_hex()),
                            created: sig.signature_creation_time().map(secs),
                            problem: None,
                        },
                        Err(err) => {
                            let (problem, issuer) = match &err {
                                VerificationError::MissingKey { sig } => (
                                    "Signiert mit einem Schlüssel, der nicht im Tresor liegt".to_string(),
                                    sig.get_issuers().first().map(|h| h.to_spaced_hex()),
                                ),
                                other => (other.to_string(), None),
                            };
                            SigResult { good: false, signer: None, fingerprint: issuer, created: None, problem: Some(problem) }
                        }
                    });
                }
            }
        }
        Ok(())
    }
}

impl DecryptionHelper for Helper<'_> {
    fn decrypt(
        &mut self,
        pkesks: &[PKESK],
        _skesks: &[SKESK],
        sym_algo: Option<SymmetricAlgorithm>,
        decrypt: &mut dyn FnMut(Option<SymmetricAlgorithm>, &SessionKey) -> bool,
    ) -> openpgp::Result<Option<Cert>> {
        for pkesk in pkesks {
            for cert in self.certs {
                // No policy filter: expired keys must still open old messages.
                for ka in cert.keys().secret() {
                    if let Some(r) = pkesk.recipient() {
                        if !r.aliases(ka.key().key_handle()) { continue; }
                    }
                    if !ka.key().has_unencrypted_secret() { continue; }
                    let mut kp = ka.key().clone().into_keypair()?;
                    if let Some((algo, sk)) = pkesk.decrypt(&mut kp, sym_algo) {
                        if decrypt(algo, &sk) {
                            self.recipient = Some(display_name(cert));
                            return Ok(Some(cert.clone()));
                        }
                    }
                }
            }
        }
        Err(anyhow::anyhow!("Kein passender geheimer Schlüssel im Tresor."))
    }
}

/// Decrypts with any secret key in `certs` and checks signatures inside the message.
pub fn decrypt<R: Read + Send + Sync, W: Write>(input: R, mut output: W, certs: &[Cert]) -> Result<DecryptResult, String> {
    let h = Helper { certs, sigs: vec![], recipient: None };
    let mut d = DecryptorBuilder::from_reader(input)
        .map_err(|err| format!("Keine verschlüsselte OpenPGP-Datei: {err}"))?
        .with_policy(&POLICY, None, h)
        .map_err(e)?;
    io::copy(&mut d, &mut output).map_err(e)?;
    let h = d.into_helper();
    Ok(DecryptResult { recipient: h.recipient, signatures: h.sigs })
}

/// Checks a detached signature against the keys in `certs`.
pub fn verify_detached<R: Read + Send + Sync>(input: R, signature: &[u8], certs: &[Cert]) -> Result<Vec<SigResult>, String> {
    let h = Helper { certs, sigs: vec![], recipient: None };
    let mut v = DetachedVerifierBuilder::from_bytes(signature)
        .map_err(|err| format!("Keine OpenPGP-Signatur: {err}"))?
        .with_policy(&POLICY, None, h)
        .map_err(e)?;
    v.verify_reader(input).map_err(e)?;
    Ok(v.into_helper().sigs)
}

// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn key(name: &str) -> Cert {
        generate(name, &format!("{}@example.org", name.to_lowercase()), "cv25519", 2).unwrap().0
    }

    #[test]
    fn generate_and_info() {
        let (c, rev) = generate("Alice", "alice@example.org", "cv25519", 3).unwrap();
        let i = info(&c);
        assert_eq!(i.name, "Alice <alice@example.org>");
        assert_eq!(i.status, "ok");
        assert!(i.secret && i.expires.is_some());
        assert_eq!(i.subkeys.len(), 2);
        // Revocation certificate revokes the key when merged.
        let r = merge(c.clone(), parse_one(&rev).unwrap()).unwrap();
        assert_eq!(info(&r).status, "revoked");
        // No expiry when years = 0.
        assert!(info(&generate("Bob", "", "cv25519", 0).unwrap().0).expires.is_none());
        assert!(generate("", "", "cv25519", 1).is_err());
    }

    #[test]
    fn roundtrip_armor_and_passphrase() {
        let c = key("Alice");
        let back = parse_one(&armored_tsk(&c).unwrap()).unwrap();
        assert!(back.is_tsk() && !needs_passphrase(&back));
        let public = parse_one(&armored_public(&c).unwrap()).unwrap();
        assert!(!public.is_tsk());

        let protected = parse_one(&export_secret(&c, "geheim123").unwrap()).unwrap();
        assert!(needs_passphrase(&protected));
        assert!(unlock_secrets(protected.clone(), "falsch").is_err());
        let open = unlock_secrets(protected, "geheim123").unwrap();
        assert!(!needs_passphrase(&open));

        let two = format!("{}\n{}", armored_public(&c).unwrap(), armored_public(&key("Bob")).unwrap());
        assert_eq!(parse_many(two.as_bytes()).unwrap().len(), 2);
    }

    #[test]
    fn encrypt_decrypt() {
        let (a, b, x) = (key("Alice"), key("Bob"), key("Mallory"));
        for armor in [false, true] {
            let mut ct = Vec::new();
            encrypt(&b"Hallo Welt"[..], &mut ct, &[a.clone().strip_secret_key_material(), b.clone()], armor).unwrap();
            assert_eq!(ct.starts_with(b"-----BEGIN"), armor);
            let mut pt = Vec::new();
            let r = decrypt(&ct[..], &mut pt, &[b.clone()]).unwrap();
            assert_eq!(pt, b"Hallo Welt");
            assert_eq!(r.recipient.as_deref(), Some("Bob <bob@example.org>"));
            assert!(decrypt(&ct[..], &mut Vec::new(), &[x.clone()]).is_err());
        }
    }

    #[test]
    fn text_roundtrip() {
        let (alice, _) = generate("Alice", "alice@example.org", "cv25519", 1).unwrap();
        let (bob, _) = generate("Bob", "bob@example.org", "cv25519", 1).unwrap();
        let msg = "Hallo Bob,\nUmlaute: äöü ß\n\nGruß";
        let enc = encrypt_text(msg, &[bob.clone()], Some(&alice)).unwrap();
        assert!(enc.starts_with("-----BEGIN PGP MESSAGE-----"));
        // As pasted from a webmail reply: quoted and surrounded by other text.
        let pasted = format!("Am Montag schrieb Alice:\n{}\n-- \nSignatur", enc.lines().map(|l| format!("> {l}")).collect::<Vec<_>>().join("\n"));
        let r = read_text(&pasted, &[bob.clone(), alice.clone().strip_secret_key_material()]).unwrap();
        assert!(r.encrypted);
        assert_eq!(r.text, msg);
        assert!(r.signatures.iter().any(|s| s.good), "{:?}", r.signatures);
        assert!(read_text(&enc, &[alice.clone().strip_secret_key_material()]).is_err());

        let signed = sign_text(msg, &alice).unwrap();
        assert!(signed.starts_with("-----BEGIN PGP SIGNED MESSAGE-----"));
        let r = read_text(&signed, &[alice.clone().strip_secret_key_material()]).unwrap();
        assert!(!r.encrypted);
        assert!(r.signatures.iter().any(|s| s.good));
        assert_eq!(r.text.trim_end(), msg);
        let tampered = signed.replace("Gruß", "Grüße");
        assert!(!read_text(&tampered, &[alice.clone().strip_secret_key_material()]).unwrap().signatures.iter().any(|s| s.good));
    }

    #[test]
    fn sign_verify() {
        let (a, b) = (key("Alice"), key("Bob"));
        let mut sig = Vec::new();
        sign_detached(&b"Inhalt"[..], &mut sig, &a, true).unwrap();
        let r = verify_detached(&b"Inhalt"[..], &sig, &[a.clone(), b.clone()]).unwrap();
        assert!(r.len() == 1 && r[0].good, "{r:?}");
        let r = verify_detached(&b"Inhalt!"[..], &sig, &[a.clone()]).unwrap();
        assert!(!r[0].good);
        let r = verify_detached(&b"Inhalt"[..], &sig, &[b.clone()]).unwrap();
        assert!(!r[0].good && r[0].problem.is_some());
        assert!(sign_detached(&b"x"[..], &mut Vec::new(), &a.strip_secret_key_material(), false).is_err());
    }

    #[test]
    fn validity_can_be_extended() {
        for (past, first) in [(400u64, 365u64), (10, 365)] { // expired, and still valid
            let day = 24 * 3600;
            let created = SystemTime::now() - Duration::from_secs(past * day);
            let (cert, _) = CertBuilder::general_purpose(["Anna <anna@example.org>"])
                .set_creation_time(created).set_validity_period(Duration::from_secs(first * day)).generate().unwrap();
            assert_eq!(info(&cert).status, if past > first { "expired" } else { "ok" });
            for years in [5, 0, 1] {
                let new = set_validity(&cert, years).unwrap();
                // As stored: merged into the old entry.
                let new = merge(cert.clone(), new).unwrap();
                let i = info(&parse_one(&armored_tsk(&new).unwrap()).unwrap());
                assert_eq!(i.status, "ok");
                assert_eq!(new.fingerprint(), cert.fingerprint());
                match i.expires {
                    None => assert_eq!(years, 0),
                    Some(t) => assert!(t.abs_diff(secs(SystemTime::now()) + years as u64 * 365 * day) < 120),
                }
                let public = parse_one(&armored_public(&new).unwrap()).unwrap();
                let msg = encrypt_text("Hallo", &[public.clone()], Some(&new)).unwrap();
                let r = read_text(&msg, &[new]).unwrap();
                assert!(r.text == "Hallo" && r.signatures[0].good);
                assert!(set_validity(&public, 1).is_err(), "needs the secret key");
            }
        }
    }
}
