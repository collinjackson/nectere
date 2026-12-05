//! Passkeys (WebAuthn Level 2), verified with `ring`.
//!
//! Supported credentials: ES256 (P-256) and EdDSA (Ed25519), which current passkey providers use.
//! Attestation is not checked (the "none" policy): for a self-hosted server it would add vendor trust
//! lists without protecting anything we need. Both ceremonies check the challenge, the origin, the
//! relying party's hash and the user-present and user-verified flags; sign-in also checks the
//! signature and refuses a signature counter that goes backwards (a cloned authenticator).

use base64::Engine;
use ciborium::value::Value as Cbor;
use serde_json::Value;

const B64: base64::engine::general_purpose::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;
pub const ES256: i64 = -7;
pub const EDDSA: i64 = -8;
const UP: u8 = 0x01;
const UV: u8 = 0x04;
const AT: u8 = 0x40;

/// The relying party: the server's host name and the origin browsers show for it.
#[derive(Clone, Debug)]
pub struct Rp {
    pub id: String,
    pub origin: String,
}

impl Rp {
    /// From the server's public URL. WebAuthn needs a host *name* (not an IP address) and a secure
    /// origin: `https://`, or `http://localhost`.
    pub fn from_base(base: &str) -> Result<Rp, &'static str> {
        let (scheme, rest) = base.split_once("://").ok_or("PUBLIC_URL is not a URL")?;
        let authority = rest.split('/').next().unwrap_or("");
        let host = match authority.rsplit_once(':') {
            Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) => h,
            _ => authority,
        };
        if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() || host.starts_with('[') {
            return Err("passkeys need the server opened by a name (localhost or a domain), not an IP address");
        }
        if scheme != "https" && !(scheme == "http" && (host == "localhost" || host.ends_with(".localhost"))) {
            return Err("passkeys need https (or http://localhost)");
        }
        Ok(Rp { id: host.to_ascii_lowercase(), origin: format!("{scheme}://{}", authority.to_ascii_lowercase()) })
    }
}

/// A fresh random challenge, base64url.
pub fn challenge() -> String {
    let mut bytes = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).expect("random bytes");
    B64.encode(bytes)
}

/// A registered credential: what the server keeps.
#[derive(Clone, Debug, PartialEq)]
pub struct Credential {
    /// The credential id, base64url.
    pub id: String,
    pub alg: i64,
    /// ES256: the uncompressed P-256 point (65 bytes). EdDSA: the 32-byte Ed25519 key.
    pub public_key: Vec<u8>,
    pub sign_count: u32,
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let d = ring::digest::digest(&ring::digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn b64(text: Option<&str>, what: &'static str) -> Result<Vec<u8>, &'static str> {
    B64.decode(text.ok_or(what)?.trim_end_matches('=')).map_err(|_| what)
}

/// Checks `clientDataJSON` for the ceremony `kind`; returns its bytes (for hashing).
fn client_data(rp: &Rp, raw: Option<&str>, kind: &str, challenge: &str) -> Result<Vec<u8>, &'static str> {
    let bytes = b64(raw, "clientDataJSON is missing or not base64url")?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| "clientDataJSON is not JSON")?;
    if v["type"] != kind {
        return Err("clientDataJSON is for another ceremony");
    }
    if v["challenge"].as_str().map(|c| c.trim_end_matches('=')) != Some(challenge) {
        return Err("the challenge does not match");
    }
    if v["origin"].as_str() != Some(rp.origin.as_str()) {
        return Err("the origin is not this server's PUBLIC_URL");
    }
    if v["crossOrigin"] == true {
        return Err("cross-origin use is not allowed");
    }
    Ok(bytes)
}

/// Checks the start of authenticator data: relying party hash and flags. Returns the flags and the
/// signature counter.
fn auth_data_head(rp: &Rp, data: &[u8], needs: u8) -> Result<(u8, u32), &'static str> {
    if data.len() < 37 {
        return Err("authenticator data is too short");
    }
    if data[..32] != sha256(rp.id.as_bytes()) {
        return Err("the credential is for another site");
    }
    let flags = data[32];
    if flags & (UP | UV) != (UP | UV) {
        return Err("the authenticator did not verify the user");
    }
    if flags & needs != needs {
        return Err("authenticator data lacks the credential");
    }
    Ok((flags, u32::from_be_bytes([data[33], data[34], data[35], data[36]])))
}

fn cbor_int(map: &[(Cbor, Cbor)], key: i64) -> Option<&Cbor> {
    map.iter().find(|(k, _)| k.as_integer().and_then(|i| i64::try_from(i).ok()) == Some(key)).map(|(_, v)| v)
}

/// The COSE key of a new credential, as (alg, public key bytes).
fn cose_key(map: &[(Cbor, Cbor)]) -> Result<(i64, Vec<u8>), &'static str> {
    let int = |k| cbor_int(map, k).and_then(Cbor::as_integer).and_then(|i| i64::try_from(i).ok());
    let bytes = |k| cbor_int(map, k).and_then(Cbor::as_bytes).cloned();
    match (int(1), int(3)) {
        (Some(2), Some(ES256)) => {
            let (Some(1), Some(x), Some(y)) = (int(-1), bytes(-2), bytes(-3)) else {
                return Err("the P-256 key is malformed");
            };
            if x.len() != 32 || y.len() != 32 {
                return Err("the P-256 key is malformed");
            }
            Ok((ES256, [&[4u8][..], &x, &y].concat()))
        }
        (Some(1), Some(EDDSA)) => {
            let (Some(6), Some(x)) = (int(-1), bytes(-2)) else {
                return Err("the Ed25519 key is malformed");
            };
            if x.len() != 32 {
                return Err("the Ed25519 key is malformed");
            }
            Ok((EDDSA, x))
        }
        _ => Err("only ES256 and EdDSA passkeys are supported"),
    }
}

/// Verifies a registration (`navigator.credentials.create`) answered for `challenge`.
pub fn verify_registration(rp: &Rp, challenge: &str, credential: &Value) -> Result<Credential, &'static str> {
    let r = &credential["response"];
    client_data(rp, r["clientDataJSON"].as_str(), "webauthn.create", challenge)?;
    let att = b64(r["attestationObject"].as_str(), "attestationObject is missing or not base64url")?;
    let att: Cbor = ciborium::de::from_reader(&att[..]).map_err(|_| "attestationObject is not CBOR")?;
    let att = att.as_map().ok_or("attestationObject is not a map")?;
    let auth = att
        .iter()
        .find(|(k, _)| k.as_text() == Some("authData"))
        .and_then(|(_, v)| v.as_bytes())
        .ok_or("attestationObject has no authData")?;
    let (_, count) = auth_data_head(rp, auth, AT)?;
    // attested credential data: aaguid (16), id length (2), id, COSE key
    let rest = auth.get(37..).ok_or("authenticator data is too short")?;
    if rest.len() < 18 {
        return Err("attested credential data is too short");
    }
    let id_len = u16::from_be_bytes([rest[16], rest[17]]) as usize;
    let id = rest.get(18..18 + id_len).ok_or("the credential id is cut short")?;
    let key: Cbor = ciborium::de::from_reader(&rest[18 + id_len..]).map_err(|_| "the credential key is not CBOR")?;
    let (alg, public_key) = cose_key(key.as_map().ok_or("the credential key is not a map")?)?;
    let id = B64.encode(id);
    if credential["id"].as_str().map(|s| s.trim_end_matches('=')) != Some(id.as_str()) {
        return Err("the credential id does not match its data");
    }
    Ok(Credential { id, alg, public_key, sign_count: count })
}

/// Verifies a sign-in (`navigator.credentials.get`) answered for `challenge` by the stored `cred`.
/// Returns the new signature counter.
pub fn verify_assertion(rp: &Rp, challenge: &str, cred: &Credential, credential: &Value) -> Result<u32, &'static str> {
    let r = &credential["response"];
    let client = client_data(rp, r["clientDataJSON"].as_str(), "webauthn.get", challenge)?;
    let auth = b64(r["authenticatorData"].as_str(), "authenticatorData is missing or not base64url")?;
    let signature = b64(r["signature"].as_str(), "signature is missing or not base64url")?;
    let (_, count) = auth_data_head(rp, &auth, 0)?;
    let signed = [&auth[..], &sha256(&client)].concat();
    let alg: &dyn ring::signature::VerificationAlgorithm = match cred.alg {
        ES256 => &ring::signature::ECDSA_P256_SHA256_ASN1,
        EDDSA => &ring::signature::ED25519,
        _ => return Err("unsupported credential"),
    };
    ring::signature::UnparsedPublicKey::new(alg, &cred.public_key)
        .verify(&signed, &signature)
        .map_err(|_| "the passkey's signature does not verify")?;
    if (count != 0 || cred.sign_count != 0) && count <= cred.sign_count {
        return Err("the passkey's counter went backwards (a copied authenticator?)");
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relying_party_needs_a_name_and_a_secure_origin() {
        assert_eq!(Rp::from_base("http://localhost:8799").unwrap().origin, "http://localhost:8799");
        assert_eq!(Rp::from_base("https://nectere.example.com").unwrap().id, "nectere.example.com");
        assert!(Rp::from_base("http://127.0.0.1:8799").is_err());
        assert!(Rp::from_base("http://nectere.example.com").is_err());
        assert!(Rp::from_base("https://[::1]:8799").is_err());
    }
}
