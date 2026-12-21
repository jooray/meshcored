//! Pairing crypto: P-256 public keys as raw `X||Y`, `SHA256withECDSA` signatures (DER or `r||s`).

use base64::Engine;
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use p256::EncodedPoint;
use rand::RngCore;
use sha2::{Digest, Sha256};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// Raw 64-byte key, only if the string is base64 of a point that lies on P-256.
pub fn decode_public_key(b64: &str) -> Option<[u8; 64]> {
    let raw: [u8; 64] = B64.decode(b64).ok()?.try_into().ok()?;
    verifying_key(&raw)?;
    Some(raw)
}

fn verifying_key(raw: &[u8; 64]) -> Option<VerifyingKey> {
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..].copy_from_slice(raw);
    let point = EncodedPoint::from_bytes(sec1).ok()?;
    VerifyingKey::from_encoded_point(&point).ok()
}

/// First 8 bytes of `SHA-256(X||Y)`, upper-case hex in groups of four: `AB12 CD34 5678 9ABC`.
pub fn fingerprint(raw: &[u8]) -> String {
    let h = Sha256::digest(raw);
    let hex: String = h[..8].iter().map(|b| format!("{b:02X}")).collect();
    hex.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(" ")
}

/// Canonical form for comparing fingerprints typed by an operator.
pub fn normalize_fingerprint(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_uppercase()
}

/// 16 random bytes, base64url without padding (22 characters; clients accept 16 to 128).
pub fn new_nonce() -> String {
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// Verifies a base64 signature (DER or raw 64-byte `r||s`) over the UTF-8 `message`.
pub fn verify(raw_key: &[u8; 64], message: &str, signature_b64: &str) -> bool {
    let Some(key) = verifying_key(raw_key) else { return false };
    let Ok(bytes) = B64.decode(signature_b64) else { return false };
    let sig = if bytes.len() == 64 { Signature::from_slice(&bytes) } else { Signature::from_der(&bytes) };
    match sig {
        Ok(sig) => key.verify(message.as_bytes(), &sig).is_ok(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey};

    fn key() -> (SigningKey, [u8; 64]) {
        let sk = SigningKey::random(&mut rand::rngs::OsRng);
        let p = sk.verifying_key().to_encoded_point(false);
        let mut raw = [0u8; 64];
        raw.copy_from_slice(&p.as_bytes()[1..]);
        (sk, raw)
    }

    #[test]
    fn verifies_der_and_raw_and_rejects_others() {
        let (sk, raw) = key();
        let sig: Signature = sk.sign(b"meshcore-local-api-pair-v1:abc");
        assert!(verify(&raw, "meshcore-local-api-pair-v1:abc", &B64.encode(sig.to_der().as_bytes())));
        assert!(verify(&raw, "meshcore-local-api-pair-v1:abc", &B64.encode(sig.to_bytes())));
        assert!(!verify(&raw, "meshcore-local-api-pair-v1:abd", &B64.encode(sig.to_bytes())));
        assert!(!verify(&raw, "x", "!!!"));
        let (_, other) = key();
        assert!(!verify(&other, "meshcore-local-api-pair-v1:abc", &B64.encode(sig.to_bytes())));
    }

    #[test]
    fn rejects_points_off_curve_and_wrong_length() {
        let (_, mut raw) = key();
        assert!(decode_public_key(&B64.encode(raw)).is_some());
        raw[63] ^= 1;
        assert!(decode_public_key(&B64.encode(raw)).is_none());
        assert!(decode_public_key(&B64.encode([1u8; 32])).is_none());
        assert!(decode_public_key("not base64 !").is_none());
    }

    #[test]
    fn fingerprint_shape() {
        let f = fingerprint(&[0u8; 64]);
        assert_eq!(f.len(), 19);
        assert!(f.split(' ').all(|g| g.len() == 4 && g.chars().all(|c| c.is_ascii_hexdigit() && !c.is_lowercase())));
        assert_eq!(normalize_fingerprint(&f.to_lowercase()), f.replace(' ', ""));
    }
}
