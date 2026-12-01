//! Offline Ed25519 signatures for published SHA-256 release manifests.
//!
//! Release CI signs each `*.tar.gz.sha256` file with the private seed stored
//! only as GitHub Actions secret `DONSETCH_RELEASE_SIGNING_KEY`. Clients verify
//! against [`RELEASE_VERIFYING_KEY_HEX`] when a sibling `*.sha256.sig` asset is
//! published. Existing unsigned releases keep working: missing signature files
//! skip verification (SHA-256 alone).
//!
//! Generate a fresh keypair offline with `node scripts/gen-release-signing-key.js`,
//! replace [`RELEASE_VERIFYING_KEY_HEX`] with the printed public key, and set the
//! private seed as the secret. Never commit the private seed.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

/// Marker that a signature file was absent, so verification was skipped.
pub const SIGNATURE_ABSENT: &str = "absent";

/// 32-byte Ed25519 verifying key, lowercase hex.
///
/// Must match the public half of the offline seed in
/// `DONSETCH_RELEASE_SIGNING_KEY`. Replace this constant after running
/// `node scripts/gen-release-signing-key.js` offline — the seed that once
/// matched this placeholder was discarded and is not recoverable.
pub const RELEASE_VERIFYING_KEY_HEX: &str =
    "8f459ab9ba6bbf84086308d03744ed0a3fa5ea420b53f183b2353c98d2e8187d";

/// Decode the embedded verifying key.
pub fn release_verifying_key() -> Result<VerifyingKey, String> {
    verifying_key_from_hex(RELEASE_VERIFYING_KEY_HEX)
}

/// Parse a 64-char lowercase/uppercase hex verifying key.
pub fn verifying_key_from_hex(hex: &str) -> Result<VerifyingKey, String> {
    let raw = parse_hex_exact(hex.trim(), 32)?;
    let bytes: [u8; 32] = raw.try_into().map_err(|_| "verifying key must be 32 bytes")?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| format!("invalid Ed25519 verifying key: {e}"))
}

/// Verify that `signature` (raw 64 bytes, or base64/hex encoding of them)
/// is a valid Ed25519 signature over the exact SHA-256 manifest bytes.
pub fn verify_manifest_signature(manifest: &[u8], signature: &[u8]) -> Result<(), String> {
    verify_manifest_signature_with_key(&release_verifying_key()?, manifest, signature)
}

/// Verify with an explicit verifying key (unit tests inject ephemeral keys).
pub fn verify_manifest_signature_with_key(
    key: &VerifyingKey,
    manifest: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let sig_bytes = decode_signature(signature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    key.verify_strict(manifest, &sig)
        .or_else(|_| key.verify(manifest, &sig))
        .map_err(|e| format!("Ed25519 signature verification failed: {e}"))
}

/// Decode a published signature payload: raw 64 bytes, base64, or 128-char hex.
fn decode_signature(raw: &[u8]) -> Result<[u8; 64], String> {
    // Raw binary signatures may contain ASCII whitespace bytes; never trim them.
    if raw.len() == 64 {
        return raw
            .try_into()
            .map_err(|_| "signature must be 64 bytes".into());
    }
    let as_text = std::str::from_utf8(raw).unwrap_or("").trim();
    if as_text.len() == 128 && as_text.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = parse_hex_exact(as_text, 64)?;
        return bytes
            .try_into()
            .map_err(|_| "signature hex must decode to 64 bytes".into());
    }
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(as_text)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(as_text))
        .map_err(|e| format!("signature is neither raw, hex, nor base64: {e}"))?;
    decoded
        .as_slice()
        .try_into()
        .map_err(|_| format!("decoded signature is {} bytes, expected 64", decoded.len()))
}

fn parse_hex_exact(hex: &str, nbytes: usize) -> Result<Vec<u8>, String> {
    if hex.len() != nbytes * 2 {
        return Err(format!(
            "expected {} hex chars, got {}",
            nbytes * 2,
            hex.len()
        ));
    }
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("key/signature hex contains non-hex digits".into());
    }
    (0..nbytes)
        .map(|i| {
            u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .map_err(|e| format!("invalid hex byte: {e}"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn ephemeral() -> (SigningKey, VerifyingKey) {
        // Deterministic seed for the unit test only — not a release key.
        let sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let vk = sk.verifying_key();
        (sk, vk)
    }

    #[test]
    fn signed_manifest_verifies_and_tamper_fails() {
        let (sk, vk) = ephemeral();
        let manifest = b"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789  donsetch-linux-x64.tar.gz\n";
        let sig = sk.sign(manifest);
        verify_manifest_signature_with_key(&vk, manifest, &sig.to_bytes()).unwrap();

        let mut bad = manifest.to_vec();
        bad[0] ^= 0xff;
        assert!(verify_manifest_signature_with_key(&vk, &bad, &sig.to_bytes()).is_err());
    }

    #[test]
    fn base64_and_hex_signature_encodings_verify() {
        let (sk, vk) = ephemeral();
        let manifest = b"deadbeef\n";
        let sig = sk.sign(manifest);
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
        verify_manifest_signature_with_key(&vk, manifest, b64.as_bytes()).unwrap();

        let hex: String = sig.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
        verify_manifest_signature_with_key(&vk, manifest, hex.as_bytes()).unwrap();
    }

    #[test]
    fn embedded_release_key_parses() {
        let key = release_verifying_key().expect("embedded verifying key must parse");
        let got: String = key.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(got, RELEASE_VERIFYING_KEY_HEX);
        // Wrong signature against the embedded key must fail closed.
        let bogus = [0u8; 64];
        assert!(verify_manifest_signature(b"manifest\n", &bogus).is_err());
    }
}
