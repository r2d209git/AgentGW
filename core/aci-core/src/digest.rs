//! RFC 9530 Content-Digest.

use crate::b64;
use crate::canon::sha256;
use crate::error::{codes, CoreError, Result};
use crate::sfv::{self, BareItem, Member};
use sha2::{Digest, Sha512};

/// `sha-256=:<base64>:` for `body`.
pub fn content_digest(body: &[u8]) -> String {
    format!("sha-256=:{}:", b64::std_encode(&sha256(body)))
}

fn compute(alg: &str, body: &[u8]) -> Option<Vec<u8>> {
    match alg {
        "sha-256" => Some(sha256(body).to_vec()),
        "sha-512" => Some(Sha512::digest(body).to_vec()),
        _ => None,
    }
}

/// Verify a Content-Digest header against `body`.
///
/// Every supported member (sha-256, sha-512) present must match; unknown
/// algorithms are ignored. Returns `Ok(false)` on mismatch.
/// Errors: `digest_malformed` (not an SF dictionary of byte sequences),
/// `digest_unsupported` (no supported algorithm present).
pub fn verify_content_digest(header: &str, body: &[u8]) -> Result<bool> {
    let dict = sfv::parse_dictionary(header).map_err(|e| {
        CoreError::new(
            codes::DIGEST_MALFORMED,
            format!("invalid Content-Digest: {e}"),
        )
    })?;
    let mut checked = 0usize;
    for entry in &dict {
        let Some(expected) = compute(&entry.key, body) else {
            continue;
        };
        let Member::Item(item) = &entry.member else {
            return Err(CoreError::new(
                codes::DIGEST_MALFORMED,
                "digest value must be a byte sequence",
            ));
        };
        let BareItem::Bytes(actual) = &item.bare else {
            return Err(CoreError::new(
                codes::DIGEST_MALFORMED,
                "digest value must be a byte sequence",
            ));
        };
        if !constant_time_eq(actual, &expected) {
            return Ok(false);
        }
        checked += 1;
    }
    if checked == 0 {
        return Err(CoreError::new(
            codes::DIGEST_UNSUPPORTED,
            "no supported digest algorithm (sha-256, sha-512)",
        ));
    }
    Ok(true)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const BODY: &[u8] = br#"{"hello": "world"}"#;
    // RFC 9530 Appendix B / RFC 9421 Appendix B.2 values for BODY.
    const SHA256: &str = "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:";
    const SHA512: &str =
        "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:";

    #[test]
    fn computes_rfc_vector() {
        assert_eq!(content_digest(BODY), SHA256);
    }

    #[test]
    fn verifies_sha256_and_sha512() {
        assert!(verify_content_digest(SHA256, BODY).unwrap());
        assert!(verify_content_digest(SHA512, BODY).unwrap());
        assert!(verify_content_digest(&format!("{SHA512}, {SHA256}"), BODY).unwrap());
        assert!(verify_content_digest(&format!("md5=:AAAA:, {SHA256}"), BODY).unwrap());
    }

    #[test]
    fn mismatch_returns_false() {
        assert!(!verify_content_digest(SHA256, b"other").unwrap());
        // One good, one bad -> false.
        let mixed = format!("{SHA256}, sha-512=:{}:", b64::std_encode(&[0u8; 64]));
        assert!(!verify_content_digest(&mixed, BODY).unwrap());
    }

    #[test]
    fn errors() {
        assert_eq!(
            verify_content_digest("sha-256=", BODY).unwrap_err().code,
            codes::DIGEST_MALFORMED
        );
        assert_eq!(
            verify_content_digest("sha-256=abc", BODY).unwrap_err().code,
            codes::DIGEST_MALFORMED
        );
        assert_eq!(
            verify_content_digest("sha-256=(:AA==:)", BODY)
                .unwrap_err()
                .code,
            codes::DIGEST_MALFORMED
        );
        assert_eq!(
            verify_content_digest("md5=:AAAA:", BODY).unwrap_err().code,
            codes::DIGEST_UNSUPPORTED
        );
        assert_eq!(
            verify_content_digest("", BODY).unwrap_err().code,
            codes::DIGEST_UNSUPPORTED
        );
    }
}
