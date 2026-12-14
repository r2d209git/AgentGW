//! Hashing and JSON canonicalization helpers.

use crate::b64;
use crate::error::{codes, CoreError, Result};
use sha2::{Digest, Sha256};

/// Canonical JSON per RFC 8785 (JCS). See [`crate::jcs`].
pub fn canonical_json(json_text: &str) -> Result<String> {
    crate::jcs::canonicalize(json_text)
        .map_err(|e| CoreError::new(codes::JSON_MALFORMED, format!("invalid JSON: {e}")))
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub fn sha256_b64url(data: &[u8]) -> String {
    b64::url_encode(&sha256(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_sorts_and_compacts() {
        let out =
            canonical_json(r#"{ "b": 1, "a": {"z": [1, 2, {"y": null, "x": true}], "c": "é"} }"#)
                .unwrap();
        assert_eq!(
            out,
            r#"{"a":{"c":"é","z":[1,2,{"x":true,"y":null}]},"b":1}"#
        );
    }

    #[test]
    fn canonical_uses_jcs_number_semantics() {
        assert_eq!(
            canonical_json("[9007199254740993, 1.0, 1e21]").unwrap(),
            "[9007199254740992,1,1e+21]"
        );
    }

    #[test]
    fn canonical_rejects_bad_json() {
        assert_eq!(
            canonical_json("{bad").unwrap_err().code,
            codes::JSON_MALFORMED
        );
        assert_eq!(canonical_json("").unwrap_err().code, codes::JSON_MALFORMED);
    }

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_b64url(b"abc"),
            "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"
        );
    }
}
