//! JWS compact serialization (RFC 7515): EdDSA sign/verify, ES256 verify.

use crate::b64;
use crate::error::{codes, CoreError, Result};
use crate::jwk::{self, JwkEntry, PublicKey};
use ed25519_dalek::Signer;
use p256::ecdsa::signature::Verifier;
use serde_json::{Map, Value};

/// Upper bound on accepted compact JWS length (defense against huge inputs).
pub const MAX_TOKEN_LEN: usize = 1 << 20;

/// Algorithms this implementation can verify.
const SUPPORTED_ALGS: [&str; 2] = ["EdDSA", "ES256"];

fn err(code: &'static str, msg: impl Into<String>) -> CoreError {
    CoreError::new(code, msg)
}

/// Sign `payload` with an Ed25519 private JWK. Header: `alg`, `kid`
/// (JWK `kid`, else its thumbprint) and optional `typ`.
pub fn jws_sign(payload: &[u8], private_jwk_json: &str, typ: Option<&str>) -> Result<String> {
    let jwk_obj = jwk::parse_object(private_jwk_json)?;
    let signing = jwk::parse_ed25519_private(&jwk_obj)?;
    let kid = match jwk_obj.get("kid").and_then(Value::as_str) {
        Some(kid) => kid.to_string(),
        None => jwk::thumbprint_of(&jwk_obj)?,
    };
    let mut header = Map::new();
    header.insert("alg".into(), Value::String("EdDSA".into()));
    header.insert("kid".into(), Value::String(kid));
    if let Some(typ) = typ {
        header.insert("typ".into(), Value::String(typ.into()));
    }
    let header_json = serde_json::to_string(&header).map_err(|e| {
        err(
            codes::JWK_MALFORMED,
            format!("cannot serialize header: {e}"),
        )
    })?;
    let signing_input = format!(
        "{}.{}",
        b64::url_encode(header_json.as_bytes()),
        b64::url_encode(payload)
    );
    let signature = signing.sign(signing_input.as_bytes());
    Ok(format!(
        "{signing_input}.{}",
        b64::url_encode(&signature.to_bytes())
    ))
}

/// Decoded parts of a compact JWS before signature verification.
pub(crate) struct Parsed {
    pub(crate) header_json: String,
    pub(crate) header: Map<String, Value>,
    pub(crate) alg: String,
    pub(crate) kid: Option<String>,
    pub(crate) payload: Vec<u8>,
    pub(crate) signature: Vec<u8>,
    pub(crate) signing_input_len: usize,
}

/// Decode a compact JWS (no signature check). Errors use `jws_*` codes.
pub(crate) fn parse_compact(token: &str) -> Result<Parsed> {
    if token.len() > MAX_TOKEN_LEN {
        return Err(err(codes::JWS_MALFORMED, "token too large"));
    }
    let parts: Vec<&str> = token.split('.').collect();
    let [h, p, s] = parts.as_slice() else {
        return Err(err(
            codes::JWS_MALFORMED,
            "compact JWS must have 3 segments",
        ));
    };
    let decode = |seg: &str, what: &str| {
        b64::url_decode_strict(seg)
            .ok_or_else(|| err(codes::JWS_MALFORMED, format!("{what} is not base64url")))
    };
    let header_bytes = decode(h, "header")?;
    let header_json = String::from_utf8(header_bytes)
        .map_err(|_| err(codes::JWS_MALFORMED, "header is not UTF-8"))?;
    let header = match serde_json::from_str::<Value>(&header_json) {
        Ok(Value::Object(map)) => map,
        _ => return Err(err(codes::JWS_MALFORMED, "header is not a JSON object")),
    };
    if header.contains_key("crit") {
        return Err(err(codes::JWS_MALFORMED, "unsupported 'crit' header"));
    }
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| err(codes::JWS_MALFORMED, "header 'alg' missing"))?
        .to_string();
    let kid = match header.get("kid") {
        None => None,
        Some(Value::String(k)) => Some(k.clone()),
        Some(_) => return Err(err(codes::JWS_MALFORMED, "header 'kid' must be a string")),
    };
    Ok(Parsed {
        header_json,
        header,
        alg,
        kid,
        payload: decode(p, "payload")?,
        signature: decode(s, "signature")?,
        signing_input_len: h.len() + 1 + p.len(),
    })
}

fn key_matches_alg(entry: &JwkEntry, alg: &str) -> bool {
    let type_ok = matches!(
        (&entry.key, alg),
        (PublicKey::Ed25519(_), "EdDSA") | (PublicKey::P256(_), "ES256")
    );
    type_ok && entry.alg.as_deref().is_none_or(|a| a == alg)
}

pub(crate) fn verify_with(key: &PublicKey, signing_input: &[u8], signature: &[u8]) -> bool {
    match key {
        PublicKey::Ed25519(vk) => ed25519_dalek::Signature::from_slice(signature)
            .is_ok_and(|sig| vk.verify_strict(signing_input, &sig).is_ok()),
        PublicKey::P256(vk) => p256::ecdsa::Signature::from_slice(signature)
            .is_ok_and(|sig| vk.verify(signing_input, &sig).is_ok()),
    }
}

/// Verify a compact JWS. Returns `(protected_header_json, payload)`.
///
/// Key selection: if the header has `kid`, only JWKS keys with that `kid` are
/// candidates (none -> `jws_unknown_key`); without `kid`, every key whose type
/// fits `alg` is tried. Keys with a different `alg` member are never used.
pub fn jws_verify(
    token: &str,
    jwks_json: &str,
    allowed_algs: &[String],
) -> Result<(String, Vec<u8>)> {
    let parsed = parse_compact(token)?;
    let alg = parsed.alg.as_str();
    if !SUPPORTED_ALGS.contains(&alg) || !allowed_algs.iter().any(|a| a == alg) {
        return Err(err(
            codes::JWS_UNSUPPORTED_ALG,
            format!("alg '{alg}' not allowed"),
        ));
    }
    let entries = jwk::parse_jwks(jwks_json).map_err(|e| {
        err(
            codes::JWS_UNKNOWN_KEY,
            format!("unusable JWKS: {}", e.message),
        )
    })?;
    let candidates: Vec<&JwkEntry> = entries
        .iter()
        .filter(|e| key_matches_alg(e, alg))
        .filter(|e| parsed.kid.is_none() || e.kid == parsed.kid)
        .collect();
    if candidates.is_empty() {
        return Err(err(
            codes::JWS_UNKNOWN_KEY,
            format!("no key for kid={:?} alg={alg}", parsed.kid),
        ));
    }
    let signing_input = &token.as_bytes()[..parsed.signing_input_len];
    if candidates
        .iter()
        .any(|e| verify_with(&e.key, signing_input, &parsed.signature))
    {
        Ok((parsed.header_json, parsed.payload))
    } else {
        Err(err(codes::JWS_INVALID, "signature verification failed"))
    }
}

#[cfg(test)]
#[path = "jws_tests.rs"]
mod tests;
