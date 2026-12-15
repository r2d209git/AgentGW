//! JWK handling (RFC 7517) and thumbprints (RFC 7638).
//!
//! Supported key types: OKP/Ed25519 (sign + verify) and EC/P-256 (verify).

use crate::b64;
use crate::canon::sha256;
use crate::error::{codes, CoreError, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::{Map, Value};

/// A parsed public key usable for verification.
#[derive(Debug, Clone)]
pub enum PublicKey {
    Ed25519(VerifyingKey),
    P256(p256::ecdsa::VerifyingKey),
}

/// A public key from a JWKS with its metadata.
#[derive(Debug, Clone)]
pub struct JwkEntry {
    pub key: PublicKey,
    pub kid: Option<String>,
    pub alg: Option<String>,
    pub thumbprint: String,
}

/// Private members stripped by [`public_jwk`].
const PRIVATE_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

fn malformed(msg: impl Into<String>) -> CoreError {
    CoreError::new(codes::JWK_MALFORMED, msg)
}

pub fn parse_object(json_text: &str) -> Result<Map<String, Value>> {
    match serde_json::from_str::<Value>(json_text) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(malformed("JWK must be a JSON object")),
        Err(e) => Err(malformed(format!("invalid JWK JSON: {e}"))),
    }
}

fn str_member<'a>(jwk: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    jwk.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| malformed(format!("JWK member '{name}' missing or not a string")))
}

fn bytes_member<const N: usize>(jwk: &Map<String, Value>, name: &str) -> Result<[u8; N]> {
    let raw = b64::url_decode_lenient(str_member(jwk, name)?)
        .ok_or_else(|| malformed(format!("JWK member '{name}' is not base64url")))?;
    raw.try_into()
        .map_err(|_| malformed(format!("JWK member '{name}' must be {N} bytes")))
}

/// RFC 7638 thumbprint (base64url SHA-256) of a parsed JWK object.
pub fn thumbprint_of(jwk: &Map<String, Value>) -> Result<String> {
    let kty = str_member(jwk, "kty")?;
    let required: &[&str] = match kty {
        "OKP" => &["crv", "kty", "x"],
        "EC" => &["crv", "kty", "x", "y"],
        "RSA" => &["e", "kty", "n"],
        "oct" => &["k", "kty"],
        other => return Err(malformed(format!("unsupported kty '{other}'"))),
    };
    // Members are emitted in lexicographic order (the arrays above are sorted),
    // with no whitespace, as RFC 7638 §3 requires.
    let mut canonical = Map::new();
    for name in required {
        canonical.insert(
            (*name).to_string(),
            Value::String(str_member(jwk, name)?.to_string()),
        );
    }
    let text = serde_json::to_string(&Value::Object(canonical))
        .map_err(|e| malformed(format!("cannot serialize thumbprint input: {e}")))?;
    Ok(b64::url_encode(&sha256(text.as_bytes())))
}

pub fn jwk_thumbprint(jwk_json: &str) -> Result<String> {
    thumbprint_of(&parse_object(jwk_json)?)
}

/// Parse a public key from a JWK object (private members are ignored).
pub fn parse_public_key(jwk: &Map<String, Value>) -> Result<PublicKey> {
    match (
        str_member(jwk, "kty")?,
        jwk.get("crv").and_then(Value::as_str),
    ) {
        ("OKP", Some("Ed25519")) => {
            let x: [u8; 32] = bytes_member(jwk, "x")?;
            VerifyingKey::from_bytes(&x)
                .map(PublicKey::Ed25519)
                .map_err(|_| malformed("invalid Ed25519 public key"))
        }
        ("EC", Some("P-256")) => {
            let x: [u8; 32] = bytes_member(jwk, "x")?;
            let y: [u8; 32] = bytes_member(jwk, "y")?;
            let point = p256::EncodedPoint::from_affine_coordinates(&x.into(), &y.into(), false);
            p256::ecdsa::VerifyingKey::from_encoded_point(&point)
                .map(PublicKey::P256)
                .map_err(|_| malformed("invalid P-256 public key"))
        }
        (kty, crv) => Err(malformed(format!(
            "unsupported key type kty={kty} crv={crv:?}"
        ))),
    }
}

/// Parse an Ed25519 private JWK. If `x` is present it must match `d`.
pub fn parse_ed25519_private(jwk: &Map<String, Value>) -> Result<SigningKey> {
    if str_member(jwk, "kty")? != "OKP" || jwk.get("crv").and_then(Value::as_str) != Some("Ed25519")
    {
        return Err(malformed("private key must be an OKP/Ed25519 JWK"));
    }
    let d: [u8; 32] = bytes_member(jwk, "d")?;
    let signing = SigningKey::from_bytes(&d);
    if jwk.contains_key("x") {
        let x: [u8; 32] = bytes_member(jwk, "x")?;
        if x != signing.verifying_key().to_bytes() {
            return Err(malformed("JWK 'x' does not match 'd'"));
        }
    }
    Ok(signing)
}

/// Build a JWK object for an Ed25519 key (public, or private when `include_d`).
pub fn ed25519_jwk(
    signing: &SigningKey,
    kid: Option<&str>,
    include_d: bool,
) -> Result<Map<String, Value>> {
    let mut jwk = Map::new();
    jwk.insert("kty".into(), Value::String("OKP".into()));
    jwk.insert("crv".into(), Value::String("Ed25519".into()));
    jwk.insert(
        "x".into(),
        Value::String(b64::url_encode(&signing.verifying_key().to_bytes())),
    );
    let kid = match kid {
        Some(k) => k.to_string(),
        None => thumbprint_of(&jwk)?,
    };
    jwk.insert("kid".into(), Value::String(kid));
    if include_d {
        jwk.insert(
            "d".into(),
            Value::String(b64::url_encode(&signing.to_bytes())),
        );
    }
    Ok(jwk)
}

/// Generate a fresh Ed25519 private JWK (JSON text). `kid` defaults to the thumbprint.
pub fn generate_ed25519_jwk(kid: Option<&str>) -> Result<String> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed)
        .map_err(|e| CoreError::new(codes::RANDOM_UNAVAILABLE, format!("OS RNG failed: {e}")))?;
    let signing = SigningKey::from_bytes(&seed);
    to_json(&ed25519_jwk(&signing, kid, true)?)
}

/// Return the JWK with all private members removed.
pub fn public_jwk(private_jwk_json: &str) -> Result<String> {
    let mut jwk = parse_object(private_jwk_json)?;
    str_member(&jwk, "kty")?;
    for name in PRIVATE_MEMBERS {
        jwk.remove(name);
    }
    to_json(&jwk)
}

/// Parse a JWKS (`{"keys":[...]}`). Keys that are unsupported or invalid are
/// skipped so that one bad entry cannot disable the whole set.
pub fn parse_jwks(jwks_json: &str) -> Result<Vec<JwkEntry>> {
    let root = parse_object(jwks_json)?;
    let keys = root
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed("JWKS must have a 'keys' array"))?;
    let entries = keys
        .iter()
        .filter_map(Value::as_object)
        .filter(|jwk| {
            jwk.get("use")
                .and_then(Value::as_str)
                .is_none_or(|u| u == "sig")
        })
        .filter_map(|jwk| {
            let key = parse_public_key(jwk).ok()?;
            let thumbprint = thumbprint_of(jwk).ok()?;
            let kid = jwk.get("kid").and_then(Value::as_str).map(str::to_string);
            let alg = jwk.get("alg").and_then(Value::as_str).map(str::to_string);
            Some(JwkEntry {
                key,
                kid,
                alg,
                thumbprint,
            })
        })
        .collect();
    Ok(entries)
}

fn to_json(map: &Map<String, Value>) -> Result<String> {
    serde_json::to_string(map).map_err(|e| malformed(format!("cannot serialize JWK: {e}")))
}

#[cfg(test)]
#[path = "jwk_tests.rs"]
mod tests;
