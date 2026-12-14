//! DPoP proof verification and signing (RFC 9449 §4.2-4.3).

use crate::b64;
use crate::canon::sha256_b64url;
use crate::error::{codes, CoreError, Result};
use crate::jwk::{self, PublicKey};
use crate::jws;
use ed25519_dalek::Signer;
use serde_json::{Map, Value};

/// Upper bound on a DPoP proof's length (proofs are a few hundred bytes).
pub const MAX_PROOF_LEN: usize = 16 * 1024;
/// Upper bound on the `jti` claim length in characters.
pub const MAX_JTI_LEN: usize = 256;
pub const DPOP_TYP: &str = "dpop+jwt";

/// Private JWK members that must never appear in a proof's header `jwk`.
const PRIVATE_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// Verified proof data returned to the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpopProof {
    pub jti: String,
    /// RFC 7638 thumbprint of the proof's public key (compare with `cnf.jkt`).
    pub jkt: String,
    pub iat: i64,
    pub htm: String,
    pub htu: String,
    pub nonce: Option<String>,
}

/// Verification inputs other than the proof itself.
#[derive(Debug, Clone)]
pub struct DpopVerifyOptions {
    pub method: String,
    pub htu: String,
    pub now: i64,
    pub max_age_s: i64,
    pub access_token: Option<String>,
    pub expected_jkt: Option<String>,
    pub allowed_algs: Vec<String>,
}

fn err(code: &'static str, msg: impl Into<String>) -> CoreError {
    CoreError::new(code, msg)
}

fn malformed(msg: impl Into<String>) -> CoreError {
    err(codes::DPOP_MALFORMED, msg)
}

/// Normalize a URI for `htu` comparison: drop query and fragment, lowercase
/// scheme and authority, strip the scheme's default port, empty path -> "/".
pub fn normalize_htu(uri: &str) -> Option<String> {
    let without_fragment = uri.split('#').next()?;
    let without_query = without_fragment.split('?').next()?;
    let (scheme, rest) = without_query.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"+-.".contains(&c))
    {
        return None;
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let authority = authority.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "https" => Some(":443"),
        "http" => Some(":80"),
        _ => None,
    };
    let authority = match default_port {
        Some(port) => authority
            .strip_suffix(port)
            .unwrap_or(&authority)
            .to_string(),
        None => authority,
    };
    Some(format!("{scheme}://{authority}{path}"))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Check the header's `jwk`: public-only, supported, and matching `alg`.
fn header_key(header: &Map<String, Value>, alg: &str) -> Result<(PublicKey, String)> {
    let jwk_obj = header
        .get("jwk")
        .and_then(Value::as_object)
        .ok_or_else(|| malformed("header 'jwk' missing or not an object"))?;
    if PRIVATE_MEMBERS.iter().any(|m| jwk_obj.contains_key(*m)) {
        return Err(malformed("header 'jwk' contains private key material"));
    }
    let key = jwk::parse_public_key(jwk_obj).map_err(|e| malformed(e.message))?;
    let fits = matches!(
        (&key, alg),
        (PublicKey::Ed25519(_), "EdDSA") | (PublicKey::P256(_), "ES256")
    );
    let jwk_alg_ok = jwk_obj
        .get("alg")
        .and_then(Value::as_str)
        .is_none_or(|a| a == alg);
    if !fits || !jwk_alg_ok {
        return Err(malformed(format!(
            "header 'jwk' does not match alg '{alg}'"
        )));
    }
    let jkt = jwk::thumbprint_of(jwk_obj).map_err(|e| malformed(e.message))?;
    Ok((key, jkt))
}

fn str_claim<'a>(claims: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    claims
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| malformed(format!("claim '{name}' missing or not a string")))
}

/// Verify a DPoP proof per RFC 9449 §4.3 (replay of `jti` is the caller's job).
pub fn verify_dpop_proof(proof: &str, opts: &DpopVerifyOptions) -> Result<DpopProof> {
    if proof.len() > MAX_PROOF_LEN {
        return Err(malformed("proof too large"));
    }
    let parsed = jws::parse_compact(proof).map_err(|e| malformed(e.message))?;
    if parsed.header.get("typ").and_then(Value::as_str) != Some(DPOP_TYP) {
        return Err(malformed("header 'typ' must be 'dpop+jwt'"));
    }
    let alg = parsed.alg.as_str();
    let supported = matches!(alg, "EdDSA" | "ES256");
    if !supported || !opts.allowed_algs.iter().any(|a| a == alg) {
        return Err(err(
            codes::DPOP_UNSUPPORTED_ALG,
            format!("alg '{alg}' not allowed"),
        ));
    }
    let (key, jkt) = header_key(&parsed.header, alg)?;
    let signing_input = &proof.as_bytes()[..parsed.signing_input_len];
    if !jws::verify_with(&key, signing_input, &parsed.signature) {
        return Err(err(
            codes::DPOP_INVALID_SIGNATURE,
            "signature verification failed",
        ));
    }
    let claims = match serde_json::from_slice::<Value>(&parsed.payload) {
        Ok(Value::Object(map)) => map,
        _ => return Err(malformed("payload is not a JSON object")),
    };
    let proof_data = check_claims(&claims, opts, jkt)?;
    Ok(proof_data)
}

fn check_claims(
    claims: &Map<String, Value>,
    opts: &DpopVerifyOptions,
    jkt: String,
) -> Result<DpopProof> {
    let jti = str_claim(claims, "jti")?;
    if jti.is_empty() || jti.chars().count() > MAX_JTI_LEN {
        return Err(malformed(format!(
            "'jti' must be 1..={MAX_JTI_LEN} characters"
        )));
    }
    let htm = str_claim(claims, "htm")?;
    let htu = str_claim(claims, "htu")?;
    let iat = claims
        .get("iat")
        .and_then(Value::as_i64)
        .ok_or_else(|| malformed("claim 'iat' missing or not an integer"))?;
    let nonce = match claims.get("nonce") {
        None => None,
        Some(Value::String(n)) => Some(n.clone()),
        Some(_) => return Err(malformed("claim 'nonce' must be a string")),
    };
    if htm != opts.method {
        return Err(err(
            codes::DPOP_CLAIM_MISMATCH,
            format!("htm '{htm}' != '{}'", opts.method),
        ));
    }
    let same_htu = match (normalize_htu(htu), normalize_htu(&opts.htu)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    };
    if !same_htu {
        return Err(err(
            codes::DPOP_CLAIM_MISMATCH,
            format!("htu '{htu}' does not match"),
        ));
    }
    if opts.now.abs_diff(iat) > opts.max_age_s.max(0).unsigned_abs() {
        return Err(err(
            codes::DPOP_EXPIRED,
            format!("iat={iat} outside +/-{}s of now", opts.max_age_s),
        ));
    }
    if let Some(token) = &opts.access_token {
        let expected = sha256_b64url(token.as_bytes());
        let ath = claims
            .get("ath")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !constant_time_eq(ath.as_bytes(), expected.as_bytes()) {
            return Err(err(
                codes::DPOP_ATH_MISMATCH,
                "'ath' does not match the access token",
            ));
        }
    }
    if let Some(expected_jkt) = &opts.expected_jkt {
        if !constant_time_eq(jkt.as_bytes(), expected_jkt.as_bytes()) {
            return Err(err(
                codes::DPOP_KEY_MISMATCH,
                "proof key does not match cnf.jkt",
            ));
        }
    }
    Ok(DpopProof {
        jti: jti.to_string(),
        jkt,
        iat,
        htm: htm.to_string(),
        htu: htu.to_string(),
        nonce,
    })
}

/// Inputs for [`sign_dpop_proof`].
#[derive(Debug, Clone)]
pub struct DpopSignOptions {
    pub method: String,
    pub htu: String,
    pub iat: i64,
    pub jti: String,
    pub access_token: Option<String>,
    pub nonce: Option<String>,
}

/// Create an EdDSA DPoP proof (tests / demo agent / SDK).
pub fn sign_dpop_proof(private_jwk_json: &str, opts: &DpopSignOptions) -> Result<String> {
    let signing = jwk::parse_ed25519_private(&jwk::parse_object(private_jwk_json)?)?;
    let public = jwk::ed25519_jwk(&signing, None, false)?;
    let public: Map<String, Value> = public
        .into_iter()
        .filter(|(k, _)| matches!(k.as_str(), "kty" | "crv" | "x"))
        .collect();
    let mut header = Map::new();
    header.insert("alg".into(), Value::String("EdDSA".into()));
    header.insert("jwk".into(), Value::Object(public));
    header.insert("typ".into(), Value::String(DPOP_TYP.into()));
    let mut claims = Map::new();
    claims.insert("htm".into(), Value::String(opts.method.clone()));
    claims.insert("htu".into(), Value::String(opts.htu.clone()));
    claims.insert("iat".into(), Value::from(opts.iat));
    claims.insert("jti".into(), Value::String(opts.jti.clone()));
    if let Some(token) = &opts.access_token {
        claims.insert("ath".into(), Value::String(sha256_b64url(token.as_bytes())));
    }
    if let Some(nonce) = &opts.nonce {
        claims.insert("nonce".into(), Value::String(nonce.clone()));
    }
    let to_text = |m: &Map<String, Value>| {
        serde_json::to_string(m).map_err(|e| malformed(format!("cannot serialize proof: {e}")))
    };
    let input = format!(
        "{}.{}",
        b64::url_encode(to_text(&header)?.as_bytes()),
        b64::url_encode(to_text(&claims)?.as_bytes())
    );
    let signature = signing.sign(input.as_bytes());
    Ok(format!(
        "{input}.{}",
        b64::url_encode(&signature.to_bytes())
    ))
}

#[cfg(test)]
#[path = "dpop_tests.rs"]
mod tests;
