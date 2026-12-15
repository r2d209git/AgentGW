//! Signed key directory responses (draft-meunier-http-message-signatures-directory).
//!
//! Each Signature-Input member covers exactly `("@authority";req)` and proves
//! possession of the JWKS key named by its `keyid` (RFC 7638 thumbprint).

use super::ALG_ED25519;
use crate::b64;
use crate::error::{codes, CoreError, Result};
use crate::jwk::{self, PublicKey};
use crate::sfv::{self, param, BareItem, DictEntry, Member};
use ed25519_dalek::{Signature, Signer};
use serde_json::Value;

pub const DIRECTORY_TAG: &str = "http-message-signatures-directory";
/// Upper bound on Signature-Input members (and keys signed).
pub const MAX_MEMBERS: usize = 32;
const COVERED: &str = "(\"@authority\";req)";

fn malformed(msg: impl Into<String>) -> CoreError {
    CoreError::new(codes::SIGNATURE_MALFORMED, msg)
}

/// Lowercase and validate an authority (`host[:port]`, IPv6 in brackets).
fn normalize_authority(authority: &str) -> Result<String> {
    let ok = !authority.is_empty()
        && authority
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-:[]_".contains(&c));
    if !ok {
        return Err(CoreError::new(codes::INVALID_ARGUMENT, "invalid authority"));
    }
    Ok(authority.to_ascii_lowercase())
}

fn base(authority: &str, params_raw: &str) -> String {
    format!("\"@authority\";req: {authority}\n\"@signature-params\": {params_raw}")
}

/// Time window inputs for verification.
pub struct Window {
    pub now: i64,
    pub max_validity_s: i64,
    pub clock_skew_s: i64,
}

fn int(params: &sfv::Params, name: &str) -> Option<i64> {
    match param(params, name) {
        Some(BareItem::Integer(i)) => Some(*i),
        _ => None,
    }
}

/// Return the keyid of a member if its parameters are acceptable.
fn check_member(entry: &DictEntry, w: &Window) -> Option<String> {
    let Member::InnerList(items, params) = &entry.member else {
        return None;
    };
    let [item] = items.as_slice() else {
        return None;
    };
    let covers_authority_req = item.bare == BareItem::String("@authority".into())
        && item.params == vec![("req".to_string(), BareItem::Boolean(true))];
    if !covers_authority_req {
        return None;
    }
    if param(params, "tag") != Some(&BareItem::String(DIRECTORY_TAG.into())) {
        return None;
    }
    match param(params, "alg") {
        None => {}
        Some(BareItem::String(a)) if a == ALG_ED25519 => {}
        Some(_) => return None,
    }
    let created = int(params, "created")?;
    let expires = int(params, "expires")?;
    let valid_time = created <= w.now.saturating_add(w.clock_skew_s.max(0))
        && w.now <= expires
        && created <= expires
        && expires.saturating_sub(created) <= w.max_validity_s;
    if !valid_time {
        return None;
    }
    match param(params, "keyid") {
        Some(BareItem::String(k)) => Some(k.clone()),
        _ => None,
    }
}

fn sig_bytes(sigs: &[DictEntry], label: &str) -> Option<Signature> {
    match &sigs.iter().find(|e| e.key == label)?.member {
        Member::Item(sfv::Item {
            bare: BareItem::Bytes(b),
            ..
        }) => Signature::from_slice(b).ok(),
        _ => None,
    }
}

/// Thumbprints of JWKS keys with a valid directory signature (deduplicated,
/// in member order). Invalid members are skipped; malformed headers or JWKS
/// are errors.
pub fn verify_directory_signatures(
    authority: &str,
    signature_input: &str,
    signature: &str,
    jwks_json: &str,
    w: &Window,
) -> Result<Vec<String>> {
    let authority = normalize_authority(authority)?;
    let inputs = sfv::parse_dictionary_unique(signature_input)
        .map_err(|e| malformed(format!("invalid Signature-Input: {e}")))?;
    let sigs = sfv::parse_dictionary_unique(signature)
        .map_err(|e| malformed(format!("invalid Signature: {e}")))?;
    if inputs.len() > MAX_MEMBERS || sigs.len() > MAX_MEMBERS {
        return Err(malformed(format!("more than {MAX_MEMBERS} signatures")));
    }
    let keys = jwk::parse_jwks(jwks_json)?;
    let mut out: Vec<String> = Vec::new();
    for entry in &inputs {
        let Some(keyid) = check_member(entry, w) else {
            continue;
        };
        let Some(PublicKey::Ed25519(vk)) =
            keys.iter().find(|k| k.thumbprint == keyid).map(|k| &k.key)
        else {
            continue;
        };
        let Some(sig) = sig_bytes(&sigs, &entry.key) else {
            continue;
        };
        let ok = vk
            .verify_strict(base(&authority, &entry.raw).as_bytes(), &sig)
            .is_ok();
        if ok && !out.contains(&keyid) {
            out.push(keyid);
        }
    }
    Ok(out)
}

/// Sign a directory response with every private key in `private_jwks_json`.
/// Returns `(Signature-Input, Signature)` with labels `binding0..`.
pub fn sign_directory_response(
    authority: &str,
    private_jwks_json: &str,
    created: i64,
    expires: i64,
) -> Result<(String, String)> {
    let authority = normalize_authority(authority)?;
    if expires <= created {
        return Err(CoreError::new(
            codes::INVALID_ARGUMENT,
            "expires must be > created",
        ));
    }
    let root = jwk::parse_object(private_jwks_json)?;
    let keys = root
        .get("keys")
        .and_then(Value::as_array)
        .filter(|k| !k.is_empty() && k.len() <= MAX_MEMBERS)
        .ok_or_else(|| {
            CoreError::new(codes::JWK_MALFORMED, "JWKS needs 1..=32 entries in 'keys'")
        })?;
    let mut inputs = Vec::with_capacity(keys.len());
    let mut signatures = Vec::with_capacity(keys.len());
    for (i, key) in keys.iter().enumerate() {
        let obj = key
            .as_object()
            .ok_or_else(|| CoreError::new(codes::JWK_MALFORMED, "JWK must be an object"))?;
        let signing = jwk::parse_ed25519_private(obj)?;
        let keyid = jwk::thumbprint_of(obj)?;
        let params_raw = format!(
            "{COVERED};created={created};expires={expires};keyid=\"{keyid}\";\
             alg=\"{ALG_ED25519}\";tag=\"{DIRECTORY_TAG}\""
        );
        let sig = signing.sign(base(&authority, &params_raw).as_bytes());
        inputs.push(format!("binding{i}={params_raw}"));
        signatures.push(format!("binding{i}=:{}:", b64::std_encode(&sig.to_bytes())));
    }
    Ok((inputs.join(", "), signatures.join(", ")))
}

#[cfg(test)]
#[path = "directory_tests.rs"]
mod tests;
