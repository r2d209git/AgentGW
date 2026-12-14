//! RFC 9421 HTTP Message Signatures, Web Bot Auth profile (Ed25519 only).

mod components;
pub mod directory;

pub use components::{component_value, signature_base, ComponentId, Request, DERIVED};

use crate::b64;
use crate::error::{codes, CoreError, Result};
use crate::jwk::{self, PublicKey};
use crate::sfv::{self, param, BareItem, DictEntry, Member};
use ed25519_dalek::{Signature, Signer};

pub const WEB_BOT_AUTH_TAG: &str = "web-bot-auth";
pub const ALG_ED25519: &str = "ed25519";
/// Upper bound on covered components (bounds pre-authentication work).
pub const MAX_COMPONENTS: usize = 64;
/// Upper bound on nonce length in bytes (bounds replay-cache key size).
pub const MAX_NONCE_LEN: usize = 256;

/// Verification inputs other than the request itself.
#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub jwks_json: String,
    pub now: i64,
    pub max_age_s: i64,
    pub required_components: Vec<String>,
    pub label: Option<String>,
}

/// Successfully verified signature metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub label: String,
    pub keyid: String,
    pub alg: String,
    pub created: i64,
    pub expires: Option<i64>,
    pub nonce: Option<String>,
    pub tag: Option<String>,
    /// Covered component names (without parameters), in signed order.
    pub components: Vec<String>,
}

/// Signing inputs other than the request itself.
#[derive(Debug, Clone)]
pub struct SignOptions {
    pub components: Vec<String>,
    pub private_jwk_json: String,
    pub created: i64,
    pub expires: Option<i64>,
    pub nonce: Option<String>,
    pub tag: Option<String>,
    pub label: String,
}

fn err(code: &'static str, msg: impl Into<String>) -> CoreError {
    CoreError::new(code, msg)
}

/// Parsed signature parameters of one Signature-Input member.
struct SigParams {
    components: Vec<ComponentId>,
    created: i64,
    expires: Option<i64>,
    keyid: String,
    alg: Option<String>,
    nonce: Option<String>,
    tag: Option<String>,
}

fn int_param(params: &sfv::Params, name: &str) -> Result<Option<i64>> {
    match param(params, name) {
        None => Ok(None),
        Some(BareItem::Integer(i)) => Ok(Some(*i)),
        Some(_) => Err(err(
            codes::SIGNATURE_MALFORMED,
            format!("'{name}' must be an integer"),
        )),
    }
}

fn str_param(params: &sfv::Params, name: &str) -> Result<Option<String>> {
    match param(params, name) {
        None => Ok(None),
        Some(BareItem::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(err(
            codes::SIGNATURE_MALFORMED,
            format!("'{name}' must be a string"),
        )),
    }
}

fn parse_sig_params(entry: &DictEntry) -> Result<SigParams> {
    let Member::InnerList(items, params) = &entry.member else {
        return Err(err(
            codes::SIGNATURE_MALFORMED,
            "Signature-Input member must be an inner list",
        ));
    };
    if items.len() > MAX_COMPONENTS {
        let msg = format!("more than {MAX_COMPONENTS} covered components");
        return Err(err(codes::SIGNATURE_MALFORMED, msg));
    }
    let components = items
        .iter()
        .map(ComponentId::from_item)
        .collect::<Result<Vec<_>>>()?;
    if components
        .iter()
        .enumerate()
        .any(|(i, c)| components[..i].contains(c))
    {
        return Err(err(
            codes::SIGNATURE_MALFORMED,
            "duplicate covered component",
        ));
    }
    Ok(SigParams {
        components,
        created: int_param(params, "created")?.ok_or_else(|| {
            err(
                codes::SIGNATURE_MALFORMED,
                "'created' parameter is required",
            )
        })?,
        expires: int_param(params, "expires")?,
        keyid: str_param(params, "keyid")?
            .ok_or_else(|| err(codes::SIGNATURE_MALFORMED, "'keyid' parameter is required"))?,
        alg: str_param(params, "alg")?,
        nonce: str_param(params, "nonce")?
            .map(|n| {
                if n.len() > MAX_NONCE_LEN {
                    Err(err(
                        codes::SIGNATURE_MALFORMED,
                        format!("nonce longer than {MAX_NONCE_LEN} bytes"),
                    ))
                } else {
                    Ok(n)
                }
            })
            .transpose()?,
        tag: str_param(params, "tag")?,
    })
}

fn select_entry<'a>(inputs: &'a [DictEntry], label: Option<&str>) -> Result<&'a DictEntry> {
    let found = match label {
        Some(l) => inputs.iter().find(|e| e.key == l),
        None => inputs
            .iter()
            .find(|e| matches!(&e.member, Member::InnerList(_, p) if param(p, "tag") == Some(&BareItem::String(WEB_BOT_AUTH_TAG.into()))))
            .or_else(|| inputs.first()),
    };
    found.ok_or_else(|| {
        err(
            codes::SIGNATURE_MALFORMED,
            "no matching signature label in Signature-Input",
        )
    })
}

fn signature_bytes(signature: &str, label: &str) -> Result<Vec<u8>> {
    let dict = sfv::parse_dictionary(signature).map_err(|e| {
        err(
            codes::SIGNATURE_MALFORMED,
            format!("invalid Signature header: {e}"),
        )
    })?;
    let entry = dict.into_iter().find(|e| e.key == label).ok_or_else(|| {
        err(
            codes::SIGNATURE_MALFORMED,
            format!("label '{label}' missing in Signature"),
        )
    })?;
    match entry.member {
        Member::Item(sfv::Item {
            bare: BareItem::Bytes(b),
            ..
        }) => Ok(b),
        _ => Err(err(
            codes::SIGNATURE_MALFORMED,
            "Signature member must be a byte sequence",
        )),
    }
}

fn check_time(p: &SigParams, now: i64, max_age_s: i64) -> Result<()> {
    if now.abs_diff(p.created) > max_age_s.max(0).unsigned_abs() {
        return Err(err(
            codes::SIGNATURE_EXPIRED,
            format!("created={} outside +/-{max_age_s}s of now={now}", p.created),
        ));
    }
    if let Some(expires) = p.expires {
        if expires <= now {
            return Err(err(
                codes::SIGNATURE_EXPIRED,
                format!("expired at {expires}"),
            ));
        }
    }
    Ok(())
}

fn find_key(jwks_json: &str, keyid: &str) -> Result<ed25519_dalek::VerifyingKey> {
    let entries = jwk::parse_jwks(jwks_json).map_err(|e| {
        err(
            codes::SIGNATURE_UNKNOWN_KEY,
            format!("unusable JWKS: {}", e.message),
        )
    })?;
    let entry = entries
        .into_iter()
        .find(|e| e.thumbprint == keyid)
        .ok_or_else(|| {
            err(
                codes::SIGNATURE_UNKNOWN_KEY,
                format!("no key with thumbprint '{keyid}'"),
            )
        })?;
    match entry.key {
        PublicKey::Ed25519(vk) => Ok(vk),
        PublicKey::P256(_) => Err(err(
            codes::SIGNATURE_UNSUPPORTED_ALG,
            "only Ed25519 keys are supported",
        )),
    }
}

/// Verify an RFC 9421 signature (see the contract for semantics).
pub fn verify(
    req: &Request,
    signature_input: &str,
    signature: &str,
    opts: &VerifyOptions,
) -> Result<Verified> {
    let inputs = sfv::parse_dictionary(signature_input).map_err(|e| {
        err(
            codes::SIGNATURE_MALFORMED,
            format!("invalid Signature-Input: {e}"),
        )
    })?;
    let entry = select_entry(&inputs, opts.label.as_deref())?;
    let params = parse_sig_params(entry)?;
    let sig = signature_bytes(signature, &entry.key)?;
    let names: Vec<String> = params.components.iter().map(|c| c.name.clone()).collect();
    if let Some(absent) = opts.required_components.iter().find(|r| !names.contains(r)) {
        return Err(err(
            codes::SIGNATURE_MISSING_COMPONENT,
            format!("required component '{absent}' not covered"),
        ));
    }
    check_time(&params, opts.now, opts.max_age_s)?;
    if let Some(alg) = params.alg.as_deref().filter(|a| *a != ALG_ED25519) {
        return Err(err(
            codes::SIGNATURE_UNSUPPORTED_ALG,
            format!("alg '{alg}' not supported"),
        ));
    }
    let key = find_key(&opts.jwks_json, &params.keyid)?;
    let base = signature_base(req, &params.components, &entry.raw)?;
    let sig = Signature::from_slice(&sig)
        .map_err(|_| err(codes::SIGNATURE_INVALID, "signature must be 64 bytes"))?;
    key.verify_strict(base.as_bytes(), &sig)
        .map_err(|_| err(codes::SIGNATURE_INVALID, "signature verification failed"))?;
    Ok(Verified {
        label: entry.key.clone(),
        keyid: params.keyid,
        alg: ALG_ED25519.to_string(),
        created: params.created,
        expires: params.expires,
        nonce: params.nonce,
        tag: params.tag,
        components: names,
    })
}

fn is_valid_label(label: &str) -> bool {
    let mut bytes = label.bytes();
    matches!(bytes.next(), Some(c) if c.is_ascii_lowercase() || c == b'*')
        && bytes.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-.*".contains(&c))
}

/// Serialize `(<components>);created=..;expires=..;nonce=..;keyid=..;alg=..;tag=..`.
fn serialize_sig_params(
    components: &[ComponentId],
    opts: &SignOptions,
    keyid: &str,
) -> Result<String> {
    let ids = components
        .iter()
        .map(ComponentId::serialize)
        .collect::<Result<Vec<_>>>()?;
    let mut params: sfv::Params = vec![("created".into(), BareItem::Integer(opts.created))];
    if let Some(expires) = opts.expires {
        params.push(("expires".into(), BareItem::Integer(expires)));
    }
    if let Some(nonce) = &opts.nonce {
        params.push(("nonce".into(), BareItem::String(nonce.clone())));
    }
    params.push(("keyid".into(), BareItem::String(keyid.to_string())));
    params.push(("alg".into(), BareItem::String(ALG_ED25519.into())));
    if let Some(tag) = &opts.tag {
        params.push(("tag".into(), BareItem::String(tag.clone())));
    }
    let params = sfv::serialize_params(&params).ok_or_else(|| {
        err(
            codes::SIGNATURE_MALFORMED,
            "nonce/tag must be printable ASCII",
        )
    })?;
    Ok(format!("({}){params}", ids.join(" ")))
}

/// Sign a request. Returns `(signature_input_value, signature_value)`;
/// keyid is the RFC 7638 thumbprint of the key, alg is `ed25519`.
pub fn sign(req: &Request, opts: &SignOptions) -> Result<(String, String)> {
    if !is_valid_label(&opts.label) {
        return Err(err(
            codes::SIGNATURE_MALFORMED,
            format!("invalid label '{}'", opts.label),
        ));
    }
    let jwk_obj = jwk::parse_object(&opts.private_jwk_json)?;
    let signing = jwk::parse_ed25519_private(&jwk_obj)?;
    let keyid = jwk::thumbprint_of(&jwk_obj)?;
    let components = opts
        .components
        .iter()
        .map(|c| ComponentId::parse_str(c))
        .collect::<Result<Vec<_>>>()?;
    let params_raw = serialize_sig_params(&components, opts, &keyid)?;
    let base = signature_base(req, &components, &params_raw)?;
    let signature = signing.sign(base.as_bytes());
    Ok((
        format!("{}={params_raw}", opts.label),
        format!(
            "{}=:{}:",
            opts.label,
            b64::std_encode(&signature.to_bytes())
        ),
    ))
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_more;
