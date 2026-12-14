//! RFC 9421 component identifiers, component values and the signature base.

use crate::error::{codes, CoreError, Result};
use crate::sfv::{self, BareItem};
use std::collections::HashMap;

/// Derived components supported by this implementation.
pub const DERIVED: [&str; 4] = ["@method", "@authority", "@path", "@query"];

/// The request as seen by the verifier/signer. Header names are lowercase,
/// values are the combined raw field values.
#[derive(Debug, Clone, Default)]
pub struct Request {
    pub method: String,
    pub authority: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: HashMap<String, String>,
}

/// A covered component: name plus optional `key` parameter (dictionary member
/// selection, RFC 9421 §2.1.2). Other component parameters are unsupported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentId {
    pub name: String,
    pub key: Option<String>,
}

fn malformed(msg: impl Into<String>) -> CoreError {
    CoreError::new(codes::SIGNATURE_MALFORMED, msg)
}

fn missing(msg: impl Into<String>) -> CoreError {
    CoreError::new(codes::SIGNATURE_MISSING_COMPONENT, msg)
}

impl ComponentId {
    /// Build from a parsed SF item (an entry of the covered-components inner list).
    pub fn from_item(item: &sfv::Item) -> Result<Self> {
        let BareItem::String(name) = &item.bare else {
            return Err(malformed("component identifier must be a string"));
        };
        let mut key = None;
        for (pname, pvalue) in &item.params {
            match (pname.as_str(), pvalue) {
                ("key", BareItem::String(k)) => key = Some(k.clone()),
                _ => {
                    return Err(malformed(format!(
                        "unsupported component parameter '{pname}' on {name}"
                    )))
                }
            }
        }
        let id = Self {
            name: name.clone(),
            key,
        };
        id.validate()?;
        Ok(id)
    }

    /// Parse a caller-supplied identifier: a bare name (`@method`,
    /// `content-digest`) or SF item form (`"signature-agent";key="agent1"`).
    pub fn parse_str(text: &str) -> Result<Self> {
        if text.starts_with('"') {
            let item = sfv::parse_item(text)
                .map_err(|e| malformed(format!("bad component '{text}': {e}")))?;
            return Self::from_item(&item);
        }
        let id = Self {
            name: text.to_string(),
            key: None,
        };
        id.validate()?;
        Ok(id)
    }

    fn validate(&self) -> Result<()> {
        if self.name.starts_with('@') {
            if !DERIVED.contains(&self.name.as_str()) {
                return Err(malformed(format!(
                    "unsupported derived component {}",
                    self.name
                )));
            }
            if self.key.is_some() {
                return Err(malformed(
                    "'key' parameter is only valid on header components",
                ));
            }
            return Ok(());
        }
        let valid_header = !self.name.is_empty()
            && self.name.bytes().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&c)
            });
        if !valid_header {
            return Err(malformed(format!(
                "invalid header component name '{}'",
                self.name
            )));
        }
        Ok(())
    }

    /// Serialized identifier as it appears in the signature base.
    pub fn serialize(&self) -> Result<String> {
        let mut out = sfv::serialize_string(&self.name)
            .ok_or_else(|| malformed("unserializable component"))?;
        if let Some(key) = &self.key {
            let key = sfv::serialize_string(key)
                .ok_or_else(|| malformed("unserializable key parameter"))?;
            out.push_str(";key=");
            out.push_str(&key);
        }
        Ok(out)
    }
}

fn reject_line_breaks(what: &str, value: &str) -> Result<()> {
    if value.contains(['\r', '\n']) {
        return Err(malformed(format!("{what} contains a line break")));
    }
    Ok(())
}

/// Value of a component for the signature base.
pub fn component_value(req: &Request, id: &ComponentId) -> Result<String> {
    let value = match id.name.as_str() {
        "@method" => req.method.clone(),
        "@authority" => req.authority.to_ascii_lowercase(),
        "@path" if req.path.is_empty() => "/".to_string(),
        "@path" => req.path.clone(),
        "@query" => format!("?{}", req.query.as_deref().unwrap_or("")),
        name => header_value(req, name, id.key.as_deref())?,
    };
    reject_line_breaks(&id.name, &value)?;
    Ok(value)
}

fn header_value(req: &Request, name: &str, key: Option<&str>) -> Result<String> {
    let raw = req
        .headers
        .get(name)
        .ok_or_else(|| missing(format!("header '{name}' is covered but absent")))?
        .trim_matches([' ', '\t']);
    let Some(key) = key else {
        return Ok(raw.to_string());
    };
    let dict = sfv::parse_dictionary(raw)
        .map_err(|e| malformed(format!("header '{name}' is not a dictionary: {e}")))?;
    let entry = dict
        .into_iter()
        .find(|e| e.key == key)
        .ok_or_else(|| missing(format!("dictionary member '{key}' absent in '{name}'")))?;
    Ok(entry.raw.trim_end_matches([' ', '\t']).to_string())
}

/// Build the RFC 9421 signature base. `params_raw` is the serialized
/// inner list + parameters for this signature (the `@signature-params` value).
pub fn signature_base(
    req: &Request,
    components: &[ComponentId],
    params_raw: &str,
) -> Result<String> {
    reject_line_breaks("@signature-params", params_raw)?;
    let mut base = String::new();
    for (i, id) in components.iter().enumerate() {
        if components[..i].contains(id) {
            return Err(malformed(format!("duplicate component {}", id.name)));
        }
        base.push_str(&id.serialize()?);
        base.push_str(": ");
        base.push_str(&component_value(req, id)?);
        base.push('\n');
    }
    base.push_str("\"@signature-params\": ");
    base.push_str(params_raw);
    Ok(base)
}
