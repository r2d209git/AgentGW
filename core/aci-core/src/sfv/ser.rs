//! RFC 8941 serialization helpers.

use super::{BareItem, Params};
use crate::b64;

/// Serialize a string as an SF string; `None` if it has non-printable/non-ASCII chars.
pub fn serialize_string(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        if !(' '..='~').contains(&c) {
            return None;
        }
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    Some(out)
}

/// Serialize a bare item; `None` if the value cannot be represented.
pub fn serialize_bare(item: &BareItem) -> Option<String> {
    match item {
        BareItem::Integer(i) => Some(i.to_string()),
        BareItem::Decimal(d) => d.is_finite().then(|| {
            let s = format!("{:.3}", d);
            let s = s.trim_end_matches('0');
            if s.ends_with('.') {
                format!("{s}0")
            } else {
                s.to_string()
            }
        }),
        BareItem::String(s) => serialize_string(s),
        BareItem::Token(t) => Some(t.clone()),
        BareItem::Bytes(b) => Some(format!(":{}:", b64::std_encode(b))),
        BareItem::Boolean(b) => Some(if *b { "?1".into() } else { "?0".into() }),
    }
}

/// Serialize parameters (`;k=v`, boolean true as bare `;k`).
pub fn serialize_params(params: &Params) -> Option<String> {
    let mut out = String::new();
    for (k, v) in params {
        out.push(';');
        out.push_str(k);
        if *v != BareItem::Boolean(true) {
            out.push('=');
            out.push_str(&serialize_bare(v)?);
        }
    }
    Some(out)
}
