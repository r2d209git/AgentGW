//! RFC 9421 bindings.

use crate::IntoPyResult;
use agentgw_core::error::codes;
use agentgw_core::httpsig::{self, Request, SignOptions, VerifyOptions};
use agentgw_core::CoreError;
use pyo3::prelude::*;
use pyo3::types::PyDict;
use std::collections::HashMap;

fn build_request(
    method: String,
    authority: String,
    path: String,
    query: Option<String>,
    headers: HashMap<String, String>,
) -> agentgw_core::Result<Request> {
    let mut lowered = HashMap::with_capacity(headers.len());
    for (name, value) in headers {
        let name = name.to_ascii_lowercase();
        if lowered.contains_key(&name) {
            let msg = format!("header '{name}' given more than once (case-insensitive)");
            return Err(CoreError::new(codes::SIGNATURE_MALFORMED, msg));
        }
        lowered.insert(name, value);
    }
    Ok(Request {
        method,
        authority,
        path,
        query,
        headers: lowered,
    })
}

#[pyfunction]
#[pyo3(signature = (
    method, authority, path, query, headers, signature_input, signature,
    jwks_json, now, max_age_s, required_components, label=None
))]
#[allow(clippy::too_many_arguments)]
pub fn verify_http_signature<'py>(
    py: Python<'py>,
    method: String,
    authority: String,
    path: String,
    query: Option<String>,
    headers: HashMap<String, String>,
    signature_input: &str,
    signature: &str,
    jwks_json: String,
    now: i64,
    max_age_s: i64,
    required_components: Vec<String>,
    label: Option<String>,
) -> PyResult<Bound<'py, PyDict>> {
    let req = build_request(method, authority, path, query, headers).py_result(py)?;
    let opts = VerifyOptions {
        jwks_json,
        now,
        max_age_s,
        required_components,
        label,
    };
    let v = py
        .detach(|| httpsig::verify(&req, signature_input, signature, &opts))
        .py_result(py)?;
    let out = PyDict::new(py);
    out.set_item("label", v.label)?;
    out.set_item("keyid", v.keyid)?;
    out.set_item("alg", v.alg)?;
    out.set_item("created", v.created)?;
    out.set_item("expires", v.expires)?;
    out.set_item("nonce", v.nonce)?;
    out.set_item("tag", v.tag)?;
    out.set_item("components", v.components)?;
    Ok(out)
}

#[pyfunction]
#[pyo3(signature = (
    method, authority, path, query, headers, components, private_jwk_json,
    created, expires, nonce, tag=Some("web-bot-auth".to_string()), label="sig1".to_string()
))]
#[allow(clippy::too_many_arguments)]
pub fn sign_http_signature(
    py: Python<'_>,
    method: String,
    authority: String,
    path: String,
    query: Option<String>,
    headers: HashMap<String, String>,
    components: Vec<String>,
    private_jwk_json: String,
    created: i64,
    expires: Option<i64>,
    nonce: Option<String>,
    tag: Option<String>,
    label: String,
) -> PyResult<(String, String)> {
    let req = build_request(method, authority, path, query, headers).py_result(py)?;
    let opts = SignOptions {
        components,
        private_jwk_json,
        created,
        expires,
        nonce,
        tag,
        label,
    };
    py.detach(|| httpsig::sign(&req, &opts)).py_result(py)
}
