//! Signed key directory response bindings (draft-meunier-http-message-signatures-directory).

use crate::IntoPyResult;
use agentgw_core::httpsig::directory::{self, Window};
use pyo3::prelude::*;

#[pyfunction]
#[pyo3(signature = (
    authority, signature_input, signature, jwks_json, now,
    max_validity_s=86400, clock_skew_s=60
))]
#[allow(clippy::too_many_arguments)]
pub fn verify_directory_signatures(
    py: Python<'_>,
    authority: &str,
    signature_input: &str,
    signature: &str,
    jwks_json: &str,
    now: i64,
    max_validity_s: i64,
    clock_skew_s: i64,
) -> PyResult<Vec<String>> {
    let window = Window {
        now,
        max_validity_s,
        clock_skew_s,
    };
    py.detach(|| {
        directory::verify_directory_signatures(
            authority,
            signature_input,
            signature,
            jwks_json,
            &window,
        )
    })
    .py_result(py)
}

#[pyfunction]
pub fn sign_directory_response(
    py: Python<'_>,
    authority: &str,
    private_jwks_json: &str,
    created: i64,
    expires: i64,
) -> PyResult<(String, String)> {
    py.detach(|| directory::sign_directory_response(authority, private_jwks_json, created, expires))
        .py_result(py)
}
