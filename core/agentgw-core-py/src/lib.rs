//! Python module `agentgw_core`: thin PyO3 wrapper over the `agentgw-core` crate.
//!
//! All crypto/parsing work runs with the GIL released (`Python::detach`).
//! Errors surface as `agentgw_core.AciCoreError` (a `ValueError`) with `.code`.

use agentgw_core::{canon, digest, jwk, jws, CoreError};
use pyo3::create_exception;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

mod directory;
mod dpop;
mod httpsig;
mod state;

create_exception!(
    agentgw_core,
    AciCoreError,
    PyValueError,
    "Error raised by agentgw_core; `.code` holds a stable error code."
);

/// Convert a core error into `AciCoreError` with its `.code` attribute set.
pub(crate) fn to_py_err(py: Python<'_>, e: CoreError) -> PyErr {
    let err = AciCoreError::new_err(e.message);
    // Setting an attribute on a fresh exception instance cannot meaningfully fail.
    let _ = err.value(py).setattr("code", e.code);
    err
}

pub(crate) trait IntoPyResult<T> {
    fn py_result(self, py: Python<'_>) -> PyResult<T>;
}

impl<T> IntoPyResult<T> for agentgw_core::Result<T> {
    fn py_result(self, py: Python<'_>) -> PyResult<T> {
        self.map_err(|e| to_py_err(py, e))
    }
}

#[pyfunction]
fn content_digest(py: Python<'_>, body: &[u8]) -> String {
    py.detach(|| digest::content_digest(body))
}

#[pyfunction]
fn verify_content_digest(py: Python<'_>, header: &str, body: &[u8]) -> PyResult<bool> {
    py.detach(|| digest::verify_content_digest(header, body))
        .py_result(py)
}

#[pyfunction]
fn jwk_thumbprint(py: Python<'_>, jwk_json: &str) -> PyResult<String> {
    jwk::jwk_thumbprint(jwk_json).py_result(py)
}

#[pyfunction]
#[pyo3(signature = (kid=None))]
fn generate_ed25519_jwk(py: Python<'_>, kid: Option<&str>) -> PyResult<String> {
    jwk::generate_ed25519_jwk(kid).py_result(py)
}

#[pyfunction]
fn public_jwk(py: Python<'_>, private_jwk_json: &str) -> PyResult<String> {
    jwk::public_jwk(private_jwk_json).py_result(py)
}

#[pyfunction]
#[pyo3(signature = (payload, private_jwk_json, typ=None))]
fn jws_sign(
    py: Python<'_>,
    payload: &[u8],
    private_jwk_json: &str,
    typ: Option<&str>,
) -> PyResult<String> {
    py.detach(|| jws::jws_sign(payload, private_jwk_json, typ))
        .py_result(py)
}

#[pyfunction]
fn jws_verify<'py>(
    py: Python<'py>,
    token: &str,
    jwks_json: &str,
    allowed_algs: Vec<String>,
) -> PyResult<(String, Bound<'py, PyBytes>)> {
    let (header, payload) = py
        .detach(|| jws::jws_verify(token, jwks_json, &allowed_algs))
        .py_result(py)?;
    Ok((header, PyBytes::new(py, &payload)))
}

#[pyfunction]
fn canonical_json(py: Python<'_>, json_text: &str) -> PyResult<String> {
    py.detach(|| canon::canonical_json(json_text)).py_result(py)
}

#[pyfunction]
fn sha256_hex(py: Python<'_>, data: &[u8]) -> String {
    py.detach(|| canon::sha256_hex(data))
}

#[pyfunction]
fn sha256_b64url(py: Python<'_>, data: &[u8]) -> String {
    py.detach(|| canon::sha256_b64url(data))
}

#[pymodule]
#[pyo3(name = "agentgw_core")]
fn agentgw_core_module(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("AciCoreError", m.py().get_type::<AciCoreError>())?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add_function(wrap_pyfunction!(httpsig::verify_http_signature, m)?)?;
    m.add_function(wrap_pyfunction!(httpsig::sign_http_signature, m)?)?;
    m.add_function(wrap_pyfunction!(dpop::verify_dpop_proof, m)?)?;
    m.add_function(wrap_pyfunction!(dpop::sign_dpop_proof, m)?)?;
    m.add_function(wrap_pyfunction!(directory::verify_directory_signatures, m)?)?;
    m.add_function(wrap_pyfunction!(directory::sign_directory_response, m)?)?;
    m.add_function(wrap_pyfunction!(content_digest, m)?)?;
    m.add_function(wrap_pyfunction!(verify_content_digest, m)?)?;
    m.add_function(wrap_pyfunction!(jwk_thumbprint, m)?)?;
    m.add_function(wrap_pyfunction!(generate_ed25519_jwk, m)?)?;
    m.add_function(wrap_pyfunction!(public_jwk, m)?)?;
    m.add_function(wrap_pyfunction!(jws_sign, m)?)?;
    m.add_function(wrap_pyfunction!(jws_verify, m)?)?;
    m.add_function(wrap_pyfunction!(canonical_json, m)?)?;
    m.add_function(wrap_pyfunction!(sha256_hex, m)?)?;
    m.add_function(wrap_pyfunction!(sha256_b64url, m)?)?;
    m.add_class::<state::RateLimiter>()?;
    m.add_class::<state::NonceCache>()?;
    Ok(())
}
