//! RFC 9449 DPoP bindings.

use crate::IntoPyResult;
use agentgw_core::dpop::{self, DpopSignOptions, DpopVerifyOptions};
use pyo3::prelude::*;
use pyo3::types::PyDict;

#[pyfunction]
#[pyo3(signature = (proof, method, htu, now, max_age_s, access_token, expected_jkt, allowed_algs))]
#[allow(clippy::too_many_arguments)]
pub fn verify_dpop_proof<'py>(
    py: Python<'py>,
    proof: &str,
    method: String,
    htu: String,
    now: i64,
    max_age_s: i64,
    access_token: Option<String>,
    expected_jkt: Option<String>,
    allowed_algs: Vec<String>,
) -> PyResult<Bound<'py, PyDict>> {
    let opts = DpopVerifyOptions {
        method,
        htu,
        now,
        max_age_s,
        access_token,
        expected_jkt,
        allowed_algs,
    };
    let v = py
        .detach(|| dpop::verify_dpop_proof(proof, &opts))
        .py_result(py)?;
    let out = PyDict::new(py);
    out.set_item("jti", v.jti)?;
    out.set_item("jkt", v.jkt)?;
    out.set_item("iat", v.iat)?;
    out.set_item("htm", v.htm)?;
    out.set_item("htu", v.htu)?;
    out.set_item("nonce", v.nonce)?;
    Ok(out)
}

#[pyfunction]
#[pyo3(signature = (private_jwk_json, method, htu, iat, jti, access_token=None, nonce=None))]
#[allow(clippy::too_many_arguments)]
pub fn sign_dpop_proof(
    py: Python<'_>,
    private_jwk_json: &str,
    method: String,
    htu: String,
    iat: i64,
    jti: String,
    access_token: Option<String>,
    nonce: Option<String>,
) -> PyResult<String> {
    let opts = DpopSignOptions {
        method,
        htu,
        iat,
        jti,
        access_token,
        nonce,
    };
    py.detach(|| dpop::sign_dpop_proof(private_jwk_json, &opts))
        .py_result(py)
}
