//! Error type shared by all core modules.

use std::fmt;

/// Error with a stable `code` (contract value) and a human-readable message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreError {
    pub code: &'static str,
    pub message: String,
}

pub type Result<T> = std::result::Result<T, CoreError>;

impl CoreError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for CoreError {}

/// Error codes (contract values).
pub mod codes {
    pub const SIGNATURE_MALFORMED: &str = "signature_malformed";
    pub const SIGNATURE_MISSING_COMPONENT: &str = "signature_missing_component";
    pub const SIGNATURE_EXPIRED: &str = "signature_expired";
    pub const SIGNATURE_UNKNOWN_KEY: &str = "signature_unknown_key";
    pub const SIGNATURE_UNSUPPORTED_ALG: &str = "signature_unsupported_alg";
    pub const SIGNATURE_INVALID: &str = "signature_invalid";
    pub const DIGEST_MALFORMED: &str = "digest_malformed";
    pub const DIGEST_UNSUPPORTED: &str = "digest_unsupported";
    pub const JWS_MALFORMED: &str = "jws_malformed";
    pub const JWS_UNSUPPORTED_ALG: &str = "jws_unsupported_alg";
    pub const JWS_UNKNOWN_KEY: &str = "jws_unknown_key";
    pub const JWS_INVALID: &str = "jws_invalid";
    pub const DPOP_MALFORMED: &str = "dpop_malformed";
    pub const DPOP_UNSUPPORTED_ALG: &str = "dpop_unsupported_alg";
    pub const DPOP_INVALID_SIGNATURE: &str = "dpop_invalid_signature";
    pub const DPOP_CLAIM_MISMATCH: &str = "dpop_claim_mismatch";
    pub const DPOP_EXPIRED: &str = "dpop_expired";
    pub const DPOP_ATH_MISMATCH: &str = "dpop_ath_mismatch";
    pub const DPOP_KEY_MISMATCH: &str = "dpop_key_mismatch";
    /// Additional (not per-function in the contract): bad JWK / JWKS input.
    pub const JWK_MALFORMED: &str = "jwk_malformed";
    /// Additional: input text is not valid JSON.
    pub const JSON_MALFORMED: &str = "json_malformed";
    /// Additional: invalid constructor/call argument (e.g. negative capacity).
    pub const INVALID_ARGUMENT: &str = "invalid_argument";
    /// Additional: OS randomness unavailable.
    pub const RANDOM_UNAVAILABLE: &str = "random_unavailable";
}
