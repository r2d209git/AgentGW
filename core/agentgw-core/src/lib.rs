//! AgentGW core primitives.
//!
//! Pure Rust, no I/O. Everything here is exposed to Python by the `agentgw-core-py`
//! crate (module `agentgw_core`). All fallible functions return [`CoreError`] whose
//! `code` is a stable machine-readable string (see the interface contract in
//! `docs/design/gateway-architecture.md`).

pub mod b64;
pub mod canon;
pub mod digest;
pub mod dpop;
pub mod error;
pub mod httpsig;
pub mod jcs;
pub mod jwk;
pub mod jws;
pub mod nonce;
pub mod ratelimit;
pub mod sfv;

pub use error::{CoreError, Result};
