//! Pure-Rust Microsoft Fabric CLI core library (`streamline-fab-core`).
//!
//! Built to 100% command & type parity with `microsoft/fabric-cli` `v1.9.0`.

pub mod auth;
pub mod client;
pub mod config;
pub mod error;
pub mod ops;
pub mod path;
pub mod platform;
pub mod query;
pub mod types;

pub use error::{ErrorCode, FabError, FabResult};
pub use ops::FabContext;
pub use types::UPSTREAM_FAB_VERSION;
