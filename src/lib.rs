#![forbid(unsafe_code)]

//! Internal library target for `secondchair`.
//!
//! Exposed strictly for the CLI binary and integration tests; `secondchair`
//! does not provide a stable third-party Rust library API until `1.0`.

pub mod cli;
pub mod clock;
pub mod compiler;
pub mod config;
pub mod duration;
pub mod env;
pub mod error;
pub mod github;
pub mod local;
pub mod pr;
pub mod quota;
pub mod types;
