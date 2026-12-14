//! Isolated synthetic worker library for `veil-pace`.
//!
//! Exposes shared replay, adapter, and sandbox helpers needed by `pace-worker`
//! and the isolated `T` test fixture binary.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod adapters;
pub mod replay;
pub mod sandbox;

/// Returns the crate version string for `pace-worker`.
#[must_use]
pub const fn worker_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
