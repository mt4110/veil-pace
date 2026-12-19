#![forbid(unsafe_code)]
//! Pure core domain logic for `veil-pace`.
//!
//! This crate contains schemas, catalog definitions, deterministic virtual clock
//! scheduling, synthetic fixture generation, detection rules, independent
//! matching, scoring, comparison, and `wire-v1` protocol types.

pub mod catalog;
pub mod clock;
pub mod compare;
pub mod evidence;
pub mod fixtures;
pub mod matching;
pub mod rules;
pub mod schema;
pub mod score;
pub mod study;
pub mod wire;
