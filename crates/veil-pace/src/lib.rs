//! Supervisor and CLI library for `veil-pace`.

pub mod guard;
pub mod input;
#[cfg(target_os = "linux")]
pub mod launcher;
pub mod report;
pub mod storage;
pub mod study;
pub mod supervisor;
