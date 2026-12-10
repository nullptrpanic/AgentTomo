//! Cross-platform shared foundation for AgentTomo access engines, gateway, and Playground.
//!
//! Keep this crate free of Linux/kernel (`nix`, `ptrace`, `seccomp`), Docker,
//! and host Web server dependencies so every access crate (`box`, `http`, ...),
//! host gateway (`gateway`), and UI control plane (`playground`) can share one
//! clean foundation.
pub mod content_encoding;
pub mod fact;
pub mod limits;
pub mod observer;
pub mod protocol;
#[cfg(feature = "proxy")]
pub mod proxy;
pub mod sample;
pub mod session;
#[cfg(feature = "storage")]
pub mod storage;
pub mod store;
pub mod trajectory;
pub mod workspace;
