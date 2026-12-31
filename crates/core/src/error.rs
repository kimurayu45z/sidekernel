//! Domain error types shared across SideKernel crates.

use thiserror::Error;

/// Unified error type for SideKernel domain and backend operations.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Requested OS profile does not exist.
    #[error("profile not found: {0}")]
    ProfileNotFound(String),

    /// Requested instance is not running or cannot be found.
    #[error("instance not found: {0}")]
    InstanceNotFound(String),

    /// Invalid lifecycle transition attempted.
    #[error("invalid state transition from {from} to {to}")]
    InvalidStateTransition {
        /// Current state name.
        from: String,
        /// Target state name.
        to: String,
    },

    /// Resource allocation conflict or insufficient host resources.
    #[error("resource unavailable: {0}")]
    ResourceUnavailable(String),

    /// Configuration validation failed.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// Backend is intentionally unsupported on this host or build phase.
    #[error("backend unsupported: {0}")]
    UnsupportedBackend(String),

    /// Feature or backend is scheduled for a later phase.
    #[error("not yet implemented: {0}")]
    NotImplemented(String),

    /// I/O failure while reading or persisting configuration or sysfs data.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Serialization or deserialization error.
    #[error("serialization error: {0}")]
    Serialization(String),
}
