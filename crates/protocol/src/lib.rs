//! Shared D-Bus constants and serializable IPC messages for SideKernel.

use serde::{Deserialize, Serialize};
use sidekernel_core::{BackendKind, BootProgress, InstanceState, ShutdownMode};

/// Well-known system D-Bus name owned by `sidekerneld`.
pub const DBUS_SERVICE_NAME: &str = "org.sidekernel.Manager1";

/// Root D-Bus object path exposed by `sidekerneld`.
pub const DBUS_OBJECT_PATH: &str = "/org/sidekernel/Manager1";

/// Primary D-Bus interface name for OS lifecycle management.
pub const DBUS_INTERFACE_NAME: &str = "org.sidekernel.Manager1";

/// Polkit action ID required to start, stop, or reboot OS instances.
pub const POLKIT_ACTION_CONTROL: &str = "org.sidekernel.instance.control";

/// Polkit action ID required to assign exclusive PCI/GPU/storage hardware.
pub const POLKIT_ACTION_HARDWARE: &str = "org.sidekernel.hardware.assign";

/// Summary status returned over IPC for a managed profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonInstanceSummary {
    /// OS profile UUID.
    pub profile_id: String,
    /// Display name of the OS profile.
    pub profile_name: String,
    /// Active execution backend.
    pub backend: BackendKind,
    /// Current lifecycle state.
    pub state: InstanceState,
}

/// Request payload sent to start an OS instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartInstanceRequest {
    /// OS profile UUID to launch.
    pub profile_id: String,
}

/// Request payload sent to stop an OS instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopInstanceRequest {
    /// OS profile UUID to stop.
    pub profile_id: String,
    /// Graceful or forced shutdown mode.
    pub mode: ShutdownMode,
}

/// Asynchronous lifecycle event emitted by `sidekerneld`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DaemonEvent {
    /// Instance state changed.
    StateChanged {
        /// Profile identifier.
        profile_id: String,
        /// New lifecycle state.
        state: InstanceState,
    },
    /// Boot progress updated.
    BootProgress {
        /// Profile identifier.
        profile_id: String,
        /// Boot stage and fraction.
        progress: BootProgress,
    },
    /// Diagnostic error emitted for an instance.
    InstanceError {
        /// Profile identifier.
        profile_id: String,
        /// Human-readable error detail.
        message: String,
    },
}
