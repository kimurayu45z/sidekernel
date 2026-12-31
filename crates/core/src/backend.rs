//! Backend-agnostic execution contract (`ExecutionBackend`) and lifecycle state types.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::error::CoreError;
use crate::hardware::HardwareInventory;
use crate::profile::OsProfile;

/// Identifies an execution backend implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackendKind {
    /// Deterministic mock backend for UI development and automated tests.
    Mock,
    /// Zero-hypervisor bare-metal physical resource partitioning backend.
    Native,
}

impl BackendKind {
    /// Human-readable backend name.
    pub fn label(self) -> &'static str {
        match self {
            Self::Mock => "Mock",
            Self::Native => "Native (Bare-Metal)",
        }
    }
}

/// Capabilities declared by an execution backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendCapabilities {
    /// Backend identifier.
    pub kind: BackendKind,
    /// Supports 64-bit UEFI firmware boot.
    pub supports_uefi: bool,
    /// Supports isolated TPM 2.0 devices.
    pub supports_tpm2: bool,
    /// Supports exclusive PCI/GPU passthrough.
    pub supports_gpu_passthrough: bool,
    /// Supports Desktop Mode (windowed/fullscreen DMA-BUF frames).
    pub supports_desktop_mode: bool,
    /// Supports Direct Mode (external monitor driven directly by dedicated GPU).
    pub supports_direct_mode: bool,
    /// Supports pause/resume without full shutdown.
    pub supports_pause: bool,
}

/// Authoritative lifecycle state of an OS instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InstanceState {
    /// Configured but not running.
    Stopped,
    /// Boot sequence in progress.
    Starting,
    /// Guest OS is running.
    Running,
    /// Guest execution is paused.
    Paused,
    /// Graceful shutdown in progress.
    Stopping,
    /// Unrecoverable error occurred; requires reset.
    Failed,
}

impl std::fmt::Display for InstanceState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text: &str = match self {
            Self::Stopped => "Stopped",
            Self::Starting => "Starting",
            Self::Running => "Running",
            Self::Paused => "Paused",
            Self::Stopping => "Stopping",
            Self::Failed => "Failed",
        };
        f.write_str(text)
    }
}

/// Fine-grained boot phases reported during startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BootStage {
    /// Validating configuration and reserving host CPUs, RAM, and PCI leases.
    AllocatingResources,
    /// Initializing isolated UEFI firmware and TPM 2.0 state.
    InitializingFirmware,
    /// Launching the guest OS kernel.
    StartingKernel,
    /// Attaching DMA-BUF display, audio, and input channels.
    ConnectingDisplay,
    /// Guest OS is ready for user interaction.
    Ready,
}

/// Progress update emitted during `ExecutionBackend::start`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BootProgress {
    /// Current boot stage.
    pub stage: BootStage,
    /// Normalized progress fraction in `[0.0, 1.0]`.
    pub fraction: f64,
}

/// Handle returned when an instance begins or finishes launching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceHandle {
    /// Profile / instance identifier.
    pub profile_id: String,
    /// Backend managing this instance.
    pub backend: BackendKind,
}

/// Snapshot of a managed instance's runtime status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceStatus {
    /// Profile identifier.
    pub profile_id: String,
    /// Active execution backend.
    pub backend: BackendKind,
    /// Current lifecycle state.
    pub state: InstanceState,
    /// Active framebuffer width, if running.
    pub display_width: u32,
    /// Active framebuffer height, if running.
    pub display_height: u32,
    /// Optional diagnostic message when in `Failed` state.
    pub last_error: Option<String>,
}

/// Shutdown policy for stopping a running OS instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShutdownMode {
    /// Request an ACPI / guest-cooperative orderly shutdown.
    Graceful,
    /// Immediately halt CPUs, fence DMA, and reset assigned hardware.
    Force,
}

/// Key press or release transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyState {
    /// Key pressed down.
    Pressed,
    /// Key released.
    Released,
}

/// Pointer button identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MouseButton {
    /// Primary (left) button.
    Primary,
    /// Secondary (right) button.
    Secondary,
    /// Middle button.
    Middle,
}

/// Backend-agnostic input event forwarded from the desktop viewport.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum InputEvent {
    /// Absolute pointer motion in guest framebuffer coordinates.
    PointerMove {
        /// Horizontal pixel position.
        x: f64,
        /// Vertical pixel position.
        y: f64,
    },
    /// Pointer button press or release.
    PointerButton {
        /// Button identifier.
        button: MouseButton,
        /// Press or release state.
        pressed: bool,
        /// Horizontal pixel position.
        x: f64,
        /// Vertical pixel position.
        y: f64,
    },
    /// Hardware-independent key event (Linux evdev / hardware keycode).
    Key {
        /// Hardware keycode.
        keycode: u32,
        /// Optional UTF-8 character representation for mock/diagnostics.
        label: Option<String>,
        /// Pressed or released.
        state: KeyState,
    },
    /// Request guest display resize.
    ResizeDisplay {
        /// New width in pixels.
        width: u32,
        /// New height in pixels.
        height: u32,
    },
}

/// Severity of a profile validation finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValidationSeverity {
    /// Non-blocking warning.
    Warning,
    /// Blocking configuration or hardware error.
    Error,
}

/// Single diagnostic issue produced during pre-flight validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationIssue {
    /// Issue severity.
    pub severity: ValidationSeverity,
    /// Stable diagnostic code.
    pub code: String,
    /// Human-readable description.
    pub message: String,
}

/// Aggregate result of validating a profile against host hardware and backend capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
    /// All warnings and errors found.
    pub issues: Vec<ValidationIssue>,
}

impl ValidationReport {
    /// Returns an empty passing validation report.
    pub fn ok() -> Self {
        Self {
            issues: Vec::<ValidationIssue>::new(),
        }
    }

    /// Returns true if no blocking errors were found.
    pub fn is_valid(&self) -> bool {
        let has_error: bool = self
            .issues
            .iter()
            .any(|issue: &ValidationIssue| issue.severity == ValidationSeverity::Error);
        !has_error
    }
}

/// Pluggable execution backend abstraction implemented by Mock and Native backends.
#[async_trait]
pub trait ExecutionBackend: Send + Sync {
    /// Returns the backend identifier.
    fn kind(&self) -> BackendKind;

    /// Returns declared backend capabilities.
    fn capabilities(&self) -> BackendCapabilities;

    /// Validates an OS profile against host hardware and backend constraints.
    fn validate_profile(
        &self,
        profile: &OsProfile,
        inventory: &HardwareInventory,
    ) -> ValidationReport;

    /// Starts the specified OS profile, streaming boot progress notifications.
    async fn start(
        &self,
        profile: &OsProfile,
        progress_tx: Option<mpsc::Sender<BootProgress>>,
    ) -> Result<InstanceHandle, CoreError>;

    /// Stops a running OS instance using graceful or forced shutdown.
    async fn stop(&self, profile_id: &str, mode: ShutdownMode) -> Result<(), CoreError>;

    /// Reboots a running OS instance.
    async fn reboot(&self, profile_id: &str) -> Result<(), CoreError>;

    /// Queries the current status of a profile instance.
    async fn status(&self, profile_id: &str) -> Result<InstanceStatus, CoreError>;

    /// Forwards an input or display-resize event to a running instance.
    async fn send_input(&self, profile_id: &str, event: InputEvent) -> Result<(), CoreError>;
}
