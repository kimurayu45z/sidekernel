//! Backend-agnostic domain models, configuration, and execution contracts for SideKernel.

pub mod backend;
pub mod config;
pub mod error;
pub mod hardware;
pub mod profile;

pub use backend::{
    BackendCapabilities, BackendKind, BootProgress, BootStage, ExecutionBackend, InputEvent,
    InstanceHandle, InstanceState, InstanceStatus, KeyState, MouseButton, ShutdownMode,
    ValidationIssue, ValidationReport, ValidationSeverity,
};
pub use config::{AppConfig, CloseBehavior, ConfigStore, LanguagePreference};
pub use error::CoreError;
pub use hardware::{
    CpuTopology, GpuDevice, HardwareInventory, HostAcpiTpm2Info, NetworkControllerDevice,
    NetworkControllerKind, StorageDevice, StorageTransport, UsbControllerDevice,
    parse_acpi_tpm2_table, parse_linux_cpulist,
};
pub use profile::{
    AudioSettings, BootSource, DetectedOs, DisplayMode, DisplaySettings, OsProfile,
    ResourceAllocation, detect_os_from_hint,
};
