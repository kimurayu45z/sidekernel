//! Installed OS profile, automatic OS type detection, and per-instance settings.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Automatically detected OS classification used purely to enrich icons and metadata.
///
/// Users never pick from hardcoded OS presets; SideKernel inspects installed disks or
/// ISO filenames/images and classifies them heuristically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DetectedOs {
    /// Microsoft Windows installation (e.g. Windows 11 / Windows 10).
    Windows,
    /// Linux distribution installation.
    Linux,
    /// FreeBSD / BSD family installation.
    Bsd,
    /// Unclassified or custom UEFI operating system.
    Unknown,
}

impl DetectedOs {
    /// Concise visual label for badge/metadata display.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Windows => "Windows",
            Self::Linux => "Linux",
            Self::Bsd => "BSD",
            Self::Unknown => "UEFI OS",
        }
    }

    /// Rich GNOME symbolic icon name matching the detected OS family.
    pub fn icon_name(&self) -> &'static str {
        match self {
            Self::Windows => "computer-symbolic",
            Self::Linux => "utilities-terminal-symbolic",
            Self::Bsd => "network-server-symbolic",
            Self::Unknown => "drive-harddisk-symbolic",
        }
    }

    /// Whether physical TPM 2.0 handoff should be enabled by default for this detected OS.
    pub fn prefers_tpm2(&self) -> bool {
        matches!(self, Self::Windows)
    }
}

/// Heuristically detects an OS family from an ISO filename, disk label, or volume path.
pub fn detect_os_from_hint(hint: &str) -> DetectedOs {
    let lower: String = hint.to_ascii_lowercase();
    if lower.contains("win11")
        || lower.contains("win10")
        || lower.contains("windows")
        || lower.contains("microsoft")
        || lower.contains("bootmgfw")
    {
        return DetectedOs::Windows;
    }
    if lower.contains("arch")
        || lower.contains("fedora")
        || lower.contains("ubuntu")
        || lower.contains("debian")
        || lower.contains("nixos")
        || lower.contains("cachy")
        || lower.contains("linux")
    {
        return DetectedOs::Linux;
    }
    if lower.contains("freebsd") || lower.contains("openbsd") || lower.contains("netbsd") {
        return DetectedOs::Bsd;
    }
    DetectedOs::Unknown
}

/// Derives a clean default display name from an ISO or disk path when the user leaves it blank.
pub fn derive_name_from_source(source: &BootSource, detected: &DetectedOs) -> String {
    let raw_path: &str = match source {
        BootSource::InstallIso { iso_path, .. } => iso_path.as_str(),
        BootSource::ExistingDisk { disk_path, .. } => disk_path.as_str(),
    };
    let lower: String = raw_path.to_ascii_lowercase();
    if lower.contains("win11") || lower.contains("windows 11") || lower.contains("windows11") {
        return String::from("Windows 11");
    }
    if lower.contains("win10") || lower.contains("windows 10") || lower.contains("windows10") {
        return String::from("Windows 10");
    }
    if let Some(stem) = std::path::Path::new(raw_path)
        .file_stem()
        .and_then(|s: &std::ffi::OsStr| s.to_str())
        && !stem.is_empty()
        && !raw_path.starts_with("/dev/")
    {
        return stem.replace(['_', '-'], " ");
    }
    detected.label().to_string()
}

/// How an installed OS is provisioned or booted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BootSource {
    /// Install a new OS from an ISO image onto a dedicated physical drive or disk image.
    InstallIso {
        /// Path to the installation ISO image.
        iso_path: String,
        /// Target disk path (dedicated physical block device or image path).
        target_disk_path: String,
        /// Target size in GiB when creating a disk image.
        virtual_disk_size_gib: u64,
    },
    /// Boot an existing OS installation (never mutated without explicit user consent).
    ExistingDisk {
        /// Block device or disk image path.
        disk_path: String,
        /// Explicit read-only guard until user confirms write access.
        read_only_probe: bool,
    },
}

/// Video presentation mode for the running OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DisplayMode {
    /// Render inside a native GTK4 / libadwaita window via DMA-BUF.
    Desktop,
    /// Drive an external monitor directly from a dedicated physical GPU.
    Direct,
}

/// Per-profile physical resource assignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceAllocation {
    /// Number of dedicated physical/logical CPUs assigned to the second OS.
    pub cpu_count: u32,
    /// Physical RAM assigned to the second OS in mebibytes (MiB).
    pub memory_mib: u64,
    /// Optional PCI address of a dedicated physical GPU.
    pub gpu_pci_address: Option<String>,
    /// Optional additional dedicated PCIe endpoint BDFs (e.g. isolated USB xHCI controller, NIC)
    /// leased exclusively to the second OS (`R41-P1-04`).
    #[serde(default)]
    pub extra_pci_addresses: Vec<String>,
    /// Opt-in Primary GPU Handoff mode: allows leasing the host's primary (`boot_vga=1`) GPU to
    /// the second OS. On 1-GPU hosts (or hosts without a KMS fallback GPU), `sidekerneld` pauses
    /// the display manager and resumes it on exit; on 2+ GPU hosts with an active KMS fallback
    /// GPU, `sidekerneld` fences the primary GPU via `driver_override` and brings GNOME back up on
    /// the secondary GPU while the second OS runs.
    #[serde(default, alias = "single_gpu_handoff")]
    pub primary_gpu_handoff: bool,
    /// Enable UEFI Secure Boot verification in the isolated EDK II payload.
    pub secure_boot: bool,
    /// Enable dedicated physical TPM 2.0 ownership.
    pub tpm2_enabled: bool,
}

/// Display preferences for an installed OS profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplaySettings {
    /// Desktop Mode (GTK window) or Direct Mode (external GPU monitor).
    pub mode: DisplayMode,
    /// Target horizontal resolution in pixels.
    pub width: u32,
    /// Target vertical resolution in pixels.
    pub height: u32,
    /// Target refresh rate in Hz.
    pub refresh_rate_hz: u32,
    /// Synchronize clipboard between GNOME Wayland and the second OS.
    pub clipboard_sharing: bool,
}

impl Default for DisplaySettings {
    fn default() -> Self {
        Self {
            mode: DisplayMode::Desktop,
            width: 1920,
            height: 1080,
            refresh_rate_hz: 60,
            clipboard_sharing: true,
        }
    }
}

/// Audio routing preferences for an installed OS profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioSettings {
    /// Route second OS audio output to host PipeWire.
    pub output_enabled: bool,
    /// Route host microphone input into the second OS.
    pub microphone_enabled: bool,
}

impl Default for AudioSettings {
    fn default() -> Self {
        Self {
            output_enabled: true,
            microphone_enabled: false,
        }
    }
}

/// Declarative configuration for a single installed OS entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsProfile {
    /// Stable unique identifier.
    pub id: String,
    /// User-visible name of this installed OS.
    pub name: String,
    /// Automatically detected OS family (used for rich icons/defaults, never a fixed preset lock).
    pub detected_os: DetectedOs,
    /// Provisioning and boot medium.
    pub boot_source: BootSource,
    /// Dedicated physical CPU, RAM, GPU, and firmware security allocation.
    pub resources: ResourceAllocation,
    /// Display mode, resolution, refresh rate, and clipboard sharing.
    pub display: DisplaySettings,
    /// PipeWire audio routing settings.
    pub audio: AudioSettings,
    /// Launch this OS automatically when the host session starts.
    pub autostart: bool,
}

impl OsProfile {
    /// Creates a new installed OS entry with a fresh UUID v4 identifier.
    pub fn new(
        name: String,
        detected_os: DetectedOs,
        boot_source: BootSource,
        resources: ResourceAllocation,
    ) -> Self {
        let id: String = Uuid::new_v4().to_string();
        let resolved_name: String = if name.trim().is_empty() {
            derive_name_from_source(&boot_source, &detected_os)
        } else {
            name.trim().to_string()
        };
        let mut display: DisplaySettings = DisplaySettings::default();
        if resources.primary_gpu_handoff {
            display.mode = DisplayMode::Direct;
        }
        Self {
            id,
            name: resolved_name,
            detected_os,
            boot_source,
            resources,
            display,
            audio: AudioSettings::default(),
            autostart: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_os_from_iso_or_disk_hint() {
        assert_eq!(
            detect_os_from_hint("/home/yu/Downloads/Win11_24H2_Japanese_x64.iso"),
            DetectedOs::Windows
        );
        assert_eq!(
            detect_os_from_hint("/home/yu/ISOs/archlinux-2026.12.01-x86_64.iso"),
            DetectedOs::Linux
        );
        assert_eq!(
            detect_os_from_hint("/home/yu/ISOs/FreeBSD-14.2-RELEASE.iso"),
            DetectedOs::Bsd
        );
        assert_eq!(detect_os_from_hint("/dev/nvme1n1"), DetectedOs::Unknown);
    }
}
