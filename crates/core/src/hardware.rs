//! Host hardware inventory domain types (backend-agnostic, read-only representation).

use serde::{Deserialize, Serialize};

/// Summary of host CPU topology.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuTopology {
    /// Human-readable CPU model string (e.g. "12th Gen Intel(R) Core(TM) i7-12700F").
    pub model_name: String,
    /// Total logical threads visible to the host OS.
    pub logical_cpus: u32,
    /// Physical cores count.
    pub physical_cores: u32,
    /// Whether hardware virtualization extensions (VT-x / AMD-V) are present.
    pub hardware_virt_supported: bool,
    /// Whether an IOMMU (VT-d / AMD-Vi) is active with populated groups.
    pub iommu_enabled: bool,
}

/// Physical PCI GPU detected on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuDevice {
    /// Canonical PCI address (e.g. "0000:01:00.0").
    pub pci_address: String,
    /// PCI vendor ID (e.g. 0x10de for NVIDIA).
    pub vendor_id: u16,
    /// PCI device ID.
    pub device_id: u16,
    /// Human-readable vendor name.
    pub vendor_name: String,
    /// Human-readable device label.
    pub display_name: String,
    /// Currently bound Linux kernel driver, if any.
    pub bound_driver: Option<String>,
    /// IOMMU group ID, if IOMMU is active.
    pub iommu_group: Option<u32>,
    /// True if this GPU is the host's primary boot/compositor GPU and must stay protected.
    pub is_primary_host_gpu: bool,
    /// True if all sibling devices in the same IOMMU group are safe to pass through together.
    pub passthrough_eligible: bool,
}

/// Storage bus transport type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageTransport {
    /// NVMe over PCIe.
    Nvme,
    /// SATA / AHCI.
    Sata,
    /// USB or external drive.
    Usb,
    /// Virtual or unknown transport.
    Other,
}

/// Physical block storage device detected on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageDevice {
    /// Device path (e.g. "/dev/nvme0n1").
    pub device_path: String,
    /// Model name reported by sysfs.
    pub model: String,
    /// Capacity in gibibytes (GiB).
    pub size_gib: u64,
    /// Bus transport type.
    pub transport: StorageTransport,
    /// True if any partition on this disk is currently mounted by the host Linux OS.
    pub has_mounted_partitions: bool,
    /// True if this device appears to contain a Windows EFI boot partition (read-only heuristic).
    pub looks_like_windows_disk: bool,
}

/// Complete read-only snapshot of host hardware capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareInventory {
    /// CPU topology and virtualization features.
    pub cpu: CpuTopology,
    /// Total host physical memory in mebibytes (MiB).
    pub total_memory_mib: u64,
    /// Available host memory in mebibytes (MiB).
    pub available_memory_mib: u64,
    /// Detected PCI display controllers.
    pub gpus: Vec<GpuDevice>,
    /// Detected physical block storage devices.
    pub storage_devices: Vec<StorageDevice>,
}

impl HardwareInventory {
    /// Returns the first secondary GPU eligible for dedicated assignment, if any.
    pub fn recommended_dedicated_gpu(&self) -> Option<&GpuDevice> {
        let found: Option<&GpuDevice> = self
            .gpus
            .iter()
            .find(|gpu: &&GpuDevice| !gpu.is_primary_host_gpu && gpu.passthrough_eligible);
        found
    }

    /// Returns the first unmounted storage device eligible for direct use, if any.
    pub fn recommended_dedicated_storage(&self) -> Option<&StorageDevice> {
        let windows_disk: Option<&StorageDevice> =
            self.storage_devices.iter().find(|disk: &&StorageDevice| {
                !disk.has_mounted_partitions && disk.looks_like_windows_disk
            });
        if windows_disk.is_some() {
            return windows_disk;
        }
        let unmounted: Option<&StorageDevice> = self
            .storage_devices
            .iter()
            .find(|disk: &&StorageDevice| !disk.has_mounted_partitions && disk.size_gib >= 64);
        unmounted
    }
}
