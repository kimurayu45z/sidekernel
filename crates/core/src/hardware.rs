//! Host hardware inventory domain types (backend-agnostic, read-only representation).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Parses a Linux sysfs CPU list (e.g. `"0-15"`, `"0-1,6-7,12-15"`, `"16"`) into a sorted set
/// of logical CPU IDs, rejecting inverted ranges (`a > b`) and IDs above `4096`.
pub fn parse_linux_cpulist(raw: &str) -> BTreeSet<u32> {
    const MAX_LOGICAL_CPU_ID: u32 = 4096;
    let mut out: BTreeSet<u32> = BTreeSet::<u32>::new();
    for token in raw.trim().split(',') {
        let item: &str = token.trim();
        if item.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = item.split_once('-') {
            let (Ok(start), Ok(end)): (Result<u32, _>, Result<u32, _>) =
                (start_s.trim().parse::<u32>(), end_s.trim().parse::<u32>())
            else {
                continue;
            };
            if start <= end && end <= MAX_LOGICAL_CPU_ID {
                for cpu_id in start..=end {
                    out.insert(cpu_id);
                }
            }
        } else if let Ok(cpu_id) = item.parse::<u32>()
            && cpu_id <= MAX_LOGICAL_CPU_ID
        {
            out.insert(cpu_id);
        }
    }
    out
}

/// Parsed host ACPI `TPM2` table metadata (TCG ACPI Specification v1.4, `R41-P0-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAcpiTpm2Info {
    /// Physical address of the TPM 2.0 Control Area (`bytes 40..48`).
    pub control_area_address: u64,
    /// TCG Start Method (`bytes 48..52`): `7` = pure MMIO Command Response Buffer (CRB).
    pub start_method: u32,
    /// Declared ACPI table length in bytes (`>= 52`).
    pub table_length: u32,
}

impl HostAcpiTpm2Info {
    /// Returns `true` strictly when the host TPM 2.0 uses pure MMIO PTP CRB at `0xFED4_0040`
    /// (`StartMethod == 7`), which is directly compatible with SideKernel's ACPI `TPM2` + `Tcg2Dxe`.
    pub fn is_pure_mmio_crb(&self) -> bool {
        self.start_method == 7 && self.control_area_address == 0xFED4_0040
    }
}

/// Parses and checksum-verifies a binary ACPI `TPM2` table (e.g. `/sys/firmware/acpi/tables/TPM2`).
pub fn parse_acpi_tpm2_table(raw: &[u8]) -> Option<HostAcpiTpm2Info> {
    if raw.len() < 52 || &raw[0..4] != b"TPM2" {
        return None;
    }
    let table_length: u32 = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let len_usize: usize = usize::try_from(table_length).ok()?;
    if len_usize < 52 || len_usize > raw.len() {
        return None;
    }
    let checksum: u8 = raw[..len_usize]
        .iter()
        .fold(0u8, |acc: u8, b: &u8| acc.wrapping_add(*b));
    if checksum != 0 {
        return None;
    }
    let control_area_address: u64 = u64::from_le_bytes([
        raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
    ]);
    let start_method: u32 = u32::from_le_bytes([raw[48], raw[49], raw[50], raw[51]]);
    Some(HostAcpiTpm2Info {
        control_area_address,
        start_method,
        table_length,
    })
}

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
    /// Logical CPUs on Performance cores (`/sys/devices/cpu_core/cpus`), `0` on homogeneous CPUs.
    #[serde(default)]
    pub performance_logical_cpus: u32,
    /// Logical CPUs on Efficiency cores (`/sys/devices/cpu_atom/cpus`), `0` on homogeneous CPUs.
    #[serde(default)]
    pub efficiency_logical_cpus: u32,
    /// Active Linux cpufreq scaling driver (e.g. `"intel_pstate"`, `"amd-pstate-epp"`), if any.
    #[serde(default)]
    pub scaling_driver: Option<String>,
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
    /// True if a PCIe Expansion ROM sysfs node (`rom`) is present (read-only check; never opens ROM).
    #[serde(default)]
    pub option_rom_present: bool,
    /// Size of the PCIe Expansion ROM BAR (`resource` line 6) in bytes, if reported.
    #[serde(default)]
    pub option_rom_size_bytes: u64,
}

/// Physical PCIe USB xHCI host controller (`class == 0x0c0330`) detected on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbControllerDevice {
    /// Canonical PCI address (e.g. "0000:3e:00.0").
    pub pci_address: String,
    /// PCI vendor ID.
    pub vendor_id: u16,
    /// PCI device ID.
    pub device_id: u16,
    /// Human-readable label.
    pub display_name: String,
    /// Currently bound Linux kernel driver (typically `"xhci_hcd"`).
    pub bound_driver: Option<String>,
    /// IOMMU group ID, if IOMMU is active.
    pub iommu_group: Option<u32>,
    /// True if this controller currently hosts a USB HID input device (keyboard/mouse/touchpad).
    pub has_host_hid_input: bool,
    /// True if this controller currently hosts a mounted or swap-backed USB storage device.
    pub has_mounted_usb_storage: bool,
    /// True if the IOMMU group is isolated and safe to assign to the second OS.
    pub passthrough_eligible: bool,
    /// Human-readable reason when `passthrough_eligible == false` or reserved for host.
    pub ineligible_reason: Option<String>,
}

/// Physical PCIe network controller category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkControllerKind {
    /// Wired Ethernet controller (`0x0200xx`).
    Ethernet,
    /// Wireless Wi-Fi / RF network controller (`0x0280xx`).
    Wifi,
}

/// Physical PCIe network controller (`0x0200xx` / `0x0280xx`) detected on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkControllerDevice {
    /// Canonical PCI address (e.g. "0000:06:00.0").
    pub pci_address: String,
    /// PCI vendor ID.
    pub vendor_id: u16,
    /// PCI device ID.
    pub device_id: u16,
    /// Human-readable label.
    pub display_name: String,
    /// Ethernet or Wi-Fi controller classification.
    pub kind: NetworkControllerKind,
    /// Linux network interface names owned by this PCI device (e.g. `["wlp6s0"]`).
    pub interface_names: Vec<String>,
    /// Currently bound Linux kernel driver (e.g. `"iwlwifi"`, `"igc"`).
    pub bound_driver: Option<String>,
    /// IOMMU group ID, if IOMMU is active.
    pub iommu_group: Option<u32>,
    /// True if any interface on this controller (or its IOMMU group) holds a host default route.
    pub has_active_default_route: bool,
    /// True if any interface on this controller currently reports `operstate == "up"`.
    pub link_up: bool,
    /// True if the IOMMU group is isolated and safe to assign without cutting host default route.
    pub passthrough_eligible: bool,
    /// Human-readable reason when `passthrough_eligible == false` or reserved for host.
    pub ineligible_reason: Option<String>,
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
    /// Detected PCIe USB xHCI host controllers (`0x0c0330`, strictly excluding USB4/TB4 NHI).
    #[serde(default)]
    pub usb_controllers: Vec<UsbControllerDevice>,
    /// Detected PCIe Ethernet / Wi-Fi network controllers (`0x0200xx` / `0x0280xx`).
    #[serde(default)]
    pub network_controllers: Vec<NetworkControllerDevice>,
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

    /// Returns the sole host GPU when Single-GPU Handoff mode is the default recommendation.
    ///
    /// Strictly returns `None` whenever the host has 2 or more GPUs (where multi-GPU secondary
    /// assignment avoids bouncing the display manager by default) or when the sole GPU is not
    /// IOMMU passthrough-eligible.
    pub fn single_gpu_handoff_candidate(&self) -> Option<&GpuDevice> {
        if self.gpus.len() == 1 && self.gpus[0].passthrough_eligible {
            Some(&self.gpus[0])
        } else {
            None
        }
    }

    /// Returns the host's primary (`boot_vga=1`) GPU when it is IOMMU passthrough-eligible for
    /// user-selected Primary GPU Handoff (on either 1-GPU or 2+ GPU hosts).
    pub fn primary_gpu_handoff_candidate(&self) -> Option<&GpuDevice> {
        if let Some(primary) = self
            .gpus
            .iter()
            .find(|g: &&GpuDevice| g.is_primary_host_gpu && g.passthrough_eligible)
        {
            return Some(primary);
        }
        self.single_gpu_handoff_candidate()
    }

    /// Returns a remaining host KMS-driven GPU suitable as a GNOME fallback display when handing
    /// off `primary_bdf` on a 2+ GPU host (`R45-P0-02`).
    pub fn host_display_fallback_gpu(
        &self,
        primary_bdf: &str,
        extra_leased_bdfs: &[String],
    ) -> Option<&GpuDevice> {
        self.gpus.iter().find(|g: &&GpuDevice| {
            !g.pci_address.eq_ignore_ascii_case(primary_bdf)
                && !extra_leased_bdfs
                    .iter()
                    .any(|ex: &String| ex.eq_ignore_ascii_case(&g.pci_address))
                && matches!(
                    g.bound_driver.as_deref(),
                    Some("nvidia" | "amdgpu" | "xe" | "i915" | "nouveau")
                )
        })
    }

    /// Returns the first isolated xHCI USB controller safe to hand to the second OS without
    /// cutting the host's keyboard/mouse or mounted USB storage.
    pub fn recommended_dedicated_usb_controller(&self) -> Option<&UsbControllerDevice> {
        self.usb_controllers
            .iter()
            .find(|u: &&UsbControllerDevice| {
                u.passthrough_eligible && !u.has_host_hid_input && !u.has_mounted_usb_storage
            })
    }

    /// Returns the first isolated network controller safe to hand to the second OS without
    /// cutting the host's active default route (preferring an idle link first).
    pub fn recommended_dedicated_network_controller(&self) -> Option<&NetworkControllerDevice> {
        let idle: Option<&NetworkControllerDevice> =
            self.network_controllers
                .iter()
                .find(|n: &&NetworkControllerDevice| {
                    n.passthrough_eligible && !n.has_active_default_route && !n.link_up
                });
        if idle.is_some() {
            return idle;
        }
        self.network_controllers
            .iter()
            .find(|n: &&NetworkControllerDevice| {
                n.passthrough_eligible && !n.has_active_default_route
            })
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
