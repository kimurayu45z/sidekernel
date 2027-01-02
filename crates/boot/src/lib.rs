//! SideKernel audited UEFI Universal Payload firmware discovery and boot plan synthesis.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sidekernel_core::{BootSource, CoreError, OsProfile};

/// Default system directories searched for an installed audited SideKernel firmware bundle.
const SIDEKERNEL_FIRMWARE_SEARCH_DIRS: &[&str] = &[
    "/usr/share/sidekernel/firmware",
    "/usr/local/share/sidekernel/firmware",
];

/// Expected filename of the default audited EDK II Universal Payload ELF binary (`0x4000_0000`).
pub const SIDEKERNEL_PAYLOAD_ELF_NAME: &str = "SideKernelPayload.elf";

/// Expected filename of the pinned firmware build lockfile.
pub const SIDEKERNEL_EDK2_LOCK_NAME: &str = "edk2.lock";

/// Standard physical load addresses packaged in a multi-slot SideKernel firmware bundle so
/// a single Arch package works across high-TOLUD (`0x4000_0000`), modern ReBAR LGA1700/AM5
/// (`0x2000_0000`), and compact low-TOLUD laptop (`0x1000_0000`) motherboards.
pub const STANDARD_PAYLOAD_LOAD_ADDRS: [u64; 3] = [0x4000_0000, 0x2000_0000, 0x1000_0000];

/// Returns the canonical slot-specific Universal Payload ELF filename for `load_addr`
/// (e.g. `"SideKernelPayload-0x20000000.elf"`).
pub fn payload_elf_filename_for_base(load_addr: u64) -> String {
    format!("SideKernelPayload-{load_addr:#010x}.elf")
}

/// Reads the 64-bit little-endian `ET_EXEC` `EM_X86_64` ELF `e_entry` field (bytes `24..32`)
/// from `path` without loading the full binary into memory (`R36-P2-03`).
pub fn read_elf64_entry_point(path: &Path) -> Option<u64> {
    use std::io::Read;
    let mut f: std::fs::File = std::fs::File::open(path).ok()?;
    let mut hdr: [u8; 64] = [0u8; 64];
    f.read_exact(&mut hdr).ok()?;
    if &hdr[0..4] != b"\x7fELF" || hdr[4] != 2 || hdr[5] != 1 {
        return None;
    }
    let e_type: u16 = u16::from_le_bytes([hdr[16], hdr[17]]);
    let e_machine: u16 = u16::from_le_bytes([hdr[18], hdr[19]]);
    if e_type != 2 || e_machine != 62 {
        return None;
    }
    Some(u64::from_le_bytes([
        hdr[24], hdr[25], hdr[26], hdr[27], hdr[28], hdr[29], hdr[30], hdr[31],
    ]))
}

/// Resolved SideKernel UEFI Universal Payload firmware bundle paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SideKernelFirmwareBundle {
    /// Path to the audited `SideKernelPayload.elf` Universal Payload image.
    pub payload_elf_path: PathBuf,
    /// Path to the accompanying `edk2.lock` manifest and digest lockfile.
    pub edk2_lock_path: PathBuf,
}

/// Complete declarative boot plan prepared before launching a partition instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootPlan {
    /// Owning profile identifier.
    pub profile_id: String,
    /// Resolved SideKernel Universal Payload firmware bundle, if installed on the host.
    pub firmware: Option<SideKernelFirmwareBundle>,
    /// Whether an assigned hardware TPM 2.0 CRB device (`0xFED4_0000`) is required.
    pub requires_tpm2: bool,
    /// Whether SMI-free UEFI Secure Boot (`SecureBoot=1`, `SetupMode=0`) is required.
    pub requires_secure_boot: bool,
    /// Boot medium configuration.
    pub source: BootSource,
}

/// Checks a single directory for a complete SideKernel firmware bundle without modifying anything.
///
/// Accepts either default `SideKernelPayload.elf` or any installed standard multi-slot variant
/// (`SideKernelPayload-0x40000000.elf`, `0x20000000`, `0x10000000`) alongside `edk2.lock`.
pub fn discover_sidekernel_firmware_in(dir: &Path) -> Option<SideKernelFirmwareBundle> {
    let edk2_lock_path: PathBuf = dir.join(SIDEKERNEL_EDK2_LOCK_NAME);
    if !edk2_lock_path.is_file() {
        return None;
    }
    let default_elf: PathBuf = dir.join(SIDEKERNEL_PAYLOAD_ELF_NAME);
    if default_elf.is_file() && read_elf64_entry_point(&default_elf).is_some() {
        return Some(SideKernelFirmwareBundle {
            payload_elf_path: default_elf,
            edk2_lock_path,
        });
    }
    for load_addr in STANDARD_PAYLOAD_LOAD_ADDRS {
        let slot_elf: PathBuf = dir.join(payload_elf_filename_for_base(load_addr));
        if slot_elf.is_file() && read_elf64_entry_point(&slot_elf).is_some() {
            return Some(SideKernelFirmwareBundle {
                payload_elf_path: slot_elf,
                edk2_lock_path,
            });
        }
    }
    None
}

/// Selects the exact SideKernel Universal Payload ELF in `dir` whose `e_entry` falls inside
/// `[fw_pool_base .. fw_pool_base + fw_pool_len)`, preferring the slot-named file
/// (`SideKernelPayload-<base>.elf`) before falling back to `SideKernelPayload.elf`.
pub fn discover_sidekernel_firmware_for_base_in(
    dir: &Path,
    fw_pool_base: u64,
    fw_pool_len: u64,
) -> Option<SideKernelFirmwareBundle> {
    let edk2_lock_path: PathBuf = dir.join(SIDEKERNEL_EDK2_LOCK_NAME);
    if !edk2_lock_path.is_file() {
        return None;
    }
    let fw_pool_end: u64 = fw_pool_base.saturating_add(fw_pool_len);
    let matches_window = |path: &Path| -> bool {
        let Some(entry) = read_elf64_entry_point(path) else {
            return false;
        };
        if fw_pool_len == 0 {
            entry == fw_pool_base
        } else {
            entry >= fw_pool_base && entry < fw_pool_end
        }
    };

    let slot_elf: PathBuf = dir.join(payload_elf_filename_for_base(fw_pool_base));
    if slot_elf.is_file() && matches_window(&slot_elf) {
        return Some(SideKernelFirmwareBundle {
            payload_elf_path: slot_elf,
            edk2_lock_path,
        });
    }

    let default_elf: PathBuf = dir.join(SIDEKERNEL_PAYLOAD_ELF_NAME);
    if default_elf.is_file() && matches_window(&default_elf) {
        return Some(SideKernelFirmwareBundle {
            payload_elf_path: default_elf,
            edk2_lock_path,
        });
    }

    for load_addr in STANDARD_PAYLOAD_LOAD_ADDRS {
        let alt_elf: PathBuf = dir.join(payload_elf_filename_for_base(load_addr));
        if alt_elf.is_file() && matches_window(&alt_elf) {
            return Some(SideKernelFirmwareBundle {
                payload_elf_path: alt_elf,
                edk2_lock_path,
            });
        }
    }
    None
}

/// Locates the exact installed SideKernel firmware bundle matching `[fw_pool_base..+fw_pool_len)`.
pub fn discover_sidekernel_firmware_for_base(
    fw_pool_base: u64,
    fw_pool_len: u64,
) -> Option<SideKernelFirmwareBundle> {
    if let Ok(env_dir) = std::env::var("SIDEKERNEL_FIRMWARE_DIR") {
        let trimmed: &str = env_dir.trim();
        if !trimmed.is_empty()
            && let Some(bundle) = discover_sidekernel_firmware_for_base_in(
                Path::new(trimmed),
                fw_pool_base,
                fw_pool_len,
            )
        {
            return Some(bundle);
        }
    }
    for dir_str in SIDEKERNEL_FIRMWARE_SEARCH_DIRS {
        if let Some(bundle) =
            discover_sidekernel_firmware_for_base_in(Path::new(dir_str), fw_pool_base, fw_pool_len)
        {
            return Some(bundle);
        }
    }
    None
}

/// Locates an installed audited SideKernel firmware bundle on the host without modifying anything.
///
/// Honors `SIDEKERNEL_FIRMWARE_DIR` first if set, then falls back to standard install directories.
pub fn discover_sidekernel_firmware() -> Option<SideKernelFirmwareBundle> {
    if let Ok(env_dir) = std::env::var("SIDEKERNEL_FIRMWARE_DIR") {
        let trimmed: &str = env_dir.trim();
        if !trimmed.is_empty()
            && let Some(bundle) = discover_sidekernel_firmware_in(Path::new(trimmed))
        {
            return Some(bundle);
        }
    }
    for dir_str in SIDEKERNEL_FIRMWARE_SEARCH_DIRS {
        if let Some(bundle) = discover_sidekernel_firmware_in(Path::new(dir_str)) {
            return Some(bundle);
        }
    }
    None
}

/// Builds a validated boot plan for an `OsProfile`.
pub fn prepare_boot_plan(profile: &OsProfile) -> Result<BootPlan, CoreError> {
    match &profile.boot_source {
        BootSource::InstallIso {
            iso_path,
            target_disk_path,
            ..
        } => {
            if iso_path.trim().is_empty() || target_disk_path.trim().is_empty() {
                return Err(CoreError::InvalidConfig(String::from(
                    "ISO path and target disk path must not be empty",
                )));
            }
        }
        BootSource::ExistingDisk { disk_path, .. } => {
            if disk_path.trim().is_empty() {
                return Err(CoreError::InvalidConfig(String::from(
                    "existing disk path must not be empty",
                )));
            }
        }
    }

    let firmware: Option<SideKernelFirmwareBundle> = discover_sidekernel_firmware();
    Ok(BootPlan {
        profile_id: profile.id.clone(),
        firmware,
        requires_tpm2: profile.resources.tpm2_enabled,
        requires_secure_boot: profile.resources.secure_boot,
        source: profile.boot_source.clone(),
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use sidekernel_core::{DetectedOs, ResourceAllocation};

    #[test]
    fn rejects_empty_iso_path() {
        let profile: OsProfile = OsProfile::new(
            String::from("Windows 11"),
            DetectedOs::Windows,
            BootSource::InstallIso {
                iso_path: String::new(),
                target_disk_path: String::from("/dev/nvme1n1"),
                virtual_disk_size_gib: 128,
            },
            ResourceAllocation {
                cpu_count: 4,
                memory_mib: 8_192,
                gpu_pci_address: None,
                extra_pci_addresses: Vec::new(),
                primary_gpu_handoff: false,
                secure_boot: true,
                tpm2_enabled: true,
            },
        );
        assert!(prepare_boot_plan(&profile).is_err());
    }

    #[test]
    fn rejects_empty_existing_disk_path() {
        let profile: OsProfile = OsProfile::new(
            String::from("Windows 11"),
            DetectedOs::Windows,
            BootSource::ExistingDisk {
                disk_path: String::from("   "),
                read_only_probe: true,
            },
            ResourceAllocation {
                cpu_count: 4,
                memory_mib: 8_192,
                gpu_pci_address: None,
                extra_pci_addresses: Vec::new(),
                primary_gpu_handoff: false,
                secure_boot: true,
                tpm2_enabled: true,
            },
        );
        assert!(prepare_boot_plan(&profile).is_err());
    }

    #[test]
    fn prepares_valid_existing_disk_boot_plan() {
        let profile: OsProfile = OsProfile::new(
            String::from("Windows 11"),
            DetectedOs::Windows,
            BootSource::ExistingDisk {
                disk_path: String::from("/dev/nvme1n1"),
                read_only_probe: true,
            },
            ResourceAllocation {
                cpu_count: 6,
                memory_mib: 16_384,
                gpu_pci_address: Some(String::from("0000:01:00.0")),
                extra_pci_addresses: Vec::new(),
                primary_gpu_handoff: false,
                secure_boot: true,
                tpm2_enabled: true,
            },
        );
        let plan: BootPlan = prepare_boot_plan(&profile).expect("valid boot plan");
        assert_eq!(plan.profile_id, profile.id);
        assert!(plan.requires_tpm2);
        assert!(plan.requires_secure_boot);
    }

    fn minimal_elf64_exec_x86_64(entry: u64) -> [u8; 64] {
        let mut hdr: [u8; 64] = [0u8; 64];
        hdr[0..4].copy_from_slice(b"\x7fELF");
        hdr[4] = 2; // ELFCLASS64
        hdr[5] = 1; // ELFDATA2LSB
        hdr[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        hdr[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        hdr[24..32].copy_from_slice(&entry.to_le_bytes());
        hdr
    }

    #[test]
    fn discovers_sidekernel_firmware_bundle_from_directory() {
        let unique: u128 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let tmp_dir: PathBuf = std::env::temp_dir().join(format!("sidekernel-boot-test-{unique}"));
        fs::create_dir_all(&tmp_dir).expect("mkdir");
        assert!(discover_sidekernel_firmware_in(&tmp_dir).is_none());

        let elf_path: PathBuf = tmp_dir.join(SIDEKERNEL_PAYLOAD_ELF_NAME);
        let lock_path: PathBuf = tmp_dir.join(SIDEKERNEL_EDK2_LOCK_NAME);
        // R36-P2-03: Truncated or non-ET_EXEC/non-x86_64 ELFs MUST be rejected fail-closed!
        fs::write(&lock_path, b"schema_version = 1\n").expect("write lock");
        fs::write(&elf_path, b"\x7fELF").expect("write truncated elf");
        assert!(discover_sidekernel_firmware_in(&tmp_dir).is_none());

        let mut pie_hdr: [u8; 64] = minimal_elf64_exec_x86_64(0x4000_00bd);
        pie_hdr[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN (PIE)
        fs::write(&elf_path, pie_hdr).expect("write ET_DYN elf");
        assert!(discover_sidekernel_firmware_in(&tmp_dir).is_none());

        fs::write(&elf_path, minimal_elf64_exec_x86_64(0x4000_00bd)).expect("write valid elf");
        let found: SideKernelFirmwareBundle =
            discover_sidekernel_firmware_in(&tmp_dir).expect("bundle found");
        assert_eq!(found.payload_elf_path, elf_path);
        assert_eq!(found.edk2_lock_path, lock_path);

        // Multi-slot selection picks exact matching load-address ELF by e_entry!
        let slot_2000: PathBuf = tmp_dir.join(payload_elf_filename_for_base(0x2000_0000));
        fs::write(&slot_2000, minimal_elf64_exec_x86_64(0x2000_00bd))
            .expect("write 0x20000000 elf");

        let selected: SideKernelFirmwareBundle =
            discover_sidekernel_firmware_for_base_in(&tmp_dir, 0x2000_0000, 0x1E00_0000)
                .expect("select 0x20000000 slot");
        assert_eq!(selected.payload_elf_path, slot_2000);
        assert!(
            discover_sidekernel_firmware_for_base_in(&tmp_dir, 0x1000_0000, 0x0F00_0000).is_none()
        );

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
