//! SideKernel audited UEFI Universal Payload firmware discovery and boot plan synthesis.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sidekernel_core::{BootSource, CoreError, OsProfile};

/// Default system directories searched for an installed audited SideKernel firmware bundle.
const SIDEKERNEL_FIRMWARE_SEARCH_DIRS: &[&str] = &[
    "/usr/share/sidekernel/firmware",
    "/usr/local/share/sidekernel/firmware",
];

/// Expected filename of the audited EDK II Universal Payload ELF binary.
pub const SIDEKERNEL_PAYLOAD_ELF_NAME: &str = "SideKernelPayload.elf";

/// Expected filename of the pinned firmware build lockfile.
pub const SIDEKERNEL_EDK2_LOCK_NAME: &str = "edk2.lock";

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
pub fn discover_sidekernel_firmware_in(dir: &Path) -> Option<SideKernelFirmwareBundle> {
    let payload_elf_path: PathBuf = dir.join(SIDEKERNEL_PAYLOAD_ELF_NAME);
    let edk2_lock_path: PathBuf = dir.join(SIDEKERNEL_EDK2_LOCK_NAME);
    if payload_elf_path.is_file() && edk2_lock_path.is_file() {
        return Some(SideKernelFirmwareBundle {
            payload_elf_path,
            edk2_lock_path,
        });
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
                secure_boot: true,
                tpm2_enabled: true,
            },
        );
        let plan: BootPlan = prepare_boot_plan(&profile).expect("valid boot plan");
        assert_eq!(plan.profile_id, profile.id);
        assert!(plan.requires_tpm2);
        assert!(plan.requires_secure_boot);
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
        fs::write(&elf_path, b"\x7fELF").expect("write elf");
        assert!(discover_sidekernel_firmware_in(&tmp_dir).is_none());

        fs::write(&lock_path, b"schema_version = 1\n").expect("write lock");
        let found: SideKernelFirmwareBundle =
            discover_sidekernel_firmware_in(&tmp_dir).expect("bundle found");
        assert_eq!(found.payload_elf_path, elf_path);
        assert_eq!(found.edk2_lock_path, lock_path);

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
