//! UEFI firmware discovery and boot plan synthesis (backend-agnostic).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sidekernel_core::{BootSource, CoreError, OsProfile};

/// Standard Arch Linux and Linux distro locations for EDK II OVMF firmware pairs.
const OVMF_SEARCH_PATHS: &[(&str, &str)] = &[
    (
        "/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd",
        "/usr/share/edk2/x64/OVMF_VARS.4m.fd",
    ),
    (
        "/usr/share/edk2-ovmf/x64/OVMF_CODE.secboot.fd",
        "/usr/share/edk2-ovmf/x64/OVMF_VARS.fd",
    ),
    (
        "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
        "/usr/share/OVMF/OVMF_VARS_4M.fd",
    ),
];

/// Resolved UEFI firmware paths for a guest OS instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UefiFirmwarePaths {
    /// Read-only firmware code image (`OVMF_CODE`).
    pub code_path: PathBuf,
    /// Template for per-instance writable NVRAM variable store (`OVMF_VARS`).
    pub vars_template_path: PathBuf,
}

/// Complete declarative boot plan prepared before launching an instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootPlan {
    /// Owning profile identifier.
    pub profile_id: String,
    /// Resolved UEFI firmware paths, if found on the host.
    pub firmware: Option<UefiFirmwarePaths>,
    /// Whether an isolated TPM 2.0 daemon (`swtpm`) must be prepared.
    pub requires_tpm2: bool,
    /// Whether UEFI Secure Boot variable protection (SMM) is requested.
    pub requires_secure_boot: bool,
    /// Boot medium configuration.
    pub source: BootSource,
}

/// Locates installed EDK II OVMF firmware files on the host without modifying anything.
pub fn discover_ovmf_firmware() -> Option<UefiFirmwarePaths> {
    for (code_str, vars_str) in OVMF_SEARCH_PATHS {
        let code_path: &Path = Path::new(code_str);
        let vars_path: &Path = Path::new(vars_str);
        if code_path.is_file() && vars_path.is_file() {
            return Some(UefiFirmwarePaths {
                code_path: code_path.to_path_buf(),
                vars_template_path: vars_path.to_path_buf(),
            });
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

    let firmware: Option<UefiFirmwarePaths> = discover_ovmf_firmware();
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
}
