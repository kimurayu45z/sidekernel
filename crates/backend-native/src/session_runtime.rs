//! Stage 7B Turnkey Host Partition Session Coordinator (`#![forbid(unsafe_code)]`).
//!
//! Unifies every userspace bare-metal component into a single deterministic lifecycle:
//! - `sidekernel_boot::SideKernelFirmwareBundle` (audited `SideKernelPayload.elf` + `edk2.lock`)
//! - `ProfileNvramStore` (atomic per-profile 256 KiB authenticated EMU NVRAM persistence)
//! - `sidekernel_payload::build_smbios3_region` (partition-scoped SMBIOS 3.0 `_SM3_` table)
//! - `stage_partition_artifacts` + `build_uapi_lease_plan` -> `SimulatedKernelSession` UAPI sequence
//! - `PartitionControlPlane` (`SKCK` v2 + `SKFB` v1 + `SKRS` v1 `Running -> Stopping -> Stopped`)

use std::fs;
use std::path::{Path, PathBuf};

use sidekernel_boot::{SideKernelFirmwareBundle, discover_sidekernel_firmware_in};
use sidekernel_clock::{CLOCK_DEFAULT_HZ, CivilTime, ClockAuthority, SharedClockPages};
use sidekernel_core::{BackendKind, CoreError, InstanceState, InstanceStatus};
use sidekernel_display::SharedFrameRing;
use sidekernel_native_uapi::{SessionState, SimulatedKernelSession, SkCpu, SkId, SkImage};
use sidekernel_partition::{NVRAM_STORE_SIZE_BYTES, PartitionPlan};
use sidekernel_payload::{
    AuthenticatedNvramEntry, HobLayoutConfig, SmbiosHardwareIdentity,
    build_authenticated_nvram_store, build_smbios3_region, parse_authenticated_nvram_store,
    validate_smbios3_region,
};

use crate::control_plane::{
    ControlPlaneTickOutcome, PartitionControlPlane, RESET_PAGE_SIZE, ResetHostState,
};
use crate::{
    RegisteredHostPool, StagedPartitionArtifacts, UapiLeasePlan, build_uapi_lease_plan,
    stage_partition_artifacts,
};

/// Canonical filename for a profile's persistent 256 KiB authenticated EMU NVRAM image.
pub const PROFILE_NVRAM_FILENAME: &str = "nvram_256k.bin";

/// Maximum polling cadence (`1 ms`) for the host `sidekerneld` control-plane loop servicing
/// `SKCK` UEFI/ACPI clock mailbox requests and `SKRS` reset mailboxes.
///
/// Empirically required by unmodified Windows 11 `bootx64.efi` (`BlTimeInitialize`): stalls
/// exceeding ~20 ms on `gRT->GetTime()` fail boot manager initialization with `0xc0000185`.
pub const CONTROL_PLANE_POLL_INTERVAL_MS: u64 = 1;

/// `std::time::Duration` form of [`CONTROL_PLANE_POLL_INTERVAL_MS`].
pub const CONTROL_PLANE_POLL_INTERVAL: std::time::Duration =
    std::time::Duration::from_millis(CONTROL_PLANE_POLL_INTERVAL_MS);

/// Atomic per-profile persistent 256 KiB (`0x40000`) authenticated EMU NVRAM store.
///
/// Safety invariants:
/// - Rejects path traversal (`..`, `/`, `\`, NUL) and empty profile identifiers.
/// - Validates both size (`0x40000`) and `gEfiAuthenticatedVariableGuid` structure integrity
///   before committing post-shutdown snapshots, so a crashed or corrupt guest RAM buffer can
///   NEVER clobber a known-good on-disk `nvram_256k.bin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileNvramStore {
    nvram_path: PathBuf,
}

impl ProfileNvramStore {
    /// Resolves `<state_dir>/profiles/<profile_id>/nvram_256k.bin` with strict identifier validation.
    pub fn for_profile(state_dir: &Path, profile_id: &str) -> Result<Self, CoreError> {
        validate_profile_id_component(profile_id)?;
        let nvram_path: PathBuf = state_dir
            .join("profiles")
            .join(profile_id)
            .join(PROFILE_NVRAM_FILENAME);
        Ok(Self { nvram_path })
    }

    /// Returns the resolved on-disk path of the profile's 256 KiB NVRAM image.
    pub fn path(&self) -> &Path {
        &self.nvram_path
    }

    /// Returns `true` if a persisted NVRAM image already exists on disk.
    pub fn exists(&self) -> bool {
        self.nvram_path.is_file()
    }

    /// Loads an existing validated 256 KiB NVRAM image, or initializes and persists a fresh
    /// pre-seeded store from `initial_entries` on first boot.
    pub fn load_or_initialize(
        &self,
        initial_entries: &[AuthenticatedNvramEntry],
    ) -> Result<Vec<u8>, CoreError> {
        if self.nvram_path.is_file() {
            let raw: Vec<u8> = fs::read(&self.nvram_path).map_err(|e: std::io::Error| {
                CoreError::InvalidConfig(format!(
                    "failed to read profile NVRAM {}: {e}",
                    self.nvram_path.display()
                ))
            })?;
            validate_nvram_snapshot(&raw)?;
            return Ok(raw);
        }
        let fresh: Vec<u8> =
            build_authenticated_nvram_store(NVRAM_STORE_SIZE_BYTES as usize, initial_entries)
                .map_err(|e| {
                    CoreError::InvalidConfig(format!("failed to build initial NVRAM store: {e}"))
                })?;
        self.atomic_write(&fresh)?;
        Ok(fresh)
    }

    /// Validates a post-shutdown guest RAM snapshot of the 256 KiB `"SKNV"` store and atomically
    /// persists it to disk, returning the number of active `VAR_ADDED` variables preserved.
    pub fn commit_post_shutdown(&self, nvram_ram_snapshot: &[u8]) -> Result<usize, CoreError> {
        let entries: Vec<AuthenticatedNvramEntry> = validate_nvram_snapshot(nvram_ram_snapshot)?;
        self.atomic_write(nvram_ram_snapshot)?;
        Ok(entries.len())
    }

    fn atomic_write(&self, data: &[u8]) -> Result<(), CoreError> {
        if let Some(parent) = self.nvram_path.parent() {
            fs::create_dir_all(parent).map_err(|e: std::io::Error| {
                CoreError::InvalidConfig(format!(
                    "failed to create NVRAM directory {}: {e}",
                    parent.display()
                ))
            })?;
        }
        let tmp_path: PathBuf = self.nvram_path.with_extension("bin.tmp");
        fs::write(&tmp_path, data).map_err(|e: std::io::Error| {
            CoreError::InvalidConfig(format!(
                "failed to write temporary NVRAM {}: {e}",
                tmp_path.display()
            ))
        })?;
        fs::rename(&tmp_path, &self.nvram_path).map_err(|e: std::io::Error| {
            let _ = fs::remove_file(&tmp_path);
            CoreError::InvalidConfig(format!(
                "failed to commit NVRAM {}: {e}",
                self.nvram_path.display()
            ))
        })?;
        Ok(())
    }
}

fn validate_profile_id_component(profile_id: &str) -> Result<(), CoreError> {
    if profile_id.is_empty()
        || profile_id.len() > 128
        || profile_id == "."
        || profile_id == ".."
        || !profile_id
            .chars()
            .all(|c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(CoreError::InvalidConfig(format!(
            "invalid profile_id '{profile_id}': must be 1..=128 ASCII [A-Za-z0-9_-] characters"
        )));
    }
    Ok(())
}

fn validate_nvram_snapshot(raw: &[u8]) -> Result<Vec<AuthenticatedNvramEntry>, CoreError> {
    if raw.len() != NVRAM_STORE_SIZE_BYTES as usize {
        return Err(CoreError::InvalidConfig(format!(
            "profile NVRAM image size {} != expected {}",
            raw.len(),
            NVRAM_STORE_SIZE_BYTES
        )));
    }
    parse_authenticated_nvram_store(raw)
        .map_err(|e| CoreError::InvalidConfig(format!("corrupt profile NVRAM image: {e}")))
}

/// Complete turnkey host-side session tying together audited firmware discovery, persistent
/// per-profile NVRAM, SMBIOS 3.0 synthesis, kernel lease/dispatch UAPI, and `PartitionControlPlane`.
pub struct NativePartitionSession {
    profile_id: String,
    generation: u64,
    firmware_bundle: SideKernelFirmwareBundle,
    nvram_store: ProfileNvramStore,
    nvram_ram: Vec<u8>,
    smbios3_ram: Option<Vec<u8>>,
    phantom_ioapic_ram: Option<Vec<u8>>,
    staged: StagedPartitionArtifacts,
    kernel_session: SimulatedKernelSession,
    control_plane: PartitionControlPlane,
    clock_pages: SharedClockPages,
    reset_page: Vec<u8>,
    committed_nvram_var_count: Option<usize>,
}

/// Parameters for launching an offline simulated `NativePartitionSession` (Stage 7B integration).
pub struct SimulatedSessionLaunchConfig<'a> {
    pub profile_id: &'a str,
    pub firmware_dir: &'a Path,
    pub state_dir: &'a Path,
    pub plan: &'a PartitionPlan,
    pub hob_layout: &'a HobLayoutConfig,
    pub registered_pools: &'a [RegisteredHostPool],
    pub initial_nvram_entries: &'a [AuthenticatedNvramEntry],
    pub smbios_identity: &'a SmbiosHardwareIdentity,
    pub initial_time: CivilTime,
    pub initial_tick: u64,
    pub display_width: u32,
    pub display_height: u32,
}

impl NativePartitionSession {
    /// Discovers the firmware bundle, loads/initializes per-profile `nvram_256k.bin`, builds
    /// SMBIOS 3.0, stages ACPI+ELF+HOBs, applies leases to `kernel_session`, parks & starts
    /// the partition, and enters `InstanceState::Running` under `PartitionControlPlane`.
    pub fn launch_simulated(
        cfg: SimulatedSessionLaunchConfig<'_>,
        mut kernel_session: SimulatedKernelSession,
    ) -> Result<Self, CoreError> {
        let firmware_bundle: SideKernelFirmwareBundle =
            discover_sidekernel_firmware_in(cfg.firmware_dir).ok_or_else(|| {
                CoreError::InvalidConfig(format!(
                    "SideKernel firmware bundle not found in {}",
                    cfg.firmware_dir.display()
                ))
            })?;
        let elf_bytes: Vec<u8> =
            fs::read(&firmware_bundle.payload_elf_path).map_err(|e: std::io::Error| {
                CoreError::InvalidConfig(format!(
                    "failed to read {}: {e}",
                    firmware_bundle.payload_elf_path.display()
                ))
            })?;

        let nvram_store: ProfileNvramStore =
            ProfileNvramStore::for_profile(cfg.state_dir, cfg.profile_id)?;
        let nvram_ram: Vec<u8> = nvram_store.load_or_initialize(cfg.initial_nvram_entries)?;

        let smbios3_ram: Option<Vec<u8>> = if let Some(pm) = cfg.plan.private_memory
            && let Some(smbios_phys) = pm.smbios3_table_phys
        {
            let region: Vec<u8> = build_smbios3_region(smbios_phys, cfg.plan, cfg.smbios_identity)
                .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
            validate_smbios3_region(smbios_phys, &region)
                .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
            Some(region)
        } else {
            None
        };

        // R25-P1-02: Explicitly zero-initialize the 4 KiB phantom MADT Type 1 I/O APIC page
        // on every launch so stale physical DRAM bytes can never enable bogus GSI pins.
        let phantom_ioapic_ram: Option<Vec<u8>> = if let Some(pm) = cfg.plan.private_memory
            && pm.phantom_ioapic_phys.is_some()
        {
            Some(vec![
                0u8;
                sidekernel_partition::PHANTOM_IOAPIC_SIZE_BYTES as usize
            ])
        } else {
            None
        };

        let staged: StagedPartitionArtifacts =
            stage_partition_artifacts(cfg.plan, &elf_bytes, cfg.hob_layout)?;
        let generation: u64 = cfg.plan.private_memory.map_or(1u64, |pm| pm.epoch);

        let lease_plan: UapiLeasePlan =
            build_uapi_lease_plan(cfg.plan, generation, cfg.registered_pools)?;
        for cpu in &lease_plan.cpus {
            kernel_session
                .add_cpu(*cpu)
                .map_err(|e| CoreError::InvalidConfig(format!("SK_ADD_CPU failed: {e:?}")))?;
        }
        for ram in &lease_plan.ram {
            kernel_session
                .add_ram(*ram)
                .map_err(|e| CoreError::InvalidConfig(format!("SK_ADD_RAM failed: {e:?}")))?;
        }
        for pci in &lease_plan.pci {
            kernel_session
                .add_pci(*pci)
                .map_err(|e| CoreError::InvalidConfig(format!("SK_ADD_PCI failed: {e:?}")))?;
        }
        kernel_session
            .stage_image(
                SkImage {
                    generation,
                    fd: 3,
                    reserved: 0,
                },
                staged.build_dispatch_manifest()?,
            )
            .map_err(|e| CoreError::InvalidConfig(format!("SK_STAGE failed: {e:?}")))?;
        kernel_session
            .park(SkId { generation })
            .map_err(|e| CoreError::InvalidConfig(format!("SK_PARK failed: {e:?}")))?;

        let bsp_cpu: &sidekernel_partition::PartitionCpu =
            cfg.plan.cpus.first().ok_or_else(|| {
                CoreError::InvalidConfig(String::from("partition plan has no CPUs"))
            })?;
        kernel_session
            .start(SkCpu {
                generation,
                cpu: bsp_cpu.linux_cpu_id,
                apic: bsp_cpu.apic_id,
            })
            .map_err(|e| CoreError::InvalidConfig(format!("SK_START failed: {e:?}")))?;

        let clock: ClockAuthority = ClockAuthority::new(
            generation,
            1,
            cfg.initial_time,
            cfg.initial_tick,
            CLOCK_DEFAULT_HZ,
        )
        .map_err(|e| CoreError::InvalidConfig(format!("ClockAuthority init failed: {e}")))?;
        let mut clock_pages: SharedClockPages = SharedClockPages::default();
        let slot_bytes: usize = usize::try_from(
            u64::from(cfg.display_width.max(64))
                .saturating_mul(u64::from(cfg.display_height.max(64)))
                .saturating_mul(4),
        )
        .unwrap_or(64 * 1024);
        let display_ring: SharedFrameRing = SharedFrameRing::new(generation, 3, slot_bytes)
            .map_err(|e| CoreError::InvalidConfig(format!("SharedFrameRing init failed: {e}")))?;
        let mut reset_page: Vec<u8> = vec![0u8; RESET_PAGE_SIZE];

        let control_plane: PartitionControlPlane = PartitionControlPlane::start_running(
            generation,
            clock,
            &mut clock_pages,
            cfg.initial_tick,
            display_ring,
            &mut reset_page,
        )
        .map_err(|e| CoreError::InvalidConfig(format!("control plane start failed: {e}")))?;

        Ok(Self {
            profile_id: cfg.profile_id.to_string(),
            generation,
            firmware_bundle,
            nvram_store,
            nvram_ram,
            smbios3_ram,
            phantom_ioapic_ram,
            staged,
            kernel_session,
            control_plane,
            clock_pages,
            reset_page,
            committed_nvram_var_count: None,
        })
    }

    /// Executes one host daemon control-plane tick; if a guest `"SKRS"` shutdown/reset request
    /// is observed, immediately stops & releases the kernel session, stamps `HostState = Reclaimed`,
    /// and atomically persists the validated 256 KiB NVRAM image back to disk.
    pub fn tick(&mut self, now_ticks: u64) -> Result<ControlPlaneTickOutcome, CoreError> {
        let outcome: ControlPlaneTickOutcome = self
            .control_plane
            .tick(&mut self.clock_pages, now_ticks, &mut self.reset_page)
            .map_err(|e| CoreError::InvalidConfig(format!("control plane tick failed: {e}")))?;

        if outcome.reset_request.is_some() && self.control_plane.state() == InstanceState::Stopping
        {
            self.finish_teardown_and_persist_nvram()?;
        }
        Ok(outcome)
    }

    /// Host-initiated Force Power Off (`R22-P2-01`): transitions `Running -> Stopping`,
    /// stops & releases kernel leases, stamps `SKRS HostState = Reclaimed`, and commits NVRAM.
    pub fn force_stop(&mut self) -> Result<(), CoreError> {
        self.control_plane
            .begin_host_stop()
            .map_err(|e| CoreError::InvalidConfig(format!("begin_host_stop failed: {e}")))?;
        self.finish_teardown_and_persist_nvram()
    }

    fn finish_teardown_and_persist_nvram(&mut self) -> Result<(), CoreError> {
        self.kernel_session
            .stop(SkId {
                generation: self.generation,
            })
            .map_err(|e| CoreError::InvalidConfig(format!("SK_STOP failed: {e:?}")))?;
        self.kernel_session
            .release(SkId {
                generation: self.generation,
            })
            .map_err(|e| CoreError::InvalidConfig(format!("SK_RELEASE failed: {e:?}")))?;
        self.control_plane
            .complete_host_reclamation(&mut self.reset_page)
            .map_err(|e| {
                CoreError::InvalidConfig(format!("complete_host_reclamation failed: {e}"))
            })?;
        // Best-effort fail-safe NVRAM commit: if guest RAM was corrupted, return error AFTER
        // hardware reclamation has already succeeded so host stability is never compromised.
        let count: usize = self.nvram_store.commit_post_shutdown(&self.nvram_ram)?;
        self.committed_nvram_var_count = Some(count);
        Ok(())
    }

    /// Returns the resolved audited firmware bundle used by this session.
    pub fn firmware_bundle(&self) -> &SideKernelFirmwareBundle {
        &self.firmware_bundle
    }

    /// Returns the immutable staged handoff artifacts.
    pub fn staged(&self) -> &StagedPartitionArtifacts {
        &self.staged
    }

    /// Returns the synthesized 16 KiB SMBIOS 3.0 region, if enabled in the plan.
    pub fn smbios3_ram(&self) -> Option<&[u8]> {
        self.smbios3_ram.as_deref()
    }

    /// Read-only view of the zero-initialized 4 KiB phantom MADT Type 1 I/O APIC page (`R25-P1-02`).
    pub fn phantom_ioapic_ram(&self) -> Option<&[u8]> {
        self.phantom_ioapic_ram.as_deref()
    }

    /// Mutable access to the 256 KiB live NVRAM RAM slice (for test/guest simulation).
    pub fn nvram_ram_mut(&mut self) -> &mut [u8] {
        &mut self.nvram_ram
    }

    /// Mutable access to the 4 KiB `"SKRS"` reset mailbox page (for test/guest simulation).
    pub fn reset_page_mut(&mut self) -> &mut [u8] {
        &mut self.reset_page
    }

    /// Current underlying kernel session state.
    pub fn kernel_session_state(&self) -> SessionState {
        self.kernel_session.session_state()
    }

    /// Current `"SKRS"` mailbox `HostState` word.
    pub fn skrs_host_state(&self) -> Option<ResetHostState> {
        let raw: u32 = u32::from_le_bytes([
            self.reset_page[28],
            self.reset_page[29],
            self.reset_page[30],
            self.reset_page[31],
        ]);
        ResetHostState::from_u32(raw)
    }

    /// Number of active NVRAM variables committed on teardown, if completed.
    pub fn committed_nvram_var_count(&self) -> Option<usize> {
        self.committed_nvram_var_count
    }

    /// Returns an `InstanceStatus` snapshot suitable for `sidekerneld` D-Bus reporting.
    pub fn status(&self) -> InstanceStatus {
        InstanceStatus {
            profile_id: self.profile_id.clone(),
            backend: BackendKind::Native,
            state: self.control_plane.state(),
            display_width: 0,
            display_height: 0,
            last_error: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet, HashMap};

    use sidekernel_boot::{SIDEKERNEL_EDK2_LOCK_NAME, SIDEKERNEL_PAYLOAD_ELF_NAME};
    use sidekernel_partition::{
        ClockMemoryLayout, DeviceBar, MemoryKind, MemorySpaceKind, PartitionCpu,
        PartitionPlanBuilder, PciApertureWindow, PciLease, PciRootBridge, PhysicalRange,
        PrivateMemoryLayout, TimerPolicy,
    };
    use sidekernel_payload::{
        FirmwareProfile, FirmwareVolumePlacement, GUID_EFI_GLOBAL_VARIABLE,
        GUID_EFI_IMAGE_SECURITY_DATABASE, GUID_SIDEKERNEL_SIGNATURE_OWNER, VAR_ATTR_AUTH_NV_BS_RT,
        VAR_ATTR_NV_BS_RT, build_spec_valid_universal_payload_elf, encode_efi_timestamp,
        make_sha256_efi_signature_list, make_x509_efi_signature_list,
    };

    use crate::control_plane::{RESET_ABI_VERSION, RESET_MAILBOX_MAGIC, ResetReason};

    use super::*;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir: PathBuf =
            std::env::temp_dir().join(format!("sidekernel-stage7b-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir temp dir");
        dir
    }

    fn setup_fixture(
        root: &Path,
    ) -> (
        PathBuf,
        PathBuf,
        PartitionPlan,
        HobLayoutConfig,
        Vec<RegisteredHostPool>,
        SimulatedKernelSession,
        Vec<AuthenticatedNvramEntry>,
    ) {
        let fw_dir: PathBuf = root.join("firmware");
        let state_dir: PathBuf = root.join("state");
        fs::create_dir_all(&fw_dir).expect("mkdir fw");
        fs::create_dir_all(&state_dir).expect("mkdir state");

        let elf: Vec<u8> =
            build_spec_valid_universal_payload_elf(0x4000_0000, 0x0002_0000, Some(0x0001_0000));
        fs::write(fw_dir.join(SIDEKERNEL_PAYLOAD_ELF_NAME), &elf).expect("write elf");
        fs::write(fw_dir.join(SIDEKERNEL_EDK2_LOCK_NAME), b"# test lock\n").expect("write lock");

        let low_ram: PhysicalRange =
            PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam)
                .expect("low");
        let main_ram: PhysicalRange =
            PhysicalRange::new(0x4000_0000, 0x3E00_0000, MemoryKind::UsableRam).expect("main");
        let acpi_reclaim: PhysicalRange =
            PhysicalRange::new(0x7F00_0000, 0x0008_0000, MemoryKind::AcpiReclaim).expect("acpi");

        let plan: PartitionPlan = PartitionPlanBuilder {
            bsp_apic_id: 2,
            cpus: vec![
                PartitionCpu {
                    linux_cpu_id: 2,
                    apic_id: 2,
                    acpi_uid: 0,
                    package_id: 0,
                    core_id: 1,
                },
                PartitionCpu {
                    linux_cpu_id: 3,
                    apic_id: 3,
                    acpi_uid: 1,
                    package_id: 0,
                    core_id: 2,
                },
            ],
            host_core_thread_counts: HashMap::<(u32, u32), u32>::new(),
            ram: vec![main_ram],
            low_memory: vec![low_ram],
            acpi_reclaim,
            pci_roots: vec![PciRootBridge {
                segment: 0,
                start_bus: 1,
                end_bus: 1,
                acpi_uid: 1,
                ecam_base_bus0: 0xE000_0000,
                osc_granted_control_mask: 0x15,
                mmio_windows: vec![PciApertureWindow {
                    base: 0xD000_0000,
                    length: 0x0200_0000,
                    space: MemorySpaceKind::Mem32,
                }],
            }],
            devices: vec![PciLease {
                segment: 0,
                bus: 1,
                devfn: 0,
                iommu_group: 1,
                class_code: Some(0x010802),
                bars: vec![DeviceBar {
                    base: 0xD000_0000,
                    length: 0x4000,
                    space: MemorySpaceKind::Mem32,
                }],
            }],
            dma_ranges: vec![main_ram],
            timer: TimerPolicy::default(),
            tpm: None,
            private_memory: Some(PrivateMemoryLayout {
                epoch: 1,
                clock: Some(ClockMemoryLayout {
                    acpi_snapshot_phys: 0x7F10_0000,
                    acpi_mailbox_phys: 0x7F10_1000,
                    uefi_snapshot_phys: 0x7F10_2000,
                    uefi_mailbox_phys: 0x7F10_3000,
                }),
                display: None,
                reset_mailbox_phys: Some(0x7F10_4000),
                nvram_store_phys: Some(0x7F14_0000),
                smbios3_table_phys: Some(0x7F18_0000),
                phantom_ioapic_phys: Some(0x7F19_0000),
            }),
            direct_physical_msi: true,
        }
        .build()
        .expect("plan");

        let hob_layout: HobLayoutConfig = HobLayoutConfig {
            hob_pool: PhysicalRange::new(0x4400_0000, 0x0004_0000, MemoryKind::UsableRam)
                .expect("hob"),
            fv_placements: vec![
                FirmwareVolumePlacement::new("uefi_fv", 0x4100_0000),
                FirmwareVolumePlacement::new("bds_fv", 0x4200_0000),
            ],
            stack_region: PhysicalRange::new(0x4020_0000, 0x0001_0000, MemoryKind::UsableRam)
                .expect("stack"),
            page_table_region: PhysicalRange::new(0x4010_0000, 0x0001_0000, MemoryKind::UsableRam)
                .expect("pt"),
            cpu_phys_address_bits: 39,
            profile: FirmwareProfile {
                use_1g_page_tables: true,
                configured_uefi_region_size: 0x0400_0000,
                require_below_4g_workspace: true,
                require_bds_fv: true,
                require_upld_info: false,
                allow_no_pci: false,
                cpu_supports_1g_pages: true,
                patched_multi_root_segment_info: true,
                clock_provider_wired: true,
                expected_elf_sha256: None,
            },
            graphics: None,
        };

        let pools: Vec<RegisteredHostPool> = vec![
            RegisteredHostPool {
                pool_id: 0,
                range: low_ram,
            },
            RegisteredHostPool {
                pool_id: 1,
                range: main_ram,
            },
            RegisteredHostPool {
                pool_id: 2,
                range: acpi_reclaim,
            },
            RegisteredHostPool {
                pool_id: 3,
                range: PhysicalRange::new(0x7F10_0000, 0x2000, MemoryKind::ClockNvs)
                    .expect("clk_nvs"),
            },
            RegisteredHostPool {
                pool_id: 4,
                range: PhysicalRange::new(0x7F10_2000, 0x3000, MemoryKind::ClockRuntime)
                    .expect("clk_rt"),
            },
            RegisteredHostPool {
                pool_id: 5,
                range: PhysicalRange::new(0x7F14_0000, 0x44000, MemoryKind::ClockRuntime)
                    .expect("nvram_smbios_rt"),
            },
            RegisteredHostPool {
                pool_id: 6,
                range: PhysicalRange::new(0x7F19_0000, 0x1000, MemoryKind::DisplayRing)
                    .expect("phantom_ioapic_reserved"),
            },
        ];
        let pools_map: BTreeMap<u32, PhysicalRange> = pools
            .iter()
            .map(|p: &RegisteredHostPool| (p.pool_id, p.range))
            .collect();
        let mut groups: BTreeMap<u32, BTreeSet<(u16, u8, u8)>> =
            BTreeMap::<u32, BTreeSet<(u16, u8, u8)>>::new();
        groups.insert(1, BTreeSet::from([(0u16, 1u8, 0u8)]));
        let kernel_session: SimulatedKernelSession = SimulatedKernelSession::new(groups, pools_map);

        let ts: [u8; 16] = encode_efi_timestamp(2026, 12, 31);
        let cert_esl: Vec<u8> =
            make_x509_efi_signature_list(GUID_SIDEKERNEL_SIGNATURE_OWNER, b"STAGE7B_TEST_CERT")
                .expect("cert esl");
        let dbx_esl: Vec<u8> =
            make_sha256_efi_signature_list(GUID_SIDEKERNEL_SIGNATURE_OWNER, &[[0x42u8; 32]])
                .expect("dbx esl");
        let initial_nvram: Vec<AuthenticatedNvramEntry> = vec![
            AuthenticatedNvramEntry {
                name: String::from("db"),
                vendor_guid: GUID_EFI_IMAGE_SECURITY_DATABASE,
                attributes: VAR_ATTR_AUTH_NV_BS_RT,
                timestamp: ts,
                data: cert_esl.clone(),
            },
            AuthenticatedNvramEntry {
                name: String::from("dbx"),
                vendor_guid: GUID_EFI_IMAGE_SECURITY_DATABASE,
                attributes: VAR_ATTR_AUTH_NV_BS_RT,
                timestamp: ts,
                data: dbx_esl,
            },
            AuthenticatedNvramEntry {
                name: String::from("PK"),
                vendor_guid: GUID_EFI_GLOBAL_VARIABLE,
                attributes: VAR_ATTR_AUTH_NV_BS_RT,
                timestamp: ts,
                data: cert_esl,
            },
        ];

        (
            fw_dir,
            state_dir,
            plan,
            hob_layout,
            pools,
            kernel_session,
            initial_nvram,
        )
    }

    #[test]
    fn stage7b_guest_shutdown_persists_nvram_and_reclaims_simulated_kernel_session() {
        let root: PathBuf = temp_test_dir("guest-shutdown");
        let (fw_dir, state_dir, plan, hob_layout, pools, kernel_session, initial_nvram) =
            setup_fixture(&root);
        let smbios_id: SmbiosHardwareIdentity = SmbiosHardwareIdentity::default();
        let init_time: CivilTime = CivilTime {
            year: 2026,
            month: 12,
            day: 31,
            hour: 12,
            minute: 0,
            second: 0,
            nanosecond: 0,
            timezone: 0,
            daylight: 0,
        };

        let mut session: NativePartitionSession = NativePartitionSession::launch_simulated(
            SimulatedSessionLaunchConfig {
                profile_id: "win11-gaming",
                firmware_dir: &fw_dir,
                state_dir: &state_dir,
                plan: &plan,
                hob_layout: &hob_layout,
                registered_pools: &pools,
                initial_nvram_entries: &initial_nvram,
                smbios_identity: &smbios_id,
                initial_time: init_time,
                initial_tick: 1_000_000,
                display_width: 1280,
                display_height: 720,
            },
            kernel_session,
        )
        .expect("launch simulated session");

        assert_eq!(session.status().state, InstanceState::Running);
        assert_eq!(session.kernel_session_state(), SessionState::Running);
        assert!(session.smbios3_ram().is_some());
        assert_eq!(
            session.phantom_ioapic_ram(),
            Some(&[0u8; sidekernel_partition::PHANTOM_IOAPIC_SIZE_BYTES as usize][..])
        );
        assert_eq!(CONTROL_PLANE_POLL_INTERVAL_MS, 1);
        assert_eq!(
            CONTROL_PLANE_POLL_INTERVAL,
            std::time::Duration::from_millis(1)
        );

        // Simulate guest writing a new variable into the live 256 KiB NVRAM store.
        let mut updated_entries: Vec<AuthenticatedNvramEntry> = initial_nvram.clone();
        updated_entries.push(AuthenticatedNvramEntry {
            name: String::from("Boot0000"),
            vendor_guid: GUID_EFI_GLOBAL_VARIABLE,
            attributes: VAR_ATTR_NV_BS_RT,
            timestamp: encode_efi_timestamp(2026, 12, 31),
            data: b"WindowsBootManager".to_vec(),
        });
        let guest_nvram: Vec<u8> =
            build_authenticated_nvram_store(NVRAM_STORE_SIZE_BYTES as usize, &updated_entries)
                .expect("guest nvram");
        session.nvram_ram_mut().copy_from_slice(&guest_nvram);

        // Simulate guest publishing SKRS v1 Shutdown request.
        let rst: &mut [u8] = session.reset_page_mut();
        rst[0..4].copy_from_slice(&RESET_MAILBOX_MAGIC);
        rst[4..6].copy_from_slice(&RESET_ABI_VERSION.to_le_bytes());
        rst[6..8].copy_from_slice(&0u16.to_le_bytes());
        rst[8..16].copy_from_slice(&1u64.to_le_bytes());
        rst[16..20].copy_from_slice(&(ResetReason::Shutdown as u32).to_le_bytes());
        rst[20..24].copy_from_slice(&1u32.to_le_bytes());
        rst[24..28].copy_from_slice(&1u32.to_le_bytes());

        let outcome: ControlPlaneTickOutcome = session.tick(1_500_000).expect("tick shutdown");
        assert!(outcome.reset_request.is_some());
        assert_eq!(session.status().state, InstanceState::Stopped);
        assert_eq!(session.kernel_session_state(), SessionState::Released);
        assert_eq!(session.skrs_host_state(), Some(ResetHostState::Reclaimed));
        assert_eq!(session.committed_nvram_var_count(), Some(4));

        // Verify persisted nvram_256k.bin reloads on next boot with Boot0000 intact!
        let store: ProfileNvramStore =
            ProfileNvramStore::for_profile(&state_dir, "win11-gaming").expect("store");
        let reloaded: Vec<u8> = store.load_or_initialize(&[]).expect("reload");
        let parsed: Vec<AuthenticatedNvramEntry> =
            parse_authenticated_nvram_store(&reloaded).expect("parse reloaded");
        assert_eq!(parsed.len(), 4);
        assert!(parsed.iter().any(|e| e.name == "Boot0000"));
        assert!(parsed.iter().any(|e| e.name == "dbx"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn stage7b_force_stop_reclaims_and_corrupt_guest_nvram_cannot_clobber_disk() {
        let root: PathBuf = temp_test_dir("force-stop");
        let (fw_dir, state_dir, plan, hob_layout, pools, kernel_session, initial_nvram) =
            setup_fixture(&root);
        let smbios_id: SmbiosHardwareIdentity = SmbiosHardwareIdentity::default();
        let init_time: CivilTime = CivilTime {
            year: 2026,
            month: 12,
            day: 31,
            hour: 12,
            minute: 0,
            second: 0,
            nanosecond: 0,
            timezone: 0,
            daylight: 0,
        };

        let mut session: NativePartitionSession = NativePartitionSession::launch_simulated(
            SimulatedSessionLaunchConfig {
                profile_id: "arch-secondary",
                firmware_dir: &fw_dir,
                state_dir: &state_dir,
                plan: &plan,
                hob_layout: &hob_layout,
                registered_pools: &pools,
                initial_nvram_entries: &initial_nvram,
                smbios_identity: &smbios_id,
                initial_time: init_time,
                initial_tick: 1_000_000,
                display_width: 1280,
                display_height: 720,
            },
            kernel_session,
        )
        .expect("launch");

        // Corrupt the live guest NVRAM RAM header before host Force Power Off!
        session.nvram_ram_mut()[0..16].fill(0xDEu8);
        let err: CoreError = session
            .force_stop()
            .expect_err("corrupt NVRAM commit must return error after reclamation");
        assert!(err.to_string().contains("corrupt profile NVRAM"));
        // Hardware session & control plane MUST STILL be cleanly reclaimed!
        assert_eq!(session.status().state, InstanceState::Stopped);
        assert_eq!(session.kernel_session_state(), SessionState::Released);
        assert_eq!(session.skrs_host_state(), Some(ResetHostState::Reclaimed));

        // Good on-disk nvram_256k.bin MUST remain intact!
        let store: ProfileNvramStore =
            ProfileNvramStore::for_profile(&state_dir, "arch-secondary").expect("store");
        let preserved: Vec<u8> = store.load_or_initialize(&[]).expect("preserved");
        let parsed: Vec<AuthenticatedNvramEntry> =
            parse_authenticated_nvram_store(&preserved).expect("parse preserved");
        assert_eq!(parsed.len(), 3);

        // Path traversal profile IDs MUST be rejected!
        assert!(ProfileNvramStore::for_profile(&state_dir, "../escape").is_err());
        assert!(ProfileNvramStore::for_profile(&state_dir, "foo/bar").is_err());
        assert!(ProfileNvramStore::for_profile(&state_dir, "").is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
