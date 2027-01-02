//! Turnkey Host Partition Session Coordinator (`#![forbid(unsafe_code)]`).
//!
//! Unifies every userspace bare-metal component into a single deterministic lifecycle that works
//! identically across BOTH:
//! - Offline simulated testing (`SimulatedKernelSession` + `NoopSharedMemory`), and
//! - Live bare-metal / QEMU Linux execution (`LinuxDeviceKernelSession` on `/dev/sidekernel`
//!   + `FileBackedSharedMemory` on `/dev/mem` with `O_RDWR | O_SYNC`, zero `unsafe`!).
//!
//! Components coordinated:
//! - `sidekernel_boot::SideKernelFirmwareBundle` (audited `SideKernelPayload.elf` + `edk2.lock`)
//! - `ProfileNvramStore` (atomic per-profile 256 KiB authenticated EMU NVRAM persistence)
//! - `sidekernel_payload::build_smbios3_region` (partition-scoped SMBIOS 3.0 `_SM3_` table)
//! - `stage_partition_artifacts` + `build_partition_kstg_image` + `build_uapi_lease_plan`
//! - `KernelSessionTransport` (`SK_ADD_* -> SK_STAGE -> SK_PARK -> SK_START -> SK_STOP -> SK_RELEASE`)
//! - `PartitionControlPlane` (`SKCK` v2 seqlock + `SKFB` v1 + `SKRS` v1 `Running -> Stopping -> Stopped`)

use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use sidekernel_boot::{
    SideKernelFirmwareBundle, discover_sidekernel_firmware_for_base_in,
    discover_sidekernel_firmware_in,
};
use sidekernel_clock::{
    CLOCK_DEFAULT_HZ, CLOCK_MAILBOX_SIZE, CLOCK_SNAPSHOT_SIZE, CivilTime, ClockAuthority,
    SharedClockPages,
};
use sidekernel_core::{BackendKind, CoreError, InstanceState, InstanceStatus};
use sidekernel_display::{
    LiveSkfbConsumer, RING_PIXEL_SLOTS_OFFSET, SharedFrameRing, SkfbPhysTransport, SoftwareFrame,
};
use sidekernel_native_sys::{
    LinuxDeviceKernelSession, MMAP_PAGE_SIZE, MmapPhysWindow, open_dev_mem, open_dev_mem_cached,
};
use sidekernel_native_uapi::{
    KernelSessionTransport, KstgBlob, SessionState, SimulatedKernelSession, SkCpu, SkId,
};
use sidekernel_partition::{
    ClockMemoryLayout, NVRAM_STORE_SIZE_BYTES, PartitionPlan, PrivateMemoryLayout,
};
use sidekernel_payload::{
    AuthenticatedNvramEntry, GUID_EFI_GLOBAL_VARIABLE, GUID_EFI_IMAGE_SECURITY_DATABASE,
    GUID_SIDEKERNEL_SIGNATURE_OWNER, HobLayoutConfig, MAX_PCI_OPTION_ROM_BYTES,
    PCI_ROM_STAGE_OFFSET_IN_FW_POOL, PCI_ROM_STAGE_WINDOW_BYTES, PciOptionRomPlacement,
    SanitizedPciOptionRom, SmbiosHardwareIdentity, VAR_ATTR_AUTH_NV_BS_RT,
    build_authenticated_nvram_store, build_smbios3_region, encode_efi_timestamp,
    make_sha256_efi_signature_list, parse_authenticated_nvram_store, sanitize_efi_pci_option_rom,
    validate_smbios3_region,
};

use crate::control_plane::{
    ControlPlaneTickOutcome, PartitionControlPlane, RESET_PAGE_SIZE, ResetHostState,
};
use crate::display_handoff::SingleGpuHandoffToken;
use crate::host_driver::{HostDriverUnbindGuard, PrimaryGpuPolicy};
use crate::kstg_bundle::{KstgBundleExtras, build_partition_kstg_image};
use crate::{
    RegisteredHostPool, StagedPartitionArtifacts, UapiLeasePlan, build_uapi_lease_plan,
    stage_partition_artifacts_with_roms,
};

/// Minimum microsecond interval (~60 Hz) between live physical `SKFB` ring polls so high-rate
/// guest frame spam can never starve the 1 ms `SKCK` clock control plane (`R35-P1-01`).
const SKFB_LIVE_POLL_INTERVAL_US: u64 = 16_000;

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

/// Physical-address shared-memory byte accessor for partition-private control pages (`SKCK`,
/// `SKRS`, `SKNV`), keeping `backend-native` 100% `#![forbid(unsafe_code)]`.
pub trait SharedMemoryTransport {
    /// Returns `true` when this transport synchronizes against external physical memory
    /// (such as `/dev/mem` or a test file) rather than in-process buffers.
    fn is_live(&self) -> bool;

    /// Reads `dst.len()` bytes from physical address `phys_addr`.
    fn read_phys_at(&self, phys_addr: u64, dst: &mut [u8]) -> Result<(), CoreError>;

    /// Writes `src` to physical address `phys_addr`.
    fn write_phys_at(&mut self, phys_addr: u64, src: &[u8]) -> Result<(), CoreError>;

    /// Aligned `u32` acquire load at `phys_addr` (uses `MmapPhysWindow::read_u32_acquire` on live `/dev/mem`).
    fn read_u32_acquire(&self, phys_addr: u64) -> Result<u32, CoreError> {
        let mut raw: [u8; 4] = [0u8; 4];
        self.read_phys_at(phys_addr, &mut raw)?;
        Ok(u32::from_le_bytes(raw))
    }

    /// Aligned `u32` release store at `phys_addr` (uses `MmapPhysWindow::write_u32_release` on live `/dev/mem`).
    fn write_u32_release(&mut self, phys_addr: u64, value: u32) -> Result<(), CoreError> {
        self.write_phys_at(phys_addr, &value.to_le_bytes())
    }

    /// Publishes an 80-byte `"SKCK"` v2 clock snapshot using strict `odd -> payload -> even` seqlock ordering.
    fn write_skck_snapshot_seqlock(
        &mut self,
        snap_phys: u64,
        snap_page: &[u8],
    ) -> Result<(), CoreError> {
        if snap_page.len() < CLOCK_SNAPSHOT_SIZE {
            return Err(CoreError::InvalidConfig(String::from(
                "clock snapshot buffer shorter than CLOCK_SNAPSHOT_SIZE",
            )));
        }
        let even_seq: u32 = read_le_u32(snap_page, 16);
        let odd_seq: u32 = even_seq.wrapping_sub(1);
        self.write_u32_release(snap_phys + 16, odd_seq)?;
        self.write_phys_at(snap_phys + 20, &snap_page[20..CLOCK_SNAPSHOT_SIZE])?;
        self.write_u32_release(snap_phys + 16, even_seq)?;
        Ok(())
    }
}

/// No-op shared-memory transport for in-process simulated sessions (`launch_simulated`).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopSharedMemory;

impl SharedMemoryTransport for NoopSharedMemory {
    fn is_live(&self) -> bool {
        false
    }

    fn read_phys_at(&self, _phys_addr: u64, _dst: &mut [u8]) -> Result<(), CoreError> {
        Ok(())
    }

    fn write_phys_at(&mut self, _phys_addr: u64, _src: &[u8]) -> Result<(), CoreError> {
        Ok(())
    }
}

/// File-backed physical memory transport (`pread`/`pwrite` via `FileExt`, zero `unsafe`!).
///
/// Used directly with `/dev/mem` (`O_RDWR | O_SYNC`, `base_phys_offset = 0`) on live Linux hosts,
/// or with a temporary backing file (`base_phys_offset = region_base`) in host unit tests.
#[derive(Debug)]
pub struct FileBackedSharedMemory {
    file: File,
    base_phys_offset: u64,
}

impl FileBackedSharedMemory {
    /// Opens `/dev/mem` (`O_RDWR | O_SYNC | O_CLOEXEC`) for live physical-address access.
    pub fn open_dev_mem() -> Result<Self, CoreError> {
        let file: File = open_dev_mem().map_err(|e: std::io::Error| {
            CoreError::InvalidConfig(format!("failed to open /dev/mem: {e}"))
        })?;
        Ok(Self {
            file,
            base_phys_offset: 0,
        })
    }

    /// Wraps an already-opened `File` where physical address `phys_addr` maps to file offset
    /// `phys_addr - base_phys_offset`.
    pub fn from_file(file: File, base_phys_offset: u64) -> Self {
        Self {
            file,
            base_phys_offset,
        }
    }

    fn map_offset(&self, phys_addr: u64) -> Result<u64, CoreError> {
        phys_addr.checked_sub(self.base_phys_offset).ok_or_else(|| {
            CoreError::InvalidConfig(format!(
                "physical address {phys_addr:#x} below backing base {:#x}",
                self.base_phys_offset
            ))
        })
    }
}

impl SharedMemoryTransport for FileBackedSharedMemory {
    fn is_live(&self) -> bool {
        true
    }

    fn read_phys_at(&self, phys_addr: u64, dst: &mut [u8]) -> Result<(), CoreError> {
        let offset: u64 = self.map_offset(phys_addr)?;
        self.file
            .read_exact_at(dst, offset)
            .map_err(|e: std::io::Error| {
                CoreError::InvalidConfig(format!(
                    "shared memory read at {phys_addr:#x} ({} bytes) failed: {e}",
                    dst.len()
                ))
            })
    }

    fn write_phys_at(&mut self, phys_addr: u64, src: &[u8]) -> Result<(), CoreError> {
        let offset: u64 = self.map_offset(phys_addr)?;
        self.file
            .write_all_at(src, offset)
            .map_err(|e: std::io::Error| {
                CoreError::InvalidConfig(format!(
                    "shared memory write at {phys_addr:#x} ({} bytes) failed: {e}",
                    src.len()
                ))
            })
    }
}

/// Live `/dev/mem` shared-memory transport combining lock-free `MmapPhysWindow` mappings for hot
/// control-plane pages (`SKCK` + `SKRS`, ~30 ns seqlock updates with zero syscalls) and `FileExt`
/// fallback for cold regions (post-shutdown 256 KiB `"SKNV"` readback, diagnostic pages).
///
/// Remains 100% `#![forbid(unsafe_code)]` by delegating raw `mmap` to `sidekernel-native-sys`.
#[derive(Debug)]
pub struct MappedDevMemSharedMemory {
    dev_mem: File,
    windows: Vec<MmapPhysWindow>,
}

impl MappedDevMemSharedMemory {
    /// Opens `/dev/mem` (`O_RDWR | O_SYNC`) and maps all configured `SKCK` and `SKRS` 4 KiB pages.
    pub fn open_for_private_memory(pm: Option<PrivateMemoryLayout>) -> Result<Self, CoreError> {
        let dev_mem: File = open_dev_mem().map_err(|e: std::io::Error| {
            CoreError::InvalidConfig(format!("failed to open /dev/mem: {e}"))
        })?;
        let mut windows: Vec<MmapPhysWindow> = Vec::<MmapPhysWindow>::new();
        if let Some(layout) = pm {
            let mut page_addrs: Vec<u64> = Vec::<u64>::new();
            if let Some(clk) = layout.clock {
                page_addrs.push(clk.acpi_snapshot_phys);
                page_addrs.push(clk.acpi_mailbox_phys);
                page_addrs.push(clk.uefi_snapshot_phys);
                page_addrs.push(clk.uefi_mailbox_phys);
            }
            if let Some(rst) = layout.reset_mailbox_phys {
                page_addrs.push(rst);
            }
            for addr in page_addrs {
                let win: MmapPhysWindow = MmapPhysWindow::map_fd(&dev_mem, addr, MMAP_PAGE_SIZE)
                    .map_err(|e: std::io::Error| {
                        CoreError::InvalidConfig(format!(
                            "failed to mmap /dev/mem control page {addr:#x}: {e}"
                        ))
                    })?;
                windows.push(win);
            }
            // R35-P1-01: Map the ENTIRE `SKFB` ring (`0x0000..total_len`) as one contiguous
            // Write-Back (`WB`) cached `MmapPhysWindow` via `open_dev_mem_cached()` (without
            // `O_SYNC`) so pixel copies achieve ~40 GB/s with zero `pread(/dev/mem)` per-page
            // `memremap`/`memunmap` TLB shootdowns and zero PAT aliasing against the guest!
            if let Some(disp) = layout.display {
                let total_u64: u64 = RING_PIXEL_SLOTS_OFFSET
                    .checked_add(u64::from(disp.slot_count).saturating_mul(disp.slot_capacity))
                    .ok_or_else(|| {
                        CoreError::InvalidConfig(String::from("SKFB ring total_len overflow"))
                    })?;
                let total_usize: usize = usize::try_from(total_u64).map_err(|_| {
                    CoreError::InvalidConfig(String::from("SKFB ring length exceeds usize"))
                })?;
                let cached_mem: File = open_dev_mem_cached().map_err(|e: std::io::Error| {
                    CoreError::InvalidConfig(format!("failed to open cached /dev/mem: {e}"))
                })?;
                let skfb_win: MmapPhysWindow =
                    MmapPhysWindow::map_fd(&cached_mem, disp.base, total_usize).map_err(
                        |e: std::io::Error| {
                            CoreError::InvalidConfig(format!(
                                "failed to mmap cached SKFB ring {:#x} ({total_usize} bytes): {e}",
                                disp.base
                            ))
                        },
                    )?;
                windows.push(skfb_win);
            }
        }
        Ok(Self { dev_mem, windows })
    }

    fn find_window(&self, phys_addr: u64, byte_len: usize) -> Option<(&MmapPhysWindow, usize)> {
        for win in &self.windows {
            if let Some(off) = win.offset_for(phys_addr, byte_len) {
                return Some((win, off));
            }
        }
        None
    }
}

impl SharedMemoryTransport for MappedDevMemSharedMemory {
    fn is_live(&self) -> bool {
        true
    }

    fn read_phys_at(&self, phys_addr: u64, dst: &mut [u8]) -> Result<(), CoreError> {
        if let Some((win, off)) = self.find_window(phys_addr, dst.len()) {
            return win.read_bytes(off, dst).map_err(|e: std::io::Error| {
                CoreError::InvalidConfig(format!(
                    "mmap read at {phys_addr:#x} ({} bytes) failed: {e}",
                    dst.len()
                ))
            });
        }
        self.dev_mem
            .read_exact_at(dst, phys_addr)
            .map_err(|e: std::io::Error| {
                CoreError::InvalidConfig(format!(
                    "/dev/mem read at {phys_addr:#x} ({} bytes) failed: {e}",
                    dst.len()
                ))
            })
    }

    fn write_phys_at(&mut self, phys_addr: u64, src: &[u8]) -> Result<(), CoreError> {
        if let Some((win, off)) = self.find_window(phys_addr, src.len()) {
            return win.write_bytes(off, src).map_err(|e: std::io::Error| {
                CoreError::InvalidConfig(format!(
                    "mmap write at {phys_addr:#x} ({} bytes) failed: {e}",
                    src.len()
                ))
            });
        }
        self.dev_mem
            .write_all_at(src, phys_addr)
            .map_err(|e: std::io::Error| {
                CoreError::InvalidConfig(format!(
                    "/dev/mem write at {phys_addr:#x} ({} bytes) failed: {e}",
                    src.len()
                ))
            })
    }

    fn read_u32_acquire(&self, phys_addr: u64) -> Result<u32, CoreError> {
        if let Some((win, off)) = self.find_window(phys_addr, 4) {
            return win.read_u32_acquire(off).map_err(|e: std::io::Error| {
                CoreError::InvalidConfig(format!(
                    "mmap read_u32_acquire at {phys_addr:#x} failed: {e}"
                ))
            });
        }
        let mut raw: [u8; 4] = [0u8; 4];
        self.read_phys_at(phys_addr, &mut raw)?;
        Ok(u32::from_le_bytes(raw))
    }

    fn write_u32_release(&mut self, phys_addr: u64, value: u32) -> Result<(), CoreError> {
        if let Some((win, off)) = self.find_window(phys_addr, 4) {
            return win
                .write_u32_release(off, value)
                .map_err(|e: std::io::Error| {
                    CoreError::InvalidConfig(format!(
                        "mmap write_u32_release at {phys_addr:#x} failed: {e}"
                    ))
                });
        }
        self.write_phys_at(phys_addr, &value.to_le_bytes())
    }

    fn write_skck_snapshot_seqlock(
        &mut self,
        snap_phys: u64,
        snap_page: &[u8],
    ) -> Result<(), CoreError> {
        let snap_arr: &[u8; CLOCK_SNAPSHOT_SIZE] = snap_page
            .get(0..CLOCK_SNAPSHOT_SIZE)
            .and_then(|s: &[u8]| <&[u8; CLOCK_SNAPSHOT_SIZE]>::try_from(s).ok())
            .ok_or_else(|| {
                CoreError::InvalidConfig(String::from(
                    "clock snapshot buffer shorter than CLOCK_SNAPSHOT_SIZE",
                ))
            })?;
        if let Some((win, off)) = self.find_window(snap_phys, CLOCK_SNAPSHOT_SIZE) {
            return win
                .write_skck_snapshot_seqlock(off, snap_arr)
                .map_err(|e: std::io::Error| {
                    CoreError::InvalidConfig(format!(
                        "mmap write_skck_snapshot_seqlock at {snap_phys:#x} failed: {e}"
                    ))
                });
        }
        let even_seq: u32 = read_le_u32(snap_page, 16);
        let odd_seq: u32 = even_seq.wrapping_sub(1);
        self.write_u32_release(snap_phys + 16, odd_seq)?;
        self.write_phys_at(snap_phys + 20, &snap_page[20..CLOCK_SNAPSHOT_SIZE])?;
        self.write_u32_release(snap_phys + 16, even_seq)?;
        Ok(())
    }
}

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
/// per-profile NVRAM, SMBIOS 3.0 synthesis, `"KSTG"` v1 bundling, kernel lease/dispatch UAPI,
/// and `PartitionControlPlane`.
pub struct NativePartitionSession<
    T: KernelSessionTransport = SimulatedKernelSession,
    M: SharedMemoryTransport = NoopSharedMemory,
> {
    profile_id: String,
    uapi_generation: u64,
    epoch: u64,
    firmware_bundle: SideKernelFirmwareBundle,
    nvram_store: ProfileNvramStore,
    nvram_ram: Vec<u8>,
    smbios3_ram: Option<Vec<u8>>,
    phantom_ioapic_ram: Option<Vec<u8>>,
    private_memory: Option<PrivateMemoryLayout>,
    staged: StagedPartitionArtifacts,
    // FIELD ORDER INVARIANT: `kernel_session` MUST precede `host_driver_guard` so on Drop
    // `/dev/sidekernel` closes & releases hardware BEFORE host drivers attempt to rebind!
    kernel_session: T,
    host_driver_guard: Option<HostDriverUnbindGuard>,
    shared_mem: M,
    control_plane: PartitionControlPlane,
    clock_pages: SharedClockPages,
    last_flushed_acpi_seq: u32,
    last_flushed_uefi_seq: u32,
    reset_page: Vec<u8>,
    live_skfb: Option<LiveSkfbConsumer>,
    last_skfb_poll_tick: Option<u64>,
    latest_frame: Option<SoftwareFrame>,
    display_width: u32,
    display_height: u32,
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

/// Parameters for launching a `NativePartitionSession` over any `KernelSessionTransport` +
/// `SharedMemoryTransport` (live `/dev/sidekernel` + `/dev/mem`, or file-backed test harness).
pub struct LiveSessionLaunchConfig<'a> {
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
    pub identity_map_gib: u64,
    pub extra_kstg_blobs: &'a [KstgBlob],
    /// Optional explicit GPU PCIe Option ROM `.rom` override (`--gpu-rom`); when `None`, live
    /// bare-metal sessions check `<state_dir>/roms/<bdf>.rom` and then fall back to reading
    /// `/sys/bus/pci/devices/<bdf>/rom` after host driver unbind.
    pub gpu_rom_override: Option<&'a Path>,
    /// True when running in Single-GPU Handoff mode (enforces fail-closed UEFI GOP Option ROM
    /// validation before `SK_ADD_PCI` / `SK_START` so the sole monitor is never left dark).
    pub single_gpu_handoff: bool,
    /// Sealed authorization token minted by [`crate::display_handoff::HostDisplayHandoffGuard`]
    /// permitting `HostDriverUnbindGuard` to unbind the single `boot_vga == 1` GPU.
    pub primary_gpu_token: Option<&'a SingleGpuHandoffToken>,
}

impl NativePartitionSession<SimulatedKernelSession, NoopSharedMemory> {
    /// Discovers the firmware bundle, loads/initializes per-profile `nvram_256k.bin`, builds
    /// SMBIOS 3.0 + `"KSTG"` v1 bundle, stages ACPI+ELF+HOBs, applies leases to `kernel_session`,
    /// parks & starts the partition, and enters `InstanceState::Running` under `PartitionControlPlane`.
    pub fn launch_simulated(
        cfg: SimulatedSessionLaunchConfig<'_>,
        kernel_session: SimulatedKernelSession,
    ) -> Result<Self, CoreError> {
        let live_cfg: LiveSessionLaunchConfig<'_> = LiveSessionLaunchConfig {
            profile_id: cfg.profile_id,
            firmware_dir: cfg.firmware_dir,
            state_dir: cfg.state_dir,
            plan: cfg.plan,
            hob_layout: cfg.hob_layout,
            registered_pools: cfg.registered_pools,
            initial_nvram_entries: cfg.initial_nvram_entries,
            smbios_identity: cfg.smbios_identity,
            initial_time: cfg.initial_time,
            initial_tick: cfg.initial_tick,
            display_width: cfg.display_width,
            display_height: cfg.display_height,
            identity_map_gib: 8,
            extra_kstg_blobs: &[],
            gpu_rom_override: None,
            single_gpu_handoff: false,
            primary_gpu_token: None,
        };
        NativePartitionSession::launch_with_transport(live_cfg, kernel_session, NoopSharedMemory)
    }
}

impl NativePartitionSession<LinuxDeviceKernelSession, MappedDevMemSharedMemory> {
    /// Opens `/dev/sidekernel` and maps `/dev/mem` (`O_RDWR | O_SYNC`, lock-free `MmapPhysWindow`
    /// for hot `SKCK` + `SKRS` control pages) to launch a live bare-metal partition managed
    /// directly by `kernel/sidekernel.ko` and `PartitionControlPlane`.
    pub fn launch_live(cfg: LiveSessionLaunchConfig<'_>) -> Result<Self, CoreError> {
        let primary_policy: PrimaryGpuPolicy<'_> = match cfg.primary_gpu_token {
            Some(tok) => PrimaryGpuPolicy::AuthorizedSingleGpu(tok),
            None => PrimaryGpuPolicy::Forbid,
        };
        let host_driver_guard: HostDriverUnbindGuard =
            HostDriverUnbindGuard::acquire_for_plan_with_policy(cfg.plan, primary_policy)?;
        let kernel_session: LinuxDeviceKernelSession = LinuxDeviceKernelSession::open_default()
            .map_err(|e| {
                CoreError::InvalidConfig(format!("failed to open /dev/sidekernel: {e}"))
            })?;
        let shared_mem: MappedDevMemSharedMemory =
            MappedDevMemSharedMemory::open_for_private_memory(cfg.plan.private_memory)?;
        Self::launch_with_transport_and_guard(
            cfg,
            Some(host_driver_guard),
            kernel_session,
            shared_mem,
        )
    }
}

impl<T: KernelSessionTransport, M: SharedMemoryTransport> NativePartitionSession<T, M> {
    /// Generic turnkey launch pipeline executing identically against simulated or real Linux
    /// kernel/shared-memory transports.
    pub fn launch_with_transport(
        cfg: LiveSessionLaunchConfig<'_>,
        kernel_session: T,
        shared_mem: M,
    ) -> Result<Self, CoreError> {
        Self::launch_with_transport_and_guard(cfg, None, kernel_session, shared_mem)
    }

    // PARAMETER DROP ORDER INVARIANT: `host_driver_guard` MUST precede `kernel_session` because
    // function parameters drop in reverse order on early `Err` return — closing `/dev/sidekernel`
    // strictly BEFORE `host_driver_guard` attempts to rebind detached host PCI/TPM drivers!
    fn launch_with_transport_and_guard(
        cfg: LiveSessionLaunchConfig<'_>,
        host_driver_guard: Option<HostDriverUnbindGuard>,
        mut kernel_session: T,
        mut shared_mem: M,
    ) -> Result<Self, CoreError> {
        let fw_pool_opt: Option<sidekernel_partition::PhysicalRange> = cfg
            .plan
            .ram
            .iter()
            .copied()
            .filter(|r: &sidekernel_partition::PhysicalRange| {
                r.end_exclusive() <= 0x1_0000_0000 && r.length >= 0x0800_0000
            })
            .max_by_key(|r: &sidekernel_partition::PhysicalRange| r.length);
        // R36-P2-02: Never fall back to a wrong-slot ELF when a `< 4 GiB` firmware pool is present.
        let firmware_bundle: SideKernelFirmwareBundle = match fw_pool_opt {
            Some(fw) => {
                discover_sidekernel_firmware_for_base_in(cfg.firmware_dir, fw.base, fw.length)
                    .ok_or_else(|| {
                        CoreError::InvalidConfig(format!(
                            "no audited ET_EXEC SideKernelPayload ELF matching firmware RAM window \
                             [{:#010x}..{:#010x}) found in {} (expected {} alongside edk2.lock)",
                            fw.base,
                            fw.end_exclusive(),
                            cfg.firmware_dir.display(),
                            sidekernel_boot::payload_elf_filename_for_base(fw.base),
                        ))
                    })?
            }
            None => discover_sidekernel_firmware_in(cfg.firmware_dir).ok_or_else(|| {
                CoreError::InvalidConfig(format!(
                    "SideKernel firmware bundle not found in {}",
                    cfg.firmware_dir.display()
                ))
            })?,
        };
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

        // Stage 16 & Stage 19 (`R43-P0-03`): Capture & sanitize GPU UEFI GOP Option ROMs strictly
        // AFTER HostDriverUnbindGuard has detached host GPU drivers and BEFORE SK_ADD_PCI runs FLR!
        let (pci_rom_placements, pci_rom_blobs): (Vec<PciOptionRomPlacement>, Vec<KstgBlob>) =
            resolve_and_stage_gpu_option_roms(
                fw_pool_opt,
                cfg.plan,
                cfg.state_dir,
                cfg.hob_layout.graphics.is_some(),
                shared_mem.is_live(),
                cfg.single_gpu_handoff,
                cfg.gpu_rom_override,
            )?;

        let staged: StagedPartitionArtifacts = stage_partition_artifacts_with_roms(
            cfg.plan,
            &elf_bytes,
            cfg.hob_layout,
            &pci_rom_placements,
        )?;
        // R31-P1-01: Query the authoritative per-FD `/dev/sidekernel` UAPI generation directly
        // from `SK_STATE` (fresh FDs start at 1), keeping `epoch` strictly separate for monotonic
        // cross-reboot shared-memory `SKCK`/`SKRS`/`SKFB` incarnations!
        let uapi_generation: u64 = kernel_session
            .query_state()
            .map_err(|e| CoreError::InvalidConfig(format!("SK_STATE failed: {e:?}")))?
            .generation;
        let epoch: u64 = cfg
            .plan
            .private_memory
            .map_or(uapi_generation, |pm| pm.epoch);

        // Initialize PartitionControlPlane first so the exact initial SKCK v2 snapshot & SKRS v1
        // page are generated deterministically before encoding KSTG v1 and starting CPUs.
        let clock: ClockAuthority = ClockAuthority::new(
            epoch,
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
        let display_ring: SharedFrameRing = SharedFrameRing::new(epoch, 3, slot_bytes)
            .map_err(|e| CoreError::InvalidConfig(format!("SharedFrameRing init failed: {e}")))?;
        let mut reset_page: Vec<u8> = vec![0u8; RESET_PAGE_SIZE];

        let control_plane: PartitionControlPlane = PartitionControlPlane::start_running(
            epoch,
            clock,
            &mut clock_pages,
            cfg.initial_tick,
            display_ring,
            &mut reset_page,
        )
        .map_err(|e| CoreError::InvalidConfig(format!("control plane start failed: {e}")))?;

        let mut combined_extra_blobs: Vec<KstgBlob> =
            Vec::<KstgBlob>::with_capacity(cfg.extra_kstg_blobs.len() + pci_rom_blobs.len());
        combined_extra_blobs.extend_from_slice(cfg.extra_kstg_blobs);
        combined_extra_blobs.extend(pci_rom_blobs);

        let kstg_bytes: Vec<u8> = build_partition_kstg_image(
            cfg.plan,
            &staged,
            &elf_bytes,
            &cfg.hob_layout.fv_placements,
            KstgBundleExtras {
                identity_map_gib: cfg.identity_map_gib,
                initial_clock_snapshot: Some(&clock_pages.uefi_snapshot),
                nvram_store: Some(&nvram_ram),
                smbios3_region: smbios3_ram.as_deref(),
                extra_blobs: &combined_extra_blobs,
            },
        )?;

        let lease_plan: UapiLeasePlan =
            build_uapi_lease_plan(cfg.plan, uapi_generation, cfg.registered_pools)?;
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
        // Stage 12B: If a QEMU `bochs-display` (0x1234:0x1111) was leased in live mode, enable
        // `PCI_COMMAND_MEMORY` and program its 16-bit VBE DISPI registers strictly AFTER
        // `SK_ADD_PCI` (which runs FLR) so `FbGop.efi` and Windows BasicDisplay have an active LFB.
        if shared_mem.is_live()
            && let Some(gfx) = cfg.hob_layout.graphics
        {
            init_bochs_display_if_present(cfg.plan, gfx)?;
        }
        kernel_session
            .stage_kstg(
                uapi_generation,
                staged.build_dispatch_manifest()?,
                &kstg_bytes,
            )
            .map_err(|e| CoreError::InvalidConfig(format!("SK_STAGE failed: {e:?}")))?;

        // Initialize live control-plane physical pages strictly AFTER `SK_STAGE` (which zero-fills
        // SKRS/mailboxes/SKFB) and BEFORE `SK_PARK` / `SK_START`.
        let mut live_skfb: Option<LiveSkfbConsumer> = None;
        if shared_mem.is_live()
            && let Some(pm) = cfg.plan.private_memory
        {
            if let Some(clk) = pm.clock {
                shared_mem.write_phys_at(clk.acpi_snapshot_phys, &clock_pages.acpi_snapshot)?;
                shared_mem.write_phys_at(clk.acpi_mailbox_phys, &clock_pages.acpi_mailbox)?;
                shared_mem.write_phys_at(clk.uefi_snapshot_phys, &clock_pages.uefi_snapshot)?;
                shared_mem.write_phys_at(clk.uefi_mailbox_phys, &clock_pages.uefi_mailbox)?;
            }
            if let Some(rst_phys) = pm.reset_mailbox_phys {
                shared_mem.write_phys_at(rst_phys, &reset_page)?;
            }
            if let Some(disp) = pm.display {
                let consumer: LiveSkfbConsumer =
                    LiveSkfbConsumer::new(disp.base, epoch, disp.slot_count, disp.slot_capacity)
                        .map_err(|e| CoreError::InvalidConfig(format!("SKFB init failed: {e}")))?;
                let mut adapter: SharedMemSkfbAdapter<'_, M> =
                    SharedMemSkfbAdapter(&mut shared_mem);
                consumer
                    .init_ring(&mut adapter)
                    .map_err(CoreError::InvalidConfig)?;
                live_skfb = Some(consumer);
            }
        }

        let last_flushed_acpi_seq: u32 = read_le_u32(&clock_pages.acpi_snapshot, 16);
        let last_flushed_uefi_seq: u32 = read_le_u32(&clock_pages.uefi_snapshot, 16);

        kernel_session
            .park(SkId {
                generation: uapi_generation,
            })
            .map_err(|e| CoreError::InvalidConfig(format!("SK_PARK failed: {e:?}")))?;

        let bsp_cpu: &sidekernel_partition::PartitionCpu =
            cfg.plan.cpus.first().ok_or_else(|| {
                CoreError::InvalidConfig(String::from("partition plan has no BSP CPU"))
            })?;
        kernel_session
            .start(SkCpu {
                generation: uapi_generation,
                cpu: bsp_cpu.linux_cpu_id,
                apic: bsp_cpu.apic_id,
            })
            .map_err(|e| CoreError::InvalidConfig(format!("SK_START failed: {e:?}")))?;

        let (display_width, display_height): (u32, u32) = match cfg.hob_layout.graphics {
            Some(gfx) => (gfx.width, gfx.height),
            None => (cfg.display_width, cfg.display_height),
        };

        Ok(Self {
            profile_id: cfg.profile_id.to_string(),
            uapi_generation,
            epoch,
            firmware_bundle,
            nvram_store,
            nvram_ram,
            smbios3_ram,
            phantom_ioapic_ram,
            private_memory: cfg.plan.private_memory,
            staged,
            kernel_session,
            host_driver_guard,
            shared_mem,
            control_plane,
            clock_pages,
            last_flushed_acpi_seq,
            last_flushed_uefi_seq,
            reset_page,
            live_skfb,
            last_skfb_poll_tick: None,
            latest_frame: None,
            display_width,
            display_height,
            committed_nvram_var_count: None,
        })
    }

    /// Executes one host daemon control-plane tick:
    /// 1. When backed by live physical memory, acquires guest `"SKCK"` mailboxes and `"SKRS"`
    ///    using strict publish-fence-first ordering.
    /// 2. Advances `PartitionControlPlane` (`ClockAuthority` + `SharedFrameRing` + `ResetMailboxWatcher`).
    /// 3. Flushes updated `"SKCK"` snapshots with strict `odd -> payload -> even` seqlock ordering.
    /// 4. If a guest `"SKRS"` shutdown/reset request is observed, immediately stops & releases
    ///    the kernel session, stamps `HostState = Reclaimed`, reads post-shutdown `"SKNV"` RAM,
    ///    and atomically persists the validated 256 KiB NVRAM image back to disk.
    pub fn tick(&mut self, now_ticks: u64) -> Result<ControlPlaneTickOutcome, CoreError> {
        if self.shared_mem.is_live() {
            self.sync_live_inputs_from_phys()?;
        }

        let mut outcome: ControlPlaneTickOutcome = self
            .control_plane
            .tick(&mut self.clock_pages, now_ticks, &mut self.reset_page)
            .map_err(|e| CoreError::InvalidConfig(format!("control plane tick failed: {e}")))?;

        // R35-P1-01: Flush time-critical `SKCK` clock snapshots and `SKRS` host state strictly
        // BEFORE polling `SKFB` pixel slots so a guest `gRT->GetTime()` / `TAD0` RPC is never
        // delayed behind a multi-MiB framebuffer copy!
        if self.shared_mem.is_live() {
            self.flush_live_clock_snapshots()?;
            if outcome.reset_request.is_some()
                && let Some(pm) = self.private_memory
                && let Some(rst_phys) = pm.reset_mailbox_phys
            {
                let host_state: u32 = read_le_u32(&self.reset_page, 28);
                self.shared_mem
                    .write_u32_release(rst_phys + 28, host_state)?;
            }
            if let Some(ref mut skfb) = self.live_skfb {
                let due: bool = match self.last_skfb_poll_tick {
                    None => true,
                    Some(prev) => now_ticks.saturating_sub(prev) >= SKFB_LIVE_POLL_INTERVAL_US,
                };
                if due {
                    self.last_skfb_poll_tick = Some(now_ticks);
                    let mut adapter: SharedMemSkfbAdapter<'_, M> =
                        SharedMemSkfbAdapter(&mut self.shared_mem);
                    if let Ok(Some(frame)) = skfb.poll_latest_frame(&mut adapter) {
                        self.display_width = frame.width;
                        self.display_height = frame.height;
                        self.latest_frame = Some(frame);
                    }
                }
            }
        } else if let Some(lease) = outcome.display_frame.take() {
            let frame: SoftwareFrame = lease.to_software_frame();
            self.display_width = frame.width;
            self.display_height = frame.height;
            self.latest_frame = Some(frame);
            let _ = self.control_plane.release_display_frame(lease);
        }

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

    fn sync_live_inputs_from_phys(&mut self) -> Result<(), CoreError> {
        let Some(pm) = self.private_memory else {
            return Ok(());
        };
        if let Some(clk) = pm.clock {
            pull_clock_mailbox_acquire(
                &self.shared_mem,
                clk.acpi_mailbox_phys,
                &mut self.clock_pages.acpi_mailbox,
            )?;
            pull_clock_mailbox_acquire(
                &self.shared_mem,
                clk.uefi_mailbox_phys,
                &mut self.clock_pages.uefi_mailbox,
            )?;
        }
        if let Some(rst_phys) = pm.reset_mailbox_phys {
            pull_skrs_mailbox_acquire(&self.shared_mem, rst_phys, &mut self.reset_page)?;
        }
        Ok(())
    }

    fn flush_live_clock_snapshots(&mut self) -> Result<(), CoreError> {
        let Some(pm) = self.private_memory else {
            return Ok(());
        };
        let Some(clk): Option<ClockMemoryLayout> = pm.clock else {
            return Ok(());
        };
        let acpi_seq: u32 = read_le_u32(&self.clock_pages.acpi_snapshot, 16);
        if acpi_seq != self.last_flushed_acpi_seq {
            self.shared_mem.write_skck_snapshot_seqlock(
                clk.acpi_snapshot_phys,
                &self.clock_pages.acpi_snapshot,
            )?;
            self.last_flushed_acpi_seq = acpi_seq;
        }
        let uefi_seq: u32 = read_le_u32(&self.clock_pages.uefi_snapshot, 16);
        if uefi_seq != self.last_flushed_uefi_seq {
            self.shared_mem.write_skck_snapshot_seqlock(
                clk.uefi_snapshot_phys,
                &self.clock_pages.uefi_snapshot,
            )?;
            self.last_flushed_uefi_seq = uefi_seq;
        }
        Ok(())
    }

    fn finish_teardown_and_persist_nvram(&mut self) -> Result<(), CoreError> {
        let stop_res = self.kernel_session.stop(SkId {
            generation: self.uapi_generation,
        });
        if let Err(e) = stop_res {
            // R33-P1-02: Disarm host driver rebind guard on stop failure / quarantine so host
            // drivers (especially `tpm_crb`) are never rebound while a guest CPU could still run!
            if let Some(ref mut guard) = self.host_driver_guard {
                guard.disarm();
            }
            return Err(CoreError::InvalidConfig(format!("SK_STOP failed: {e:?}")));
        }
        let release_res = self.kernel_session.release(SkId {
            generation: self.uapi_generation,
        });
        if let Err(e) = release_res {
            if let Some(ref mut guard) = self.host_driver_guard {
                guard.disarm();
            }
            return Err(CoreError::InvalidConfig(format!(
                "SK_RELEASE failed: {e:?}"
            )));
        }
        if self.kernel_session.session_state() == SessionState::Quarantined {
            if let Some(ref mut guard) = self.host_driver_guard {
                guard.disarm();
            }
            return Err(CoreError::InvalidConfig(String::from(
                "kernel session entered Quarantined state during teardown; host drivers disarmed",
            )));
        }
        // Hardware is now cleanly back under Host Linux IOMMU ownership: rebind detached host
        // PCI / TPM2 drivers immediately so Host Linux regains normal access.
        if let Some(mut guard) = self.host_driver_guard.take() {
            guard.rebind_all();
        }
        self.control_plane
            .complete_host_reclamation(&mut self.reset_page)
            .map_err(|e| {
                CoreError::InvalidConfig(format!("complete_host_reclamation failed: {e}"))
            })?;
        if self.shared_mem.is_live()
            && let Some(pm) = self.private_memory
        {
            if let Some(rst_phys) = pm.reset_mailbox_phys {
                let host_state: u32 = read_le_u32(&self.reset_page, 28);
                self.shared_mem
                    .write_u32_release(rst_phys + 28, host_state)?;
            }
            if let Some(nvram_phys) = pm.nvram_store_phys {
                self.shared_mem
                    .read_phys_at(nvram_phys, &mut self.nvram_ram)?;
            }
        }
        // Best-effort fail-safe NVRAM commit: if guest RAM was corrupted, return error AFTER
        // hardware reclamation has already succeeded so host stability is never compromised.
        let count: usize = self.nvram_store.commit_post_shutdown(&self.nvram_ram)?;
        self.committed_nvram_var_count = Some(count);
        Ok(())
    }

    /// Returns the active shared-memory incarnation epoch (`SKCK`/`SKRS`/`SKFB`).
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns the active per-FD kernel UAPI lease generation.
    pub fn uapi_generation(&self) -> u64 {
        self.uapi_generation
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

    /// Read-only view of the latest 256 KiB NVRAM RAM snapshot.
    pub fn nvram_ram(&self) -> &[u8] {
        &self.nvram_ram
    }

    /// Mutable access to the 256 KiB live NVRAM RAM slice (for test/guest simulation).
    pub fn nvram_ram_mut(&mut self) -> &mut [u8] {
        &mut self.nvram_ram
    }

    /// Mutable access to the 4 KiB `"SKRS"` reset mailbox page (for test/guest simulation).
    pub fn reset_page_mut(&mut self) -> &mut [u8] {
        &mut self.reset_page
    }

    /// Borrows the underlying `SharedMemoryTransport` (for reading diagnostic pages).
    pub fn shared_memory(&self) -> &M {
        &self.shared_mem
    }

    /// Current underlying kernel session state.
    pub fn kernel_session_state(&self) -> SessionState {
        self.kernel_session.session_state()
    }

    /// Current `"SKRS"` mailbox `HostState` word.
    pub fn skrs_host_state(&self) -> Option<ResetHostState> {
        let raw: u32 = read_le_u32(&self.reset_page, 28);
        ResetHostState::from_u32(raw)
    }

    /// Returns `true` if the underlying kernel session entered `Quarantined` state or the host
    /// driver unbind guard was disarmed during failed teardown (`R43-P0-02`).
    pub fn is_quarantined(&self) -> bool {
        self.kernel_session.session_state() == SessionState::Quarantined
            || self
                .host_driver_guard
                .as_ref()
                .is_some_and(HostDriverUnbindGuard::is_disarmed)
    }

    /// Number of active NVRAM variables committed on teardown, if completed.
    pub fn committed_nvram_var_count(&self) -> Option<usize> {
        self.committed_nvram_var_count
    }

    /// Takes the most recently captured `SKFB` frame snapshot, if any new frame arrived.
    pub fn take_latest_frame(&mut self) -> Option<SoftwareFrame> {
        self.latest_frame.take()
    }

    /// Returns an `InstanceStatus` snapshot suitable for `sidekerneld` D-Bus reporting (`R32-P2-02`).
    pub fn status(&self) -> InstanceStatus {
        InstanceStatus {
            profile_id: self.profile_id.clone(),
            backend: BackendKind::Native,
            state: self.control_plane.state(),
            display_width: self.display_width,
            display_height: self.display_height,
            last_error: None,
        }
    }
}

struct SharedMemSkfbAdapter<'a, M: SharedMemoryTransport>(&'a mut M);

impl<M: SharedMemoryTransport> SkfbPhysTransport for SharedMemSkfbAdapter<'_, M> {
    fn read_phys(&self, phys_addr: u64, dst: &mut [u8]) -> Result<(), String> {
        self.0
            .read_phys_at(phys_addr, dst)
            .map_err(|e: CoreError| e.to_string())
    }

    fn write_phys(&mut self, phys_addr: u64, src: &[u8]) -> Result<(), String> {
        self.0
            .write_phys_at(phys_addr, src)
            .map_err(|e: CoreError| e.to_string())
    }

    fn read_u32_acquire(&self, phys_addr: u64) -> Result<u32, String> {
        self.0
            .read_u32_acquire(phys_addr)
            .map_err(|e: CoreError| e.to_string())
    }

    fn write_u32_release(&mut self, phys_addr: u64, value: u32) -> Result<(), String> {
        self.0
            .write_u32_release(phys_addr, value)
            .map_err(|e: CoreError| e.to_string())
    }
}

fn read_le_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// RAII guard that enables `/sys/bus/pci/devices/<bdf>/rom` by writing `"1"` and unconditionally
/// disables it (`"0"`) on drop so the host kernel never leaves a GPU ROM BAR mapped.
struct SysfsRomEnableGuard {
    rom_path: PathBuf,
}

impl SysfsRomEnableGuard {
    fn open(rom_path: PathBuf) -> Result<Self, CoreError> {
        fs::write(&rom_path, b"1").map_err(|e: std::io::Error| {
            CoreError::InvalidConfig(format!(
                "failed to enable PCI Option ROM {}: {e}",
                rom_path.display()
            ))
        })?;
        Ok(Self { rom_path })
    }
}

impl Drop for SysfsRomEnableGuard {
    fn drop(&mut self) {
        let _ = fs::write(&self.rom_path, b"0");
    }
}

fn read_sysfs_pci_option_rom(bdf: &str) -> Result<Vec<u8>, CoreError> {
    use std::io::Read;
    let rom_path: PathBuf = PathBuf::from("/sys/bus/pci/devices").join(bdf).join("rom");
    if !rom_path.exists() {
        return Err(CoreError::InvalidConfig(format!(
            "PCI device {bdf} exposes no sysfs Option ROM node"
        )));
    }
    let _guard: SysfsRomEnableGuard = SysfsRomEnableGuard::open(rom_path.clone())?;
    let f: File = File::open(&rom_path).map_err(|e: std::io::Error| {
        CoreError::InvalidConfig(format!("failed to open {}: {e}", rom_path.display()))
    })?;
    let mut raw: Vec<u8> = Vec::<u8>::new();
    // R38-P2-02: Read up to `max_read + 1` bytes so oversized ROMs fail sanitization instead of silently truncating.
    let max_read: u64 = (MAX_PCI_OPTION_ROM_BYTES + 0x20000) as u64;
    f.take(max_read.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e: std::io::Error| {
            CoreError::InvalidConfig(format!("failed to read {}: {e}", rom_path.display()))
        })?;
    Ok(raw)
}

/// Resolves, sanitizes, and lays out GPU UEFI GOP Option ROMs into `< 4 GiB` `fw_pool + 8 MiB`
/// (`PCI_ROM_STAGE_OFFSET_IN_FW_POOL`) for `"SKOR"` v1 HOB delivery (`SideKernelPciRomDxe`).
///
/// 3-tier resolution (`R43-P0-03`):
/// 1. Explicit `--gpu-rom <path>` override (`gpu_rom_override`)
/// 2. Staged VBIOS dump at `<state_dir>/roms/<canonical_bdf>.rom`
/// 3. Live sysfs `/sys/bus/pci/devices/<bdf>/rom` (when `is_live == true`)
///
/// When `single_gpu_handoff == true`, fails closed BEFORE `SK_ADD_PCI` / `SK_START` if no valid
/// X64 UEFI GOP Option ROM can be staged, allowing `HostDisplayHandoffGuard` to restore GNOME.
#[allow(clippy::too_many_arguments)]
fn resolve_and_stage_gpu_option_roms(
    fw_pool_opt: Option<sidekernel_partition::PhysicalRange>,
    plan: &PartitionPlan,
    state_dir: &Path,
    has_bochs_graphics_hob: bool,
    is_live: bool,
    single_gpu_handoff: bool,
    gpu_rom_override: Option<&Path>,
) -> Result<(Vec<PciOptionRomPlacement>, Vec<KstgBlob>), CoreError> {
    if has_bochs_graphics_hob {
        return Ok((Vec::new(), Vec::new()));
    }
    let display_devs: Vec<&sidekernel_partition::PciLease> = plan
        .devices
        .iter()
        .filter(|d: &&sidekernel_partition::PciLease| d.is_display_controller())
        .collect();
    if display_devs.is_empty() {
        if let Some(path) = gpu_rom_override {
            return Err(CoreError::InvalidConfig(format!(
                "--gpu-rom {} was specified, but no PCI Display Controller (class 0x03) is leased to this partition",
                path.display()
            )));
        }
        if single_gpu_handoff {
            return Err(CoreError::InvalidConfig(String::from(
                "Single-GPU Handoff requires a leased PCI Display Controller (class 0x03)",
            )));
        }
        return Ok((Vec::new(), Vec::new()));
    }
    let Some(fw_pool) = fw_pool_opt else {
        if gpu_rom_override.is_some() || single_gpu_handoff {
            return Err(CoreError::InvalidConfig(String::from(
                "cannot stage GPU UEFI GOP Option ROM without a >= 128 MiB < 4 GiB firmware RAM pool",
            )));
        }
        return Ok((Vec::new(), Vec::new()));
    };

    let stage_base: u64 = fw_pool.base + PCI_ROM_STAGE_OFFSET_IN_FW_POOL;
    let stage_limit: u64 = stage_base + PCI_ROM_STAGE_WINDOW_BYTES;
    let mut cursor: u64 = stage_base;
    let mut placements: Vec<PciOptionRomPlacement> = Vec::<PciOptionRomPlacement>::new();
    let mut blobs: Vec<KstgBlob> = Vec::<KstgBlob>::new();

    for (idx, dev) in display_devs.iter().enumerate() {
        let bdf: String = format!(
            "{:04x}:{:02x}:{:02x}.{}",
            dev.segment,
            dev.bus,
            dev.devfn >> 3,
            dev.devfn & 0x7
        );
        let staged_rom_path: PathBuf = state_dir.join("roms").join(format!("{bdf}.rom"));
        let mut from_explicit_file: bool = false;
        let raw_opt: Option<Vec<u8>> = if idx == 0
            && let Some(override_path) = gpu_rom_override
        {
            from_explicit_file = true;
            let raw: Vec<u8> = fs::read(override_path).map_err(|e: std::io::Error| {
                CoreError::InvalidConfig(format!(
                    "failed to read --gpu-rom {}: {e}",
                    override_path.display()
                ))
            })?;
            Some(raw)
        } else if staged_rom_path.is_file() {
            from_explicit_file = true;
            let raw: Vec<u8> = fs::read(&staged_rom_path).map_err(|e: std::io::Error| {
                CoreError::InvalidConfig(format!(
                    "failed to read staged GPU Option ROM {}: {e}",
                    staged_rom_path.display()
                ))
            })?;
            Some(raw)
        } else if is_live {
            match read_sysfs_pci_option_rom(&bdf) {
                Ok(raw) => Some(raw),
                Err(err) => {
                    if single_gpu_handoff {
                        return Err(CoreError::InvalidConfig(format!(
                            "Single-GPU Handoff requires a valid UEFI GOP Option ROM for {bdf}, but sysfs ROM read failed ({err}); stage a clean VBIOS dump at {} or pass --gpu-rom <path>",
                            staged_rom_path.display()
                        )));
                    }
                    // R38-P2-02: Non-fatal on multi-GPU live bare metal (Windows WDDM still initializes GPU),
                    // but emit a clear operational diagnostic suggesting `--gpu-rom`.
                    eprintln!(
                        "[sidekernel-pci-rom] WARN: automatic sysfs Option ROM capture failed for {bdf}: {err} (continuing without UEFI GOP Option ROM; pass --gpu-rom <path> for early display)"
                    );
                    None
                }
            }
        } else {
            if single_gpu_handoff {
                return Err(CoreError::InvalidConfig(format!(
                    "Single-GPU Handoff requires a valid UEFI GOP Option ROM for {bdf}; stage a clean VBIOS dump at {} or pass --gpu-rom <path>",
                    staged_rom_path.display()
                )));
            }
            None
        };

        let Some(raw) = raw_opt else {
            continue;
        };

        let sanitized: SanitizedPciOptionRom = match sanitize_efi_pci_option_rom(&raw) {
            Ok(s) => s,
            Err(err) => {
                if from_explicit_file {
                    return Err(CoreError::InvalidConfig(format!(
                        "invalid GPU Option ROM image for {bdf}: {err}"
                    )));
                }
                if single_gpu_handoff {
                    return Err(CoreError::InvalidConfig(format!(
                        "Single-GPU Handoff rejected boot_vga sysfs Option ROM for {bdf} ({err}); stage a clean VBIOS dump at {} or pass --gpu-rom <path>",
                        staged_rom_path.display()
                    )));
                }
                eprintln!(
                    "[sidekernel-pci-rom] WARN: sysfs Option ROM for {bdf} rejected ({err}); continuing without UEFI GOP Option ROM (pass --gpu-rom <path> if early display is needed)"
                );
                continue;
            }
        };

        let rom_byte_len: u64 = sanitized.bytes.len() as u64;
        let aligned_len: u64 = (rom_byte_len + 0xFFF) & !0xFFF;
        if cursor.saturating_add(aligned_len) > stage_limit {
            return Err(CoreError::InvalidConfig(String::from(
                "staged PCI Option ROM images exceed 4 MiB firmware Option ROM window",
            )));
        }

        if is_live {
            eprintln!(
                "[sidekernel-pci-rom] INFO: staged UEFI GOP Option ROM for {bdf} at {cursor:#010x} ({rom_byte_len} bytes, stripped_prefix={} bytes, compressed={})",
                sanitized.stripped_prefix_bytes, sanitized.has_compressed_efi_image
            );
        }

        placements.push(PciOptionRomPlacement {
            segment: dev.segment,
            bus: dev.bus,
            devfn: dev.devfn,
            rom_phys_base: cursor,
            rom_byte_len,
        });
        blobs.push(KstgBlob::Data {
            phys_addr: cursor,
            bytes: sanitized.bytes,
        });
        cursor = cursor.saturating_add(aligned_len);
    }

    Ok((placements, blobs))
}

/// Reads host factory UEFI Secure Boot `db`, `dbx`, `KEK`, and `PK` EFI Signature Lists from
/// `efivars_dir` (typically `/sys/firmware/efi/efivars`, strictly read-only) so fresh bare-metal
/// profiles enter `USER_MODE` (`SetupMode = 0, SecureBoot = 1`) and trust BOTH Microsoft Windows
/// Production PCA AND Microsoft 3rd-Party UEFI CA 2011/2023 (required for NVIDIA/AMD UEFI GOP
/// Option ROMs under `PcdOptionRomImageVerificationPolicy = 0x04`, `Trap #2` & `R38-P0-01`).
pub fn read_host_efivars_secure_boot_entries(efivars_dir: &Path) -> Vec<AuthenticatedNvramEntry> {
    // Cap per-variable size at 48 KiB (safely under EDK II PcdMaxVariableSize = 64 KiB and
    // keeping total pre-seeded store usage well under the 256 KiB `"SKNV"` store capacity).
    const MAX_EFIVAR_BYTES: usize = 48 * 1024;
    const BASELINE_DBX_SENTINEL: [u8; 32] = [0x53u8; 32];
    const BASELINE_PK_SENTINEL: [u8; 32] = [0x50u8; 32];

    let read_var = |filename: &str| -> Option<Vec<u8>> {
        let raw: Vec<u8> = fs::read(efivars_dir.join(filename)).ok()?;
        // Linux efivarfs prepends a 4-byte little-endian UEFI attribute header before the raw ESL.
        if raw.len() < 4 + 28 || raw.len() > 4 + MAX_EFIVAR_BYTES {
            return None;
        }
        Some(raw[4..].to_vec())
    };

    let Some(db_esl) = read_var("db-d719b2cb-3d3a-4596-a3bc-dad00e67656f") else {
        return Vec::<AuthenticatedNvramEntry>::new();
    };

    let mut out: Vec<AuthenticatedNvramEntry> = Vec::<AuthenticatedNvramEntry>::with_capacity(4);
    let ts: [u8; 16] = encode_efi_timestamp(2026, 1, 1);

    out.push(AuthenticatedNvramEntry {
        name: String::from("db"),
        vendor_guid: GUID_EFI_IMAGE_SECURITY_DATABASE,
        attributes: VAR_ATTR_AUTH_NV_BS_RT,
        timestamp: ts,
        data: db_esl,
    });

    // R38-P0-01: Always populate `dbx` (host efivar if <= 48 KiB, else non-empty SHA-256 baseline).
    let dbx_esl: Vec<u8> =
        read_var("dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f").unwrap_or_else(|| {
            make_sha256_efi_signature_list(
                GUID_SIDEKERNEL_SIGNATURE_OWNER,
                &[BASELINE_DBX_SENTINEL],
            )
            .expect("baseline dbx ESL")
        });
    out.push(AuthenticatedNvramEntry {
        name: String::from("dbx"),
        vendor_guid: GUID_EFI_IMAGE_SECURITY_DATABASE,
        attributes: VAR_ATTR_AUTH_NV_BS_RT,
        timestamp: ts,
        data: dbx_esl,
    });

    if let Some(kek_esl) = read_var("KEK-8be4df61-93ca-11d2-aa0d-00e098032b8c") {
        out.push(AuthenticatedNvramEntry {
            name: String::from("KEK"),
            vendor_guid: GUID_EFI_GLOBAL_VARIABLE,
            attributes: VAR_ATTR_AUTH_NV_BS_RT,
            timestamp: ts,
            data: kek_esl,
        });
    }

    // R38-P0-01: Always populate `PK` (host efivar if present, else sentinel ESL) so EDK II
    // `AuthVariableLibInitialize()` enters `USER_MODE` (`SetupMode = 0, SecureBoot = 1`)!
    let pk_esl: Vec<u8> =
        read_var("PK-8be4df61-93ca-11d2-aa0d-00e098032b8c").unwrap_or_else(|| {
            make_sha256_efi_signature_list(GUID_SIDEKERNEL_SIGNATURE_OWNER, &[BASELINE_PK_SENTINEL])
                .expect("baseline PK ESL")
        });
    out.push(AuthenticatedNvramEntry {
        name: String::from("PK"),
        vendor_guid: GUID_EFI_GLOBAL_VARIABLE,
        attributes: VAR_ATTR_AUTH_NV_BS_RT,
        timestamp: ts,
        data: pk_esl,
    });

    out
}

/// Programs QEMU `bochs-display` (`0x1234:0x1111`) VBE DISPI MMIO registers (`BAR2 + 0x500`)
/// strictly after `SK_ADD_PCI`'s FLR so headless `-vga none` QEMU VMs output a live linear
/// framebuffer (`1024x768x32`) to QMP `screendump`. Complete no-op on non-bochs hardware GPUs.
fn init_bochs_display_if_present(
    plan: &PartitionPlan,
    gfx: sidekernel_payload::GraphicsInfoHob,
) -> Result<(), CoreError> {
    let (seg, bus, devfn): (u16, u8, u8) = gfx.display_bdf;
    let bdf_str: String = format!("{seg:04x}:{bus:02x}:{:02x}.{}", devfn >> 3, devfn & 0x7);
    let dev_dir: PathBuf = PathBuf::from("/sys/bus/pci/devices").join(&bdf_str);
    let vendor: String = match fs::read_to_string(dev_dir.join("vendor")) {
        Ok(s) => s.trim().to_ascii_lowercase(),
        Err(_) => return Ok(()),
    };
    let device: String = match fs::read_to_string(dev_dir.join("device")) {
        Ok(s) => s.trim().to_ascii_lowercase(),
        Err(_) => return Ok(()),
    };
    if vendor != "0x1234" || device != "0x1111" {
        return Ok(());
    }

    // Enable PCI_COMMAND_MEMORY (bit 1) in PCI config space offset 0x04 after FLR.
    let cfg_file: File = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dev_dir.join("config"))
        .map_err(|e: std::io::Error| {
            CoreError::InvalidConfig(format!("open {bdf_str}/config failed: {e}"))
        })?;
    let mut cmd_bytes: [u8; 2] = [0u8; 2];
    cfg_file
        .read_exact_at(&mut cmd_bytes, 4)
        .map_err(|e: std::io::Error| {
            CoreError::InvalidConfig(format!("read {bdf_str} PCI_COMMAND failed: {e}"))
        })?;
    let cmd: u16 = u16::from_le_bytes(cmd_bytes) | 0x0002u16;
    cfg_file
        .write_all_at(&cmd.to_le_bytes(), 4)
        .map_err(|e: std::io::Error| {
            CoreError::InvalidConfig(format!("write {bdf_str} PCI_COMMAND failed: {e}"))
        })?;

    // Locate the 4 KiB DISPI MMIO register BAR (BAR2, distinct from the framebuffer BAR0).
    let mmio_bar_base: u64 = plan
        .devices
        .iter()
        .find(|d| d.segment == seg && d.bus == bus && d.devfn == devfn)
        .and_then(|d| {
            d.bars
                .iter()
                .find(|b| b.base != gfx.framebuffer_base && b.length == 0x1000)
                .map(|b| b.base)
        })
        .ok_or_else(|| {
            CoreError::InvalidConfig(format!(
                "bochs-display {bdf_str} missing 4 KiB DISPI MMIO BAR2"
            ))
        })?;

    let dev_mem: File = open_dev_mem().map_err(|e: std::io::Error| {
        CoreError::InvalidConfig(format!("open /dev/mem for bochs-display failed: {e}"))
    })?;
    let win: MmapPhysWindow = MmapPhysWindow::map_fd(&dev_mem, mmio_bar_base, MMAP_PAGE_SIZE)
        .map_err(|e: std::io::Error| {
            CoreError::InvalidConfig(format!(
                "mmap bochs-display MMIO BAR2 {mmio_bar_base:#x} failed: {e}"
            ))
        })?;

    let w: u16 = u16::try_from(gfx.width)
        .map_err(|_| CoreError::InvalidConfig(String::from("display width exceeds u16")))?;
    let h: u16 = u16::try_from(gfx.height)
        .map_err(|_| CoreError::InvalidConfig(String::from("display height exceeds u16")))?;
    let write_dispi = |reg_off: usize, val: u16| -> Result<(), CoreError> {
        win.write_u16_release(0x500 + reg_off, val)
            .map_err(|e: std::io::Error| {
                CoreError::InvalidConfig(format!("bochs DISPI write +{reg_off:#x} failed: {e}"))
            })
    };
    write_dispi(8, 0x0000)?; // VBE_DISPI_INDEX_ENABLE (4) = 0
    write_dispi(2, w)?; // VBE_DISPI_INDEX_XRES (1)
    write_dispi(4, h)?; // VBE_DISPI_INDEX_YRES (2)
    write_dispi(6, 32)?; // VBE_DISPI_INDEX_BPP (3)
    write_dispi(12, w)?; // VBE_DISPI_INDEX_VIRT_WIDTH (6)
    write_dispi(14, h)?; // VBE_DISPI_INDEX_VIRT_HEIGHT (7)
    write_dispi(16, 0)?; // VBE_DISPI_INDEX_X_OFFSET (8)
    write_dispi(18, 0)?; // VBE_DISPI_INDEX_Y_OFFSET (9)
    write_dispi(8, 0x0041)?; // ENABLE | LFB_ENABLED
    Ok(())
}

/// Acquire-first read of a 44-byte `"SKCK"` v2 guest mailbox: observes `PublishedRequestId`
/// (`+40..44`) BEFORE reading payload fields (`+0..40`).
fn pull_clock_mailbox_acquire<M: SharedMemoryTransport>(
    shared_mem: &M,
    mbox_phys: u64,
    dst: &mut [u8],
) -> Result<(), CoreError> {
    if dst.len() < CLOCK_MAILBOX_SIZE {
        return Err(CoreError::InvalidConfig(String::from(
            "clock mailbox buffer shorter than CLOCK_MAILBOX_SIZE",
        )));
    }
    let pub_id: u32 = shared_mem.read_u32_acquire(mbox_phys + 40)?;
    if pub_id == 0 {
        dst[40..44].copy_from_slice(&0u32.to_le_bytes());
        return Ok(());
    }
    shared_mem.read_phys_at(mbox_phys, &mut dst[0..40])?;
    dst[40..44].copy_from_slice(&pub_id.to_le_bytes());
    Ok(())
}

/// Acquire-first read of the guest-owned `"SKRS"` v1 fields (`+0..28`) AND the ACPI 6.4
/// `SystemMemory` `FADT.RESET_REG` (`+0x40`) / `FADT.SLEEP_CONTROL_REG` (`+0x44`) doorbells
/// (`R41-P0-04`), without touching host-owned `HostState` (`+28..32`).
fn pull_skrs_mailbox_acquire<M: SharedMemoryTransport>(
    shared_mem: &M,
    rst_phys: u64,
    dst: &mut [u8],
) -> Result<(), CoreError> {
    if dst.len() >= 0x48 {
        let fadt_reset_word: u32 = shared_mem.read_u32_acquire(rst_phys + 0x40)?;
        let fadt_sleep_word: u32 = shared_mem.read_u32_acquire(rst_phys + 0x44)?;
        dst[0x40..0x44].copy_from_slice(&fadt_reset_word.to_le_bytes());
        dst[0x44..0x48].copy_from_slice(&fadt_sleep_word.to_le_bytes());
    }
    let pub_id: u32 = shared_mem.read_u32_acquire(rst_phys + 24)?;
    if pub_id == 0 {
        dst[24..28].copy_from_slice(&0u32.to_le_bytes());
        return Ok(());
    }
    shared_mem.read_phys_at(rst_phys, &mut dst[0..24])?;
    dst[24..28].copy_from_slice(&pub_id.to_le_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::fs::OpenOptions;

    use sidekernel_boot::{SIDEKERNEL_EDK2_LOCK_NAME, SIDEKERNEL_PAYLOAD_ELF_NAME};
    use sidekernel_clock::{ClockMailbox, MAILBOX_OP_GET, read_coherent_snapshot};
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

        let st: InstanceStatus = session.status();
        assert_eq!(st.state, InstanceState::Running);
        assert_eq!(st.display_width, 1280);
        assert_eq!(st.display_height, 720);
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
                profile_id: "win11-corrupt-test",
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

        // Corrupt the in-memory guest NVRAM store completely.
        session.nvram_ram_mut().fill(0x55u8);

        // Force-stop MUST still reclaim hardware first, THEN reject the corrupt NVRAM snapshot.
        let err: CoreError = session
            .force_stop()
            .expect_err("corrupt NVRAM must be rejected");
        assert!(err.to_string().contains("corrupt profile NVRAM"));
        assert_eq!(session.status().state, InstanceState::Stopped);
        assert_eq!(session.kernel_session_state(), SessionState::Released);
        assert_eq!(session.skrs_host_state(), Some(ResetHostState::Reclaimed));

        // On-disk pre-seeded NVRAM must remain 100% intact!
        let store: ProfileNvramStore =
            ProfileNvramStore::for_profile(&state_dir, "win11-corrupt-test").expect("store");
        let intact: Vec<u8> = store.load_or_initialize(&[]).expect("reload intact");
        let parsed: Vec<AuthenticatedNvramEntry> =
            parse_authenticated_nvram_store(&intact).expect("parse intact");
        assert_eq!(parsed.len(), 3);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn stage11_file_backed_shared_memory_seqlock_skck_skrs_and_nvram_readback() {
        let root: PathBuf = temp_test_dir("stage11-file-backed");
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

        // Backing file covering [0x7F10_0000 .. 0x7F1A_0000) (640 KiB private memory window).
        let base_phys: u64 = 0x7F10_0000;
        let mem_path: PathBuf = root.join("phys_mem.bin");
        let backing: File = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&mem_path)
            .expect("create backing file");
        backing.set_len(0x000A_0000).expect("resize backing file");
        let guest_handle: File = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&mem_path)
            .expect("open guest view");
        let shared_mem: FileBackedSharedMemory =
            FileBackedSharedMemory::from_file(backing, base_phys);

        let mut session: NativePartitionSession<SimulatedKernelSession, FileBackedSharedMemory> =
            NativePartitionSession::launch_with_transport(
                LiveSessionLaunchConfig {
                    profile_id: "stage11-live-test",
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
                    identity_map_gib: 8,
                    extra_kstg_blobs: &[],
                    gpu_rom_override: None,
                    single_gpu_handoff: false,
                    primary_gpu_token: None,
                },
                kernel_session,
                shared_mem,
            )
            .expect("launch with file-backed transport");

        // 1. Guest publishes an SKCK v2 UEFI GetTime() request into physical RAM at 0x7F10_3000.
        let req: ClockMailbox = ClockMailbox {
            epoch: 1,
            request_id: 1,
            op: MAILBOX_OP_GET,
            time_input: [0u8; 16],
            expiry_tick: 1_020_000,
            published_request_id: 1,
        };
        guest_handle
            .write_all_at(&req.to_bytes(), 0x7F10_3000 - base_phys)
            .expect("guest write uefi mailbox");

        let t1: ControlPlaneTickOutcome = session.tick(1_005_000).expect("tick 1");
        assert!(t1.uefi_clock_serviced);
        assert_eq!(t1.state, InstanceState::Running);

        // Verify guest sees coherent seqlock-published snapshot with AcknowledgedRequestId == 1!
        let mut snap_buf: [u8; 4096] = [0u8; 4096];
        guest_handle
            .read_exact_at(&mut snap_buf, 0x7F10_2000 - base_phys)
            .expect("guest read uefi snapshot");
        let snap = read_coherent_snapshot(&snap_buf, 1).expect("coherent uefi snapshot");
        assert_eq!(snap.acknowledged_request_id, 1);
        assert_eq!(snap.request_result, 0);
        assert_eq!(snap.civil_time().expect("civil").year, 2026);

        // 2. Guest writes an updated SKNV NVRAM variable at 0x7F14_0000 and publishes SKRS Shutdown!
        let mut updated: Vec<AuthenticatedNvramEntry> = initial_nvram.clone();
        updated.push(AuthenticatedNvramEntry {
            name: String::from("Stage11Live"),
            vendor_guid: GUID_EFI_GLOBAL_VARIABLE,
            attributes: VAR_ATTR_NV_BS_RT,
            timestamp: encode_efi_timestamp(2026, 12, 31),
            data: b"STAGE11_RUST_OK".to_vec(),
        });
        let guest_nvram: Vec<u8> =
            build_authenticated_nvram_store(NVRAM_STORE_SIZE_BYTES as usize, &updated)
                .expect("build guest nvram");
        guest_handle
            .write_all_at(&guest_nvram, 0x7F14_0000 - base_phys)
            .expect("guest write nvram");

        let mut skrs_hdr: [u8; 28] = [0u8; 28];
        skrs_hdr[0..4].copy_from_slice(&RESET_MAILBOX_MAGIC);
        skrs_hdr[4..6].copy_from_slice(&RESET_ABI_VERSION.to_le_bytes());
        skrs_hdr[8..16].copy_from_slice(&1u64.to_le_bytes());
        skrs_hdr[16..20].copy_from_slice(&(ResetReason::Shutdown as u32).to_le_bytes());
        skrs_hdr[20..24].copy_from_slice(&1u32.to_le_bytes());
        skrs_hdr[24..28].copy_from_slice(&1u32.to_le_bytes());
        guest_handle
            .write_all_at(&skrs_hdr, 0x7F10_4000 - base_phys)
            .expect("guest write skrs");

        let t2: ControlPlaneTickOutcome = session.tick(1_006_000).expect("tick 2 shutdown");
        assert!(t2.reset_request.is_some());
        assert_eq!(session.status().state, InstanceState::Stopped);
        assert_eq!(session.kernel_session_state(), SessionState::Released);
        assert_eq!(session.committed_nvram_var_count(), Some(4));

        // Verify HostState = Reclaimed (3) was written back to physical SKRS page +28!
        let mut host_state_bytes: [u8; 4] = [0u8; 4];
        guest_handle
            .read_exact_at(&mut host_state_bytes, (0x7F10_4000 - base_phys) + 28)
            .expect("read host_state");
        assert_eq!(
            u32::from_le_bytes(host_state_bytes),
            ResetHostState::Reclaimed as u32
        );

        // Verify on-disk nvram_256k.bin persisted Stage11Live atomically!
        let store: ProfileNvramStore =
            ProfileNvramStore::for_profile(&state_dir, "stage11-live-test").expect("store");
        let persisted: Vec<u8> = store.load_or_initialize(&[]).expect("reload");
        let parsed: Vec<AuthenticatedNvramEntry> =
            parse_authenticated_nvram_store(&persisted).expect("parse");
        assert!(
            parsed
                .iter()
                .any(|e: &AuthenticatedNvramEntry| e.name == "Stage11Live"
                    && e.data == b"STAGE11_RUST_OK")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn stage16_stages_sanitized_gpu_option_rom_into_skor_hob_and_reads_efivars_db() {
        let root: PathBuf =
            std::env::temp_dir().join(format!("sidekernel-stage16-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let efivars_dir: PathBuf = root.join("efivars");
        fs::create_dir_all(&efivars_dir).expect("mkdir efivars");

        // 1. Verify read_host_efivars_secure_boot_entries harvests {db, dbx, KEK, PK}, strips
        //    4-byte efivarfs headers, falls back cleanly when PK/dbx are absent, and serializes
        //    into a valid 256 KiB EDK II authenticated NVRAM store (`R38-P0-01`)!
        let mut db_raw: Vec<u8> = vec![0x27, 0x00, 0x00, 0x00]; // efivarfs attrs
        db_raw.extend_from_slice(&[0xABu8; 64]);
        fs::write(
            efivars_dir.join("db-d719b2cb-3d3a-4596-a3bc-dad00e67656f"),
            &db_raw,
        )
        .expect("write db");
        // Fallback path (only `db` present -> still populates `db`, `dbx`, and `PK` for SetupMode=0!):
        let fallback_entries: Vec<AuthenticatedNvramEntry> =
            read_host_efivars_secure_boot_entries(&efivars_dir);
        assert_eq!(fallback_entries.len(), 3);
        assert!(
            fallback_entries
                .iter()
                .any(|e: &AuthenticatedNvramEntry| e.name == "db" && e.data.len() == 64)
        );
        assert!(
            fallback_entries
                .iter()
                .any(|e: &AuthenticatedNvramEntry| e.name == "dbx" && !e.data.is_empty())
        );
        assert!(
            fallback_entries
                .iter()
                .any(|e: &AuthenticatedNvramEntry| e.name == "PK" && !e.data.is_empty())
        );
        let nvram_fallback: Vec<u8> =
            build_authenticated_nvram_store(NVRAM_STORE_SIZE_BYTES as usize, &fallback_entries)
                .expect("serialize fallback NVRAM store");
        assert_eq!(nvram_fallback.len(), NVRAM_STORE_SIZE_BYTES as usize);

        // Full factory path ({db, dbx, KEK, PK} all present):
        let mut extra_raw: Vec<u8> = vec![0x27, 0x00, 0x00, 0x00];
        extra_raw.extend_from_slice(&[0xCDu8; 48]);
        fs::write(
            efivars_dir.join("dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"),
            &extra_raw,
        )
        .expect("write dbx");
        fs::write(
            efivars_dir.join("KEK-8be4df61-93ca-11d2-aa0d-00e098032b8c"),
            &extra_raw,
        )
        .expect("write KEK");
        fs::write(
            efivars_dir.join("PK-8be4df61-93ca-11d2-aa0d-00e098032b8c"),
            &extra_raw,
        )
        .expect("write PK");
        let full_entries: Vec<AuthenticatedNvramEntry> =
            read_host_efivars_secure_boot_entries(&efivars_dir);
        assert_eq!(full_entries.len(), 4);
        let nvram_full: Vec<u8> =
            build_authenticated_nvram_store(NVRAM_STORE_SIZE_BYTES as usize, &full_entries)
                .expect("serialize full factory NVRAM store");
        assert_eq!(nvram_full.len(), NVRAM_STORE_SIZE_BYTES as usize);

        // 2. Build a synthetic NVGI-wrapped X64 UEFI GOP Option ROM and stage via SKOR v1 HOB!
        let mut rom_file: Vec<u8> = vec![0u8; 0x1000];
        rom_file[0..4].copy_from_slice(b"NVGI");
        let mut efi_rom: Vec<u8> = vec![0u8; 1024];
        efi_rom[0..2].copy_from_slice(&0xAA55u16.to_le_bytes());
        efi_rom[2..4].copy_from_slice(&2u16.to_le_bytes());
        efi_rom[4..6].copy_from_slice(&0x0EF1u16.to_le_bytes());
        efi_rom[6..8].copy_from_slice(&11u16.to_le_bytes()); // BootServiceDriver
        efi_rom[8..10].copy_from_slice(&0x8664u16.to_le_bytes()); // X64
        efi_rom[10..12].copy_from_slice(&1u16.to_le_bytes()); // Compressed
        efi_rom[0x16..0x18].copy_from_slice(&0x40u16.to_le_bytes());
        efi_rom[0x18..0x1A].copy_from_slice(&0x1Cu16.to_le_bytes());
        efi_rom[0x1C..0x20].copy_from_slice(b"PCIR");
        efi_rom[0x2C..0x2E].copy_from_slice(&2u16.to_le_bytes());
        efi_rom[0x30] = 0x03; // EFI image
        efi_rom[0x31] = 0x80; // last image
        rom_file.extend_from_slice(&efi_rom);
        let rom_path: PathBuf = root.join("rtx_gop.rom");
        fs::write(&rom_path, &rom_file).expect("write rom");

        let (_, _, mut plan, hob_layout, _, _, _): (
            PathBuf,
            PathBuf,
            PartitionPlan,
            HobLayoutConfig,
            Vec<RegisteredHostPool>,
            SimulatedKernelSession,
            Vec<AuthenticatedNvramEntry>,
        ) = setup_fixture(&root);
        plan.devices[0].class_code = Some(0x030000); // Display Controller (real GPU)

        let fw_pool: sidekernel_partition::PhysicalRange = plan.ram[0];
        let (placements, blobs): (Vec<PciOptionRomPlacement>, Vec<KstgBlob>) =
            resolve_and_stage_gpu_option_roms(
                Some(fw_pool),
                &plan,
                &root,
                false,
                false,
                false,
                Some(&rom_path),
            )
            .expect("stage explicit --gpu-rom");
        assert_eq!(placements.len(), 1);
        assert_eq!(blobs.len(), 1);
        assert_eq!(
            placements[0].rom_phys_base,
            fw_pool.base + PCI_ROM_STAGE_OFFSET_IN_FW_POOL
        );
        assert_eq!(placements[0].rom_byte_len, 1024);

        // Stage 19 (`R43-P0-03`): Single-GPU Handoff fails closed when no Option ROM exists,
        // and automatically resolves Tier 2 `<state_dir>/roms/<bdf>.rom` once staged!
        let missing_err: CoreError = resolve_and_stage_gpu_option_roms(
            Some(fw_pool),
            &plan,
            &root,
            false,
            false,
            true,
            None,
        )
        .expect_err("Single-GPU Handoff must fail closed without valid UEFI GOP Option ROM");
        assert!(missing_err.to_string().contains("Single-GPU Handoff"));

        let roms_dir: PathBuf = root.join("roms");
        fs::create_dir_all(&roms_dir).expect("mkdir roms");
        let bdf: String = format!(
            "{:04x}:{:02x}:{:02x}.{}",
            plan.devices[0].segment,
            plan.devices[0].bus,
            plan.devices[0].devfn >> 3,
            plan.devices[0].devfn & 0x7
        );
        fs::copy(&rom_path, roms_dir.join(format!("{bdf}.rom"))).expect("stage tier2 rom");
        let (tier2_placements, tier2_blobs): (Vec<PciOptionRomPlacement>, Vec<KstgBlob>) =
            resolve_and_stage_gpu_option_roms(
                Some(fw_pool),
                &plan,
                &root,
                false,
                false,
                true,
                None,
            )
            .expect("Tier 2 staged ROM must satisfy Single-GPU Handoff");
        assert_eq!(tier2_placements.len(), 1);
        assert_eq!(tier2_blobs.len(), 1);

        let elf_bytes: Vec<u8> = sidekernel_payload::build_spec_valid_universal_payload_elf(
            0x4000_0000,
            0x20_000,
            Some(0x10_000),
        );
        let staged: StagedPartitionArtifacts =
            stage_partition_artifacts_with_roms(&plan, &elf_bytes, &hob_layout, &placements)
                .expect("stage artifacts with SKOR HOB");
        assert_eq!(staged.decoded_hobs().pci_option_roms.len(), 1);
        assert_eq!(
            staged.decoded_hobs().pci_option_roms[0].rom_phys_base,
            fw_pool.base + PCI_ROM_STAGE_OFFSET_IN_FW_POOL
        );

        let _ = fs::remove_dir_all(&root);
    }
}
