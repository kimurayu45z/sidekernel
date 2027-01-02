//! `sidekerneld` — privilege-separated system daemon for SideKernel.
//!
//! Exposes `org.sidekernel.Manager1` over D-Bus and orchestrates `NativeBackend`
//! (zero-hypervisor bare-metal partitioning) or `MockBackend` (UI/dev), along with
//! audited `SideKernelFirmwareBundle` discovery and per-profile persistent 256 KiB NVRAM.
//!
//! Safety gate: live `/dev/sidekernel` hardware execution requires explicit `--allow-live-hardware`
//! opt-in so running `sidekerneld` without confirmation never touches host CPUs, RAM, or PCIe.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;
use sidekernel_audio::AudioStreamSpec;
use sidekernel_backend_mock::MockBackend;
use sidekernel_backend_native::NativeBackend;
use sidekernel_backend_native::session_runtime::{
    CONTROL_PLANE_POLL_INTERVAL_MS, ProfileNvramStore,
};
use sidekernel_boot::{discover_sidekernel_firmware, discover_sidekernel_firmware_in};
use sidekernel_core::{
    BackendKind, BootProgress, ExecutionBackend, HardwareInventory, InstanceState, InstanceStatus,
    OsProfile, ShutdownMode,
};
use sidekernel_display::{DRM_FORMAT_XRGB8888, MAX_SKFB_FRAME_BYTES, PixelFormat, SoftwareFrame};
use sidekernel_native_sys::create_sealed_readonly_memfd;
use sidekernel_protocol::{DBUS_OBJECT_PATH, DBUS_SERVICE_NAME};
use sidekernel_resource::discover_host_hardware;
use tokio::sync::mpsc;
use tracing_subscriber::EnvFilter;
use zbus::interface;

/// Command-line flags for `sidekerneld`.
#[derive(Debug, Parser)]
#[command(name = "sidekerneld", about = "SideKernel background system service")]
struct DaemonArgs {
    /// Execution backend to activate (`native` by default; `mock` strictly for offline tests).
    #[arg(long, default_value = "native")]
    backend: String,

    /// Connect to the session bus instead of the system bus (useful for local development).
    #[arg(long, default_value_t = false)]
    session_bus: bool,

    /// Optional directory containing audited `SideKernelPayload.elf` + `edk2.lock`.
    #[arg(long)]
    firmware_dir: Option<PathBuf>,

    /// Optional persistent state directory storing per-profile `nvram_256k.bin` images.
    #[arg(long)]
    state_dir: Option<PathBuf>,

    /// Optional pre-seeded 256 KiB authenticated `"SKNV"` NVRAM image used on first boot.
    #[arg(long)]
    nvram_seed: Option<PathBuf>,

    /// Optional explicit GPU PCIe Option ROM / VBIOS `.rom` override (`SKOR` v1 UEFI GOP).
    #[arg(long)]
    gpu_rom: Option<PathBuf>,

    /// Optional deterministic UTC Unix seconds override for `SKCK` initial clock anchor.
    #[arg(long)]
    clock_unix_secs: Option<i64>,

    /// Explicit PCIe BDFs (`0000:01:00.0`) to lease alongside `profile.resources.gpu_pci_address`.
    #[arg(long = "pci")]
    pci_bdfs: Vec<String>,

    /// Explicit opt-in required before `NativeBackend` may open `/dev/sidekernel` and lease hardware.
    #[arg(long, default_value_t = false)]
    allow_live_hardware: bool,

    /// Explicit opt-in required before `NativeBackend` may hand the host's primary (`boot_vga=1`)
    /// GPU to the second OS (suspending host DM on 1-GPU hosts or falling back to a secondary KMS
    /// GPU on 2+ GPU hosts).
    #[arg(
        long,
        visible_alias = "allow-single-gpu-handoff",
        default_value_t = false
    )]
    allow_primary_gpu_handoff: bool,

    /// Optional headless oneshot mode: launch a TOML `OsProfile` directly without requiring D-Bus,
    /// monitor it until guest shutdown (`Stopped`) or `--timeout-secs`, and exit cleanly.
    #[arg(long)]
    run_profile: Option<PathBuf>,

    /// Maximum seconds to wait for clean shutdown in `--run-profile` oneshot mode.
    #[arg(long, default_value_t = 60)]
    timeout_secs: u64,

    /// In `--run-profile` oneshot mode, treat reaching `--timeout-secs` followed by a clean
    /// host `stop(Force)` reclamation as success (useful for interactive OS GUI smoke runs).
    #[arg(long, default_value_t = false)]
    stop_on_timeout_ok: bool,
}

struct ManagerService {
    backend: Arc<dyn ExecutionBackend>,
    native_backend: Option<NativeBackend>,
    inventory: HardwareInventory,
    firmware_dir: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    allow_live_hardware: bool,
    allow_single_gpu_handoff: bool,
}

#[interface(name = "org.sidekernel.Manager1")]
impl ManagerService {
    async fn backend_name(&self) -> String {
        self.backend.kind().label().to_string()
    }

    async fn host_cpu_model(&self) -> String {
        self.inventory.cpu.model_name.clone()
    }

    async fn host_memory_mib(&self) -> u64 {
        self.inventory.total_memory_mib
    }

    async fn audio_stream_name(&self, profile_name: String) -> String {
        let spec: AudioStreamSpec =
            AudioStreamSpec::for_profile(&profile_name, &sidekernel_core::AudioSettings::default());
        spec.stream_name
    }

    async fn instance_state(&self, profile_id: String) -> String {
        match self.backend.status(&profile_id).await {
            Ok(status) => {
                let st: InstanceStatus = status;
                st.state.to_string()
            }
            Err(_) => String::from("Unknown"),
        }
    }

    async fn instance_status_toml(&self, profile_id: String) -> Result<String, zbus::fdo::Error> {
        let st: InstanceStatus = self
            .backend
            .status(&profile_id)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        toml::to_string(&st).map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    async fn start_profile_toml(&self, profile_toml: String) -> Result<String, zbus::fdo::Error> {
        let profile: OsProfile = toml::from_str(&profile_toml)
            .map_err(|e| zbus::fdo::Error::InvalidArgs(format!("invalid OsProfile TOML: {e}")))?;
        let handle = self
            .backend
            .start(&profile, None)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        Ok(handle.profile_id)
    }

    async fn stop_profile(&self, profile_id: String, force: bool) -> Result<(), zbus::fdo::Error> {
        let mode: ShutdownMode = if force {
            ShutdownMode::Force
        } else {
            ShutdownMode::Graceful
        };
        self.backend
            .stop(&profile_id, mode)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    async fn reboot_profile(&self, profile_id: String) -> Result<(), zbus::fdo::Error> {
        self.backend
            .reboot(&profile_id)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    async fn firmware_bundle_ready(&self) -> bool {
        match &self.firmware_dir {
            Some(dir) => discover_sidekernel_firmware_in(dir).is_some(),
            None => discover_sidekernel_firmware().is_some(),
        }
    }

    async fn profile_nvram_exists(&self, profile_id: String) -> bool {
        let Some(ref dir) = self.state_dir else {
            return false;
        };
        match ProfileNvramStore::for_profile(dir, &profile_id) {
            Ok(store) => store.exists(),
            Err(_) => false,
        }
    }

    async fn control_plane_poll_interval_ms(&self) -> u64 {
        CONTROL_PLANE_POLL_INTERVAL_MS
    }

    async fn kernel_device_ready(&self) -> bool {
        match &self.native_backend {
            Some(nb) => nb.kernel_device_ready(),
            None => NativeBackend::new().kernel_device_ready(),
        }
    }

    async fn live_hardware_allowed(&self) -> bool {
        self.allow_live_hardware
    }

    async fn primary_gpu_handoff_allowed(&self) -> bool {
        self.allow_single_gpu_handoff
    }

    async fn single_gpu_handoff_allowed(&self) -> bool {
        self.allow_single_gpu_handoff
    }

    async fn active_profile_id(&self) -> String {
        self.native_backend
            .as_ref()
            .and_then(|nb: &NativeBackend| nb.active_profile_id())
            .unwrap_or_default()
    }

    /// Lightweight metadata query for the latest `SKFB` frame (`sequence == 0` when none yet).
    async fn latest_frame_meta(&self, profile_id: String) -> (u64, u32, u32, u32, u32) {
        let Some(ref nb) = self.native_backend else {
            return (0, 0, 0, 0, 0);
        };
        match nb.latest_frame_for(&profile_id) {
            Some(frame) => {
                let fourcc: u32 = pixel_format_to_fourcc(frame.format);
                (
                    frame.sequence,
                    frame.width,
                    frame.height,
                    frame.stride,
                    fourcc,
                )
            }
            None => (0, 0, 0, 0, 0),
        }
    }

    /// Exports the latest `SKFB` frame strictly newer than `after_sequence` as an immutable
    /// sealed `O_RDONLY` `memfd` transferred via D-Bus `SCM_RIGHTS` (zero huge D-Bus arrays).
    async fn acquire_latest_frame_fd(
        &self,
        profile_id: String,
        after_sequence: u64,
    ) -> Result<(u64, u32, u32, u32, u32, zbus::OwnedFd), zbus::fdo::Error> {
        let Some(ref nb) = self.native_backend else {
            return Err(zbus::fdo::Error::Failed(String::from(
                "display stream requires NativeBackend",
            )));
        };
        let frame: Arc<SoftwareFrame> = nb
            .latest_frame_for(&profile_id)
            .ok_or_else(|| zbus::fdo::Error::Failed(String::from("no SKFB frame available yet")))?;
        if frame.sequence == 0 || frame.sequence <= after_sequence {
            return Err(zbus::fdo::Error::Failed(String::from(
                "no newer SKFB frame available",
            )));
        }
        if frame.pixels.len() > MAX_SKFB_FRAME_BYTES {
            return Err(zbus::fdo::Error::Failed(format!(
                "SKFB frame byte size {} exceeds cap {MAX_SKFB_FRAME_BYTES}",
                frame.pixels.len()
            )));
        }
        let ro_fd: std::os::fd::OwnedFd =
            create_sealed_readonly_memfd("sidekernel-frame", &frame.pixels).map_err(|e| {
                zbus::fdo::Error::Failed(format!("failed to create sealed frame memfd: {e}"))
            })?;
        let fourcc: u32 = pixel_format_to_fourcc(frame.format);
        Ok((
            frame.sequence,
            frame.width,
            frame.height,
            frame.stride,
            fourcc,
            zbus::OwnedFd::from(ro_fd),
        ))
    }
}

fn pixel_format_to_fourcc(fmt: PixelFormat) -> u32 {
    match fmt {
        PixelFormat::Bgrx8888 => DRM_FORMAT_XRGB8888,
        PixelFormat::Bgra8888 => u32::from_le_bytes(*b"AR24"),
        PixelFormat::Rgba8888 => u32::from_le_bytes(*b"AB24"),
    }
}

#[allow(clippy::too_many_arguments)]
fn select_backend(
    name: &str,
    firmware_dir: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    nvram_seed: Option<PathBuf>,
    gpu_rom: Option<PathBuf>,
    clock_unix_secs: Option<i64>,
    pci_bdfs: Vec<String>,
    allow_live_hardware: bool,
    allow_single_gpu_handoff: bool,
) -> (
    BackendKind,
    Arc<dyn ExecutionBackend>,
    Option<NativeBackend>,
) {
    match name {
        "native" => {
            let native: NativeBackend = NativeBackend::with_paths(firmware_dir, state_dir)
                .with_nvram_seed(nvram_seed)
                .with_gpu_rom_path(gpu_rom)
                .with_initial_clock_unix_secs(clock_unix_secs)
                .with_extra_pci_bdfs(pci_bdfs)
                .with_live_hardware(allow_live_hardware)
                .with_single_gpu_handoff(allow_single_gpu_handoff);
            (BackendKind::Native, Arc::new(native.clone()), Some(native))
        }
        _ => (BackendKind::Mock, Arc::new(MockBackend::default()), None),
    }
}

async fn run_oneshot_profile(
    backend: Arc<dyn ExecutionBackend>,
    native_backend: Option<NativeBackend>,
    profile_path: PathBuf,
    timeout_secs: u64,
    stop_on_timeout_ok: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let raw: String = fs::read_to_string(&profile_path)?;
    let profile: OsProfile = toml::from_str(&raw)?;
    let (tx, mut rx): (mpsc::Sender<BootProgress>, mpsc::Receiver<BootProgress>) =
        mpsc::channel(16);

    let progress_task: tokio::task::JoinHandle<()> = tokio::spawn(async move {
        while let Some(p) = rx.recv().await {
            tracing::info!(stage = ?p.stage, pct = (p.fraction * 100.0) as u32, "boot progress");
        }
    });

    let handle = backend.start(&profile, Some(tx)).await?;
    let _ = progress_task.await;
    println!(
        "[sidekerneld] Started profile '{}' via {:?} backend",
        handle.profile_id, handle.backend
    );

    let deadline: Instant = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    loop {
        let st: InstanceStatus = backend.status(&handle.profile_id).await?;
        if matches!(st.state, InstanceState::Stopped | InstanceState::Failed) {
            if let Some(ref nb) = native_backend
                && let Some(tel) = nb.telemetry_for(&handle.profile_id)
            {
                println!(
                    "[sidekerneld] Profile '{}' terminal state={:?} (uefi_skck={}, acpi_skck={}, committed_nvram_vars={:?}, reset_reason={:?}, last_error={:?})",
                    handle.profile_id,
                    st.state,
                    tel.uefi_clock_serviced,
                    tel.acpi_clock_serviced,
                    tel.committed_nvram_var_count,
                    tel.observed_reset_reason,
                    st.last_error
                );
            } else {
                println!(
                    "[sidekerneld] Profile '{}' terminal state={:?} last_error={:?}",
                    handle.profile_id, st.state, st.last_error
                );
            }
            if st.state == InstanceState::Failed || st.last_error.is_some() {
                return Err(format!(
                    "profile '{}' exited with error: {:?}",
                    handle.profile_id, st.last_error
                )
                .into());
            }
            return Ok(());
        }
        if Instant::now() >= deadline {
            backend
                .stop(&handle.profile_id, ShutdownMode::Force)
                .await?;
            let final_st: InstanceStatus = backend.status(&handle.profile_id).await?;
            if let Some(ref nb) = native_backend
                && let Some(tel) = nb.telemetry_for(&handle.profile_id)
            {
                println!(
                    "[sidekerneld] Profile '{}' stopped after {timeout_secs}s (state={:?}, uefi_skck={}, acpi_skck={}, committed_nvram_vars={:?}, last_error={:?})",
                    handle.profile_id,
                    final_st.state,
                    tel.uefi_clock_serviced,
                    tel.acpi_clock_serviced,
                    tel.committed_nvram_var_count,
                    final_st.last_error
                );
            }
            if stop_on_timeout_ok
                && final_st.state == InstanceState::Stopped
                && final_st.last_error.is_none()
            {
                return Ok(());
            }
            return Err(format!(
                "timed out after {timeout_secs}s waiting for profile '{}' to stop (state={:?}, err={:?})",
                handle.profile_id, final_st.state, final_st.last_error
            )
            .into());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let filter: EnvFilter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let args: DaemonArgs = DaemonArgs::parse();
    let (kind, backend, native_backend): (
        BackendKind,
        Arc<dyn ExecutionBackend>,
        Option<NativeBackend>,
    ) = select_backend(
        &args.backend,
        args.firmware_dir.clone(),
        args.state_dir.clone(),
        args.nvram_seed.clone(),
        args.gpu_rom.clone(),
        args.clock_unix_secs,
        args.pci_bdfs.clone(),
        args.allow_live_hardware,
        args.allow_primary_gpu_handoff,
    );

    if let Some(profile_path) = args.run_profile {
        tracing::info!(
            backend = ?kind,
            allow_live_hardware = args.allow_live_hardware,
            profile = %profile_path.display(),
            "Running sidekerneld in oneshot profile mode"
        );
        return run_oneshot_profile(
            backend,
            native_backend,
            profile_path,
            args.timeout_secs,
            args.stop_on_timeout_ok,
        )
        .await;
    }

    let inventory: HardwareInventory = discover_host_hardware();

    tracing::info!(
        backend = ?kind,
        allow_live_hardware = args.allow_live_hardware,
        cpus = inventory.cpu.logical_cpus,
        memory_mib = inventory.total_memory_mib,
        gpus = inventory.gpus.len(),
        control_plane_poll_ms = CONTROL_PLANE_POLL_INTERVAL_MS,
        "Starting sidekerneld"
    );

    let service: ManagerService = ManagerService {
        backend,
        native_backend,
        inventory,
        firmware_dir: args.firmware_dir,
        state_dir: args.state_dir,
        allow_live_hardware: args.allow_live_hardware,
        allow_single_gpu_handoff: args.allow_primary_gpu_handoff,
    };

    let connection_builder: zbus::connection::Builder<'_> = if args.session_bus {
        zbus::connection::Builder::session()
    } else {
        zbus::connection::Builder::system()
    };

    let _conn: zbus::Connection = connection_builder
        .name(DBUS_SERVICE_NAME)
        .serve_at(DBUS_OBJECT_PATH, service)
        .build()
        .await?;

    tracing::info!(
        service = DBUS_SERVICE_NAME,
        path = DBUS_OBJECT_PATH,
        "sidekerneld ready"
    );

    tokio::signal::ctrl_c().await?;
    tracing::info!("sidekerneld shutting down");
    Ok(())
}

#[cfg(test)]
mod tests {
    use sidekernel_boot::{SIDEKERNEL_EDK2_LOCK_NAME, SIDEKERNEL_PAYLOAD_ELF_NAME};
    use sidekernel_core::{BootSource, DetectedOs, ResourceAllocation};

    use super::*;

    fn dummy_inventory() -> HardwareInventory {
        HardwareInventory {
            cpu: sidekernel_core::CpuTopology {
                model_name: String::from("Test x86-64 CPU"),
                logical_cpus: 16,
                physical_cores: 8,
                hardware_virt_supported: true,
                iommu_enabled: true,
                performance_logical_cpus: 0,
                efficiency_logical_cpus: 0,
                scaling_driver: None,
            },
            total_memory_mib: 32_768,
            available_memory_mib: 24_576,
            gpus: Vec::new(),
            storage_devices: Vec::new(),
            usb_controllers: Vec::new(),
            network_controllers: Vec::new(),
        }
    }

    fn dummy_profile(id: &str) -> OsProfile {
        let mut p: OsProfile = OsProfile::new(
            String::from("Test OS"),
            DetectedOs::Unknown,
            BootSource::ExistingDisk {
                disk_path: String::from("/dev/nvme0n1"),
                read_only_probe: true,
            },
            ResourceAllocation {
                cpu_count: 2,
                memory_mib: 512,
                gpu_pci_address: None,
                extra_pci_addresses: Vec::new(),
                primary_gpu_handoff: false,
                secure_boot: true,
                tpm2_enabled: false,
            },
        );
        p.id = id.to_string();
        p
    }

    #[tokio::test]
    async fn manager_service_reports_firmware_bundle_nvram_and_enforces_safety_gate() {
        let root: PathBuf =
            std::env::temp_dir().join(format!("sidekernel-daemon-stage12a-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let fw_dir: PathBuf = root.join("fw");
        let state_dir: PathBuf = root.join("state");
        fs::create_dir_all(&fw_dir).expect("mkdir fw");
        fs::create_dir_all(&state_dir).expect("mkdir state");

        let (kind, backend, native_backend) = select_backend(
            "native",
            Some(fw_dir.clone()),
            Some(state_dir.clone()),
            None,
            None,
            None,
            Vec::new(),
            false,
            false,
        );
        assert_eq!(kind, BackendKind::Native);

        let svc: ManagerService = ManagerService {
            backend,
            native_backend,
            inventory: dummy_inventory(),
            firmware_dir: Some(fw_dir.clone()),
            state_dir: Some(state_dir.clone()),
            allow_live_hardware: false,
            allow_single_gpu_handoff: false,
        };

        assert!(!svc.live_hardware_allowed().await);
        assert!(!svc.single_gpu_handoff_allowed().await);
        assert!(!svc.firmware_bundle_ready().await);
        assert!(svc.active_profile_id().await.is_empty());
        assert_eq!(
            svc.latest_frame_meta(String::from("win11-main")).await,
            (0, 0, 0, 0, 0)
        );
        assert!(
            svc.acquire_latest_frame_fd(String::from("win11-main"), 0)
                .await
                .is_err()
        );
        assert!(!svc.profile_nvram_exists(String::from("win11-main")).await);
        assert_eq!(
            svc.instance_state(String::from("win11-main")).await,
            "Stopped"
        );

        // Safety gate: start_profile_toml MUST refuse when allow_live_hardware == false!
        let prof_toml: String = toml::to_string(&dummy_profile("win11-main")).expect("toml");
        assert!(svc.start_profile_toml(prof_toml).await.is_err());

        // Provision firmware bundle files + initialize per-profile NVRAM store.
        // R36-P2-03: Truncated ELF must be rejected fail-closed; valid ET_EXEC x86_64 ELF passes!
        fs::write(fw_dir.join(SIDEKERNEL_EDK2_LOCK_NAME), b"# lock").expect("lock");
        fs::write(fw_dir.join(SIDEKERNEL_PAYLOAD_ELF_NAME), b"\x7FELF").expect("truncated elf");
        assert!(!svc.firmware_bundle_ready().await);

        let mut valid_elf_hdr: [u8; 64] = [0u8; 64];
        valid_elf_hdr[0..4].copy_from_slice(b"\x7fELF");
        valid_elf_hdr[4] = 2; // ELFCLASS64
        valid_elf_hdr[5] = 1; // ELFDATA2LSB
        valid_elf_hdr[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        valid_elf_hdr[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        valid_elf_hdr[24..32].copy_from_slice(&0x4000_00bdu64.to_le_bytes());
        fs::write(fw_dir.join(SIDEKERNEL_PAYLOAD_ELF_NAME), valid_elf_hdr).expect("valid elf");
        let store: ProfileNvramStore =
            ProfileNvramStore::for_profile(&state_dir, "win11-main").expect("store");
        let _raw: Vec<u8> = store.load_or_initialize(&[]).expect("init nvram");

        assert!(svc.firmware_bundle_ready().await);
        assert!(svc.profile_nvram_exists(String::from("win11-main")).await);
        assert_eq!(svc.control_plane_poll_interval_ms().await, 1);
        assert!(!svc.profile_nvram_exists(String::from("../etc")).await);

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn manager_service_mock_backend_start_status_stop_round_trip() {
        let (kind, backend, native_backend) = select_backend(
            "mock",
            None,
            None,
            None,
            None,
            None,
            Vec::new(),
            false,
            false,
        );
        assert_eq!(kind, BackendKind::Mock);
        let svc: ManagerService = ManagerService {
            backend,
            native_backend,
            inventory: dummy_inventory(),
            firmware_dir: None,
            state_dir: None,
            allow_live_hardware: false,
            allow_single_gpu_handoff: false,
        };
        let prof: OsProfile = dummy_profile("mock-test-1");
        let prof_toml: String = toml::to_string(&prof).expect("toml");
        let started_id: String = svc.start_profile_toml(prof_toml).await.expect("start mock");
        assert_eq!(started_id, "mock-test-1");
        assert_eq!(
            svc.instance_state(String::from("mock-test-1")).await,
            "Running"
        );
        let st_toml: String = svc
            .instance_status_toml(String::from("mock-test-1"))
            .await
            .expect("status toml");
        let decoded: InstanceStatus = toml::from_str(&st_toml).expect("parse status");
        assert_eq!(decoded.state, InstanceState::Running);

        svc.stop_profile(String::from("mock-test-1"), false)
            .await
            .expect("stop mock");
        assert_eq!(
            svc.instance_state(String::from("mock-test-1")).await,
            "Stopped"
        );
    }
}
