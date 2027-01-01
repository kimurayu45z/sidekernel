//! `sidekerneld` — privilege-separated system daemon for SideKernel.
//!
//! Exposes `org.sidekernel.Manager1` over D-Bus and orchestrates `NativeBackend`
//! (zero-hypervisor bare-metal partitioning) or `MockBackend` (UI/dev), along with
//! audited `SideKernelFirmwareBundle` discovery and per-profile persistent 256 KiB NVRAM.

use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use sidekernel_audio::AudioStreamSpec;
use sidekernel_backend_mock::MockBackend;
use sidekernel_backend_native::NativeBackend;
use sidekernel_backend_native::session_runtime::{
    CONTROL_PLANE_POLL_INTERVAL_MS, ProfileNvramStore,
};
use sidekernel_boot::{discover_sidekernel_firmware, discover_sidekernel_firmware_in};
use sidekernel_core::{BackendKind, ExecutionBackend, HardwareInventory, InstanceStatus};
use sidekernel_protocol::{DBUS_OBJECT_PATH, DBUS_SERVICE_NAME};
use sidekernel_resource::discover_host_hardware;
use tracing_subscriber::EnvFilter;
use zbus::interface;

/// Command-line flags for `sidekerneld`.
#[derive(Debug, Parser)]
#[command(name = "sidekerneld", about = "SideKernel background system service")]
struct DaemonArgs {
    /// Execution backend to activate (`mock` or `native`).
    #[arg(long, default_value = "mock")]
    backend: String,

    /// Connect to the session bus instead of the system bus (useful for local development).
    #[arg(long, default_value_t = true)]
    session_bus: bool,

    /// Optional directory containing audited `SideKernelPayload.elf` + `edk2.lock`.
    #[arg(long)]
    firmware_dir: Option<PathBuf>,

    /// Optional persistent state directory storing per-profile `nvram_256k.bin` images.
    #[arg(long)]
    state_dir: Option<PathBuf>,
}

struct ManagerService {
    backend: Arc<dyn ExecutionBackend>,
    inventory: HardwareInventory,
    firmware_dir: Option<PathBuf>,
    state_dir: Option<PathBuf>,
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
        NativeBackend::new().kernel_device_ready()
    }
}

fn select_backend(
    name: &str,
    firmware_dir: Option<PathBuf>,
    state_dir: Option<PathBuf>,
) -> (BackendKind, Arc<dyn ExecutionBackend>) {
    match name {
        "native" => (
            BackendKind::Native,
            Arc::new(NativeBackend::with_paths(firmware_dir, state_dir)),
        ),
        _ => (BackendKind::Mock, Arc::new(MockBackend::default())),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let filter: EnvFilter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let args: DaemonArgs = DaemonArgs::parse();
    let (kind, backend): (BackendKind, Arc<dyn ExecutionBackend>) = select_backend(
        &args.backend,
        args.firmware_dir.clone(),
        args.state_dir.clone(),
    );
    let inventory: HardwareInventory = discover_host_hardware();

    tracing::info!(
        backend = ?kind,
        cpus = inventory.cpu.logical_cpus,
        memory_mib = inventory.total_memory_mib,
        gpus = inventory.gpus.len(),
        control_plane_poll_ms = CONTROL_PLANE_POLL_INTERVAL_MS,
        "Starting sidekerneld"
    );

    let service: ManagerService = ManagerService {
        backend,
        inventory,
        firmware_dir: args.firmware_dir,
        state_dir: args.state_dir,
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
    use std::fs;

    use sidekernel_boot::{SIDEKERNEL_EDK2_LOCK_NAME, SIDEKERNEL_PAYLOAD_ELF_NAME};

    use super::*;

    #[tokio::test]
    async fn manager_service_reports_firmware_bundle_and_profile_nvram_readiness() {
        let root: PathBuf =
            std::env::temp_dir().join(format!("sidekernel-daemon-stage7b-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let fw_dir: PathBuf = root.join("fw");
        let state_dir: PathBuf = root.join("state");
        fs::create_dir_all(&fw_dir).expect("mkdir fw");
        fs::create_dir_all(&state_dir).expect("mkdir state");

        let (kind, backend): (BackendKind, Arc<dyn ExecutionBackend>) =
            select_backend("native", Some(fw_dir.clone()), Some(state_dir.clone()));
        assert_eq!(kind, BackendKind::Native);

        let svc: ManagerService = ManagerService {
            backend,
            inventory: HardwareInventory {
                cpu: sidekernel_core::CpuTopology {
                    model_name: String::from("Test x86-64 CPU"),
                    logical_cpus: 16,
                    physical_cores: 8,
                    hardware_virt_supported: true,
                    iommu_enabled: true,
                },
                total_memory_mib: 32_768,
                available_memory_mib: 24_576,
                gpus: Vec::new(),
                storage_devices: Vec::new(),
            },
            firmware_dir: Some(fw_dir.clone()),
            state_dir: Some(state_dir.clone()),
        };

        // Before bundle files or NVRAM exist, both report false.
        assert!(!svc.firmware_bundle_ready().await);
        assert!(!svc.profile_nvram_exists(String::from("win11-main")).await);
        assert_eq!(
            svc.instance_state(String::from("win11-main")).await,
            "Stopped"
        );

        // Provision audited firmware bundle files + initialize per-profile NVRAM store.
        fs::write(fw_dir.join(SIDEKERNEL_PAYLOAD_ELF_NAME), b"\x7FELF").expect("elf");
        fs::write(fw_dir.join(SIDEKERNEL_EDK2_LOCK_NAME), b"# lock").expect("lock");
        let store: ProfileNvramStore =
            ProfileNvramStore::for_profile(&state_dir, "win11-main").expect("store");
        let _raw: Vec<u8> = store.load_or_initialize(&[]).expect("init nvram");

        assert!(svc.firmware_bundle_ready().await);
        assert!(svc.profile_nvram_exists(String::from("win11-main")).await);
        assert_eq!(svc.control_plane_poll_interval_ms().await, 1);
        // Traversal attempt returns false cleanly.
        assert!(!svc.profile_nvram_exists(String::from("../etc")).await);

        let _ = fs::remove_dir_all(&root);
    }
}
