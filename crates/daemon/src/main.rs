//! `sidekerneld` — privilege-separated system daemon for SideKernel.
//!
//! Exposes `org.sidekernel.Manager1` over D-Bus and orchestrates `NativeBackend`
//! (zero-hypervisor bare-metal partitioning) or `MockBackend` (UI/dev).

use std::sync::Arc;

use clap::Parser;
use sidekernel_audio::AudioStreamSpec;
use sidekernel_backend_mock::MockBackend;
use sidekernel_backend_native::NativeBackend;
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
}

struct ManagerService {
    backend: Arc<dyn ExecutionBackend>,
    inventory: HardwareInventory,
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
}

fn select_backend(name: &str) -> (BackendKind, Arc<dyn ExecutionBackend>) {
    match name {
        "native" => (BackendKind::Native, Arc::new(NativeBackend::new())),
        _ => (BackendKind::Mock, Arc::new(MockBackend::default())),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let filter: EnvFilter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let args: DaemonArgs = DaemonArgs::parse();
    let (kind, backend): (BackendKind, Arc<dyn ExecutionBackend>) = select_backend(&args.backend);
    let inventory: HardwareInventory = discover_host_hardware();

    tracing::info!(
        backend = ?kind,
        cpus = inventory.cpu.logical_cpus,
        memory_mib = inventory.total_memory_mib,
        gpus = inventory.gpus.len(),
        "Starting sidekerneld"
    );

    let service: ManagerService = ManagerService { backend, inventory };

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
