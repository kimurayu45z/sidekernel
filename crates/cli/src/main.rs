//! `sidekernelctl` — unprivileged CLI for hardware inspection, configuration, mock tests,
//! and D-Bus control of `sidekerneld` (`org.sidekernel.Manager1`).

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};
use sidekernel_backend_mock::{MockBackend, MockBackendConfig};
use sidekernel_core::{
    AppConfig, BootProgress, BootSource, ConfigStore, DetectedOs, ExecutionBackend, GpuDevice,
    HardwareInventory, InstanceStatus, OsProfile, ResourceAllocation, ShutdownMode, StorageDevice,
};
use sidekernel_protocol::{DBUS_INTERFACE_NAME, DBUS_OBJECT_PATH, DBUS_SERVICE_NAME};
use sidekernel_resource::{discover_host_hardware, recommend_allocation};
use tokio::sync::mpsc;

#[derive(Debug, Parser)]
#[command(name = "sidekernelctl", about = "SideKernel command-line controller")]
struct Cli {
    /// Connect to the session D-Bus instead of the system D-Bus (useful for local dev).
    #[arg(long, global = true, default_value_t = false)]
    session_bus: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Display read-only detected host CPU, RAM, GPU, IOMMU, and storage inventory.
    Hardware,
    /// Print recommended safe resource allocation for Windows 11.
    Recommend,
    /// List configured OS profiles.
    Profiles,
    /// Run a headless boot/stop verification against MockBackend.
    MockBoot,
    /// Query live `sidekerneld` backend, firmware, and `/dev/sidekernel` readiness over D-Bus.
    DaemonStatus,
    /// Start an OS profile TOML file through `sidekerneld` over D-Bus.
    Start {
        /// Path to an `OsProfile` TOML file.
        #[arg(long)]
        profile: PathBuf,
    },
    /// Query status of a managed profile instance from `sidekerneld`.
    Status {
        /// Profile identifier.
        #[arg(long)]
        profile_id: String,
    },
    /// Stop a running profile instance through `sidekerneld`.
    Stop {
        /// Profile identifier.
        #[arg(long)]
        profile_id: String,
        /// Force immediate reclamation instead of cooperative shutdown.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Reboot a running profile instance through `sidekerneld`.
    Reboot {
        /// Profile identifier.
        #[arg(long)]
        profile_id: String,
    },
}

async fn connect_dbus(session_bus: bool) -> Result<zbus::Connection, Box<dyn std::error::Error>> {
    let conn: zbus::Connection = if session_bus {
        zbus::Connection::session().await?
    } else {
        zbus::Connection::system().await?
    };
    Ok(conn)
}

async fn call_manager<B, R>(
    conn: &zbus::Connection,
    method: &str,
    body: &B,
) -> Result<R, Box<dyn std::error::Error>>
where
    B: serde::Serialize + zbus::zvariant::DynamicType,
    R: for<'a> serde::Deserialize<'a> + zbus::zvariant::Type,
{
    let reply: zbus::Message = conn
        .call_method(
            Some(DBUS_SERVICE_NAME),
            DBUS_OBJECT_PATH,
            Some(DBUS_INTERFACE_NAME),
            method,
            body,
        )
        .await?;
    let val: R = reply.body().deserialize()?;
    Ok(val)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli: Cli = Cli::parse();

    match cli.command {
        Commands::Hardware => {
            let inv: HardwareInventory = discover_host_hardware();
            println!("CPU: {}", inv.cpu.model_name);
            println!(
                "  Cores/Threads: {} / {} | VT-x/AMD-V: {} | IOMMU: {}",
                inv.cpu.physical_cores,
                inv.cpu.logical_cpus,
                inv.cpu.hardware_virt_supported,
                inv.cpu.iommu_enabled
            );
            println!(
                "Memory: {} MiB total ({} MiB available)",
                inv.total_memory_mib, inv.available_memory_mib
            );
            println!("GPUs ({}):", inv.gpus.len());
            for gpu in &inv.gpus {
                let g: &GpuDevice = gpu;
                println!(
                    "  - {} | driver={:?} | iommu_group={:?} | host_primary={} | passthrough_eligible={}",
                    g.display_name,
                    g.bound_driver,
                    g.iommu_group,
                    g.is_primary_host_gpu,
                    g.passthrough_eligible
                );
            }
            println!("Storage ({}):", inv.storage_devices.len());
            for disk in &inv.storage_devices {
                let d: &StorageDevice = disk;
                println!(
                    "  - {} ({}, {} GiB, {:?}, mounted={})",
                    d.device_path, d.model, d.size_gib, d.transport, d.has_mounted_partitions
                );
            }
        }
        Commands::Recommend => {
            let inv: HardwareInventory = discover_host_hardware();
            let rec: ResourceAllocation = recommend_allocation(&inv, &DetectedOs::Windows);
            println!("Recommended bare-metal partition allocation:");
            println!("  CPUs:        {}", rec.cpu_count);
            println!(
                "  Memory:      {} GiB ({} MiB)",
                rec.memory_mib / 1024,
                rec.memory_mib
            );
            println!(
                "  GPU:         {}",
                rec.gpu_pci_address.as_deref().unwrap_or("Virtual Display")
            );
            println!("  Secure Boot: {}", rec.secure_boot);
            println!("  TPM 2.0:     {}", rec.tpm2_enabled);
        }
        Commands::Profiles => {
            let store: ConfigStore = ConfigStore::xdg_default();
            let cfg: AppConfig = store.load()?;
            println!("Config: {}", store.path().display());
            if cfg.profiles.is_empty() {
                println!("No profiles configured yet.");
            } else {
                for profile in &cfg.profiles {
                    let is_default: bool =
                        cfg.default_profile_id.as_deref() == Some(profile.id.as_str());
                    println!(
                        "  {} {} [{}] ({} CPUs, {} GiB RAM)",
                        if is_default { "*" } else { " " },
                        profile.name,
                        profile.detected_os.label(),
                        profile.resources.cpu_count,
                        profile.resources.memory_mib / 1024
                    );
                }
            }
        }
        Commands::MockBoot => {
            let inv: HardwareInventory = discover_host_hardware();
            let rec: ResourceAllocation = recommend_allocation(&inv, &DetectedOs::Windows);
            let profile: OsProfile = OsProfile::new(
                String::from("Windows 11"),
                DetectedOs::Windows,
                BootSource::InstallIso {
                    iso_path: String::from("/tmp/Win11.iso"),
                    target_disk_path: String::from("/tmp/win11.img"),
                    virtual_disk_size_gib: 128,
                },
                rec,
            );
            let backend: MockBackend = MockBackend::new(MockBackendConfig {
                boot_stage_delay: Duration::from_millis(80),
                fail_on_start: None,
            });
            let (tx, mut rx): (mpsc::Sender<BootProgress>, mpsc::Receiver<BootProgress>) =
                mpsc::channel(16);

            let progress_task: tokio::task::JoinHandle<()> = tokio::spawn(async move {
                while let Some(p) = rx.recv().await {
                    println!("  [{:3.0}%] {:?}", p.fraction * 100.0, p.stage);
                }
            });

            backend.start(&profile, Some(tx)).await?;
            let _ = progress_task.await;
            let frame_ok: bool = backend.render_frame(&profile.id).is_some();
            println!("Mock display frame ready: {frame_ok}");
            backend.stop(&profile.id, ShutdownMode::Graceful).await?;
            println!("Mock instance stopped cleanly.");
        }
        Commands::DaemonStatus => {
            let conn: zbus::Connection = connect_dbus(cli.session_bus).await?;
            let backend: String = call_manager(&conn, "BackendName", &()).await?;
            let cpu: String = call_manager(&conn, "HostCpuModel", &()).await?;
            let mem_mib: u64 = call_manager(&conn, "HostMemoryMib", &()).await?;
            let dev_ready: bool = call_manager(&conn, "KernelDeviceReady", &()).await?;
            let fw_ready: bool = call_manager(&conn, "FirmwareBundleReady", &()).await?;
            let live_ok: bool = call_manager(&conn, "LiveHardwareAllowed", &()).await?;
            let active_id: String = call_manager(&conn, "ActiveProfileId", &()).await?;
            let poll_ms: u64 = call_manager(&conn, "ControlPlanePollIntervalMs", &()).await?;
            println!("sidekerneld ({DBUS_SERVICE_NAME}):");
            println!("  Backend:             {backend}");
            println!("  Host CPU:            {cpu}");
            println!("  Host RAM:            {mem_mib} MiB");
            println!("  /dev/sidekernel:     {dev_ready}");
            println!("  Firmware bundle:     {fw_ready}");
            println!("  Live HW opt-in:      {live_ok}");
            println!(
                "  Active profile:      {}",
                if active_id.is_empty() {
                    "(none)"
                } else {
                    active_id.as_str()
                }
            );
            println!("  Control-plane poll:  {poll_ms} ms");
        }
        Commands::Start { profile } => {
            let raw: String = fs::read_to_string(&profile)?;
            let parsed: OsProfile = toml::from_str(&raw)?;
            let conn: zbus::Connection = connect_dbus(cli.session_bus).await?;
            let id: String = call_manager(&conn, "StartProfileToml", &(raw,)).await?;
            println!("Started '{}' (id={id})", parsed.name);
        }
        Commands::Status { profile_id } => {
            let conn: zbus::Connection = connect_dbus(cli.session_bus).await?;
            let st_toml: String = call_manager(&conn, "InstanceStatusToml", &(profile_id,)).await?;
            let st: InstanceStatus = toml::from_str(&st_toml)?;
            println!(
                "Profile '{}' [{}]: state={:?} display={}x{} last_error={:?}",
                st.profile_id,
                st.backend.label(),
                st.state,
                st.display_width,
                st.display_height,
                st.last_error
            );
        }
        Commands::Stop { profile_id, force } => {
            let conn: zbus::Connection = connect_dbus(cli.session_bus).await?;
            let _: () = call_manager(&conn, "StopProfile", &(profile_id.clone(), force)).await?;
            println!("Stopped '{profile_id}' (force={force})");
        }
        Commands::Reboot { profile_id } => {
            let conn: zbus::Connection = connect_dbus(cli.session_bus).await?;
            let _: () = call_manager(&conn, "RebootProfile", &(profile_id.clone(),)).await?;
            println!("Reboot requested for '{profile_id}'");
        }
    }

    Ok(())
}
