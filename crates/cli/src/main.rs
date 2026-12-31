//! `sidekernelctl` — unprivileged CLI for hardware inspection, configuration, and mock tests.

use std::time::Duration;

use clap::{Parser, Subcommand};
use sidekernel_backend_mock::{MockBackend, MockBackendConfig};
use sidekernel_core::{
    AppConfig, BootProgress, BootSource, ConfigStore, DetectedOs, ExecutionBackend, GpuDevice,
    HardwareInventory, OsProfile, ResourceAllocation, ShutdownMode, StorageDevice,
};
use sidekernel_resource::{discover_host_hardware, recommend_allocation};
use tokio::sync::mpsc;

#[derive(Debug, Parser)]
#[command(name = "sidekernelctl", about = "SideKernel command-line controller")]
struct Cli {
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
    }

    Ok(())
}
