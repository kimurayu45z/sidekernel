//! `sidekernelctl` — unprivileged CLI for hardware inspection, configuration, mock tests,
//! and D-Bus control of `sidekerneld` (`org.sidekernel.Manager1`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Parser, Subcommand};
use sidekernel_backend_mock::{MockBackend, MockBackendConfig};
use sidekernel_boot::{
    discover_sidekernel_firmware, discover_sidekernel_firmware_for_base,
    payload_elf_filename_for_base,
};
use sidekernel_core::{
    AppConfig, BootProgress, BootSource, ConfigStore, DetectedOs, ExecutionBackend, GpuDevice,
    HardwareInventory, InstanceStatus, OsProfile, ResourceAllocation, ShutdownMode, StorageDevice,
};
use sidekernel_protocol::{DBUS_INTERFACE_NAME, DBUS_OBJECT_PATH, DBUS_SERVICE_NAME};
use sidekernel_resource::{
    BareMetalPreflightReport, PAYLOAD_FIXED_LOAD_ADDR, build_preflight_report_with_options,
    discover_host_hardware, discover_iommu_group_endpoints_read_only, read_elf64_entry_point,
    read_host_e820_memmap, recommend_allocation,
};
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
    /// Read-only bare-metal preflight audit emitting exact `memmap=` and `sidekernel.ko` `ram_pools=` config.
    BareMetalPlan {
        /// Desired guest RAM in GiB (defaults to safe half of host RAM, clamped to 4..=16 GiB).
        #[arg(long)]
        ram_gib: Option<u64>,
        /// Optional explicit secondary GPU PCI BDF (e.g. `0000:06:00.0`).
        #[arg(long)]
        gpu: Option<String>,
        /// Reserve an additional 112 MiB `>= 4 GiB` `SKFB` DisplayRing pool for Desktop Mode.
        #[arg(long, default_value_t = false)]
        desktop_mode: bool,
    },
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
            let hybrid_tag: String =
                if inv.cpu.performance_logical_cpus > 0 && inv.cpu.efficiency_logical_cpus > 0 {
                    format!(
                        " (Hybrid: {} P-threads / {} E-threads)",
                        inv.cpu.performance_logical_cpus, inv.cpu.efficiency_logical_cpus
                    )
                } else {
                    String::new()
                };
            println!(
                "  Cores/Threads: {} / {}{} | Scaling: {} | VT-x/AMD-V: {} | IOMMU: {}",
                inv.cpu.physical_cores,
                inv.cpu.logical_cpus,
                hybrid_tag,
                inv.cpu.scaling_driver.as_deref().unwrap_or("unknown"),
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
            println!("USB xHCI Controllers ({}):", inv.usb_controllers.len());
            for u in &inv.usb_controllers {
                println!(
                    "  - {} [iommu={:?}, drv={:?}, hid={}, eligible={}]",
                    u.display_name,
                    u.iommu_group,
                    u.bound_driver,
                    u.has_host_hid_input,
                    u.passthrough_eligible
                );
            }
            println!("Network Controllers ({}):", inv.network_controllers.len());
            for n in &inv.network_controllers {
                println!(
                    "  - {} [ifaces={:?}, iommu={:?}, default_route={}, link_up={}, eligible={}]",
                    n.display_name,
                    n.interface_names,
                    n.iommu_group,
                    n.has_active_default_route,
                    n.link_up,
                    n.passthrough_eligible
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
        Commands::BareMetalPlan {
            ram_gib,
            gpu,
            desktop_mode,
        } => {
            let inv: HardwareInventory = discover_host_hardware();
            let e820_res = read_host_e820_memmap(Path::new("/sys"));
            let cmdline: String = fs::read_to_string("/proc/cmdline").unwrap_or_default();
            let iommu_eps: BTreeMap<u32, Vec<String>> =
                discover_iommu_group_endpoints_read_only(Path::new("/sys"));
            let tpm2_present: bool = Path::new("/sys/firmware/acpi/tables/TPM2").exists()
                || Path::new("/sys/class/tpm/tpm0").exists();
            let kdev_ready: bool = Path::new("/dev/sidekernel").exists();
            let default_ram_gib: u64 = ((inv.total_memory_mib / 1024) / 2).clamp(4, 16);
            let target_ram_gib: u64 = ram_gib.unwrap_or(default_ram_gib);
            let planned_slot: Option<(u64, u64)> = e820_res
                .as_ref()
                .ok()
                .and_then(|e820: &Vec<sidekernel_resource::E820Entry>| {
                    sidekernel_resource::plan_bare_metal_ram_pools_with_desktop(
                        e820,
                        target_ram_gib,
                        desktop_mode,
                    )
                    .ok()
                })
                .map(|p: sidekernel_resource::PlannedBareMetalMemory| {
                    (p.payload_load_addr, p.payload_usable_bytes)
                });
            let fw_bundle: Option<sidekernel_boot::SideKernelFirmwareBundle> = planned_slot
                .and_then(|(base, len): (u64, u64)| {
                    discover_sidekernel_firmware_for_base(base, len)
                })
                .or_else(discover_sidekernel_firmware);
            let installed_fw_entry: Option<u64> =
                fw_bundle
                    .as_ref()
                    .and_then(|b: &sidekernel_boot::SideKernelFirmwareBundle| {
                        read_elf64_entry_point(&b.payload_elf_path)
                    });
            let fw_ready: bool = fw_bundle.is_some() && installed_fw_entry.is_some();

            let report: BareMetalPreflightReport = build_preflight_report_with_options(
                &inv,
                e820_res,
                &cmdline,
                ram_gib,
                gpu.as_deref(),
                &iommu_eps,
                tpm2_present,
                kdev_ready,
                fw_ready,
                installed_fw_entry,
                desktop_mode,
            );
            print_bare_metal_plan(&report);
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

fn check_tag(ok: bool) -> &'static str {
    if ok { "[OK]  " } else { "[TODO]" }
}

fn print_bare_metal_plan(r: &BareMetalPreflightReport) {
    println!("SideKernel Read-Only Bare-Metal Preflight Plan");
    println!("==============================================");
    let cpu_hybrid_note: String = if r.performance_logical_cpus > 0 && r.efficiency_logical_cpus > 0
    {
        format!(
            ", hybrid {} P-threads / {} E-threads — guest gets homogeneous P-cores first",
            r.performance_logical_cpus, r.efficiency_logical_cpus
        )
    } else {
        String::new()
    };
    println!(
        "Host CPU: {} ({} logical CPUs{})",
        r.cpu_model, r.logical_cpus, cpu_hybrid_note
    );
    if let Some(ref drv) = r.scaling_driver {
        let pstate_note: &str = if drv.contains("intel_pstate") || drv.contains("amd-pstate") {
            " (sidekernel.ko unlocks per-core HWP/CPPC autonomous Turbo after cpu_down)"
        } else {
            ""
        };
        println!("CPU Freq: {drv}{pstate_note}");
    }
    println!(
        "Host RAM: {} MiB ({} GiB)",
        r.total_memory_mib,
        r.total_memory_mib / 1024
    );
    println!();
    println!("Checklist:");
    println!(
        "  {} IOMMU active (VT-d / AMD-Vi)",
        check_tag(r.iommu_enabled)
    );
    println!(
        "  {} Kernel cmdline: intel_iommu=on / amd_iommu=on",
        check_tag(r.cmdline_audit.has_iommu_on)
    );
    println!(
        "  {} Kernel cmdline: intremap=off",
        check_tag(r.cmdline_audit.has_intremap_off)
    );
    println!(
        "  {} Kernel cmdline: iomem=relaxed",
        check_tag(r.cmdline_audit.has_iomem_relaxed)
    );
    println!(
        "  {} Kernel cmdline: planned memmap= reservations ({} active, exact match={})",
        check_tag(r.cmdline_audit.planned_memmap_active),
        r.cmdline_audit.memmap_arg_count,
        r.cmdline_audit.planned_memmap_active
    );
    match r.host_tpm2_info {
        Some(info) if info.is_pure_mmio_crb() => {
            println!(
                "  {} TPM 2.0 pure MMIO CRB (StartMethod={}, ControlArea={:#010x}; note: guest extends shared PCR[0..7])",
                check_tag(true),
                info.start_method,
                info.control_area_address
            );
        }
        Some(info) => {
            println!(
                "  {} TPM 2.0 ACPI table uses StartMethod={}, ControlArea={:#010x} (requires StartMethod=7 at 0xFED40040 for direct CRB handoff)",
                check_tag(false),
                info.start_method,
                info.control_area_address
            );
        }
        None => {
            println!("  {} TPM 2.0 device detected", check_tag(r.tpm2_present));
        }
    }
    let fw_ok: bool = r.firmware_bundle_ready && r.firmware_load_addr_matches;
    match (r.firmware_bundle_ready, r.installed_firmware_entry) {
        (true, Some(entry)) if !r.firmware_load_addr_matches => {
            println!(
                "  {} Firmware bundle (/usr/share/sidekernel/firmware: entry={:#010x} mismatches planned load address!)",
                check_tag(false),
                entry
            );
        }
        _ => {
            println!(
                "  {} Firmware bundle (/usr/share/sidekernel/firmware)",
                check_tag(fw_ok)
            );
        }
    }
    println!(
        "  {} Kernel module loaded (/dev/sidekernel)",
        check_tag(r.kernel_device_ready)
    );

    println!();
    println!("GPU Assignment:");
    match &r.host_primary_gpu {
        Some(g) => println!(
            "  Host Primary (kept by Linux): {} [{}]",
            g.display_name, g.pci_address
        ),
        None => println!("  Host Primary (kept by Linux): (not detected)"),
    }
    match &r.guest_gpu {
        Some(g) => {
            println!(
                "  Guest Dedicated GPU:          {} [{}] (IOMMU group {:?}, driver={:?})",
                g.display_name, g.pci_address, g.iommu_group, g.bound_driver
            );
            println!(
                "  GPU PCIe Option ROM (GOP):    present={} ({} KiB)",
                g.option_rom_present,
                g.option_rom_size_bytes / 1024
            );
            if r.primary_gpu_handoff_required {
                match &r.primary_handoff_fallback_gpu {
                    Some(fb) => println!(
                        "  Primary-GPU Handoff Mode:     ELIGIBLE (Fallback Host Display -> {} [{}])",
                        fb.display_name, fb.pci_address
                    ),
                    None => println!(
                        "  Primary-GPU Handoff Mode:     ELIGIBLE (Suspend Host Display — no secondary KMS GPU)"
                    ),
                }
                println!(
                    "  Staged VBIOS Option ROM:      {} (/var/lib/sidekernel/roms/{}.rom)",
                    if r.primary_gpu_rom_staged {
                        "PRESENT"
                    } else {
                        "NOT STAGED (recommended for boot_vga=1 GPU — pass --gpu-rom or place clean VBIOS here)"
                    },
                    g.pci_address
                );
                println!(
                    "  Daemon Opt-In Required:       --allow-live-hardware --allow-primary-gpu-handoff"
                );
            } else if matches!(
                g.bound_driver.as_deref(),
                Some("nvidia") | Some("nouveau") | Some("amdgpu")
            ) {
                println!(
                    "  TIP: Secondary GPU is currently bound to {:?}; for cleanest NVIDIA/AMD FLR, consider preventing host GPU driver bind at boot (pci-stub/vfio-pci or modprobe softdep).",
                    g.bound_driver.as_deref().unwrap_or("")
                );
            }
            if !r.guest_gpu_group_endpoints.is_empty() {
                println!(
                    "  IOMMU Group Endpoints:        {}",
                    r.guest_gpu_group_endpoints.join(", ")
                );
            }
        }
        None => println!(
            "  Guest Dedicated GPU:          (none eligible — requires passthrough-eligible GPU)"
        ),
    }

    println!();
    println!(
        "Dedicated USB xHCI Controllers ({}):",
        r.usb_controllers.len()
    );
    if r.usb_controllers.is_empty() {
        println!("  (none detected)");
    } else {
        for u in &r.usb_controllers {
            let status: String = if u.passthrough_eligible {
                String::from("[READY]")
            } else {
                format!(
                    "[KEEP ON HOST: {}]",
                    u.ineligible_reason.as_deref().unwrap_or("not isolated")
                )
            };
            println!(
                "  - {} {} (IOMMU group {:?}, driver={:?})",
                status, u.display_name, u.iommu_group, u.bound_driver
            );
        }
    }

    println!();
    println!(
        "Dedicated Network Controllers ({}):",
        r.network_controllers.len()
    );
    if r.network_controllers.is_empty() {
        println!("  (none detected)");
    } else {
        for n in &r.network_controllers {
            let status: String = if n.passthrough_eligible {
                String::from("[READY]")
            } else {
                format!(
                    "[KEEP ON HOST: {}]",
                    n.ineligible_reason.as_deref().unwrap_or("not isolated")
                )
            };
            let ifaces: String = if n.interface_names.is_empty() {
                String::from("none")
            } else {
                n.interface_names.join(",")
            };
            println!(
                "  - {} {} (iface={}, link_up={}, IOMMU group {:?})",
                status, n.display_name, ifaces, n.link_up, n.iommu_group
            );
        }
    }

    if !r.recommended_pci_bdfs.is_empty() {
        println!();
        println!(
            "Recommended Guest PCIe Passthrough Flags: {}",
            r.recommended_pci_bdfs
                .iter()
                .map(|b: &String| format!("--pci {b}"))
                .collect::<Vec<String>>()
                .join(" ")
        );
    }

    println!();
    println!("Dedicated Unmounted Storage ({}):", r.unmounted_disks.len());
    if r.unmounted_disks.is_empty() {
        println!("  (none detected — attach a dedicated unmounted NVMe/SSD for the second OS)");
    } else {
        for d in &r.unmounted_disks {
            println!(
                "  - {} ({}, {} GiB, {:?})",
                d.device_path, d.model, d.size_gib, d.transport
            );
        }
    }

    println!();
    match &r.memory_plan {
        Ok(plan) => {
            println!(
                "Planned Physical RAM Pools ({} MiB guest usable, {} MiB kept for Host Linux, ELF load={:#010x}):",
                plan.total_guest_usable_mib, plan.host_remaining_mib, plan.payload_load_addr
            );
            for p in &plan.pools {
                println!(
                    "  pool {:>2} | {:#012x}..{:#012x} | {:>10} KiB | kind={} | {}",
                    p.pool_id,
                    p.base,
                    p.base + p.length,
                    p.length / 1024,
                    p.uapi_kind,
                    p.role
                );
            }
            if plan.payload_load_addr != PAYLOAD_FIXED_LOAD_ADDR {
                println!();
                println!(
                    "NOTE: Motherboard TOLUD selects firmware slot {} (included automatically in `sidekernel-firmware`).",
                    payload_elf_filename_for_base(plan.payload_load_addr)
                );
            }
            if let Some(ref cmdline) = r.recommended_cmdline {
                println!();
                println!(
                    "1) Bootloader kernel parameters (systemd-boot /boot/loader/entries/*.conf):"
                );
                println!("   {cmdline}");
                println!("   (For GRUB2 /etc/default/grub, escape every '$' as '\\$'.)");
            }
            if let Some(ref modprobe) = r.recommended_modprobe_conf {
                println!();
                println!("2) Kernel module configuration (/etc/modprobe.d/sidekernel.conf):");
                println!("   {modprobe}");
            }
        }
        Err(reason) => {
            println!("Physical RAM Plan Unavailable:");
            println!("  {reason}");
        }
    }
}
