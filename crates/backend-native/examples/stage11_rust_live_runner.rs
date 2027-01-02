//! Stage 11 Production Rust Live Two-Kernel Runner (`#![forbid(unsafe_code)]`).
//!
//! Runs directly on LIVE Debian Linux `6.12.123+deb13-amd64` Host CPU 0 inside a disposable
//! QEMU Q35 VT-d VM (`sidekernel.ko dry_run=0`), replacing the Stage 10 C prototype launcher
//! with the production Rust stack:
//! - `NativePartitionSession::launch_live()` (`LinuxDeviceKernelSession` on `/dev/sidekernel` +
//!   `FileBackedSharedMemory` on `/dev/mem` `O_RDWR | O_SYNC`)
//! - On-the-fly ACPI 6.4 + PI HOB + SMBIOS 3.0 + 1 GiB identity page-table + `"KSTG"` v1 bundling
//!   of the real 37-module `SideKernelPayload.elf`
//! - Real `1 ms` `PartitionControlPlane` loop servicing live `"SKCK"` v2 `GetTime()` RPCs and
//!   observing `"SKRS"` v1 guest shutdown
//! - Automatic `SK_STOP` + `SK_RELEASE` + `ProfileNvramStore::commit_post_shutdown()` atomic
//!   persistence of post-shutdown 256 KiB `"SKNV"` NVRAM to disk!
//!
//! Usage:
//!   stage11_rust_live_runner <firmware_dir> <state_dir> <nvram_seed_256k.bin>

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Instant;

use sidekernel_backend_native::RegisteredHostPool;
use sidekernel_backend_native::control_plane::{ControlPlaneTickOutcome, ResetHostState};
use sidekernel_backend_native::session_runtime::{
    CONTROL_PLANE_POLL_INTERVAL, LiveSessionLaunchConfig, MappedDevMemSharedMemory,
    NativePartitionSession, ProfileNvramStore, SharedMemoryTransport,
};
use sidekernel_clock::{CivilTime, ClockSnapshot};
use sidekernel_core::InstanceState;
use sidekernel_native_sys::LinuxDeviceKernelSession;
use sidekernel_native_uapi::{KstgBlob, SessionState};
use sidekernel_partition::{
    ClockMemoryLayout, DeviceBar, MemoryKind, MemorySpaceKind, NVRAM_STORE_SIZE_BYTES,
    PartitionCpu, PartitionPlan, PartitionPlanBuilder, PciApertureWindow, PciLease, PciRootBridge,
    PhysicalRange, PrivateMemoryLayout, TimerPolicy,
};
use sidekernel_payload::{
    AuthenticatedNvramEntry, FirmwareProfile, FirmwareVolumePlacement, HobLayoutConfig,
    SmbiosHardwareIdentity, parse_authenticated_nvram_store,
};

// Disposable QEMU Q35 SeaBIOS + Debian Linux 6.12 `memmap=` geometry:
const PAGE_TABLE_BASE: u64 = 0x4010_0000;
const STACK_BASE: u64 = 0x4020_0000;
const STACK_SIZE: u64 = 0x0001_0000;
const UEFI_FV_BASE: u64 = 0x4100_0000;
const BDS_FV_BASE: u64 = 0x4200_0000;
const HOB_POOL_BASE: u64 = 0x4400_0000;
const HOB_POOL_SIZE: u64 = 0x0004_0000;
const ACPI_RECLAIM_BASE: u64 = 0x5F00_0000;
const ACPI_RECLAIM_SIZE: u64 = 0x0008_0000;
const CLOCK_ACPI_SNAP: u64 = 0x5F10_0000;
const CLOCK_ACPI_MBOX: u64 = 0x5F10_1000;
const CLOCK_UEFI_SNAP: u64 = 0x5F10_2000;
const CLOCK_UEFI_MBOX: u64 = 0x5F10_3000;
const RESET_MBOX_PHYS: u64 = 0x5F10_4000;
const NVRAM_STORE_PHYS: u64 = 0x5F14_0000;
const SMBIOS_TABLE_PHYS: u64 = 0x5F18_0000;
const PHANTOM_IOAPIC_PHYS: u64 = 0x5F19_0000;
const PROBE_RESULT_PHYS: u64 = 0x5F20_0000;
const PARTITION_EPOCH: u64 = 1;

const Q35_SEABIOS_ECAM_BASE: u64 = 0xB000_0000;
const RP0_MEM32_BASE: u64 = 0xFE60_0000;
const RP0_MEM32_LEN: u64 = 0x0020_0000;
const NVME_BAR0_BASE: u64 = 0xFE60_0000;
const NVME_BAR0_LEN: u64 = 0x0000_4000;

const PROFILE_ID: &str = "stage11-live-uefi";

fn read_trimmed(path: &str) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|e: std::io::Error| panic!("failed to read {path}: {e}"))
        .trim()
        .to_string()
}

fn find_nvme_iommu_group() -> u32 {
    let target: PathBuf = fs::read_link("/sys/bus/pci/devices/0000:01:00.0/iommu_group")
        .expect("readlink /sys/bus/pci/devices/0000:01:00.0/iommu_group");
    let group_str: &str = target
        .file_name()
        .and_then(|s: &std::ffi::OsStr| s.to_str())
        .expect("parse iommu_group filename");
    group_str.parse::<u32>().expect("parse iommu_group integer")
}

fn nvme_driver_name() -> Option<String> {
    let link: PathBuf = fs::read_link("/sys/bus/pci/devices/0000:01:00.0/driver").ok()?;
    Some(link.file_name()?.to_str()?.to_string())
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 4 {
        eprintln!(
            "usage: {} <firmware_dir> <state_dir> <nvram_seed_256k.bin>",
            args[0]
        );
        std::process::exit(2);
    }

    let firmware_dir: PathBuf = PathBuf::from(&args[1]);
    let state_dir: PathBuf = PathBuf::from(&args[2]);
    let nvram_seed_path: PathBuf = PathBuf::from(&args[3]);

    let nvram_seed_raw: Vec<u8> = fs::read(&nvram_seed_path).expect("read nvram seed");
    assert_eq!(
        nvram_seed_raw.len() as u64,
        NVRAM_STORE_SIZE_BYTES,
        "nvram seed must be 256 KiB"
    );
    let initial_nvram_entries: Vec<AuthenticatedNvramEntry> =
        parse_authenticated_nvram_store(&nvram_seed_raw).expect("parse pre-seeded SKNV store");

    let nvme_group: u32 = find_nvme_iommu_group();
    println!(
        "[Stage11 Rust] Host Linux CPU 0 preparing live NativePartitionSession (NVMe 0000:01:00.0 VT-d group={nvme_group}, pre-seeded NVRAM vars={})",
        initial_nvram_entries.len()
    );

    let low_trampoline: PhysicalRange =
        PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam)
            .expect("low_trampoline");
    let low_16m_ram: PhysicalRange =
        PhysicalRange::new(0x0080_0000, 0x0080_0000, MemoryKind::UsableRam).expect("low_16m_ram");
    let main_ram: PhysicalRange =
        PhysicalRange::new(0x4000_0000, 0x1E00_0000, MemoryKind::UsableRam).expect("main_ram");
    let probe_ram: PhysicalRange =
        PhysicalRange::new(PROBE_RESULT_PHYS, 0x0000_2000, MemoryKind::UsableRam)
            .expect("probe_ram");
    let acpi_reclaim: PhysicalRange = PhysicalRange::new(
        ACPI_RECLAIM_BASE,
        ACPI_RECLAIM_SIZE,
        MemoryKind::AcpiReclaim,
    )
    .expect("acpi_reclaim");

    // Least-privilege DMA allowlist: ONLY low_16m_ram + main_ram carry SK_RAM_FLAG_ALLOW_DMA.
    // Control pages (SKCK, SKRS, SKNV, SMBIOS3, phantom IOAPIC, AcpiReclaim, probe) are unmapped
    // from the VT-d IOMMU domain!
    let plan: PartitionPlan = PartitionPlanBuilder {
        bsp_apic_id: 1,
        cpus: vec![
            PartitionCpu {
                linux_cpu_id: 1,
                apic_id: 1,
                acpi_uid: 0,
                package_id: 0,
                core_id: 1,
            },
            PartitionCpu {
                linux_cpu_id: 2,
                apic_id: 2,
                acpi_uid: 1,
                package_id: 0,
                core_id: 2,
            },
        ],
        host_core_thread_counts: HashMap::<(u32, u32), u32>::new(),
        ram: vec![low_16m_ram, main_ram, probe_ram],
        low_memory: vec![low_trampoline],
        acpi_reclaim,
        pci_roots: vec![PciRootBridge {
            segment: 0,
            start_bus: 1,
            end_bus: 1,
            acpi_uid: 1,
            ecam_base_bus0: Q35_SEABIOS_ECAM_BASE,
            osc_granted_control_mask: 0x15,
            mmio_windows: vec![PciApertureWindow {
                base: RP0_MEM32_BASE,
                length: RP0_MEM32_LEN,
                space: MemorySpaceKind::Mem32,
            }],
        }],
        devices: vec![PciLease {
            segment: 0,
            bus: 1,
            devfn: 0,
            iommu_group: nvme_group,
            class_code: Some(0x010802),
            bars: vec![DeviceBar {
                base: NVME_BAR0_BASE,
                length: NVME_BAR0_LEN,
                space: MemorySpaceKind::Mem32,
            }],
        }],
        dma_ranges: vec![low_16m_ram, main_ram],
        timer: TimerPolicy::default(),
        tpm: None,
        private_memory: Some(PrivateMemoryLayout {
            epoch: PARTITION_EPOCH,
            clock: Some(ClockMemoryLayout {
                acpi_snapshot_phys: CLOCK_ACPI_SNAP,
                acpi_mailbox_phys: CLOCK_ACPI_MBOX,
                uefi_snapshot_phys: CLOCK_UEFI_SNAP,
                uefi_mailbox_phys: CLOCK_UEFI_MBOX,
            }),
            display: None,
            reset_mailbox_phys: Some(RESET_MBOX_PHYS),
            nvram_store_phys: Some(NVRAM_STORE_PHYS),
            smbios3_table_phys: Some(SMBIOS_TABLE_PHYS),
            phantom_ioapic_phys: Some(PHANTOM_IOAPIC_PHYS),
        }),
        direct_physical_msi: true,
    }
    .build()
    .expect("build Stage 11 PartitionPlan");

    let registered_pools: Vec<RegisteredHostPool> = vec![
        RegisteredHostPool {
            pool_id: 0,
            range: low_trampoline,
        },
        RegisteredHostPool {
            pool_id: 1,
            range: low_16m_ram,
        },
        RegisteredHostPool {
            pool_id: 2,
            range: main_ram,
        },
        RegisteredHostPool {
            pool_id: 3,
            range: acpi_reclaim,
        },
        RegisteredHostPool {
            pool_id: 4,
            range: PhysicalRange::new(CLOCK_ACPI_SNAP, 0x2000, MemoryKind::ClockNvs)
                .expect("pool4"),
        },
        RegisteredHostPool {
            pool_id: 5,
            range: PhysicalRange::new(CLOCK_UEFI_SNAP, 0x3000, MemoryKind::ClockRuntime)
                .expect("pool5"),
        },
        RegisteredHostPool {
            pool_id: 6,
            range: PhysicalRange::new(NVRAM_STORE_PHYS, 0x44000, MemoryKind::ClockRuntime)
                .expect("pool6"),
        },
        RegisteredHostPool {
            pool_id: 7,
            range: PhysicalRange::new(PHANTOM_IOAPIC_PHYS, 0x1000, MemoryKind::DisplayRing)
                .expect("pool7"),
        },
        RegisteredHostPool {
            pool_id: 8,
            range: probe_ram,
        },
    ];

    let fv_placements: Vec<FirmwareVolumePlacement> = vec![
        FirmwareVolumePlacement::new("uefi_fv", UEFI_FV_BASE),
        FirmwareVolumePlacement::new("bds_fv", BDS_FV_BASE),
    ];
    let hob_layout: HobLayoutConfig = HobLayoutConfig {
        hob_pool: PhysicalRange::new(HOB_POOL_BASE, HOB_POOL_SIZE, MemoryKind::UsableRam)
            .expect("hob_pool"),
        fv_placements,
        stack_region: PhysicalRange::new(STACK_BASE, STACK_SIZE, MemoryKind::UsableRam)
            .expect("stack_region"),
        page_table_region: PhysicalRange::new(PAGE_TABLE_BASE, 0x0001_0000, MemoryKind::UsableRam)
            .expect("page_table_region"),
        cpu_phys_address_bits: 39,
        profile: FirmwareProfile {
            cpu_supports_1g_pages: true,
            patched_multi_root_segment_info: true,
            clock_provider_wired: true,
            ..FirmwareProfile::default()
        },
        graphics: None,
    };

    let smbios_identity: SmbiosHardwareIdentity =
        SmbiosHardwareIdentity::default_bare_metal_fallback();
    let initial_time: CivilTime = CivilTime {
        year: 2026,
        month: 12,
        day: 31,
        hour: 12,
        minute: 34,
        second: 56,
        nanosecond: 0,
        timezone: 0,
        daylight: 0,
    };
    let extra_blobs: [KstgBlob; 1] = [KstgBlob::ZeroFill {
        phys_addr: PROBE_RESULT_PHYS,
        byte_len: 4096,
    }];

    let initial_tick_us: u64 = 1_000_000;

    let mut session: NativePartitionSession<LinuxDeviceKernelSession, MappedDevMemSharedMemory> =
        NativePartitionSession::launch_live(LiveSessionLaunchConfig {
            profile_id: PROFILE_ID,
            firmware_dir: Path::new(&firmware_dir),
            state_dir: Path::new(&state_dir),
            plan: &plan,
            hob_layout: &hob_layout,
            registered_pools: &registered_pools,
            initial_nvram_entries: &initial_nvram_entries,
            smbios_identity: &smbios_identity,
            initial_time,
            initial_tick: initial_tick_us,
            display_width: 1280,
            display_height: 720,
            identity_map_gib: 8,
            extra_kstg_blobs: &extra_blobs,
            gpu_rom_override: None,
            single_gpu_handoff: false,
            primary_gpu_token: None,
        })
        .expect("NativePartitionSession::launch_live failed");

    // Start monotonic elapsed measurement AFTER SK_STAGE + SK_PARK + SK_START so tick 0
    // aligns with `initial_tick_us` rather than jumping across the CPU-offlining window!
    let boot_epoch: Instant = Instant::now();

    let online_running: String = read_trimmed("/sys/devices/system/cpu/online");
    assert_eq!(
        online_running, "0",
        "Host Linux must run strictly on CPU 0 while partition is Running"
    );
    assert_eq!(
        nvme_driver_name().as_deref(),
        Some("sidekernel-pci"),
        "NVMe 0000:01:00.0 must be bound to sidekernel-pci while Running"
    );
    assert_eq!(session.status().state, InstanceState::Running);
    assert_eq!(session.kernel_session_state(), SessionState::Running);
    println!(
        "[PASS] Stage11 1/4: Rust NativePartitionSession::launch_live active (online={online_running}, NVMe=sidekernel-pci, ELF={})",
        session.firmware_bundle().payload_elf_path.display()
    );

    // Live 1 ms Rust PartitionControlPlane polling loop (`CONTROL_PLANE_POLL_INTERVAL`).
    let mut uefi_clock_serviced: u32 = 0;
    let mut acpi_clock_serviced: u32 = 0;
    let mut last_tick_us: u64 = initial_tick_us;
    let mut max_gap_us: u64 = 0;
    let mut observed_shutdown: bool = false;

    for _ in 0..35_000u32 {
        let elapsed_us: u64 = u64::try_from(boot_epoch.elapsed().as_micros()).unwrap_or(u64::MAX);
        let now_us: u64 = initial_tick_us
            .saturating_add(elapsed_us)
            .max(last_tick_us + 1);
        let gap_us: u64 = now_us.saturating_sub(last_tick_us);
        if gap_us > max_gap_us {
            max_gap_us = gap_us;
        }
        last_tick_us = now_us;

        let outcome: ControlPlaneTickOutcome = session.tick(now_us).expect("control-plane tick");
        if outcome.uefi_clock_serviced {
            uefi_clock_serviced += 1;
        }
        if outcome.acpi_clock_serviced {
            acpi_clock_serviced += 1;
        }
        if let Some(req) = outcome.reset_request {
            let mut snap_raw: [u8; 80] = [0u8; 80];
            session
                .shared_memory()
                .read_phys_at(CLOCK_UEFI_SNAP, &mut snap_raw)
                .expect("read uefi clock snapshot");
            let snap: ClockSnapshot =
                ClockSnapshot::from_bytes(&snap_raw).expect("parse uefi snap");
            println!(
                "[PASS] Stage11 2/4: Observed live SKRS v1 from SideKernelPayload guest at t={}ms: reason={:?} req={} (SKCK serviced: uefi={uefi_clock_serviced} acpi={acpi_clock_serviced}, ack_id={}, req_res={}, max_gap_us={max_gap_us})",
                boot_epoch.elapsed().as_millis(),
                req.reason,
                req.request_id,
                snap.acknowledged_request_id,
                snap.request_result
            );
            observed_shutdown = true;
            break;
        }
        thread::sleep(CONTROL_PLANE_POLL_INTERVAL);
    }

    assert!(
        observed_shutdown,
        "Timed out waiting for guest SKRS v1 shutdown"
    );
    assert!(
        uefi_clock_serviced >= 1,
        "Rust ClockAuthority must service >= 1 live UEFI SKCK v2 GetTime() RPC"
    );
    assert_eq!(session.status().state, InstanceState::Stopped);
    assert_eq!(session.kernel_session_state(), SessionState::Released);
    assert_eq!(session.skrs_host_state(), Some(ResetHostState::Reclaimed));

    let online_after: String = read_trimmed("/sys/devices/system/cpu/online");
    assert_eq!(
        online_after, "0-2",
        "CPUs 1 & 2 must be cleanly returned online to Host Linux (0-2)"
    );
    assert_ne!(
        nvme_driver_name().as_deref(),
        Some("sidekernel-pci"),
        "NVMe 0000:01:00.0 must be unbound from sidekernel-pci after SK_RELEASE"
    );
    println!(
        "[PASS] Stage11 3/4: Automatic SK_STOP + SK_RELEASE + SKRS=Reclaimed + atomic NVRAM commit (online={online_after}, committed_vars={:?})",
        session.committed_nvram_var_count()
    );

    // Inspect guest SK10 probe result page at 0x5F20_0000 via FileBackedSharedMemory!
    let mut probe_buf: [u8; 48] = [0u8; 48];
    session
        .shared_memory()
        .read_phys_at(PROBE_RESULT_PHYS, &mut probe_buf)
        .expect("read SK10 probe page");
    let magic: &[u8] = &probe_buf[0..4];
    let secure_boot: u32 = read_u32_le(&probe_buf, 8);
    let setup_mode: u32 = read_u32_le(&probe_buf, 12);
    let mp_total: u32 = read_u32_le(&probe_buf, 16);
    let mp_enabled: u32 = read_u32_le(&probe_buf, 20);
    let get_time_ok: u32 = read_u32_le(&probe_buf, 24);
    let time_year: u32 = read_u32_le(&probe_buf, 28);
    let smbios3_ok: u32 = read_u32_le(&probe_buf, 32);
    let nvram_set_ok: u32 = read_u32_le(&probe_buf, 36);
    let all_passed: u32 = read_u32_le(&probe_buf, 40);
    let done: u32 = read_u32_le(&probe_buf, 44);
    println!(
        "[Stage11 Guest Result] magic=\"{}\" SecureBoot={secure_boot} SetupMode={setup_mode} MP={mp_enabled}/{mp_total} GetTimeOk={get_time_ok}(year={time_year}) SMBIOS3={smbios3_ok} NvramSet={nvram_set_ok} AllPassed={all_passed} Done={done}",
        String::from_utf8_lossy(magic)
    );
    assert_eq!(magic, b"SK10");
    assert_eq!(secure_boot, 1);
    assert_eq!(setup_mode, 0);
    assert_eq!(mp_total, 2);
    assert_eq!(mp_enabled, 2);
    assert_eq!(get_time_ok, 1);
    assert_eq!(time_year, 2026);
    assert_eq!(smbios3_ok, 1);
    assert_eq!(nvram_set_ok, 1);
    assert_eq!(all_passed, 1);
    assert_eq!(done, 1);

    // Reload the atomically persisted on-disk nvram_256k.bin via ProfileNvramStore and verify
    // that the guest-written UEFI variable `Sk10Live = "SK10_LIVE_OK"` survived full round-trip!
    let store: ProfileNvramStore =
        ProfileNvramStore::for_profile(&state_dir, PROFILE_ID).expect("open ProfileNvramStore");
    let persisted_raw: Vec<u8> = store
        .load_or_initialize(&[])
        .expect("reload committed nvram_256k.bin");
    let persisted_vars: Vec<AuthenticatedNvramEntry> =
        parse_authenticated_nvram_store(&persisted_raw).expect("parse committed nvram_256k.bin");
    let found_live_var: bool = persisted_vars.iter().any(|v: &AuthenticatedNvramEntry| {
        v.name == "Sk10Live" && v.data.as_slice() == b"SK10_LIVE_OK"
    });
    assert!(
        found_live_var,
        "Committed on-disk nvram_256k.bin must contain guest-written Sk10Live=\"SK10_LIVE_OK\" (found {} vars)",
        persisted_vars.len()
    );

    println!(
        "[PASS] Stage11 4/4: Production Rust stack verified LIVE end-to-end on Debian Linux 6.12 (ProfileNvramStore persisted {} vars including Sk10Live=\"SK10_LIVE_OK\")!",
        persisted_vars.len()
    );
}
