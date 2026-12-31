//! Stage 6C Live Host Control-Plane Runner (`#![forbid(unsafe_code)]`).
//!
//! Attaches the REAL `sidekernel_backend_native::control_plane::PartitionControlPlane`
//! (`SKCK` v2 + `SKFB` v1 + `SKRS` v1) to a live QEMU TCG shared RAM backing file,
//! servicing guest ACPI/UEFI clock mailboxes, observing guest `"SKRS"` v1 shutdown,
//! transitioning `Running -> Stopping (HostState = Observed)` and completing reclamation
//! `Stopping -> Stopped (HostState = Reclaimed)`.
//!
//! Usage:
//!   run_control_plane_on_ram <ram_file> <stage_manifest.json> <timeout_secs>

#![forbid(unsafe_code)]

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use sidekernel_backend_native::control_plane::{
    ControlPlaneTickOutcome, PartitionControlPlane, RESET_MAILBOX_MAGIC, RESET_PAGE_SIZE,
    ResetHostState,
};
use sidekernel_clock::{
    CLOCK_DEFAULT_HZ, CLOCK_PAGE_SIZE, CLOCK_SNAPSHOT_MAGIC, CivilTime, ClockAuthority,
    SharedClockPages,
};
use sidekernel_core::InstanceState;
use sidekernel_display::SharedFrameRing;

fn parse_manifest_u64(json: &str, key: &str) -> u64 {
    let needle: String = format!("\"{key}\":");
    let idx: usize = json
        .find(&needle)
        .unwrap_or_else(|| panic!("manifest missing key '{key}'"));
    let rest: &str = json[idx + needle.len()..].trim_start();
    let end: usize = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end]
        .parse::<u64>()
        .unwrap_or_else(|e: std::num::ParseIntError| panic!("invalid u64 for '{key}': {e}"))
}

fn read_page(file: &mut File, phys: u64, buf: &mut [u8]) -> std::io::Result<()> {
    file.seek(SeekFrom::Start(phys))?;
    file.read_exact(buf)
}

fn write_page(file: &mut File, phys: u64, buf: &[u8]) -> std::io::Result<()> {
    file.seek(SeekFrom::Start(phys))?;
    file.write_all(buf)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 4 {
        eprintln!(
            "Usage: {} <ram_file> <stage_manifest.json> <timeout_secs>",
            args[0]
        );
        std::process::exit(2);
    }
    let ram_path: PathBuf = PathBuf::from(&args[1]);
    let manifest_path: PathBuf = PathBuf::from(&args[2]);
    let timeout_secs: u64 = args[3].parse::<u64>().expect("valid timeout_secs");

    let manifest_str: String = fs::read_to_string(&manifest_path).expect("read manifest");
    let acpi_snap_phys: u64 = parse_manifest_u64(&manifest_str, "clock_acpi_snap_phys");
    let acpi_mbox_phys: u64 = parse_manifest_u64(&manifest_str, "clock_acpi_mbox_phys");
    let uefi_snap_phys: u64 = parse_manifest_u64(&manifest_str, "clock_uefi_snap_phys");
    let uefi_mbox_phys: u64 = parse_manifest_u64(&manifest_str, "clock_uefi_mbox_phys");
    let reset_mbox_phys: u64 = parse_manifest_u64(&manifest_str, "reset_mailbox_phys");
    let epoch: u64 = parse_manifest_u64(&manifest_str, "partition_epoch");

    let start: Instant = Instant::now();
    let deadline: Instant = start + Duration::from_secs(timeout_secs);

    // Wait for QEMU to load initial blobs into the shared RAM file (SKCK magic visible).
    let mut ram_file: File = loop {
        if Instant::now() >= deadline {
            eprintln!(
                "[Stage6C-CP] Timed out waiting for QEMU SKCK blob at {acpi_snap_phys:#x} in {}",
                ram_path.display()
            );
            std::process::exit(1);
        }
        if let Ok(mut f) = OpenOptions::new().read(true).write(true).open(&ram_path) {
            let mut probe: [u8; 4] = [0u8; 4];
            if read_page(&mut f, acpi_snap_phys, &mut probe).is_ok()
                && probe == CLOCK_SNAPSHOT_MAGIC
            {
                break f;
            }
        }
        thread::sleep(Duration::from_millis(20));
    };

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
    let clock: ClockAuthority =
        ClockAuthority::new(epoch, 1, initial_time, 1_000_000, CLOCK_DEFAULT_HZ)
            .expect("create ClockAuthority");
    let mut clock_pages: SharedClockPages = SharedClockPages::default();
    let display_ring: SharedFrameRing =
        SharedFrameRing::new(epoch, 3, 64 * 1024).expect("create SharedFrameRing");
    let mut reset_page: Vec<u8> = vec![0u8; RESET_PAGE_SIZE];

    let mut cp: PartitionControlPlane = PartitionControlPlane::start_running(
        epoch,
        clock,
        &mut clock_pages,
        1_000_000,
        display_ring,
        &mut reset_page,
    )
    .expect("PartitionControlPlane::start_running");

    // Preserve any already-published guest SKRS record; otherwise initialize HostState = Idle.
    let mut existing_reset: Vec<u8> = vec![0u8; RESET_PAGE_SIZE];
    read_page(&mut ram_file, reset_mbox_phys, &mut existing_reset).expect("read reset page");
    if existing_reset[0..4] != RESET_MAILBOX_MAGIC {
        write_page(&mut ram_file, reset_mbox_phys, &reset_page).expect("init reset page");
    }
    write_page(&mut ram_file, acpi_snap_phys, &clock_pages.acpi_snapshot)
        .expect("write initial acpi clock snap");
    write_page(&mut ram_file, uefi_snap_phys, &clock_pages.uefi_snapshot)
        .expect("write initial uefi clock snap");

    println!(
        "[Stage6C-CP] Attached live PartitionControlPlane (epoch={epoch}, state={:?}, SKRS={reset_mbox_phys:#x})",
        cp.state()
    );

    let mut tick_count: u64 = 0;
    let mut acpi_serviced_total: u64 = 0;
    let mut uefi_serviced_total: u64 = 0;

    while Instant::now() < deadline {
        read_page(&mut ram_file, acpi_mbox_phys, &mut clock_pages.acpi_mailbox)
            .expect("read acpi mbox");
        read_page(&mut ram_file, uefi_mbox_phys, &mut clock_pages.uefi_mailbox)
            .expect("read uefi mbox");
        read_page(&mut ram_file, reset_mbox_phys, &mut reset_page).expect("read reset page");

        // Ensure valid SKRS header before polling if QEMU zeroed it concurrently,
        // without ever blocking SKCK clock mailbox responsiveness!
        if reset_page[0..4] != RESET_MAILBOX_MAGIC {
            let mut init_rst: Vec<u8> = vec![0u8; RESET_PAGE_SIZE];
            let _ = sidekernel_backend_native::control_plane::ResetMailboxWatcher::init_page(
                &mut init_rst,
                epoch,
            );
            let _ = write_page(&mut ram_file, reset_mbox_phys, &init_rst);
            reset_page.copy_from_slice(&init_rst);
        }

        let elapsed_us: u64 = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX / 2);
        let now_ticks: u64 = 1_000_000u64.saturating_add(elapsed_us);

        let outcome: ControlPlaneTickOutcome = cp
            .tick(&mut clock_pages, now_ticks, &mut reset_page)
            .expect("PartitionControlPlane::tick");
        tick_count += 1;
        if outcome.acpi_clock_serviced {
            acpi_serviced_total += 1;
        }
        if outcome.uefi_clock_serviced {
            uefi_serviced_total += 1;
        }

        assert_eq!(clock_pages.acpi_snapshot.len(), CLOCK_PAGE_SIZE);
        assert_eq!(clock_pages.uefi_snapshot.len(), CLOCK_PAGE_SIZE);
        write_page(&mut ram_file, acpi_snap_phys, &clock_pages.acpi_snapshot)
            .expect("write acpi snap");
        write_page(&mut ram_file, uefi_snap_phys, &clock_pages.uefi_snapshot)
            .expect("write uefi snap");

        if let Some(req) = outcome.reset_request {
            // Stamp HostState = Observed (2) into shared RAM immediately.
            write_page(&mut ram_file, reset_mbox_phys, &reset_page)
                .expect("write SKRS Observed state");
            assert_eq!(cp.state(), InstanceState::Stopping);
            println!(
                "[Stage6C-CP] Observed SKRS v1: epoch={} reason={:?} req_id={} -> state={:?}, HostState={:?}",
                req.epoch,
                req.reason,
                req.request_id,
                cp.state(),
                ResetHostState::Observed
            );

            // Simulate host DMA fencing & CPU reclamation completion, then stamp Reclaimed (3).
            thread::sleep(Duration::from_millis(200));
            read_page(&mut ram_file, reset_mbox_phys, &mut reset_page)
                .expect("re-read reset page before reclaim");
            cp.complete_host_reclamation(&mut reset_page)
                .expect("PartitionControlPlane::complete_host_reclamation");
            write_page(&mut ram_file, reset_mbox_phys, &reset_page)
                .expect("write SKRS Reclaimed state");
            let _ = ram_file.sync_data();
            assert_eq!(cp.state(), InstanceState::Stopped);

            println!(
                "[Stage6C-CP] Reclamation complete: state={:?}, HostState={:?}, ticks={tick_count}, acpi_clock_serviced={acpi_serviced_total}, uefi_clock_serviced={uefi_serviced_total}",
                cp.state(),
                ResetHostState::Reclaimed
            );
            return;
        }

        thread::sleep(Duration::from_millis(1));
    }

    eprintln!(
        "[Stage6C-CP] Timed out after {timeout_secs}s waiting for guest SKRS v1 (ticks={tick_count}, state={:?})",
        cp.state()
    );
    std::process::exit(1);
}
