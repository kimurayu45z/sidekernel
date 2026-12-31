//! Deterministic Rust ↔ C differential replay harness (`SKR1` / `SKS1` binary protocol).
//!
//! Encodes command + fault traces into `SKR1`, executes them simultaneously against:
//! 1. Pure-Rust `sidekernel_native_uapi::SimulatedKernelSession`
//! 2. ASan/UBSan-compiled pure-C `kernel/sidekernel_state.c` via `kernel/tests/replay.c` subprocess
//!
//! Asserts 100% identical observable state (status OK/err, generation, session state,
//! `last_error`, `orphaned`, `dma_active`, every CPU park slot, leased RAM, DMA allowlist,
//! active DMA mappings, leased PCI devices, and staged manifest) after EVERY single step.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::Ordering;

use sidekernel_native_uapi::{
    FaultPoint, SessionState, SimulatedKernelSession, SkCpu, SkId, SkImage, SkPci, SkRam, SkState,
    StagedDispatchImage,
};
use sidekernel_partition::{MemoryKind, PhysicalRange};

/// Binary range tuple `(base, len, kind_code)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct WireRange {
    pub kind: u32,
    pub base: u64,
    pub len: u64,
}

impl WireRange {
    fn from_phys(r: PhysicalRange) -> Self {
        let kind: u32 = match r.kind {
            MemoryKind::UsableRam => 0,
            MemoryKind::LowConventionalRam => 1,
            MemoryKind::AcpiReclaim => 2,
            MemoryKind::Reserved => 3,
            MemoryKind::ClockNvs => 4,
            MemoryKind::ClockRuntime => 5,
            MemoryKind::DisplayRing => 6,
        };
        Self {
            kind,
            base: r.base,
            len: r.length,
        }
    }

    fn to_phys(self) -> Result<PhysicalRange, String> {
        let kind: MemoryKind = match self.kind {
            0 => MemoryKind::UsableRam,
            1 => MemoryKind::LowConventionalRam,
            2 => MemoryKind::AcpiReclaim,
            4 => MemoryKind::ClockNvs,
            5 => MemoryKind::ClockRuntime,
            6 => MemoryKind::DisplayRing,
            _ => MemoryKind::Reserved,
        };
        PhysicalRange::new(self.base, self.len, kind).map_err(|e| e.to_string())
    }
}

/// Binary staged manifest matching `SKR1` / `SKS1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireManifest {
    pub bsp_linux_cpu: u32,
    pub bsp_apic_id: u32,
    pub entry_phys: u64,
    pub stack_top_phys: u64,
    pub cr3_phys: u64,
    pub hob_phys: u64,
    pub ranges: Vec<WireRange>,
}

/// Injectable effect fault in `SKR3`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayFault {
    /// Matches `enum sk_effect_op` (3=ATTACH_PCI, 5=PARK, 7=STOP, 8=RELEASE).
    pub effect: u8,
    pub status: i32,
    pub timeout_apics: Vec<u32>,
    pub flr_failed: bool,
    /// For STOP (`effect == 7`): whether VT-d / AMD-Vi DMA fencing was confirmed.
    pub dma_fenced: bool,
    /// For STOP (`effect == 7`): whether `confirmed_returned_apics` explicitly specifies returned CPUs.
    pub has_explicit_return_mask: bool,
    /// For STOP (`effect == 7`): APIC IDs positively confirmed returned when `has_explicit_return_mask`.
    pub confirmed_returned_apics: Vec<u32>,
}

/// Single step opcode in `SKR1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayOp {
    State,
    AddCpu(SkCpu),
    AddRam(SkRam),
    AddPci(SkPci),
    Stage {
        image: SkImage,
        manifest: WireManifest,
    },
    Park(SkId),
    Start(SkCpu),
    Stop(SkId),
    Release(SkId),
    FdClose,
}

/// One step with optional faults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayStep {
    pub op: ReplayOp,
    pub faults: Vec<ReplayFault>,
}

/// PCI BDF tuple `(segment, bus, devfn)` in wire traces.
pub type ReplayBdf = (u16, u8, u8);
/// Authoritative IOMMU group entry `(group_id, members)` in wire traces.
pub type ReplayIommuGroup = (u32, Vec<ReplayBdf>);

/// Complete deterministic differential replay trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayTrace {
    pub initial_generation: u64,
    pub direct_physical_msi: bool,
    pub host_cpus: Vec<(u32, u32)>,
    pub pools: Vec<(u32, WireRange)>,
    pub groups: Vec<ReplayIommuGroup>,
    pub steps: Vec<ReplayStep>,
}

/// Canonical CPU park slot record in `SKS1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotCpuSlot {
    pub linux_cpu: u32,
    pub generation: u64,
    pub apic_id: u32,
    pub state: u32,
    pub entry_phys: u64,
    pub stack_top_phys: u64,
    pub cr3_phys: u64,
    pub hob_phys: u64,
    pub acknowledged_gen: u64,
    pub reserved: u64,
}

/// Canonical post-step observable snapshot compared between Rust and C.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplaySnapshot {
    /// Exact negative Linux errno (`0` on success) returned by this step (P1-1!).
    pub ret_errno: i32,
    pub generation: u64,
    pub state: u32,
    pub last_error: i32,
    pub orphaned: bool,
    pub dma_active: bool,
    pub cpus: Vec<SnapshotCpuSlot>,
    pub leased_ram: Vec<WireRange>,
    pub dma_allowlist: Vec<WireRange>,
    pub active_dma: Vec<WireRange>,
    pub leased_pci: Vec<((u16, u8, u8), u32)>,
    pub staged: Option<(u64, WireManifest)>,
}

/// Encodes a `ReplayTrace` into the exact `SKR3` little-endian binary wire format.
pub fn encode_trace_skr3(trace: &ReplayTrace) -> Vec<u8> {
    let mut b: Vec<u8> = Vec::<u8>::new();
    b.extend_from_slice(b"SKR3");
    b.extend_from_slice(&trace.initial_generation.to_le_bytes());
    b.push(u8::from(trace.direct_physical_msi));

    b.extend_from_slice(&(trace.host_cpus.len() as u32).to_le_bytes());
    for &(lcpu, apic) in &trace.host_cpus {
        b.extend_from_slice(&lcpu.to_le_bytes());
        b.extend_from_slice(&apic.to_le_bytes());
    }

    b.extend_from_slice(&(trace.pools.len() as u32).to_le_bytes());
    for &(pid, r) in &trace.pools {
        b.extend_from_slice(&pid.to_le_bytes());
        b.extend_from_slice(&r.base.to_le_bytes());
        b.extend_from_slice(&r.len.to_le_bytes());
        b.extend_from_slice(&r.kind.to_le_bytes());
    }

    b.extend_from_slice(&(trace.groups.len() as u32).to_le_bytes());
    for (gid, members) in &trace.groups {
        b.extend_from_slice(&gid.to_le_bytes());
        b.extend_from_slice(&(members.len() as u32).to_le_bytes());
        for &(seg, bus, devfn) in members {
            b.extend_from_slice(&seg.to_le_bytes());
            b.push(bus);
            b.push(devfn);
        }
    }

    b.extend_from_slice(&(trace.steps.len() as u32).to_le_bytes());
    for step in &trace.steps {
        match &step.op {
            ReplayOp::State => b.push(0),
            ReplayOp::AddCpu(c) => {
                b.push(1);
                b.extend_from_slice(&c.generation.to_le_bytes());
                b.extend_from_slice(&c.cpu.to_le_bytes());
                b.extend_from_slice(&c.apic.to_le_bytes());
            }
            ReplayOp::AddRam(r) => {
                b.push(2);
                b.extend_from_slice(&r.generation.to_le_bytes());
                b.extend_from_slice(&r.off.to_le_bytes());
                b.extend_from_slice(&r.len.to_le_bytes());
                b.extend_from_slice(&r.pool.to_le_bytes());
                b.extend_from_slice(&r.kind.to_le_bytes());
            }
            ReplayOp::AddPci(p) => {
                b.push(3);
                b.extend_from_slice(&p.generation.to_le_bytes());
                b.extend_from_slice(&p.seg.to_le_bytes());
                b.push(p.bus);
                b.push(p.devfn);
                b.extend_from_slice(&p.group.to_le_bytes());
            }
            ReplayOp::Stage { image, manifest } => {
                b.push(4);
                b.extend_from_slice(&image.generation.to_le_bytes());
                b.extend_from_slice(&image.fd.to_le_bytes());
                b.extend_from_slice(&image.reserved.to_le_bytes());
                b.extend_from_slice(&manifest.bsp_linux_cpu.to_le_bytes());
                b.extend_from_slice(&manifest.bsp_apic_id.to_le_bytes());
                b.extend_from_slice(&manifest.entry_phys.to_le_bytes());
                b.extend_from_slice(&manifest.stack_top_phys.to_le_bytes());
                b.extend_from_slice(&manifest.cr3_phys.to_le_bytes());
                b.extend_from_slice(&manifest.hob_phys.to_le_bytes());
                b.extend_from_slice(&(manifest.ranges.len() as u32).to_le_bytes());
                for r in &manifest.ranges {
                    b.extend_from_slice(&r.base.to_le_bytes());
                    b.extend_from_slice(&r.len.to_le_bytes());
                    b.extend_from_slice(&r.kind.to_le_bytes());
                }
            }
            ReplayOp::Park(id) => {
                b.push(5);
                b.extend_from_slice(&id.generation.to_le_bytes());
            }
            ReplayOp::Start(c) => {
                b.push(6);
                b.extend_from_slice(&c.generation.to_le_bytes());
                b.extend_from_slice(&c.cpu.to_le_bytes());
                b.extend_from_slice(&c.apic.to_le_bytes());
            }
            ReplayOp::Stop(id) => {
                b.push(7);
                b.extend_from_slice(&id.generation.to_le_bytes());
            }
            ReplayOp::Release(id) => {
                b.push(8);
                b.extend_from_slice(&id.generation.to_le_bytes());
            }
            ReplayOp::FdClose => b.push(9),
        }

        b.extend_from_slice(&(step.faults.len() as u32).to_le_bytes());
        for f in &step.faults {
            b.push(f.effect);
            b.extend_from_slice(&f.status.to_le_bytes());
            b.extend_from_slice(&(f.timeout_apics.len() as u32).to_le_bytes());
            for &apic in &f.timeout_apics {
                b.extend_from_slice(&apic.to_le_bytes());
            }
            b.push(u8::from(f.flr_failed));
            b.push(u8::from(f.dma_fenced));
            b.push(u8::from(f.has_explicit_return_mask));
            b.extend_from_slice(&(f.confirmed_returned_apics.len() as u32).to_le_bytes());
            for &apic in &f.confirmed_returned_apics {
                b.extend_from_slice(&apic.to_le_bytes());
            }
        }
    }
    b
}

/// Validates raw trace topology BEFORE converting into deduplicated maps (P1-5 / R6-01).
fn validate_raw_topology(trace: &ReplayTrace) -> Result<(), String> {
    if trace.host_cpus.len() > 256 {
        return Err(String::from("host_cpus exceeds SK_MAX_HOST_CPUS (256)"));
    }
    let mut seen_lcpus: BTreeSet<u32> = BTreeSet::<u32>::new();
    let mut seen_apics: BTreeSet<u32> = BTreeSet::<u32>::new();
    for &(lcpu, apic) in &trace.host_cpus {
        if !seen_lcpus.insert(lcpu) || !seen_apics.insert(apic) {
            return Err(format!("duplicate host CPU entry ({lcpu}, {apic})"));
        }
    }
    let mut seen_pools: BTreeSet<u32> = BTreeSet::<u32>::new();
    for &(pid, _) in &trace.pools {
        if !seen_pools.insert(pid) {
            return Err(format!("duplicate pool_id {pid}"));
        }
    }
    let mut seen_groups: BTreeSet<u32> = BTreeSet::<u32>::new();
    for (gid, members) in &trace.groups {
        if !seen_groups.insert(*gid) {
            return Err(format!("duplicate group_id {gid}"));
        }
        if members.len() > 16 {
            return Err(format!(
                "IOMMU group {gid} raw member count ({}) exceeds SK_MAX_GROUP_MEMBERS (16)",
                members.len()
            ));
        }
        let mut seen_bdfs: BTreeSet<ReplayBdf> = BTreeSet::<ReplayBdf>::new();
        for &bdf in members {
            if !seen_bdfs.insert(bdf) {
                return Err(format!("duplicate BDF {bdf:?} in IOMMU group {gid}"));
            }
        }
    }
    // R8-P2-07 / R9-P2-09: Enforce exact shared fault vocabulary AND C `replay.c` stream-parse limits!
    for (idx, step) in trace.steps.iter().enumerate() {
        if let ReplayOp::Stage { manifest, .. } = &step.op
            && manifest.ranges.len() > 32
        {
            return Err(format!(
                "step {idx}: staged manifest range count ({}) exceeds SK_MAX_STAGED_RANGES (32)",
                manifest.ranges.len()
            ));
        }
        if step.faults.len() > 4 {
            return Err(format!(
                "step {idx}: fault count ({}) exceeds replay stream limit (4)",
                step.faults.len()
            ));
        }
        for f in &step.faults {
            if !matches!(f.effect, 3 | 5 | 7 | 8) {
                return Err(format!(
                    "step {idx}: unsupported replay fault effect code {} (allowed: 3, 5, 7, 8)",
                    f.effect
                ));
            }
            if f.timeout_apics.len() > 64 || f.confirmed_returned_apics.len() > 64 {
                return Err(format!(
                    "step {idx}: fault APIC list length exceeds SK_MAX_CPUS (64)"
                ));
            }
        }
    }
    Ok(())
}

/// Selects the matching `FaultPoint` for the active effect op using the exact same
/// first-matching-effect semantics as `kernel/tests/replay.c` (P1-2 / R6-01).
fn select_fault_for_op(op: &ReplayOp, faults: &[ReplayFault]) -> Option<FaultPoint> {
    let target_effect: u8 = match op {
        ReplayOp::AddPci(_) => 3,
        ReplayOp::Park(_) => 5,
        ReplayOp::Stop(_) | ReplayOp::FdClose => 7,
        ReplayOp::Release(_) => 8,
        _ => return None,
    };
    let f: &ReplayFault = faults
        .iter()
        .find(|f: &&ReplayFault| f.effect == target_effect)?;
    match target_effect {
        3 if f.status != 0 => Some(FaultPoint::FailPciAttachErrno { errno: f.status }),
        5 if f.status != 0 || !f.timeout_apics.is_empty() => Some(FaultPoint::ParkFault {
            status: f.status,
            apic_ids: f.timeout_apics.iter().copied().collect(),
        }),
        7 => Some(FaultPoint::CombinedStop {
            dma_fenced: f.dma_fenced,
            has_explicit_return_mask: f.has_explicit_return_mask,
            confirmed_returned_apics: f.confirmed_returned_apics.iter().copied().collect(),
            timeout_apics: f.timeout_apics.iter().copied().collect(),
            flr_failed: f.flr_failed,
            status: f.status,
        }),
        8 if f.status != 0 => Some(FaultPoint::FailRelease { errno: f.status }),
        _ => None,
    }
}

/// Executes `trace` against the pure-Rust `SimulatedKernelSession`.
pub fn run_rust_replay(trace: &ReplayTrace) -> Result<Vec<ReplaySnapshot>, String> {
    validate_raw_topology(trace)?;
    let mut groups: BTreeMap<u32, BTreeSet<(u16, u8, u8)>> =
        BTreeMap::<u32, BTreeSet<(u16, u8, u8)>>::new();
    for (gid, members) in &trace.groups {
        groups.insert(*gid, members.iter().copied().collect());
    }
    let mut pools: BTreeMap<u32, PhysicalRange> = BTreeMap::<u32, PhysicalRange>::new();
    for &(pid, r) in &trace.pools {
        pools.insert(pid, r.to_phys()?);
    }
    let host_cpus: BTreeMap<u32, u32> = trace.host_cpus.iter().copied().collect();

    let mut sess: SimulatedKernelSession = SimulatedKernelSession::try_new(groups, pools)
        .map_err(|e| e.to_string())?
        .with_direct_physical_msi(trace.direct_physical_msi)
        .with_host_cpus(host_cpus)
        .try_with_initial_generation(trace.initial_generation)
        .map_err(|e| e.to_string())?;

    let mut snaps: Vec<ReplaySnapshot> = Vec::<ReplaySnapshot>::with_capacity(trace.steps.len());

    for step in &trace.steps {
        let fault_point: Option<FaultPoint> = select_fault_for_op(&step.op, &step.faults);
        sess.inject_fault(fault_point);
        // R8-P1-07: Match C first-matching-effect precedence for FdClose RELEASE faults:
        // select the FIRST fault with `effect == 8`, THEN interpret its `status`!
        let fd_release_fault: Option<i32> = if matches!(step.op, ReplayOp::FdClose) {
            step.faults
                .iter()
                .find(|f: &&ReplayFault| f.effect == 8)
                .and_then(|f: &ReplayFault| if f.status != 0 { Some(f.status) } else { None })
        } else {
            None
        };
        sess.inject_release_fault(fd_release_fault);

        let ret_errno: i32 = match &step.op {
            ReplayOp::State => {
                let _ = sess.state_snapshot();
                0
            }
            ReplayOp::AddCpu(c) => sess.add_cpu(*c).err().map_or(0, |e| e.to_linux_errno()),
            ReplayOp::AddRam(r) => sess.add_ram(*r).err().map_or(0, |e| e.to_linux_errno()),
            ReplayOp::AddPci(p) => sess.add_pci(*p).err().map_or(0, |e| e.to_linux_errno()),
            ReplayOp::Stage { image, manifest } => {
                // R6-01 / R7-P1-08: Match C `validate_stage` exact precedence:
                // 1. generation (-116), 2. reserved/fd (-22), 3. Configuring state (-16), 4. ranges (-22)!
                let cur: SkState = sess.state_snapshot();
                if image.generation != cur.generation {
                    -116
                } else if image.reserved != 0 || image.fd < 0 {
                    -22
                } else if cur.state != (SessionState::Configuring as u32) {
                    -16
                } else {
                    let ranges_res: Result<Vec<PhysicalRange>, String> = manifest
                        .ranges
                        .iter()
                        .map(|r: &WireRange| r.to_phys())
                        .collect();
                    match ranges_res {
                        Ok(staged_ranges) => sess
                            .stage_image(
                                *image,
                                StagedDispatchImage {
                                    bsp_linux_cpu: manifest.bsp_linux_cpu,
                                    bsp_apic_id: manifest.bsp_apic_id,
                                    entry_phys: manifest.entry_phys,
                                    stack_top_phys: manifest.stack_top_phys,
                                    cr3_phys: manifest.cr3_phys,
                                    hob_phys: manifest.hob_phys,
                                    staged_ranges,
                                },
                            )
                            .err()
                            .map_or(0, |e| e.to_linux_errno()),
                        Err(_) => -22,
                    }
                }
            }
            ReplayOp::Park(id) => sess.park(*id).err().map_or(0, |e| e.to_linux_errno()),
            ReplayOp::Start(c) => sess.start(*c).err().map_or(0, |e| e.to_linux_errno()),
            ReplayOp::Stop(id) => sess.stop(*id).err().map_or(0, |e| e.to_linux_errno()),
            ReplayOp::Release(id) => sess.release(*id).err().map_or(0, |e| e.to_linux_errno()),
            ReplayOp::FdClose => {
                sess.on_fd_close();
                0
            }
        };
        sess.inject_fault(None);
        sess.inject_release_fault(None);
        snaps.push(snapshot_from_rust(&sess, ret_errno));
    }
    Ok(snaps)
}

fn snapshot_from_rust(sess: &SimulatedKernelSession, ret_errno: i32) -> ReplaySnapshot {
    let st: SkState = sess.state_snapshot();
    let cpus: Vec<SnapshotCpuSlot> = sess
        .leased_cpus_iter()
        .map(|(apic, lcpu, slot)| SnapshotCpuSlot {
            linux_cpu: lcpu,
            generation: slot.generation,
            apic_id: apic,
            state: slot.load_state() as u32,
            entry_phys: slot.entry_phys,
            stack_top_phys: slot.stack_top_phys,
            cr3_phys: slot.cr3_phys,
            hob_phys: slot.hob_phys,
            acknowledged_gen: slot.acknowledged_gen.load(Ordering::Acquire),
            reserved: slot.reserved,
        })
        .collect();

    let mut leased_ram: Vec<WireRange> = sess
        .leased_ram()
        .iter()
        .copied()
        .map(WireRange::from_phys)
        .collect();
    leased_ram.sort();

    let mut dma_allowlist: Vec<WireRange> = sess
        .dma_allowlist()
        .iter()
        .copied()
        .map(WireRange::from_phys)
        .collect();
    dma_allowlist.sort();

    let mut active_dma: Vec<WireRange> = sess
        .active_dma_mappings()
        .iter()
        .copied()
        .map(WireRange::from_phys)
        .collect();
    active_dma.sort();

    let leased_pci: Vec<((u16, u8, u8), u32)> = sess
        .leased_pci()
        .iter()
        .map(|(&bdf, &gid)| (bdf, gid))
        .collect();

    let staged: Option<(u64, WireManifest)> = sess.staged_image().map(|(g, m)| {
        (
            g,
            WireManifest {
                bsp_linux_cpu: m.bsp_linux_cpu,
                bsp_apic_id: m.bsp_apic_id,
                entry_phys: m.entry_phys,
                stack_top_phys: m.stack_top_phys,
                cr3_phys: m.cr3_phys,
                hob_phys: m.hob_phys,
                ranges: m
                    .staged_ranges
                    .iter()
                    .copied()
                    .map(WireRange::from_phys)
                    .collect(),
            },
        )
    });

    ReplaySnapshot {
        ret_errno,
        generation: st.generation,
        state: st.state,
        last_error: st.error,
        orphaned: sess.is_orphaned(),
        dma_active: sess.is_dma_active(),
        cpus,
        leased_ram,
        dma_allowlist,
        active_dma,
        leased_pci,
        staged,
    }
}

/// Runs `trace` through the compiled C `replay` subprocess and decodes all `SKS1` snapshots.
///
/// Writes stdin on a scoped thread while concurrently draining stdout/stderr so large traces
/// cannot deadlock on full OS pipe buffers, and always reaps the child process (P1-4).
pub fn run_c_replay(trace: &ReplayTrace, c_bin: &Path) -> Result<Vec<ReplaySnapshot>, String> {
    let encoded: Vec<u8> = encode_trace_skr3(trace);
    let mut child: Child = Command::new(c_bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn C replay binary: {e}"))?;

    let stdin_opt: Option<std::process::ChildStdin> = child.stdin.take();
    let (write_res, wait_res): (Result<(), String>, Result<Output, String>) =
        std::thread::scope(|scope: &std::thread::Scope<'_, '_>| {
            let writer = scope.spawn(move || -> Result<(), String> {
                if let Some(mut stdin) = stdin_opt {
                    stdin
                        .write_all(&encoded)
                        .map_err(|e| format!("failed to write SKR2 trace: {e}"))?;
                }
                Ok(())
            });
            let out: Result<Output, String> = child
                .wait_with_output()
                .map_err(|e| format!("C replay wait failed: {e}"));
            let w: Result<(), String> = writer
                .join()
                .unwrap_or_else(|_| Err(String::from("SKR2 stdin writer thread panicked")));
            (w, out)
        });

    let output: Output = wait_res?;
    write_res?;
    if !output.status.success() {
        return Err(format!(
            "C replay exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    decode_snapshots_sks1(&output.stdout)
}

/// Decodes an `SKS1` snapshot stream emitted by `kernel/tests/replay.c`.
pub fn decode_snapshots_sks1(bytes: &[u8]) -> Result<Vec<ReplaySnapshot>, String> {
    let mut pos: usize = 0;
    let take = |pos: &mut usize, n: usize| -> Result<&[u8], String> {
        let slice: &[u8] = bytes
            .get(*pos..*pos + n)
            .ok_or_else(|| String::from("unexpected EOF in SKS1 stream"))?;
        *pos += n;
        Ok(slice)
    };
    let rd_u8 = |p: &mut usize| -> Result<u8, String> { Ok(take(p, 1)?[0]) };
    let rd_u16 = |p: &mut usize| -> Result<u16, String> {
        let s: &[u8] = take(p, 2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    };
    let rd_u32 = |p: &mut usize| -> Result<u32, String> {
        let s: &[u8] = take(p, 4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    };
    let rd_i32 = |p: &mut usize| -> Result<i32, String> { Ok(rd_u32(p)? as i32) };
    let rd_u64 = |p: &mut usize| -> Result<u64, String> {
        let s: &[u8] = take(p, 8)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    };
    let rd_range = |p: &mut usize| -> Result<WireRange, String> {
        let base: u64 = rd_u64(p)?;
        let len: u64 = rd_u64(p)?;
        let kind: u32 = rd_u32(p)?;
        Ok(WireRange { kind, base, len })
    };

    if take(&mut pos, 4)? != b"SKS1" {
        return Err(String::from("bad SKS1 magic"));
    }
    let count: usize = rd_u32(&mut pos)? as usize;
    let mut out: Vec<ReplaySnapshot> = Vec::<ReplaySnapshot>::with_capacity(count);
    for _ in 0..count {
        let ret_errno: i32 = rd_i32(&mut pos)?;
        let generation: u64 = rd_u64(&mut pos)?;
        let state: u32 = rd_u32(&mut pos)?;
        let last_error: i32 = rd_i32(&mut pos)?;
        let orphaned_b: u8 = rd_u8(&mut pos)?;
        let dma_active_b: u8 = rd_u8(&mut pos)?;
        if orphaned_b > 1 || dma_active_b > 1 {
            return Err(String::from("noncanonical boolean in SKS1 snapshot"));
        }
        let orphaned: bool = orphaned_b != 0;
        let dma_active: bool = dma_active_b != 0;

        let cpu_n: usize = rd_u32(&mut pos)? as usize;
        let mut cpus: Vec<SnapshotCpuSlot> = Vec::<SnapshotCpuSlot>::with_capacity(cpu_n);
        for _ in 0..cpu_n {
            cpus.push(SnapshotCpuSlot {
                linux_cpu: rd_u32(&mut pos)?,
                generation: rd_u64(&mut pos)?,
                apic_id: rd_u32(&mut pos)?,
                state: rd_u32(&mut pos)?,
                entry_phys: rd_u64(&mut pos)?,
                stack_top_phys: rd_u64(&mut pos)?,
                cr3_phys: rd_u64(&mut pos)?,
                hob_phys: rd_u64(&mut pos)?,
                acknowledged_gen: rd_u64(&mut pos)?,
                reserved: rd_u64(&mut pos)?,
            });
        }

        let ram_n: usize = rd_u32(&mut pos)? as usize;
        let mut leased_ram: Vec<WireRange> = Vec::<WireRange>::with_capacity(ram_n);
        for _ in 0..ram_n {
            leased_ram.push(rd_range(&mut pos)?);
        }

        let allow_n: usize = rd_u32(&mut pos)? as usize;
        let mut dma_allowlist: Vec<WireRange> = Vec::<WireRange>::with_capacity(allow_n);
        for _ in 0..allow_n {
            dma_allowlist.push(rd_range(&mut pos)?);
        }

        let active_n: usize = rd_u32(&mut pos)? as usize;
        let mut active_dma: Vec<WireRange> = Vec::<WireRange>::with_capacity(active_n);
        for _ in 0..active_n {
            active_dma.push(rd_range(&mut pos)?);
        }

        let pci_n: usize = rd_u32(&mut pos)? as usize;
        let mut leased_pci: Vec<((u16, u8, u8), u32)> =
            Vec::<((u16, u8, u8), u32)>::with_capacity(pci_n);
        for _ in 0..pci_n {
            let seg: u16 = rd_u16(&mut pos)?;
            let bus: u8 = rd_u8(&mut pos)?;
            let devfn: u8 = rd_u8(&mut pos)?;
            let gid: u32 = rd_u32(&mut pos)?;
            leased_pci.push(((seg, bus, devfn), gid));
        }

        let staged_n: u32 = rd_u32(&mut pos)?;
        if staged_n > 1 {
            return Err(format!("invalid staged_n={staged_n} (must be 0 or 1)"));
        }
        let staged: Option<(u64, WireManifest)> = if staged_n == 1 {
            let sg: u64 = rd_u64(&mut pos)?;
            let bsp_linux_cpu: u32 = rd_u32(&mut pos)?;
            let bsp_apic_id: u32 = rd_u32(&mut pos)?;
            let entry_phys: u64 = rd_u64(&mut pos)?;
            let stack_top_phys: u64 = rd_u64(&mut pos)?;
            let cr3_phys: u64 = rd_u64(&mut pos)?;
            let hob_phys: u64 = rd_u64(&mut pos)?;
            let rn: usize = rd_u32(&mut pos)? as usize;
            let mut ranges: Vec<WireRange> = Vec::<WireRange>::with_capacity(rn);
            for _ in 0..rn {
                ranges.push(rd_range(&mut pos)?);
            }
            Some((
                sg,
                WireManifest {
                    bsp_linux_cpu,
                    bsp_apic_id,
                    entry_phys,
                    stack_top_phys,
                    cr3_phys,
                    hob_phys,
                    ranges,
                },
            ))
        } else {
            None
        };

        out.push(ReplaySnapshot {
            ret_errno,
            generation,
            state,
            last_error,
            orphaned,
            dma_active,
            cpus,
            leased_ram,
            dma_allowlist,
            active_dma,
            leased_pci,
            staged,
        });
    }
    if pos != bytes.len() {
        return Err(format!(
            "trailing bytes in SKS1 stream: {} remaining",
            bytes.len() - pos
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use sidekernel_native_uapi::{
        SK_RAM_FLAG_ALLOW_DMA, SK_RAM_KIND_ACPI_RECLAIM, SK_RAM_KIND_LOW_CONVENTIONAL,
        SK_RAM_KIND_USABLE,
    };

    use super::*;

    fn compile_c_replay_binary() -> PathBuf {
        let workspace_root: PathBuf = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..");
        let out_bin: PathBuf = workspace_root.join("target").join("sidekernel_c_replay");
        let status = Command::new("gcc")
            .args([
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-O1",
                "-g",
                "-fsanitize=address,undefined",
                "-fno-sanitize-recover=all",
                "-fno-omit-frame-pointer",
            ])
            .arg(format!(
                "-I{}",
                workspace_root.join("kernel/include/uapi").display()
            ))
            .arg(workspace_root.join("kernel/sidekernel_state.c"))
            .arg(workspace_root.join("kernel/tests/replay.c"))
            .arg("-o")
            .arg(&out_bin)
            .status()
            .expect("gcc invocation");
        assert!(status.success(), "C replay binary compilation failed");
        out_bin
    }

    fn base_trace(steps: Vec<ReplayStep>) -> ReplayTrace {
        ReplayTrace {
            initial_generation: 1,
            direct_physical_msi: true,
            host_cpus: vec![(10, 10), (11, 11), (12, 34)],
            pools: vec![
                (
                    0,
                    WireRange {
                        kind: SK_RAM_KIND_USABLE,
                        base: 0x4000_0000,
                        len: 0x2000_0000,
                    },
                ),
                (
                    1,
                    WireRange {
                        kind: SK_RAM_KIND_LOW_CONVENTIONAL,
                        base: 0x0001_0000,
                        len: 0x0004_0000,
                    },
                ),
                (
                    2,
                    WireRange {
                        kind: SK_RAM_KIND_ACPI_RECLAIM,
                        base: 0x7F00_0000,
                        len: 0x0010_0000,
                    },
                ),
            ],
            groups: vec![(18, vec![(0, 3, 0), (0, 3, 1)]), (19, vec![(0, 8, 0)])],
            steps,
        }
    }

    fn valid_manifest() -> WireManifest {
        WireManifest {
            bsp_linux_cpu: 10,
            bsp_apic_id: 10,
            entry_phys: 0x4010_0000,
            stack_top_phys: 0x4021_0000,
            cr3_phys: 0x4005_0000,
            hob_phys: 0x4400_0000,
            ranges: vec![
                WireRange {
                    kind: SK_RAM_KIND_USABLE,
                    base: 0x4005_0000,
                    len: 0x0020_0000,
                },
                WireRange {
                    kind: SK_RAM_KIND_USABLE,
                    base: 0x4400_0000,
                    len: 0x0004_0000,
                },
            ],
        }
    }

    fn assert_rust_c_parity(c_bin: &Path, trace: &ReplayTrace, label: &str) {
        let rust_snaps: Vec<ReplaySnapshot> = run_rust_replay(trace).expect("rust replay");
        let c_snaps: Vec<ReplaySnapshot> = run_c_replay(trace, c_bin).expect("c replay");
        assert_eq!(
            rust_snaps.len(),
            c_snaps.len(),
            "[{label}] snapshot count mismatch"
        );
        for (idx, (rs, cs)) in rust_snaps.iter().zip(c_snaps.iter()).enumerate() {
            assert_eq!(
                rs, cs,
                "[{label}] Rust vs C snapshot divergence at step {idx} ({:?})",
                trace.steps[idx].op
            );
        }
    }

    #[test]
    fn differential_rust_c_parity_across_scenarios_and_deterministic_prng_corpus() {
        let c_bin: PathBuf = compile_c_replay_binary();

        // 1. Full happy path + negative probes + partial DMA + FD close while Running + Stop + Release.
        let s1: ReplayTrace = base_trace(vec![
            ReplayStep {
                op: ReplayOp::AddCpu(SkCpu {
                    generation: 1,
                    cpu: 10,
                    apic: 99, // Wrong host APIC pair -> both MUST reject!
                }),
                faults: Vec::<ReplayFault>::new(),
            },
            ReplayStep {
                op: ReplayOp::AddCpu(SkCpu {
                    generation: 1,
                    cpu: 10,
                    apic: 10,
                }),
                faults: Vec::<ReplayFault>::new(),
            },
            ReplayStep {
                op: ReplayOp::AddCpu(SkCpu {
                    generation: 1,
                    cpu: 11,
                    apic: 11,
                }),
                faults: Vec::<ReplayFault>::new(),
            },
            ReplayStep {
                op: ReplayOp::AddRam(SkRam {
                    generation: 1,
                    off: 0,
                    len: 0x0400_0000,
                    pool: 0,
                    kind: SK_RAM_KIND_USABLE | SK_RAM_FLAG_ALLOW_DMA,
                }),
                faults: Vec::<ReplayFault>::new(),
            },
            ReplayStep {
                op: ReplayOp::AddRam(SkRam {
                    generation: 1,
                    off: 0x0400_0000,
                    len: 0x0400_0000,
                    pool: 0,
                    kind: SK_RAM_KIND_USABLE,
                }),
                faults: Vec::<ReplayFault>::new(),
            },
            ReplayStep {
                op: ReplayOp::AddRam(SkRam {
                    generation: 1,
                    off: 0,
                    len: 0x0002_0000,
                    pool: 1,
                    kind: SK_RAM_KIND_LOW_CONVENTIONAL,
                }),
                faults: Vec::<ReplayFault>::new(),
            },
            ReplayStep {
                op: ReplayOp::AddRam(SkRam {
                    generation: 1,
                    off: 0,
                    len: 0x0010_0000,
                    pool: 2,
                    kind: SK_RAM_KIND_ACPI_RECLAIM,
                }),
                faults: Vec::<ReplayFault>::new(),
            },
            ReplayStep {
                op: ReplayOp::AddPci(SkPci {
                    generation: 1,
                    seg: 0,
                    bus: 3,
                    devfn: 0,
                    group: 18,
                }),
                faults: Vec::<ReplayFault>::new(),
            },
            ReplayStep {
                op: ReplayOp::Stage {
                    image: SkImage {
                        generation: 1,
                        fd: 5,
                        reserved: 0,
                    },
                    manifest: valid_manifest(),
                },
                faults: Vec::<ReplayFault>::new(),
            },
            // Incomplete group 18 -> both MUST reject PARK!
            ReplayStep {
                op: ReplayOp::Park(SkId { generation: 1 }),
                faults: Vec::<ReplayFault>::new(),
            },
            ReplayStep {
                op: ReplayOp::AddPci(SkPci {
                    generation: 1,
                    seg: 0,
                    bus: 3,
                    devfn: 1,
                    group: 18,
                }),
                faults: Vec::<ReplayFault>::new(),
            },
            ReplayStep {
                op: ReplayOp::Park(SkId { generation: 1 }),
                faults: Vec::<ReplayFault>::new(),
            },
            ReplayStep {
                op: ReplayOp::Start(SkCpu {
                    generation: 1,
                    cpu: 10,
                    apic: 10,
                }),
                faults: Vec::<ReplayFault>::new(),
            },
            // FD close while Running -> both set orphaned=true and keep Running!
            ReplayStep {
                op: ReplayOp::FdClose,
                faults: Vec::<ReplayFault>::new(),
            },
            ReplayStep {
                op: ReplayOp::Stop(SkId { generation: 1 }),
                faults: Vec::<ReplayFault>::new(),
            },
            ReplayStep {
                op: ReplayOp::Release(SkId { generation: 1 }),
                faults: Vec::<ReplayFault>::new(),
            },
            // Repeated release with generation 2 -> both reject!
            ReplayStep {
                op: ReplayOp::Release(SkId { generation: 2 }),
                faults: Vec::<ReplayFault>::new(),
            },
        ]);
        assert_rust_c_parity(&c_bin, &s1, "full-lifecycle");

        // 2. Stop timeout + FLR failure + unfenced STOP + fenced generic -EIO + explicit return mask + PARK/PCI/RELEASE faults!
        let mut s2: ReplayTrace = s1.clone();
        s2.steps.truncate(15);
        s2.steps[14].faults.push(ReplayFault {
            effect: 7,
            status: -110,
            timeout_apics: vec![10],
            flr_failed: false,
            dma_fenced: true,
            has_explicit_return_mask: false,
            confirmed_returned_apics: Vec::<u32>::new(),
        });
        assert_rust_c_parity(&c_bin, &s2, "stop-timeout-quarantine");

        let mut s3: ReplayTrace = s1.clone();
        s3.steps.truncate(15);
        s3.steps[14].faults.push(ReplayFault {
            effect: 7,
            status: -5,
            timeout_apics: Vec::<u32>::new(),
            flr_failed: true,
            dma_fenced: true,
            has_explicit_return_mask: false,
            confirmed_returned_apics: Vec::<u32>::new(),
        });
        assert_rust_c_parity(&c_bin, &s3, "flr-fail-quarantine");

        // P0-1 / P1-2: Unfenced STOP with FLR failure MUST preserve active_dma in BOTH Rust and C!
        let mut s3b: ReplayTrace = s1.clone();
        s3b.steps.truncate(15);
        s3b.steps[14].faults.push(ReplayFault {
            effect: 7,
            status: -5,
            timeout_apics: vec![10],
            flr_failed: true,
            dma_fenced: false,
            has_explicit_return_mask: false,
            confirmed_returned_apics: Vec::<u32>::new(),
        });
        assert_rust_c_parity(&c_bin, &s3b, "unfenced-stop-preserves-dma");
        let unfenced_last: ReplaySnapshot = run_rust_replay(&s3b).expect("rust").pop().unwrap();
        assert!(unfenced_last.dma_active);
        assert!(!unfenced_last.active_dma.is_empty());
        assert_eq!(unfenced_last.state, 4); // Quarantined
        assert_eq!(unfenced_last.ret_errno, -5);

        // R6-01: Fenced generic -EIO STOP without timeout mask or FLR failure MUST quarantine ALL CPUs in BOTH C & Rust!
        let mut s3_gen: ReplayTrace = s1.clone();
        s3_gen.steps.truncate(15);
        s3_gen.steps[14].faults.push(ReplayFault {
            effect: 7,
            status: -5,
            timeout_apics: Vec::<u32>::new(),
            flr_failed: false,
            dma_fenced: true,
            has_explicit_return_mask: false,
            confirmed_returned_apics: Vec::<u32>::new(),
        });
        assert_rust_c_parity(
            &c_bin,
            &s3_gen,
            "r6-01-fenced-generic-eio-quarantines-all-cpus",
        );
        let gen_last: ReplaySnapshot = run_rust_replay(&s3_gen).expect("rust").pop().unwrap();
        assert!(!gen_last.dma_active);
        assert!(gen_last.cpus.iter().all(|c| c.state == 6)); // All Quarantined!

        // R6-01: Explicit CPU return confirmation mask (CPU 10 confirmed, CPU 11 unconfirmed).
        let mut s3_exp: ReplayTrace = s1.clone();
        s3_exp.steps.truncate(15);
        s3_exp.steps[14].faults.push(ReplayFault {
            effect: 7,
            status: 0,
            timeout_apics: Vec::<u32>::new(),
            flr_failed: false,
            dma_fenced: true,
            has_explicit_return_mask: true,
            confirmed_returned_apics: vec![10],
        });
        assert_rust_c_parity(&c_bin, &s3_exp, "r6-01-explicit-return-mask");
        let exp_last: ReplaySnapshot = run_rust_replay(&s3_exp).expect("rust").pop().unwrap();
        assert_eq!(exp_last.cpus[0].state, 5); // ParkedReturn
        assert_eq!(exp_last.cpus[1].state, 6); // Quarantined
        assert_eq!(exp_last.state, 4);

        // R6-01: Custom PCI attach errno (-19 / -ENODEV), status-only PARK (-12 / -ENOMEM), RELEASE (-5 / -EIO).
        let mut s_pci_err: ReplayTrace = s1.clone();
        s_pci_err.steps.truncate(8);
        s_pci_err.steps[7].faults.push(ReplayFault {
            effect: 3,
            status: -19,
            timeout_apics: Vec::<u32>::new(),
            flr_failed: false,
            dma_fenced: true,
            has_explicit_return_mask: false,
            confirmed_returned_apics: Vec::<u32>::new(),
        });
        assert_rust_c_parity(&c_bin, &s_pci_err, "r6-01-pci-attach-enodev");

        let mut s_park_err: ReplayTrace = s1.clone();
        s_park_err.steps.truncate(12);
        s_park_err.steps[11].faults.push(ReplayFault {
            effect: 5,
            status: -12,
            timeout_apics: Vec::<u32>::new(),
            flr_failed: false,
            dma_fenced: true,
            has_explicit_return_mask: false,
            confirmed_returned_apics: Vec::<u32>::new(),
        });
        assert_rust_c_parity(&c_bin, &s_park_err, "r6-01-park-status-enomem");

        let mut s_rel_err: ReplayTrace = s1.clone();
        s_rel_err.steps.truncate(16);
        s_rel_err.steps[15].faults.push(ReplayFault {
            effect: 8,
            status: -5,
            timeout_apics: Vec::<u32>::new(),
            flr_failed: false,
            dma_fenced: true,
            has_explicit_return_mask: false,
            confirmed_returned_apics: Vec::<u32>::new(),
        });
        assert_rust_c_parity(&c_bin, &s_rel_err, "r6-01-release-eio");

        // P1-2: Multi-CPU timeout + FLR combined failure with fenced DMA.
        let mut s3c: ReplayTrace = s1.clone();
        s3c.steps.truncate(15);
        s3c.steps[14].faults.push(ReplayFault {
            effect: 7,
            status: -110,
            timeout_apics: vec![10, 11],
            flr_failed: true,
            dma_fenced: true,
            has_explicit_return_mask: false,
            confirmed_returned_apics: Vec::<u32>::new(),
        });
        assert_rust_c_parity(&c_bin, &s3c, "multi-cpu-stop-timeout-and-flr");

        // P1-4 / R8-P2-06: Large trace (> 128 KiB wire stream) exceeding OS pipe capacity -> zero deadlock!
        let mut big_steps: Vec<ReplayStep> = s1.steps[1..12].to_vec();
        for _ in 0..27_000 {
            big_steps.push(ReplayStep {
                op: ReplayOp::State,
                faults: Vec::<ReplayFault>::new(),
            });
        }
        let big_trace: ReplayTrace = base_trace(big_steps);
        assert!(encode_trace_skr3(&big_trace).len() > 128 * 1024);
        assert_rust_c_parity(&c_bin, &big_trace, "p1-4-large-pipe-trace");

        // R8-P1-07: Compound FdClose RELEASE faults [RELEASE(status=0), RELEASE(status=-5)]
        // MUST use first-matching-effect semantics -> Released, generation 2 in BOTH C and Rust!
        let mut s_fd_compound: ReplayTrace = s1.clone();
        s_fd_compound.steps.truncate(4); // Still in Configuring (generation 1).
        s_fd_compound.steps.push(ReplayStep {
            op: ReplayOp::FdClose,
            faults: vec![
                ReplayFault {
                    effect: 8,
                    status: 0,
                    timeout_apics: Vec::<u32>::new(),
                    flr_failed: false,
                    dma_fenced: true,
                    has_explicit_return_mask: false,
                    confirmed_returned_apics: Vec::<u32>::new(),
                },
                ReplayFault {
                    effect: 8,
                    status: -5,
                    timeout_apics: Vec::<u32>::new(),
                    flr_failed: false,
                    dma_fenced: true,
                    has_explicit_return_mask: false,
                    confirmed_returned_apics: Vec::<u32>::new(),
                },
            ],
        });
        assert_rust_c_parity(
            &c_bin,
            &s_fd_compound,
            "r8-p1-07-fdclose-first-match-release",
        );
        let compound_snaps: Vec<ReplaySnapshot> =
            run_rust_replay(&s_fd_compound).expect("compound");
        let last_compound: &ReplaySnapshot = compound_snaps.last().expect("last");
        assert_eq!(last_compound.state, SessionState::Released as u32);
        assert_eq!(last_compound.generation, 2);

        // R8-P2-07: Unsupported fault effect code (e.g. 6 = DISPATCH) rejected consistently by BOTH Rust & C!
        let mut bad_eff_trace: ReplayTrace = s1.clone();
        bad_eff_trace.steps.truncate(2);
        bad_eff_trace.steps[1].faults.push(ReplayFault {
            effect: 6,
            status: -5,
            timeout_apics: Vec::<u32>::new(),
            flr_failed: false,
            dma_fenced: true,
            has_explicit_return_mask: false,
            confirmed_returned_apics: Vec::<u32>::new(),
        });
        assert!(run_rust_replay(&bad_eff_trace).is_err());
        assert!(run_c_replay(&bad_eff_trace, &c_bin).is_err());

        let mut s4: ReplayTrace = s1.clone();
        s4.steps.truncate(12); // Up through Parked.
        s4.steps.push(ReplayStep {
            op: ReplayOp::FdClose,
            faults: Vec::<ReplayFault>::new(),
        });
        assert_rust_c_parity(&c_bin, &s4, "fd-close-from-parked");

        // 3. Deterministic prefix-guided PRNG corpus (P1-3!): construct valid prefixes reaching
        //    Configuring / Parked / Running / Stopped before randomized mutations & faults, and
        //    assert real effect coverage counters!
        let mut rng: u64 = 0x51DE_CE4E_CAFE_BABEu64;
        let mut next_u64 = || -> u64 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        let mut park_ok_hits: usize = 0;
        let mut park_timeout_hits: usize = 0;
        let mut start_ok_hits: usize = 0;
        let mut stop_ok_hits: usize = 0;
        let mut stop_flr_fail_hits: usize = 0;
        let mut release_ok_hits: usize = 0;

        for case in 0..200u32 {
            // Prefix depth: 0=empty, 1=configured, 2=parked, 3=running.
            let prefix_mode: u64 = case as u64 % 4;
            let mut steps: Vec<ReplayStep> = Vec::<ReplayStep>::new();
            if prefix_mode >= 1 {
                steps.extend_from_slice(&s1.steps[1..9]); // CPUs 10/11, RAMs, PCI 3:0, Stage
                steps.push(s1.steps[10].clone()); // PCI 3:1 (complete IOMMU group 18)
            }
            if prefix_mode >= 2 {
                steps.push(s1.steps[11].clone()); // PARK -> Parked
            }
            if prefix_mode >= 3 {
                steps.push(s1.steps[12].clone()); // START -> Running
            }

            let mut_n: usize = 4 + (next_u64() % 10) as usize;
            for _ in 0..mut_n {
                let r: u64 = next_u64();
                let generation: u64 = if (r & 15) == 0 { 2 } else { 1 };
                let op: ReplayOp = match (r >> 4) % 10 {
                    0 => ReplayOp::State,
                    1 => {
                        let (c, a): (u32, u32) = match (r >> 8) % 4 {
                            0 => (10, 10),
                            1 => (11, 11),
                            2 => (12, 34),
                            _ => (10, 11),
                        };
                        ReplayOp::AddCpu(SkCpu {
                            generation,
                            cpu: c,
                            apic: a,
                        })
                    }
                    2 => match (r >> 8) % 4 {
                        0 => ReplayOp::AddRam(SkRam {
                            generation,
                            off: 0x0800_0000,
                            len: 0x0100_0000,
                            pool: 0,
                            kind: SK_RAM_KIND_USABLE | SK_RAM_FLAG_ALLOW_DMA,
                        }),
                        1 => ReplayOp::AddRam(SkRam {
                            generation,
                            off: 0,
                            len: 0x0002_0000,
                            pool: 1,
                            kind: SK_RAM_KIND_LOW_CONVENTIONAL,
                        }),
                        2 => ReplayOp::AddRam(SkRam {
                            generation,
                            off: 0,
                            len: 0x0010_0000,
                            pool: 2,
                            kind: SK_RAM_KIND_ACPI_RECLAIM,
                        }),
                        _ => ReplayOp::AddRam(SkRam {
                            generation,
                            off: 0x100,
                            len: 0x1000,
                            pool: 0,
                            kind: SK_RAM_KIND_USABLE,
                        }),
                    },
                    3 => {
                        let (bus, devfn, grp): (u8, u8, u32) = match (r >> 8) % 4 {
                            0 => (3, 0, 18),
                            1 => (3, 1, 18),
                            2 => (8, 0, 19),
                            _ => (3, 2, 18),
                        };
                        ReplayOp::AddPci(SkPci {
                            generation,
                            seg: 0,
                            bus,
                            devfn,
                            group: grp,
                        })
                    }
                    4 => ReplayOp::Stage {
                        image: SkImage {
                            generation,
                            fd: 4,
                            reserved: if (r & 0x1000) != 0 { 1 } else { 0 },
                        },
                        manifest: valid_manifest(),
                    },
                    5 => ReplayOp::Park(SkId { generation }),
                    6 => ReplayOp::Start(SkCpu {
                        generation,
                        cpu: 10,
                        apic: 10,
                    }),
                    7 => ReplayOp::Stop(SkId { generation }),
                    8 => ReplayOp::Release(SkId { generation }),
                    _ => ReplayOp::FdClose,
                };

                let mut faults: Vec<ReplayFault> = Vec::<ReplayFault>::new();
                if matches!(op, ReplayOp::Park(_)) && (r & 0x3000) == 0x1000 {
                    faults.push(ReplayFault {
                        effect: 5,
                        status: -110,
                        timeout_apics: vec![10],
                        flr_failed: false,
                        dma_fenced: true,
                        has_explicit_return_mask: false,
                        confirmed_returned_apics: Vec::<u32>::new(),
                    });
                } else if matches!(op, ReplayOp::Stop(_)) && (r & 0x3000) == 0x2000 {
                    faults.push(ReplayFault {
                        effect: 7,
                        status: -5,
                        timeout_apics: Vec::<u32>::new(),
                        flr_failed: true,
                        dma_fenced: (r & 0x4000) != 0,
                        has_explicit_return_mask: false,
                        confirmed_returned_apics: Vec::<u32>::new(),
                    });
                }
                steps.push(ReplayStep { op, faults });
            }

            let trace: ReplayTrace = base_trace(steps);
            let rust_snaps: Vec<ReplaySnapshot> = run_rust_replay(&trace).expect("rust");
            let c_snaps: Vec<ReplaySnapshot> = run_c_replay(&trace, &c_bin).expect("c");
            assert_eq!(rust_snaps, c_snaps, "divergence in prng-case-{case}");

            for (step, snap) in trace.steps.iter().zip(rust_snaps.iter()) {
                match (&step.op, snap.ret_errno) {
                    (ReplayOp::Park(_), 0) => park_ok_hits += 1,
                    (ReplayOp::Park(_), -110) => park_timeout_hits += 1,
                    (ReplayOp::Start(_), 0) => start_ok_hits += 1,
                    (ReplayOp::Stop(_), 0) => stop_ok_hits += 1,
                    (ReplayOp::Stop(_), -5) => stop_flr_fail_hits += 1,
                    (ReplayOp::Release(_), 0) => release_ok_hits += 1,
                    _ => {}
                }
            }
        }
        // Assert EVERY critical effect was genuinely exercised in the differential corpus!
        assert!(park_ok_hits > 100);
        assert!(park_timeout_hits > 0);
        assert!(start_ok_hits > 50);
        assert!(stop_ok_hits > 20);
        assert!(stop_flr_fail_hits > 0);
        assert!(release_ok_hits > 20);

        // R7-P1-08: Explicit differential verification of ALL 5 Round-7 edge cases!
        let r7_prefix = |generation: u64| -> Vec<ReplayStep> {
            vec![
                ReplayStep {
                    op: ReplayOp::AddCpu(SkCpu {
                        generation,
                        cpu: 10,
                        apic: 10,
                    }),
                    faults: Vec::<ReplayFault>::new(),
                },
                ReplayStep {
                    op: ReplayOp::AddCpu(SkCpu {
                        generation,
                        cpu: 11,
                        apic: 11,
                    }),
                    faults: Vec::<ReplayFault>::new(),
                },
                ReplayStep {
                    op: ReplayOp::AddRam(SkRam {
                        generation,
                        pool: 0,
                        off: 0,
                        len: 0x0500_0000,
                        kind: SK_RAM_KIND_USABLE | SK_RAM_FLAG_ALLOW_DMA,
                    }),
                    faults: Vec::<ReplayFault>::new(),
                },
                ReplayStep {
                    op: ReplayOp::AddPci(SkPci {
                        generation,
                        seg: 0,
                        bus: 8,
                        devfn: 0,
                        group: 19,
                    }),
                    faults: Vec::<ReplayFault>::new(),
                },
                ReplayStep {
                    op: ReplayOp::Stage {
                        image: SkImage {
                            generation,
                            fd: 3,
                            reserved: 0,
                        },
                        manifest: valid_manifest(),
                    },
                    faults: Vec::<ReplayFault>::new(),
                },
            ]
        };
        // 1. PARK status=-12 with unleased timeout APIC 99 -> generic failure -12 + quarantine!
        {
            let mut steps: Vec<ReplayStep> = r7_prefix(1);
            steps.push(ReplayStep {
                op: ReplayOp::Park(SkId { generation: 1 }),
                faults: vec![ReplayFault {
                    effect: 5,
                    status: -12,
                    timeout_apics: vec![99],
                    flr_failed: false,
                    dma_fenced: true,
                    has_explicit_return_mask: false,
                    confirmed_returned_apics: Vec::<u32>::new(),
                }],
            });
            let trace: ReplayTrace = base_trace(steps);
            let rs: Vec<ReplaySnapshot> = run_rust_replay(&trace).expect("rust");
            let cs: Vec<ReplaySnapshot> = run_c_replay(&trace, &c_bin).expect("c");
            assert_eq!(rs, cs);
            let last: &ReplaySnapshot = rs.last().expect("last");
            assert_eq!(last.ret_errno, -12);
            assert_eq!(last.state, SessionState::Quarantined as u32);
        }
        // 2. Fenced STOP generic -5 with ONLY unleased timeout APIC 99 -> all CPUs quarantined (-5)!
        {
            let mut steps: Vec<ReplayStep> = r7_prefix(1);
            steps.push(ReplayStep {
                op: ReplayOp::Park(SkId { generation: 1 }),
                faults: Vec::<ReplayFault>::new(),
            });
            steps.push(ReplayStep {
                op: ReplayOp::Start(SkCpu {
                    generation: 1,
                    cpu: 10,
                    apic: 10,
                }),
                faults: Vec::<ReplayFault>::new(),
            });
            steps.push(ReplayStep {
                op: ReplayOp::Stop(SkId { generation: 1 }),
                faults: vec![ReplayFault {
                    effect: 7,
                    status: -5,
                    timeout_apics: vec![99],
                    flr_failed: false,
                    dma_fenced: true,
                    has_explicit_return_mask: false,
                    confirmed_returned_apics: Vec::<u32>::new(),
                }],
            });
            let trace: ReplayTrace = base_trace(steps);
            let rs: Vec<ReplaySnapshot> = run_rust_replay(&trace).expect("rust");
            let cs: Vec<ReplaySnapshot> = run_c_replay(&trace, &c_bin).expect("c");
            assert_eq!(rs, cs);
            let last: &ReplaySnapshot = rs.last().expect("last");
            assert_eq!(last.ret_errno, -5);
            assert_eq!(last.state, SessionState::Quarantined as u32);
            assert!(last.cpus.iter().all(|slot: &SnapshotCpuSlot| {
                slot.state == sidekernel_native_uapi::CpuParkState::Quarantined as u32
            }));
        }
        // 3. Parked STOP with partial explicit confirmation (only APIC 10) + non-empty timeout APIC 11 -> -5 in BOTH!
        {
            let mut steps: Vec<ReplayStep> = r7_prefix(1);
            steps.push(ReplayStep {
                op: ReplayOp::Park(SkId { generation: 1 }),
                faults: Vec::<ReplayFault>::new(),
            });
            steps.push(ReplayStep {
                op: ReplayOp::Stop(SkId { generation: 1 }),
                faults: vec![ReplayFault {
                    effect: 7,
                    status: 0,
                    timeout_apics: vec![11],
                    flr_failed: false,
                    dma_fenced: true,
                    has_explicit_return_mask: true,
                    confirmed_returned_apics: vec![10],
                }],
            });
            let trace: ReplayTrace = base_trace(steps);
            let rs: Vec<ReplaySnapshot> = run_rust_replay(&trace).expect("rust");
            let cs: Vec<ReplaySnapshot> = run_c_replay(&trace, &c_bin).expect("c");
            assert_eq!(rs, cs);
            let last: &ReplaySnapshot = rs.last().expect("last");
            assert_eq!(last.ret_errno, -5);
            assert_eq!(last.state, SessionState::Quarantined as u32);
        }
        // 4. Configuring FD close with RELEASE failure (-5) -> quarantine + generation retained in BOTH!
        {
            let mut steps: Vec<ReplayStep> = r7_prefix(1);
            steps.push(ReplayStep {
                op: ReplayOp::FdClose,
                faults: vec![ReplayFault {
                    effect: 8,
                    status: -5,
                    timeout_apics: Vec::<u32>::new(),
                    flr_failed: false,
                    dma_fenced: true,
                    has_explicit_return_mask: false,
                    confirmed_returned_apics: Vec::<u32>::new(),
                }],
            });
            let trace: ReplayTrace = base_trace(steps);
            let rs: Vec<ReplaySnapshot> = run_rust_replay(&trace).expect("rust");
            let cs: Vec<ReplaySnapshot> = run_c_replay(&trace, &c_bin).expect("c");
            assert_eq!(rs, cs);
            let last: &ReplaySnapshot = rs.last().expect("last");
            assert_eq!(last.state, SessionState::Quarantined as u32);
            assert_eq!(last.generation, 1);
        }
        // 5. STAGE while Parked with invalid zero-length range & current generation -> -16 (-EBUSY) in BOTH!
        {
            let mut steps: Vec<ReplayStep> = r7_prefix(1);
            steps.push(ReplayStep {
                op: ReplayOp::Park(SkId { generation: 1 }),
                faults: Vec::<ReplayFault>::new(),
            });
            steps.push(ReplayStep {
                op: ReplayOp::Stage {
                    image: SkImage {
                        generation: 1,
                        fd: 3,
                        reserved: 0,
                    },
                    manifest: WireManifest {
                        bsp_linux_cpu: 10,
                        bsp_apic_id: 10,
                        entry_phys: 0x1_0010_0000,
                        stack_top_phys: 0x1_0021_0000,
                        cr3_phys: 0x1_0005_0000,
                        hob_phys: 0x1_0400_0000,
                        ranges: vec![WireRange {
                            base: 0x1_0010_0000,
                            len: 0,
                            kind: 0,
                        }],
                    },
                },
                faults: Vec::<ReplayFault>::new(),
            });
            let trace: ReplayTrace = base_trace(steps);
            let rs: Vec<ReplaySnapshot> = run_rust_replay(&trace).expect("rust");
            let cs: Vec<ReplaySnapshot> = run_c_replay(&trace, &c_bin).expect("c");
            assert_eq!(rs, cs);
            assert_eq!(rs.last().expect("last").ret_errno, -16);
        }
        // 6. R9-P1-06 parity: initial_generation == 0 MUST be rejected by BOTH Rust and C replay!
        {
            let mut zero_gen_trace: ReplayTrace = base_trace(vec![ReplayStep {
                op: ReplayOp::State,
                faults: Vec::<ReplayFault>::new(),
            }]);
            zero_gen_trace.initial_generation = 0;
            assert!(run_rust_replay(&zero_gen_trace).is_err());
            assert!(run_c_replay(&zero_gen_trace, &c_bin).is_err());
        }

        // 7. R26-P0-03 parity: bootstrap CR3 >= 4 GiB MUST return -22 (-EINVAL) in BOTH Rust and C!
        {
            let mut cr3_trace: ReplayTrace = base_trace(vec![ReplayStep {
                op: ReplayOp::Stage {
                    image: SkImage {
                        generation: 1,
                        fd: 3,
                        reserved: 0,
                    },
                    manifest: WireManifest {
                        bsp_linux_cpu: 10,
                        bsp_apic_id: 10,
                        entry_phys: 0x1_0010_0000,
                        stack_top_phys: 0x1_0021_0000,
                        cr3_phys: 0x1_0005_0000,
                        hob_phys: 0x1_0400_0000,
                        ranges: vec![
                            WireRange {
                                base: 0x1_0005_0000,
                                len: 0x0020_0000,
                                kind: SK_RAM_KIND_USABLE,
                            },
                            WireRange {
                                base: 0x1_0400_0000,
                                len: 0x0004_0000,
                                kind: SK_RAM_KIND_USABLE,
                            },
                        ],
                    },
                },
                faults: Vec::<ReplayFault>::new(),
            }]);
            cr3_trace.pools.push((
                3,
                WireRange {
                    kind: SK_RAM_KIND_USABLE,
                    base: 0x1_0000_0000,
                    len: 0x1000_0000,
                },
            ));
            let rs: Vec<ReplaySnapshot> = run_rust_replay(&cr3_trace).expect("rust");
            let cs: Vec<ReplaySnapshot> = run_c_replay(&cr3_trace, &c_bin).expect("c");
            assert_eq!(rs, cs);
            assert_eq!(rs.last().expect("last").ret_errno, -22);
        }

        let _ = std::fs::remove_file(&c_bin);
    }
}
