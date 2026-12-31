//! Pure-software offline host topology & binary ACPI (`MADT`/`MCFG`)/sysfs/`proc/iomem`
//! snapshot parser.
//!
//! Strictly never touches live `/proc`, `/sys`, or host devices: operates exclusively on
//! either a caller-supplied `SnapshotReader` (`MemorySnapshot`) or a sandboxed directory
//! root (`DirSnapshot`) that rejects escaping symlinks and path traversal.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};

use sidekernel_partition::{
    DeviceBar, MemoryKind, MemorySpaceKind, PartitionCpu, PartitionPlan, PartitionPlanBuilder,
    PciApertureWindow, PciLease, PciRootBridge, PhysicalRange, PrivateMemoryLayout, TimerPolicy,
};
use thiserror::Error;

/// Authoritative PCI BDF key `(segment, bus, devfn)`.
pub type PciBdf = (u16, u8, u8);

type PciAndGroups = (
    BTreeMap<PciBdf, HostPciFunction>,
    BTreeMap<u32, BTreeSet<PciBdf>>,
);

/// Explicit resource selection from a `HostTopology` used to build a validated `PartitionPlan`.
#[derive(Debug, Clone)]
pub struct PartitionSelection {
    pub linux_cpus: Vec<u32>,
    pub pci_bdfs: Vec<PciBdf>,
    pub ram: Vec<PhysicalRange>,
    pub low_memory: Vec<PhysicalRange>,
    pub acpi_reclaim: PhysicalRange,
    pub dma_ranges: Vec<PhysicalRange>,
    /// Partition-private clock & display reservations verified against `candidate_pools` (R6-02).
    pub private_memory: Option<PrivateMemoryLayout>,
    pub direct_physical_msi: bool,
}

/// Linux `include/linux/ioport.h` PCI resource flag bits.
pub const IORESOURCE_IO: u64 = 0x0000_0100;
pub const IORESOURCE_MEM: u64 = 0x0000_0200;
pub const IORESOURCE_PREFETCH: u64 = 0x0000_2000;
pub const IORESOURCE_MEM_64: u64 = 0x0010_0000;
pub const IORESOURCE_DISABLED: u64 = 0x1000_0000;
pub const IORESOURCE_UNSET: u64 = 0x2000_0000;

/// Typed errors returned by the offline topology parser.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TopologyError {
    /// Binary ACPI `MADT` or `MCFG` table failed header, checksum, or entry validation.
    #[error("malformed ACPI table {table}: {reason}")]
    MalformedAcpi { table: &'static str, reason: String },

    /// Missing or malformed sysfs/proc snapshot file.
    #[error("snapshot file error at {path}: {reason}")]
    SnapshotFile { path: String, reason: String },

    /// A symlink or relative path attempted to escape the snapshot root.
    #[error("escaping symlink or invalid path rejected: {0}")]
    EscapingPath(String),

    /// CPU topology, APIC mapping, or SMT symmetry invariant failed.
    #[error("CPU topology error: {0}")]
    CpuTopology(String),

    /// PCI sysfs, BAR, bridge forwarding window, or IOMMU group consistency failed.
    #[error("PCI/IOMMU topology error: {0}")]
    PciTopology(String),

    /// `/proc/iomem` parsing or redacted-address rejection failed.
    #[error("iomem topology error: {0}")]
    IomemError(String),

    /// Partition plan validation failed (`R8-P2-09` preserves non-CPU error categories).
    #[error("partition validation error: {0}")]
    PartitionValidation(String),
}

fn map_partition_error(err: sidekernel_partition::PartitionError) -> TopologyError {
    use sidekernel_partition::PartitionError;
    match err {
        PartitionError::InvalidCpuSet(_)
        | PartitionError::DuplicateCpuIdentifier(_)
        | PartitionError::InvalidApicIdForDirectMsi(_)
        | PartitionError::HostBspNotAllowed
        | PartitionError::IncompleteSmtCore { .. } => TopologyError::CpuTopology(err.to_string()),
        PartitionError::InvalidPciConfig(_) => TopologyError::PciTopology(err.to_string()),
        PartitionError::InvalidRange { .. }
        | PartitionError::OverlappingRanges { .. }
        | PartitionError::UnalignedRange { .. }
        | PartitionError::MissingMemoryPool(_)
        | PartitionError::DmaOutsidePartitionRam { .. } => {
            TopologyError::IomemError(err.to_string())
        }
        PartitionError::InvalidTpmConfig(_)
        | PartitionError::MissingTimeAndAlarmDevice
        | PartitionError::InvalidPrivateMemory(_) => {
            TopologyError::PartitionValidation(err.to_string())
        }
    }
}

/// Checks whether the contiguous union of `windows` matching `space` completely covers `target` (`R8-P2-08`).
fn windows_cover_range_union(
    windows: &[PciApertureWindow],
    space: MemorySpaceKind,
    target: PhysicalRange,
) -> bool {
    let Some(target_end) = target.checked_end_exclusive() else {
        return false;
    };
    let mut intervals: Vec<(u64, u64)> = windows
        .iter()
        .filter(|w: &&PciApertureWindow| w.space == space)
        .filter_map(|w: &PciApertureWindow| {
            let we: u64 = w.checked_end_exclusive()?;
            if w.base < target_end && target.base < we {
                Some((w.base.max(target.base), we.min(target_end)))
            } else {
                None
            }
        })
        .collect();
    intervals.sort_unstable();
    let mut cursor: u64 = target.base;
    for (s, e) in intervals {
        if s > cursor {
            return false;
        }
        cursor = cursor.max(e);
        if cursor >= target_end {
            return true;
        }
    }
    cursor >= target_end
}

/// Read-only abstraction over a synthetic sysfs/proc snapshot tree.
pub trait SnapshotReader {
    /// Reads UTF-8 text at relative path `rel` inside the snapshot.
    fn read_to_string(&self, rel: &Path) -> Result<String, TopologyError>;
    /// Lists immediate entry names in directory `rel` (sorted deterministically).
    fn list_dir(&self, rel: &Path) -> Result<Vec<String>, TopologyError>;
    /// Reads a symlink target relative to the snapshot root, rejecting escapes.
    fn read_link_target(&self, rel: &Path) -> Result<Option<PathBuf>, TopologyError>;
    /// Returns true if relative path `rel` exists inside the snapshot.
    fn exists(&self, rel: &Path) -> bool;
}

/// Pure in-memory snapshot tree for deterministic unit tests with zero filesystem I/O.
#[derive(Debug, Default, Clone)]
pub struct MemorySnapshot {
    files: BTreeMap<PathBuf, Vec<u8>>,
    links: BTreeMap<PathBuf, PathBuf>,
}

impl MemorySnapshot {
    /// Creates an empty in-memory snapshot.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a UTF-8 file at relative path `path`.
    pub fn add_file(&mut self, path: impl AsRef<Path>, content: impl Into<Vec<u8>>) {
        let p: PathBuf = normalize_rel(path.as_ref()).expect("valid test fixture path");
        self.files.insert(p, content.into());
    }

    /// Inserts a relative symlink inside the snapshot.
    pub fn add_symlink(&mut self, path: impl AsRef<Path>, target: impl AsRef<Path>) {
        let p: PathBuf = normalize_rel(path.as_ref()).expect("valid test fixture path");
        self.links.insert(p, target.as_ref().to_path_buf());
    }
}

impl SnapshotReader for MemorySnapshot {
    fn read_to_string(&self, rel: &Path) -> Result<String, TopologyError> {
        let norm: PathBuf = normalize_rel(rel)?;
        let bytes: &Vec<u8> = self
            .files
            .get(&norm)
            .ok_or_else(|| TopologyError::SnapshotFile {
                path: norm.display().to_string(),
                reason: String::from("file not found"),
            })?;
        String::from_utf8(bytes.clone()).map_err(|_| TopologyError::SnapshotFile {
            path: norm.display().to_string(),
            reason: String::from("invalid UTF-8"),
        })
    }

    fn list_dir(&self, rel: &Path) -> Result<Vec<String>, TopologyError> {
        let norm: PathBuf = normalize_rel(rel)?;
        let mut names: BTreeSet<String> = BTreeSet::<String>::new();
        for key in self.files.keys().chain(self.links.keys()) {
            if let Ok(stripped) = key.strip_prefix(&norm)
                && let Some(Component::Normal(first)) = stripped.components().next()
                && let Some(s) = first.to_str()
            {
                names.insert(String::from(s));
            }
        }
        Ok(names.into_iter().collect())
    }

    fn read_link_target(&self, rel: &Path) -> Result<Option<PathBuf>, TopologyError> {
        let norm: PathBuf = normalize_rel(rel)?;
        let Some(target) = self.links.get(&norm) else {
            return Ok(None);
        };
        let parent: &Path = norm.parent().unwrap_or_else(|| Path::new(""));
        let resolved: PathBuf = resolve_confined_link(parent, target)?;
        Ok(Some(resolved))
    }

    fn exists(&self, rel: &Path) -> bool {
        let Ok(norm) = normalize_rel(rel) else {
            return false;
        };
        self.files.contains_key(&norm) || self.links.contains_key(&norm)
    }
}

/// Sandboxed directory-backed `SnapshotReader` rejecting any path or symlink escaping `root`.
#[derive(Debug, Clone)]
pub struct DirSnapshot {
    root_canonical: PathBuf,
}

impl DirSnapshot {
    /// Opens an existing fixture directory root and canonicalizes it.
    pub fn open(root: &Path) -> Result<Self, TopologyError> {
        let canon: PathBuf = fs::canonicalize(root).map_err(|e| TopologyError::SnapshotFile {
            path: root.display().to_string(),
            reason: e.to_string(),
        })?;
        Ok(Self {
            root_canonical: canon,
        })
    }

    fn confine(&self, rel: &Path) -> Result<PathBuf, TopologyError> {
        let norm: PathBuf = normalize_rel(rel)?;
        let joined: PathBuf = self.root_canonical.join(&norm);
        // Check symlink chain via canonicalize if target exists.
        if joined.exists() {
            let canon: PathBuf =
                fs::canonicalize(&joined).map_err(|e| TopologyError::SnapshotFile {
                    path: norm.display().to_string(),
                    reason: e.to_string(),
                })?;
            if !canon.starts_with(&self.root_canonical) {
                return Err(TopologyError::EscapingPath(norm.display().to_string()));
            }
            return Ok(canon);
        }
        Ok(joined)
    }
}

impl SnapshotReader for DirSnapshot {
    fn read_to_string(&self, rel: &Path) -> Result<String, TopologyError> {
        let path: PathBuf = self.confine(rel)?;
        fs::read_to_string(&path).map_err(|e| TopologyError::SnapshotFile {
            path: rel.display().to_string(),
            reason: e.to_string(),
        })
    }

    fn list_dir(&self, rel: &Path) -> Result<Vec<String>, TopologyError> {
        let path: PathBuf = self.confine(rel)?;
        let entries = fs::read_dir(&path).map_err(|e| TopologyError::SnapshotFile {
            path: rel.display().to_string(),
            reason: e.to_string(),
        })?;
        let mut names: BTreeSet<String> = BTreeSet::<String>::new();
        for ent in entries {
            let ent = ent.map_err(|e| TopologyError::SnapshotFile {
                path: rel.display().to_string(),
                reason: e.to_string(),
            })?;
            if let Some(s) = ent.file_name().to_str() {
                names.insert(String::from(s));
            }
        }
        Ok(names.into_iter().collect())
    }

    fn read_link_target(&self, rel: &Path) -> Result<Option<PathBuf>, TopologyError> {
        let norm: PathBuf = normalize_rel(rel)?;
        let joined: PathBuf = self.root_canonical.join(&norm);
        let Ok(meta) = fs::symlink_metadata(&joined) else {
            return Ok(None);
        };
        if !meta.file_type().is_symlink() {
            return Ok(None);
        }
        let raw_target: PathBuf =
            fs::read_link(&joined).map_err(|e| TopologyError::SnapshotFile {
                path: norm.display().to_string(),
                reason: e.to_string(),
            })?;
        let parent: &Path = norm.parent().unwrap_or_else(|| Path::new(""));
        let resolved: PathBuf = resolve_confined_link(parent, &raw_target)?;
        Ok(Some(resolved))
    }

    fn exists(&self, rel: &Path) -> bool {
        self.confine(rel)
            .map(|p: PathBuf| p.exists())
            .unwrap_or(false)
    }
}

fn normalize_rel(path: &Path) -> Result<PathBuf, TopologyError> {
    let mut out: PathBuf = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(s) => out.push(s),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(TopologyError::EscapingPath(path.display().to_string()));
            }
        }
    }
    Ok(out)
}

fn resolve_confined_link(parent_rel: &Path, target: &Path) -> Result<PathBuf, TopologyError> {
    if target.is_absolute() {
        return Err(TopologyError::EscapingPath(target.display().to_string()));
    }
    let mut parts: Vec<std::ffi::OsString> = parent_rel
        .components()
        .filter_map(|c: Component<'_>| match c {
            Component::Normal(s) => Some(s.to_os_string()),
            _ => None,
        })
        .collect();
    for comp in target.components() {
        match comp {
            Component::Normal(s) => parts.push(s.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                if parts.pop().is_none() {
                    return Err(TopologyError::EscapingPath(target.display().to_string()));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(TopologyError::EscapingPath(target.display().to_string()));
            }
        }
    }
    let mut out: PathBuf = PathBuf::new();
    for p in parts {
        out.push(p);
    }
    Ok(out)
}

/// Parsed ACPI `MCFG` ECAM allocation record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcamAllocation {
    pub segment: u16,
    pub start_bus: u8,
    pub end_bus: u8,
    pub ecam_base_bus0: u64,
}

/// Parsed host CPU joining sysfs topology, `proc/cpuinfo` APIC ID, and binary ACPI `MADT` UID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCpu {
    pub linux_cpu_id: u32,
    pub apic_id: u32,
    pub acpi_uid: u32,
    pub package_id: u32,
    pub core_id: u32,
    pub smt_siblings: BTreeSet<u32>,
    pub online: bool,
    pub madt_enabled: bool,
    pub madt_online_capable: bool,
}

/// Parsed PCI BAR from sysfs `resource`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostBar {
    pub index: usize,
    pub base: u64,
    pub length: u64,
    /// True if hardware BAR advertises 64-bit capability (`IORESOURCE_MEM_64`).
    pub cap_64bit: bool,
    /// True if hardware BAR advertises prefetchability (`IORESOURCE_PREFETCH`).
    pub prefetchable: bool,
    /// Assigned forwarding space class (a 64-bit-capable BAR assigned `< 4 GiB` uses 32-bit forwarding!).
    pub assigned_space: MemorySpaceKind,
}

/// Forwarding windows advertised by one upstream PCI-to-PCI bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeWindowSet {
    pub bridge_bdf: PciBdf,
    pub windows: Vec<PciApertureWindow>,
}

/// Parsed PCI function with BARs, IOMMU group, and ancestor bridge chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPciFunction {
    pub bdf: PciBdf,
    pub iommu_group: Option<u32>,
    /// Optional 24-bit PCI Class/Subclass/Prog-IF code parsed from `sys/bus/pci/devices/<bdf>/class`.
    pub class_code: Option<u32>,
    pub bars: Vec<HostBar>,
    pub upstream: Vec<BridgeWindowSet>,
}

/// Hierarchical `/proc/iomem` node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IomemNode {
    pub base: u64,
    pub end_exclusive: u64,
    pub label: String,
    pub children: Vec<IomemNode>,
}

/// Explicit reservation manifest authorizing which RAM regions may be considered candidate pools.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReservationManifest {
    pub reserved_ranges: Vec<PhysicalRange>,
}

/// Complete offline parsed host topology snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostTopology {
    pub cpus: BTreeMap<u32, HostCpu>,
    pub pci: BTreeMap<PciBdf, HostPciFunction>,
    pub groups: BTreeMap<u32, BTreeSet<PciBdf>>,
    pub ecam: Vec<EcamAllocation>,
    pub memory: Vec<IomemNode>,
    pub candidate_pools: Vec<PhysicalRange>,
}

impl HostTopology {
    /// Returns authoritative `(package_id, core_id) -> set of Linux CPU IDs` map derived directly
    /// from verified `HostCpu::smt_siblings` sets (rejecting package/core ID mismatches!).
    pub fn core_siblings_map(&self) -> Result<BTreeMap<(u32, u32), BTreeSet<u32>>, TopologyError> {
        let mut out: BTreeMap<(u32, u32), BTreeSet<u32>> =
            BTreeMap::<(u32, u32), BTreeSet<u32>>::new();
        for cpu in self.cpus.values() {
            let key: (u32, u32) = (cpu.package_id, cpu.core_id);
            for &sib_id in &cpu.smt_siblings {
                let sib: &HostCpu = self.cpus.get(&sib_id).ok_or_else(|| {
                    TopologyError::CpuTopology(format!("missing sibling CPU {sib_id}"))
                })?;
                if (sib.package_id, sib.core_id) != key {
                    return Err(TopologyError::CpuTopology(format!(
                        "SMT sibling CPU {sib_id} has core ({}, {}) != CPU {} core ({}, {})",
                        sib.package_id, sib.core_id, cpu.linux_cpu_id, cpu.package_id, cpu.core_id
                    )));
                }
            }
            if let Some(existing) = out.get(&key) {
                if existing != &cpu.smt_siblings {
                    return Err(TopologyError::CpuTopology(format!(
                        "inconsistent SMT sibling sets on core ({}, {})",
                        cpu.package_id, cpu.core_id
                    )));
                }
            } else {
                out.insert(key, cpu.smt_siblings.clone());
            }
        }
        Ok(out)
    }

    /// Computes effective forwarding windows covering `func.bars` after intersecting EVERY ancestor
    /// bridge in `func.upstream` (preserving gaps so an ancestor gap rejects coverage).
    pub fn effective_forwarding_windows(
        &self,
        bdf: PciBdf,
    ) -> Result<Vec<PciApertureWindow>, TopologyError> {
        let func: &HostPciFunction = self.pci.get(&bdf).ok_or_else(|| {
            TopologyError::PciTopology(format!("PCI function {bdf:?} not found in topology"))
        })?;
        if func.upstream.is_empty() {
            // P0-5: Only bus 0 devices can be root-complex integrated endpoints.
            // Any non-bus-0 device without a proven ancestor bridge chain MUST be rejected!
            if bdf.1 != 0 {
                return Err(TopologyError::PciTopology(format!(
                    "non-bus-0 PCI function {bdf:?} lacks a proven ancestor bridge chain"
                )));
            }
            // Root-complex integrated endpoint on bus 0: derive minimal windows directly from its BARs.
            let mut wins: Vec<PciApertureWindow> = Vec::<PciApertureWindow>::new();
            for bar in &func.bars {
                wins.push(PciApertureWindow {
                    base: bar.base,
                    length: bar.length,
                    space: bar.assigned_space,
                });
            }
            return Ok(wins);
        }
        // Intersect forwarding intervals across every ancestor bridge separately per space class.
        let mut current: Vec<PciApertureWindow> = func.upstream[0].windows.clone();
        for ancestor in &func.upstream[1..] {
            current = intersect_windows(&current, &ancestor.windows);
        }
        Ok(current)
    }
}

/// Parses a complete host topology from a sandboxed fixture directory root plus binary `MCFG` & `MADT`.
pub fn parse_host_topology(
    root: &Path,
    mcfg: &[u8],
    madt: &[u8],
    manifest: &ReservationManifest,
) -> Result<HostTopology, TopologyError> {
    let reader: DirSnapshot = DirSnapshot::open(root)?;
    parse_host_topology_from_reader(&reader, mcfg, madt, manifest)
}

/// Parses a complete host topology from any `SnapshotReader` (`MemorySnapshot` or `DirSnapshot`).
pub fn parse_host_topology_from_reader(
    reader: &dyn SnapshotReader,
    mcfg: &[u8],
    madt: &[u8],
    manifest: &ReservationManifest,
) -> Result<HostTopology, TopologyError> {
    let madt_map: BTreeMap<u32, (u32, bool, bool)> = parse_madt(madt)?;
    let ecam: Vec<EcamAllocation> = parse_mcfg(mcfg)?;
    let cpus: BTreeMap<u32, HostCpu> = parse_cpus(reader, &madt_map)?;
    let (pci, groups): PciAndGroups = parse_pci_and_groups(reader)?;
    let memory: Vec<IomemNode> = parse_iomem(reader)?;
    let candidate_pools: Vec<PhysicalRange> = compute_candidate_pools(&memory, manifest)?;

    Ok(HostTopology {
        cpus,
        pci,
        groups,
        ecam,
        memory,
        candidate_pools,
    })
}

/// Converts a parsed `HostTopology` + explicit CPU/PCI selection into a validated `PartitionPlan`
/// (verifying exact whole-core SMT ownership, authoritative IOMMU groups, bridge coverage, and ECAM).
pub fn build_partition_plan_from_topology(
    topo: &HostTopology,
    sel: PartitionSelection,
) -> Result<PartitionPlan, TopologyError> {
    if sel.linux_cpus.is_empty() {
        return Err(TopologyError::CpuTopology(String::from(
            "selected linux_cpus cannot be empty",
        )));
    }
    let mut part_cpus: Vec<PartitionCpu> = Vec::<PartitionCpu>::with_capacity(sel.linux_cpus.len());
    for &cpu_id in &sel.linux_cpus {
        let host_cpu: &HostCpu = topo.cpus.get(&cpu_id).ok_or_else(|| {
            TopologyError::CpuTopology(format!("selected Linux CPU {cpu_id} not in topology"))
        })?;
        // P1-12: Require online + MADT enabled or online-capable processor!
        if !host_cpu.online || !(host_cpu.madt_enabled || host_cpu.madt_online_capable) {
            return Err(TopologyError::CpuTopology(format!(
                "selected Linux CPU {cpu_id} is offline or disabled in ACPI MADT"
            )));
        }
        part_cpus.push(PartitionCpu {
            linux_cpu_id: host_cpu.linux_cpu_id,
            apic_id: host_cpu.apic_id,
            acpi_uid: host_cpu.acpi_uid,
            package_id: host_cpu.package_id,
            core_id: host_cpu.core_id,
        });
    }

    // P0-5 & R6-02: Require complete same-kind coverage against `topo.candidate_pools` for RAM,
    // low_memory, acpi_reclaim, AND every partition-private extent (`ClockNvs`, `ClockRuntime`, `DisplayRing`)!
    let mut required_ranges: Vec<PhysicalRange> = Vec::<PhysicalRange>::new();
    required_ranges.extend_from_slice(&sel.ram);
    required_ranges.extend_from_slice(&sel.low_memory);
    required_ranges.push(sel.acpi_reclaim);
    if let Some(pm) = sel.private_memory {
        // R9-P2-11: Preserve PartitionError category via map_partition_error (NOT flat IomemError)!
        let priv_ranges: Vec<PhysicalRange> = pm.validated_ranges().map_err(map_partition_error)?;
        required_ranges.extend_from_slice(&priv_ranges);
    }
    for req_range in &required_ranges {
        let covered: bool = topo.candidate_pools.iter().any(|pool: &PhysicalRange| {
            pool.kind == req_range.kind && pool.contains_range(*req_range)
        });
        if !covered {
            return Err(TopologyError::IomemError(format!(
                "selected {:?} range [{:#x}..{:#x}) is not covered by explicit ReservationManifest candidate_pools",
                req_range.kind,
                req_range.base,
                req_range.end_exclusive()
            )));
        }
    }

    // Verify complete authoritative IOMMU group ownership for every selected PCI function.
    let selected_set: BTreeSet<PciBdf> = sel.pci_bdfs.iter().copied().collect();
    let mut touched_groups: BTreeSet<u32> = BTreeSet::<u32>::new();
    let mut devices: Vec<PciLease> = Vec::<PciLease>::with_capacity(sel.pci_bdfs.len());

    // Group owned BARs per `(segment, bus)` alongside proven ancestor forwarding windows so we
    // export ONLY exclusively owned tight BAR-scoped windows (never wide upstream sibling ranges!).
    let mut owned_bars_by_bus: BTreeMap<(u16, u8), Vec<DeviceBar>> =
        BTreeMap::<(u16, u8), Vec<DeviceBar>>::new();
    let mut eff_windows_by_bus: BTreeMap<(u16, u8), Vec<PciApertureWindow>> =
        BTreeMap::<(u16, u8), Vec<PciApertureWindow>>::new();

    for &bdf in &sel.pci_bdfs {
        let func: &HostPciFunction = topo.pci.get(&bdf).ok_or_else(|| {
            TopologyError::PciTopology(format!("selected PCI device {bdf:?} missing from topology"))
        })?;
        let gid: u32 = func.iommu_group.ok_or_else(|| {
            TopologyError::PciTopology(format!("selected PCI device {bdf:?} has no IOMMU group"))
        })?;
        touched_groups.insert(gid);

        // Intersect ancestor bridge windows and verify EVERY BAR is covered.
        let eff_windows: Vec<PciApertureWindow> = topo.effective_forwarding_windows(bdf)?;
        let mut dev_bars: Vec<DeviceBar> = Vec::<DeviceBar>::with_capacity(func.bars.len());
        for bar in &func.bars {
            let bar_range: PhysicalRange =
                PhysicalRange::new(bar.base, bar.length, MemoryKind::Reserved)
                    .map_err(|e| TopologyError::PciTopology(e.to_string()))?;
            let covered: bool = eff_windows.iter().any(|w: &PciApertureWindow| {
                w.space == bar.assigned_space
                    && w.as_physical_range()
                        .map(|r: PhysicalRange| r.contains_range(bar_range))
                        .unwrap_or(false)
            });
            if !covered {
                return Err(TopologyError::PciTopology(format!(
                    "BAR {} [{:#x}..+{:#x}) on {:?} is not covered by ancestor bridge forwarding windows",
                    bar.index, bar.base, bar.length, bdf
                )));
            }
            let dbar: DeviceBar = DeviceBar {
                base: bar.base,
                length: bar.length,
                space: bar.assigned_space,
            };
            dev_bars.push(dbar);
            owned_bars_by_bus
                .entry((bdf.0, bdf.1))
                .or_default()
                .push(dbar);
        }
        let eff_entry: &mut Vec<PciApertureWindow> =
            eff_windows_by_bus.entry((bdf.0, bdf.1)).or_default();
        for w in eff_windows {
            if !eff_entry.contains(&w) {
                eff_entry.push(w);
            }
        }
        devices.push(PciLease {
            segment: bdf.0,
            bus: bdf.1,
            devfn: bdf.2,
            iommu_group: gid,
            class_code: func.class_code,
            bars: dev_bars,
        });
    }

    // P0-5: Build tight exclusively-owned aperture windows per `(seg, bus)` and `MemorySpaceKind`,
    // proving each exported aperture lies within `eff_windows` AND never overlaps any unselected
    // host PCI function's BAR on ANY bus or segment!
    let mut unselected_bars: Vec<(PciBdf, PhysicalRange)> = Vec::<(PciBdf, PhysicalRange)>::new();
    for (&bdf, func) in &topo.pci {
        if !selected_set.contains(&bdf) {
            for bar in &func.bars {
                if let Ok(r) = PhysicalRange::new(bar.base, bar.length, MemoryKind::Reserved) {
                    unselected_bars.push((bdf, r));
                }
            }
        }
    }

    let mut root_windows_by_bus: BTreeMap<(u16, u8), Vec<PciApertureWindow>> =
        BTreeMap::<(u16, u8), Vec<PciApertureWindow>>::new();
    for (&(seg, bus), bars) in &owned_bars_by_bus {
        let eff: &[PciApertureWindow] = eff_windows_by_bus
            .get(&(seg, bus))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut bus_wins: Vec<PciApertureWindow> = Vec::<PciApertureWindow>::new();
        for space in [
            MemorySpaceKind::Mem32,
            MemorySpaceKind::PrefetchMem32,
            MemorySpaceKind::Mem64,
            MemorySpaceKind::PrefetchMem64,
        ] {
            let mut min_base: Option<u64> = None;
            let mut max_end: Option<u64> = None;
            for bar in bars.iter().filter(|b: &&DeviceBar| b.space == space) {
                let end: u64 = bar.base.checked_add(bar.length).ok_or_else(|| {
                    TopologyError::PciTopology(String::from("BAR endpoint overflow"))
                })?;
                min_base = Some(min_base.map_or(bar.base, |m: u64| m.min(bar.base)));
                max_end = Some(max_end.map_or(end, |m: u64| m.max(end)));
            }
            if let (Some(base), Some(end)) = (min_base, max_end) {
                let length: u64 = end - base;
                let win_range: PhysicalRange =
                    PhysicalRange::new(base, length, MemoryKind::Reserved)
                        .map_err(|e| TopologyError::PciTopology(e.to_string()))?;
                // Must still be backed by the contiguous union of proven ancestor forwarding windows (R8-P2-08).
                let backed: bool = windows_cover_range_union(eff, space, win_range);
                if !backed {
                    return Err(TopologyError::PciTopology(format!(
                        "coalesced {:?} window [{base:#x}..{end:#x}) on {:04x}:{:02x} spans outside proven ancestor bridge forwarding window",
                        space, seg, bus
                    )));
                }
                // Must NOT overlap any unselected host PCI device's BAR!
                for &(other_bdf, other_bar) in &unselected_bars {
                    if win_range.overlaps(other_bar) {
                        return Err(TopologyError::PciTopology(format!(
                            "exported {:?} aperture [{base:#x}..{end:#x}) for {:04x}:{:02x} overlaps unselected device {:?} BAR [{:#x}..{:#x})",
                            space,
                            seg,
                            bus,
                            other_bdf,
                            other_bar.base,
                            other_bar.end_exclusive()
                        )));
                    }
                }
                bus_wins.push(PciApertureWindow {
                    base,
                    length,
                    space,
                });
            }
        }
        root_windows_by_bus.insert((seg, bus), bus_wins);
    }

    for gid in touched_groups {
        let members: &BTreeSet<PciBdf> = topo.groups.get(&gid).ok_or_else(|| {
            TopologyError::PciTopology(format!("missing IOMMU group {gid} in topology"))
        })?;
        for m in members {
            if !selected_set.contains(m) {
                return Err(TopologyError::PciTopology(format!(
                    "incomplete IOMMU group {gid}: missing member {m:?}"
                )));
            }
        }
    }

    // P0-6: Enforce whole-PCI-bus ownership! A bus-wide ECAM aperture would expose sibling devices
    // from other IOMMU groups on the same `(segment, bus)`, so reject mixed-ownership buses.
    for &(seg, bus) in root_windows_by_bus.keys() {
        for &bdf in topo.pci.keys() {
            if bdf.0 == seg && bdf.1 == bus && !selected_set.contains(&bdf) {
                return Err(TopologyError::PciTopology(format!(
                    "mixed-ownership PCI bus {:04x}:{:02x}: unselected function {:?} shares bus with leased devices",
                    seg, bus, bdf
                )));
            }
        }
    }

    // Emit distinct PciRootBridge per `(segment, bus)` using authoritative MCFG bus-0 base and
    // globally unique ACPI `_UID`s (`1, 2, ...`).
    let mut pci_roots: Vec<PciRootBridge> = Vec::<PciRootBridge>::new();
    for (next_uid, ((seg, bus), windows)) in (1u32..).zip(root_windows_by_bus) {
        let ecam_alloc: &EcamAllocation = topo
            .ecam
            .iter()
            .find(|e: &&EcamAllocation| e.segment == seg && bus >= e.start_bus && bus <= e.end_bus)
            .ok_or_else(|| {
                TopologyError::PciTopology(format!(
                    "no MCFG ECAM allocation covers segment {seg} bus {bus}"
                ))
            })?;
        pci_roots.push(PciRootBridge {
            segment: seg,
            start_bus: bus,
            end_bus: bus,
            acpi_uid: next_uid,
            ecam_base_bus0: ecam_alloc.ecam_base_bus0,
            osc_granted_control_mask: 0x15,
            mmio_windows: windows,
        });
    }

    let core_sibs: BTreeMap<(u32, u32), BTreeSet<u32>> = topo.core_siblings_map()?;
    let host_core_thread_counts: HashMap<(u32, u32), u32> = core_sibs
        .iter()
        .map(|(&k, v): (&(u32, u32), &BTreeSet<u32>)| (k, v.len() as u32))
        .collect();

    let plan: PartitionPlan = PartitionPlanBuilder {
        bsp_apic_id: part_cpus[0].apic_id,
        cpus: part_cpus,
        host_core_thread_counts,
        ram: sel.ram,
        low_memory: sel.low_memory,
        acpi_reclaim: sel.acpi_reclaim,
        pci_roots,
        devices,
        dma_ranges: sel.dma_ranges,
        timer: TimerPolicy::default(),
        tpm: None,
        private_memory: sel.private_memory,
        direct_physical_msi: sel.direct_physical_msi,
    }
    .build()
    .map_err(map_partition_error)?;

    plan.validate_against_smt(&core_sibs)
        .map_err(map_partition_error)?;
    Ok(plan)
}

fn verify_acpi_checksum(bytes: &[u8]) -> bool {
    let mut sum: u8 = 0;
    for &b in bytes {
        sum = sum.wrapping_add(b);
    }
    sum == 0
}

fn parse_madt(madt: &[u8]) -> Result<BTreeMap<u32, (u32, bool, bool)>, TopologyError> {
    if madt.len() < 44 || &madt[0..4] != b"APIC" {
        return Err(TopologyError::MalformedAcpi {
            table: "MADT",
            reason: String::from("bad signature or shorter than 44 bytes"),
        });
    }
    let declared_len: usize = u32::from_le_bytes([madt[4], madt[5], madt[6], madt[7]]) as usize;
    if declared_len != madt.len() || !verify_acpi_checksum(madt) {
        return Err(TopologyError::MalformedAcpi {
            table: "MADT",
            reason: String::from("declared length or checksum mismatch"),
        });
    }

    let mut out: BTreeMap<u32, (u32, bool, bool)> = BTreeMap::<u32, (u32, bool, bool)>::new();
    let mut seen_uids: BTreeSet<u32> = BTreeSet::<u32>::new();
    let mut off: usize = 44;

    while off < madt.len() {
        if off + 2 > madt.len() {
            return Err(TopologyError::MalformedAcpi {
                table: "MADT",
                reason: String::from("truncated entry header"),
            });
        }
        let etype: u8 = madt[off];
        let elen: usize = usize::from(madt[off + 1]);
        if elen < 2 || off + elen > madt.len() {
            return Err(TopologyError::MalformedAcpi {
                table: "MADT",
                reason: format!("invalid entry length {elen} at offset {off}"),
            });
        }
        match etype {
            0 => {
                if elen != 8 {
                    return Err(TopologyError::MalformedAcpi {
                        table: "MADT",
                        reason: String::from("Type 0 Local APIC entry must be 8 bytes"),
                    });
                }
                let uid: u32 = u32::from(madt[off + 2]);
                let apic: u32 = u32::from(madt[off + 3]);
                let flags: u32 = u32::from_le_bytes([
                    madt[off + 4],
                    madt[off + 5],
                    madt[off + 6],
                    madt[off + 7],
                ]);
                let enabled: bool = (flags & 1) != 0;
                let online_cap: bool = (flags & 2) != 0;
                if out.insert(apic, (uid, enabled, online_cap)).is_some() {
                    return Err(TopologyError::MalformedAcpi {
                        table: "MADT",
                        reason: format!("duplicate APIC ID {apic}"),
                    });
                }
                if !seen_uids.insert(uid) {
                    return Err(TopologyError::MalformedAcpi {
                        table: "MADT",
                        reason: format!("duplicate ACPI UID {uid}"),
                    });
                }
            }
            9 => {
                if elen != 16 {
                    return Err(TopologyError::MalformedAcpi {
                        table: "MADT",
                        reason: String::from("Type 9 Local x2APIC entry must be 16 bytes"),
                    });
                }
                let apic: u32 = u32::from_le_bytes([
                    madt[off + 4],
                    madt[off + 5],
                    madt[off + 6],
                    madt[off + 7],
                ]);
                let flags: u32 = u32::from_le_bytes([
                    madt[off + 8],
                    madt[off + 9],
                    madt[off + 10],
                    madt[off + 11],
                ]);
                let uid: u32 = u32::from_le_bytes([
                    madt[off + 12],
                    madt[off + 13],
                    madt[off + 14],
                    madt[off + 15],
                ]);
                let enabled: bool = (flags & 1) != 0;
                let online_cap: bool = (flags & 2) != 0;
                if out.insert(apic, (uid, enabled, online_cap)).is_some() {
                    return Err(TopologyError::MalformedAcpi {
                        table: "MADT",
                        reason: format!("duplicate x2APIC ID {apic}"),
                    });
                }
                if !seen_uids.insert(uid) {
                    return Err(TopologyError::MalformedAcpi {
                        table: "MADT",
                        reason: format!("duplicate x2APIC ACPI UID {uid}"),
                    });
                }
            }
            _ => {}
        }
        off += elen;
    }
    Ok(out)
}

fn parse_mcfg(mcfg: &[u8]) -> Result<Vec<EcamAllocation>, TopologyError> {
    if mcfg.len() < 44 || &mcfg[0..4] != b"MCFG" {
        return Err(TopologyError::MalformedAcpi {
            table: "MCFG",
            reason: String::from("bad signature or shorter than 44 bytes"),
        });
    }
    let declared_len: usize = u32::from_le_bytes([mcfg[4], mcfg[5], mcfg[6], mcfg[7]]) as usize;
    if declared_len != mcfg.len()
        || !verify_acpi_checksum(mcfg)
        || !(mcfg.len() - 44).is_multiple_of(16)
    {
        return Err(TopologyError::MalformedAcpi {
            table: "MCFG",
            reason: String::from("length, 16-byte record multiple, or checksum mismatch"),
        });
    }
    if mcfg[36..44] != [0u8; 8] {
        return Err(TopologyError::MalformedAcpi {
            table: "MCFG",
            reason: String::from("reserved bytes 36..44 must be zero"),
        });
    }

    let mut out: Vec<EcamAllocation> = Vec::<EcamAllocation>::new();
    let mut off: usize = 44;
    while off < mcfg.len() {
        let base: u64 = u64::from_le_bytes([
            mcfg[off],
            mcfg[off + 1],
            mcfg[off + 2],
            mcfg[off + 3],
            mcfg[off + 4],
            mcfg[off + 5],
            mcfg[off + 6],
            mcfg[off + 7],
        ]);
        let seg: u16 = u16::from_le_bytes([mcfg[off + 8], mcfg[off + 9]]);
        let start_bus: u8 = mcfg[off + 10];
        let end_bus: u8 = mcfg[off + 11];
        let reserved: [u8; 4] = [
            mcfg[off + 12],
            mcfg[off + 13],
            mcfg[off + 14],
            mcfg[off + 15],
        ];
        if reserved != [0, 0, 0, 0] {
            return Err(TopologyError::MalformedAcpi {
                table: "MCFG",
                reason: format!("non-zero MCFG reserved bytes for seg={seg}"),
            });
        }
        if start_bus > end_bus || (base & 0x000F_FFFF) != 0 {
            return Err(TopologyError::MalformedAcpi {
                table: "MCFG",
                reason: format!("invalid ECAM entry seg={seg} buses={start_bus}..={end_bus}"),
            });
        }
        let phys_start: u64 = base
            .checked_add(u64::from(start_bus) << 20)
            .ok_or_else(|| TopologyError::MalformedAcpi {
                table: "MCFG",
                reason: format!("MCFG ECAM start overflow for seg={seg}"),
            })?;
        let phys_end: u64 = base
            .checked_add((u64::from(end_bus) + 1) << 20)
            .ok_or_else(|| TopologyError::MalformedAcpi {
                table: "MCFG",
                reason: format!("MCFG ECAM end overflow for seg={seg}"),
            })?;
        // P1-15: Reject overlapping bus allocations within a segment AND physical ECAM overlaps across ALL segments!
        for prev in &out {
            if prev.segment == seg && start_bus <= prev.end_bus && prev.start_bus <= end_bus {
                return Err(TopologyError::MalformedAcpi {
                    table: "MCFG",
                    reason: format!(
                        "overlapping MCFG allocations on seg={seg}: {}..={} and {start_bus}..={end_bus}",
                        prev.start_bus, prev.end_bus
                    ),
                });
            }
            let prev_start: u64 = prev.ecam_base_bus0 + (u64::from(prev.start_bus) << 20);
            let prev_end: u64 = prev.ecam_base_bus0 + ((u64::from(prev.end_bus) + 1) << 20);
            if phys_start < prev_end && prev_start < phys_end {
                return Err(TopologyError::MalformedAcpi {
                    table: "MCFG",
                    reason: format!(
                        "overlapping physical ECAM intervals [{prev_start:#x}..{prev_end:#x}) (seg={}) and [{phys_start:#x}..{phys_end:#x}) (seg={seg})",
                        prev.segment
                    ),
                });
            }
        }
        out.push(EcamAllocation {
            segment: seg,
            start_bus,
            end_bus,
            ecam_base_bus0: base,
        });
        off += 16;
    }
    Ok(out)
}

fn parse_cpulist(raw: &str) -> Result<BTreeSet<u32>, TopologyError> {
    let mut out: BTreeSet<u32> = BTreeSet::<u32>::new();
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() {
        return Ok(out);
    }
    for part in trimmed.split(',') {
        let p: &str = part.trim();
        if let Some((a_s, b_s)) = p.split_once('-') {
            let a: u32 = a_s
                .parse::<u32>()
                .map_err(|_| TopologyError::CpuTopology(format!("bad cpulist token '{p}'")))?;
            let b: u32 = b_s
                .parse::<u32>()
                .map_err(|_| TopologyError::CpuTopology(format!("bad cpulist token '{p}'")))?;
            if a > b {
                return Err(TopologyError::CpuTopology(format!(
                    "inverted cpulist '{p}'"
                )));
            }
            for id in a..=b {
                out.insert(id);
            }
        } else {
            let v: u32 = p
                .parse::<u32>()
                .map_err(|_| TopologyError::CpuTopology(format!("bad cpulist token '{p}'")))?;
            out.insert(v);
        }
    }
    Ok(out)
}

fn parse_cpuinfo_apics(raw: &str) -> Result<BTreeMap<u32, u32>, TopologyError> {
    let mut map: BTreeMap<u32, u32> = BTreeMap::<u32, u32>::new();
    let mut cur_proc: Option<u32> = None;
    let mut cur_apic: Option<u32> = None;

    let flush = |proc_opt: &mut Option<u32>,
                 apic_opt: &mut Option<u32>,
                 map: &mut BTreeMap<u32, u32>|
     -> Result<(), TopologyError> {
        if let Some(p) = proc_opt.take() {
            let a: u32 = apic_opt.take().ok_or_else(|| {
                TopologyError::CpuTopology(format!("proc/cpuinfo processor {p} missing apicid"))
            })?;
            if map.insert(p, a).is_some() {
                return Err(TopologyError::CpuTopology(format!(
                    "duplicate processor {p} in proc/cpuinfo"
                )));
            }
        }
        Ok(())
    };

    for line in raw.lines() {
        let l: &str = line.trim();
        if l.is_empty() {
            flush(&mut cur_proc, &mut cur_apic, &mut map)?;
            continue;
        }
        if let Some((k, v)) = l.split_once(':') {
            let key: &str = k.trim();
            let val: &str = v.trim();
            if key == "processor" {
                flush(&mut cur_proc, &mut cur_apic, &mut map)?;
                cur_proc = Some(val.parse::<u32>().map_err(|_| {
                    TopologyError::CpuTopology(format!("bad processor value '{val}'"))
                })?);
            } else if key == "apicid" {
                cur_apic = Some(val.parse::<u32>().map_err(|_| {
                    TopologyError::CpuTopology(format!("bad apicid value '{val}'"))
                })?);
            }
        }
    }
    flush(&mut cur_proc, &mut cur_apic, &mut map)?;
    Ok(map)
}

fn parse_cpus(
    reader: &dyn SnapshotReader,
    madt: &BTreeMap<u32, (u32, bool, bool)>,
) -> Result<BTreeMap<u32, HostCpu>, TopologyError> {
    let present: BTreeSet<u32> =
        parse_cpulist(&reader.read_to_string(Path::new("sys/devices/system/cpu/present"))?)?;
    let online: BTreeSet<u32> =
        parse_cpulist(&reader.read_to_string(Path::new("sys/devices/system/cpu/online"))?)?;
    let apic_by_cpu: BTreeMap<u32, u32> =
        parse_cpuinfo_apics(&reader.read_to_string(Path::new("proc/cpuinfo"))?)?;

    let mut cpus: BTreeMap<u32, HostCpu> = BTreeMap::<u32, HostCpu>::new();
    let mut seen_apics: BTreeMap<u32, u32> = BTreeMap::<u32, u32>::new();
    for cpu_id in present {
        let apic_id: u32 = *apic_by_cpu.get(&cpu_id).ok_or_else(|| {
            TopologyError::CpuTopology(format!(
                "missing proc/cpuinfo apicid for Linux CPU {cpu_id}"
            ))
        })?;
        // R8-P1-12: Reject duplicate APIC IDs across distinct Linux CPUs globally before producing HostTopology!
        if let Some(&other_cpu) = seen_apics.get(&apic_id) {
            return Err(TopologyError::CpuTopology(format!(
                "duplicate APIC ID {apic_id} shared between Linux CPU {other_cpu} and Linux CPU {cpu_id}"
            )));
        }
        seen_apics.insert(apic_id, cpu_id);
        let &(acpi_uid, madt_enabled, madt_online_capable) =
            madt.get(&apic_id).ok_or_else(|| {
                TopologyError::CpuTopology(format!(
                    "APIC ID {apic_id} (Linux CPU {cpu_id}) not found in ACPI MADT"
                ))
            })?;
        let base: String = format!("sys/devices/system/cpu/cpu{cpu_id}/topology");
        let pkg: u32 = reader
            .read_to_string(Path::new(&format!("{base}/physical_package_id")))?
            .trim()
            .parse::<u32>()
            .map_err(|_| TopologyError::CpuTopology(format!("bad package_id on cpu{cpu_id}")))?;
        let core: u32 = reader
            .read_to_string(Path::new(&format!("{base}/core_id")))?
            .trim()
            .parse::<u32>()
            .map_err(|_| TopologyError::CpuTopology(format!("bad core_id on cpu{cpu_id}")))?;
        let sib_raw: String = if reader.exists(Path::new(&format!("{base}/core_cpus_list"))) {
            reader.read_to_string(Path::new(&format!("{base}/core_cpus_list")))?
        } else {
            reader.read_to_string(Path::new(&format!("{base}/thread_siblings_list")))?
        };
        let mut smt_siblings: BTreeSet<u32> = parse_cpulist(&sib_raw)?;
        smt_siblings.insert(cpu_id);

        cpus.insert(
            cpu_id,
            HostCpu {
                linux_cpu_id: cpu_id,
                apic_id,
                acpi_uid,
                package_id: pkg,
                core_id: core,
                smt_siblings,
                online: online.contains(&cpu_id),
                madt_enabled,
                madt_online_capable,
            },
        );
    }

    // Verify SMT sibling symmetry across all present CPUs.
    for (&cpu_id, info) in &cpus {
        for &sib in &info.smt_siblings {
            let sib_info: &HostCpu = cpus.get(&sib).ok_or_else(|| {
                TopologyError::CpuTopology(format!("CPU {cpu_id} lists missing SMT sibling {sib}"))
            })?;
            if !sib_info.smt_siblings.contains(&cpu_id) {
                return Err(TopologyError::CpuTopology(format!(
                    "asymmetric SMT siblings between CPU {cpu_id} and CPU {sib}"
                )));
            }
        }
    }
    Ok(cpus)
}

fn parse_bdf_strict(s: &str) -> Result<PciBdf, TopologyError> {
    let bytes: &[u8] = s.as_bytes();
    if bytes.len() != 12 || bytes[4] != b':' || bytes[7] != b':' || bytes[10] != b'.' {
        return Err(TopologyError::PciTopology(format!(
            "invalid PCI BDF string '{s}' (expected dddd:bb:dd.f)"
        )));
    }
    let seg: u16 = u16::from_str_radix(&s[0..4], 16)
        .map_err(|_| TopologyError::PciTopology(format!("bad segment in '{s}'")))?;
    let bus: u8 = u8::from_str_radix(&s[5..7], 16)
        .map_err(|_| TopologyError::PciTopology(format!("bad bus in '{s}'")))?;
    let dev: u8 = u8::from_str_radix(&s[8..10], 16)
        .map_err(|_| TopologyError::PciTopology(format!("bad device in '{s}'")))?;
    let func: u8 = u8::from_str_radix(&s[11..12], 16)
        .map_err(|_| TopologyError::PciTopology(format!("bad function in '{s}'")))?;
    if dev >= 32 || func >= 8 {
        return Err(TopologyError::PciTopology(format!(
            "out-of-range dev/func in '{s}'"
        )));
    }
    Ok((seg, bus, (dev << 3) | func))
}

fn parse_pci_bars(raw: &str) -> Result<Vec<HostBar>, TopologyError> {
    let mut bars: Vec<HostBar> = Vec::<HostBar>::new();
    for (idx, line) in raw.lines().take(6).enumerate() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() != 3 {
            return Err(TopologyError::PciTopology(format!(
                "malformed PCI resource line {idx}: '{line}'"
            )));
        }
        let start: u64 = u64::from_str_radix(cols[0].trim_start_matches("0x"), 16)
            .map_err(|_| TopologyError::PciTopology(format!("bad BAR start '{line}'")))?;
        let end_incl: u64 = u64::from_str_radix(cols[1].trim_start_matches("0x"), 16)
            .map_err(|_| TopologyError::PciTopology(format!("bad BAR end '{line}'")))?;
        let flags: u64 = u64::from_str_radix(cols[2].trim_start_matches("0x"), 16)
            .map_err(|_| TopologyError::PciTopology(format!("bad BAR flags '{line}'")))?;

        if flags == 0
            || (flags & (IORESOURCE_DISABLED | IORESOURCE_UNSET)) != 0
            || (flags & IORESOURCE_MEM) == 0
        {
            continue;
        }
        if end_incl < start {
            return Err(TopologyError::PciTopology(format!(
                "inverted BAR range {start:#x}..={end_incl:#x}"
            )));
        }
        let end_excl: u64 = end_incl
            .checked_add(1)
            .ok_or_else(|| TopologyError::PciTopology(String::from("BAR end overflow")))?;
        let length: u64 = end_excl - start;
        let cap_64bit: bool = (flags & IORESOURCE_MEM_64) != 0;
        let prefetchable: bool = (flags & IORESOURCE_PREFETCH) != 0;
        // Classify assigned forwarding window by actual assigned address (< 4 GiB vs >= 4 GiB)!
        let assigned_space: MemorySpaceKind = if end_excl <= 0x1_0000_0000u64 {
            if prefetchable {
                MemorySpaceKind::PrefetchMem32
            } else {
                MemorySpaceKind::Mem32
            }
        } else if prefetchable {
            MemorySpaceKind::PrefetchMem64
        } else {
            MemorySpaceKind::Mem64
        };
        bars.push(HostBar {
            index: idx,
            base: start,
            length,
            cap_64bit,
            prefetchable,
            assigned_space,
        });
    }
    Ok(bars)
}

fn parse_bridge_windows_file(raw: &str) -> Result<Vec<PciApertureWindow>, TopologyError> {
    let mut out: Vec<PciApertureWindow> = Vec::<PciApertureWindow>::new();
    for line in raw.lines() {
        let trimmed: &str = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() != 3 {
            return Err(TopologyError::PciTopology(format!(
                "malformed bridge_windows line '{trimmed}'"
            )));
        }
        let start: u64 = u64::from_str_radix(cols[0].trim_start_matches("0x"), 16)
            .map_err(|_| TopologyError::PciTopology(format!("bad bridge start '{trimmed}'")))?;
        let end_incl: u64 = u64::from_str_radix(cols[1].trim_start_matches("0x"), 16)
            .map_err(|_| TopologyError::PciTopology(format!("bad bridge end '{trimmed}'")))?;
        let flags: u64 = u64::from_str_radix(cols[2].trim_start_matches("0x"), 16)
            .map_err(|_| TopologyError::PciTopology(format!("bad bridge flags '{trimmed}'")))?;
        if (flags & IORESOURCE_MEM) == 0
            || (flags & (IORESOURCE_DISABLED | IORESOURCE_UNSET)) != 0
            || end_incl < start
        {
            continue;
        }
        let end_excl: u64 = end_incl
            .checked_add(1)
            .ok_or_else(|| TopologyError::PciTopology(String::from("bridge window overflow")))?;
        let prefetch: bool = (flags & IORESOURCE_PREFETCH) != 0;
        let space: MemorySpaceKind = if end_excl <= 0x1_0000_0000u64 {
            if prefetch {
                MemorySpaceKind::PrefetchMem32
            } else {
                MemorySpaceKind::Mem32
            }
        } else if prefetch {
            MemorySpaceKind::PrefetchMem64
        } else {
            MemorySpaceKind::Mem64
        };
        out.push(PciApertureWindow {
            base: start,
            length: end_excl - start,
            space,
        });
    }
    Ok(out)
}

fn intersect_windows(a: &[PciApertureWindow], b: &[PciApertureWindow]) -> Vec<PciApertureWindow> {
    let mut out: Vec<PciApertureWindow> = Vec::<PciApertureWindow>::new();
    for wa in a {
        let Some(a_end) = wa.checked_end_exclusive() else {
            continue;
        };
        for wb in b {
            if wa.space != wb.space {
                continue;
            }
            let Some(b_end) = wb.checked_end_exclusive() else {
                continue;
            };
            let s: u64 = wa.base.max(wb.base);
            let e: u64 = a_end.min(b_end);
            if s < e {
                out.push(PciApertureWindow {
                    base: s,
                    length: e - s,
                    space: wa.space,
                });
            }
        }
    }
    out
}

fn parse_pci_and_groups(reader: &dyn SnapshotReader) -> Result<PciAndGroups, TopologyError> {
    // 1. Independently enumerate `sys/kernel/iommu_groups/<gid>/devices/<bdf>`.
    let mut groups: BTreeMap<u32, BTreeSet<PciBdf>> = BTreeMap::<u32, BTreeSet<PciBdf>>::new();
    for g_name in reader.list_dir(Path::new("sys/kernel/iommu_groups"))? {
        let gid: u32 = g_name.parse::<u32>().map_err(|_| {
            TopologyError::PciTopology(format!("invalid IOMMU group dir '{g_name}'"))
        })?;
        let devs: Vec<String> =
            reader.list_dir(Path::new(&format!("sys/kernel/iommu_groups/{gid}/devices")))?;
        let mut members: BTreeSet<PciBdf> = BTreeSet::<PciBdf>::new();
        for d in devs {
            members.insert(parse_bdf_strict(&d)?);
        }
        groups.insert(gid, members);
    }

    // 2. Enumerate `sys/bus/pci/devices/<bdf>`.
    let dev_names: Vec<String> = reader.list_dir(Path::new("sys/bus/pci/devices"))?;
    let mut raw_bridge_windows: BTreeMap<PciBdf, Vec<PciApertureWindow>> =
        BTreeMap::<PciBdf, Vec<PciApertureWindow>>::new();
    let mut parent_links: BTreeMap<PciBdf, PciBdf> = BTreeMap::<PciBdf, PciBdf>::new();
    let mut pci: BTreeMap<PciBdf, HostPciFunction> = BTreeMap::<PciBdf, HostPciFunction>::new();

    for name in &dev_names {
        let bdf: PciBdf = parse_bdf_strict(name)?;
        let dev_dir: String = format!("sys/bus/pci/devices/{name}");
        let bars: Vec<HostBar> =
            parse_pci_bars(&reader.read_to_string(Path::new(&format!("{dev_dir}/resource")))?)?;

        let class_path: String = format!("{dev_dir}/class");
        let class_code: Option<u32> = if reader.exists(Path::new(&class_path)) {
            let raw_cls: String = reader.read_to_string(Path::new(&class_path))?;
            let trimmed: &str = raw_cls.trim();
            let hex: &str = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .ok_or_else(|| {
                    TopologyError::PciTopology(format!(
                        "PCI class '{trimmed}' on {name} must start with 0x"
                    ))
                })?;
            let parsed_cls: u32 = u32::from_str_radix(hex, 16).map_err(|_| {
                TopologyError::PciTopology(format!("invalid PCI class '{trimmed}' on {name}"))
            })?;
            if parsed_cls > 0x00FF_FFFF {
                return Err(TopologyError::PciTopology(format!(
                    "PCI class {parsed_cls:#x} on {name} exceeds 24-bit PCI class code"
                )));
            }
            Some(parsed_cls)
        } else {
            None
        };

        let bw_path: String = format!("{dev_dir}/bridge_windows");
        if reader.exists(Path::new(&bw_path)) {
            let wins: Vec<PciApertureWindow> =
                parse_bridge_windows_file(&reader.read_to_string(Path::new(&bw_path))?)?;
            raw_bridge_windows.insert(bdf, wins);
        }

        if let Some(parent_target) =
            reader.read_link_target(Path::new(&format!("{dev_dir}/parent")))?
            && let Some(parent_name) = parent_target.file_name().and_then(|s| s.to_str())
        {
            parent_links.insert(bdf, parse_bdf_strict(parent_name)?);
        }

        let dev_group: Option<u32> = if let Some(grp_target) =
            reader.read_link_target(Path::new(&format!("{dev_dir}/iommu_group")))?
        {
            let g_str: &str = grp_target
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| {
                    TopologyError::PciTopology(format!("bad iommu_group symlink on {name}"))
                })?;
            Some(g_str.parse::<u32>().map_err(|_| {
                TopologyError::PciTopology(format!("non-numeric iommu_group '{g_str}' on {name}"))
            })?)
        } else {
            None
        };

        // Bidirectional IOMMU group verification!
        if let Some(gid) = dev_group {
            let members: &BTreeSet<PciBdf> = groups.get(&gid).ok_or_else(|| {
                TopologyError::PciTopology(format!(
                    "device {name} links to unknown IOMMU group {gid}"
                ))
            })?;
            if !members.contains(&bdf) {
                return Err(TopologyError::PciTopology(format!(
                    "IOMMU group mismatch: device {name} links to group {gid}, which does not list it"
                )));
            }
        }
        pci.insert(
            bdf,
            HostPciFunction {
                bdf,
                iommu_group: dev_group,
                class_code,
                bars,
                upstream: Vec::<BridgeWindowSet>::new(),
            },
        );
    }

    // Reverse check: every member listed under `iommu_groups/<gid>/devices/` must exist and point back!
    for (&gid, members) in &groups {
        for &bdf in members {
            let func: &HostPciFunction = pci.get(&bdf).ok_or_else(|| {
                TopologyError::PciTopology(format!(
                    "IOMMU group {gid} lists unknown PCI device {bdf:?}"
                ))
            })?;
            if func.iommu_group != Some(gid) {
                return Err(TopologyError::PciTopology(format!(
                    "IOMMU group {gid} lists {bdf:?}, whose iommu_group symlink is {:?}",
                    func.iommu_group
                )));
            }
        }
    }

    // Walk ancestor bridge chains for every PCI function (cycle-guarded).
    let all_bdfs: Vec<PciBdf> = pci.keys().copied().collect();
    for bdf in all_bdfs {
        let mut chain: Vec<BridgeWindowSet> = Vec::<BridgeWindowSet>::new();
        let mut visited: BTreeSet<PciBdf> = BTreeSet::<PciBdf>::new();
        visited.insert(bdf);
        let mut cur: PciBdf = bdf;
        while let Some(&parent) = parent_links.get(&cur) {
            if !visited.insert(parent) {
                return Err(TopologyError::PciTopology(String::from(
                    "cycle detected in PCI parent bridge chain",
                )));
            }
            // R6-04: Enforce consistent PCI segment identity along the entire ancestor chain!
            if parent.0 != bdf.0 {
                return Err(TopologyError::PciTopology(format!(
                    "ancestor bridge {parent:?} segment disagrees with endpoint {bdf:?}"
                )));
            }
            // P0-5: Never silently drop an ancestor bridge lacking `bridge_windows`!
            let wins: &Vec<PciApertureWindow> =
                raw_bridge_windows.get(&parent).ok_or_else(|| {
                    TopologyError::PciTopology(format!(
                        "ancestor bridge {parent:?} for {bdf:?} is missing bridge_windows"
                    ))
                })?;
            chain.push(BridgeWindowSet {
                bridge_bdf: parent,
                windows: wins.clone(),
            });
            cur = parent;
        }
        // R6-04: Any non-bus-0 ancestor chain MUST terminate at a declared bus-0 root complex port!
        if !chain.is_empty() && cur.1 != 0 {
            return Err(TopologyError::PciTopology(format!(
                "ancestor bridge chain for {bdf:?} terminated at non-root bus {cur:?}"
            )));
        }
        if let Some(func) = pci.get_mut(&bdf) {
            func.upstream = chain;
        }
    }

    Ok((pci, groups))
}

fn parse_iomem(reader: &dyn SnapshotReader) -> Result<Vec<IomemNode>, TopologyError> {
    let raw: String = reader.read_to_string(Path::new("proc/iomem"))?;
    let mut roots: Vec<IomemNode> = Vec::<IomemNode>::new();
    let mut stack: Vec<(usize, IomemNode)> = Vec::<(usize, IomemNode)>::new();

    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let indent: usize = line.bytes().take_while(|b: &u8| *b == b' ').count();
        let body: &str = line[indent..].trim();
        let Some((range_part, label_part)) = body.split_once(':') else {
            return Err(TopologyError::IomemError(format!(
                "malformed iomem line '{body}'"
            )));
        };
        let Some((s_hex, e_hex)) = range_part.trim().split_once('-') else {
            return Err(TopologyError::IomemError(format!(
                "malformed iomem range '{range_part}'"
            )));
        };
        let start: u64 = u64::from_str_radix(s_hex.trim(), 16)
            .map_err(|_| TopologyError::IomemError(format!("bad hex start '{s_hex}'")))?;
        let end_incl: u64 = u64::from_str_radix(e_hex.trim(), 16)
            .map_err(|_| TopologyError::IomemError(format!("bad hex end '{e_hex}'")))?;
        if start == 0 && end_incl == 0 {
            return Err(TopologyError::IomemError(String::from(
                "redacted 00000000-00000000 proc/iomem addresses detected",
            )));
        }
        if end_incl < start {
            return Err(TopologyError::IomemError(format!(
                "inverted iomem range {start:#x}-{end_incl:#x}"
            )));
        }
        let end_exclusive: u64 = end_incl.checked_add(1).ok_or_else(|| {
            TopologyError::IomemError(String::from("iomem end_incl + 1 overflow"))
        })?;

        let node: IomemNode = IomemNode {
            base: start,
            end_exclusive,
            label: String::from(label_part.trim()),
            children: Vec::<IomemNode>::new(),
        };

        while let Some((top_indent, _)) = stack.last() {
            if *top_indent >= indent {
                let (_, finished): (usize, IomemNode) = stack.pop().expect("non-empty");
                if let Some((_, parent)) = stack.last_mut() {
                    parent.children.push(finished);
                } else {
                    roots.push(finished);
                }
            } else {
                break;
            }
        }
        stack.push((indent, node));
    }

    while let Some((_, finished)) = stack.pop() {
        if let Some((_, parent)) = stack.last_mut() {
            parent.children.push(finished);
        } else {
            roots.push(finished);
        }
    }
    Ok(roots)
}

/// Subtracts child kernel/reserved regions from top-level `System RAM` entries, then intersects
/// strictly with the explicit `ReservationManifest` (raw `System RAM` is NEVER implicitly leasable).
fn compute_candidate_pools(
    iomem: &[IomemNode],
    manifest: &ReservationManifest,
) -> Result<Vec<PhysicalRange>, TopologyError> {
    let mut free_ram: Vec<(u64, u64)> = Vec::<(u64, u64)>::new();
    for node in iomem {
        if node.label != "System RAM" {
            continue;
        }
        let mut pieces: Vec<(u64, u64)> = vec![(node.base, node.end_exclusive)];
        for child in &node.children {
            let mut next: Vec<(u64, u64)> = Vec::<(u64, u64)>::new();
            for (ps, pe) in pieces {
                if child.end_exclusive <= ps || child.base >= pe {
                    next.push((ps, pe));
                } else {
                    if child.base > ps {
                        next.push((ps, child.base));
                    }
                    if child.end_exclusive < pe {
                        next.push((child.end_exclusive, pe));
                    }
                }
            }
            pieces = next;
        }
        free_ram.extend(pieces);
    }

    let mut candidates: Vec<PhysicalRange> = Vec::<PhysicalRange>::new();
    for res in &manifest.reserved_ranges {
        let Some(res_end) = res.checked_end_exclusive() else {
            return Err(TopologyError::IomemError(String::from(
                "reservation manifest range overflow",
            )));
        };
        for &(fs, fe) in &free_ram {
            let s: u64 = res.base.max(fs);
            let e: u64 = res_end.min(fe);
            if s < e {
                candidates.push(
                    PhysicalRange::new(s, e - s, res.kind)
                        .map_err(|err| TopologyError::IomemError(err.to_string()))?,
                );
            }
        }
    }
    Ok(candidates)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finalize_acpi(mut table: Vec<u8>) -> Vec<u8> {
        let len: u32 = table.len() as u32;
        table[4..8].copy_from_slice(&len.to_le_bytes());
        table[9] = 0;
        let mut sum: u8 = 0;
        for &b in &table {
            sum = sum.wrapping_add(b);
        }
        table[9] = 0u8.wrapping_sub(sum);
        table
    }

    fn make_madt(entries: &[(u32, u32, bool)]) -> Vec<u8> {
        let mut t: Vec<u8> = vec![0u8; 44];
        t[0..4].copy_from_slice(b"APIC");
        t[8] = 5;
        t[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
        for &(apic, uid, x2) in entries {
            if !x2 && apic < 0xFF {
                t.push(0);
                t.push(8);
                t.push(uid as u8);
                t.push(apic as u8);
                t.extend_from_slice(&1u32.to_le_bytes());
            } else {
                t.push(9);
                t.push(16);
                t.extend_from_slice(&0u16.to_le_bytes());
                t.extend_from_slice(&apic.to_le_bytes());
                t.extend_from_slice(&1u32.to_le_bytes());
                t.extend_from_slice(&uid.to_le_bytes());
            }
        }
        finalize_acpi(t)
    }

    fn make_mcfg(entries: &[(u16, u8, u8, u64)]) -> Vec<u8> {
        let mut t: Vec<u8> = vec![0u8; 44];
        t[0..4].copy_from_slice(b"MCFG");
        t[8] = 1;
        for &(seg, sb, eb, base) in entries {
            t.extend_from_slice(&base.to_le_bytes());
            t.extend_from_slice(&seg.to_le_bytes());
            t.push(sb);
            t.push(eb);
            t.extend_from_slice(&0u32.to_le_bytes());
        }
        finalize_acpi(t)
    }

    /// Builds a rich hybrid SMT + sparse-CPU + dual-segment + multifunction-group + nested-bridge
    /// in-memory snapshot satisfying acceptance tests 1..12.
    fn make_rich_snapshot() -> (MemorySnapshot, Vec<u8>, Vec<u8>) {
        let mut snap: MemorySnapshot = MemorySnapshot::new();
        // Hybrid CPUs:
        // - Core (0, 0): Linux CPU 0 (APIC 0, UID 0) + CPU 1 (APIC 1, UID 1) [2-thread host P-core]
        // - Core (0, 5): Linux CPU 10 (APIC 10, UID 5) + CPU 11 (APIC 11, UID 6) [2-thread P-core]
        // - Core (0, 8): Linux CPU 12 (APIC 34, UID 7) [1-thread E-core, sparse APIC != CPU ID!]
        snap.add_file("sys/devices/system/cpu/present", "0-1,10-12\n");
        snap.add_file("sys/devices/system/cpu/online", "0-1,10-12\n");
        let cpu_specs: [(u32, u32, u32, &str); 5] = [
            (0, 0, 0, "0-1"),
            (1, 0, 0, "0-1"),
            (10, 0, 5, "10-11"),
            (11, 0, 5, "10-11"),
            (12, 0, 8, "12"),
        ];
        for (id, pkg, core, sibs) in cpu_specs {
            snap.add_file(
                format!("sys/devices/system/cpu/cpu{id}/topology/physical_package_id"),
                format!("{pkg}\n"),
            );
            snap.add_file(
                format!("sys/devices/system/cpu/cpu{id}/topology/core_id"),
                format!("{core}\n"),
            );
            snap.add_file(
                format!("sys/devices/system/cpu/cpu{id}/topology/core_cpus_list"),
                format!("{sibs}\n"),
            );
        }
        snap.add_file(
            "proc/cpuinfo",
            "processor\t: 0\napicid\t\t: 0\n\n\
             processor\t: 1\napicid\t\t: 1\n\n\
             processor\t: 10\napicid\t\t: 10\n\n\
             processor\t: 11\napicid\t\t: 11\n\n\
             processor\t: 12\napicid\t\t: 34\n",
        );

        // Nested PCI bridges: root port 0000:00:01.0 -> switch 0000:02:00.0 -> GPU 0000:03:00.0 + Audio 0000:03:00.1
        // Plus disjoint bus 0000:08:00.0 and second segment 0001:03:00.0.
        let empty_res: &str =
            "0x0 0x0 0x0\n0x0 0x0 0x0\n0x0 0x0 0x0\n0x0 0x0 0x0\n0x0 0x0 0x0\n0x0 0x0 0x0\n";
        snap.add_file("sys/bus/pci/devices/0000:00:01.0/resource", empty_res);
        snap.add_file(
            "sys/bus/pci/devices/0000:00:01.0/bridge_windows",
            "0xd0000000 0xd1ffffff 0x00000200\n0x1000000000 0x103fffffff 0x00102200\n",
        );
        snap.add_file("sys/bus/pci/devices/0000:02:00.0/resource", empty_res);
        snap.add_file(
            "sys/bus/pci/devices/0000:02:00.0/bridge_windows",
            "0xd0000000 0xd1ffffff 0x00000200\n0x1000000000 0x103fffffff 0x00102200\n",
        );
        snap.add_symlink("sys/bus/pci/devices/0000:02:00.0/parent", "../0000:00:01.0");

        // GPU 0000:03:00.0 has a 32-bit BAR at 0xD000_0000 (16 MiB) + 64-bit prefetchable BAR at 0x10_0000_0000 (256 MiB)
        // AND a 64-bit-capable BAR assigned below 4 GiB (0xD100_0000, 16 KiB) -> must classify as Mem32!
        snap.add_file("sys/bus/pci/devices/0000:03:00.0/class", "0x030000\n");
        snap.add_file(
            "sys/bus/pci/devices/0000:03:00.0/resource",
            "0x00000000d0000000 0x00000000d0ffffff 0x00040200\n\
             0x0000001000000000 0x000000100fffffff 0x0014220c\n\
             0x00000000d1000000 0x00000000d1003fff 0x00140204\n\
             0x0 0x0 0x0\n0x0 0x0 0x0\n0x0 0x0 0x0\n",
        );
        snap.add_symlink("sys/bus/pci/devices/0000:03:00.0/parent", "../0000:02:00.0");
        snap.add_symlink(
            "sys/bus/pci/devices/0000:03:00.0/iommu_group",
            "../../../kernel/iommu_groups/18",
        );
        snap.add_file(
            "sys/bus/pci/devices/0000:03:00.1/resource",
            "0x00000000d1004000 0x00000000d1007fff 0x00040200\n\
             0x0 0x0 0x0\n0x0 0x0 0x0\n0x0 0x0 0x0\n0x0 0x0 0x0\n0x0 0x0 0x0\n",
        );
        snap.add_symlink("sys/bus/pci/devices/0000:03:00.1/parent", "../0000:02:00.0");
        snap.add_symlink(
            "sys/bus/pci/devices/0000:03:00.1/iommu_group",
            "../../../kernel/iommu_groups/18",
        );
        snap.add_file("sys/kernel/iommu_groups/18/devices/0000:03:00.0", "");
        snap.add_file("sys/kernel/iommu_groups/18/devices/0000:03:00.1", "");

        // Disjoint bus 0000:08:00.0 (group 19) behind root port 0000:00:02.0 + second segment 0001:03:00.0 (group 20) behind 0001:00:01.0.
        snap.add_file("sys/bus/pci/devices/0000:00:02.0/resource", empty_res);
        snap.add_file(
            "sys/bus/pci/devices/0000:00:02.0/bridge_windows",
            "0xd4000000 0xd40fffff 0x00000200\n",
        );
        snap.add_file(
            "sys/bus/pci/devices/0000:08:00.0/resource",
            "0x00000000d4000000 0x00000000d4003fff 0x00040200\n\
             0x0 0x0 0x0\n0x0 0x0 0x0\n0x0 0x0 0x0\n0x0 0x0 0x0\n0x0 0x0 0x0\n",
        );
        snap.add_symlink("sys/bus/pci/devices/0000:08:00.0/parent", "../0000:00:02.0");
        snap.add_symlink(
            "sys/bus/pci/devices/0000:08:00.0/iommu_group",
            "../../../kernel/iommu_groups/19",
        );
        snap.add_file("sys/kernel/iommu_groups/19/devices/0000:08:00.0", "");

        snap.add_file("sys/bus/pci/devices/0001:00:01.0/resource", empty_res);
        snap.add_file(
            "sys/bus/pci/devices/0001:00:01.0/bridge_windows",
            "0xd5000000 0xd50fffff 0x00000200\n",
        );
        snap.add_file(
            "sys/bus/pci/devices/0001:03:00.0/resource",
            "0x00000000d5000000 0x00000000d5003fff 0x00040200\n\
             0x0 0x0 0x0\n0x0 0x0 0x0\n0x0 0x0 0x0\n0x0 0x0 0x0\n0x0 0x0 0x0\n",
        );
        snap.add_symlink("sys/bus/pci/devices/0001:03:00.0/parent", "../0001:00:01.0");
        snap.add_symlink(
            "sys/bus/pci/devices/0001:03:00.0/iommu_group",
            "../../../kernel/iommu_groups/20",
        );
        snap.add_file("sys/kernel/iommu_groups/20/devices/0001:03:00.0", "");

        // Hierarchical proc/iomem with kernel code child subtracted from System RAM,
        // plus dedicated ACPI reclaimable region at 0x7F00_0000..0x7F10_0000.
        snap.add_file(
            "proc/iomem",
            concat!(
                "00001000-0009ffff : System RAM\n",
                "7f000000-7f0fffff : System RAM\n",
                "7f100000-7f103fff : System RAM\n",
                "100000000-4ffffffff : System RAM\n",
                "  100000000-101ffffff : Kernel code\n",
                "  200000000-3ffffffff : SideKernel Reserved Pool\n",
            ),
        );

        let madt: Vec<u8> = make_madt(&[
            (0, 0, false),
            (1, 1, false),
            (10, 5, false),
            (11, 6, false),
            (34, 7, false),
        ]);
        let mcfg: Vec<u8> = make_mcfg(&[(0, 0, 15, 0xE000_0000), (1, 0, 15, 0xF000_0000)]);
        (snap, mcfg, madt)
    }

    #[test]
    fn acceptance_sparse_hybrid_smt_multifunction_nested_bridges_and_plan_conversion() {
        let (snap, mcfg, madt): (MemorySnapshot, Vec<u8>, Vec<u8>) = make_rich_snapshot();
        let manifest: ReservationManifest = ReservationManifest {
            reserved_ranges: vec![
                PhysicalRange::new(0x1_0000_0000, 0x1_0000_0000, MemoryKind::UsableRam)
                    .expect("res"),
                PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam)
                    .expect("low_res"),
                PhysicalRange::new(0x7F00_0000, 0x0010_0000, MemoryKind::AcpiReclaim)
                    .expect("acpi_res"),
                PhysicalRange::new(0x7F10_0000, 0x2000, MemoryKind::ClockNvs).expect("nvs_res"),
                PhysicalRange::new(0x7F10_2000, 0x2000, MemoryKind::ClockRuntime).expect("rt_res"),
            ],
        };
        let pm: PrivateMemoryLayout = PrivateMemoryLayout {
            epoch: 1,
            clock: Some(sidekernel_partition::ClockMemoryLayout {
                acpi_snapshot_phys: 0x7F10_0000,
                acpi_mailbox_phys: 0x7F10_1000,
                uefi_snapshot_phys: 0x7F10_2000,
                uefi_mailbox_phys: 0x7F10_3000,
            }),
            display: None,
            reset_mailbox_phys: None,
            nvram_store_phys: None,
            smbios3_table_phys: None,
            phantom_ioapic_phys: None,
        };
        let topo: HostTopology =
            parse_host_topology_from_reader(&snap, &mcfg, &madt, &manifest).expect("parse topo");

        // 1. Sparse CPU 12 -> APIC 34 -> ACPI UID 7 (NEVER inferred from Linux CPU ID!).
        let cpu12: &HostCpu = topo.cpus.get(&12).expect("cpu12");
        assert_eq!(cpu12.apic_id, 34);
        assert_eq!(cpu12.acpi_uid, 7);
        // 2. Hybrid topology: core (0,5) has 2 threads, core (0,8) has 1 thread.
        assert_eq!(topo.cpus.get(&10).expect("10").smt_siblings.len(), 2);
        assert_eq!(cpu12.smt_siblings.len(), 1);
        // 8. 64-bit-capable BAR assigned below 4 GiB (index 2 on GPU) uses Mem32 forwarding class!
        let gpu: &HostPciFunction = topo.pci.get(&(0, 3, 0)).expect("gpu");
        assert!(gpu.bars[2].cap_64bit);
        assert_eq!(gpu.bars[2].assigned_space, MemorySpaceKind::Mem32);
        // Candidate pool subtracted Kernel code [0x1_0000_0000..0x1_0200_0000) -> starts at 0x1_0200_0000!
        assert_eq!(topo.candidate_pools.len(), 5);
        assert_eq!(topo.candidate_pools[0].base, 0x1_0200_0000);
        assert_eq!(topo.candidate_pools[0].length, 0x0_FE00_0000);

        let ram: PhysicalRange =
            PhysicalRange::new(0x1_1000_0000, 0x0_8000_0000, MemoryKind::UsableRam).expect("ram");
        let low: PhysicalRange =
            PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam)
                .expect("low");
        let acpi: PhysicalRange =
            PhysicalRange::new(0x7F00_0000, 0x0010_0000, MemoryKind::AcpiReclaim).expect("acpi");

        // 3. Selecting only one SMT sibling (CPU 10 without CPU 11) MUST reject!
        assert!(
            build_partition_plan_from_topology(
                &topo,
                PartitionSelection {
                    linux_cpus: vec![10],
                    pci_bdfs: vec![(0, 3, 0), (0, 3, 1)],
                    ram: vec![ram],
                    low_memory: vec![low],
                    acpi_reclaim: acpi,
                    dma_ranges: vec![ram],
                    private_memory: Some(pm),
                    direct_physical_msi: true,
                },
            )
            .is_err()
        );

        // 7. Selecting GPU without sibling HDMI audio MUST reject incomplete IOMMU group!
        assert!(
            build_partition_plan_from_topology(
                &topo,
                PartitionSelection {
                    linux_cpus: vec![10, 11],
                    pci_bdfs: vec![(0, 3, 0)],
                    ram: vec![ram],
                    low_memory: vec![low],
                    acpi_reclaim: acpi,
                    dma_ranges: vec![ram],
                    private_memory: Some(pm),
                    direct_physical_msi: true,
                },
            )
            .is_err()
        );

        // 5, 6, 12. Full end-to-end conversion with disjoint buses 3 & 8 + segment 1 bus 3!
        let plan: PartitionPlan = build_partition_plan_from_topology(
            &topo,
            PartitionSelection {
                linux_cpus: vec![10, 11, 12],
                pci_bdfs: vec![(0, 3, 0), (0, 3, 1), (0, 8, 0), (1, 3, 0)],
                ram: vec![ram],
                low_memory: vec![low],
                acpi_reclaim: acpi,
                dma_ranges: vec![ram],
                private_memory: Some(pm),
                direct_physical_msi: true,
            },
        )
        .expect("end-to-end validated PartitionPlan");
        assert_eq!(plan.pci_roots.len(), 3);
        // Globally unique UIDs across seg 0 bus 3, seg 0 bus 8, seg 1 bus 3!
        assert_eq!(plan.pci_roots[0].acpi_uid, 1);
        assert_eq!(plan.pci_roots[1].acpi_uid, 2);
        assert_eq!(plan.pci_roots[2].acpi_uid, 3);
        assert_eq!(plan.pci_roots[0].start_bus, 3);
        assert_eq!(plan.pci_roots[1].start_bus, 8);
        assert_eq!(plan.pci_roots[2].segment, 1);
        assert_eq!(plan.pci_roots[2].start_bus, 3);
    }

    #[test]
    fn acceptance_x2apic_bridge_gap_malformed_and_escaping_symlink_rejections() {
        // 4. x2APIC ID 300 parses cleanly and fails direct-MSI planning (passes non-direct!).
        let (mut snap, mcfg, _): (MemorySnapshot, Vec<u8>, Vec<u8>) = make_rich_snapshot();
        snap.add_file(
            "proc/cpuinfo",
            "processor\t: 0\napicid\t\t: 0\n\n\
             processor\t: 1\napicid\t\t: 1\n\n\
             processor\t: 10\napicid\t\t: 10\n\n\
             processor\t: 11\napicid\t\t: 11\n\n\
             processor\t: 12\napicid\t\t: 300\n",
        );
        let x2_madt: Vec<u8> = make_madt(&[
            (0, 0, false),
            (1, 1, false),
            (10, 5, false),
            (11, 6, false),
            (300, 7, true),
        ]);
        let full_manifest: ReservationManifest = ReservationManifest {
            reserved_ranges: vec![
                PhysicalRange::new(0x1_1000_0000, 0x0_8000_0000, MemoryKind::UsableRam)
                    .expect("ram_m"),
                PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam)
                    .expect("low_m"),
                PhysicalRange::new(0x7F00_0000, 0x0010_0000, MemoryKind::AcpiReclaim)
                    .expect("acpi_m"),
                PhysicalRange::new(0x7F10_0000, 0x2000, MemoryKind::ClockNvs).expect("nvs_m"),
                PhysicalRange::new(0x7F10_2000, 0x2000, MemoryKind::ClockRuntime).expect("rt_m"),
            ],
        };
        let pm: PrivateMemoryLayout = PrivateMemoryLayout {
            epoch: 1,
            clock: Some(sidekernel_partition::ClockMemoryLayout {
                acpi_snapshot_phys: 0x7F10_0000,
                acpi_mailbox_phys: 0x7F10_1000,
                uefi_snapshot_phys: 0x7F10_2000,
                uefi_mailbox_phys: 0x7F10_3000,
            }),
            display: None,
            reset_mailbox_phys: None,
            nvram_store_phys: None,
            smbios3_table_phys: None,
            phantom_ioapic_phys: None,
        };
        let topo: HostTopology =
            parse_host_topology_from_reader(&snap, &mcfg, &x2_madt, &full_manifest)
                .expect("x2apic parses");
        assert_eq!(topo.cpus.get(&12).expect("12").apic_id, 300);
        let ram: PhysicalRange =
            PhysicalRange::new(0x1_1000_0000, 0x0_8000_0000, MemoryKind::UsableRam).expect("ram");
        let low: PhysicalRange =
            PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam)
                .expect("low");
        let acpi: PhysicalRange =
            PhysicalRange::new(0x7F00_0000, 0x0010_0000, MemoryKind::AcpiReclaim).expect("acpi");
        // P0-5: Empty ReservationManifest MUST reject plan creation!
        let empty_topo: HostTopology = parse_host_topology_from_reader(
            &snap,
            &mcfg,
            &x2_madt,
            &ReservationManifest::default(),
        )
        .expect("parses");
        assert!(
            build_partition_plan_from_topology(
                &empty_topo,
                PartitionSelection {
                    linux_cpus: vec![12],
                    pci_bdfs: Vec::<PciBdf>::new(),
                    ram: vec![ram],
                    low_memory: vec![low],
                    acpi_reclaim: acpi,
                    dma_ranges: vec![ram],
                    private_memory: Some(pm),
                    direct_physical_msi: false,
                },
            )
            .is_err()
        );
        assert!(
            build_partition_plan_from_topology(
                &topo,
                PartitionSelection {
                    linux_cpus: vec![12],
                    pci_bdfs: Vec::<PciBdf>::new(),
                    ram: vec![ram],
                    low_memory: vec![low],
                    acpi_reclaim: acpi,
                    dma_ranges: vec![ram],
                    private_memory: Some(pm),
                    direct_physical_msi: true,
                },
            )
            .is_err()
        );
        assert!(
            build_partition_plan_from_topology(
                &topo,
                PartitionSelection {
                    linux_cpus: vec![12],
                    pci_bdfs: Vec::<PciBdf>::new(),
                    ram: vec![ram],
                    low_memory: vec![low],
                    acpi_reclaim: acpi,
                    dma_ranges: vec![ram],
                    private_memory: Some(pm),
                    direct_physical_msi: false,
                },
            )
            .is_ok()
        );

        // 9. R7-P2-06: Ancestor bridge gap prevents BAR coverage (with valid ReservationManifest,
        //    asserting specifically `TopologyError::PciTopology`, never candidate-pool error!).
        let (mut gap_snap, mcfg, madt): (MemorySnapshot, Vec<u8>, Vec<u8>) = make_rich_snapshot();
        gap_snap.add_file(
            "sys/bus/pci/devices/0000:00:01.0/bridge_windows",
            "0xd0000000 0xd07fffff 0x00000200\n", // Truncated root port window!
        );
        let gap_manifest: ReservationManifest = ReservationManifest {
            reserved_ranges: vec![
                ram,
                low,
                acpi,
                PhysicalRange::new(0x7F10_0000, 0x2000, MemoryKind::ClockNvs).expect("nvs"),
                PhysicalRange::new(0x7F10_2000, 0x2000, MemoryKind::ClockRuntime).expect("rt"),
            ],
        };
        let gap_topo: HostTopology =
            parse_host_topology_from_reader(&gap_snap, &mcfg, &madt, &gap_manifest)
                .expect("parses");
        let gap_err: TopologyError = build_partition_plan_from_topology(
            &gap_topo,
            PartitionSelection {
                linux_cpus: vec![10, 11],
                pci_bdfs: vec![(0, 3, 0), (0, 3, 1)],
                ram: vec![ram],
                low_memory: vec![low],
                acpi_reclaim: acpi,
                dma_ranges: vec![ram],
                private_memory: Some(pm),
                direct_physical_msi: true,
            },
        )
        .expect_err("truncated ancestor bridge window MUST fail");
        assert!(matches!(gap_err, TopologyError::PciTopology(_)));

        // 10. Redacted proc/iomem, corrupt MADT checksum, and inconsistent IOMMU group fail with typed errors.
        let (mut bad_iomem, mcfg, madt): (MemorySnapshot, Vec<u8>, Vec<u8>) = make_rich_snapshot();
        bad_iomem.add_file("proc/iomem", "00000000-00000000 : System RAM\n");
        assert!(matches!(
            parse_host_topology_from_reader(
                &bad_iomem,
                &mcfg,
                &madt,
                &ReservationManifest::default()
            ),
            Err(TopologyError::IomemError(_))
        ));
        let mut bad_madt: Vec<u8> = madt.clone();
        bad_madt[9] ^= 0xFF;
        assert!(matches!(
            parse_host_topology_from_reader(
                &snap,
                &mcfg,
                &bad_madt,
                &ReservationManifest::default()
            ),
            Err(TopologyError::MalformedAcpi { table: "MADT", .. })
        ));

        // 11. Escaping symlink rejected!
        let (mut esc_snap, mcfg, madt): (MemorySnapshot, Vec<u8>, Vec<u8>) = make_rich_snapshot();
        esc_snap.add_symlink(
            "sys/bus/pci/devices/0000:03:00.0/iommu_group",
            "../../../../../../etc/passwd",
        );
        assert!(matches!(
            parse_host_topology_from_reader(
                &esc_snap,
                &mcfg,
                &madt,
                &ReservationManifest::default()
            ),
            Err(TopologyError::EscapingPath(_))
        ));

        // 12. R8-P1-12: Duplicate APIC ID across distinct Linux CPUs rejected globally even when
        //     only one of the two CPUs would be selected!
        let (mut dup_apic_snap, mcfg, madt): (MemorySnapshot, Vec<u8>, Vec<u8>) =
            make_rich_snapshot();
        let bad_cpuinfo: String = dup_apic_snap
            .read_to_string(Path::new("proc/cpuinfo"))
            .expect("cpuinfo")
            .replace(
                "processor\t: 11\napicid\t\t: 11",
                "processor\t: 11\napicid\t\t: 10",
            );
        assert!(bad_cpuinfo.contains("processor\t: 11\napicid\t\t: 10"));
        dup_apic_snap.add_file("proc/cpuinfo", bad_cpuinfo.as_str());
        let dup_err: TopologyError = parse_host_topology_from_reader(
            &dup_apic_snap,
            &mcfg,
            &madt,
            &ReservationManifest::default(),
        )
        .expect_err("duplicate APIC ID across distinct Linux CPUs MUST fail");
        assert!(matches!(dup_err, TopologyError::CpuTopology(_)));

        // 13. R8-P2-08: Adjacent same-space BAR windows on an integrated bus-0 endpoint succeed
        //     via union-coverage validation (whereas a gap between BARs still fails!).
        let adj_wins: Vec<PciApertureWindow> = vec![
            PciApertureWindow {
                base: 0xD100_0000,
                length: 0x0010_0000,
                space: MemorySpaceKind::Mem32,
            },
            PciApertureWindow {
                base: 0xD110_0000,
                length: 0x0010_0000,
                space: MemorySpaceKind::Mem32,
            },
        ];
        let coalesced: PhysicalRange =
            PhysicalRange::new(0xD100_0000, 0x0020_0000, MemoryKind::Reserved).expect("coal");
        assert!(windows_cover_range_union(
            &adj_wins,
            MemorySpaceKind::Mem32,
            coalesced
        ));
        let gapped_wins: Vec<PciApertureWindow> = vec![
            PciApertureWindow {
                base: 0xD100_0000,
                length: 0x0008_0000,
                space: MemorySpaceKind::Mem32,
            },
            PciApertureWindow {
                base: 0xD110_0000,
                length: 0x0010_0000,
                space: MemorySpaceKind::Mem32,
            },
        ];
        assert!(!windows_cover_range_union(
            &gapped_wins,
            MemorySpaceKind::Mem32,
            coalesced
        ));

        // 14. R8-P2-09: Partition validation errors preserve their real category (NOT CpuTopology)!
        let bad_priv_err: TopologyError = build_partition_plan_from_topology(
            &topo,
            PartitionSelection {
                linux_cpus: vec![10, 11],
                pci_bdfs: vec![(0, 3, 0), (0, 3, 1)],
                ram: vec![ram],
                low_memory: vec![low],
                acpi_reclaim: acpi,
                dma_ranges: vec![ram],
                private_memory: None, // Missing ClockMemoryLayout under Windows-strict TimerPolicy::default()!
                direct_physical_msi: true,
            },
        )
        .expect_err("missing private clock under default TimerPolicy MUST fail");
        assert!(matches!(
            bad_priv_err,
            TopologyError::PartitionValidation(_)
        ));

        let mut zero_epoch_pm: PrivateMemoryLayout = pm;
        zero_epoch_pm.epoch = 0;
        let zero_epoch_err: TopologyError = build_partition_plan_from_topology(
            &topo,
            PartitionSelection {
                linux_cpus: vec![10, 11],
                pci_bdfs: vec![(0, 3, 0), (0, 3, 1)],
                ram: vec![ram],
                low_memory: vec![low],
                acpi_reclaim: acpi,
                dma_ranges: vec![ram],
                private_memory: Some(zero_epoch_pm),
                direct_physical_msi: true,
            },
        )
        .expect_err("zero private_memory epoch MUST fail with PartitionValidation");
        assert!(matches!(
            zero_epoch_err,
            TopologyError::PartitionValidation(_)
        ));
    }
}
