//! Deterministic in-memory kernel lease & fault-injection simulator.
//!
//! Enforces every kernel safety invariant purely in software:
//! 1. `RUNNING` implies every touched IOMMU group matches the exact authoritative BDF set.
//! 2. `RUNNING` implies active DMA mappings equal the explicit leased DMA allowlist (never
//!    implicit all-RAM, never ACPI reclaim, never host RAM), compared strictly per `MemoryKind`.
//! 3. `START` dispatches strictly from the generation-bound `StagedDispatchImage` whose complete
//!    physical allocation extents are covered by the union of leased `UsableRam` slices.
//! 4. `RELEASE` preflights all checks (including generation increment) BEFORE mutating any CPU slot,
//!    and is allowed ONLY from `Configuring` or `Stopped`.
//! 5. Timeout, FLR failure, or FD close during `Running` NEVER silently releases resources.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

use sidekernel_partition::{MemoryKind, PhysicalRange};

use crate::abi::{
    SK_RAM_FLAG_ALLOW_DMA, SK_RAM_FLAGS_KNOWN, SK_RAM_KIND_ACPI_RECLAIM, SK_RAM_KIND_CLOCK_NVS,
    SK_RAM_KIND_CLOCK_RUNTIME, SK_RAM_KIND_DISPLAY_RING, SK_RAM_KIND_LOW_CONVENTIONAL,
    SK_RAM_KIND_MASK, SK_RAM_KIND_USABLE, SkCpu, SkId, SkImage, SkPci, SkRam, SkState,
};
use crate::lifecycle::{CpuParkState, ParkSlot, SessionState, UapiError};

/// Authoritative PCI BDF key `(segment, bus, devfn)`.
pub type PciBdf = (u16, u8, u8);

/// Immutable kernel-parsed dispatch manifest bound to a session generation by `SK_STAGE`.
///
/// Carries both entry registers and complete physical allocation extents (`staged_ranges`) so
/// `SK_PARK` validates full coverage against the union of leased `UsableRam` slices (not just
/// single-byte or single-page probes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedDispatchImage {
    /// Host Linux logical CPU ID expected as partition BSP.
    pub bsp_linux_cpu: u32,
    /// Physical APIC ID expected as partition BSP.
    pub bsp_apic_id: u32,
    /// Physical x86_64 entry point of the Universal Payload ELF.
    pub entry_phys: u64,
    /// 16-byte-aligned physical top of initial BSP stack.
    pub stack_top_phys: u64,
    /// 4 KiB-aligned physical address of identity-mapped PML4 root.
    pub cr3_phys: u64,
    /// 8-byte-aligned physical address of the PI HOB list.
    pub hob_phys: u64,
    /// Complete list of `UsableRam` physical allocations that must be 100% covered by leased RAM
    /// (ELF segments, firmware volumes, stack, page tables, HOB pool, and selected EDK II workspace).
    pub staged_ranges: Vec<PhysicalRange>,
}

/// Injectable failure points for deterministic rollback and quarantine unit tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FaultPoint {
    /// Fail during `SK_ADD_PCI` (e.g. IOMMU domain attach error, default `-5` / `-EIO`).
    FailPciAttach,
    /// Fail during `SK_ADD_PCI` with an explicit negative Linux errno (R6-01).
    FailPciAttachErrno { errno: i32 },
    /// Simulate a CPU failing to acknowledge parking during `SK_PARK`.
    TimeoutOnPark {
        /// APIC ID that refuses to park.
        apic_id: u32,
    },
    /// Simulate a complete `SK_PARK` effect result (status-only failure and/or multi-APIC timeouts).
    ParkFault {
        /// Effect driver status (`0` if derived from `timeout_apics`, negative errno on failure).
        status: i32,
        /// Set of APIC IDs that refuse to park.
        apic_ids: BTreeSet<u32>,
    },
    /// Simulate a CPU hanging and failing to return during `SK_STOP`.
    TimeoutOnStop {
        /// APIC ID that stays stuck in Ring-0.
        apic_id: u32,
    },
    /// Simulate a PCI Function-Level Reset failure during `SK_STOP`, forcing quarantine.
    FailFlr,
    /// Simulate a complete STOP effect outcome matching `struct sk_effect_result` (R6-01).
    CombinedStop {
        /// Whether VT-d / AMD-Vi DMA fencing actually completed.
        dma_fenced: bool,
        /// When true, `confirmed_returned_apics` explicitly specifies positively confirmed CPUs.
        has_explicit_return_mask: bool,
        /// Set of APIC IDs positively confirmed returned (used when `has_explicit_return_mask`).
        confirmed_returned_apics: BTreeSet<u32>,
        /// Set of APIC IDs that timed out returning from Ring-0.
        timeout_apics: BTreeSet<u32>,
        /// Whether PCI Function-Level Reset failed.
        flr_failed: bool,
        /// Optional negative errno returned by the effect driver (`0` if derived from flags).
        status: i32,
    },
    /// Fail during `SK_RELEASE` with explicit negative Linux errno (R6-01).
    FailRelease { errno: i32 },
}

/// Shared capacity limits matching `kernel/sidekernel_state.h` (`SK_MAX_*`).
pub const SK_MAX_CPUS: usize = 64;
pub const SK_MAX_RAM_POOLS: usize = 16;
pub const SK_MAX_RAM_LEASES: usize = 64;
pub const SK_MAX_PCI_GROUPS: usize = 32;
pub const SK_MAX_GROUP_MEMBERS: usize = 16;
pub const SK_MAX_PCI_LEASES: usize = 64;
pub const SK_MAX_STAGED_RANGES: usize = 32;

/// Deterministic software model of one open `/dev/sidekernel` partition session FD.
#[derive(Debug)]
pub struct SimulatedKernelSession {
    /// Unique monotonic session incarnation identifier (`R9-P1-06`, mirroring C `sk_session.session_id`).
    session_id: u64,
    generation: u64,
    state: SessionState,
    /// Generations that completed a fenced `Running -> Stopped` transition (`R9-P1-06`).
    fenced_stopped_generations: BTreeSet<u64>,
    /// Generations that completed full `Running -> Stopped (DMA fenced) -> Released` reclamation (`R9-P1-06`).
    reclaimed_running_generations: BTreeSet<u64>,
    /// True when FD closed while `Running` or `Quarantined` (retained in kernel owner registry).
    orphaned: bool,
    /// Whether physical-destination direct MSI (`apic_id < 0xFF`) is required.
    direct_physical_msi: bool,
    /// Optional authoritative host CPU map (`linux_cpu -> apic_id`); if non-empty, `SK_ADD_CPU` checks exact pair.
    host_cpus: BTreeMap<u32, u32>,
    /// Authoritative host IOMMU topology: `iommu_group -> exact set of member BDFs`.
    host_iommu_groups: BTreeMap<u32, BTreeSet<PciBdf>>,
    /// Kernel-registered page-aligned physical RAM pools: `pool_id -> PhysicalRange`.
    ram_pools: BTreeMap<u32, PhysicalRange>,
    /// Active CPU park slots keyed deterministically by physical APIC ID.
    cpus: BTreeMap<u32, ParkSlot>,
    /// Authoritative `apic_id -> linux_cpu_id` mapping for leased CPUs.
    cpu_linux_ids: BTreeMap<u32, u32>,
    /// Leased physical RAM regions.
    leased_ram: Vec<PhysicalRange>,
    /// Explicit DMA allowlist populated strictly by `SK_RAM_FLAG_ALLOW_DMA` slices.
    dma_allowlist: Vec<PhysicalRange>,
    /// Leased PCI devices keyed by `(seg, bus, devfn) -> iommu_group`.
    leased_pci: BTreeMap<PciBdf, u32>,
    /// Active DMA mappings attached to the IOMMU paging domain.
    dma_mappings: Vec<PhysicalRange>,
    /// True once DMA mappings are active in the IOMMU paging domain.
    dma_active: bool,
    /// Immutable dispatch manifest bound by `SK_STAGE` to `(generation, manifest)`.
    staged_image: Option<(u64, StagedDispatchImage)>,
    /// Simulated fault injection hook.
    fault: Option<FaultPoint>,
    /// Optional secondary RELEASE fault errno for compound `on_fd_close()` (R7-P1-08).
    release_fault_errno: Option<i32>,
    /// Last negative errno recorded.
    last_error: i32,
    /// True once `try_with_initial_generation` has been invoked (strictly single-use).
    initial_generation_configured: bool,
}

impl SimulatedKernelSession {
    /// Creates a new configuring session with initial generation 1 and `direct_physical_msi = true`.
    ///
    /// Validates that every registered pool is 4 KiB page-aligned and that `LowConventionalRam`
    /// pools lie strictly inside `[0x1000, 0xA0000)`.
    pub fn try_new(
        host_iommu_groups: BTreeMap<u32, BTreeSet<PciBdf>>,
        ram_pools: BTreeMap<u32, PhysicalRange>,
    ) -> Result<Self, UapiError> {
        if ram_pools.len() > SK_MAX_RAM_POOLS || host_iommu_groups.len() > SK_MAX_PCI_GROUPS {
            return Err(UapiError::OperationFailed(String::from(
                "topology exceeds SK_MAX_RAM_POOLS or SK_MAX_PCI_GROUPS",
            )));
        }
        for (&gid, members) in &host_iommu_groups {
            if members.len() > SK_MAX_GROUP_MEMBERS {
                return Err(UapiError::OperationFailed(format!(
                    "IOMMU group {gid} exceeds SK_MAX_GROUP_MEMBERS"
                )));
            }
        }
        for (&pool_id, pool) in &ram_pools {
            pool.validate()
                .map_err(|e| UapiError::OperationFailed(format!("pool {pool_id}: {e}")))?;
            if !pool.is_page_aligned() {
                return Err(UapiError::OperationFailed(format!(
                    "registered RAM pool {pool_id} must be 4 KiB page aligned"
                )));
            }
            if pool.kind == MemoryKind::LowConventionalRam
                && (pool.base < 0x1000 || pool.end_exclusive() > 0x000A_0000)
            {
                return Err(UapiError::OperationFailed(format!(
                    "low conventional RAM pool {pool_id} must lie inside [0x1000, 0xA0000)"
                )));
            }
        }
        let session_id: u64 = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
        Ok(Self {
            session_id,
            generation: 1,
            state: SessionState::Configuring,
            fenced_stopped_generations: BTreeSet::<u64>::new(),
            reclaimed_running_generations: BTreeSet::<u64>::new(),
            orphaned: false,
            direct_physical_msi: true,
            host_cpus: BTreeMap::<u32, u32>::new(),
            host_iommu_groups,
            ram_pools,
            cpus: BTreeMap::<u32, ParkSlot>::new(),
            cpu_linux_ids: BTreeMap::<u32, u32>::new(),
            leased_ram: Vec::<PhysicalRange>::new(),
            dma_allowlist: Vec::<PhysicalRange>::new(),
            leased_pci: BTreeMap::<PciBdf, u32>::new(),
            dma_mappings: Vec::<PhysicalRange>::new(),
            dma_active: false,
            staged_image: None,
            fault: None,
            release_fault_errno: None,
            last_error: 0,
            initial_generation_configured: false,
        })
    }

    /// Convenience constructor for validated test topologies (panics only if test pools are invalid).
    pub fn new(
        host_iommu_groups: BTreeMap<u32, BTreeSet<PciBdf>>,
        ram_pools: BTreeMap<u32, PhysicalRange>,
    ) -> Self {
        Self::try_new(host_iommu_groups, ram_pools)
            .expect("registered simulator RAM pools must be page aligned and valid")
    }

    /// Configures whether direct physical-destination MSI (`apic_id < 0xFF`) is enforced.
    pub fn with_direct_physical_msi(mut self, enabled: bool) -> Self {
        self.direct_physical_msi = enabled;
        self
    }

    /// Configures an authoritative host CPU map (`linux_cpu -> apic_id`) validated by `SK_ADD_CPU`.
    pub fn with_host_cpus(mut self, host_cpus: BTreeMap<u32, u32>) -> Self {
        self.host_cpus = host_cpus;
        self
    }

    /// Sets the initial generation ONLY on a brand-new, untouched `Configuring` session (`R9-P1-06`).
    ///
    /// Rejects `generation == 0` and rejects any session that has already added resources, staged
    /// an image, transitioned out of `Configuring`, or recorded incarnation history!
    pub fn try_with_initial_generation(mut self, generation: u64) -> Result<Self, UapiError> {
        if generation == 0 {
            return Err(UapiError::OperationFailed(String::from(
                "initial session generation must be non-zero",
            )));
        }
        if self.initial_generation_configured
            || self.state != SessionState::Configuring
            || !self.cpus.is_empty()
            || !self.leased_ram.is_empty()
            || !self.leased_pci.is_empty()
            || self.staged_image.is_some()
            || !self.fenced_stopped_generations.is_empty()
            || !self.reclaimed_running_generations.is_empty()
        {
            return Err(UapiError::InvalidState {
                from: self.state,
                op: "try_with_initial_generation",
            });
        }
        self.generation = generation;
        self.initial_generation_configured = true;
        Ok(self)
    }

    /// Returns the unique monotonic session identifier (`R9-P1-06`).
    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    /// Returns true ONLY if `generation` actually ran, completed a DMA-fenced `SK_STOP`, AND completed `SK_RELEASE` (`R9-P1-06`).
    pub fn is_incarnation_reclaimed(&self, generation: u64) -> bool {
        self.reclaimed_running_generations.contains(&generation)
    }

    /// Returns true if the session was orphaned by FD close while `Running` or `Quarantined`.
    pub fn is_orphaned(&self) -> bool {
        self.orphaned
    }

    /// Returns the explicit DMA allowlist slices.
    pub fn dma_allowlist(&self) -> &[PhysicalRange] {
        &self.dma_allowlist
    }

    /// Returns all leased `(bdf, iommu_group)` pairs.
    pub fn leased_pci(&self) -> &BTreeMap<PciBdf, u32> {
        &self.leased_pci
    }

    /// Returns all leased `(apic_id, linux_cpu_id, &ParkSlot)` entries in sorted APIC order.
    pub fn leased_cpus_iter(&self) -> impl Iterator<Item = (u32, u32, &ParkSlot)> {
        self.cpus.iter().map(|(&apic, slot): (&u32, &ParkSlot)| {
            let linux_cpu: u32 = self.cpu_linux_ids.get(&apic).copied().unwrap_or(0);
            (apic, linux_cpu, slot)
        })
    }

    /// Returns the bound `(generation, &StagedDispatchImage)` if an image is staged.
    pub fn staged_image(&self) -> Option<(u64, &StagedDispatchImage)> {
        self.staged_image
            .as_ref()
            .map(|(g, m): &(u64, StagedDispatchImage)| (*g, m))
    }

    /// Overrides the current generation for edge-case overflow unit tests.
    #[cfg(test)]
    pub(crate) fn set_generation_for_test(&mut self, generation: u64) {
        self.generation = generation;
    }

    /// Configures a deterministic fault injection point.
    pub fn inject_fault(&mut self, fault: Option<FaultPoint>) {
        self.fault = fault;
    }

    /// Configures an optional secondary RELEASE fault errno for compound `on_fd_close()` (R7-P1-08).
    pub fn inject_release_fault(&mut self, errno: Option<i32>) {
        self.release_fault_errno = errno;
    }

    /// Returns the current `SkState` snapshot (`SK_STATE`).
    pub fn state_snapshot(&self) -> SkState {
        SkState {
            generation: self.generation,
            state: self.state as u32,
            error: self.last_error,
        }
    }

    /// Returns current session state.
    pub fn session_state(&self) -> SessionState {
        self.state
    }

    /// Returns true if DMA mappings are currently active on any leased device.
    pub fn is_dma_active(&self) -> bool {
        self.dma_active
    }

    /// Returns the currently active IOMMU DMA mappings.
    pub fn active_dma_mappings(&self) -> &[PhysicalRange] {
        &self.dma_mappings
    }

    /// Returns the currently leased RAM slices.
    pub fn leased_ram(&self) -> &[PhysicalRange] {
        &self.leased_ram
    }

    /// Returns the current park state for a leased CPU APIC ID.
    pub fn cpu_park_state(&self, apic_id: u32) -> Option<CpuParkState> {
        self.cpus.get(&apic_id).map(ParkSlot::load_state)
    }

    fn check_gen(&self, generation: u64) -> Result<(), UapiError> {
        if generation != self.generation {
            return Err(UapiError::StaleGeneration {
                expected: self.generation,
                got: generation,
            });
        }
        Ok(())
    }

    /// Returns true iff `[base, end_excl)` is completely covered by the merged union of leased
    /// `UsableRam` slices (allowing adjacent leased slices to form one contiguous region).
    fn covered_by_leased_usable_ram(&self, base: u64, end_excl: u64) -> bool {
        if end_excl <= base {
            return false;
        }
        let usable: Vec<PhysicalRange> = self
            .leased_ram
            .iter()
            .copied()
            .filter(|r: &PhysicalRange| r.kind == MemoryKind::UsableRam)
            .collect();
        let Ok(merged) = canonical_intervals(&usable) else {
            return false;
        };
        merged
            .iter()
            .any(|&(s, e): &(u64, u64)| base >= s && end_excl <= e)
    }

    /// `SK_ADD_CPU`: registers a non-zero host logical CPU and physical APIC ID into the session.
    pub fn add_cpu(&mut self, req: SkCpu) -> Result<(), UapiError> {
        self.check_gen(req.generation)?;
        if self.state != SessionState::Configuring {
            return Err(UapiError::InvalidState {
                from: self.state,
                op: "SK_ADD_CPU",
            });
        }
        if self.cpus.len() >= SK_MAX_CPUS {
            return Err(UapiError::OperationFailed(String::from(
                "exceeded SK_MAX_CPUS",
            )));
        }
        if req.cpu == 0 {
            return Err(UapiError::OperationFailed(String::from(
                "host Linux CPU 0 cannot be leased",
            )));
        }
        if self.direct_physical_msi && req.apic >= 0xFF {
            return Err(UapiError::OperationFailed(format!(
                "APIC ID {} >= 255 unsupported when direct_physical_msi is enabled",
                req.apic
            )));
        }
        if req.apic == u32::MAX {
            return Err(UapiError::OperationFailed(String::from(
                "x2APIC broadcast ID 0xFFFFFFFF is invalid",
            )));
        }
        if !self.host_cpus.is_empty() && self.host_cpus.get(&req.cpu) != Some(&req.apic) {
            return Err(UapiError::OperationFailed(format!(
                "(cpu={}, apic={}) does not match authoritative host CPU map",
                req.cpu, req.apic
            )));
        }
        if self.cpus.contains_key(&req.apic) {
            return Err(UapiError::OperationFailed(format!(
                "duplicate APIC ID {}",
                req.apic
            )));
        }
        if self.cpu_linux_ids.values().any(|&c: &u32| c == req.cpu) {
            return Err(UapiError::OperationFailed(format!(
                "duplicate Linux CPU ID {}",
                req.cpu
            )));
        }
        self.cpus.insert(req.apic, ParkSlot::new(req.apic));
        self.cpu_linux_ids.insert(req.apic, req.cpu);
        Ok(())
    }

    /// `SK_ADD_RAM`: leases a page-aligned pool-relative physical memory slice with explicit DMA flag.
    pub fn add_ram(&mut self, req: SkRam) -> Result<(), UapiError> {
        self.check_gen(req.generation)?;
        if self.state != SessionState::Configuring {
            return Err(UapiError::InvalidState {
                from: self.state,
                op: "SK_ADD_RAM",
            });
        }
        if self.leased_ram.len() >= SK_MAX_RAM_LEASES {
            return Err(UapiError::OperationFailed(String::from(
                "exceeded SK_MAX_RAM_LEASES",
            )));
        }
        // P1-9: Require page-aligned offset and non-zero page-aligned length!
        if req.len == 0 || !req.off.is_multiple_of(4096) || !req.len.is_multiple_of(4096) {
            return Err(UapiError::OperationFailed(format!(
                "SK_ADD_RAM offset ({:#x}) and length ({:#x}) must be non-zero and 4 KiB aligned",
                req.off, req.len
            )));
        }
        let flags: u32 = req.kind & !SK_RAM_KIND_MASK;
        if (flags & !SK_RAM_FLAGS_KNOWN) != 0 {
            return Err(UapiError::OperationFailed(format!(
                "unknown SkRam policy flags {flags:#x}"
            )));
        }
        let allow_dma: bool = (flags & SK_RAM_FLAG_ALLOW_DMA) != 0;
        let kind_code: u32 = req.kind & SK_RAM_KIND_MASK;
        let kind: MemoryKind = match kind_code {
            SK_RAM_KIND_USABLE => MemoryKind::UsableRam,
            SK_RAM_KIND_LOW_CONVENTIONAL => MemoryKind::LowConventionalRam,
            SK_RAM_KIND_ACPI_RECLAIM => MemoryKind::AcpiReclaim,
            SK_RAM_KIND_CLOCK_NVS => MemoryKind::ClockNvs,
            SK_RAM_KIND_CLOCK_RUNTIME => MemoryKind::ClockRuntime,
            SK_RAM_KIND_DISPLAY_RING => MemoryKind::DisplayRing,
            _ => {
                return Err(UapiError::OperationFailed(format!(
                    "unknown RAM kind {kind_code}"
                )));
            }
        };
        if allow_dma && !matches!(kind, MemoryKind::UsableRam | MemoryKind::LowConventionalRam) {
            return Err(UapiError::OperationFailed(format!(
                "RAM kind {:?} cannot be marked DMA-allowed",
                kind
            )));
        }
        let pool: PhysicalRange = *self
            .ram_pools
            .get(&req.pool)
            .ok_or_else(|| UapiError::OperationFailed(format!("unknown RAM pool {}", req.pool)))?;
        if pool.kind != kind {
            return Err(UapiError::OperationFailed(format!(
                "RAM pool {} kind {:?} does not match requested kind {:?}",
                req.pool, pool.kind, kind
            )));
        }
        let base: u64 = pool
            .base
            .checked_add(req.off)
            .ok_or_else(|| UapiError::OperationFailed(String::from("pool offset overflow")))?;
        let slice: PhysicalRange = PhysicalRange::new(base, req.len, kind)
            .map_err(|e| UapiError::OperationFailed(e.to_string()))?;
        if !slice.is_page_aligned() {
            return Err(UapiError::OperationFailed(String::from(
                "resulting RAM slice is not 4 KiB aligned",
            )));
        }
        if !pool.contains_range(slice) {
            return Err(UapiError::OperationFailed(String::from(
                "requested RAM slice exceeds registered pool bounds",
            )));
        }
        for existing in &self.leased_ram {
            if existing.overlaps(slice) {
                return Err(UapiError::OperationFailed(String::from(
                    "overlapping RAM slice lease",
                )));
            }
        }
        self.leased_ram.push(slice);
        if allow_dma {
            self.dma_allowlist.push(slice);
        }
        Ok(())
    }

    /// `SK_ADD_PCI`: records a PCI device lease and verifies authoritative IOMMU group membership.
    pub fn add_pci(&mut self, req: SkPci) -> Result<(), UapiError> {
        self.check_gen(req.generation)?;
        if self.state != SessionState::Configuring {
            return Err(UapiError::InvalidState {
                from: self.state,
                op: "SK_ADD_PCI",
            });
        }
        if self.leased_pci.len() >= SK_MAX_PCI_LEASES {
            return Err(UapiError::OperationFailed(String::from(
                "exceeded SK_MAX_PCI_LEASES",
            )));
        }
        let members: &BTreeSet<PciBdf> =
            self.host_iommu_groups.get(&req.group).ok_or_else(|| {
                UapiError::OperationFailed(format!("unknown IOMMU group {}", req.group))
            })?;
        let key: PciBdf = (req.seg, req.bus, req.devfn);
        if !members.contains(&key) {
            return Err(UapiError::OperationFailed(format!(
                "PCI {:04x}:{:02x}:{:02x}.{} is not an authoritative member of IOMMU group {}",
                req.seg,
                req.bus,
                req.devfn >> 3,
                req.devfn & 7,
                req.group
            )));
        }
        if self.leased_pci.contains_key(&key) {
            return Err(UapiError::OperationFailed(String::from(
                "PCI device already leased",
            )));
        }
        // P1-8 & R6-01: Validate membership & duplicates BEFORE applying hardware attach fault!
        match self.fault {
            Some(FaultPoint::FailPciAttach) => {
                return Err(UapiError::KernelErrno {
                    errno: -5,
                    message: String::from("injected IOMMU group attach failure"),
                });
            }
            Some(FaultPoint::FailPciAttachErrno { errno }) if errno != 0 => {
                return Err(UapiError::KernelErrno {
                    errno,
                    message: String::from("injected IOMMU group attach failure"),
                });
            }
            _ => {}
        }
        self.leased_pci.insert(key, req.group);
        Ok(())
    }

    /// `SK_STAGE`: validates `reserved == 0` and binds an immutable verified dispatch manifest
    /// with full allocation extents to the current generation.
    pub fn stage_image(
        &mut self,
        req: SkImage,
        dispatch: StagedDispatchImage,
    ) -> Result<(), UapiError> {
        self.check_gen(req.generation)?;
        if req.reserved != 0 {
            return Err(UapiError::NonZeroReserved);
        }
        if req.fd < 0 {
            return Err(UapiError::OperationFailed(String::from("invalid image fd")));
        }
        if self.state != SessionState::Configuring {
            return Err(UapiError::InvalidState {
                from: self.state,
                op: "SK_STAGE",
            });
        }
        // R26-P0-03: 32-bit protected-mode SIPI trampoline loads CR3 before enabling long mode,
        // so bootstrap 4-level page tables MUST reside strictly below 4 GiB (`<= 0xFFFF_F000`).
        if dispatch.entry_phys == 0
            || dispatch.entry_phys.checked_add(1).is_none()
            || dispatch.stack_top_phys < 4096
            || !dispatch.stack_top_phys.is_multiple_of(16)
            || dispatch.cr3_phys == 0
            || !dispatch.cr3_phys.is_multiple_of(4096)
            || dispatch.cr3_phys > 0xFFFF_F000
            || dispatch.hob_phys == 0
            || !dispatch.hob_phys.is_multiple_of(8)
            || dispatch.hob_phys.checked_add(64).is_none()
            || dispatch.staged_ranges.is_empty()
            || dispatch.staged_ranges.len() > SK_MAX_STAGED_RANGES
        {
            return Err(UapiError::OperationFailed(String::from(
                "staged dispatch manifest has invalid addresses or range count",
            )));
        }
        for r in &dispatch.staged_ranges {
            r.validate()
                .map_err(|e| UapiError::OperationFailed(e.to_string()))?;
            if r.kind != MemoryKind::UsableRam {
                return Err(UapiError::OperationFailed(String::from(
                    "staged_ranges must have MemoryKind::UsableRam",
                )));
            }
        }
        // P0-6: Every dispatch register MUST lie inside the declared staged allocations themselves.
        let staged_merged: Vec<(u64, u64)> = canonical_intervals(&dispatch.staged_ranges)
            .map_err(|e| UapiError::OperationFailed(e.to_string()))?;
        let covered_by_staged = |base: u64, end_excl: u64| -> bool {
            staged_merged
                .iter()
                .any(|&(s, e): &(u64, u64)| base >= s && end_excl <= e)
        };
        if !covered_by_staged(dispatch.entry_phys, dispatch.entry_phys + 1)
            || !covered_by_staged(dispatch.stack_top_phys - 4096, dispatch.stack_top_phys)
            || !covered_by_staged(dispatch.cr3_phys, dispatch.cr3_phys + 4096)
            || !covered_by_staged(dispatch.hob_phys, dispatch.hob_phys + 64)
        {
            return Err(UapiError::OperationFailed(String::from(
                "staged dispatch registers must be covered by staged_ranges",
            )));
        }
        self.staged_image = Some((self.generation, dispatch));
        Ok(())
    }

    /// `SK_PARK`: verifies RAM leases, full staged manifest range coverage against the union of
    /// leased usable RAM, exact IOMMU group BDF sets, attaches explicit DMA allowlist mappings,
    /// and parks every leased CPU deterministically.
    pub fn park(&mut self, req: SkId) -> Result<(), UapiError> {
        self.check_gen(req.generation)?;
        if self.state != SessionState::Configuring {
            return Err(UapiError::InvalidState {
                from: self.state,
                op: "SK_PARK",
            });
        }
        if self.cpus.is_empty() || self.leased_ram.is_empty() {
            return Err(UapiError::OperationFailed(String::from(
                "at least one CPU and one RAM slice must be leased before SK_PARK",
            )));
        }
        let (staged_gen, dispatch): (u64, StagedDispatchImage) =
            self.staged_image.clone().ok_or_else(|| {
                UapiError::OperationFailed(String::from(
                    "staged payload image is required before SK_PARK",
                ))
            })?;
        if staged_gen != self.generation {
            return Err(UapiError::StaleGeneration {
                expected: self.generation,
                got: staged_gen,
            });
        }

        // Verify staged BSP pair is actually leased.
        match self.cpu_linux_ids.get(&dispatch.bsp_apic_id) {
            Some(&linux_cpu) if linux_cpu == dispatch.bsp_linux_cpu => {}
            _ => {
                return Err(UapiError::OperationFailed(format!(
                    "staged BSP (cpu={}, apic={}) does not match any leased CPU",
                    dispatch.bsp_linux_cpu, dispatch.bsp_apic_id
                )));
            }
        }

        // P1-10: Verify EVERY full staged range AND key entry registers lie inside the union of
        // leased `UsableRam` slices!
        for r in &dispatch.staged_ranges {
            let end_excl: u64 = r
                .checked_end_exclusive()
                .ok_or_else(|| UapiError::OperationFailed(String::from("staged range overflow")))?;
            if !self.covered_by_leased_usable_ram(r.base, end_excl) {
                return Err(UapiError::OperationFailed(format!(
                    "staged allocation [{:#x}..{end_excl:#x}) is not fully covered by leased UsableRam",
                    r.base
                )));
            }
        }
        // P1-7: Checked endpoints (never panic on near-u64::MAX addresses!).
        let entry_end: u64 = dispatch
            .entry_phys
            .checked_add(1)
            .ok_or_else(|| UapiError::OperationFailed(String::from("entry_phys overflow")))?;
        let cr3_end: u64 = dispatch
            .cr3_phys
            .checked_add(4096)
            .ok_or_else(|| UapiError::OperationFailed(String::from("cr3_phys overflow")))?;
        let hob_end: u64 = dispatch
            .hob_phys
            .checked_add(64)
            .ok_or_else(|| UapiError::OperationFailed(String::from("hob_phys overflow")))?;
        if !self.covered_by_leased_usable_ram(dispatch.entry_phys, entry_end)
            || !self.covered_by_leased_usable_ram(
                dispatch.stack_top_phys - 4096,
                dispatch.stack_top_phys,
            )
            || !self.covered_by_leased_usable_ram(dispatch.cr3_phys, cr3_end)
            || !self.covered_by_leased_usable_ram(dispatch.hob_phys, hob_end)
        {
            return Err(UapiError::OperationFailed(String::from(
                "staged dispatch registers lie outside leased usable RAM",
            )));
        }

        // Invariant 1: every touched IOMMU group MUST match the exact authoritative BDF set.
        let mut leased_by_group: BTreeMap<u32, BTreeSet<PciBdf>> =
            BTreeMap::<u32, BTreeSet<PciBdf>>::new();
        for (&bdf, &group) in &self.leased_pci {
            leased_by_group.entry(group).or_default().insert(bdf);
        }
        for (group, leased_set) in &leased_by_group {
            let expected_set: &BTreeSet<PciBdf> =
                self.host_iommu_groups.get(group).ok_or_else(|| {
                    UapiError::OperationFailed(format!("missing authoritative group {group}"))
                })?;
            if leased_set != expected_set {
                return Err(UapiError::IncompleteIommuGroup {
                    group: *group,
                    leased: leased_set.len(),
                    total: expected_set.len(),
                });
            }
        }

        // Park every CPU in deterministic APIC order; mirror C `SK_EFFECT_PARK_AND_MAP_DMA` exactly!
        // R7-P1-08: Project timeout APICs strictly against leased CPUs before checking generic failure!
        if let Some(FaultPoint::ParkFault { status, apic_ids }) = &self.fault {
            let leased_timeout_count: usize = apic_ids
                .iter()
                .filter(|id: &&u32| self.cpus.contains_key(id))
                .count();
            if *status != 0 && leased_timeout_count == 0 {
                for slot in self.cpus.values_mut() {
                    slot.state
                        .store(CpuParkState::Quarantined as u32, Ordering::Release);
                }
                self.state = SessionState::Quarantined;
                self.last_error = *status;
                return Err(UapiError::KernelErrno {
                    errno: *status,
                    message: String::from("SK_PARK effect failed; partition quarantined"),
                });
            }
        }
        let generation: u64 = self.generation;
        let mut first_timeout: Option<u32> = None;
        for (&apic_id, slot) in &mut self.cpus {
            slot.state
                .store(CpuParkState::Offlining as u32, Ordering::Release);
            let timed_out: bool = match &self.fault {
                Some(FaultPoint::TimeoutOnPark { apic_id: t }) => *t == apic_id,
                Some(FaultPoint::ParkFault { apic_ids, .. }) => apic_ids.contains(&apic_id),
                _ => false,
            };
            if timed_out {
                slot.state
                    .store(CpuParkState::Quarantined as u32, Ordering::Release);
                if first_timeout.is_none() {
                    first_timeout = Some(apic_id);
                }
            } else {
                slot.generation = generation;
                slot.acknowledged_gen.store(generation, Ordering::Release);
                slot.state
                    .store(CpuParkState::Parked as u32, Ordering::Release);
            }
        }
        if let Some(apic_id) = first_timeout {
            let err_code: i32 = match &self.fault {
                Some(FaultPoint::ParkFault { status, .. }) if *status != 0 => *status,
                _ => -110,
            };
            self.state = SessionState::Quarantined;
            self.last_error = err_code;
            if err_code == -110 {
                return Err(UapiError::CpuQuarantined { apic_id });
            }
            return Err(UapiError::KernelErrno {
                errno: err_code,
                message: format!("CPU APIC {apic_id} park failed"),
            });
        }

        // Invariant 2: populate 1:1 VT-d DMA mappings strictly from explicit `dma_allowlist`.
        if !self.leased_pci.is_empty() && !self.dma_allowlist.is_empty() {
            self.dma_mappings = self.dma_allowlist.clone();
            self.dma_active = true;
        } else {
            self.dma_mappings.clear();
            self.dma_active = false;
        }
        self.state = SessionState::Parked;
        Ok(())
    }

    /// `SK_START`: dispatches the partition BSP strictly from the generation-bound staged manifest.
    pub fn start(&mut self, bsp: SkCpu) -> Result<(), UapiError> {
        self.check_gen(bsp.generation)?;
        if self.state != SessionState::Parked {
            return Err(UapiError::InvalidState {
                from: self.state,
                op: "SK_START",
            });
        }

        let (staged_gen, dispatch): (u64, StagedDispatchImage) =
            self.staged_image.clone().ok_or_else(|| {
                UapiError::OperationFailed(String::from("no staged image bound to session"))
            })?;
        if staged_gen != self.generation {
            return Err(UapiError::StaleGeneration {
                expected: self.generation,
                got: staged_gen,
            });
        }

        let leased_linux_cpu: u32 = *self.cpu_linux_ids.get(&bsp.apic).ok_or_else(|| {
            UapiError::OperationFailed(format!("BSP APIC {} not leased", bsp.apic))
        })?;
        if leased_linux_cpu != bsp.cpu {
            return Err(UapiError::OperationFailed(format!(
                "BSP Linux CPU mismatch for APIC {}: expected {}, got {}",
                bsp.apic, leased_linux_cpu, bsp.cpu
            )));
        }
        if bsp.cpu != dispatch.bsp_linux_cpu || bsp.apic != dispatch.bsp_apic_id {
            return Err(UapiError::OperationFailed(format!(
                "SK_START BSP ({}, {}) does not match staged BSP ({}, {})",
                bsp.cpu, bsp.apic, dispatch.bsp_linux_cpu, dispatch.bsp_apic_id
            )));
        }

        for (&apic_id, slot) in &self.cpus {
            if slot.load_state() != CpuParkState::Parked
                || slot.acknowledged_gen.load(Ordering::Acquire) != self.generation
            {
                return Err(UapiError::CpuQuarantined { apic_id });
            }
        }

        let bsp_slot: &mut ParkSlot = self.cpus.get_mut(&bsp.apic).ok_or_else(|| {
            UapiError::OperationFailed(format!("BSP APIC {} not leased", bsp.apic))
        })?;
        bsp_slot.publish_dispatch(
            self.generation,
            dispatch.entry_phys,
            dispatch.stack_top_phys,
            dispatch.cr3_phys,
            dispatch.hob_phys,
        )?;
        bsp_slot
            .state
            .store(CpuParkState::PayloadRunning as u32, Ordering::Release);
        self.state = SessionState::Running;
        Ok(())
    }

    /// `SK_STOP`: fences DMA into blocking domain, awaits cooperative CPU park-return (or cancels
    /// cleanly from `Parked`), and performs PCI Function-Level Reset.
    pub fn stop(&mut self, req: SkId) -> Result<(), UapiError> {
        self.check_gen(req.generation)?;
        if !matches!(self.state, SessionState::Running | SessionState::Parked) {
            return Err(UapiError::InvalidState {
                from: self.state,
                op: "SK_STOP",
            });
        }
        let was_running: bool = self.state == SessionState::Running;
        let (
            dma_fenced,
            has_explicit_return_mask,
            confirmed_returned,
            timeout_set,
            flr_failed,
            explicit_status,
        ): (bool, bool, BTreeSet<u32>, BTreeSet<u32>, bool, i32) = match &self.fault {
            Some(FaultPoint::TimeoutOnStop { apic_id }) => {
                let mut set: BTreeSet<u32> = BTreeSet::<u32>::new();
                set.insert(*apic_id);
                (true, false, BTreeSet::<u32>::new(), set, false, -110)
            }
            Some(FaultPoint::FailFlr) => (
                true,
                false,
                BTreeSet::<u32>::new(),
                BTreeSet::<u32>::new(),
                true,
                -5,
            ),
            Some(FaultPoint::CombinedStop {
                dma_fenced,
                has_explicit_return_mask,
                confirmed_returned_apics,
                timeout_apics,
                flr_failed,
                status,
            }) => (
                *dma_fenced,
                *has_explicit_return_mask,
                confirmed_returned_apics.clone(),
                timeout_apics.clone(),
                *flr_failed,
                *status,
            ),
            _ => (
                true,
                false,
                BTreeSet::<u32>::new(),
                BTreeSet::<u32>::new(),
                false,
                0,
            ),
        };

        // P0-1 / R6-01: Clear active DMA ONLY when fencing is positively confirmed!
        if !dma_fenced {
            for slot in self.cpus.values_mut() {
                slot.state
                    .store(CpuParkState::Quarantined as u32, Ordering::Release);
            }
            let err_code: i32 = if explicit_status != 0 {
                explicit_status
            } else {
                -5
            };
            self.state = SessionState::Quarantined;
            self.last_error = err_code;
            return Err(UapiError::KernelErrno {
                errno: err_code,
                message: String::from(
                    "DMA fencing was not confirmed during SK_STOP; partition quarantined",
                ),
            });
        }

        self.dma_active = false;
        self.dma_mappings.clear();

        // Mirror `kernel/sidekernel_state.c:772-799` bit-for-bit (R7-P1-08: project timeouts against leased CPUs)!
        let any_leased_timeout: bool = was_running
            && self
                .cpus
                .keys()
                .any(|apic_id: &u32| timeout_set.contains(apic_id));
        let mut any_timeout_hit: bool = false;
        let mut first_timeout: Option<u32> = None;
        let mut any_unconfirmed: bool = false;
        for (&apic_id, slot) in &mut self.cpus {
            let bit_timed_out: bool = was_running && timeout_set.contains(&apic_id);
            if bit_timed_out {
                any_timeout_hit = true;
                if first_timeout.is_none() {
                    first_timeout = Some(apic_id);
                }
            }
            let confirmed: bool = if has_explicit_return_mask {
                !bit_timed_out && confirmed_returned.contains(&apic_id)
            } else if explicit_status != 0 && !any_leased_timeout && !flr_failed {
                // R6-01: Generic fenced failure without explicit return confirmation -> quarantine every CPU!
                false
            } else {
                !bit_timed_out
            };
            if confirmed {
                slot.state
                    .store(CpuParkState::ParkedReturn as u32, Ordering::Release);
            } else {
                slot.state
                    .store(CpuParkState::Quarantined as u32, Ordering::Release);
                any_unconfirmed = true;
            }
        }

        if any_unconfirmed {
            let err_code: i32 = if any_timeout_hit {
                -110
            } else if explicit_status != 0 {
                explicit_status
            } else {
                -5
            };
            self.state = SessionState::Quarantined;
            self.last_error = err_code;
            if let Some(apic_id) = first_timeout
                && err_code == -110
            {
                return Err(UapiError::CpuQuarantined { apic_id });
            }
            return Err(UapiError::KernelErrno {
                errno: err_code,
                message: String::from(
                    "unconfirmed CPU return during SK_STOP; partition quarantined",
                ),
            });
        }
        if !self.leased_pci.is_empty() && flr_failed {
            self.state = SessionState::Quarantined;
            self.last_error = -5;
            return Err(UapiError::KernelErrno {
                errno: -5,
                message: String::from("PCI FLR reset failed; partition quarantined"),
            });
        }
        if explicit_status != 0 {
            self.state = SessionState::Quarantined;
            self.last_error = explicit_status;
            return Err(UapiError::KernelErrno {
                errno: explicit_status,
                message: String::from("SK_STOP failed; partition quarantined"),
            });
        }

        if was_running {
            self.fenced_stopped_generations.insert(self.generation);
        }
        self.state = SessionState::Stopped;
        Ok(())
    }

    /// `SK_RELEASE`: preflights every invariant and generation increment BEFORE mutating any CPU slot,
    /// then returns CPUs, RAM, and PCI devices to host Linux ONLY from `Configuring` or `Stopped`.
    pub fn release(&mut self, req: SkId) -> Result<(), UapiError> {
        self.check_gen(req.generation)?;
        if !matches!(
            self.state,
            SessionState::Configuring | SessionState::Stopped
        ) {
            return Err(UapiError::InvalidState {
                from: self.state,
                op: "SK_RELEASE",
            });
        }
        if self.dma_active {
            return Err(UapiError::OperationFailed(String::from(
                "cannot release while DMA is active",
            )));
        }

        // Preflight ALL CPU states AND generation increment BEFORE mutating any slot!
        let next_gen: u64 = self.generation.checked_add(1).ok_or_else(|| {
            UapiError::OperationFailed(String::from("session generation counter overflow"))
        })?;
        for (&apic_id, slot) in &self.cpus {
            let st: CpuParkState = slot.load_state();
            if matches!(
                st,
                CpuParkState::PayloadRunning
                    | CpuParkState::DispatchPending
                    | CpuParkState::Quarantined
            ) {
                return Err(UapiError::CpuQuarantined { apic_id });
            }
        }

        // Commit phase: handle injected RELEASE effect failure identically to C (R6-01 / R7-P1-08).
        let release_err: Option<i32> = match self.fault {
            Some(FaultPoint::FailRelease { errno }) if errno != 0 => Some(errno),
            _ => self.release_fault_errno.filter(|e: &i32| *e != 0),
        };
        if let Some(errno) = release_err {
            self.state = SessionState::Quarantined;
            self.last_error = errno;
            return Err(UapiError::KernelErrno {
                errno,
                message: String::from("SK_RELEASE effect failed; partition quarantined"),
            });
        }
        for slot in self.cpus.values_mut() {
            slot.state
                .store(CpuParkState::HostOnline as u32, Ordering::Release);
        }
        self.leased_ram.clear();
        self.dma_allowlist.clear();
        self.dma_mappings.clear();
        self.leased_pci.clear();
        self.cpus.clear();
        self.cpu_linux_ids.clear();
        self.staged_image = None;
        if self.state == SessionState::Stopped
            && self.fenced_stopped_generations.contains(&self.generation)
        {
            self.reclaimed_running_generations.insert(self.generation);
        }
        self.generation = next_gen;
        self.state = SessionState::Released;
        Ok(())
    }

    /// Simulates userspace closing the session FD:
    /// - `Running | Quarantined`: marks `orphaned = true` and retains all leases (never silent release).
    /// - `Parked`: cancels cleanly via `SK_STOP` then `SK_RELEASE` (unless FLR quarantines it).
    /// - `Configuring | Stopped`: releases cleanly via `SK_RELEASE`.
    /// - `Released`: no-op.
    pub fn on_fd_close(&mut self) {
        match self.state {
            SessionState::Running | SessionState::Quarantined => {
                self.orphaned = true;
            }
            SessionState::Released => {}
            SessionState::Parked => {
                let id: SkId = SkId {
                    generation: self.generation,
                };
                if self.stop(id).is_ok() {
                    let _ = self.release(id);
                }
            }
            SessionState::Configuring | SessionState::Stopped => {
                let id: SkId = SkId {
                    generation: self.generation,
                };
                let _ = self.release(id);
            }
        }
    }

    /// Verifies that active DMA mappings match `expected_dma_ranges` exactly (checked intervals,
    /// canonicalized separately by `MemoryKind`, rejecting malformed inputs instead of dropping them)
    /// and never include ACPI reclaim or unleased memory.
    pub fn verify_dma_policy_exact(&self, expected_dma_ranges: &[PhysicalRange]) -> bool {
        let Ok(actual_by_kind) = canonical_intervals_by_kind(&self.dma_mappings) else {
            return false;
        };
        let Ok(expected_by_kind) = canonical_intervals_by_kind(expected_dma_ranges) else {
            return false;
        };
        if actual_by_kind != expected_by_kind {
            return false;
        }
        self.dma_mappings.iter().all(|d: &PhysicalRange| {
            d.kind != MemoryKind::AcpiReclaim
                && self
                    .leased_ram
                    .iter()
                    .any(|r: &PhysicalRange| r.kind == d.kind && r.contains_range(*d))
        })
    }
}

fn canonical_intervals(ranges: &[PhysicalRange]) -> Result<Vec<(u64, u64)>, UapiError> {
    let mut intervals: Vec<(u64, u64)> = Vec::<(u64, u64)>::with_capacity(ranges.len());
    for r in ranges {
        r.validate()
            .map_err(|e| UapiError::OperationFailed(e.to_string()))?;
        let end: u64 = r.checked_end_exclusive().ok_or_else(|| {
            UapiError::OperationFailed(String::from("interval endpoint overflow"))
        })?;
        intervals.push((r.base, end));
    }
    intervals.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::<(u64, u64)>::new();
    for (start, end) in intervals {
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            if end > last.1 {
                last.1 = end;
            }
            continue;
        }
        merged.push((start, end));
    }
    Ok(merged)
}

fn canonical_intervals_by_kind(
    ranges: &[PhysicalRange],
) -> Result<BTreeMap<u8, Vec<(u64, u64)>>, UapiError> {
    let mut grouped: BTreeMap<u8, Vec<PhysicalRange>> = BTreeMap::<u8, Vec<PhysicalRange>>::new();
    for r in ranges {
        let key: u8 = match r.kind {
            MemoryKind::UsableRam => 0,
            MemoryKind::LowConventionalRam => 1,
            MemoryKind::AcpiReclaim => 2,
            MemoryKind::Reserved => 3,
            MemoryKind::ClockNvs => 4,
            MemoryKind::ClockRuntime => 5,
            MemoryKind::DisplayRing => 6,
        };
        grouped.entry(key).or_default().push(*r);
    }
    let mut out: BTreeMap<u8, Vec<(u64, u64)>> = BTreeMap::<u8, Vec<(u64, u64)>>::new();
    for (k, list) in grouped {
        out.insert(k, canonical_intervals(&list)?);
    }
    Ok(out)
}

/// Host-observable partition-private reset notification state machine (`R8-P1-13`, Patch `0007`).
///
/// Enforces the hard safety contract: a guest write to `SIDEKERNEL_RESET_MAILBOX` (`"SKRS"` v1)
/// transitions ONLY to `Observed`. Partition reset/reclamation NEVER completes until the host
/// lifecycle state machine (`SimulatedKernelSession`) confirms DMA fencing + CPU return + release!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetCompletionState {
    Idle,
    Observed { reason_code: u32, request_id: u32 },
    Reclaimed { reason_code: u32, request_id: u32 },
}

/// Decoded 32-byte `SIDEKERNEL_RESET_MAILBOX` record matching `SideKernelResetAbi.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetMailboxRecord {
    pub epoch: u64,
    pub reason_code: u32,
    pub request_id: u32,
    pub published_id: u32,
    pub host_state: u32,
}

impl ResetMailboxRecord {
    /// Decodes a 32-byte `"SKRS"` v1 reset mailbox payload.
    pub fn from_bytes(raw: &[u8; 32]) -> Result<Self, UapiError> {
        if &raw[0..4] != b"SKRS" {
            return Err(UapiError::OperationFailed(String::from(
                "invalid SKRS reset mailbox magic",
            )));
        }
        let ver: u16 = u16::from_le_bytes([raw[4], raw[5]]);
        let flags: u16 = u16::from_le_bytes([raw[6], raw[7]]);
        if ver != 1 || flags != 0 {
            return Err(UapiError::OperationFailed(format!(
                "invalid SKRS reset mailbox version={ver} flags={flags}"
            )));
        }
        let epoch: u64 = u64::from_le_bytes(raw[8..16].try_into().unwrap_or([0; 8]));
        let reason_code: u32 = u32::from_le_bytes(raw[16..20].try_into().unwrap_or([0; 4]));
        let request_id: u32 = u32::from_le_bytes(raw[20..24].try_into().unwrap_or([0; 4]));
        let published_id: u32 = u32::from_le_bytes(raw[24..28].try_into().unwrap_or([0; 4]));
        let host_state: u32 = u32::from_le_bytes(raw[28..32].try_into().unwrap_or([0; 4]));
        Ok(Self {
            epoch,
            reason_code,
            request_id,
            published_id,
            host_state,
        })
    }
}

/// Host-side reset completion tracker binding guest mailbox notifications to a SPECIFIC
/// originating session incarnation and partition epoch (`R8-P1-13`, `R9-P1-06`, `R9-P2-12`).
#[derive(Debug, Clone)]
pub struct ResetNotificationTracker {
    originating_session_id: u64,
    active_epoch: u64,
    originating_generation: u64,
    last_observed_request_id: u32,
    state: ResetCompletionState,
}

impl ResetNotificationTracker {
    /// Creates a tracker bound strictly to `(originating_session_id, active_epoch, originating_generation)`.
    /// Rejects zero session ID, zero epoch, or zero generation (`R9-P1-06`, `R9-P2-12`).
    pub fn new(
        originating_session_id: u64,
        active_epoch: u64,
        originating_generation: u64,
    ) -> Result<Self, UapiError> {
        if originating_session_id == 0 || active_epoch == 0 || originating_generation == 0 {
            return Err(UapiError::OperationFailed(String::from(
                "ResetNotificationTracker requires non-zero session_id, epoch, and generation",
            )));
        }
        Ok(Self {
            originating_session_id,
            active_epoch,
            originating_generation,
            last_observed_request_id: 0,
            state: ResetCompletionState::Idle,
        })
    }

    pub fn state(&self) -> ResetCompletionState {
        self.state
    }

    pub fn originating_session_id(&self) -> u64 {
        self.originating_session_id
    }

    /// Observes a guest-published reset mailbox record. Rejects stale epochs, unpublished writes,
    /// unknown reason codes, non-monotonic/replayed request IDs, and ANY post-`Reclaimed`
    /// observation (`R9-P2-12`); NEVER transitions to `Reclaimed` on guest signal alone!
    pub fn observe_mailbox(&mut self, raw: &[u8; 32]) -> Result<ResetCompletionState, UapiError> {
        if matches!(self.state, ResetCompletionState::Reclaimed { .. }) {
            return Err(UapiError::OperationFailed(String::from(
                "reset tracker is already terminally Reclaimed; cannot regress to Observed",
            )));
        }
        let rec: ResetMailboxRecord = ResetMailboxRecord::from_bytes(raw)?;
        if rec.epoch != self.active_epoch {
            return Err(UapiError::StaleGeneration {
                expected: self.active_epoch,
                got: rec.epoch,
            });
        }
        if rec.published_id == 0 || rec.published_id != rec.request_id {
            return Err(UapiError::OperationFailed(String::from(
                "reset mailbox write is not yet coherently published",
            )));
        }
        if rec.request_id <= self.last_observed_request_id {
            return Err(UapiError::OperationFailed(format!(
                "non-monotonic SKRS reset request_id {} (last observed {})",
                rec.request_id, self.last_observed_request_id
            )));
        }
        if !(1..=4).contains(&rec.reason_code) {
            return Err(UapiError::OperationFailed(format!(
                "invalid SKRS reset reason_code {}",
                rec.reason_code
            )));
        }
        self.last_observed_request_id = rec.request_id;
        self.state = ResetCompletionState::Observed {
            reason_code: rec.reason_code,
            request_id: rec.request_id,
        };
        Ok(self.state)
    }

    /// Marks reset/reclamation complete ONLY when the SAME originating session incarnation proves
    /// DMA is fenced, every leased CPU returned, AND `originating_generation` completed `SK_RELEASE` (`R9-P1-06`)!
    pub fn confirm_host_reclamation(
        &mut self,
        session: &SimulatedKernelSession,
    ) -> Result<ResetCompletionState, UapiError> {
        let ResetCompletionState::Observed {
            reason_code,
            request_id,
        } = self.state
        else {
            return Err(UapiError::InvalidState {
                from: session.session_state(),
                op: "confirm_host_reclamation",
            });
        };
        if session.session_id() != self.originating_session_id {
            return Err(UapiError::OperationFailed(format!(
                "cross-session reclamation rejected: expected session_id {}, got {}",
                self.originating_session_id,
                session.session_id()
            )));
        }
        if session.is_dma_active()
            || session.session_state() != SessionState::Released
            || !session.is_incarnation_reclaimed(self.originating_generation)
        {
            return Err(UapiError::InvalidState {
                from: session.session_state(),
                op: "confirm_host_reclamation",
            });
        }
        self.state = ResetCompletionState::Reclaimed {
            reason_code,
            request_id,
        };
        Ok(self.state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup_session() -> SimulatedKernelSession {
        let mut groups: BTreeMap<u32, BTreeSet<PciBdf>> = BTreeMap::<u32, BTreeSet<PciBdf>>::new();
        let mut grp18: BTreeSet<PciBdf> = BTreeSet::<PciBdf>::new();
        grp18.insert((0, 3, 0));
        grp18.insert((0, 3, 1));
        groups.insert(18, grp18);

        let mut pools: BTreeMap<u32, PhysicalRange> = BTreeMap::<u32, PhysicalRange>::new();
        pools.insert(
            0,
            PhysicalRange::new(0x1_0000_0000, 0x4_0000_0000, MemoryKind::UsableRam).expect("pool"),
        );
        pools.insert(
            1,
            PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam)
                .expect("low"),
        );
        pools.insert(
            2,
            PhysicalRange::new(0x7F00_0000, 0x0020_0000, MemoryKind::AcpiReclaim).expect("acpi"),
        );
        pools.insert(
            3,
            PhysicalRange::new(0x4000_0000, 0x0100_0000, MemoryKind::UsableRam).expect("low4g"),
        );
        SimulatedKernelSession::new(groups, pools)
    }

    fn sample_dispatch() -> StagedDispatchImage {
        StagedDispatchImage {
            bsp_linux_cpu: 10,
            bsp_apic_id: 10,
            entry_phys: 0x1_0010_0000,
            stack_top_phys: 0x1_0021_0000,
            cr3_phys: 0x4005_0000,
            hob_phys: 0x1_0400_0000,
            staged_ranges: vec![
                PhysicalRange::new(0x1_0010_0000, 0x0000_1000, MemoryKind::UsableRam).expect("elf"),
                PhysicalRange::new(0x1_0020_0000, 0x0001_0000, MemoryKind::UsableRam).expect("stk"),
                PhysicalRange::new(0x4005_0000, 0x0001_0000, MemoryKind::UsableRam).expect("pt"),
                PhysicalRange::new(0x1_0400_0000, 0x0004_0000, MemoryKind::UsableRam).expect("hob"),
            ],
        }
    }

    fn configure_valid_session(sess: &mut SimulatedKernelSession) {
        sess.add_cpu(SkCpu {
            generation: 1,
            cpu: 10,
            apic: 10,
        })
        .expect("cpu 10");
        sess.add_cpu(SkCpu {
            generation: 1,
            cpu: 11,
            apic: 11,
        })
        .expect("cpu 11");
        sess.add_ram(SkRam {
            generation: 1,
            off: 0,
            len: 0x1_0000_0000,
            pool: 0,
            kind: SK_RAM_KIND_USABLE | SK_RAM_FLAG_ALLOW_DMA,
        })
        .expect("high ram");
        sess.add_ram(SkRam {
            generation: 1,
            off: 0,
            len: 0x0002_0000,
            pool: 1,
            kind: SK_RAM_KIND_LOW_CONVENTIONAL,
        })
        .expect("low ram without DMA");
        sess.add_ram(SkRam {
            generation: 1,
            off: 0,
            len: 0x0010_0000,
            pool: 2,
            kind: SK_RAM_KIND_ACPI_RECLAIM,
        })
        .expect("acpi reclaim");
        sess.add_ram(SkRam {
            generation: 1,
            off: 0,
            len: 0x0010_0000,
            pool: 3,
            kind: SK_RAM_KIND_USABLE,
        })
        .expect("below-4g cr3 ram");
        sess.add_pci(SkPci {
            generation: 1,
            seg: 0,
            bus: 3,
            devfn: 0,
            group: 18,
        })
        .expect("gpu");
        sess.add_pci(SkPci {
            generation: 1,
            seg: 0,
            bus: 3,
            devfn: 1,
            group: 18,
        })
        .expect("audio");
        sess.stage_image(
            SkImage {
                generation: 1,
                fd: 4,
                reserved: 0,
            },
            sample_dispatch(),
        )
        .expect("stage");
    }

    #[test]
    fn iommu_group_requires_exact_bdf_set() {
        let mut sess: SimulatedKernelSession = setup_session();
        sess.add_cpu(SkCpu {
            generation: 1,
            cpu: 10,
            apic: 10,
        })
        .expect("cpu");
        sess.add_ram(SkRam {
            generation: 1,
            off: 0,
            len: 0x1_0000_0000,
            pool: 0,
            kind: SK_RAM_KIND_USABLE | SK_RAM_FLAG_ALLOW_DMA,
        })
        .expect("ram");
        sess.add_ram(SkRam {
            generation: 1,
            off: 0,
            len: 0x0010_0000,
            pool: 3,
            kind: SK_RAM_KIND_USABLE,
        })
        .expect("below-4g cr3 ram");
        sess.stage_image(
            SkImage {
                generation: 1,
                fd: 4,
                reserved: 0,
            },
            sample_dispatch(),
        )
        .expect("stage");

        // Spoofed BDF (0, 3, 2) rejected on SK_ADD_PCI.
        assert!(
            sess.add_pci(SkPci {
                generation: 1,
                seg: 0,
                bus: 3,
                devfn: 2,
                group: 18,
            })
            .is_err()
        );

        // Only 1 of 2 true members leased -> SK_PARK rejects.
        sess.add_pci(SkPci {
            generation: 1,
            seg: 0,
            bus: 3,
            devfn: 0,
            group: 18,
        })
        .expect("gpu");
        assert_eq!(
            sess.park(SkId { generation: 1 }),
            Err(UapiError::IncompleteIommuGroup {
                group: 18,
                leased: 1,
                total: 2,
            })
        );

        sess.add_pci(SkPci {
            generation: 1,
            seg: 0,
            bus: 3,
            devfn: 1,
            group: 18,
        })
        .expect("audio");
        sess.park(SkId { generation: 1 }).expect("park ok");
    }

    #[test]
    fn enforces_page_alignment_full_staged_extents_and_exact_dma_policy() {
        let mut sess: SimulatedKernelSession = setup_session();
        configure_valid_session(&mut sess);

        // P1-9: Unaligned offset/length MUST fail SK_ADD_RAM!
        assert!(
            sess.add_ram(SkRam {
                generation: 1,
                off: 0x1_0000_0100,
                len: 0x1000,
                pool: 0,
                kind: SK_RAM_KIND_USABLE,
            })
            .is_err()
        );

        // Requesting kind that disagrees with registered pool kind must fail.
        assert!(
            sess.add_ram(SkRam {
                generation: 1,
                off: 0x1_0000_0000,
                len: 0x1000_0000,
                pool: 0,
                kind: SK_RAM_KIND_LOW_CONVENTIONAL,
            })
            .is_err()
        );

        sess.park(SkId { generation: 1 }).expect("park ok");
        assert!(sess.is_dma_active());

        let expected_dma: Vec<PhysicalRange> = vec![
            PhysicalRange::new(0x1_0000_0000, 0x1_0000_0000, MemoryKind::UsableRam).expect("dma"),
        ];
        assert!(sess.verify_dma_policy_exact(&expected_dma));

        // Malformed expected DMA range (length 0) MUST return false, not be silently dropped!
        let bad_dma: Vec<PhysicalRange> = vec![PhysicalRange {
            base: 0x1_0000_0000,
            length: 0,
            kind: MemoryKind::UsableRam,
        }];
        assert!(!sess.verify_dma_policy_exact(&bad_dma));

        // Wrong BSP or mismatched pair fails SK_START.
        assert!(
            sess.start(SkCpu {
                generation: 1,
                cpu: 11,
                apic: 11,
            })
            .is_err()
        );

        sess.start(SkCpu {
            generation: 1,
            cpu: 10,
            apic: 10,
        })
        .expect("start ok");
        sess.on_fd_close();
        assert_eq!(sess.session_state(), SessionState::Running);

        sess.stop(SkId { generation: 1 }).expect("stop ok");
        assert!(!sess.is_dma_active());

        // P2: Generation overflow on populated Stopped session MUST NOT mutate CPU slot states!
        sess.set_generation_for_test(u64::MAX);
        assert!(
            sess.release(SkId {
                generation: u64::MAX
            })
            .is_err()
        );
        assert_eq!(sess.session_state(), SessionState::Stopped);
        assert_eq!(sess.cpu_park_state(10), Some(CpuParkState::ParkedReturn));
        assert_eq!(sess.cpu_park_state(11), Some(CpuParkState::ParkedReturn));

        // Restore generation and release cleanly.
        sess.set_generation_for_test(1);
        sess.release(SkId { generation: 1 }).expect("release ok");
        assert_eq!(sess.session_state(), SessionState::Released);
        assert_eq!(
            sess.release(SkId { generation: 2 }),
            Err(UapiError::InvalidState {
                from: SessionState::Released,
                op: "SK_RELEASE",
            })
        );
    }

    #[test]
    fn lifecycle_transition_matrix() {
        let mut s1: SimulatedKernelSession = setup_session();
        assert!(matches!(
            s1.start(SkCpu {
                generation: 1,
                cpu: 10,
                apic: 10
            }),
            Err(UapiError::InvalidState {
                from: SessionState::Configuring,
                op: "SK_START"
            })
        ));
        assert!(matches!(
            s1.stop(SkId { generation: 1 }),
            Err(UapiError::InvalidState {
                from: SessionState::Configuring,
                op: "SK_STOP"
            })
        ));
        s1.release(SkId { generation: 1 })
            .expect("release from configuring");
        assert_eq!(s1.session_state(), SessionState::Released);

        let mut s2: SimulatedKernelSession = setup_session();
        configure_valid_session(&mut s2);
        s2.park(SkId { generation: 1 }).expect("park");
        assert!(matches!(
            s2.release(SkId { generation: 1 }),
            Err(UapiError::InvalidState {
                from: SessionState::Parked,
                op: "SK_RELEASE"
            })
        ));
        s2.on_fd_close();
        assert_eq!(s2.session_state(), SessionState::Released);
        assert!(!s2.is_dma_active());

        let mut s3: SimulatedKernelSession = setup_session();
        configure_valid_session(&mut s3);
        s3.park(SkId { generation: 1 }).expect("park");
        s3.start(SkCpu {
            generation: 1,
            cpu: 10,
            apic: 10,
        })
        .expect("start");
        s3.inject_fault(Some(FaultPoint::TimeoutOnStop { apic_id: 10 }));
        assert_eq!(
            s3.stop(SkId { generation: 1 }),
            Err(UapiError::CpuQuarantined { apic_id: 10 })
        );
        assert_eq!(s3.session_state(), SessionState::Quarantined);
        assert!(!s3.is_dma_active());
        assert_eq!(s3.cpu_park_state(10), Some(CpuParkState::Quarantined));
        assert_eq!(s3.cpu_park_state(11), Some(CpuParkState::ParkedReturn));

        let mut s4: SimulatedKernelSession = setup_session();
        configure_valid_session(&mut s4);
        s4.park(SkId { generation: 1 }).expect("park");
        s4.start(SkCpu {
            generation: 1,
            cpu: 10,
            apic: 10,
        })
        .expect("start");
        s4.inject_fault(Some(FaultPoint::FailFlr));
        assert!(s4.stop(SkId { generation: 1 }).is_err());
        assert_eq!(s4.session_state(), SessionState::Quarantined);
        assert!(!s4.is_dma_active());

        let mut s6: SimulatedKernelSession = setup_session().with_direct_physical_msi(false);
        s6.add_cpu(SkCpu {
            generation: 1,
            cpu: 12,
            apic: 300,
        })
        .expect("x2apic >= 255 allowed when direct_physical_msi=false");
    }

    #[test]
    fn rejects_partial_staged_extent_uncovered_by_leased_ram() {
        let mut sess: SimulatedKernelSession = setup_session();
        sess.add_cpu(SkCpu {
            generation: 1,
            cpu: 10,
            apic: 10,
        })
        .expect("cpu");
        // Lease only 0x1_0000_0000..0x1_0401_0000 (missing the tail of hob_pool 0x1_0400_0000..0x1_0404_0000!).
        sess.add_ram(SkRam {
            generation: 1,
            off: 0,
            len: 0x0401_0000,
            pool: 0,
            kind: SK_RAM_KIND_USABLE,
        })
        .expect("ram");
        sess.stage_image(
            SkImage {
                generation: 1,
                fd: 4,
                reserved: 0,
            },
            sample_dispatch(),
        )
        .expect("stage");
        // P1-10: SK_PARK MUST reject because hob_pool tail [0x1_0401_0000..0x1_0404_0000) is unleased!
        assert!(sess.park(SkId { generation: 1 }).is_err());
    }

    #[test]
    fn r8_p1_13_reset_notification_never_completes_before_host_dma_fence_and_release() {
        let mut sess_a: SimulatedKernelSession = setup_session();
        configure_valid_session(&mut sess_a);
        sess_a.park(SkId { generation: 1 }).expect("park");
        sess_a
            .start(SkCpu {
                generation: 1,
                cpu: 10,
                apic: 10,
            })
            .expect("start");
        assert!(sess_a.is_dma_active());

        // Unrelated session B released directly from Configuring!
        let mut sess_b: SimulatedKernelSession = setup_session();
        assert_ne!(sess_a.session_id(), sess_b.session_id());
        sess_b
            .release(SkId { generation: 1 })
            .expect("release unrelated session B");
        assert_eq!(sess_b.session_state(), SessionState::Released);

        let build_mbox = |epoch: u64, reason: u32, req_id: u32, pub_id: u32| -> [u8; 32] {
            let mut raw: [u8; 32] = [0u8; 32];
            raw[0..4].copy_from_slice(b"SKRS");
            raw[4..6].copy_from_slice(&1u16.to_le_bytes());
            raw[8..16].copy_from_slice(&epoch.to_le_bytes());
            raw[16..20].copy_from_slice(&reason.to_le_bytes());
            raw[20..24].copy_from_slice(&req_id.to_le_bytes());
            raw[24..28].copy_from_slice(&pub_id.to_le_bytes());
            raw
        };

        // R9-P2-12: Zero session_id / epoch / generation rejected at construction!
        assert!(ResetNotificationTracker::new(0, 42, 1).is_err());
        assert!(ResetNotificationTracker::new(sess_a.session_id(), 0, 1).is_err());
        assert!(ResetNotificationTracker::new(sess_a.session_id(), 42, 0).is_err());

        let mut tracker: ResetNotificationTracker =
            ResetNotificationTracker::new(sess_a.session_id(), 42, 1).expect("tracker");
        // 1. Stale epoch rejected!
        assert!(tracker.observe_mailbox(&build_mbox(99, 1, 1, 1)).is_err());
        // 2. Unpublished write rejected!
        assert!(tracker.observe_mailbox(&build_mbox(42, 1, 1, 0)).is_err());
        // 3. Valid guest reset request transitions ONLY to Observed!
        let st: ResetCompletionState = tracker
            .observe_mailbox(&build_mbox(42, 2, 2, 2))
            .expect("observe");
        assert_eq!(
            st,
            ResetCompletionState::Observed {
                reason_code: 2,
                request_id: 2
            }
        );
        // 4. R9-P2-12: Older or duplicate request_id MUST be rejected!
        assert!(tracker.observe_mailbox(&build_mbox(42, 2, 1, 1)).is_err());
        assert!(tracker.observe_mailbox(&build_mbox(42, 2, 2, 2)).is_err());

        // 5. R9-P1-06: Cross-session negative fixture — unrelated Released session B MUST be rejected
        //    while originating session A is still Running with active DMA!
        assert!(tracker.confirm_host_reclamation(&sess_b).is_err());

        // 6. R9-P1-06: Configuring-only Released session bound to its own tracker MUST ALSO be rejected
        //    (it never ran & fenced DMA)!
        let mut cfg_only_tracker: ResetNotificationTracker =
            ResetNotificationTracker::new(sess_b.session_id(), 77, 1).expect("cfg tracker");
        cfg_only_tracker
            .observe_mailbox(&build_mbox(77, 1, 1, 1))
            .expect("obs cfg");
        assert!(cfg_only_tracker.confirm_host_reclamation(&sess_b).is_err());

        // 7. Attempting to mark complete while originating session A is Running MUST fail!
        assert!(tracker.confirm_host_reclamation(&sess_a).is_err());
        // 8. After STOP (DMA fenced, Stopped) STILL cannot mark complete until Released!
        sess_a.stop(SkId { generation: 1 }).expect("stop");
        assert!(!sess_a.is_dma_active());
        assert!(tracker.confirm_host_reclamation(&sess_a).is_err());
        // 9. After RELEASE of originating session A generation 1 -> Reclaimed succeeds!
        sess_a.release(SkId { generation: 1 }).expect("release");
        // Stale-incarnation tracker (expecting generation 2) rejects generation-1 release!
        let mut stale_gen_tracker: ResetNotificationTracker =
            ResetNotificationTracker::new(sess_a.session_id(), 42, 2).expect("stale gen");
        stale_gen_tracker
            .observe_mailbox(&build_mbox(42, 1, 1, 1))
            .expect("obs stale");
        assert!(stale_gen_tracker.confirm_host_reclamation(&sess_a).is_err());

        let done: ResetCompletionState = tracker
            .confirm_host_reclamation(&sess_a)
            .expect("confirm reclaimed");
        assert_eq!(
            done,
            ResetCompletionState::Reclaimed {
                reason_code: 2,
                request_id: 2
            }
        );
        // 10. R9-P2-12: Terminal Reclaimed state MUST NEVER regress back to Observed!
        assert!(tracker.observe_mailbox(&build_mbox(42, 3, 3, 3)).is_err());

        // 11. R9-P1-06: `try_with_initial_generation` MUST be single-use and fail on 0 or populated/non-Configuring!
        let mut active_sess: SimulatedKernelSession = setup_session();
        configure_valid_session(&mut active_sess);
        assert!(active_sess.try_with_initial_generation(99).is_err());
        assert!(setup_session().try_with_initial_generation(0).is_err());
        let once_sess: SimulatedKernelSession = setup_session()
            .try_with_initial_generation(5)
            .expect("single-use initial generation");
        assert!(once_sess.try_with_initial_generation(6).is_err());
    }
}
