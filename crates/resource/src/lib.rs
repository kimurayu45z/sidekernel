//! Read-only host hardware discovery, offline topology snapshot parsing,
//! recommendation engine, and resource lease tracking.

pub mod bare_metal_plan;
pub mod discovery;
pub mod host_memory;
pub mod lease;
pub mod topology;

pub use bare_metal_plan::{
    BareMetalPreflightReport, CmdlineAudit, DESKTOP_MODE_SKFB_RING_BYTES,
    PAYLOAD_COMPACT_LOAD_ADDR, PAYLOAD_FIXED_LOAD_ADDR, PAYLOAD_LOW_TOLUD_LOAD_ADDR,
    PlannedBareMetalMemory, PlannedRamPool, audit_kernel_cmdline, build_preflight_report,
    build_preflight_report_with_options, discover_iommu_group_endpoints_read_only,
    plan_bare_metal_ram_pools, plan_bare_metal_ram_pools_with_desktop, read_elf64_entry_point,
    read_host_e820_memmap,
};
pub use discovery::{discover_host_hardware, parse_linux_cpulist, recommend_allocation};
pub use host_memory::{
    BareMetalLowMemoryPlan, CONSERVATIVE_EBDA_FLOOR, E820Entry, MIN_HOST_ZONE_DMA_BYTES,
    MIN_SAFE_SIPI_WINDOW_BASE, MIN_SIPI_WINDOW_BYTES, MIN_WINDOWS_HAL_LOW_RAM_BYTES,
    WINDOWS_HAL_LOW_RAM_CEILING, ZONE_DMA_BASE, discover_bare_metal_low_memory,
    host_zone_dma_available_bytes, parse_e820_memmap, validate_bare_metal_low_memory,
};
pub use lease::{ResourceLease, ResourceLeaseManager};
pub use topology::{
    BridgeWindowSet, EcamAllocation, HostBar, HostCpu, HostPciFunction, HostTopology, IomemNode,
    MemorySnapshot, PartitionSelection, PciBdf, ReservationManifest, SnapshotReader, TopologyError,
    build_partition_plan_from_topology, parse_host_topology, parse_host_topology_from_reader,
};
