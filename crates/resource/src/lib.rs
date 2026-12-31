//! Read-only host hardware discovery, offline topology snapshot parsing,
//! recommendation engine, and resource lease tracking.

pub mod discovery;
pub mod lease;
pub mod topology;

pub use discovery::{discover_host_hardware, recommend_allocation};
pub use lease::{ResourceLease, ResourceLeaseManager};
pub use topology::{
    BridgeWindowSet, EcamAllocation, HostBar, HostCpu, HostPciFunction, HostTopology, IomemNode,
    MemorySnapshot, PartitionSelection, PciBdf, ReservationManifest, SnapshotReader, TopologyError,
    build_partition_plan_from_topology, parse_host_topology, parse_host_topology_from_reader,
};
