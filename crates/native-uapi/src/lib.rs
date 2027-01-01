//! Linux host kernel module UAPI contract, CPU park-table state machine, and
//! deterministic in-memory kernel lease simulator for pure software testing.

pub mod abi;
pub mod lifecycle;
pub mod mock_kernel;
pub mod stage_file;
pub mod transport;

pub use abi::{
    SK_ADD_CPU, SK_ADD_PCI, SK_ADD_RAM, SK_MAGIC, SK_PARK, SK_RAM_FLAG_ALLOW_DMA,
    SK_RAM_FLAGS_KNOWN, SK_RAM_KIND_ACPI_RECLAIM, SK_RAM_KIND_CLOCK_NVS, SK_RAM_KIND_CLOCK_RUNTIME,
    SK_RAM_KIND_DISPLAY_RING, SK_RAM_KIND_LOW_CONVENTIONAL, SK_RAM_KIND_MASK, SK_RAM_KIND_USABLE,
    SK_RELEASE, SK_STAGE, SK_START, SK_STATE, SK_STOP, SkCpu, SkId, SkImage, SkPci, SkRam, SkState,
};
pub use lifecycle::{CpuParkState, ParkSlot, SessionState, UapiError};
pub use mock_kernel::{
    FaultPoint, ResetCompletionState, ResetMailboxRecord, ResetNotificationTracker, SK_MAX_CPUS,
    SK_MAX_GROUP_MEMBERS, SK_MAX_PCI_GROUPS, SK_MAX_PCI_LEASES, SK_MAX_RAM_LEASES,
    SK_MAX_RAM_POOLS, SK_MAX_STAGED_RANGES, SimulatedKernelSession, StagedDispatchImage,
};
pub use stage_file::{
    DecodedKstgFile, KstgBlob, SK_MAX_STAGE_BLOB_LEN, SK_MAX_STAGE_BLOBS, SK_STAGE_BLOB_DESC_SIZE,
    SK_STAGE_BLOB_FLAG_ZERO_FILL, SK_STAGE_BLOB_FLAGS_KNOWN, SK_STAGE_FILE_HEADER_SIZE,
    SK_STAGE_FILE_MAGIC, SK_STAGE_FILE_VERSION, SK_STAGE_MANIFEST_WIRE_SIZE,
    SK_STAGE_RANGE_WIRE_SIZE, decode_kstg_file, encode_kstg_file,
};
pub use transport::KernelSessionTransport;
