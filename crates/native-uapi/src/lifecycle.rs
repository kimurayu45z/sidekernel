//! Cache-line-aligned CPU park-slot model and partition session lifecycle states.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use thiserror::Error;

/// Errors returned by UAPI validation or lease state transitions.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum UapiError {
    /// Caller supplied a stale lease generation.
    #[error("stale generation: expected {expected}, got {got}")]
    StaleGeneration {
        /// Current authoritative generation.
        expected: u64,
        /// Supplied generation.
        got: u64,
    },

    /// Reserved UAPI field was non-zero.
    #[error("reserved field must be zero")]
    NonZeroReserved,

    /// Invalid state transition attempted.
    #[error("invalid session state transition from {from:?} during {op}")]
    InvalidState {
        /// Current session state.
        from: SessionState,
        /// Operation name.
        op: &'static str,
    },

    /// Required IOMMU group was not completely leased.
    #[error("incomplete IOMMU group {group}: {leased}/{total} devices leased")]
    IncompleteIommuGroup {
        /// IOMMU group ID.
        group: u32,
        /// Number of leased devices.
        leased: usize,
        /// Total devices in the group.
        total: usize,
    },

    /// CPU failed to acknowledge parking or return within timeout -> partition quarantined.
    #[error("CPU APIC {apic_id} failed to reach expected park state; partition quarantined")]
    CpuQuarantined {
        /// Unresponsive CPU physical APIC ID.
        apic_id: u32,
    },

    /// Requested resource or fault-injected step failed cleanly.
    #[error("resource operation failed: {0}")]
    OperationFailed(String),

    /// Explicit kernel errno propagated from an effect driver or exact UAPI rule (R6-01).
    #[error("kernel errno {errno}: {message}")]
    KernelErrno {
        /// Negative Linux errno (e.g. `-5` for `-EIO`, `-12` for `-ENOMEM`, `-19` for `-ENODEV`).
        errno: i32,
        /// Diagnostic message.
        message: String,
    },
}

impl UapiError {
    /// Maps this error to the exact negative Linux kernel errno returned by `sidekernel_state.c`.
    pub fn to_linux_errno(&self) -> i32 {
        match self {
            Self::StaleGeneration { .. } => -116,     // -ESTALE
            Self::NonZeroReserved => -22,             // -EINVAL
            Self::InvalidState { .. } => -16,         // -EBUSY
            Self::IncompleteIommuGroup { .. } => -13, // -EACCES
            Self::CpuQuarantined { .. } => -110,      // -ETIMEDOUT
            Self::KernelErrno { errno, .. } => *errno,
            Self::OperationFailed(msg) => {
                if msg.contains("duplicate")
                    || msg.contains("already leased")
                    || msg.contains("overlapping RAM")
                {
                    -17 // -EEXIST
                } else if msg.contains("exceeded SK_MAX_") {
                    -28 // -ENOSPC
                } else if msg.contains("outside leased usable RAM")
                    || msg.contains("not fully covered by leased UsableRam")
                {
                    -14 // -EFAULT
                } else if msg.contains("counter overflow") || msg.contains("pool offset overflow") {
                    -75 // -EOVERFLOW
                } else if msg.contains("FLR reset failed")
                    || msg.contains("injected IOMMU")
                    || msg.contains("DMA fencing")
                    || msg.contains("SK_STOP failed")
                {
                    -5 // -EIO
                } else if msg.contains("while DMA is active") {
                    -16 // -EBUSY
                } else {
                    -22 // -EINVAL
                }
            }
        }
    }
}

/// Lifecycle state of an individual physical CPU managed by the host kernel module.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuParkState {
    /// Running normally under host Linux.
    HostOnline = 0,
    /// Transitioning offline from Linux scheduler.
    Offlining = 1,
    /// Parked cleanly in the kernel-private park loop awaiting dispatch.
    Parked = 2,
    /// Dispatch fields published; waiting for CPU to claim and jump.
    DispatchPending = 3,
    /// Executing the bare-metal payload / second OS.
    PayloadRunning = 4,
    /// Returned from payload into the park loop after orderly shutdown.
    ParkedReturn = 5,
    /// Uncertain transition or unresponsive CPU — permanently fenced until host reboot.
    Quarantined = 6,
}

impl CpuParkState {
    /// Decodes a raw `u32` atomic state value.
    pub fn from_u32(val: u32) -> Option<Self> {
        match val {
            0 => Some(Self::HostOnline),
            1 => Some(Self::Offlining),
            2 => Some(Self::Parked),
            3 => Some(Self::DispatchPending),
            4 => Some(Self::PayloadRunning),
            5 => Some(Self::ParkedReturn),
            6 => Some(Self::Quarantined),
            _ => None,
        }
    }
}

/// Cache-line-aligned kernel-private CPU park slot (64 bytes).
///
/// Protocol: host writes immutable dispatch fields (`entry_phys`, `stack_top_phys`,
/// `cr3_phys`, `hob_phys`) BEFORE release-storing `CpuParkState::DispatchPending`;
/// the parked CPU acquire-loads `state` before reading those fields.
#[repr(C, align(64))]
#[derive(Debug)]
pub struct ParkSlot {
    pub generation: u64,
    pub apic_id: u32,
    pub state: AtomicU32,
    pub entry_phys: u64,
    pub stack_top_phys: u64,
    pub cr3_phys: u64,
    pub hob_phys: u64,
    pub acknowledged_gen: AtomicU64,
    pub reserved: u64,
}

impl ParkSlot {
    /// Initializes a host-online park slot for `apic_id`.
    pub fn new(apic_id: u32) -> Self {
        Self {
            generation: 0,
            apic_id,
            state: AtomicU32::new(CpuParkState::HostOnline as u32),
            entry_phys: 0,
            stack_top_phys: 0,
            cr3_phys: 0,
            hob_phys: 0,
            acknowledged_gen: AtomicU64::new(0),
            reserved: 0,
        }
    }

    /// Reads the current `CpuParkState` with `Acquire` ordering.
    pub fn load_state(&self) -> CpuParkState {
        let raw: u32 = self.state.load(Ordering::Acquire);
        CpuParkState::from_u32(raw).unwrap_or(CpuParkState::Quarantined)
    }

    /// Publishes immutable dispatch parameters and transitions `Parked` -> `DispatchPending`.
    pub fn publish_dispatch(
        &mut self,
        generation: u64,
        entry_phys: u64,
        stack_top_phys: u64,
        cr3_phys: u64,
        hob_phys: u64,
    ) -> Result<(), UapiError> {
        if self.load_state() != CpuParkState::Parked {
            return Err(UapiError::CpuQuarantined {
                apic_id: self.apic_id,
            });
        }
        if self.acknowledged_gen.load(Ordering::Acquire) != generation {
            return Err(UapiError::StaleGeneration {
                expected: generation,
                got: self.acknowledged_gen.load(Ordering::Acquire),
            });
        }
        self.generation = generation;
        self.entry_phys = entry_phys;
        self.stack_top_phys = stack_top_phys;
        self.cr3_phys = cr3_phys;
        self.hob_phys = hob_phys;
        self.state
            .store(CpuParkState::DispatchPending as u32, Ordering::Release);
        Ok(())
    }
}

/// Authoritative session state owned by the host kernel module.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Accepting resource lease configuration (`SK_ADD_*`, `SK_STAGE`).
    Configuring = 0,
    /// All CPUs parked in current generation and image staged; ready for `SK_START`.
    Parked = 1,
    /// Partition BSP dispatched and executing bare-metal payload / second OS.
    Running = 2,
    /// Orderly shutdown completed; DMA fenced and CPUs parked for release.
    Stopped = 3,
    /// Uncertain CPU or reset failure; resources held permanently until host reboot.
    Quarantined = 4,
    /// All leases cleanly released and returned to host Linux.
    Released = 5,
}

impl SessionState {
    /// Decodes a raw `u32` UAPI `sk_state.state` discriminant.
    pub fn from_u32(val: u32) -> Option<Self> {
        match val {
            0 => Some(Self::Configuring),
            1 => Some(Self::Parked),
            2 => Some(Self::Running),
            3 => Some(Self::Stopped),
            4 => Some(Self::Quarantined),
            5 => Some(Self::Released),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn park_slot_is_cache_line_aligned() {
        assert_eq!(std::mem::align_of::<ParkSlot>(), 64);
        assert_eq!(std::mem::size_of::<ParkSlot>(), 64);
    }
}
