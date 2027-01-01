//! Host control-plane runtime coordinator unifying partition-private shared-memory channels:
//! - `SKCK` v2 (`sidekernel_clock::ClockAuthority`): ACPI `TAD0` + UEFI runtime clock authority
//! - `SKFB` v1 (`sidekernel_display::SharedFrameRing`): IVSHMEM-free framebuffer ring consumer
//! - `SKRS` v1 (`ResetMailboxWatcher`): guest `PrivateResetSystemLib` shutdown/reset observer
//!
//! Safety invariants (`SideKernelResetAbi.h`):
//! - A guest `"SKRS"` publication is strictly an advisory shutdown/reset request.
//! - Observing `"SKRS"` transitions the partition lifecycle `Running -> Stopping` and stamps
//!   `HostState = Observed (2)`.
//! - Transitioning `Stopping -> Stopped` and stamping `HostState = Reclaimed (3)` ONLY happens
//!   via `complete_host_reclamation()` after host DMA fencing and CPU reclamation have finished.

use sidekernel_clock::{ClockAuthority, ClockChannel, ClockError, SharedClockPages};
use sidekernel_core::InstanceState;
use sidekernel_display::{FrameLease, ReleaseOutcome, RingError, SharedFrameRing};

/// Magic signature for the 32-byte `SIDEKERNEL_RESET_MAILBOX` (`"SKRS"`).
pub const RESET_MAILBOX_MAGIC: [u8; 4] = *b"SKRS";
/// ABI version of `SIDEKERNEL_RESET_MAILBOX` (v1).
pub const RESET_ABI_VERSION: u16 = 1;
/// Exact byte size of `SIDEKERNEL_RESET_MAILBOX`.
pub const RESET_MAILBOX_SIZE: usize = 32;
/// Dedicated 4 KiB physical page size for the reset mailbox.
pub const RESET_PAGE_SIZE: usize = 4096;
/// Byte offset in the `SKRS` page for the 8-bit `SystemMemory` `FADT.RESET_REG` doorbell (`R41-P0-04`).
pub const FADT_RESET_DOORBELL_OFFSET: usize = 0x40;
/// Doorbell value written by Windows/Linux ACPI `RESET_REG` to request partition cold reboot.
pub const FADT_RESET_DOORBELL_VALUE: u8 = 0x01;
/// Byte offset in the `SKRS` page for the 8-bit `SystemMemory` `FADT.SLEEP_CONTROL_REG` (`R41-P0-04`).
pub const FADT_SLEEP_CONTROL_OFFSET: usize = 0x44;
/// ACPI 6.4 §7.4.2.5 `SLEEP_CONTROL_REG` bit 5 (`SLP_EN = 0x20`).
pub const FADT_SLEEP_CONTROL_SLP_EN_BIT: u8 = 1 << 5;
/// Byte offset in the `SKRS` page for `FADT.SLEEP_STATUS_REG`.
pub const FADT_SLEEP_STATUS_OFFSET: usize = 0x48;

/// Guest reset/shutdown reason matching `SIDEKERNEL_RESET_REASON_*` in `SideKernelResetAbi.h`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetReason {
    None = 0,
    Cold = 1,
    Warm = 2,
    Shutdown = 3,
    Platform = 4,
}

impl ResetReason {
    /// Decodes a raw `u32` reason code from `SIDEKERNEL_RESET_MAILBOX.ReasonCode`.
    pub fn from_u32(val: u32) -> Option<Self> {
        match val {
            0 => Some(Self::None),
            1 => Some(Self::Cold),
            2 => Some(Self::Warm),
            3 => Some(Self::Shutdown),
            4 => Some(Self::Platform),
            _ => None,
        }
    }
}

/// Host lifecycle state written to `SIDEKERNEL_RESET_MAILBOX.HostState` (`SIDEKERNEL_RESET_STATE_*`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetHostState {
    Idle = 0,
    Requested = 1,
    Observed = 2,
    Reclaimed = 3,
}

impl ResetHostState {
    /// Decodes a raw `u32` host state from `SIDEKERNEL_RESET_MAILBOX.HostState`.
    pub fn from_u32(val: u32) -> Option<Self> {
        match val {
            0 => Some(Self::Idle),
            1 => Some(Self::Requested),
            2 => Some(Self::Observed),
            3 => Some(Self::Reclaimed),
            _ => None,
        }
    }
}

/// Validated guest reset/shutdown request observed from the `"SKRS"` v1 mailbox page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservedResetRequest {
    pub epoch: u64,
    pub reason: ResetReason,
    pub request_id: u32,
}

/// Validation and state-machine errors for `ResetMailboxWatcher`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResetMailboxError {
    InvalidPageLength(usize),
    InvalidEpoch(u64),
    CorruptHeader(String),
    EpochMismatch { expected: u64, actual: u64 },
    InvalidReason(u32),
    InvalidTransition(String),
}

impl std::fmt::Display for ResetMailboxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPageLength(len) => {
                write!(f, "SKRS mailbox slice length {len} < {RESET_MAILBOX_SIZE}")
            }
            Self::InvalidEpoch(e) => write!(f, "SKRS epoch {e} must be non-zero"),
            Self::CorruptHeader(msg) => write!(f, "corrupt SKRS mailbox header: {msg}"),
            Self::EpochMismatch { expected, actual } => {
                write!(f, "SKRS epoch mismatch: expected {expected}, got {actual}")
            }
            Self::InvalidReason(r) => write!(f, "invalid SKRS reset reason code {r}"),
            Self::InvalidTransition(msg) => write!(f, "invalid SKRS host transition: {msg}"),
        }
    }
}

impl std::error::Error for ResetMailboxError {}

/// Host-side watcher for the partition-private `"SKRS"` v1 reset notification mailbox page.
#[derive(Debug, Clone)]
pub struct ResetMailboxWatcher {
    expected_epoch: u64,
    last_observed_request_id: u32,
    host_state: ResetHostState,
}

impl ResetMailboxWatcher {
    /// Creates a new watcher bound to a non-zero partition incarnation `expected_epoch`.
    pub fn new(expected_epoch: u64) -> Result<Self, ResetMailboxError> {
        if expected_epoch == 0 {
            return Err(ResetMailboxError::InvalidEpoch(0));
        }
        Ok(Self {
            expected_epoch,
            last_observed_request_id: 0,
            host_state: ResetHostState::Idle,
        })
    }

    /// Initializes a 4 KiB reset mailbox page before guest dispatch (`HostState = Idle`).
    pub fn init_page(page: &mut [u8], epoch: u64) -> Result<(), ResetMailboxError> {
        if epoch == 0 {
            return Err(ResetMailboxError::InvalidEpoch(0));
        }
        if page.len() < RESET_MAILBOX_SIZE {
            return Err(ResetMailboxError::InvalidPageLength(page.len()));
        }
        page.fill(0u8);
        page[0..4].copy_from_slice(&RESET_MAILBOX_MAGIC);
        page[4..6].copy_from_slice(&RESET_ABI_VERSION.to_le_bytes());
        page[6..8].copy_from_slice(&0u16.to_le_bytes());
        page[8..16].copy_from_slice(&epoch.to_le_bytes());
        page[16..20].copy_from_slice(&(ResetReason::None as u32).to_le_bytes());
        page[20..24].copy_from_slice(&0u32.to_le_bytes());
        page[24..28].copy_from_slice(&0u32.to_le_bytes());
        page[28..32].copy_from_slice(&(ResetHostState::Idle as u32).to_le_bytes());
        Ok(())
    }

    /// Returns the watcher's current host-side observation state.
    pub fn host_state(&self) -> ResetHostState {
        self.host_state
    }

    /// Polls the shared `"SKRS"` v1 page for a newly published guest reset/shutdown request.
    ///
    /// - Ignores idle (`request_id == 0`) or in-flight/torn (`published_id != request_id`) writes.
    /// - Rejects corrupt magic/version/flags, wrong epoch, or unknown reason codes.
    /// - On first observation of a new monotonic `request_id`, stamps `HostState = Observed (2)`.
    pub fn poll(
        &mut self,
        page: &mut [u8],
    ) -> Result<Option<ObservedResetRequest>, ResetMailboxError> {
        if page.len() < RESET_MAILBOX_SIZE {
            return Err(ResetMailboxError::InvalidPageLength(page.len()));
        }
        if page[0..4] != RESET_MAILBOX_MAGIC {
            return Err(ResetMailboxError::CorruptHeader(String::from(
                "magic != 'SKRS'",
            )));
        }
        let version: u16 = u16::from_le_bytes([page[4], page[5]]);
        let flags: u16 = u16::from_le_bytes([page[6], page[7]]);
        if version != RESET_ABI_VERSION || flags != 0 {
            return Err(ResetMailboxError::CorruptHeader(format!(
                "version={version}, flags={flags:#x}"
            )));
        }
        let epoch: u64 = u64::from_le_bytes([
            page[8], page[9], page[10], page[11], page[12], page[13], page[14], page[15],
        ]);
        if epoch != self.expected_epoch {
            return Err(ResetMailboxError::EpochMismatch {
                expected: self.expected_epoch,
                actual: epoch,
            });
        }
        let reason_raw: u32 = u32::from_le_bytes([page[16], page[17], page[18], page[19]]);
        let request_id: u32 = u32::from_le_bytes([page[20], page[21], page[22], page[23]]);
        let published_id: u32 = u32::from_le_bytes([page[24], page[25], page[26], page[27]]);

        if request_id > 0
            && published_id == request_id
            && request_id > self.last_observed_request_id
        {
            let reason: ResetReason = match ResetReason::from_u32(reason_raw) {
                Some(r) if r != ResetReason::None => r,
                _ => return Err(ResetMailboxError::InvalidReason(reason_raw)),
            };

            self.last_observed_request_id = request_id;
            self.host_state = ResetHostState::Observed;
            page[28..32].copy_from_slice(&(ResetHostState::Observed as u32).to_le_bytes());

            return Ok(Some(ObservedResetRequest {
                epoch,
                reason,
                request_id,
            }));
        }

        // R41-P0-04: Also observe zero-port-I/O ACPI 6.4 `SystemMemory` `FADT.RESET_REG` (+0x40)
        // and `FADT.SLEEP_CONTROL_REG` (+0x44, bit 5 `SLP_EN`) doorbells when idle.
        if self.host_state == ResetHostState::Idle && page.len() >= FADT_SLEEP_STATUS_OFFSET + 4 {
            let acpi_reason: Option<ResetReason> =
                if page[FADT_RESET_DOORBELL_OFFSET] == FADT_RESET_DOORBELL_VALUE {
                    Some(ResetReason::Cold)
                } else if (page[FADT_SLEEP_CONTROL_OFFSET] & FADT_SLEEP_CONTROL_SLP_EN_BIT) != 0 {
                    Some(ResetReason::Shutdown)
                } else {
                    None
                };
            if let Some(reason) = acpi_reason {
                let synth_id: u32 = self.last_observed_request_id.saturating_add(1);
                self.last_observed_request_id = synth_id;
                self.host_state = ResetHostState::Observed;
                page[28..32].copy_from_slice(&(ResetHostState::Observed as u32).to_le_bytes());
                return Ok(Some(ObservedResetRequest {
                    epoch,
                    reason,
                    request_id: synth_id,
                }));
            }
        }

        Ok(None)
    }

    /// Stamps `HostState = Reclaimed (3)` ONLY after host DMA fencing and CPU teardown have completed.
    ///
    /// Accepts BOTH guest-initiated shutdown (`Observed`) and host-initiated stop / Force Power Off
    /// (`Idle`, after validating `"SKRS"` magic/version/flags/epoch on `page`) (`R22-P2-01`).
    pub fn mark_reclaimed(&mut self, page: &mut [u8]) -> Result<(), ResetMailboxError> {
        if page.len() < RESET_MAILBOX_SIZE {
            return Err(ResetMailboxError::InvalidPageLength(page.len()));
        }
        if !matches!(
            self.host_state,
            ResetHostState::Observed | ResetHostState::Idle
        ) {
            return Err(ResetMailboxError::InvalidTransition(format!(
                "cannot mark reclaimed from {:?}",
                self.host_state
            )));
        }
        if page[0..4] != RESET_MAILBOX_MAGIC {
            return Err(ResetMailboxError::CorruptHeader(String::from(
                "magic != 'SKRS'",
            )));
        }
        let version: u16 = u16::from_le_bytes([page[4], page[5]]);
        let flags: u16 = u16::from_le_bytes([page[6], page[7]]);
        if version != RESET_ABI_VERSION || flags != 0 {
            return Err(ResetMailboxError::CorruptHeader(format!(
                "version={version}, flags={flags:#x}"
            )));
        }
        let epoch: u64 = u64::from_le_bytes([
            page[8], page[9], page[10], page[11], page[12], page[13], page[14], page[15],
        ]);
        if epoch != self.expected_epoch {
            return Err(ResetMailboxError::EpochMismatch {
                expected: self.expected_epoch,
                actual: epoch,
            });
        }
        self.host_state = ResetHostState::Reclaimed;
        page[28..32].copy_from_slice(&(ResetHostState::Reclaimed as u32).to_le_bytes());
        Ok(())
    }
}

/// Unified host control-plane errors across `SKCK`, `SKFB`, and `SKRS`.
#[derive(Debug)]
pub enum ControlPlaneError {
    Clock(ClockError),
    Display(RingError),
    Reset(ResetMailboxError),
    InvalidState(String),
}

impl std::fmt::Display for ControlPlaneError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Clock(e) => write!(f, "SKCK clock error: {e}"),
            Self::Display(e) => write!(f, "SKFB display ring error: {e}"),
            Self::Reset(e) => write!(f, "SKRS reset mailbox error: {e}"),
            Self::InvalidState(s) => write!(f, "invalid control-plane lifecycle state: {s}"),
        }
    }
}

impl std::error::Error for ControlPlaneError {}

/// Single tick summary returned by `PartitionControlPlane::tick()`.
#[derive(Debug)]
pub struct ControlPlaneTickOutcome {
    /// Whether the ACPI `TAD0` clock mailbox had a request serviced.
    pub acpi_clock_serviced: bool,
    /// Whether the UEFI runtime clock mailbox had a request serviced.
    pub uefi_clock_serviced: bool,
    /// Latest guest display frame lease acquired from `SKFB`, if any.
    pub display_frame: Option<FrameLease>,
    /// Newly observed guest `SKRS` reset/shutdown request, if any.
    pub reset_request: Option<ObservedResetRequest>,
    /// Resulting partition lifecycle state after this tick.
    pub state: InstanceState,
}

/// Userspace host control-plane coordinator for a single live SideKernel partition.
///
/// Combines `ClockAuthority` (`SKCK`), `SharedFrameRing` (`SKFB`), `ResetMailboxWatcher` (`SKRS`),
/// and the `Running -> Stopping -> Stopped` lifecycle state machine.
pub struct PartitionControlPlane {
    epoch: u64,
    state: InstanceState,
    clock: ClockAuthority,
    display_ring: SharedFrameRing,
    reset_watcher: ResetMailboxWatcher,
    pending_reset: Option<ObservedResetRequest>,
}

impl PartitionControlPlane {
    /// Creates a live control-plane coordinator in `InstanceState::Running`, publishing the
    /// initial `SKCK` snapshots and initializing the `SKRS` mailbox page.
    pub fn start_running(
        epoch: u64,
        mut clock: ClockAuthority,
        clock_pages: &mut SharedClockPages,
        initial_tick: u64,
        display_ring: SharedFrameRing,
        reset_page: &mut [u8],
    ) -> Result<Self, ControlPlaneError> {
        let reset_watcher: ResetMailboxWatcher =
            ResetMailboxWatcher::new(epoch).map_err(ControlPlaneError::Reset)?;
        ResetMailboxWatcher::init_page(reset_page, epoch).map_err(ControlPlaneError::Reset)?;
        clock
            .publish_both(clock_pages, initial_tick)
            .map_err(ControlPlaneError::Clock)?;
        Ok(Self {
            epoch,
            state: InstanceState::Running,
            clock,
            display_ring,
            reset_watcher,
            pending_reset: None,
        })
    }

    /// Returns the current lifecycle state (`Running`, `Stopping`, or `Stopped`).
    pub fn state(&self) -> InstanceState {
        self.state
    }

    /// Returns the last observed guest reset/shutdown request, if any.
    pub fn pending_reset(&self) -> Option<ObservedResetRequest> {
        self.pending_reset
    }

    /// Borrows the underlying `SharedFrameRing` (for releasing leases or inspecting state).
    pub fn display_ring(&self) -> &SharedFrameRing {
        &self.display_ring
    }

    /// Executes one host daemon control-plane polling cycle across `SKCK`, `SKFB`, and `SKRS`.
    pub fn tick(
        &mut self,
        clock_pages: &mut SharedClockPages,
        now_ticks: u64,
        reset_page: &mut [u8],
    ) -> Result<ControlPlaneTickOutcome, ControlPlaneError> {
        if self.state == InstanceState::Stopped {
            return Ok(ControlPlaneTickOutcome {
                acpi_clock_serviced: false,
                uefi_clock_serviced: false,
                display_frame: None,
                reset_request: None,
                state: self.state,
            });
        }

        let acpi_clock_serviced: bool = self
            .clock
            .poll_mailbox(ClockChannel::Acpi, clock_pages, now_ticks)
            .map_err(ControlPlaneError::Clock)?;
        let uefi_clock_serviced: bool = self
            .clock
            .poll_mailbox(ClockChannel::Uefi, clock_pages, now_ticks)
            .map_err(ControlPlaneError::Clock)?;
        if !acpi_clock_serviced && !uefi_clock_serviced {
            self.clock
                .publish_both(clock_pages, now_ticks)
                .map_err(ControlPlaneError::Clock)?;
        }

        let display_frame: Option<FrameLease> = self
            .display_ring
            .consumer_acquire_latest(self.epoch, None)
            .map_err(ControlPlaneError::Display)?;

        let reset_request: Option<ObservedResetRequest> = self
            .reset_watcher
            .poll(reset_page)
            .map_err(ControlPlaneError::Reset)?;
        if let Some(req) = reset_request {
            self.pending_reset = Some(req);
            if self.state == InstanceState::Running {
                self.state = InstanceState::Stopping;
            }
        }

        Ok(ControlPlaneTickOutcome {
            acpi_clock_serviced,
            uefi_clock_serviced,
            display_frame,
            reset_request,
            state: self.state,
        })
    }

    /// Releases a previously acquired software display frame lease back to `SKFB`.
    pub fn release_display_frame(
        &self,
        lease: FrameLease,
    ) -> Result<ReleaseOutcome, ControlPlaneError> {
        self.display_ring
            .release_lease(lease)
            .map_err(|boxed: Box<(RingError, FrameLease)>| ControlPlaneError::Display(boxed.0))
    }

    /// Initiates a host-driven stop / Force Power Off (`Running -> Stopping`) when the host
    /// tears down a partition without waiting for a guest `"SKRS"` request (`R22-P2-01`).
    pub fn begin_host_stop(&mut self) -> Result<(), ControlPlaneError> {
        if self.state != InstanceState::Running {
            return Err(ControlPlaneError::InvalidState(format!(
                "begin_host_stop requires Running state, found {:?}",
                self.state
            )));
        }
        self.state = InstanceState::Stopping;
        Ok(())
    }

    /// Completes host teardown after DMA fencing and CPU reclamation have succeeded:
    /// transitions `Stopping -> Stopped` and marks `SKRS HostState = Reclaimed (3)`.
    pub fn complete_host_reclamation(
        &mut self,
        reset_page: &mut [u8],
    ) -> Result<(), ControlPlaneError> {
        if self.state != InstanceState::Stopping {
            return Err(ControlPlaneError::InvalidState(format!(
                "complete_host_reclamation requires Stopping state, found {:?}",
                self.state
            )));
        }
        self.reset_watcher
            .mark_reclaimed(reset_page)
            .map_err(ControlPlaneError::Reset)?;
        self.state = InstanceState::Stopped;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use sidekernel_clock::{
        CLOCK_DEFAULT_HZ, CivilTime, ClockMailbox, MAILBOX_OP_GET, MAILBOX_OP_SET,
        TIMEZONE_UNSPECIFIED, read_coherent_snapshot,
    };
    use sidekernel_display::{DRM_FORMAT_XRGB8888, PublishOutcome, ReleaseOutcome};

    use super::*;

    /// Helper simulating a guest `PrivateResetSystemLib` write to the `"SKRS"` v1 mailbox page.
    fn simulate_guest_skrs_publish(page: &mut [u8], epoch: u64, reason: ResetReason, req_id: u32) {
        page[0..4].copy_from_slice(&RESET_MAILBOX_MAGIC);
        page[4..6].copy_from_slice(&RESET_ABI_VERSION.to_le_bytes());
        page[6..8].copy_from_slice(&0u16.to_le_bytes());
        page[8..16].copy_from_slice(&epoch.to_le_bytes());
        page[16..20].copy_from_slice(&(reason as u32).to_le_bytes());
        page[20..24].copy_from_slice(&req_id.to_le_bytes());
        // PublishedId written LAST (offset 24..28) to atomically publish the request.
        page[24..28].copy_from_slice(&req_id.to_le_bytes());
    }

    #[test]
    fn stage5c_host_control_plane_unifies_skck_skfb_skrs_and_lifecycle_transitions() {
        let epoch: u64 = 42;
        let initial_time: CivilTime = CivilTime {
            year: 2026,
            month: 12,
            day: 31,
            hour: 23,
            minute: 59,
            second: 50,
            nanosecond: 0,
            timezone: TIMEZONE_UNSPECIFIED,
            daylight: 0,
        };
        let clock: ClockAuthority =
            ClockAuthority::new(epoch, 1, initial_time, 1_000_000, CLOCK_DEFAULT_HZ)
                .expect("clock authority");
        let mut clock_pages: SharedClockPages = SharedClockPages::default();
        let display_ring: SharedFrameRing =
            SharedFrameRing::new(epoch, 3, 64 * 1024).expect("display ring");
        let mut reset_page: Vec<u8> = vec![0u8; RESET_PAGE_SIZE];

        let mut cp: PartitionControlPlane = PartitionControlPlane::start_running(
            epoch,
            clock,
            &mut clock_pages,
            1_000_000,
            display_ring,
            &mut reset_page,
        )
        .expect("start control plane");
        assert_eq!(cp.state(), InstanceState::Running);
        assert_eq!(
            u32::from_le_bytes([
                reset_page[28],
                reset_page[29],
                reset_page[30],
                reset_page[31]
            ]),
            ResetHostState::Idle as u32
        );

        // 1. Guest submits a UEFI `SetTime(2027-01-01 00:15:30 UTC)` and ACPI `_GRT` GET request,
        //    plus publishes a 64x64 XRGB8888 frame into `SKFB`!
        let new_time: CivilTime = CivilTime {
            year: 2027,
            month: 1,
            day: 1,
            hour: 0,
            minute: 15,
            second: 30,
            nanosecond: 0,
            timezone: 0,
            daylight: 0,
        };
        let uefi_set_req: ClockMailbox = ClockMailbox {
            epoch,
            op: MAILBOX_OP_SET,
            request_id: 1,
            time_input: new_time.to_efi_time_bytes().expect("uefi time"),
            expiry_tick: 10_000_000,
            published_request_id: 1,
        };
        clock_pages
            .publish_mailbox_request(ClockChannel::Uefi, uefi_set_req)
            .expect("publish uefi set");
        let acpi_get_req: ClockMailbox = ClockMailbox {
            epoch,
            op: MAILBOX_OP_GET,
            request_id: 1,
            time_input: [0u8; 16],
            expiry_tick: 10_000_000,
            published_request_id: 1,
        };
        clock_pages
            .publish_mailbox_request(ClockChannel::Acpi, acpi_get_req)
            .expect("publish acpi get");

        let mut frame_pixels: Vec<u8> = vec![0u8; 256 * 64];
        frame_pixels[0..4].copy_from_slice(&[0x33u8, 0x22u8, 0x11u8, 0x00u8]);
        let pub_res: PublishOutcome = cp
            .display_ring()
            .producer_publish(
                epoch,
                64,
                64,
                256,
                DRM_FORMAT_XRGB8888,
                2_000_000,
                &frame_pixels,
            )
            .expect("publish frame");
        assert!(matches!(
            pub_res,
            PublishOutcome::Published { sequence: 1, .. }
        ));

        // 2. Host daemon ticks: services BOTH clock channels + acquires live SKFB frame + stays Running!
        let tick1: ControlPlaneTickOutcome = cp
            .tick(&mut clock_pages, 2_000_000, &mut reset_page)
            .expect("tick 1");
        assert!(tick1.acpi_clock_serviced);
        assert!(tick1.uefi_clock_serviced);
        assert_eq!(tick1.state, InstanceState::Running);
        assert!(tick1.reset_request.is_none());

        let uefi_snap =
            read_coherent_snapshot(&clock_pages.uefi_snapshot, epoch).expect("coherent uefi snap");
        let decoded_uefi: CivilTime = uefi_snap.civil_time().expect("decode uefi");
        assert_eq!(decoded_uefi.year, 2027);
        assert_eq!(decoded_uefi.month, 1);
        assert_eq!(decoded_uefi.day, 1);
        assert_eq!(decoded_uefi.hour, 0);
        assert_eq!(decoded_uefi.minute, 15);
        assert_eq!(decoded_uefi.second, 30);

        let lease: FrameLease = tick1.display_frame.expect("acquired frame lease");
        assert_eq!(lease.sequence(), 1);
        assert_eq!(
            &lease.fallback_pixels()[0..4],
            &[0x33u8, 0x22u8, 0x11u8, 0x00u8]
        );
        assert_eq!(
            cp.release_display_frame(lease).expect("release lease"),
            ReleaseOutcome::Freed
        );

        // 3. Torn/in-flight SKRS write (`RequestId=1, PublishedId=0`) must NOT trigger shutdown!
        reset_page[16..20].copy_from_slice(&(ResetReason::Shutdown as u32).to_le_bytes());
        reset_page[20..24].copy_from_slice(&1u32.to_le_bytes());
        reset_page[24..28].copy_from_slice(&0u32.to_le_bytes());
        let tick2: ControlPlaneTickOutcome = cp
            .tick(&mut clock_pages, 3_000_000, &mut reset_page)
            .expect("tick 2");
        assert_eq!(tick2.state, InstanceState::Running);
        assert!(tick2.reset_request.is_none());

        // 4. Guest finishes publishing `SKRS` v1 shutdown (`PublishedId == RequestId == 1`)!
        simulate_guest_skrs_publish(&mut reset_page, epoch, ResetReason::Shutdown, 1);
        let tick3: ControlPlaneTickOutcome = cp
            .tick(&mut clock_pages, 4_000_000, &mut reset_page)
            .expect("tick 3");
        assert_eq!(tick3.state, InstanceState::Stopping);
        assert_eq!(
            tick3.reset_request,
            Some(ObservedResetRequest {
                epoch,
                reason: ResetReason::Shutdown,
                request_id: 1,
            })
        );
        assert_eq!(
            u32::from_le_bytes([
                reset_page[28],
                reset_page[29],
                reset_page[30],
                reset_page[31]
            ]),
            ResetHostState::Observed as u32
        );

        // 5. Idempotent poll while Stopping does not duplicate observation; cannot reclaim before Stopping.
        let tick4: ControlPlaneTickOutcome = cp
            .tick(&mut clock_pages, 5_000_000, &mut reset_page)
            .expect("tick 4");
        assert_eq!(tick4.state, InstanceState::Stopping);
        assert!(tick4.reset_request.is_none());

        // 6. Host finishes DMA fence + CPU teardown -> `complete_host_reclamation()` transitions
        //    `Stopping -> Stopped` and stamps `HostState = Reclaimed (3)`!
        cp.complete_host_reclamation(&mut reset_page)
            .expect("complete reclamation");
        assert_eq!(cp.state(), InstanceState::Stopped);
        assert_eq!(
            u32::from_le_bytes([
                reset_page[28],
                reset_page[29],
                reset_page[30],
                reset_page[31]
            ]),
            ResetHostState::Reclaimed as u32
        );
    }

    #[test]
    fn skrs_watcher_rejects_wrong_epoch_corrupt_magic_and_out_of_order_reclaim() {
        let mut page: Vec<u8> = vec![0u8; RESET_PAGE_SIZE];
        ResetMailboxWatcher::init_page(&mut page, 99).expect("init");
        let mut watcher: ResetMailboxWatcher = ResetMailboxWatcher::new(99).expect("watcher");

        // Double-reclaim rejected cleanly; host-initiated reclaim from Idle succeeds after header check (`R22-P2-01`).
        let mut reclaim_watcher: ResetMailboxWatcher = ResetMailboxWatcher::new(99).expect("w2");
        reclaim_watcher
            .mark_reclaimed(&mut page)
            .expect("host-initiated reclaim from Idle");
        assert!(reclaim_watcher.mark_reclaimed(&mut page).is_err());
        ResetMailboxWatcher::init_page(&mut page, 99).expect("re-init");

        // Wrong epoch rejected.
        simulate_guest_skrs_publish(&mut page, 100, ResetReason::Cold, 1);
        assert!(matches!(
            watcher.poll(&mut page),
            Err(ResetMailboxError::EpochMismatch {
                expected: 99,
                actual: 100
            })
        ));

        // Invalid reason code rejected.
        simulate_guest_skrs_publish(&mut page, 99, ResetReason::Cold, 1);
        page[16..20].copy_from_slice(&99u32.to_le_bytes());
        assert!(matches!(
            watcher.poll(&mut page),
            Err(ResetMailboxError::InvalidReason(99))
        ));

        // Corrupt magic rejected.
        page[0..4].copy_from_slice(b"NOPE");
        assert!(matches!(
            watcher.poll(&mut page),
            Err(ResetMailboxError::CorruptHeader(_))
        ));
    }

    #[test]
    fn r22_p2_01_host_initiated_force_stop_reclaims_cleanly_without_guest_skrs() {
        let epoch: u64 = 55;
        let initial_time: CivilTime = CivilTime {
            year: 2026,
            month: 12,
            day: 31,
            hour: 12,
            minute: 0,
            second: 0,
            nanosecond: 0,
            timezone: TIMEZONE_UNSPECIFIED,
            daylight: 0,
        };
        let clock: ClockAuthority =
            ClockAuthority::new(epoch, 1, initial_time, 1_000_000, CLOCK_DEFAULT_HZ).expect("clk");
        let mut clock_pages: SharedClockPages = SharedClockPages::default();
        let display_ring: SharedFrameRing =
            SharedFrameRing::new(epoch, 2, 64 * 1024).expect("ring");
        let mut reset_page: Vec<u8> = vec![0u8; RESET_PAGE_SIZE];

        let mut cp: PartitionControlPlane = PartitionControlPlane::start_running(
            epoch,
            clock,
            &mut clock_pages,
            1_000_000,
            display_ring,
            &mut reset_page,
        )
        .expect("start");
        assert_eq!(cp.state(), InstanceState::Running);
        // Cannot reclaim directly from Running before begin_host_stop().
        assert!(cp.complete_host_reclamation(&mut reset_page).is_err());

        cp.begin_host_stop().expect("begin host stop");
        assert_eq!(cp.state(), InstanceState::Stopping);
        cp.complete_host_reclamation(&mut reset_page)
            .expect("host-initiated reclamation from Idle SKRS");
        assert_eq!(cp.state(), InstanceState::Stopped);
        assert_eq!(
            u32::from_le_bytes([
                reset_page[28],
                reset_page[29],
                reset_page[30],
                reset_page[31]
            ]),
            ResetHostState::Reclaimed as u32
        );
    }

    #[test]
    fn r41_p0_04_observes_acpi_system_memory_fadt_reset_and_s5_sleep_doorbells() {
        let mut page: Vec<u8> = vec![0u8; RESET_PAGE_SIZE];
        ResetMailboxWatcher::init_page(&mut page, 77).expect("init");
        let mut w_reset: ResetMailboxWatcher = ResetMailboxWatcher::new(77).expect("w_reset");
        assert!(w_reset.poll(&mut page).expect("idle poll").is_none());

        // Guest OS writes FADT.RESET_REG = 0x01 at +0x40 -> triggers ResetReason::Cold!
        page[FADT_RESET_DOORBELL_OFFSET] = FADT_RESET_DOORBELL_VALUE;
        let obs_reset: ObservedResetRequest = w_reset
            .poll(&mut page)
            .expect("poll reset")
            .expect("observed reset");
        assert_eq!(obs_reset.reason, ResetReason::Cold);
        assert_eq!(w_reset.host_state(), ResetHostState::Observed);
        // Subsequent polls remain idempotent.
        assert!(w_reset.poll(&mut page).expect("poll 2").is_none());

        // Guest OS writes FADT.SLEEP_CONTROL_REG = (5 << 2) | SLP_EN (0x34) at +0x44 -> Shutdown!
        ResetMailboxWatcher::init_page(&mut page, 78).expect("init 78");
        let mut w_sleep: ResetMailboxWatcher = ResetMailboxWatcher::new(78).expect("w_sleep");
        page[FADT_SLEEP_CONTROL_OFFSET] = (5u8 << 2) | FADT_SLEEP_CONTROL_SLP_EN_BIT;
        let obs_sleep: ObservedResetRequest = w_sleep
            .poll(&mut page)
            .expect("poll sleep")
            .expect("observed sleep");
        assert_eq!(obs_sleep.reason, ResetReason::Shutdown);
        assert_eq!(w_sleep.host_state(), ResetHostState::Observed);
    }
}
