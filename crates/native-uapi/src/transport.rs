//! Abstract host kernel session transport (`#![forbid(unsafe_code)]`).
//!
//! Unifies `SimulatedKernelSession` (in-memory deterministic test kernel) and live Linux
//! `/dev/sidekernel` ioctl transport (`sidekernel-native-sys::LinuxDeviceKernelSession`)
//! behind a single strongly typed interface.

use crate::abi::{SkCpu, SkId, SkImage, SkPci, SkRam, SkState};
use crate::lifecycle::{SessionState, UapiError};
use crate::mock_kernel::{SimulatedKernelSession, StagedDispatchImage};
use crate::stage_file::decode_kstg_file;

/// Uniform transport interface for driving a SideKernel host kernel module session.
pub trait KernelSessionTransport {
    /// Queries authoritative session generation, state, and last error (`SK_STATE`).
    fn query_state(&self) -> Result<SkState, UapiError>;

    /// Returns the most recently observed session lifecycle state.
    fn session_state(&self) -> SessionState;

    /// Leases a host physical CPU into the session (`SK_ADD_CPU`).
    fn add_cpu(&mut self, req: SkCpu) -> Result<(), UapiError>;

    /// Leases a pool-relative host physical RAM slice (`SK_ADD_RAM`).
    fn add_ram(&mut self, req: SkRam) -> Result<(), UapiError>;

    /// Leases a host PCI function and verifies whole IOMMU group ownership (`SK_ADD_PCI`).
    fn add_pci(&mut self, req: SkPci) -> Result<(), UapiError>;

    /// Stages a sealed `"KSTG"` v1 binary bundle and its validated dispatch manifest (`SK_STAGE`).
    fn stage_kstg(
        &mut self,
        generation: u64,
        manifest: StagedDispatchImage,
        kstg_bytes: &[u8],
    ) -> Result<(), UapiError>;

    /// Maps DMA, offlines/parks leased CPUs, and transitions `Configuring -> Parked` (`SK_PARK`).
    fn park(&mut self, req: SkId) -> Result<(), UapiError>;

    /// Dispatches the partition BSP into the staged payload (`SK_START`).
    fn start(&mut self, req: SkCpu) -> Result<(), UapiError>;

    /// Fences DMA, FLRs PCI devices, returns CPUs via SIPI, and transitions `Running -> Stopped` (`SK_STOP`).
    fn stop(&mut self, req: SkId) -> Result<(), UapiError>;

    /// Releases all leases back to host Linux (`SK_RELEASE`).
    fn release(&mut self, req: SkId) -> Result<(), UapiError>;
}

impl KernelSessionTransport for SimulatedKernelSession {
    fn query_state(&self) -> Result<SkState, UapiError> {
        Ok(self.state_snapshot())
    }

    fn session_state(&self) -> SessionState {
        SimulatedKernelSession::session_state(self)
    }

    fn add_cpu(&mut self, req: SkCpu) -> Result<(), UapiError> {
        SimulatedKernelSession::add_cpu(self, req)
    }

    fn add_ram(&mut self, req: SkRam) -> Result<(), UapiError> {
        SimulatedKernelSession::add_ram(self, req)
    }

    fn add_pci(&mut self, req: SkPci) -> Result<(), UapiError> {
        SimulatedKernelSession::add_pci(self, req)
    }

    fn stage_kstg(
        &mut self,
        generation: u64,
        manifest: StagedDispatchImage,
        kstg_bytes: &[u8],
    ) -> Result<(), UapiError> {
        if !kstg_bytes.is_empty() {
            let decoded = decode_kstg_file(kstg_bytes)
                .map_err(|e| UapiError::OperationFailed(format!("invalid KSTG v1 bundle: {e}")))?;
            if decoded.manifest != manifest {
                return Err(UapiError::OperationFailed(String::from(
                    "KSTG v1 wire manifest disagrees with StagedDispatchImage",
                )));
            }
        }
        SimulatedKernelSession::stage_image(
            self,
            SkImage {
                generation,
                fd: 3,
                reserved: 0,
            },
            manifest,
        )
    }

    fn park(&mut self, req: SkId) -> Result<(), UapiError> {
        SimulatedKernelSession::park(self, req)
    }

    fn start(&mut self, req: SkCpu) -> Result<(), UapiError> {
        SimulatedKernelSession::start(self, req)
    }

    fn stop(&mut self, req: SkId) -> Result<(), UapiError> {
        SimulatedKernelSession::stop(self, req)
    }

    fn release(&mut self, req: SkId) -> Result<(), UapiError> {
        SimulatedKernelSession::release(self, req)
    }
}
