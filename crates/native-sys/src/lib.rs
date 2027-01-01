//! Minimal audited Linux `/dev/sidekernel` ioctl + sealed `O_RDONLY` `memfd` transport.
//!
//! Isolates the ONLY `unsafe` system calls needed to talk to `kernel/sidekernel.ko`
//! (`memfd_create`, `fcntl(F_ADD_SEALS)`, and typed `_IOR`/`_IOW` `ioctl` calls) behind a
//! crate-local `unsafe_code = "deny"` boundary so every other crate in the workspace remains
//! `#![forbid(unsafe_code)]`.

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::ptr::{self, NonNull};
use std::sync::atomic::{Ordering, fence};

use sidekernel_native_uapi::{
    KernelSessionTransport, SK_ADD_CPU, SK_ADD_PCI, SK_ADD_RAM, SK_PARK, SK_RELEASE, SK_STAGE,
    SK_START, SK_STATE, SK_STOP, SessionState, SkCpu, SkId, SkImage, SkPci, SkRam, SkState,
    StagedDispatchImage, UapiError, decode_kstg_file,
};

/// Default character device path created by `kernel/sidekernel.ko`.
pub const DEFAULT_SIDEKERNEL_DEVICE_PATH: &str = "/dev/sidekernel";

/// Default physical memory character device path used for shared control-plane pages.
pub const DEFAULT_DEV_MEM_PATH: &str = "/dev/mem";

/// Returns `true` if `/dev/sidekernel` currently exists on this host.
pub fn sidekernel_device_exists() -> bool {
    Path::new(DEFAULT_SIDEKERNEL_DEVICE_PATH).exists()
}

/// Opens `/dev/mem` (`O_RDWR | O_SYNC | O_CLOEXEC`) with zero `unsafe` code.
pub fn open_dev_mem() -> io::Result<File> {
    open_dev_mem_path(Path::new(DEFAULT_DEV_MEM_PATH))
}

/// Opens `/dev/mem` WITHOUT `O_SYNC` (`O_RDWR | O_CLOEXEC`) so `mmap()` on `< __pa(high_memory)`
/// DRAM pools (such as the `SKFB` framebuffer ring) uses normal Write-Back (`WB`) PAT caching
/// (~40 GB/s bandwidth, zero PAT aliasing against the guest) (`R35-P1-01`).
pub fn open_dev_mem_cached() -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(DEFAULT_DEV_MEM_PATH)
}

/// Opens an explicit physical-memory backing file (`O_RDWR | O_SYNC | O_CLOEXEC`).
pub fn open_dev_mem_path(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_SYNC)
        .open(path)
}

/// Page size required for `MmapPhysWindow` physical base alignment and length.
pub const MMAP_PAGE_SIZE: usize = 4096;

/// RAII page-aligned `MAP_SHARED` mapping of physical shared-memory control pages
/// (`SKCK` snapshots/mailboxes, `SKRS` reset mailbox).
///
/// Uses `read_volatile`/`write_volatile` paired with `SeqCst`/`Acquire`/`Release` fences so
/// cross-kernel seqlock updates complete in ~30 ns with zero syscalls inside the odd-sequence
/// window and without creating Rust references into cross-kernel shared RAM.
#[derive(Debug)]
pub struct MmapPhysWindow {
    phys_base: u64,
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: `MmapPhysWindow` uniquely owns its `mmap` range and only accesses it through bounds-
// checked volatile loads/stores with explicit hardware memory fences.
#[allow(unsafe_code)]
unsafe impl Send for MmapPhysWindow {}

impl MmapPhysWindow {
    /// Maps `[phys_base .. phys_base + byte_len)` (`MAP_SHARED`, `PROT_READ | PROT_WRITE`)
    /// from an already-opened `/dev/mem` (or backing test `memfd`) file descriptor.
    pub fn map_fd(fd: &File, phys_base: u64, byte_len: usize) -> io::Result<Self> {
        if byte_len == 0
            || !byte_len.is_multiple_of(MMAP_PAGE_SIZE)
            || !phys_base.is_multiple_of(MMAP_PAGE_SIZE as u64)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "MmapPhysWindow requires non-zero 4 KiB-aligned base ({phys_base:#x}) and len ({byte_len:#x})"
                ),
            ));
        }
        let off: libc::off_t = libc::off_t::try_from(phys_base).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "phys_base overflows off_t")
        })?;

        // SAFETY: `fd` is a valid open file descriptor; `byte_len` and `off` are 4 KiB aligned;
        // return pointer is checked against `MAP_FAILED` and null before wrapping in `NonNull`.
        #[allow(unsafe_code)]
        let raw: *mut libc::c_void = unsafe {
            libc::mmap(
                ptr::null_mut(),
                byte_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                off,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let ptr: NonNull<u8> = NonNull::new(raw.cast::<u8>())
            .ok_or_else(|| io::Error::other("mmap returned null pointer"))?;
        Ok(Self {
            phys_base,
            ptr,
            len: byte_len,
        })
    }

    /// Physical base address covered by this mapping.
    pub fn phys_base(&self) -> u64 {
        self.phys_base
    }

    /// Byte length of this mapping.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if `len == 0` (always `false` for valid mappings).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the byte offset inside this mapping if `[phys_addr .. phys_addr + byte_len)` fits.
    pub fn offset_for(&self, phys_addr: u64, byte_len: usize) -> Option<usize> {
        let rel: u64 = phys_addr.checked_sub(self.phys_base)?;
        let rel_usize: usize = usize::try_from(rel).ok()?;
        let end: usize = rel_usize.checked_add(byte_len)?;
        if end <= self.len {
            Some(rel_usize)
        } else {
            None
        }
    }

    /// Volatile bulk byte read using aligned 64-bit `u64` loads for the body (byte loop only for
    /// unaligned head/tail < 8 bytes) followed by an `Acquire` fence (`R35-P1-01`).
    pub fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> io::Result<()> {
        let end: usize = offset.checked_add(dst.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "read_bytes offset overflow")
        })?;
        if end > self.len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "read_bytes out of mapping bounds",
            ));
        }
        let mut idx: usize = 0;
        let len: usize = dst.len();
        // Unaligned head up to 8-byte boundary inside mapping (`self.ptr` is 4 KiB aligned).
        while idx < len && !(offset + idx).is_multiple_of(8) {
            // SAFETY: `offset + idx < self.len`, within our uniquely mapped region.
            #[allow(unsafe_code)]
            let b: u8 = unsafe { ptr::read_volatile(self.ptr.as_ptr().add(offset + idx)) };
            dst[idx] = b;
            idx += 1;
        }
        // Aligned 64-bit bulk loop.
        while idx + 8 <= len {
            // SAFETY: `self.ptr` is 4 KiB aligned, `offset + idx` is 8-byte aligned, and
            // `offset + idx + 8 <= self.len`.
            #[allow(unsafe_code)]
            let word: u64 =
                unsafe { ptr::read_volatile(self.ptr.as_ptr().add(offset + idx).cast::<u64>()) };
            dst[idx..idx + 8].copy_from_slice(&word.to_ne_bytes());
            idx += 8;
        }
        // Unaligned tail (< 8 bytes).
        while idx < len {
            // SAFETY: `offset + idx < self.len`, within our uniquely mapped region.
            #[allow(unsafe_code)]
            let b: u8 = unsafe { ptr::read_volatile(self.ptr.as_ptr().add(offset + idx)) };
            dst[idx] = b;
            idx += 1;
        }
        fence(Ordering::Acquire);
        Ok(())
    }

    /// Volatile bulk byte write using aligned 64-bit `u64` stores for the body (byte loop only
    /// for unaligned head/tail < 8 bytes) with leading `Release` and trailing `SeqCst` fences
    /// (`R35-P1-01`).
    pub fn write_bytes(&self, offset: usize, src: &[u8]) -> io::Result<()> {
        let end: usize = offset.checked_add(src.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "write_bytes offset overflow")
        })?;
        if end > self.len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write_bytes out of mapping bounds",
            ));
        }
        fence(Ordering::Release);
        let mut idx: usize = 0;
        let len: usize = src.len();
        while idx < len && !(offset + idx).is_multiple_of(8) {
            // SAFETY: `offset + idx < self.len`, within our uniquely mapped writable region.
            #[allow(unsafe_code)]
            unsafe {
                ptr::write_volatile(self.ptr.as_ptr().add(offset + idx), src[idx]);
            }
            idx += 1;
        }
        while idx + 8 <= len {
            let word: u64 = u64::from_ne_bytes([
                src[idx],
                src[idx + 1],
                src[idx + 2],
                src[idx + 3],
                src[idx + 4],
                src[idx + 5],
                src[idx + 6],
                src[idx + 7],
            ]);
            // SAFETY: `self.ptr` is 4 KiB aligned, `offset + idx` is 8-byte aligned, and
            // `offset + idx + 8 <= self.len`.
            #[allow(unsafe_code)]
            unsafe {
                ptr::write_volatile(self.ptr.as_ptr().add(offset + idx).cast::<u64>(), word);
            }
            idx += 8;
        }
        while idx < len {
            // SAFETY: `offset + idx < self.len`, within our uniquely mapped writable region.
            #[allow(unsafe_code)]
            unsafe {
                ptr::write_volatile(self.ptr.as_ptr().add(offset + idx), src[idx]);
            }
            idx += 1;
        }
        fence(Ordering::SeqCst);
        Ok(())
    }

    /// Aligned volatile `u32` load followed by an `Acquire` memory fence.
    pub fn read_u32_acquire(&self, offset: usize) -> io::Result<u32> {
        let end: usize = offset.checked_add(4).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "read_u32 offset overflow")
        })?;
        if !offset.is_multiple_of(4) || end > self.len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "read_u32_acquire unaligned or out of bounds",
            ));
        }
        // SAFETY: `self.ptr` is 4 KiB aligned and `offset` is 4-byte aligned with `offset + 4 <= self.len`.
        #[allow(unsafe_code)]
        let val: u32 = unsafe { ptr::read_volatile(self.ptr.as_ptr().add(offset).cast::<u32>()) };
        fence(Ordering::Acquire);
        Ok(u32::from_le(val))
    }

    /// `Release` fence followed by an aligned volatile `u16` store and `SeqCst` fence.
    ///
    /// Used for 16-bit MMIO register programming (such as QEMU `bochs-display` VBE DISPI).
    pub fn write_u16_release(&self, offset: usize, value: u16) -> io::Result<()> {
        let end: usize = offset.checked_add(2).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "write_u16 offset overflow")
        })?;
        if !offset.is_multiple_of(2) || end > self.len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write_u16_release unaligned or out of bounds",
            ));
        }
        fence(Ordering::Release);
        // SAFETY: `self.ptr` is 4 KiB aligned and `offset` is 2-byte aligned with `offset + 2 <= self.len`.
        #[allow(unsafe_code)]
        unsafe {
            ptr::write_volatile(self.ptr.as_ptr().add(offset).cast::<u16>(), value.to_le());
        }
        fence(Ordering::SeqCst);
        Ok(())
    }

    /// `Release` fence followed by an aligned volatile `u32` store and `SeqCst` fence.
    pub fn write_u32_release(&self, offset: usize, value: u32) -> io::Result<()> {
        let end: usize = offset.checked_add(4).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "write_u32 offset overflow")
        })?;
        if !offset.is_multiple_of(4) || end > self.len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write_u32_release unaligned or out of bounds",
            ));
        }
        fence(Ordering::Release);
        // SAFETY: `self.ptr` is 4 KiB aligned and `offset` is 4-byte aligned with `offset + 4 <= self.len`.
        #[allow(unsafe_code)]
        unsafe {
            ptr::write_volatile(self.ptr.as_ptr().add(offset).cast::<u32>(), value.to_le());
        }
        fence(Ordering::SeqCst);
        Ok(())
    }

    /// Publishes an 80-byte `"SKCK"` v2 clock snapshot using strict `odd -> header+payload -> even`
    /// volatile memory writes + `SeqCst` fences (~30 ns critical section, zero syscalls).
    ///
    /// Self-contained (`R30-P2-01`): validates that `snap[16..20]` holds a non-zero even sequence
    /// and writes both header words (`0..16`) and payload words (`20..80`) inside the odd-sequence
    /// window so a caller does not depend on a prior `write_bytes()`.
    pub fn write_skck_snapshot_seqlock(&self, offset: usize, snap: &[u8; 80]) -> io::Result<()> {
        let end: usize = offset.checked_add(80).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "seqlock offset overflow")
        })?;
        if !offset.is_multiple_of(4) || end > self.len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write_skck_snapshot_seqlock unaligned or out of bounds",
            ));
        }
        let even_seq: u32 = u32::from_le_bytes([snap[16], snap[17], snap[18], snap[19]]);
        if even_seq == 0 || (even_seq & 1) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "write_skck_snapshot_seqlock requires non-zero even sequence, got {even_seq}"
                ),
            ));
        }
        let odd_seq: u32 = even_seq.wrapping_sub(1);

        // SAFETY: `self.ptr` is 4 KiB aligned, `offset` is 4-byte aligned, and `offset + 80 <= self.len`.
        #[allow(unsafe_code)]
        unsafe {
            let seq_ptr: *mut u32 = self.ptr.as_ptr().add(offset + 16).cast::<u32>();
            ptr::write_volatile(seq_ptr, odd_seq.to_le());
            fence(Ordering::SeqCst);
            let mut rel: usize = 0;
            while rel < 16 {
                let word: u32 =
                    u32::from_le_bytes([snap[rel], snap[rel + 1], snap[rel + 2], snap[rel + 3]]);
                ptr::write_volatile(
                    self.ptr.as_ptr().add(offset + rel).cast::<u32>(),
                    word.to_le(),
                );
                rel += 4;
            }
            rel = 20;
            while rel < 80 {
                let word: u32 =
                    u32::from_le_bytes([snap[rel], snap[rel + 1], snap[rel + 2], snap[rel + 3]]);
                ptr::write_volatile(
                    self.ptr.as_ptr().add(offset + rel).cast::<u32>(),
                    word.to_le(),
                );
                rel += 4;
            }
            fence(Ordering::SeqCst);
            ptr::write_volatile(seq_ptr, even_seq.to_le());
            fence(Ordering::SeqCst);
        }
        Ok(())
    }
}

impl Drop for MmapPhysWindow {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` and `self.len` came directly from a successful `libc::mmap` call.
        #[allow(unsafe_code)]
        unsafe {
            let _ = libc::munmap(self.ptr.as_ptr().cast::<libc::c_void>(), self.len);
        }
    }
}

/// Creates an anonymous Linux `memfd`, writes `payload`, applies permanent immutability seals
/// (`F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`), and reopens it `O_RDONLY | O_CLOEXEC`
/// via `/proc/self/fd/<fd>` as required by `kernel/sidekernel_mem.c::sk_stage_prepare()`.
pub fn create_sealed_readonly_memfd(label: &str, payload: &[u8]) -> io::Result<OwnedFd> {
    let c_label: CString = CString::new(label).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "memfd label contains interior NUL byte",
        )
    })?;

    // SAFETY: `c_label` is a valid NUL-terminated C string; `MFD_CLOEXEC | MFD_ALLOW_SEALING`
    // are valid Linux `memfd_create` flags and the returned fd is checked for `< 0` before
    // immediately taking RAII ownership via `OwnedFd::from_raw_fd`.
    #[allow(unsafe_code)]
    let raw_rw_fd: libc::c_int = unsafe {
        libc::memfd_create(
            c_label.as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if raw_rw_fd < 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `raw_rw_fd` is a newly created, valid, uniquely owned file descriptor.
    #[allow(unsafe_code)]
    let rw_owned: OwnedFd = unsafe { OwnedFd::from_raw_fd(raw_rw_fd) };
    let mut rw_file: File = File::from(rw_owned);
    rw_file.write_all(payload)?;

    let seals: libc::c_int =
        libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    // SAFETY: `rw_file` owns a live `MFD_ALLOW_SEALING` memfd; `F_ADD_SEALS` takes a single
    // `c_int` bitmask of valid seal flags.
    #[allow(unsafe_code)]
    let seal_rc: libc::c_int =
        unsafe { libc::fcntl(rw_file.as_raw_fd(), libc::F_ADD_SEALS, seals) };
    if seal_rc < 0 {
        return Err(io::Error::last_os_error());
    }

    let proc_fd_path: String = format!("/proc/self/fd/{}", rw_file.as_raw_fd());
    let ro_file: File = OpenOptions::new().read(true).open(&proc_fd_path)?;
    drop(rw_file);
    Ok(OwnedFd::from(ro_file))
}

/// Live Linux `/dev/sidekernel` character-device transport implementing `KernelSessionTransport`.
#[derive(Debug)]
pub struct LinuxDeviceKernelSession {
    dev_file: File,
    last_state: SessionState,
}

impl LinuxDeviceKernelSession {
    /// Opens `/dev/sidekernel` (`O_RDWR | O_CLOEXEC`) and queries initial `SK_STATE`.
    pub fn open_default() -> Result<Self, UapiError> {
        Self::open_path(Path::new(DEFAULT_SIDEKERNEL_DEVICE_PATH))
    }

    /// Opens an explicit character-device path and queries initial `SK_STATE`.
    pub fn open_path(path: &Path) -> Result<Self, UapiError> {
        let dev_file: File = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e: io::Error| io_err_to_uapi("open /dev/sidekernel", e))?;
        let mut session: Self = Self {
            dev_file,
            last_state: SessionState::Configuring,
        };
        let st: SkState = session.query_state()?;
        if let Some(parsed) = SessionState::from_u32(st.state) {
            session.last_state = parsed;
        }
        Ok(session)
    }

    fn refresh_state_best_effort(&mut self) {
        if let Ok(st) = self.query_state()
            && let Some(parsed) = SessionState::from_u32(st.state)
        {
            self.last_state = parsed;
        }
    }

    fn ioctl_mut<T>(&self, request: u32, arg: &mut T, op: &'static str) -> Result<(), UapiError> {
        let req_code: libc::Ioctl = request as libc::Ioctl;
        // SAFETY: `self.dev_file` is an open `/dev/sidekernel` fd; `arg` points to a properly
        // aligned `#[repr(C, align(8))]` UAPI struct whose exact byte size and direction are
        // encoded in `request` and cross-checked by `kernel/tests/test_uapi_abi.c` and
        // `sidekernel-native-uapi::abi::tests`.
        #[allow(unsafe_code)]
        let rc: libc::c_int = unsafe {
            libc::ioctl(
                self.dev_file.as_raw_fd(),
                req_code,
                (arg as *mut T).cast::<libc::c_void>(),
            )
        };
        if rc < 0 {
            return Err(io_err_to_uapi(op, io::Error::last_os_error()));
        }
        Ok(())
    }

    fn ioctl_const<T>(&self, request: u32, arg: &T, op: &'static str) -> Result<(), UapiError> {
        let req_code: libc::Ioctl = request as libc::Ioctl;
        // SAFETY: `self.dev_file` is an open `/dev/sidekernel` fd; `arg` points to a properly
        // aligned `#[repr(C, align(8))]` `_IOW` UAPI struct read only by the kernel driver.
        #[allow(unsafe_code)]
        let rc: libc::c_int = unsafe {
            libc::ioctl(
                self.dev_file.as_raw_fd(),
                req_code,
                (arg as *const T).cast::<libc::c_void>(),
            )
        };
        if rc < 0 {
            return Err(io_err_to_uapi(op, io::Error::last_os_error()));
        }
        Ok(())
    }
}

impl KernelSessionTransport for LinuxDeviceKernelSession {
    fn query_state(&self) -> Result<SkState, UapiError> {
        let mut st: SkState = SkState {
            generation: 0,
            state: 0,
            error: 0,
        };
        self.ioctl_mut(SK_STATE, &mut st, "SK_STATE")?;
        Ok(st)
    }

    fn session_state(&self) -> SessionState {
        self.last_state
    }

    fn add_cpu(&mut self, req: SkCpu) -> Result<(), UapiError> {
        self.ioctl_const(SK_ADD_CPU, &req, "SK_ADD_CPU")?;
        self.refresh_state_best_effort();
        Ok(())
    }

    fn add_ram(&mut self, req: SkRam) -> Result<(), UapiError> {
        self.ioctl_const(SK_ADD_RAM, &req, "SK_ADD_RAM")?;
        self.refresh_state_best_effort();
        Ok(())
    }

    fn add_pci(&mut self, req: SkPci) -> Result<(), UapiError> {
        self.ioctl_const(SK_ADD_PCI, &req, "SK_ADD_PCI")?;
        self.refresh_state_best_effort();
        Ok(())
    }

    fn stage_kstg(
        &mut self,
        generation: u64,
        manifest: StagedDispatchImage,
        kstg_bytes: &[u8],
    ) -> Result<(), UapiError> {
        let decoded = decode_kstg_file(kstg_bytes)
            .map_err(|e| UapiError::OperationFailed(format!("invalid KSTG v1 bundle: {e}")))?;
        if decoded.manifest != manifest {
            return Err(UapiError::OperationFailed(String::from(
                "KSTG v1 wire manifest disagrees with StagedDispatchImage",
            )));
        }
        let ro_memfd: OwnedFd = create_sealed_readonly_memfd("sidekernel-kstg", kstg_bytes)
            .map_err(|e: io::Error| io_err_to_uapi("create_sealed_readonly_memfd", e))?;
        let img: SkImage = SkImage {
            generation,
            fd: ro_memfd.as_raw_fd(),
            reserved: 0,
        };
        let res: Result<(), UapiError> = self.ioctl_const(SK_STAGE, &img, "SK_STAGE");
        drop(ro_memfd);
        res?;
        self.refresh_state_best_effort();
        Ok(())
    }

    fn park(&mut self, req: SkId) -> Result<(), UapiError> {
        self.ioctl_const(SK_PARK, &req, "SK_PARK")?;
        self.refresh_state_best_effort();
        Ok(())
    }

    fn start(&mut self, req: SkCpu) -> Result<(), UapiError> {
        self.ioctl_const(SK_START, &req, "SK_START")?;
        self.refresh_state_best_effort();
        Ok(())
    }

    fn stop(&mut self, req: SkId) -> Result<(), UapiError> {
        let res: Result<(), UapiError> = self.ioctl_const(SK_STOP, &req, "SK_STOP");
        self.refresh_state_best_effort();
        res
    }

    fn release(&mut self, req: SkId) -> Result<(), UapiError> {
        let res: Result<(), UapiError> = self.ioctl_const(SK_RELEASE, &req, "SK_RELEASE");
        self.refresh_state_best_effort();
        res
    }
}

fn io_err_to_uapi(op: &'static str, err: io::Error) -> UapiError {
    let raw: i32 = err.raw_os_error().unwrap_or(libc::EIO);
    UapiError::KernelErrno {
        errno: -raw,
        message: format!("{op} failed: {err}"),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;

    #[test]
    fn sealed_readonly_memfd_has_all_seals_and_rejects_writes() {
        let payload: &[u8] = b"SIDEKERNEL_KSTG_MEMFD_TEST_PAYLOAD";
        let ro_fd: OwnedFd =
            create_sealed_readonly_memfd("sidekernel-test", payload).expect("create sealed memfd");

        // Verify all 4 required immutability seals via F_GET_SEALS.
        // SAFETY: `ro_fd` is a valid open memfd; `F_GET_SEALS` takes no extra arguments.
        #[allow(unsafe_code)]
        let seals: libc::c_int = unsafe { libc::fcntl(ro_fd.as_raw_fd(), libc::F_GET_SEALS) };
        assert!(seals >= 0, "F_GET_SEALS failed");
        let expected: libc::c_int =
            libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
        assert_eq!(seals & expected, expected);

        // Verify O_RDONLY access mode rejects writes cleanly (EBADF).
        let mut f: File = File::from(ro_fd);
        let write_err: io::Error = f
            .write_all(b"tamper")
            .expect_err("O_RDONLY sealed memfd must reject writes");
        assert_eq!(write_err.raw_os_error(), Some(libc::EBADF));

        // Verify exact payload bytes read back intact.
        let mut buf: Vec<u8> = Vec::<u8>::new();
        f.read_to_end(&mut buf).expect("read back memfd");
        assert_eq!(buf.as_slice(), payload);
    }

    #[test]
    fn open_nonexistent_device_maps_to_negative_enoent() {
        let err: UapiError = LinuxDeviceKernelSession::open_path(Path::new(
            "/nonexistent/sidekernel-device-node-test",
        ))
        .expect_err("must fail cleanly on nonexistent device");
        assert!(matches!(
            err,
            UapiError::KernelErrno { errno, .. } if errno == -libc::ENOENT
        ));
    }

    #[test]
    fn mmap_phys_window_supports_acquire_release_and_seqlock_snapshot_writes() {
        // Create a writable 4 KiB anonymous memfd purely in userspace for mapping verification.
        let label: CString = CString::new("sidekernel-mmap-test").expect("cstr");
        // SAFETY: valid NUL-terminated label and `MFD_CLOEXEC` flag.
        #[allow(unsafe_code)]
        let raw_fd: libc::c_int = unsafe { libc::memfd_create(label.as_ptr(), libc::MFD_CLOEXEC) };
        assert!(raw_fd >= 0, "memfd_create failed");
        // SAFETY: newly created uniquely owned fd.
        #[allow(unsafe_code)]
        let owned: OwnedFd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let mut f: File = File::from(owned);
        f.write_all(&vec![0u8; MMAP_PAGE_SIZE]).expect("zero page");

        let win: MmapPhysWindow = MmapPhysWindow::map_fd(&f, 0, MMAP_PAGE_SIZE).expect("mmap");
        assert_eq!(win.phys_base(), 0);
        assert_eq!(win.len(), MMAP_PAGE_SIZE);
        assert_eq!(win.offset_for(16, 4), Some(16));
        assert_eq!(win.offset_for(MMAP_PAGE_SIZE as u64, 4), None);

        win.write_u32_release(28, 3).expect("write u32");
        assert_eq!(win.read_u32_acquire(28).expect("read u32"), 3);
        win.write_u16_release(0x502, 1024).expect("write u16");
        let mut u16_bytes: [u8; 2] = [0u8; 2];
        win.read_bytes(0x502, &mut u16_bytes).expect("read u16");
        assert_eq!(u16::from_le_bytes(u16_bytes), 1024);
        assert!(win.write_u16_release(0x503, 1024).is_err());

        // R30-P2-01: Self-contained write_skck_snapshot_seqlock onto a freshly zeroed page
        // writes header 0..16 + payload 20..80, and rejects zero or odd sequences!
        let mut bad_zero: [u8; 80] = [0u8; 80];
        assert!(win.write_skck_snapshot_seqlock(0, &bad_zero).is_err());
        bad_zero[16..20].copy_from_slice(&3u32.to_le_bytes());
        assert!(win.write_skck_snapshot_seqlock(0, &bad_zero).is_err());

        let mut snap: [u8; 80] = [0u8; 80];
        snap[0..4].copy_from_slice(b"SKCK");
        snap[4..6].copy_from_slice(&2u16.to_le_bytes());
        snap[8..16].copy_from_slice(&1u64.to_le_bytes());
        snap[16..20].copy_from_slice(&6u32.to_le_bytes());
        snap[72..76].copy_from_slice(&2u32.to_le_bytes());
        win.write_skck_snapshot_seqlock(0, &snap)
            .expect("self-contained seqlock");

        let mut readback: [u8; 80] = [0u8; 80];
        win.read_bytes(0, &mut readback).expect("readback");
        assert_eq!(&readback[0..4], b"SKCK");
        assert_eq!(
            u64::from_le_bytes(readback[8..16].try_into().expect("epoch")),
            1
        );
        assert_eq!(
            u32::from_le_bytes([readback[16], readback[17], readback[18], readback[19]]),
            6
        );
        assert_eq!(
            u32::from_le_bytes([readback[72], readback[73], readback[74], readback[75]]),
            2
        );

        // Unaligned or out-of-bounds operations must fail cleanly.
        assert!(win.read_u32_acquire(3).is_err());
        assert!(win.write_u32_release(MMAP_PAGE_SIZE, 1).is_err());
    }
}
