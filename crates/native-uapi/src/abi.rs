//! Exact `#[repr(C)]` Linux ioctl UAPI structures verified for `-m32` and `-m64` parity.

/// Provisional private ioctl magic byte (`0xD9`).
pub const SK_MAGIC: u32 = 0xD9;

/// Linux `_IOC(dir, type, nr, size)` bit encoding on x86.
pub const fn linux_ioc(dir: u32, magic: u32, nr: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | (magic << 8) | nr
}

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

/// `SkRam.kind` mask extracting the base `MemoryKind` code (low 16 bits).
pub const SK_RAM_KIND_MASK: u32 = 0x0000_FFFF;
/// `SkRam.kind` code for usable high/normal partition RAM.
pub const SK_RAM_KIND_USABLE: u32 = 0;
/// `SkRam.kind` code for low conventional RAM below 1 MiB.
pub const SK_RAM_KIND_LOW_CONVENTIONAL: u32 = 1;
/// `SkRam.kind` code for ACPI reclaimable table memory.
pub const SK_RAM_KIND_ACPI_RECLAIM: u32 = 2;
/// `SkRam.kind` code for partition-private ACPI NVS clock pages (DMA & dispatch forbidden).
pub const SK_RAM_KIND_CLOCK_NVS: u32 = 4;
/// `SkRam.kind` code for partition-private UEFI Runtime clock pages (DMA & dispatch forbidden).
pub const SK_RAM_KIND_CLOCK_RUNTIME: u32 = 5;
/// `SkRam.kind` code for partition-private shared framebuffer ring (DMA & dispatch forbidden).
pub const SK_RAM_KIND_DISPLAY_RING: u32 = 6;
/// `SkRam.kind` policy flag indicating this slice is allowed in the VT-d/AMD-Vi DMA mapping set.
pub const SK_RAM_FLAG_ALLOW_DMA: u32 = 1u32 << 16;
/// Bitmask of all defined `SkRam.kind` policy flags.
pub const SK_RAM_FLAGS_KNOWN: u32 = SK_RAM_FLAG_ALLOW_DMA;

/// `_IOR(SK_MAGIC, 0, struct sk_state)` — `0x8010D900` on x86 Linux.
pub const SK_STATE: u32 = linux_ioc(IOC_READ, SK_MAGIC, 0, std::mem::size_of::<SkState>() as u32);
/// `_IOW(SK_MAGIC, 1, struct sk_cpu)` — `0x4010D901` on x86 Linux.
pub const SK_ADD_CPU: u32 = linux_ioc(IOC_WRITE, SK_MAGIC, 1, std::mem::size_of::<SkCpu>() as u32);
/// `_IOW(SK_MAGIC, 2, struct sk_ram)` — `0x4020D902` on x86 Linux.
pub const SK_ADD_RAM: u32 = linux_ioc(IOC_WRITE, SK_MAGIC, 2, std::mem::size_of::<SkRam>() as u32);
/// `_IOW(SK_MAGIC, 3, struct sk_pci)` — `0x4010D903` on x86 Linux.
pub const SK_ADD_PCI: u32 = linux_ioc(IOC_WRITE, SK_MAGIC, 3, std::mem::size_of::<SkPci>() as u32);
/// `_IOW(SK_MAGIC, 4, struct sk_image)` — `0x4010D904` on x86 Linux.
pub const SK_STAGE: u32 = linux_ioc(
    IOC_WRITE,
    SK_MAGIC,
    4,
    std::mem::size_of::<SkImage>() as u32,
);
/// `_IOW(SK_MAGIC, 5, struct sk_id)` — `0x4008D905` on x86 Linux.
pub const SK_PARK: u32 = linux_ioc(IOC_WRITE, SK_MAGIC, 5, std::mem::size_of::<SkId>() as u32);
/// `_IOW(SK_MAGIC, 6, struct sk_cpu)` — `0x4010D906` on x86 Linux.
pub const SK_START: u32 = linux_ioc(IOC_WRITE, SK_MAGIC, 6, std::mem::size_of::<SkCpu>() as u32);
/// `_IOW(SK_MAGIC, 7, struct sk_id)` — `0x4008D907` on x86 Linux.
pub const SK_STOP: u32 = linux_ioc(IOC_WRITE, SK_MAGIC, 7, std::mem::size_of::<SkId>() as u32);
/// `_IOW(SK_MAGIC, 8, struct sk_id)` — `0x4008D908` on x86 Linux.
pub const SK_RELEASE: u32 = linux_ioc(IOC_WRITE, SK_MAGIC, 8, std::mem::size_of::<SkId>() as u32);

/// Generation-tagged session identifier (`struct sk_id`, 8 bytes).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SkId {
    /// Monotonic kernel-owned lease generation.
    pub generation: u64,
}

/// CPU reservation or BSP start request (`struct sk_cpu`, 16 bytes).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SkCpu {
    /// Monotonic lease generation.
    pub generation: u64,
    /// Host Linux logical CPU ID.
    pub cpu: u32,
    /// Physical APIC ID.
    pub apic: u32,
}

/// Pool-relative physical RAM lease request (`struct sk_ram`, 32 bytes).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SkRam {
    /// Monotonic lease generation.
    pub generation: u64,
    /// Byte offset inside the kernel-registered reservation pool.
    pub off: u64,
    /// Byte length to lease.
    pub len: u64,
    /// Kernel reservation pool ID.
    pub pool: u32,
    /// Low 16 bits: memory kind (`SK_RAM_KIND_*`); high 16 bits: policy flags (`SK_RAM_FLAG_ALLOW_DMA`).
    pub kind: u32,
}

/// PCI function lease request (`struct sk_pci`, 16 bytes).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SkPci {
    /// Monotonic lease generation.
    pub generation: u64,
    /// PCI segment group.
    pub seg: u16,
    /// PCI bus number.
    pub bus: u8,
    /// Encoded `(device << 3) | function`.
    pub devfn: u8,
    /// Host IOMMU group ID (kernel verifies whole-group ownership).
    pub group: u32,
}

/// Immutable sealed image staging request (`struct sk_image`, 16 bytes).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SkImage {
    /// Monotonic lease generation.
    pub generation: u64,
    /// Sealed memfd / file descriptor holding the validated Universal Payload + HOB bundle.
    pub fd: i32,
    /// Must be zero (rejected if non-zero).
    pub reserved: u32,
}

/// Session state snapshot (`struct sk_state`, 16 bytes).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SkState {
    /// Current lease generation.
    pub generation: u64,
    /// Encoded `SessionState` discriminant.
    pub state: u32,
    /// Last negative Linux errno (0 if healthy).
    pub error: i32,
}

#[cfg(test)]
mod tests {
    use core::mem::{align_of, offset_of, size_of};

    use super::*;
    use crate::lifecycle::ParkSlot;

    #[test]
    fn uapi_sizes_offsets_and_all_ioctl_numbers() {
        assert_eq!(size_of::<SkId>(), 8);
        assert_eq!(align_of::<SkId>(), 8);
        assert_eq!(offset_of!(SkId, generation), 0);

        assert_eq!(size_of::<SkCpu>(), 16);
        assert_eq!(align_of::<SkCpu>(), 8);
        assert_eq!(offset_of!(SkCpu, generation), 0);
        assert_eq!(offset_of!(SkCpu, cpu), 8);
        assert_eq!(offset_of!(SkCpu, apic), 12);

        assert_eq!(size_of::<SkRam>(), 32);
        assert_eq!(align_of::<SkRam>(), 8);
        assert_eq!(offset_of!(SkRam, generation), 0);
        assert_eq!(offset_of!(SkRam, off), 8);
        assert_eq!(offset_of!(SkRam, len), 16);
        assert_eq!(offset_of!(SkRam, pool), 24);
        assert_eq!(offset_of!(SkRam, kind), 28);

        assert_eq!(size_of::<SkPci>(), 16);
        assert_eq!(align_of::<SkPci>(), 8);
        assert_eq!(offset_of!(SkPci, generation), 0);
        assert_eq!(offset_of!(SkPci, seg), 8);
        assert_eq!(offset_of!(SkPci, bus), 10);
        assert_eq!(offset_of!(SkPci, devfn), 11);
        assert_eq!(offset_of!(SkPci, group), 12);

        assert_eq!(size_of::<SkImage>(), 16);
        assert_eq!(align_of::<SkImage>(), 8);
        assert_eq!(offset_of!(SkImage, generation), 0);
        assert_eq!(offset_of!(SkImage, fd), 8);
        assert_eq!(offset_of!(SkImage, reserved), 12);

        assert_eq!(size_of::<SkState>(), 16);
        assert_eq!(align_of::<SkState>(), 8);
        assert_eq!(offset_of!(SkState, generation), 0);
        assert_eq!(offset_of!(SkState, state), 8);
        assert_eq!(offset_of!(SkState, error), 12);

        assert_eq!(size_of::<ParkSlot>(), 64);
        assert_eq!(align_of::<ParkSlot>(), 64);
        assert_eq!(offset_of!(ParkSlot, generation), 0);
        assert_eq!(offset_of!(ParkSlot, apic_id), 8);
        assert_eq!(offset_of!(ParkSlot, state), 12);
        assert_eq!(offset_of!(ParkSlot, entry_phys), 16);
        assert_eq!(offset_of!(ParkSlot, stack_top_phys), 24);
        assert_eq!(offset_of!(ParkSlot, cr3_phys), 32);
        assert_eq!(offset_of!(ParkSlot, hob_phys), 40);
        assert_eq!(offset_of!(ParkSlot, acknowledged_gen), 48);
        assert_eq!(offset_of!(ParkSlot, reserved), 56);

        assert_eq!(SK_STATE, 0x8010_D900);
        assert_eq!(SK_ADD_CPU, 0x4010_D901);
        assert_eq!(SK_ADD_RAM, 0x4020_D902);
        assert_eq!(SK_ADD_PCI, 0x4010_D903);
        assert_eq!(SK_STAGE, 0x4010_D904);
        assert_eq!(SK_PARK, 0x4008_D905);
        assert_eq!(SK_START, 0x4010_D906);
        assert_eq!(SK_STOP, 0x4008_D907);
        assert_eq!(SK_RELEASE, 0x4008_D908);
    }
}
