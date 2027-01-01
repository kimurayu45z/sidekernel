//! ACPI 6.4 Fixed ACPI Description Table (`FACP`, revision 6, minor 4, 276 bytes).

use sidekernel_partition::TimerPolicy;

use crate::bundle::AcpiError;
use crate::sdt::{SDT_HEADER_LEN, finalize_sdt};

/// Total length of an ACPI 6.4 FADT table.
pub const FADT_LEN: usize = 276;

/// Hardware-reduced bare-metal FADT flags (`0x0010_0071`):
/// - Bit 0: `WBINVD`
/// - Bit 4: `PWR_BUTTON` (no fixed hardware power button)
/// - Bit 5: `SLP_BUTTON` (no fixed hardware sleep button)
/// - Bit 6: `FIX_RTC` (no fixed RTC wake status)
/// - Bit 20: `HW_REDUCED_ACPI`
pub const FADT_FLAGS_HW_REDUCED: u32 = (1 << 0) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 20);

/// IA-PC Boot Architecture Flags base (`0x0014`):
/// - Bit 2: `VGA_NOT_PRESENT` (do not probe legacy VGA ports)
/// - Bit 4: `PCIE_ASPM_CONTROLS` (disable OSPM ASPM control over host hierarchy)
pub const IAPC_BOOT_ARCH_BASE: u16 = (1 << 2) | (1 << 4);

/// IA-PC Boot Architecture Flag bit 5: `CMOS_RTC_NOT_PRESENT`.
pub const IAPC_BOOT_ARCH_CMOS_ABSENT: u16 = 1 << 5;

/// ACPI 6.4 §5.2.9 (Table 5.34): `P_LVL2_LAT > 100` declares legacy FADT C2 unsupported.
pub const FADT_P_LVL2_LAT_UNSUPPORTED: u16 = 101;

/// ACPI 6.4 §5.2.9 (Table 5.34): `P_LVL3_LAT > 1000` declares legacy FADT C3 unsupported.
pub const FADT_P_LVL3_LAT_UNSUPPORTED: u16 = 1001;

/// Serializes an ACPI 6.4 FADT (`FACP`) pointing to `dsdt_phys_addr`.
pub fn build_fadt(dsdt_phys_addr: u64, timer: TimerPolicy) -> Result<Vec<u8>, AcpiError> {
    let mut body: Vec<u8> = vec![0u8; FADT_LEN - SDT_HEADER_LEN];

    // Offsets below are relative to the start of the full FADT table (subtract 36 for `body`).
    // Offset 36: FIRMWARE_CTRL = 0 (FACS omitted under HW_REDUCED_ACPI).
    // Offset 40: DSDT (32-bit physical address if representable, otherwise 0).
    let dsdt32: u32 = u32::try_from(dsdt_phys_addr).unwrap_or(0);
    body[40 - SDT_HEADER_LEN..44 - SDT_HEADER_LEN].copy_from_slice(&dsdt32.to_le_bytes());

    // Offset 45: Preferred_PM_Profile = 1 (Desktop).
    body[45 - SDT_HEADER_LEN] = 1u8;

    // Stage 17 (ACPI 6.4 §5.2.9): Explicitly declare legacy FADT C2/C3 unsupported so Windows
    // `intelppm.sys` / `amdppm.sys` never contend with Host Linux over chipset C-states.
    body[96 - SDT_HEADER_LEN..98 - SDT_HEADER_LEN]
        .copy_from_slice(&FADT_P_LVL2_LAT_UNSUPPORTED.to_le_bytes());
    body[98 - SDT_HEADER_LEN..100 - SDT_HEADER_LEN]
        .copy_from_slice(&FADT_P_LVL3_LAT_UNSUPPORTED.to_le_bytes());

    // Offset 109..111: IAPC_BOOT_ARCH (`0x0034` when CMOS RTC absent).
    let iapc_boot_arch: u16 = if timer.cmos_rtc_absent {
        IAPC_BOOT_ARCH_BASE | IAPC_BOOT_ARCH_CMOS_ABSENT
    } else {
        IAPC_BOOT_ARCH_BASE
    };
    body[109 - SDT_HEADER_LEN..111 - SDT_HEADER_LEN].copy_from_slice(&iapc_boot_arch.to_le_bytes());

    // Offset 112..116: Flags (`0x0010_0071`).
    body[112 - SDT_HEADER_LEN..116 - SDT_HEADER_LEN]
        .copy_from_slice(&FADT_FLAGS_HW_REDUCED.to_le_bytes());

    // Offset 116..128: RESET_REG = zero GAS; Offset 128: RESET_VALUE = 0.
    // Offset 131: FADT Minor Version = 4 (ACPI 6.4).
    body[131 - SDT_HEADER_LEN] = 0x04u8;

    // Offset 132..140: X_FIRMWARE_CTRL = 0.
    // Offset 140..148: X_DSDT = full 64-bit physical address.
    body[140 - SDT_HEADER_LEN..148 - SDT_HEADER_LEN].copy_from_slice(&dsdt_phys_addr.to_le_bytes());

    // Offset 148..276: Extended PM/GPE/Sleep/Hypervisor fields stay zero.
    finalize_sdt(*b"FACP", 6, &body)
}
