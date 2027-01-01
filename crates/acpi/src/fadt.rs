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

/// FADT Flag bit 10 (`0x0000_0400`): `RESET_REG_SUP` (ACPI 6.4 §5.2.9).
pub const FADT_FLAG_RESET_REG_SUP: u32 = 1 << 10;

/// Byte offset inside the 4 KiB `SKRS` page for the 8-bit `SystemMemory` `FADT.RESET_REG` doorbell.
pub const FADT_RESET_DOORBELL_OFFSET: u64 = 0x40;
/// Value written by the guest OS to `FADT.RESET_REG` to request a partition cold reboot.
pub const FADT_RESET_DOORBELL_VALUE: u8 = 0x01;
/// Byte offset inside the 4 KiB `SKRS` page for the 8-bit `SystemMemory` `FADT.SLEEP_CONTROL_REG`.
pub const FADT_SLEEP_CONTROL_OFFSET: u64 = 0x44;
/// Byte offset inside the 4 KiB `SKRS` page for the 8-bit `SystemMemory` `FADT.SLEEP_STATUS_REG`.
pub const FADT_SLEEP_STATUS_OFFSET: u64 = 0x48;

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
///
/// When `reset_mailbox_phys` is `Some(phys)`, configures zero-port-I/O `SystemMemory` 8-bit
/// `RESET_REG` (`phys + 0x40`), `SLEEP_CONTROL_REG` (`phys + 0x44`), and `SLEEP_STATUS_REG`
/// (`phys + 0x48`) with `RESET_REG_SUP` set so Windows `HalpReboot()` / `acpi.sys` S5 shutdown
/// NEVER fall back to whole-machine `0xCF9` hardware reset (`R41-P0-04`).
pub fn build_fadt(
    dsdt_phys_addr: u64,
    timer: TimerPolicy,
    reset_mailbox_phys: Option<u64>,
) -> Result<Vec<u8>, AcpiError> {
    let mut body: Vec<u8> = vec![0u8; FADT_LEN - SDT_HEADER_LEN];

    let write_mem8_gas = |buf: &mut [u8], table_offset: usize, phys_addr: u64| {
        let off: usize = table_offset - SDT_HEADER_LEN;
        buf[off] = 0x00u8; // AddressSpaceID = SystemMemory (0)
        buf[off + 1] = 8u8; // RegisterBitWidth = 8
        buf[off + 2] = 0u8; // RegisterBitOffset = 0
        buf[off + 3] = 1u8; // AccessSize = Byte (1)
        buf[off + 4..off + 12].copy_from_slice(&phys_addr.to_le_bytes());
    };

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

    // Offset 112..116: Flags (`FADT_FLAGS_HW_REDUCED`, plus `RESET_REG_SUP` when SKRS is mapped).
    let flags: u32 = if reset_mailbox_phys.is_some() {
        FADT_FLAGS_HW_REDUCED | FADT_FLAG_RESET_REG_SUP
    } else {
        FADT_FLAGS_HW_REDUCED
    };
    body[112 - SDT_HEADER_LEN..116 - SDT_HEADER_LEN].copy_from_slice(&flags.to_le_bytes());

    // Offset 116..128: RESET_REG (SystemMemory 8-bit doorbell); Offset 128: RESET_VALUE.
    if let Some(rst_base) = reset_mailbox_phys {
        let reset_doorbell: u64 = rst_base
            .checked_add(FADT_RESET_DOORBELL_OFFSET)
            .ok_or_else(|| AcpiError::Encoding(String::from("FADT RESET_REG address overflow")))?;
        let sleep_ctrl: u64 = rst_base
            .checked_add(FADT_SLEEP_CONTROL_OFFSET)
            .ok_or_else(|| {
                AcpiError::Encoding(String::from("FADT SLEEP_CONTROL_REG address overflow"))
            })?;
        let sleep_sts: u64 = rst_base
            .checked_add(FADT_SLEEP_STATUS_OFFSET)
            .ok_or_else(|| {
                AcpiError::Encoding(String::from("FADT SLEEP_STATUS_REG address overflow"))
            })?;
        write_mem8_gas(&mut body, 116, reset_doorbell);
        body[128 - SDT_HEADER_LEN] = FADT_RESET_DOORBELL_VALUE;
        // Offset 244..256: SLEEP_CONTROL_REG; Offset 256..268: SLEEP_STATUS_REG.
        write_mem8_gas(&mut body, 244, sleep_ctrl);
        write_mem8_gas(&mut body, 256, sleep_sts);
    }

    // Offset 131: FADT Minor Version = 4 (ACPI 6.4).
    body[131 - SDT_HEADER_LEN] = 0x04u8;

    // Offset 132..140: X_FIRMWARE_CTRL = 0.
    // Offset 140..148: X_DSDT = full 64-bit physical address.
    body[140 - SDT_HEADER_LEN..148 - SDT_HEADER_LEN].copy_from_slice(&dsdt_phys_addr.to_le_bytes());

    finalize_sdt(*b"FACP", 6, &body)
}
