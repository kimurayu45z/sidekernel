/** @file
  Host C11 compile-time ABI, offset, and semantic wire-constant verification for
  SideKernelPkg headers. Compiled with both `-m64` and `-m32` (`-ffreestanding`).
**/

#define SIDEKERNEL_HOST_TEST 1
#define SIDEKERNEL_FREESTANDING_ABI_TEST 1
#include <stddef.h>
#include <Guid/SideKernelClock.h>
#include <IndustryStandard/SideKernelClockAbi.h>
#include <IndustryStandard/SideKernelResetAbi.h>
#include <IndustryStandard/SideKernelTpmAbi.h>
#include <IndustryStandard/SideKernelNvramAbi.h>
#include <IndustryStandard/SideKernelPciRomAbi.h>

/* 1. SKCL discovery HOB: 48-byte payload / 72-byte outer GUID HOB. */
_Static_assert(sizeof(SIDEKERNEL_HOB_GENERIC_HEADER) == 8, "HOB generic header must be 8 bytes");
_Static_assert(sizeof(SIDEKERNEL_EFI_GUID) == 16, "EFI_GUID must be 16 bytes");
_Static_assert(sizeof(SIDEKERNEL_CLOCK_HOB_PAYLOAD) == 48, "SKCL payload must be 48 bytes");
_Static_assert(sizeof(SIDEKERNEL_CLOCK_GUID_HOB) == 72, "SKCL outer GUID HOB must be 72 bytes");

_Static_assert(offsetof(SIDEKERNEL_CLOCK_HOB_PAYLOAD, Magic) == 0, "SKCL Magic @ 0");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_HOB_PAYLOAD, Version) == 4, "SKCL Version @ 4");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_HOB_PAYLOAD, PayloadLength) == 6, "SKCL PayloadLength @ 6");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_HOB_PAYLOAD, Epoch) == 8, "SKCL Epoch @ 8");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_HOB_PAYLOAD, AcpiSnapshotPhys) == 16, "SKCL AcpiSnapshotPhys @ 16");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_HOB_PAYLOAD, AcpiMailboxPhys) == 24, "SKCL AcpiMailboxPhys @ 24");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_HOB_PAYLOAD, UefiSnapshotPhys) == 32, "SKCL UefiSnapshotPhys @ 32");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_HOB_PAYLOAD, UefiMailboxPhys) == 40, "SKCL UefiMailboxPhys @ 40");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_GUID_HOB, Payload) == 24, "SKCL outer payload @ 24");

/* 2. SKOC occupied-range HOB: 16-byte header + 24-byte entries. */
_Static_assert(sizeof(SIDEKERNEL_OCCUPIED_RANGES_HEADER) == 16, "SKOC header must be 16 bytes");
_Static_assert(sizeof(SIDEKERNEL_OCCUPIED_RANGE_ENTRY) == 24, "SKOC entry must be 24 bytes");
_Static_assert(offsetof(SIDEKERNEL_OCCUPIED_RANGES_HEADER, Magic) == 0, "SKOC Magic @ 0");
_Static_assert(offsetof(SIDEKERNEL_OCCUPIED_RANGES_HEADER, Version) == 4, "SKOC Version @ 4");
_Static_assert(offsetof(SIDEKERNEL_OCCUPIED_RANGES_HEADER, EntryCount) == 8, "SKOC EntryCount @ 8");
_Static_assert(offsetof(SIDEKERNEL_OCCUPIED_RANGE_ENTRY, Base) == 0, "SKOC Base @ 0");
_Static_assert(offsetof(SIDEKERNEL_OCCUPIED_RANGE_ENTRY, Length) == 8, "SKOC Length @ 8");
_Static_assert(offsetof(SIDEKERNEL_OCCUPIED_RANGE_ENTRY, OwnerKind) == 16, "SKOC OwnerKind @ 16");
_Static_assert(offsetof(SIDEKERNEL_OCCUPIED_RANGE_ENTRY, Flags) == 20, "SKOC Flags @ 20");

/* 3. Clock ABI v2 snapshot (80 bytes) and mailbox (44 bytes). */
_Static_assert(sizeof(SIDEKERNEL_CLOCK_SNAPSHOT) == 80, "SKCK snapshot must be 80 bytes");
_Static_assert(sizeof(SIDEKERNEL_CLOCK_MAILBOX) == 44, "Clock mailbox must be 44 bytes");

_Static_assert(offsetof(SIDEKERNEL_CLOCK_SNAPSHOT, Magic) == 0, "Snap Magic @ 0");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_SNAPSHOT, Version) == 4, "Snap Version @ 4");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_SNAPSHOT, HeaderSize) == 6, "Snap HeaderSize @ 6");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_SNAPSHOT, Epoch) == 8, "Snap Epoch @ 8");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_SNAPSHOT, Sequence) == 16, "Snap Sequence @ 16");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_SNAPSHOT, Flags) == 20, "Snap Flags @ 20");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_SNAPSHOT, MonotonicTickAnchor) == 24, "Snap Anchor @ 24");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_SNAPSHOT, FrequencyHz) == 32, "Snap FrequencyHz @ 32");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_SNAPSHOT, LocalCivilSeconds) == 40, "Snap LocalCivilSeconds @ 40");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_SNAPSHOT, Nanoseconds) == 48, "Snap Nanoseconds @ 48");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_SNAPSHOT, Timezone) == 52, "Snap Timezone @ 52");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_SNAPSHOT, Daylight) == 54, "Snap Daylight @ 54");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_SNAPSHOT, Reserved0) == 55, "Snap Reserved0 @ 55");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_SNAPSHOT, AcpiGrt) == 56, "Snap AcpiGrt @ 56");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_SNAPSHOT, AcknowledgedRequestId) == 72, "Snap AckReqId @ 72");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_SNAPSHOT, RequestResult) == 76, "Snap ReqResult @ 76");

_Static_assert(offsetof(SIDEKERNEL_CLOCK_MAILBOX, Epoch) == 0, "Mbox Epoch @ 0");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_MAILBOX, RequestId) == 8, "Mbox RequestId @ 8");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_MAILBOX, Op) == 12, "Mbox Op @ 12");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_MAILBOX, TimeInput) == 16, "Mbox TimeInput @ 16");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_MAILBOX, ExpiryTick) == 32, "Mbox ExpiryTick @ 32");
_Static_assert(offsetof(SIDEKERNEL_CLOCK_MAILBOX, PublishedRequestId) == 40, "Mbox PublishedRequestId @ 40");

/* 4. Semantic wire constants (R7-P0-01): exact parity with crates/clock & crates/acpi! */
_Static_assert(SIDEKERNEL_CLOCK_ABI_VERSION == 2U, "ABI version == 2");
_Static_assert(SIDEKERNEL_CLOCK_DEFAULT_HZ == 1000000ULL, "Frequency == 1 MHz");
_Static_assert(SIDEKERNEL_CLOCK_TIMEOUT_TICKS == 10000ULL, "Timeout == 10_000 ticks");
_Static_assert(SIDEKERNEL_CLOCK_TIMEZONE_UNSPECIFIED == 0x07FF, "Unspecified TZ == 2047");
_Static_assert(SIDEKERNEL_CLOCK_FLAG_VALID == 1U, "FLAG_VALID == bit 0");
_Static_assert(SIDEKERNEL_CLOCK_FLAG_PROGRESSING == 2U, "FLAG_PROGRESSING == bit 1");
_Static_assert(SIDEKERNEL_CLOCK_FLAG_SET_SUPPORTED == 4U, "FLAG_SET_SUPPORTED == bit 2");
_Static_assert(SIDEKERNEL_CLOCK_OP_NONE == 0U, "OP_NONE == 0");
_Static_assert(SIDEKERNEL_CLOCK_OP_GET_TIME == 1U, "OP_GET_TIME == 1");
_Static_assert(SIDEKERNEL_CLOCK_OP_SET_TIME == 2U, "OP_SET_TIME == 2");

/* 5. Partition-private Reset Notification Mailbox ABI (R8-P1-13): exact 32-byte layout. */
_Static_assert(sizeof(SIDEKERNEL_RESET_MAILBOX) == 32, "SKRS reset mailbox must be 32 bytes");
_Static_assert(offsetof(SIDEKERNEL_RESET_MAILBOX, Magic) == 0, "SKRS Magic @ 0");
_Static_assert(offsetof(SIDEKERNEL_RESET_MAILBOX, Version) == 4, "SKRS Version @ 4");
_Static_assert(offsetof(SIDEKERNEL_RESET_MAILBOX, Flags) == 6, "SKRS Flags @ 6");
_Static_assert(offsetof(SIDEKERNEL_RESET_MAILBOX, Epoch) == 8, "SKRS Epoch @ 8");
_Static_assert(offsetof(SIDEKERNEL_RESET_MAILBOX, ReasonCode) == 16, "SKRS ReasonCode @ 16");
_Static_assert(offsetof(SIDEKERNEL_RESET_MAILBOX, RequestId) == 20, "SKRS RequestId @ 20");
_Static_assert(offsetof(SIDEKERNEL_RESET_MAILBOX, PublishedId) == 24, "SKRS PublishedId @ 24");
_Static_assert(offsetof(SIDEKERNEL_RESET_MAILBOX, HostState) == 28, "SKRS HostState @ 28");
_Static_assert(SIDEKERNEL_RESET_ABI_VERSION == 1U, "SKRS version == 1");
_Static_assert(SIDEKERNEL_RESET_REASON_COLD == 1U, "SKRS reason cold == 1");
_Static_assert(SIDEKERNEL_RESET_REASON_WARM == 2U, "SKRS reason warm == 2");
_Static_assert(SIDEKERNEL_RESET_REASON_SHUTDOWN == 3U, "SKRS reason shutdown == 3");
_Static_assert(SIDEKERNEL_RESET_REASON_PLATFORM == 4U, "SKRS reason platform == 4");

/* 6. SKRH discovery HOB: 32-byte payload / 56-byte outer GUID HOB. */
_Static_assert(sizeof(SIDEKERNEL_RESET_HOB_PAYLOAD) == 32, "SKRH payload must be 32 bytes");
_Static_assert(offsetof(SIDEKERNEL_RESET_HOB_PAYLOAD, Magic) == 0, "SKRH Magic @ 0");
_Static_assert(offsetof(SIDEKERNEL_RESET_HOB_PAYLOAD, Version) == 4, "SKRH Version @ 4");
_Static_assert(offsetof(SIDEKERNEL_RESET_HOB_PAYLOAD, PayloadLength) == 6, "SKRH PayloadLength @ 6");
_Static_assert(offsetof(SIDEKERNEL_RESET_HOB_PAYLOAD, Epoch) == 8, "SKRH Epoch @ 8");
_Static_assert(offsetof(SIDEKERNEL_RESET_HOB_PAYLOAD, MailboxPhys) == 16, "SKRH MailboxPhys @ 16");
_Static_assert(offsetof(SIDEKERNEL_RESET_HOB_PAYLOAD, Reserved) == 24, "SKRH Reserved @ 24");
_Static_assert(SIDEKERNEL_RESET_HOB_VERSION == 1U, "SKRH version == 1");
_Static_assert(SIDEKERNEL_RESET_HOB_OUTER_SIZE == 56U, "SKRH outer size == 56");

/* 7. SKTP TPM 2.0 CRB lease HOB: 32-byte payload / 56-byte outer GUID HOB. */
_Static_assert(sizeof(SIDEKERNEL_TPM_HOB_PAYLOAD) == 32, "SKTP payload must be 32 bytes");
_Static_assert(offsetof(SIDEKERNEL_TPM_HOB_PAYLOAD, Magic) == 0, "SKTP Magic @ 0");
_Static_assert(offsetof(SIDEKERNEL_TPM_HOB_PAYLOAD, Version) == 4, "SKTP Version @ 4");
_Static_assert(offsetof(SIDEKERNEL_TPM_HOB_PAYLOAD, PayloadLength) == 6, "SKTP PayloadLength @ 6");
_Static_assert(offsetof(SIDEKERNEL_TPM_HOB_PAYLOAD, Epoch) == 8, "SKTP Epoch @ 8");
_Static_assert(offsetof(SIDEKERNEL_TPM_HOB_PAYLOAD, MmioBase) == 16, "SKTP MmioBase @ 16");
_Static_assert(offsetof(SIDEKERNEL_TPM_HOB_PAYLOAD, MmioLength) == 24, "SKTP MmioLength @ 24");
_Static_assert(offsetof(SIDEKERNEL_TPM_HOB_PAYLOAD, StartMethod) == 28, "SKTP StartMethod @ 28");
_Static_assert(SIDEKERNEL_TPM_HOB_OUTER_SIZE == 56U, "SKTP outer size == 56");

/* 8. SKNV pre-seeded EMU NVRAM HOB: 32-byte payload / 56-byte outer GUID HOB. */
_Static_assert(sizeof(SIDEKERNEL_NVRAM_HOB_PAYLOAD) == 32, "SKNV payload must be 32 bytes");
_Static_assert(offsetof(SIDEKERNEL_NVRAM_HOB_PAYLOAD, Magic) == 0, "SKNV Magic @ 0");
_Static_assert(offsetof(SIDEKERNEL_NVRAM_HOB_PAYLOAD, Version) == 4, "SKNV Version @ 4");
_Static_assert(offsetof(SIDEKERNEL_NVRAM_HOB_PAYLOAD, PayloadLength) == 6, "SKNV PayloadLength @ 6");
_Static_assert(offsetof(SIDEKERNEL_NVRAM_HOB_PAYLOAD, Epoch) == 8, "SKNV Epoch @ 8");
_Static_assert(offsetof(SIDEKERNEL_NVRAM_HOB_PAYLOAD, StorePhys) == 16, "SKNV StorePhys @ 16");
_Static_assert(offsetof(SIDEKERNEL_NVRAM_HOB_PAYLOAD, StoreSize) == 24, "SKNV StoreSize @ 24");
_Static_assert(offsetof(SIDEKERNEL_NVRAM_HOB_PAYLOAD, Reserved) == 28, "SKNV Reserved @ 28");
_Static_assert(SIDEKERNEL_NVRAM_HOB_OUTER_SIZE == 56U, "SKNV outer size == 56");
_Static_assert(SIDEKERNEL_NVRAM_STORE_SIZE == 0x40000U, "SKNV store size == 256 KiB");

/* 9. SKOR staged PCIe Option ROM HOB: 16-byte header + 24-byte entries. */
_Static_assert(sizeof(SIDEKERNEL_PCI_ROM_HOB_HEADER) == 16, "SKOR header must be 16 bytes");
_Static_assert(sizeof(SIDEKERNEL_PCI_ROM_HOB_ENTRY) == 24, "SKOR entry must be 24 bytes");
_Static_assert(offsetof(SIDEKERNEL_PCI_ROM_HOB_HEADER, Magic) == 0, "SKOR Magic @ 0");
_Static_assert(offsetof(SIDEKERNEL_PCI_ROM_HOB_HEADER, Version) == 4, "SKOR Version @ 4");
_Static_assert(offsetof(SIDEKERNEL_PCI_ROM_HOB_HEADER, EntryCount) == 6, "SKOR EntryCount @ 6");
_Static_assert(offsetof(SIDEKERNEL_PCI_ROM_HOB_HEADER, EntrySize) == 8, "SKOR EntrySize @ 8");
_Static_assert(offsetof(SIDEKERNEL_PCI_ROM_HOB_HEADER, Reserved) == 12, "SKOR Reserved @ 12");
_Static_assert(offsetof(SIDEKERNEL_PCI_ROM_HOB_ENTRY, Segment) == 0, "SKOR Segment @ 0");
_Static_assert(offsetof(SIDEKERNEL_PCI_ROM_HOB_ENTRY, Bus) == 2, "SKOR Bus @ 2");
_Static_assert(offsetof(SIDEKERNEL_PCI_ROM_HOB_ENTRY, DevFn) == 3, "SKOR DevFn @ 3");
_Static_assert(offsetof(SIDEKERNEL_PCI_ROM_HOB_ENTRY, Reserved) == 4, "SKOR Entry Reserved @ 4");
_Static_assert(offsetof(SIDEKERNEL_PCI_ROM_HOB_ENTRY, RomPhysBase) == 8, "SKOR RomPhysBase @ 8");
_Static_assert(offsetof(SIDEKERNEL_PCI_ROM_HOB_ENTRY, RomByteLen) == 16, "SKOR RomByteLen @ 16");
_Static_assert(SKOC_OWNER_PCI_OPTION_ROM == 10U, "SKOC PCI Option ROM owner == 10");
