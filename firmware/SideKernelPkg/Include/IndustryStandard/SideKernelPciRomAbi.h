/** @file
  Host-to-Firmware Staged PCIe Option ROM Discovery HOB ABI (`SKOR` v1, Stage 16).

  Safety invariant:
  - Delivers host-staged, sanitized PCIe Expansion ROM images (typically a dedicated
    GPU's UEFI GOP driver) directly from `EfiBootServicesData` RAM via
    `gEfiPciOverrideProtocolGuid::GetPciRom()` so `PciBusDxe` loads and verifies
    them through Secure Boot (`DxeImageVerificationLib`) WITHOUT touching physical
    Expansion ROM BAR `0x30` or upstream PCIe Root Port bridge windows.
**/

#ifndef SIDEKERNEL_PCI_ROM_ABI_H_
#define SIDEKERNEL_PCI_ROM_ABI_H_

#ifdef SIDEKERNEL_HOST_TEST
#ifdef SIDEKERNEL_FREESTANDING_ABI_TEST
typedef __UINT8_TYPE__   SK_ROM_U8;
typedef __UINT16_TYPE__  SK_ROM_U16;
typedef __UINT32_TYPE__  SK_ROM_U32;
typedef __UINT64_TYPE__  SK_ROM_U64;
#else
#include <stdint.h>
typedef uint8_t   SK_ROM_U8;
typedef uint16_t  SK_ROM_U16;
typedef uint32_t  SK_ROM_U32;
typedef uint64_t  SK_ROM_U64;
#endif
#else
#include <Base.h>
typedef UINT8   SK_ROM_U8;
typedef UINT16  SK_ROM_U16;
typedef UINT32  SK_ROM_U32;
typedef UINT64  SK_ROM_U64;
#endif

#define SIDEKERNEL_PCI_ROM_HOB_MAGIC_0      'S'
#define SIDEKERNEL_PCI_ROM_HOB_MAGIC_1      'K'
#define SIDEKERNEL_PCI_ROM_HOB_MAGIC_2      'O'
#define SIDEKERNEL_PCI_ROM_HOB_MAGIC_3      'R'
#define SIDEKERNEL_PCI_ROM_HOB_VERSION      1U
#define SIDEKERNEL_PCI_ROM_HEADER_SIZE      16U
#define SIDEKERNEL_PCI_ROM_ENTRY_SIZE       24U
#define SIDEKERNEL_PCI_ROM_MAX_ENTRIES      16U
#define SIDEKERNEL_PCI_ROM_MAX_BYTES        (2U * 1024U * 1024U)

#pragma pack(push, 1)

/** Exact 16-byte header of `gSideKernelPciRomHobGuid` (`SKOR` v1). */
typedef struct {
  SK_ROM_U8   Magic[4];       /* "SKOR" (offset 0) */
  SK_ROM_U16  Version;        /* 1 (offset 4) */
  SK_ROM_U16  EntryCount;     /* 1..=16 (offset 6) */
  SK_ROM_U32  EntrySize;      /* 24 (offset 8) */
  SK_ROM_U32  Reserved;       /* 0 (offset 12) */
} SIDEKERNEL_PCI_ROM_HOB_HEADER;

/** Exact 24-byte per-device entry following `SIDEKERNEL_PCI_ROM_HOB_HEADER`. */
typedef struct {
  SK_ROM_U16  Segment;        /* PCI segment group (offset 0) */
  SK_ROM_U8   Bus;            /* PCI bus number (offset 2) */
  SK_ROM_U8   DevFn;          /* (Device << 3) | Function (offset 3) */
  SK_ROM_U32  Reserved;       /* 0 (offset 4) */
  SK_ROM_U64  RomPhysBase;    /* 4 KiB-aligned EfiBootServicesData RAM base (offset 8) */
  SK_ROM_U64  RomByteLen;     /* Exact sanitized ROM byte length (offset 16) */
} SIDEKERNEL_PCI_ROM_HOB_ENTRY;

#pragma pack(pop)

/**
  Pure, side-effect-free validator & lookup helper shared between `SideKernelPciRomDxe`
  and host C11 ASan/UBSan tests.
**/
static inline int
SideKernelPciRomValidatePayload (
  const void  *Payload,
  SK_ROM_U32  PayloadBytes,
  SK_ROM_U16  *OutEntryCount
  )
{
  const SIDEKERNEL_PCI_ROM_HOB_HEADER  *Hdr;
  const SIDEKERNEL_PCI_ROM_HOB_ENTRY   *Entries;
  SK_ROM_U32                           ExpectedBytes;
  SK_ROM_U16                           Idx;

  if ((Payload == (const void *)0) || (OutEntryCount == (SK_ROM_U16 *)0)) {
    return 0;
  }
  if (PayloadBytes < SIDEKERNEL_PCI_ROM_HEADER_SIZE) {
    return 0;
  }

  Hdr = (const SIDEKERNEL_PCI_ROM_HOB_HEADER *)Payload;
  if ((Hdr->Magic[0] != SIDEKERNEL_PCI_ROM_HOB_MAGIC_0) ||
      (Hdr->Magic[1] != SIDEKERNEL_PCI_ROM_HOB_MAGIC_1) ||
      (Hdr->Magic[2] != SIDEKERNEL_PCI_ROM_HOB_MAGIC_2) ||
      (Hdr->Magic[3] != SIDEKERNEL_PCI_ROM_HOB_MAGIC_3) ||
      (Hdr->Version != SIDEKERNEL_PCI_ROM_HOB_VERSION) ||
      (Hdr->EntrySize != SIDEKERNEL_PCI_ROM_ENTRY_SIZE) ||
      (Hdr->Reserved != 0U) ||
      (Hdr->EntryCount == 0U) ||
      (Hdr->EntryCount > SIDEKERNEL_PCI_ROM_MAX_ENTRIES))
  {
    return 0;
  }

  ExpectedBytes = SIDEKERNEL_PCI_ROM_HEADER_SIZE +
                  ((SK_ROM_U32)Hdr->EntryCount * SIDEKERNEL_PCI_ROM_ENTRY_SIZE);
  if (PayloadBytes != ExpectedBytes) {
    return 0;
  }

  Entries = (const SIDEKERNEL_PCI_ROM_HOB_ENTRY *)((const SK_ROM_U8 *)Payload + SIDEKERNEL_PCI_ROM_HEADER_SIZE);
  for (Idx = 0U; Idx < Hdr->EntryCount; Idx++) {
    SK_ROM_U64  AlignedLen;
    SK_ROM_U16  J;

    if ((Entries[Idx].Reserved != 0U) ||
        (Entries[Idx].RomPhysBase == 0ULL) ||
        ((Entries[Idx].RomPhysBase & 0xFFFULL) != 0ULL) ||
        (Entries[Idx].RomByteLen < 512ULL) ||
        (Entries[Idx].RomByteLen > (SK_ROM_U64)SIDEKERNEL_PCI_ROM_MAX_BYTES) ||
        (Entries[Idx].RomByteLen > (0xFFFFFFFFFFFFFFFFULL - 0xFFFULL)))
    {
      return 0;
    }
    AlignedLen = (Entries[Idx].RomByteLen + 0xFFFULL) & ~0xFFFULL;
    if (Entries[Idx].RomPhysBase > (0xFFFFFFFFFFFFFFFFULL - AlignedLen)) {
      return 0;
    }

    /* R38-P2-01: Reject duplicate (Segment, Bus, DevFn) and overlapping ROM ranges. */
    for (J = 0U; J < Idx; J++) {
      SK_ROM_U64  OtherAligned = (Entries[J].RomByteLen + 0xFFFULL) & ~0xFFFULL;
      SK_ROM_U64  AStart       = Entries[Idx].RomPhysBase;
      SK_ROM_U64  AEnd         = AStart + AlignedLen;
      SK_ROM_U64  BStart       = Entries[J].RomPhysBase;
      SK_ROM_U64  BEnd         = BStart + OtherAligned;

      if ((Entries[Idx].Segment == Entries[J].Segment) &&
          (Entries[Idx].Bus == Entries[J].Bus) &&
          (Entries[Idx].DevFn == Entries[J].DevFn))
      {
        return 0;
      }
      if ((AStart < BEnd) && (BStart < AEnd)) {
        return 0;
      }
    }
  }

  *OutEntryCount = Hdr->EntryCount;
  return 1;
}

static inline const SIDEKERNEL_PCI_ROM_HOB_ENTRY *
SideKernelPciRomLookup (
  const SIDEKERNEL_PCI_ROM_HOB_ENTRY  *Entries,
  SK_ROM_U16                          EntryCount,
  SK_ROM_U16                          Segment,
  SK_ROM_U8                           Bus,
  SK_ROM_U8                           DevFn
  )
{
  SK_ROM_U16  Idx;

  if (Entries == (const SIDEKERNEL_PCI_ROM_HOB_ENTRY *)0) {
    return (const SIDEKERNEL_PCI_ROM_HOB_ENTRY *)0;
  }
  for (Idx = 0U; Idx < EntryCount; Idx++) {
    if ((Entries[Idx].Segment == Segment) &&
        (Entries[Idx].Bus == Bus) &&
        (Entries[Idx].DevFn == DevFn))
    {
      return &Entries[Idx];
    }
  }
  return (const SIDEKERNEL_PCI_ROM_HOB_ENTRY *)0;
}

#ifndef SIDEKERNEL_HOST_TEST
extern EFI_GUID gSideKernelPciRomHobGuid;
#endif

#endif
