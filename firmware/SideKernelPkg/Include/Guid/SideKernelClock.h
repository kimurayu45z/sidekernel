/** @file
  SideKernel private clock discovery (`SKCL`) and occupied-range (`SKOC`) PI HOB definitions.

  Binary layout is verified against Rust `crates/payload/src/hob.rs` by host C11
  `_Static_assert` checks under both `-m64` and `-m32`.
**/

#ifndef SIDEKERNEL_GUID_CLOCK_H_
#define SIDEKERNEL_GUID_CLOCK_H_

#ifdef SIDEKERNEL_FREESTANDING_ABI_TEST
typedef __UINT8_TYPE__  SK_UINT8;
typedef __UINT16_TYPE__ SK_UINT16;
typedef __UINT32_TYPE__ SK_UINT32;
typedef __UINT64_TYPE__ SK_UINT64;
#elif defined(SIDEKERNEL_HOST_TEST)
#include <stdint.h>
typedef uint8_t  SK_UINT8;
typedef uint16_t SK_UINT16;
typedef uint32_t SK_UINT32;
typedef uint64_t SK_UINT64;
#else
#include <Uefi.h>
#include <Pi/PiBootMode.h>
#include <Pi/PiHob.h>
typedef UINT8  SK_UINT8;
typedef UINT16 SK_UINT16;
typedef UINT32 SK_UINT32;
typedef UINT64 SK_UINT64;
#endif

#define SIDEKERNEL_CLOCK_HOB_MAGIC_0  'S'
#define SIDEKERNEL_CLOCK_HOB_MAGIC_1  'K'
#define SIDEKERNEL_CLOCK_HOB_MAGIC_2  'C'
#define SIDEKERNEL_CLOCK_HOB_MAGIC_3  'L'
#define SIDEKERNEL_CLOCK_HOB_VERSION  2U
#define SIDEKERNEL_CLOCK_HOB_PAYLOAD_SIZE 48U
#define SIDEKERNEL_CLOCK_HOB_OUTER_SIZE   72U

#define SIDEKERNEL_OCCUPIED_MAGIC_0  'S'
#define SIDEKERNEL_OCCUPIED_MAGIC_1  'K'
#define SIDEKERNEL_OCCUPIED_MAGIC_2  'O'
#define SIDEKERNEL_OCCUPIED_MAGIC_3  'C'
#define SIDEKERNEL_OCCUPIED_VERSION  1U

#define SKOC_OWNER_HOB_POOL         1U
#define SKOC_OWNER_STACK            2U
#define SKOC_OWNER_PAGE_TABLES      3U
#define SKOC_OWNER_ELF_SEGMENT      4U
#define SKOC_OWNER_FIRMWARE_VOLUME  5U
#define SKOC_OWNER_ACPI_RECLAIM     6U
#define SKOC_OWNER_CLOCK_NVS        7U
#define SKOC_OWNER_CLOCK_RUNTIME    8U
#define SKOC_OWNER_DISPLAY_RING     9U
#define SKOC_OWNER_PCI_OPTION_ROM   10U

#pragma pack(push, 1)

typedef struct {
  SK_UINT32 Data1;
  SK_UINT16 Data2;
  SK_UINT16 Data3;
  SK_UINT8  Data4[8];
} SIDEKERNEL_EFI_GUID;

typedef struct {
  SK_UINT16 HobType;
  SK_UINT16 HobLength;
  SK_UINT32 Reserved;
} SIDEKERNEL_HOB_GENERIC_HEADER;

/** Exact 48-byte payload of `gSideKernelClockHobGuid` (`SKCL` v2). */
typedef struct {
  SK_UINT8  Magic[4];           /* "SKCL" */
  SK_UINT16 Version;            /* 2 */
  SK_UINT16 PayloadLength;      /* 48 */
  SK_UINT64 Epoch;              /* Non-zero partition session epoch */
  SK_UINT64 AcpiSnapshotPhys;   /* 4 KiB EfiACPIMemoryNVS */
  SK_UINT64 AcpiMailboxPhys;    /* 4 KiB EfiACPIMemoryNVS */
  SK_UINT64 UefiSnapshotPhys;   /* 4 KiB EfiRuntimeServicesData | EFI_MEMORY_RUNTIME */
  SK_UINT64 UefiMailboxPhys;    /* 4 KiB EfiRuntimeServicesData | EFI_MEMORY_RUNTIME */
} SIDEKERNEL_CLOCK_HOB_PAYLOAD;

/** Exact 72-byte outer PI GUID Extension HOB for `SKCL`. */
typedef struct {
  SIDEKERNEL_HOB_GENERIC_HEADER Header;
  SIDEKERNEL_EFI_GUID           Name;
  SIDEKERNEL_CLOCK_HOB_PAYLOAD  Payload;
} SIDEKERNEL_CLOCK_GUID_HOB;

/** Exact 16-byte header of `gSideKernelOccupiedRangesHobGuid` (`SKOC` v1). */
typedef struct {
  SK_UINT8  Magic[4];     /* "SKOC" */
  SK_UINT16 Version;      /* 1 */
  SK_UINT16 Reserved0;    /* 0 */
  SK_UINT32 EntryCount;   /* >= 1 */
  SK_UINT32 Reserved1;    /* 0 */
} SIDEKERNEL_OCCUPIED_RANGES_HEADER;

/** Exact 24-byte occupied interval entry inside `SKOC`. */
typedef struct {
  SK_UINT64 Base;         /* 4 KiB page-aligned physical base */
  SK_UINT64 Length;       /* Non-zero 4 KiB multiple */
  SK_UINT32 OwnerKind;    /* SKOC_OWNER_* (1..=10) */
  SK_UINT32 Flags;        /* 0 */
} SIDEKERNEL_OCCUPIED_RANGE_ENTRY;

#pragma pack(pop)

#ifndef SIDEKERNEL_HOST_TEST
extern EFI_GUID gSideKernelClockHobGuid;
extern EFI_GUID gSideKernelOccupiedRangesHobGuid;
#endif

#endif /* SIDEKERNEL_GUID_CLOCK_H_ */
