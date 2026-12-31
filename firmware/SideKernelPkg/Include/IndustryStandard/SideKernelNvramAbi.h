/** @file
  Host-to-Firmware Pre-Seeded Persistent EMU NVRAM Discovery HOB ABI (`SKNV` v1, Stage 6B).

  Safety invariant:
  - Passes a host-allocated, per-profile `EfiRuntimeServicesData | EFI_MEMORY_RUNTIME`
    buffer (256 KiB = `0x40000`, matching `PcdVariableStoreSize`) formatted with
    `gEfiAuthenticatedVariableGuid` so `VariableRuntimeDxe` + `AuthVariableLib`
    start with `SecureBoot = 1, SetupMode = 0` BEFORE `BdsDxe` loads any OS loader,
    with ZERO SMM and ZERO host SPI flash access.
**/

#ifndef SIDEKERNEL_NVRAM_ABI_H_
#define SIDEKERNEL_NVRAM_ABI_H_

#ifdef SIDEKERNEL_HOST_TEST
#ifdef SIDEKERNEL_FREESTANDING_ABI_TEST
typedef __UINT8_TYPE__   SK_NV_U8;
typedef __UINT16_TYPE__  SK_NV_U16;
typedef __UINT32_TYPE__  SK_NV_U32;
typedef __UINT64_TYPE__  SK_NV_U64;
#else
#include <stdint.h>
typedef uint8_t   SK_NV_U8;
typedef uint16_t  SK_NV_U16;
typedef uint32_t  SK_NV_U32;
typedef uint64_t  SK_NV_U64;
#endif
#else
#include <Base.h>
typedef UINT8   SK_NV_U8;
typedef UINT16  SK_NV_U16;
typedef UINT32  SK_NV_U32;
typedef UINT64  SK_NV_U64;
#endif

#define SIDEKERNEL_NVRAM_HOB_MAGIC_0      'S'
#define SIDEKERNEL_NVRAM_HOB_MAGIC_1      'K'
#define SIDEKERNEL_NVRAM_HOB_MAGIC_2      'N'
#define SIDEKERNEL_NVRAM_HOB_MAGIC_3      'V'
#define SIDEKERNEL_NVRAM_HOB_VERSION      1U
#define SIDEKERNEL_NVRAM_HOB_PAYLOAD_SIZE 32U
#define SIDEKERNEL_NVRAM_HOB_OUTER_SIZE   56U
#define SIDEKERNEL_NVRAM_STORE_SIZE       0x40000U

#pragma pack(push, 1)

/** Exact 32-byte payload of `gSideKernelNvramHobGuid` (`SKNV` v1). */
typedef struct {
  SK_NV_U8   Magic[4];       /* "SKNV" (offset 0) */
  SK_NV_U16  Version;        /* 1 (offset 4) */
  SK_NV_U16  PayloadLength;  /* 32 (offset 6) */
  SK_NV_U64  Epoch;          /* Non-zero partition incarnation epoch (offset 8) */
  SK_NV_U64  StorePhys;      /* 4 KiB-aligned EfiRuntimeServicesData store base (offset 16) */
  SK_NV_U32  StoreSize;      /* Must equal PcdVariableStoreSize (0x40000) (offset 24) */
  SK_NV_U32  Reserved;       /* 0 (offset 28) */
} SIDEKERNEL_NVRAM_HOB_PAYLOAD;

#pragma pack(pop)

#ifndef SIDEKERNEL_HOST_TEST
extern EFI_GUID gSideKernelNvramHobGuid;
#endif

#endif
