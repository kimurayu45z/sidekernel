/** @file
  Host-to-Firmware Lease-Gated TPM 2.0 CRB Discovery HOB ABI (`SKTP` v1, R22-P1-01).

  Safety invariant:
  - On zero-hypervisor bare metal, physical MMIO `0xFED4_0000` may belong to the
    host Linux kernel (`tpm_crb` / `/dev/tpmrm0`).
  - `SideKernelPkg/Library/PrivateTpm2DeviceLibCrb` MUST NEVER read or write any
    TPM MMIO address unless a valid singleton `gSideKernelTpmHobGuid` (`SKTP` v1)
    HOB is present in the handoff stream.
**/

#ifndef SIDEKERNEL_TPM_ABI_H_
#define SIDEKERNEL_TPM_ABI_H_

#ifdef SIDEKERNEL_HOST_TEST
#ifdef SIDEKERNEL_FREESTANDING_ABI_TEST
typedef __UINT8_TYPE__   SK_TPM_U8;
typedef __UINT16_TYPE__  SK_TPM_U16;
typedef __UINT32_TYPE__  SK_TPM_U32;
typedef __UINT64_TYPE__  SK_TPM_U64;
#else
#include <stdint.h>
typedef uint8_t   SK_TPM_U8;
typedef uint16_t  SK_TPM_U16;
typedef uint32_t  SK_TPM_U32;
typedef uint64_t  SK_TPM_U64;
#endif
#else
#include <Base.h>
typedef UINT8   SK_TPM_U8;
typedef UINT16  SK_TPM_U16;
typedef UINT32  SK_TPM_U32;
typedef UINT64  SK_TPM_U64;
#endif

#define SIDEKERNEL_TPM_HOB_MAGIC_0      'S'
#define SIDEKERNEL_TPM_HOB_MAGIC_1      'K'
#define SIDEKERNEL_TPM_HOB_MAGIC_2      'T'
#define SIDEKERNEL_TPM_HOB_MAGIC_3      'P'
#define SIDEKERNEL_TPM_HOB_VERSION      1U
#define SIDEKERNEL_TPM_HOB_PAYLOAD_SIZE 32U
#define SIDEKERNEL_TPM_HOB_OUTER_SIZE   56U
#define SIDEKERNEL_TPM_START_METHOD_CRB 7U
#define SIDEKERNEL_TPM_MIN_MMIO_LENGTH  0x5000U

#pragma pack(push, 1)

/** Exact 32-byte payload of `gSideKernelTpmHobGuid` (`SKTP` v1). */
typedef struct {
  SK_TPM_U8   Magic[4];       /* "SKTP" (offset 0) */
  SK_TPM_U16  Version;        /* 1 (offset 4) */
  SK_TPM_U16  PayloadLength;  /* 32 (offset 6) */
  SK_TPM_U64  Epoch;          /* Non-zero partition incarnation epoch (offset 8) */
  SK_TPM_U64  MmioBase;       /* 4 KiB-aligned CRB MMIO base, e.g. 0xFED40000 (offset 16) */
  SK_TPM_U32  MmioLength;     /* >= 0x5000 bytes (offset 24) */
  SK_TPM_U32  StartMethod;    /* 7 = TCG ACPI CRB (offset 28) */
} SIDEKERNEL_TPM_HOB_PAYLOAD;

#pragma pack(pop)

#ifndef SIDEKERNEL_HOST_TEST
extern EFI_GUID gSideKernelTpmHobGuid;
#endif

#endif
