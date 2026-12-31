/** @file
  SideKernel Clock ABI v2 shared-memory wire definitions (`SKCK`).

  Canonical cross-language contract verified against:
  - Rust `crates/clock/src/lib.rs`
  - ACPI `TAD0` AML in `crates/acpi/src/aml.rs`
  - Host C11 `_Static_assert` checks in `SideKernelPkg/Test/test_abi.c`
**/

#ifndef SIDEKERNEL_CLOCK_ABI_H_
#define SIDEKERNEL_CLOCK_ABI_H_

#ifdef SIDEKERNEL_FREESTANDING_ABI_TEST
typedef __UINT8_TYPE__  SK_ABI_U8;
typedef __UINT16_TYPE__ SK_ABI_U16;
typedef __INT16_TYPE__  SK_ABI_I16;
typedef __UINT32_TYPE__ SK_ABI_U32;
typedef __INT32_TYPE__  SK_ABI_I32;
typedef __UINT64_TYPE__ SK_ABI_U64;
typedef __INT64_TYPE__  SK_ABI_I64;
#elif defined(SIDEKERNEL_HOST_TEST)
#include <stdint.h>
typedef uint8_t  SK_ABI_U8;
typedef uint16_t SK_ABI_U16;
typedef int16_t  SK_ABI_I16;
typedef uint32_t SK_ABI_U32;
typedef int32_t  SK_ABI_I32;
typedef uint64_t SK_ABI_U64;
typedef int64_t  SK_ABI_I64;
#else
#include <Base.h>
typedef UINT8  SK_ABI_U8;
typedef UINT16 SK_ABI_U16;
typedef INT16  SK_ABI_I16;
typedef UINT32 SK_ABI_U32;
typedef INT32  SK_ABI_I32;
typedef UINT64 SK_ABI_U64;
typedef INT64  SK_ABI_I64;
#endif

#define SIDEKERNEL_CLOCK_ABI_VERSION          2U
#define SIDEKERNEL_CLOCK_SNAPSHOT_SIZE        80U
#define SIDEKERNEL_CLOCK_MAILBOX_SIZE         44U
#define SIDEKERNEL_CLOCK_DEFAULT_HZ           1000000ULL
#define SIDEKERNEL_CLOCK_TIMEOUT_TICKS        10000ULL
#define SIDEKERNEL_CLOCK_TIMEZONE_UNSPECIFIED 0x07FF

/* Canonical snapshot flags matching crates/clock/src/lib.rs & crates/acpi/src/aml.rs. */
#define SIDEKERNEL_CLOCK_FLAG_VALID           (1U << 0)
#define SIDEKERNEL_CLOCK_FLAG_PROGRESSING     (1U << 1)
#define SIDEKERNEL_CLOCK_FLAG_SET_SUPPORTED   (1U << 2)

/* Canonical mailbox opcodes matching crates/clock/src/lib.rs & crates/acpi/src/aml.rs. */
#define SIDEKERNEL_CLOCK_OP_NONE              0U
#define SIDEKERNEL_CLOCK_OP_GET_TIME          1U
#define SIDEKERNEL_CLOCK_OP_SET_TIME          2U

#define SIDEKERNEL_CLOCK_MAX_READ_RETRY       64U

#pragma pack(push, 1)

/** Exact 80-byte read-only host-published clock snapshot (`SKCK` v2). */
typedef struct {
  SK_ABI_U8  Magic[4];               /* offset 0:  "SKCK" */
  SK_ABI_U16 Version;                /* offset 4:  2 */
  SK_ABI_U16 HeaderSize;             /* offset 6:  80 */
  SK_ABI_U64 Epoch;                  /* offset 8:  non-zero partition epoch */
  SK_ABI_U32 Sequence;               /* offset 16: seqlock (odd=writing, even=stable) */
  SK_ABI_U32 Flags;                  /* offset 20: SIDEKERNEL_CLOCK_FLAG_* */
  SK_ABI_U64 MonotonicTickAnchor;    /* offset 24: monotonic ticks @ FrequencyHz */
  SK_ABI_U64 FrequencyHz;            /* offset 32: 1_000_000 Hz in ABI v2 */
  SK_ABI_I64 LocalCivilSeconds;      /* offset 40: seconds since 1970-01-01T00:00:00 */
  SK_ABI_U32 Nanoseconds;            /* offset 48: 0..=999_999_999 */
  SK_ABI_I16 Timezone;               /* offset 52: -1440..=1440 or 2047 unspecified */
  SK_ABI_U8  Daylight;               /* offset 54: UEFI/ACPI daylight bitmask */
  SK_ABI_U8  Reserved0;              /* offset 55: 0 */
  SK_ABI_U8  AcpiGrt[16];            /* offset 56: pre-encoded ACPI 6.4 _GRT buffer */
  SK_ABI_U32 AcknowledgedRequestId;  /* offset 72: last acknowledged mailbox RequestId */
  SK_ABI_I32 RequestResult;          /* offset 76: 0=OK, negative errno on error */
} SIDEKERNEL_CLOCK_SNAPSHOT;

/** Exact 44-byte guest-writable clock request mailbox (ABI v2). */
typedef struct {
  SK_ABI_U64 Epoch;                  /* offset 0:  partition epoch */
  SK_ABI_U32 RequestId;              /* offset 8:  monotonic request ID */
  SK_ABI_U32 Op;                     /* offset 12: SIDEKERNEL_CLOCK_OP_{GET,SET}_TIME */
  SK_ABI_U8  TimeInput[16];          /* offset 16: canonical 16-byte EFI_TIME or ACPI _SRT */
  SK_ABI_U64 ExpiryTick;             /* offset 32: deadline tick @ FrequencyHz */
  SK_ABI_U32 PublishedRequestId;     /* offset 40: release-commit fence matching RequestId */
} SIDEKERNEL_CLOCK_MAILBOX;

#pragma pack(pop)

#endif /* SIDEKERNEL_CLOCK_ABI_H_ */
