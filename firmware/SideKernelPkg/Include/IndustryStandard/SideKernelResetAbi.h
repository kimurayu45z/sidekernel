/** @file
  Host-observable partition-private Reset Notification Mailbox ABI (`Patch 0007`, R8-P1-13).

  Safety invariants:
  - ZERO writes to motherboard reset port 0xCF9, keyboard controller port 0x64,
    or shared host ACPI FADT reset registers.
  - A guest write to `SIDEKERNEL_RESET_MAILBOX` is strictly an advisory reset
    request. It NEVER implies partition-wide reset or reclamation completion:
    the Linux host lifecycle state machine MUST fence DMA, confirm every leased
    CPU has exited/returned, and complete host teardown before reclaiming memory.
**/

#ifndef SIDEKERNEL_RESET_ABI_H_
#define SIDEKERNEL_RESET_ABI_H_

#ifdef SIDEKERNEL_HOST_TEST
#ifdef SIDEKERNEL_FREESTANDING_ABI_TEST
typedef __UINT8_TYPE__   SK_RST_U8;
typedef __UINT16_TYPE__  SK_RST_U16;
typedef __UINT32_TYPE__  SK_RST_U32;
typedef __UINT64_TYPE__  SK_RST_U64;
#else
#include <stdint.h>
typedef uint8_t   SK_RST_U8;
typedef uint16_t  SK_RST_U16;
typedef uint32_t  SK_RST_U32;
typedef uint64_t  SK_RST_U64;
#endif
#else
#include <Base.h>
typedef UINT8   SK_RST_U8;
typedef UINT16  SK_RST_U16;
typedef UINT32  SK_RST_U32;
typedef UINT64  SK_RST_U64;
#endif

#define SIDEKERNEL_RESET_MAGIC_0  'S'
#define SIDEKERNEL_RESET_MAGIC_1  'K'
#define SIDEKERNEL_RESET_MAGIC_2  'R'
#define SIDEKERNEL_RESET_MAGIC_3  'S'

#define SIDEKERNEL_RESET_ABI_VERSION  1U
#define SIDEKERNEL_RESET_MAILBOX_SIZE 32U

#define SIDEKERNEL_RESET_REASON_NONE      0U
#define SIDEKERNEL_RESET_REASON_COLD      1U
#define SIDEKERNEL_RESET_REASON_WARM      2U
#define SIDEKERNEL_RESET_REASON_SHUTDOWN  3U
#define SIDEKERNEL_RESET_REASON_PLATFORM  4U

#define SIDEKERNEL_RESET_STATE_IDLE       0U
#define SIDEKERNEL_RESET_STATE_REQUESTED  1U
#define SIDEKERNEL_RESET_STATE_OBSERVED   2U
#define SIDEKERNEL_RESET_STATE_RECLAIMED  3U

#pragma pack(1)

typedef struct {
  SK_RST_U8   Magic[4];       /* "SKRS" (offset 0) */
  SK_RST_U16  Version;        /* 1 (offset 4) */
  SK_RST_U16  Flags;          /* 0 (offset 6) */
  SK_RST_U64  Epoch;          /* Partition incarnation epoch (offset 8) */
  SK_RST_U32  ReasonCode;     /* SIDEKERNEL_RESET_REASON_* (offset 16) */
  SK_RST_U32  RequestId;      /* Monotonic guest request sequence (offset 20) */
  SK_RST_U32  PublishedId;    /* Written LAST == RequestId to publish (offset 24) */
  SK_RST_U32  HostState;      /* Host-owned SIDEKERNEL_RESET_STATE_* (offset 28) */
} SIDEKERNEL_RESET_MAILBOX;

#pragma pack()

#endif
