/** @file
  Partition-private UEFI Runtime Time Services driver (`Patch 0007`).

  Implements `GetTime`, `SetTime`, `GetWakeupTime`, and `SetWakeupTime` strictly
  over the host-projected `EfiRuntimeServicesData | EFI_MEMORY_RUNTIME` clock
  pages discovered via `gSideKernelClockHobGuid` (`SKCL` v2):
  - ZERO legacy CMOS/RTC port `0x70` / `0x71` I/O
  - Explicit volatile word/byte shared-memory accessors (never casts away volatile)
  - Clear-body-publish mailbox sequence (`PublishedRequestId = 0 -> body -> ReqId`)
  - Fresh `OP_GET_TIME` (1) transactions in `GetTime` (rejects dead/frozen publisher!)
  - Canonical `OP_SET_TIME` (2) transactions in `SetTime` (checks `FLAG_SET_SUPPORTED`)
  - Unified pending-request reconciliation (immutable content, original expiry,
    checked `ReqId` exhaustion, safe late-ACK handling without duplicate SET)
  - Strict calendar domain validation BEFORE narrowing `INT64` year to `UINT16`
  - Transactional DXE initialization with complete rollback of `gRT` pointers and
    `EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE` event on any failure (`R7-P0-05`)
  - One-shot atomic virtual-address conversion rejecting null/aliased/misaligned
    results and permanently disabling runtime time services on failure (`R7-P1-03`)
**/

#ifdef SIDEKERNEL_HOST_TEST
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <Guid/SideKernelClock.h>
#include <IndustryStandard/SideKernelClockAbi.h>

typedef uint8_t   UINT8;
typedef uint16_t  UINT16;
typedef int16_t   INT16;
typedef uint32_t  UINT32;
typedef int32_t   INT32;
typedef uint64_t  UINT64;
typedef int64_t   INT64;
typedef uintptr_t UINTN;
typedef int       BOOLEAN;
typedef void      VOID;
typedef void      *EFI_HANDLE;
typedef void      *EFI_EVENT;
typedef void      EFI_SYSTEM_TABLE;
typedef uint64_t  EFI_STATUS;
typedef SIDEKERNEL_EFI_GUID EFI_GUID;

#define STATIC     static
#define CONST      const
#define IN
#define OUT
#define OPTIONAL
#define EFIAPI
#define TRUE       1
#define FALSE      0

#define EFI_SUCCESS            0ULL
#define EFI_INVALID_PARAMETER  (0x8000000000000000ULL | 2ULL)
#define EFI_UNSUPPORTED        (0x8000000000000000ULL | 3ULL)
#define EFI_DEVICE_ERROR       (0x8000000000000000ULL | 7ULL)
#define EFI_NOT_FOUND          (0x8000000000000000ULL | 14ULL)
#define EFI_TIMEOUT            (0x8000000000000000ULL | 18ULL)
#define EFI_ERROR(Status)      (((Status) & 0x8000000000000000ULL) != 0ULL)

#define EFI_UNSPECIFIED_TIMEZONE 0x07FF
#define EFI_TIME_ADJUST_DAYLIGHT 0x01U
#define EFI_TIME_IN_DAYLIGHT     0x02U
#define EVT_NOTIFY_SIGNAL        0x00000200U
#define TPL_NOTIFY               16U

typedef struct {
  UINT16 Year;
  UINT8  Month;
  UINT8  Day;
  UINT8  Hour;
  UINT8  Minute;
  UINT8  Second;
  UINT8  Pad1;
  UINT32 Nanosecond;
  INT16  TimeZone;
  UINT8  Daylight;
  UINT8  Pad2;
} EFI_TIME;

typedef struct {
  UINT32  Resolution;
  UINT32  Accuracy;
  BOOLEAN SetsToZero;
} EFI_TIME_CAPABILITIES;

typedef EFI_STATUS (*EFI_GET_TIME) (OUT EFI_TIME *Time, OUT EFI_TIME_CAPABILITIES *Capabilities OPTIONAL);
typedef EFI_STATUS (*EFI_SET_TIME) (IN EFI_TIME *Time);
typedef EFI_STATUS (*EFI_GET_WAKEUP_TIME) (OUT BOOLEAN *Enabled, OUT BOOLEAN *Pending, OUT EFI_TIME *Time);
typedef EFI_STATUS (*EFI_SET_WAKEUP_TIME) (IN BOOLEAN Enable, IN EFI_TIME *Time OPTIONAL);
typedef VOID (*EFI_EVENT_NOTIFY) (IN EFI_EVENT Event, IN VOID *Context);

typedef struct {
  UINT32 HeaderSize;
  UINT32 CRC32;
} MOCK_TABLE_HEADER;

typedef struct {
  MOCK_TABLE_HEADER   Hdr;
  EFI_GET_TIME        GetTime;
  EFI_SET_TIME        SetTime;
  EFI_GET_WAKEUP_TIME GetWakeupTime;
  EFI_SET_WAKEUP_TIME SetWakeupTime;
} MOCK_RUNTIME_SERVICES;

typedef struct {
  EFI_STATUS (*CreateEventEx) (UINT32 Type, UINTN NotifyTpl, EFI_EVENT_NOTIFY NotifyFn, CONST VOID *NotifyCtx, CONST EFI_GUID *EventGroup, EFI_EVENT *Event);
  EFI_STATUS (*CloseEvent) (EFI_EVENT Event);
  EFI_STATUS (*CalculateCrc32) (VOID *Data, UINTN DataSize, UINT32 *Crc32);
  EFI_STATUS (*InstallProtocol) (EFI_HANDLE *Handle, CONST EFI_GUID *Protocol, VOID *Interface);
} MOCK_BOOT_SERVICES;

extern MOCK_BOOT_SERVICES     *gMockBS;
extern MOCK_RUNTIME_SERVICES  *gMockRT;
extern EFI_GUID               gSideKernelClockHobGuid;
extern EFI_GUID               gEfiEventVirtualAddressChangeGuid;
extern EFI_GUID               gEfiRealTimeClockArchProtocolGuid;

/* Host test hooks supplied by test_clock_runtime.c. */
extern const SIDEKERNEL_CLOCK_HOB_PAYLOAD *HostLookupSingleSkclHob (int *OutDuplicate);
extern EFI_STATUS HostConvertPointer (UINTN DebugDisposition, VOID **Address);
extern VOID HostOnMailboxPublished (VOID);
extern UINT32 HostPollMaxSpins (VOID);

static VOID MemoryFence (VOID) { __atomic_thread_fence (__ATOMIC_SEQ_CST); }
static VOID CpuPause (VOID) { HostOnMailboxPublished (); }
static VOID ZeroMem (VOID *Buf, size_t Len) { memset (Buf, 0, Len); }
static VOID CopyMem (VOID *Dst, const VOID *Src, size_t Len) { memcpy (Dst, Src, Len); }
static int CompareMem (const VOID *A, const VOID *B, size_t Len) { return memcmp (A, B, Len); }
#else
#include <Uefi.h>
#include <PiDxe.h>
#include <Guid/EventGroup.h>
#include <Guid/SideKernelClock.h>
#include <IndustryStandard/SideKernelClockAbi.h>
#include <Protocol/RealTimeClock.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/HobLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#endif

#define SK_CLOCK_PAGE_MASK   0xFFFULL
#define SK_DEFAULT_MAX_SPINS 100000U

STATIC volatile UINT8  *mSnapshotBase     = NULL;
STATIC volatile UINT8  *mMailboxBase      = NULL;
STATIC UINT64          mSessionEpoch      = 0;
STATIC BOOLEAN         mServiceEnabled    = FALSE;
STATIC BOOLEAN         mVirtualConverted  = FALSE;
STATIC BOOLEAN         mVirtualMapFatal   = FALSE;
STATIC UINT32          mNextRequestId     = 1U;
STATIC BOOLEAN         mHasPendingReq     = FALSE;
STATIC UINT32          mPendingReqId      = 0;
STATIC UINT32          mPendingOp         = SIDEKERNEL_CLOCK_OP_NONE;
STATIC UINT8           mPendingTime[16]   = { 0 };
STATIC UINT64          mPendingExpiryTick = 0;
STATIC EFI_EVENT       mVirtualEvent      = NULL;

typedef struct {
  volatile UINT8  *SnapshotBase;
  volatile UINT8  *MailboxBase;
  UINT64          SessionEpoch;
  BOOLEAN         ServiceEnabled;
  BOOLEAN         VirtualConverted;
  BOOLEAN         VirtualMapFatal;
  UINT32          NextRequestId;
  BOOLEAN         HasPendingReq;
  UINT32          PendingReqId;
  UINT32          PendingOp;
  UINT8           PendingTime[16];
  UINT64          PendingExpiryTick;
  EFI_EVENT       VirtualEvent;
} SK_DRIVER_STATE_SNAPSHOT;

STATIC
VOID
SaveDriverState (
  OUT SK_DRIVER_STATE_SNAPSHOT  *Out
  )
{
  Out->SnapshotBase      = mSnapshotBase;
  Out->MailboxBase       = mMailboxBase;
  Out->SessionEpoch      = mSessionEpoch;
  Out->ServiceEnabled    = mServiceEnabled;
  Out->VirtualConverted  = mVirtualConverted;
  Out->VirtualMapFatal   = mVirtualMapFatal;
  Out->NextRequestId     = mNextRequestId;
  Out->HasPendingReq     = mHasPendingReq;
  Out->PendingReqId      = mPendingReqId;
  Out->PendingOp         = mPendingOp;
  CopyMem (Out->PendingTime, mPendingTime, sizeof (mPendingTime));
  Out->PendingExpiryTick = mPendingExpiryTick;
  Out->VirtualEvent      = mVirtualEvent;
}

STATIC
VOID
RestoreDriverState (
  IN CONST SK_DRIVER_STATE_SNAPSHOT  *In
  )
{
  mSnapshotBase      = In->SnapshotBase;
  mMailboxBase       = In->MailboxBase;
  mSessionEpoch      = In->SessionEpoch;
  mServiceEnabled    = In->ServiceEnabled;
  mVirtualConverted  = In->VirtualConverted;
  mVirtualMapFatal   = In->VirtualMapFatal;
  mNextRequestId     = In->NextRequestId;
  mHasPendingReq     = In->HasPendingReq;
  mPendingReqId      = In->PendingReqId;
  mPendingOp         = In->PendingOp;
  CopyMem (mPendingTime, In->PendingTime, sizeof (mPendingTime));
  mPendingExpiryTick = In->PendingExpiryTick;
  mVirtualEvent      = In->VirtualEvent;
}

STATIC
VOID
ResetDriverState (
  VOID
  )
{
  mSnapshotBase      = NULL;
  mMailboxBase       = NULL;
  mSessionEpoch      = 0;
  mServiceEnabled    = FALSE;
  mVirtualConverted  = FALSE;
  mVirtualMapFatal   = FALSE;
  mNextRequestId     = 1U;
  mHasPendingReq     = FALSE;
  mPendingReqId      = 0;
  mPendingOp         = SIDEKERNEL_CLOCK_OP_NONE;
  ZeroMem (mPendingTime, sizeof (mPendingTime));
  mPendingExpiryTick = 0;
  mVirtualEvent      = NULL;
}

/* Explicit aligned volatile word/byte shared-memory accessors (R7-P1-01). */
STATIC
UINT32
SkVolReadU32 (
  IN CONST volatile UINT8  *Base,
  IN UINTN                 Offset
  )
{
  return *(CONST volatile UINT32 *)(CONST volatile VOID *)(Base + Offset);
}

STATIC
VOID
SkVolWriteU32 (
  IN volatile UINT8  *Base,
  IN UINTN           Offset,
  IN UINT32          Value
  )
{
  *(volatile UINT32 *)(volatile VOID *)(Base + Offset) = Value;
}

STATIC
VOID
SkVolReadBytes (
  IN  CONST volatile UINT8  *Base,
  OUT UINT8                 *Dst,
  IN  UINTN                 Len
  )
{
  UINTN  Idx;

  for (Idx = 0; Idx < Len; ++Idx) {
    Dst[Idx] = Base[Idx];
  }
}

STATIC
VOID
SkVolWriteBytes (
  IN volatile UINT8  *Base,
  IN UINTN           Offset,
  IN CONST UINT8     *Src,
  IN UINTN           Len
  )
{
  UINTN  Idx;

  for (Idx = 0; Idx < Len; ++Idx) {
    Base[Offset + Idx] = Src[Idx];
  }
}

STATIC
UINT16
LeReadU16 (
  IN CONST UINT8  *Buf,
  IN UINTN        Off
  )
{
  return (UINT16)((UINT16)Buf[Off] | ((UINT16)Buf[Off + 1] << 8));
}

STATIC
UINT32
LeReadU32 (
  IN CONST UINT8  *Buf,
  IN UINTN        Off
  )
{
  return (UINT32)Buf[Off]
         | ((UINT32)Buf[Off + 1] << 8)
         | ((UINT32)Buf[Off + 2] << 16)
         | ((UINT32)Buf[Off + 3] << 24);
}

STATIC
UINT64
LeReadU64 (
  IN CONST UINT8  *Buf,
  IN UINTN        Off
  )
{
  return (UINT64)LeReadU32 (Buf, Off)
         | ((UINT64)LeReadU32 (Buf, Off + 4) << 32);
}

STATIC
VOID
LeWriteU32 (
  OUT UINT8   *Buf,
  IN  UINTN   Off,
  IN  UINT32  Val
  )
{
  Buf[Off]     = (UINT8)(Val & 0xFFU);
  Buf[Off + 1] = (UINT8)((Val >> 8) & 0xFFU);
  Buf[Off + 2] = (UINT8)((Val >> 16) & 0xFFU);
  Buf[Off + 3] = (UINT8)((Val >> 24) & 0xFFU);
}

STATIC
VOID
LeWriteU64 (
  OUT UINT8   *Buf,
  IN  UINTN   Off,
  IN  UINT64  Val
  )
{
  LeWriteU32 (Buf, Off, (UINT32)(Val & 0xFFFFFFFFULL));
  LeWriteU32 (Buf, Off + 4, (UINT32)(Val >> 32));
}

STATIC
BOOLEAN
IsLeapYear (
  IN UINT16  Year
  )
{
  return (((Year % 4U) == 0U) && ((Year % 100U) != 0U)) || ((Year % 400U) == 0U);
}

STATIC
UINT8
DaysInMonth (
  IN UINT16  Year,
  IN UINT8   Month
  )
{
  STATIC CONST UINT8  Table[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };

  if ((Month < 1U) || (Month > 12U)) {
    return 0U;
  }
  if ((Month == 2U) && IsLeapYear (Year)) {
    return 29U;
  }
  return Table[Month - 1U];
}

STATIC
BOOLEAN
ValidateTimezoneAndDaylight (
  IN INT16  TimeZone,
  IN UINT8  Daylight
  )
{
  if ((TimeZone != EFI_UNSPECIFIED_TIMEZONE) &&
      ((TimeZone < -1440) || (TimeZone > 1440)))
  {
    return FALSE;
  }
  if ((Daylight & ~(EFI_TIME_ADJUST_DAYLIGHT | EFI_TIME_IN_DAYLIGHT)) != 0U) {
    return FALSE;
  }
  return TRUE;
}

STATIC
BOOLEAN
ValidateEfiTime (
  IN CONST EFI_TIME  *Time
  )
{
  if (Time == NULL) {
    return FALSE;
  }
  if ((Time->Year < 1900U) || (Time->Year > 9999U)) {
    return FALSE;
  }
  if ((Time->Month < 1U) || (Time->Month > 12U)) {
    return FALSE;
  }
  if ((Time->Day < 1U) || (Time->Day > DaysInMonth (Time->Year, Time->Month))) {
    return FALSE;
  }
  if ((Time->Hour > 23U) || (Time->Minute > 59U) || (Time->Second > 59U)) {
    return FALSE;
  }
  if (Time->Nanosecond > 999999999U) {
    return FALSE;
  }
  return ValidateTimezoneAndDaylight (Time->TimeZone, Time->Daylight);
}

STATIC
EFI_STATUS
CivilSecondsToEfiTime (
  IN  INT64     CivilSeconds,
  IN  UINT32    Nanosecond,
  IN  INT16     TimeZone,
  IN  UINT8     Daylight,
  OUT EFI_TIME  *OutTime
  )
{
  INT64   Days;
  INT64   SecOfDay;
  INT64   Z;
  INT64   Era;
  UINT64  Doe;
  UINT64  Yoe;
  INT64   Year;
  UINT64  Doy;
  UINT64  Mp;
  UINT64  Day;
  UINT64  Month;

  if ((Nanosecond > 999999999U) || !ValidateTimezoneAndDaylight (TimeZone, Daylight)) {
    return EFI_DEVICE_ERROR;
  }

  /* Reject out-of-domain civil seconds BEFORE narrowing to UINT16 (R7-P0-02). */
  if ((CivilSeconds < -2208988800LL) || (CivilSeconds > 253402300799LL)) {
    return EFI_DEVICE_ERROR;
  }

  Days     = CivilSeconds / 86400;
  SecOfDay = CivilSeconds % 86400;
  if (SecOfDay < 0) {
    SecOfDay += 86400;
    Days     -= 1;
  }

  /* Howard Hinnant civil-from-days algorithm (matches crates/clock/src/lib.rs). */
  Z     = Days + 719468;
  Era   = (Z >= 0 ? Z : Z - 146096) / 146097;
  Doe   = (UINT64)(Z - Era * 146097);
  Yoe   = (Doe - Doe / 1460U + Doe / 36524U - Doe / 146096U) / 365U;
  Year  = (INT64)Yoe + Era * 400;
  Doy   = Doe - (365U * Yoe + Yoe / 4U - Yoe / 100U);
  Mp    = (5U * Doy + 2U) / 153U;
  Day   = Doy - (153U * Mp + 2U) / 5U + 1U;
  Month = (Mp < 10U) ? (Mp + 3U) : (Mp - 9U);
  if (Month <= 2U) {
    Year += 1;
  }

  if ((Year < 1900) || (Year > 9999)) {
    return EFI_DEVICE_ERROR;
  }

  ZeroMem (OutTime, sizeof (*OutTime));
  OutTime->Year       = (UINT16)Year;
  OutTime->Month      = (UINT8)Month;
  OutTime->Day        = (UINT8)Day;
  OutTime->Hour       = (UINT8)(SecOfDay / 3600);
  OutTime->Minute     = (UINT8)((SecOfDay % 3600) / 60);
  OutTime->Second     = (UINT8)(SecOfDay % 60);
  OutTime->Nanosecond = Nanosecond;
  OutTime->TimeZone   = TimeZone;
  OutTime->Daylight   = Daylight;
  return ValidateEfiTime (OutTime) ? EFI_SUCCESS : EFI_DEVICE_ERROR;
}

typedef struct {
  UINT64 Epoch;
  UINT32 Sequence;
  UINT32 Flags;
  UINT64 MonotonicTickAnchor;
  UINT64 FrequencyHz;
  INT64  LocalCivilSeconds;
  UINT32 Nanoseconds;
  INT16  Timezone;
  UINT8  Daylight;
  UINT32 AcknowledgedRequestId;
  INT32  RequestResult;
} DECODED_SNAPSHOT;

STATIC
EFI_STATUS
ReadCoherentSnapshot (
  OUT DECODED_SNAPSHOT  *OutSnap
  )
{
  UINT32  Attempt;
  UINT32  Seq1;
  UINT32  Seq2;
  UINT8   Raw[SIDEKERNEL_CLOCK_SNAPSHOT_SIZE];

  if (!mServiceEnabled || mVirtualMapFatal || (mSnapshotBase == NULL)) {
    return EFI_DEVICE_ERROR;
  }

  for (Attempt = 0; Attempt < SIDEKERNEL_CLOCK_MAX_READ_RETRY; ++Attempt) {
    Seq1 = SkVolReadU32 (mSnapshotBase, 16U);
    MemoryFence ();
    if ((Seq1 & 1U) != 0U) {
      CpuPause ();
      continue;
    }

    SkVolReadBytes (mSnapshotBase, Raw, sizeof (Raw));
    MemoryFence ();
    Seq2 = SkVolReadU32 (mSnapshotBase, 16U);
    if (Seq1 != Seq2) {
      continue;
    }

    if ((Raw[0] != 'S') || (Raw[1] != 'K') || (Raw[2] != 'C') || (Raw[3] != 'K') ||
        (LeReadU16 (Raw, 4U) != SIDEKERNEL_CLOCK_ABI_VERSION) ||
        (LeReadU16 (Raw, 6U) != SIDEKERNEL_CLOCK_SNAPSHOT_SIZE))
    {
      return EFI_DEVICE_ERROR;
    }

    OutSnap->Epoch                 = LeReadU64 (Raw, 8U);
    OutSnap->Sequence              = Seq1;
    OutSnap->Flags                 = LeReadU32 (Raw, 20U);
    OutSnap->MonotonicTickAnchor   = LeReadU64 (Raw, 24U);
    OutSnap->FrequencyHz           = LeReadU64 (Raw, 32U);
    OutSnap->LocalCivilSeconds     = (INT64)LeReadU64 (Raw, 40U);
    OutSnap->Nanoseconds           = LeReadU32 (Raw, 48U);
    OutSnap->Timezone              = (INT16)LeReadU16 (Raw, 52U);
    OutSnap->Daylight              = Raw[54];
    OutSnap->AcknowledgedRequestId = LeReadU32 (Raw, 72U);
    OutSnap->RequestResult         = (INT32)LeReadU32 (Raw, 76U);

    if ((OutSnap->Epoch != mSessionEpoch) ||
        (OutSnap->FrequencyHz != SIDEKERNEL_CLOCK_DEFAULT_HZ) ||
        ((OutSnap->Flags & (SIDEKERNEL_CLOCK_FLAG_VALID | SIDEKERNEL_CLOCK_FLAG_PROGRESSING)) !=
         (SIDEKERNEL_CLOCK_FLAG_VALID | SIDEKERNEL_CLOCK_FLAG_PROGRESSING)) ||
        (OutSnap->Nanoseconds > 999999999U) ||
        !ValidateTimezoneAndDaylight (OutSnap->Timezone, OutSnap->Daylight))
    {
      return EFI_DEVICE_ERROR;
    }

    return EFI_SUCCESS;
  }

  return EFI_DEVICE_ERROR;
}

/**
  Executes one mailbox transaction (`OP_GET_TIME` or `OP_SET_TIME`) following the
  exact Rust/AML clear-body-publish ordering and unified timeout reconciliation:
  1. Clear `PublishedRequestId = 0`, fence.
  2. Write `Epoch`, `RequestId`, `Op`, `TimeInput[16]`, `ExpiryTick`, fence.
  3. Write `PublishedRequestId = ReqId`, fence.
  4. Poll for `AcknowledgedRequestId == ReqId`.
**/
STATIC
EFI_STATUS
ExecuteMailboxTransaction (
  IN  UINT32            Op,
  IN  CONST UINT8       TimeInput[16],
  OUT DECODED_SNAPSHOT  *OutSnap
  )
{
  EFI_STATUS        Status;
  DECODED_SNAPSHOT  Snap;
  UINT32            ReqId;
  UINT64            ExpiryTick;
  UINT8             Body[40];
  UINT32            Spin;
  UINT32            MaxSpins;

  if (!mServiceEnabled || mVirtualMapFatal || (mMailboxBase == NULL)) {
    return EFI_DEVICE_ERROR;
  }

  Status = ReadCoherentSnapshot (&Snap);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  if ((Op == SIDEKERNEL_CLOCK_OP_SET_TIME) &&
      ((Snap.Flags & SIDEKERNEL_CLOCK_FLAG_SET_SUPPORTED) == 0U))
  {
    return EFI_UNSUPPORTED;
  }

  /* Unified pending-request reconciliation (R7-P1-02 / R8-P0-01). */
  if (mHasPendingReq) {
    if (Snap.AcknowledgedRequestId == mPendingReqId) {
      /* Previous request finished late! */
      mHasPendingReq = FALSE;
      if (mPendingReqId == 0xFFFFFFFFU) {
        mNextRequestId = 0U; /* Terminal exhaustion on EVERY completion path! */
      } else {
        mNextRequestId = mPendingReqId + 1U;
      }
      if ((mPendingOp == SIDEKERNEL_CLOCK_OP_SET_TIME) &&
          (Op == SIDEKERNEL_CLOCK_OP_SET_TIME) &&
          (CompareMem (mPendingTime, TimeInput, 16U) == 0))
      {
        /* Same SET already committed late: NEVER resubmit under a new ID! */
        *OutSnap = Snap;
        return (Snap.RequestResult == 0) ? EFI_SUCCESS : EFI_DEVICE_ERROR;
      }
      /* For a late GET or a different subsequent op, fall through to issue a brand-new RequestId
         (which will fail cleanly if mNextRequestId == 0U exhausted!). */
    } else if (Snap.AcknowledgedRequestId > mPendingReqId) {
      return EFI_DEVICE_ERROR;
    } else {
      /* Still unacknowledged: reject changed-content duplicate; reuse exact ID & original expiry! */
      if ((Op != mPendingOp) || (CompareMem (mPendingTime, TimeInput, 16U) != 0)) {
        return EFI_DEVICE_ERROR;
      }
    }
  }

  if (mHasPendingReq) {
    ReqId      = mPendingReqId;
    ExpiryTick = mPendingExpiryTick;
  } else {
    UINT32  MinAfterAck;
    /* R8-P0-01: Reject exhausted sentinel OR terminal preexisting ACK; never reuse an already-ACKed ID! */
    if ((mNextRequestId == 0U) || (Snap.AcknowledgedRequestId == 0xFFFFFFFFU)) {
      mNextRequestId = 0U;
      return EFI_DEVICE_ERROR;
    }
    MinAfterAck = Snap.AcknowledgedRequestId + 1U;
    ReqId       = (mNextRequestId >= MinAfterAck) ? mNextRequestId : MinAfterAck;
    if (Snap.MonotonicTickAnchor > (UINT64)(~0ULL) - SIDEKERNEL_CLOCK_TIMEOUT_TICKS) {
      return EFI_DEVICE_ERROR;
    }
    ExpiryTick         = Snap.MonotonicTickAnchor + SIDEKERNEL_CLOCK_TIMEOUT_TICKS;
    mHasPendingReq     = TRUE;
    mPendingReqId      = ReqId;
    mPendingOp         = Op;
    mPendingExpiryTick = ExpiryTick;
    CopyMem (mPendingTime, TimeInput, 16U);
  }

  /* Clear-body-publish sequence matching Rust & AML (R7-P1-01). */
  SkVolWriteU32 (mMailboxBase, 40U, 0U);
  MemoryFence ();

  ZeroMem (Body, sizeof (Body));
  LeWriteU64 (Body, 0U, mSessionEpoch);
  LeWriteU32 (Body, 8U, ReqId);
  LeWriteU32 (Body, 12U, Op);
  CopyMem (&Body[16], TimeInput, 16U);
  LeWriteU64 (Body, 32U, ExpiryTick);
  SkVolWriteBytes (mMailboxBase, 0U, Body, sizeof (Body));
  MemoryFence ();

  SkVolWriteU32 (mMailboxBase, 40U, ReqId);
  MemoryFence ();

#ifdef SIDEKERNEL_HOST_TEST
  MaxSpins = HostPollMaxSpins ();
#else
  MaxSpins = SK_DEFAULT_MAX_SPINS;
#endif

  for (Spin = 0; Spin < MaxSpins; ++Spin) {
    CpuPause ();
    Status = ReadCoherentSnapshot (&Snap);
    if (EFI_ERROR (Status)) {
      return EFI_DEVICE_ERROR;
    }
    if (Snap.AcknowledgedRequestId == ReqId) {
      mHasPendingReq = FALSE;
      if (ReqId == 0xFFFFFFFFU) {
        mNextRequestId = 0U; /* Sentinel: subsequent request fails cleanly with exhaustion. */
      } else {
        mNextRequestId = ReqId + 1U;
      }
      *OutSnap = Snap;
      return (Snap.RequestResult == 0) ? EFI_SUCCESS : EFI_DEVICE_ERROR;
    }
  }

  return EFI_TIMEOUT;
}

STATIC
EFI_STATUS
EFIAPI
PrivateGetTime (
  OUT EFI_TIME               *Time,
  OUT EFI_TIME_CAPABILITIES  *Capabilities OPTIONAL
  )
{
  EFI_STATUS        Status;
  DECODED_SNAPSHOT  Snap;
  UINT8             ZeroInput[16];

  if (Time == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  /* Fresh OP_GET_TIME transaction proves host publisher is alive (R7-P0-02). */
  ZeroMem (ZeroInput, sizeof (ZeroInput));
  Status = ExecuteMailboxTransaction (SIDEKERNEL_CLOCK_OP_GET_TIME, ZeroInput, &Snap);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = CivilSecondsToEfiTime (
             Snap.LocalCivilSeconds,
             Snap.Nanoseconds,
             Snap.Timezone,
             Snap.Daylight,
             Time
             );
  if (EFI_ERROR (Status)) {
    return Status;
  }

  if (Capabilities != NULL) {
    Capabilities->Resolution = 1U;
    Capabilities->Accuracy   = 50000000U;
    Capabilities->SetsToZero = FALSE;
  }

  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
PrivateSetTime (
  IN EFI_TIME  *Time
  )
{
  DECODED_SNAPSHOT  Snap;
  UINT8             Canonical[16];

  if (!ValidateEfiTime (Time)) {
    return EFI_INVALID_PARAMETER;
  }

  /* Canonical internal 16-byte EFI_TIME encoding (Pad1/Pad2 always zero-normalized). */
  ZeroMem (Canonical, sizeof (Canonical));
  Canonical[0] = (UINT8)(Time->Year & 0xFFU);
  Canonical[1] = (UINT8)((Time->Year >> 8) & 0xFFU);
  Canonical[2] = Time->Month;
  Canonical[3] = Time->Day;
  Canonical[4] = Time->Hour;
  Canonical[5] = Time->Minute;
  Canonical[6] = Time->Second;
  Canonical[7] = 0U;
  LeWriteU32 (Canonical, 8U, Time->Nanosecond);
  Canonical[12] = (UINT8)((UINT16)Time->TimeZone & 0xFFU);
  Canonical[13] = (UINT8)(((UINT16)Time->TimeZone >> 8) & 0xFFU);
  Canonical[14] = Time->Daylight;
  Canonical[15] = 0U;

  return ExecuteMailboxTransaction (SIDEKERNEL_CLOCK_OP_SET_TIME, Canonical, &Snap);
}

STATIC
EFI_STATUS
EFIAPI
PrivateGetWakeupTime (
  OUT BOOLEAN   *Enabled,
  OUT BOOLEAN   *Pending,
  OUT EFI_TIME  *Time
  )
{
  (VOID)Enabled;
  (VOID)Pending;
  (VOID)Time;
  return EFI_UNSUPPORTED;
}

STATIC
EFI_STATUS
EFIAPI
PrivateSetWakeupTime (
  IN BOOLEAN   Enable,
  IN EFI_TIME  *Time OPTIONAL
  )
{
  (VOID)Enable;
  (VOID)Time;
  return EFI_UNSUPPORTED;
}

STATIC
VOID
EFIAPI
PrivateVirtualAddressChangeNotify (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  VOID        *TmpSnap;
  VOID        *TmpMbox;
  EFI_STATUS  StSnap;
  EFI_STATUS  StMbox;
  UINTN       SnapAddr;
  UINTN       MboxAddr;

  (VOID)Event;
  (VOID)Context;

  /* One-shot guard & terminal failure check (R7-P1-03). */
  if (!mServiceEnabled || mVirtualMapFatal || mVirtualConverted) {
    mVirtualMapFatal = TRUE;
    mServiceEnabled  = FALSE;
    mSnapshotBase    = NULL;
    mMailboxBase     = NULL;
    return;
  }

  TmpSnap = (VOID *)(UINTN)mSnapshotBase;
  TmpMbox = (VOID *)(UINTN)mMailboxBase;

#ifdef SIDEKERNEL_HOST_TEST
  StSnap = HostConvertPointer (0x0, &TmpSnap);
  StMbox = HostConvertPointer (0x0, &TmpMbox);
#else
  StSnap = EfiConvertPointer (0x0, &TmpSnap);
  StMbox = EfiConvertPointer (0x0, &TmpMbox);
#endif

  SnapAddr = (UINTN)TmpSnap;
  MboxAddr = (UINTN)TmpMbox;

  if (EFI_ERROR (StSnap) || EFI_ERROR (StMbox) ||
      (SnapAddr == 0U) || (MboxAddr == 0U) ||
      (SnapAddr == MboxAddr) ||
      ((SnapAddr & SK_CLOCK_PAGE_MASK) != 0U) ||
      ((MboxAddr & SK_CLOCK_PAGE_MASK) != 0U))
  {
    /* Fail closed permanently on any partial, null, aliased, or misaligned conversion. */
    mVirtualMapFatal = TRUE;
    mServiceEnabled  = FALSE;
    mSnapshotBase    = NULL;
    mMailboxBase     = NULL;
    return;
  }

  mSnapshotBase     = (volatile UINT8 *)TmpSnap;
  mMailboxBase      = (volatile UINT8 *)TmpMbox;
  mVirtualConverted = TRUE;
}

STATIC
BOOLEAN
ValidateSkclPayload (
  IN CONST SIDEKERNEL_CLOCK_HOB_PAYLOAD  *Payload
  )
{
  UINT64  Addrs[4];
  UINTN   I;
  UINTN   J;

  if (Payload == NULL) {
    return FALSE;
  }
  if ((Payload->Magic[0] != SIDEKERNEL_CLOCK_HOB_MAGIC_0) ||
      (Payload->Magic[1] != SIDEKERNEL_CLOCK_HOB_MAGIC_1) ||
      (Payload->Magic[2] != SIDEKERNEL_CLOCK_HOB_MAGIC_2) ||
      (Payload->Magic[3] != SIDEKERNEL_CLOCK_HOB_MAGIC_3) ||
      (Payload->Version != SIDEKERNEL_CLOCK_HOB_VERSION) ||
      (Payload->PayloadLength != SIDEKERNEL_CLOCK_HOB_PAYLOAD_SIZE) ||
      (Payload->Epoch == 0ULL))
  {
    return FALSE;
  }

  /* Match Rust decoder: require all 4 SKCL pages non-zero, 4 KiB aligned, and mutually distinct (R7-P1-03). */
  Addrs[0] = Payload->AcpiSnapshotPhys;
  Addrs[1] = Payload->AcpiMailboxPhys;
  Addrs[2] = Payload->UefiSnapshotPhys;
  Addrs[3] = Payload->UefiMailboxPhys;

  for (I = 0; I < 4U; ++I) {
    if ((Addrs[I] == 0ULL) || ((Addrs[I] & SK_CLOCK_PAGE_MASK) != 0ULL)) {
      return FALSE;
    }
    for (J = I + 1U; J < 4U; ++J) {
      if (Addrs[I] == Addrs[J]) {
        return FALSE;
      }
    }
  }
  return TRUE;
}

EFI_STATUS
EFIAPI
PrivateTimeRuntimeDxeInitialize (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  CONST SIDEKERNEL_CLOCK_HOB_PAYLOAD  *Payload;
  SK_DRIVER_STATE_SNAPSHOT            PrevState;
  EFI_EVENT                           NewVirtualEvent;
  EFI_HANDLE                          RtcHandle;
  EFI_STATUS                          Status;
  EFI_GET_TIME                        SavedGetTime;
  EFI_SET_TIME                        SavedSetTime;
  EFI_GET_WAKEUP_TIME                 SavedGetWakeup;
  EFI_SET_WAKEUP_TIME                 SavedSetWakeup;
  UINT32                              SavedCrc32;
  UINT32                              NewCrc32;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  /* R9-P2-13: Validate replacement SKCL HOB AND stage replacement event/tables transactionally
     BEFORE committing or closing the prior virtual-map event so ANY failure (invalid HOB,
     CreateEventEx, CalculateCrc32, or InstallProtocol) leaves any previously installed working
     driver instance 100% intact! */
#ifdef SIDEKERNEL_HOST_TEST
  {
    int  Duplicate = 0;
    Payload = HostLookupSingleSkclHob (&Duplicate);
    if (Duplicate) {
      return EFI_INVALID_PARAMETER;
    }
    if (Payload == NULL) {
      return EFI_NOT_FOUND;
    }
  }
#else
  {
    EFI_HOB_GUID_TYPE  *GuidHob;
    EFI_HOB_GUID_TYPE  *SecondHob;

    GuidHob = GetFirstGuidHob (&gSideKernelClockHobGuid);
    if ((GuidHob == NULL) || (GET_GUID_HOB_DATA_SIZE (GuidHob) != SIDEKERNEL_CLOCK_HOB_PAYLOAD_SIZE)) {
      return EFI_NOT_FOUND;
    }
    SecondHob = GetNextGuidHob (&gSideKernelClockHobGuid, GET_NEXT_HOB (GuidHob));
    if (SecondHob != NULL) {
      return EFI_INVALID_PARAMETER;
    }
    Payload = (CONST SIDEKERNEL_CLOCK_HOB_PAYLOAD *)GET_GUID_HOB_DATA (GuidHob);
  }
#endif

  if (!ValidateSkclPayload (Payload)) {
    return EFI_INVALID_PARAMETER;
  }

  SaveDriverState (&PrevState);
  NewVirtualEvent = NULL;

#ifdef SIDEKERNEL_HOST_TEST
  Status = gMockBS->CreateEventEx (
                      EVT_NOTIFY_SIGNAL,
                      TPL_NOTIFY,
                      PrivateVirtualAddressChangeNotify,
                      NULL,
                      &gEfiEventVirtualAddressChangeGuid,
                      &NewVirtualEvent
                      );
#else
  Status = gBS->CreateEventEx (
                  EVT_NOTIFY_SIGNAL,
                  TPL_NOTIFY,
                  PrivateVirtualAddressChangeNotify,
                  NULL,
                  &gEfiEventVirtualAddressChangeGuid,
                  &NewVirtualEvent
                  );
#endif
  if (EFI_ERROR (Status)) {
    /* Prior driver state and PrevState.VirtualEvent were never modified! */
    return Status;
  }

  /* Stage replacement driver state; on any subsequent error, RestoreDriverState(&PrevState)
     and close ONLY NewVirtualEvent! */
  ResetDriverState ();
  mSessionEpoch   = Payload->Epoch;
  mSnapshotBase   = (volatile UINT8 *)(UINTN)Payload->UefiSnapshotPhys;
  mMailboxBase    = (volatile UINT8 *)(UINTN)Payload->UefiMailboxPhys;
  mServiceEnabled = TRUE;
  mVirtualEvent   = NewVirtualEvent;

  /* Transactional installation with checked CRC32 & full rollback (R7-P0-05 / R8-P1-01 / R9-P2-13). */
#ifdef SIDEKERNEL_HOST_TEST
  SavedGetTime          = gMockRT->GetTime;
  SavedSetTime          = gMockRT->SetTime;
  SavedGetWakeup        = gMockRT->GetWakeupTime;
  SavedSetWakeup        = gMockRT->SetWakeupTime;
  SavedCrc32            = gMockRT->Hdr.CRC32;
  gMockRT->GetTime       = PrivateGetTime;
  gMockRT->SetTime       = PrivateSetTime;
  gMockRT->GetWakeupTime = PrivateGetWakeupTime;
  gMockRT->SetWakeupTime = PrivateSetWakeupTime;
  gMockRT->Hdr.CRC32     = 0U;
  NewCrc32               = 0U;
  Status                 = gMockBS->CalculateCrc32 (gMockRT, gMockRT->Hdr.HeaderSize, &NewCrc32);
  if (!EFI_ERROR (Status)) {
    gMockRT->Hdr.CRC32 = NewCrc32;
    RtcHandle          = NULL;
    Status             = gMockBS->InstallProtocol (&RtcHandle, &gEfiRealTimeClockArchProtocolGuid, NULL);
  }
  if (EFI_ERROR (Status)) {
    gMockRT->GetTime       = SavedGetTime;
    gMockRT->SetTime       = SavedSetTime;
    gMockRT->GetWakeupTime = SavedGetWakeup;
    gMockRT->SetWakeupTime = SavedSetWakeup;
    gMockRT->Hdr.CRC32     = SavedCrc32;
    if (NewVirtualEvent != NULL) {
      (VOID)gMockBS->CloseEvent (NewVirtualEvent);
    }
    RestoreDriverState (&PrevState);
    return Status;
  }
  /* Commit point reached: safely close superseded prior virtual-map event if one existed. */
  if (PrevState.VirtualEvent != NULL) {
    (VOID)gMockBS->CloseEvent (PrevState.VirtualEvent);
  }
#else
  SavedGetTime       = gRT->GetTime;
  SavedSetTime       = gRT->SetTime;
  SavedGetWakeup     = gRT->GetWakeupTime;
  SavedSetWakeup     = gRT->SetWakeupTime;
  SavedCrc32         = gRT->Hdr.CRC32;
  gRT->GetTime       = PrivateGetTime;
  gRT->SetTime       = PrivateSetTime;
  gRT->GetWakeupTime = PrivateGetWakeupTime;
  gRT->SetWakeupTime = PrivateSetWakeupTime;
  gRT->Hdr.CRC32     = 0U;
  NewCrc32           = 0U;
  Status             = gBS->CalculateCrc32 (gRT, gRT->Hdr.HeaderSize, &NewCrc32);
  if (!EFI_ERROR (Status)) {
    gRT->Hdr.CRC32 = NewCrc32;
    RtcHandle      = NULL;
    Status         = gBS->InstallMultipleProtocolInterfaces (
                            &RtcHandle,
                            &gEfiRealTimeClockArchProtocolGuid,
                            NULL,
                            NULL
                            );
  }
  if (EFI_ERROR (Status)) {
    gRT->GetTime       = SavedGetTime;
    gRT->SetTime       = SavedSetTime;
    gRT->GetWakeupTime = SavedGetWakeup;
    gRT->SetWakeupTime = SavedSetWakeup;
    gRT->Hdr.CRC32     = SavedCrc32;
    if (NewVirtualEvent != NULL) {
      (VOID)gBS->CloseEvent (NewVirtualEvent);
    }
    RestoreDriverState (&PrevState);
    return Status;
  }
  if (PrevState.VirtualEvent != NULL) {
    (VOID)gBS->CloseEvent (PrevState.VirtualEvent);
  }
#endif

  return EFI_SUCCESS;
}
