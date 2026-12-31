/** @file
  Host-compiled ASan/UBSan test harness for the ACTUAL `PrivateTimeRuntimeDxe.c`
  driver (`R7-P0-01`, `R7-P0-02`, `R7-P0-05`, `R8-P0-01`, `R8-P1-01..03`, `R8-P2-04`).

  Modes:
  - Default (no args): runs self-contained DXE init + CRC rollback, SKCL validation,
    real virtual-page GetTime + terminal duplicate conversion, same-epoch preexisting ACK,
    and terminal `UINT32_MAX` exhaustion tests.
  - `--rpc-stdio`: interactive hex line bridge allowing Rust `crates/clock` tests to drive
    the real C `PrivateGetTime` / `PrivateSetTime` against the live Rust `ClockAuthority`.
**/

#define SIDEKERNEL_HOST_TEST 1
#include <assert.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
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

#define EFI_SUCCESS            0ULL
#define EFI_INVALID_PARAMETER  (0x8000000000000000ULL | 2ULL)
#define EFI_UNSUPPORTED        (0x8000000000000000ULL | 3ULL)
#define EFI_DEVICE_ERROR       (0x8000000000000000ULL | 7ULL)
#define EFI_NOT_FOUND          (0x8000000000000000ULL | 14ULL)
#define EFI_TIMEOUT            (0x8000000000000000ULL | 18ULL)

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

typedef EFI_STATUS (*EFI_GET_TIME) (EFI_TIME *Time, EFI_TIME_CAPABILITIES *Capabilities);
typedef EFI_STATUS (*EFI_SET_TIME) (EFI_TIME *Time);
typedef EFI_STATUS (*EFI_GET_WAKEUP_TIME) (BOOLEAN *Enabled, BOOLEAN *Pending, EFI_TIME *Time);
typedef EFI_STATUS (*EFI_SET_WAKEUP_TIME) (BOOLEAN Enable, EFI_TIME *Time);
typedef VOID (*EFI_EVENT_NOTIFY) (EFI_EVENT Event, VOID *Context);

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
  EFI_STATUS (*CreateEventEx) (UINT32 Type, UINTN NotifyTpl, EFI_EVENT_NOTIFY NotifyFn, const VOID *NotifyCtx, const EFI_GUID *EventGroup, EFI_EVENT *Event);
  EFI_STATUS (*CloseEvent) (EFI_EVENT Event);
  EFI_STATUS (*CalculateCrc32) (VOID *Data, UINTN DataSize, UINT32 *Crc32);
  EFI_STATUS (*InstallProtocol) (EFI_HANDLE *Handle, const EFI_GUID *Protocol, VOID *Interface);
} MOCK_BOOT_SERVICES;

extern EFI_STATUS PrivateTimeRuntimeDxeInitialize (EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);

EFI_GUID gSideKernelClockHobGuid          = { 0x50434B53U, 0x5281U, 0x4F4CU, { 0x91, 0xC8, 0xD5, 0xD5, 0x4F, 0x8B, 0x3B, 0x21 } };
EFI_GUID gEfiEventVirtualAddressChangeGuid = { 0x13FA7698U, 0xC831U, 0x49C7U, { 0x87, 0xEA, 0x8F, 0x43, 0xFC, 0xC2, 0x51, 0x96 } };
EFI_GUID gEfiRealTimeClockArchProtocolGuid = { 0x27CFAC87U, 0x46CDU, 0x11D2U, { 0x9AU, 0x38U, 0x00U, 0x90U, 0x27U, 0x3FU, 0xC1U, 0x4DU } };

static _Alignas(4096) UINT8 gAcpiSnap[4096];
static _Alignas(4096) UINT8 gAcpiMbox[4096];
static _Alignas(4096) UINT8 gUefiSnap[4096];
static _Alignas(4096) UINT8 gUefiMbox[4096];
static _Alignas(4096) UINT8 gVirtSnap[4096];
static _Alignas(4096) UINT8 gVirtMbox[4096];

static SIDEKERNEL_CLOCK_HOB_PAYLOAD  gSkclHob;
static int                           gHasSkcl           = 0;
static int                           gDupSkcl           = 0;
static EFI_STATUS                    gCreateEventRc     = EFI_SUCCESS;
static EFI_STATUS                    gCalcCrcRc         = EFI_SUCCESS;
static EFI_STATUS                    gInstallProtoRc    = EFI_SUCCESS;
static int                           gEventsOpen        = 0;
static uintptr_t                     gNextEventHandle   = 0x1234U;
typedef struct {
  EFI_EVENT         Handle;
  EFI_EVENT_NOTIFY  NotifyFn;
} MOCK_EVENT_SLOT;
#define MAX_MOCK_EVENTS 8
static MOCK_EVENT_SLOT               gOpenEvents[MAX_MOCK_EVENTS];
static EFI_EVENT_NOTIFY              gSavedNotifyFn     = NULL;
static EFI_EVENT                     gActiveEventHandle = NULL;
static int                           gConvertMode       = 0; /* 0=valid, 1=fail, 2=null, 3=alias, 4=misaligned */
static int                           gRpcMode           = 0;
static int                           gRpcDidSync        = 0;
static int                           gAutoAckVirt       = 0;
static UINT32                        gMaxPollSpins      = 4U;

static EFI_STATUS SentinelGetTime (EFI_TIME *T, EFI_TIME_CAPABILITIES *C) { (void)T; (void)C; return EFI_UNSUPPORTED; }
static EFI_STATUS SentinelSetTime (EFI_TIME *T) { (void)T; return EFI_UNSUPPORTED; }
static EFI_STATUS SentinelGetWake (BOOLEAN *E, BOOLEAN *P, EFI_TIME *T) { (void)E; (void)P; (void)T; return EFI_UNSUPPORTED; }
static EFI_STATUS SentinelSetWake (BOOLEAN E, EFI_TIME *T) { (void)E; (void)T; return EFI_UNSUPPORTED; }

static void
RefreshActiveMockEvent (
  void
  )
{
  int  I;
  gSavedNotifyFn     = NULL;
  gActiveEventHandle = NULL;
  for (I = MAX_MOCK_EVENTS - 1; I >= 0; --I) {
    if (gOpenEvents[I].Handle != NULL) {
      gActiveEventHandle = gOpenEvents[I].Handle;
      gSavedNotifyFn     = gOpenEvents[I].NotifyFn;
      return;
    }
  }
}

static EFI_STATUS
MockCreateEventEx (
  UINT32            Type,
  UINTN             NotifyTpl,
  EFI_EVENT_NOTIFY  NotifyFn,
  const VOID        *NotifyCtx,
  const EFI_GUID    *EventGroup,
  EFI_EVENT         *Event
  )
{
  int        I;
  EFI_EVENT  Handle;
  (void)Type;
  (void)NotifyTpl;
  (void)NotifyCtx;
  (void)EventGroup;
  if (gCreateEventRc != EFI_SUCCESS) {
    return gCreateEventRc;
  }
  Handle = (EFI_EVENT)gNextEventHandle++;
  for (I = 0; I < MAX_MOCK_EVENTS; ++I) {
    if (gOpenEvents[I].Handle == NULL) {
      gOpenEvents[I].Handle   = Handle;
      gOpenEvents[I].NotifyFn = NotifyFn;
      ++gEventsOpen;
      RefreshActiveMockEvent ();
      *Event = Handle;
      return EFI_SUCCESS;
    }
  }
  assert (0 && "mock event table exhausted");
  return EFI_DEVICE_ERROR;
}

static EFI_STATUS
MockCloseEvent (
  EFI_EVENT  Event
  )
{
  int  I;
  assert (Event != NULL);
  assert (gEventsOpen > 0);
  for (I = 0; I < MAX_MOCK_EVENTS; ++I) {
    if (gOpenEvents[I].Handle == Event) {
      gOpenEvents[I].Handle   = NULL;
      gOpenEvents[I].NotifyFn = NULL;
      --gEventsOpen;
      RefreshActiveMockEvent ();
      return EFI_SUCCESS;
    }
  }
  assert (0 && "attempted to close unknown or already-closed mock event handle");
  return EFI_INVALID_PARAMETER;
}

static EFI_STATUS
MockCalculateCrc32 (
  VOID    *Data,
  UINTN   DataSize,
  UINT32  *Crc32
  )
{
  const UINT8  *B = (const UINT8 *)Data;
  UINT32       Acc = 0x811C9DC5U;
  UINTN        I;

  if (gCalcCrcRc != EFI_SUCCESS) {
    return gCalcCrcRc;
  }
  for (I = 0; I < DataSize; ++I) {
    Acc ^= B[I];
    Acc *= 16777619U;
  }
  *Crc32 = Acc;
  return EFI_SUCCESS;
}

static EFI_STATUS
MockInstallProtocol (
  EFI_HANDLE      *Handle,
  const EFI_GUID  *Protocol,
  VOID            *Interface
  )
{
  (void)Handle;
  (void)Protocol;
  (void)Interface;
  return gInstallProtoRc;
}

static MOCK_BOOT_SERVICES    gBsImpl = { MockCreateEventEx, MockCloseEvent, MockCalculateCrc32, MockInstallProtocol };
static MOCK_RUNTIME_SERVICES gRtImpl = {
  { sizeof (MOCK_RUNTIME_SERVICES), 0xCAFEBABEU },
  SentinelGetTime, SentinelSetTime, SentinelGetWake, SentinelSetWake
};
MOCK_BOOT_SERVICES           *gMockBS = &gBsImpl;
MOCK_RUNTIME_SERVICES        *gMockRT = &gRtImpl;

const SIDEKERNEL_CLOCK_HOB_PAYLOAD *
HostLookupSingleSkclHob (
  int  *OutDuplicate
  )
{
  *OutDuplicate = gDupSkcl;
  return gHasSkcl ? &gSkclHob : NULL;
}

EFI_STATUS
HostConvertPointer (
  UINTN  DebugDisposition,
  VOID   **Address
  )
{
  (void)DebugDisposition;
  if (gConvertMode == 1) {
    return EFI_NOT_FOUND;
  }
  if (gConvertMode == 2) {
    *Address = NULL;
    return EFI_SUCCESS;
  }
  if (gConvertMode == 3) {
    *Address = (VOID *)gVirtSnap;
    return EFI_SUCCESS;
  }
  if (gConvertMode == 4) {
    *Address = (VOID *)(gVirtSnap + 16);
    return EFI_SUCCESS;
  }
  if (*Address == (VOID *)gUefiSnap) {
    *Address = (VOID *)gVirtSnap;
    return EFI_SUCCESS;
  }
  if (*Address == (VOID *)gUefiMbox) {
    *Address = (VOID *)gVirtMbox;
    return EFI_SUCCESS;
  }
  return EFI_NOT_FOUND;
}

UINT32
HostPollMaxSpins (
  VOID
  )
{
  return gMaxPollSpins;
}

static void
PrintHex (
  const UINT8  *Buf,
  size_t       Len
  )
{
  size_t  I;
  for (I = 0; I < Len; ++I) {
    printf ("%02x", Buf[I]);
  }
}

static int
ParseHex (
  const char  *Hex,
  UINT8       *Out,
  size_t      Len
  )
{
  size_t  I;
  for (I = 0; I < Len; ++I) {
    unsigned int  V;
    if (sscanf (Hex + I * 2, "%02x", &V) != 1) {
      return 0;
    }
    Out[I] = (UINT8)V;
  }
  return 1;
}

static void
WriteSnapshot (
  UINT8   *Buf,
  UINT64  Epoch,
  UINT32  Seq,
  UINT32  Flags,
  UINT64  AnchorTick,
  INT64   CivilSecs,
  UINT32  AckId,
  INT32   ReqRes
  )
{
  SIDEKERNEL_CLOCK_SNAPSHOT  S;
  memset (&S, 0, sizeof (S));
  S.Magic[0]              = 'S';
  S.Magic[1]              = 'K';
  S.Magic[2]              = 'C';
  S.Magic[3]              = 'K';
  S.Version               = SIDEKERNEL_CLOCK_ABI_VERSION;
  S.HeaderSize            = SIDEKERNEL_CLOCK_SNAPSHOT_SIZE;
  S.Epoch                 = Epoch;
  S.Sequence              = Seq;
  S.Flags                 = Flags;
  S.MonotonicTickAnchor   = AnchorTick;
  S.FrequencyHz           = SIDEKERNEL_CLOCK_DEFAULT_HZ;
  S.LocalCivilSeconds     = CivilSecs;
  S.Nanoseconds           = 500000000U;
  S.Timezone              = 0;
  S.Daylight              = 0;
  S.AcknowledgedRequestId = AckId;
  S.RequestResult         = ReqRes;
  memcpy (Buf, &S, sizeof (S));
}

VOID
HostOnMailboxPublished (
  VOID
  )
{
  if (gAutoAckVirt) {
    /* Acknowledge request written into gVirtMbox directly onto gVirtSnap (proving virtual-only access!). */
    SIDEKERNEL_CLOCK_MAILBOX  M;
    memcpy (&M, gVirtMbox, sizeof (M));
    if (M.PublishedRequestId != 0U && M.PublishedRequestId == M.RequestId) {
      WriteSnapshot (
        gVirtSnap,
        M.Epoch,
        4U,
        SIDEKERNEL_CLOCK_FLAG_VALID | SIDEKERNEL_CLOCK_FLAG_PROGRESSING | SIDEKERNEL_CLOCK_FLAG_SET_SUPPORTED,
        2000000ULL,
        1800000000LL, /* 2027-01-15T08:00:00Z */
        M.RequestId,
        0
        );
    }
    return;
  }
  if (!gRpcMode || gRpcDidSync) {
    return;
  }
  gRpcDidSync = 1;
  printf ("MBOX ");
  PrintHex (gUefiMbox, SIDEKERNEL_CLOCK_MAILBOX_SIZE);
  printf ("\n");
  fflush (stdout);

  {
    char  Line[512];
    if (fgets (Line, sizeof (Line), stdin) != NULL) {
      if (strncmp (Line, "SNAP ", 5) == 0) {
        if (!ParseHex (Line + 5, gUefiSnap, SIDEKERNEL_CLOCK_SNAPSHOT_SIZE)) {
          abort ();
        }
      }
    }
  }
}

static void
InitValidSkcl (
  UINT64  Epoch
  )
{
  memset (&gSkclHob, 0, sizeof (gSkclHob));
  gSkclHob.Magic[0]         = 'S';
  gSkclHob.Magic[1]         = 'K';
  gSkclHob.Magic[2]         = 'C';
  gSkclHob.Magic[3]         = 'L';
  gSkclHob.Version          = SIDEKERNEL_CLOCK_HOB_VERSION;
  gSkclHob.PayloadLength    = SIDEKERNEL_CLOCK_HOB_PAYLOAD_SIZE;
  gSkclHob.Epoch            = Epoch;
  gSkclHob.AcpiSnapshotPhys = (UINT64)(uintptr_t)gAcpiSnap;
  gSkclHob.AcpiMailboxPhys  = (UINT64)(uintptr_t)gAcpiMbox;
  gSkclHob.UefiSnapshotPhys = (UINT64)(uintptr_t)gUefiSnap;
  gSkclHob.UefiMailboxPhys  = (UINT64)(uintptr_t)gUefiMbox;
  gHasSkcl                  = 1;
  gDupSkcl                  = 0;
}

static void
ResetRtSentinels (
  void
  )
{
  gRtImpl.Hdr.HeaderSize = sizeof (MOCK_RUNTIME_SERVICES);
  gRtImpl.Hdr.CRC32      = 0xCAFEBABEU;
  gRtImpl.GetTime        = SentinelGetTime;
  gRtImpl.SetTime        = SentinelSetTime;
  gRtImpl.GetWakeupTime  = SentinelGetWake;
  gRtImpl.SetWakeupTime  = SentinelSetWake;
  gCreateEventRc         = EFI_SUCCESS;
  gCalcCrcRc             = EFI_SUCCESS;
  gInstallProtoRc        = EFI_SUCCESS;
  gAutoAckVirt           = 0;
}

static void
RunSelfTests (
  void
  )
{
  EFI_STATUS  St;
  EFI_TIME    T;

  /* 1. Missing / duplicate / aliased SKCL HOBs rejected. */
  ResetRtSentinels ();
  gHasSkcl = 0;
  assert (PrivateTimeRuntimeDxeInitialize (NULL, NULL) == EFI_NOT_FOUND);
  assert (gRtImpl.GetTime == SentinelGetTime);

  ResetRtSentinels ();
  InitValidSkcl (1ULL);
  gDupSkcl = 1;
  assert (PrivateTimeRuntimeDxeInitialize (NULL, NULL) == EFI_INVALID_PARAMETER);

  ResetRtSentinels ();
  InitValidSkcl (1ULL);
  gSkclHob.AcpiSnapshotPhys = gSkclHob.UefiSnapshotPhys;
  assert (PrivateTimeRuntimeDxeInitialize (NULL, NULL) == EFI_INVALID_PARAMETER);

  /* 2. CreateEventEx failure -> clean state, gRT untouched. */
  ResetRtSentinels ();
  InitValidSkcl (1ULL);
  gCreateEventRc = EFI_DEVICE_ERROR;
  assert (PrivateTimeRuntimeDxeInitialize (NULL, NULL) == EFI_DEVICE_ERROR);
  assert (gEventsOpen == 0);
  assert (gRtImpl.Hdr.CRC32 == 0xCAFEBABEU);

  /* 3. R8-P1-01 / R9-P2-01: CalculateCrc32 failure MUST restore ALL 4 gRT pointers, original CRC32,
        clear saved callback, AND close event! */
  ResetRtSentinels ();
  InitValidSkcl (1ULL);
  gCalcCrcRc = EFI_DEVICE_ERROR;
  assert (PrivateTimeRuntimeDxeInitialize (NULL, NULL) == EFI_DEVICE_ERROR);
  assert (gEventsOpen == 0);
  assert (gSavedNotifyFn == NULL);
  assert (gRtImpl.GetTime == SentinelGetTime);
  assert (gRtImpl.SetTime == SentinelSetTime);
  assert (gRtImpl.GetWakeupTime == SentinelGetWake);
  assert (gRtImpl.SetWakeupTime == SentinelSetWake);
  assert (gRtImpl.Hdr.CRC32 == 0xCAFEBABEU);

  /* 4. R7-P0-05 / R8-P1-01: InstallProtocol failure MUST restore ALL 4 gRT pointers, original CRC32, AND close event! */
  ResetRtSentinels ();
  InitValidSkcl (1ULL);
  gInstallProtoRc = EFI_DEVICE_ERROR;
  assert (PrivateTimeRuntimeDxeInitialize (NULL, NULL) == EFI_DEVICE_ERROR);
  assert (gEventsOpen == 0);
  assert (gSavedNotifyFn == NULL);
  assert (gRtImpl.GetTime == SentinelGetTime);
  assert (gRtImpl.SetTime == SentinelSetTime);
  assert (gRtImpl.GetWakeupTime == SentinelGetWake);
  assert (gRtImpl.SetWakeupTime == SentinelSetWake);
  assert (gRtImpl.Hdr.CRC32 == 0xCAFEBABEU);

  /* 5. R7-P1-03: Virtual conversion failure modes (fail, null, aliased, misaligned) permanently disable. */
  for (int mode = 1; mode <= 4; ++mode) {
    ResetRtSentinels ();
    InitValidSkcl (1ULL);
    assert (PrivateTimeRuntimeDxeInitialize (NULL, NULL) == EFI_SUCCESS);
    assert (gRtImpl.Hdr.CRC32 != 0xCAFEBABEU);
    gConvertMode = mode;
    gSavedNotifyFn ((EFI_EVENT)1, NULL);
    St = gRtImpl.GetTime (&T, NULL);
    assert (St == EFI_DEVICE_ERROR);
  }

  /* 6. R8-P2-04 & R8-P1-03: Valid virtual conversion MUST serve real GetTime AND SetTime from
        gVirtSnap/gVirtMbox (with gUefiSnap/gUefiMbox zeroed!), then duplicate conversion MUST
        permanently disable both! */
  ResetRtSentinels ();
  memset (gUefiSnap, 0, sizeof (gUefiSnap));
  memset (gUefiMbox, 0, sizeof (gUefiMbox));
  memset (gVirtSnap, 0, sizeof (gVirtSnap));
  memset (gVirtMbox, 0, sizeof (gVirtMbox));
  InitValidSkcl (1ULL);
  assert (PrivateTimeRuntimeDxeInitialize (NULL, NULL) == EFI_SUCCESS);
  WriteSnapshot (
    gVirtSnap,
    1ULL,
    2U,
    SIDEKERNEL_CLOCK_FLAG_VALID | SIDEKERNEL_CLOCK_FLAG_PROGRESSING | SIDEKERNEL_CLOCK_FLAG_SET_SUPPORTED,
    1000000ULL,
    1800000000LL,
    0U,
    0
    );
  gConvertMode = 0;
  gSavedNotifyFn ((EFI_EVENT)1, NULL);
  gAutoAckVirt = 1;
  St = gRtImpl.GetTime (&T, NULL);
  assert (St == EFI_SUCCESS);
  assert (T.Year == 2027U && T.Month == 1U && T.Day == 15U && T.Nanosecond == 500000000U);
  St = gRtImpl.SetTime (&T);
  assert (St == EFI_SUCCESS);
  /* Duplicate conversion MUST fail closed permanently even with valid gVirtSnap! */
  gSavedNotifyFn ((EFI_EVENT)1, NULL);
  assert (gRtImpl.GetTime (&T, NULL) == EFI_DEVICE_ERROR);
  assert (gRtImpl.SetTime (&T) == EFI_DEVICE_ERROR);

  /* 7. R8-P0-01A: Same-epoch re-init with preexisting ACK=1 and dead publisher MUST allocate ID 2 and TIMEOUT! */
  ResetRtSentinels ();
  memset (gUefiSnap, 0, sizeof (gUefiSnap));
  memset (gUefiMbox, 0, sizeof (gUefiMbox));
  InitValidSkcl (1ULL);
  assert (PrivateTimeRuntimeDxeInitialize (NULL, NULL) == EFI_SUCCESS);
  WriteSnapshot (
    gUefiSnap,
    1ULL,
    2U,
    SIDEKERNEL_CLOCK_FLAG_VALID | SIDEKERNEL_CLOCK_FLAG_PROGRESSING | SIDEKERNEL_CLOCK_FLAG_SET_SUPPORTED,
    1000000ULL,
    1800000000LL,
    1U, /* Preexisting ACK = 1! */
    0
    );
  gMaxPollSpins = 2U;
  St = gRtImpl.GetTime (&T, NULL);
  assert (St == EFI_TIMEOUT);
  {
    SIDEKERNEL_CLOCK_MAILBOX  M;
    memcpy (&M, gUefiMbox, sizeof (M));
    assert (M.RequestId == 2U); /* Must NEVER reuse preexisting ACK 1! */
  }

  /* 8. R8-P0-01B: Preexisting ACK == UINT32_MAX MUST immediately fail closed with exhaustion! */
  ResetRtSentinels ();
  InitValidSkcl (1ULL);
  assert (PrivateTimeRuntimeDxeInitialize (NULL, NULL) == EFI_SUCCESS);
  WriteSnapshot (
    gUefiSnap,
    1ULL,
    2U,
    SIDEKERNEL_CLOCK_FLAG_VALID | SIDEKERNEL_CLOCK_FLAG_PROGRESSING | SIDEKERNEL_CLOCK_FLAG_SET_SUPPORTED,
    1000000ULL,
    1800000000LL,
    0xFFFFFFFFU,
    0
    );
  assert (gRtImpl.GetTime (&T, NULL) == EFI_DEVICE_ERROR);

  /* 9. R8-P0-01B: Late GET ACK at UINT32_MAX MUST record terminal exhaustion so subsequent call fails! */
  ResetRtSentinels ();
  InitValidSkcl (1ULL);
  assert (PrivateTimeRuntimeDxeInitialize (NULL, NULL) == EFI_SUCCESS);
  WriteSnapshot (
    gUefiSnap,
    1ULL,
    2U,
    SIDEKERNEL_CLOCK_FLAG_VALID | SIDEKERNEL_CLOCK_FLAG_PROGRESSING | SIDEKERNEL_CLOCK_FLAG_SET_SUPPORTED,
    1000000ULL,
    1800000000LL,
    0xFFFFFFFEU, /* Next fresh ID will be 0xFFFFFFFFU! */
    0
    );
  gMaxPollSpins = 1U;
  /* First GET issues ID 0xFFFFFFFFU and times out (publisher hasn't ACKed yet). */
  assert (gRtImpl.GetTime (&T, NULL) == EFI_TIMEOUT);
  /* Publisher late-ACKs 0xFFFFFFFFU before next call! */
  WriteSnapshot (
    gUefiSnap,
    1ULL,
    4U,
    SIDEKERNEL_CLOCK_FLAG_VALID | SIDEKERNEL_CLOCK_FLAG_PROGRESSING | SIDEKERNEL_CLOCK_FLAG_SET_SUPPORTED,
    1001000ULL,
    1800000001LL,
    0xFFFFFFFFU,
    0
    );
  /* Next GET sees late ACK at UINT32_MAX -> MUST exhaust permanently and return EFI_DEVICE_ERROR! */
  assert (gRtImpl.GetTime (&T, NULL) == EFI_DEVICE_ERROR);
  /* And a subsequent call MUST STILL return EFI_DEVICE_ERROR (never reuse UINT32_MAX)! */
  assert (gRtImpl.GetTime (&T, NULL) == EFI_DEVICE_ERROR);

  /* 10. R9-P2-02: Direct normal completion at UINT32_MAX succeeds ONCE, then permanently exhausts! */
  ResetRtSentinels ();
  memset (gUefiSnap, 0, sizeof (gUefiSnap));
  memset (gUefiMbox, 0, sizeof (gUefiMbox));
  memset (gVirtSnap, 0, sizeof (gVirtSnap));
  memset (gVirtMbox, 0, sizeof (gVirtMbox));
  InitValidSkcl (1ULL);
  assert (PrivateTimeRuntimeDxeInitialize (NULL, NULL) == EFI_SUCCESS);
  WriteSnapshot (
    gVirtSnap,
    1ULL,
    2U,
    SIDEKERNEL_CLOCK_FLAG_VALID | SIDEKERNEL_CLOCK_FLAG_PROGRESSING | SIDEKERNEL_CLOCK_FLAG_SET_SUPPORTED,
    1000000ULL,
    1800000000LL,
    0xFFFFFFFEU, /* Next fresh ID == 0xFFFFFFFFU */
    0
    );
  gConvertMode = 0;
  gSavedNotifyFn ((EFI_EVENT)1, NULL);
  gAutoAckVirt = 1;
  assert (gRtImpl.GetTime (&T, NULL) == EFI_SUCCESS);
  /* Next call after normal completion at UINT32_MAX MUST fail closed with EFI_DEVICE_ERROR! */
  assert (gRtImpl.GetTime (&T, NULL) == EFI_DEVICE_ERROR);

  /* 11. R9-P2-02: Late SET ACK at UINT32_MAX reconciles ONCE (EFI_SUCCESS), then permanently exhausts! */
  ResetRtSentinels ();
  InitValidSkcl (1ULL);
  assert (PrivateTimeRuntimeDxeInitialize (NULL, NULL) == EFI_SUCCESS);
  WriteSnapshot (
    gUefiSnap,
    1ULL,
    2U,
    SIDEKERNEL_CLOCK_FLAG_VALID | SIDEKERNEL_CLOCK_FLAG_PROGRESSING | SIDEKERNEL_CLOCK_FLAG_SET_SUPPORTED,
    1000000ULL,
    1800000000LL,
    0xFFFFFFFEU,
    0
    );
  gMaxPollSpins = 1U;
  memset (&T, 0, sizeof (T));
  T.Year  = 2029U;
  T.Month = 4U;
  T.Day   = 5U;
  assert (gRtImpl.SetTime (&T) == EFI_TIMEOUT);
  WriteSnapshot (
    gUefiSnap,
    1ULL,
    4U,
    SIDEKERNEL_CLOCK_FLAG_VALID | SIDEKERNEL_CLOCK_FLAG_PROGRESSING | SIDEKERNEL_CLOCK_FLAG_SET_SUPPORTED,
    1001000ULL,
    1800000001LL,
    0xFFFFFFFFU,
    0
    );
  /* Identical SET reconciles late UINT32_MAX ACK cleanly -> EFI_SUCCESS! */
  assert (gRtImpl.SetTime (&T) == EFI_SUCCESS);
  /* Subsequent call MUST fail closed permanently! */
  assert (gRtImpl.GetTime (&T, NULL) == EFI_DEVICE_ERROR);

  /* 12. R9-P2-13: Same-instance re-entry closes prior virtual event without leaking gEventsOpen,
         AND ANY failed re-entry (missing HOB, CreateEventEx, CalculateCrc32, InstallProtocol)
         preserves the previously installed working driver, its original event/callback, CRC, and GetTime! */
  assert (gEventsOpen == 1);
  assert (PrivateTimeRuntimeDxeInitialize (NULL, NULL) == EFI_SUCCESS);
  assert (gEventsOpen == 1);
  WriteSnapshot (
    gVirtSnap,
    1ULL,
    2U,
    SIDEKERNEL_CLOCK_FLAG_VALID | SIDEKERNEL_CLOCK_FLAG_PROGRESSING | SIDEKERNEL_CLOCK_FLAG_SET_SUPPORTED,
    1000000ULL,
    1800000000LL,
    0U,
    0
    );
  gConvertMode = 0;
  gSavedNotifyFn ((EFI_EVENT)1, NULL);
  gAutoAckVirt = 1;
  {
    EFI_EVENT         OrigEvent  = gActiveEventHandle;
    EFI_EVENT_NOTIFY  OrigNotify = gSavedNotifyFn;
    UINT32            OrigCrc    = gRtImpl.Hdr.CRC32;

    assert (OrigEvent != NULL);
    assert (OrigNotify != NULL);

    /* (a) Missing HOB failure */
    gHasSkcl = 0;
    assert (PrivateTimeRuntimeDxeInitialize (NULL, NULL) == EFI_NOT_FOUND);
    assert (gEventsOpen == 1);
    assert (gActiveEventHandle == OrigEvent);
    assert (gSavedNotifyFn == OrigNotify);
    assert (gRtImpl.Hdr.CRC32 == OrigCrc);
    assert (gRtImpl.GetTime (&T, NULL) == EFI_SUCCESS);

    /* Restore valid replacement HOB for (b)-(d) with distinct epoch 2 so any state leak breaks GetTime! */
    InitValidSkcl (2ULL);

    /* (b) CreateEventEx failure */
    gCreateEventRc = EFI_DEVICE_ERROR;
    assert (PrivateTimeRuntimeDxeInitialize (NULL, NULL) == EFI_DEVICE_ERROR);
    gCreateEventRc = EFI_SUCCESS;
    assert (gEventsOpen == 1);
    assert (gActiveEventHandle == OrigEvent);
    assert (gSavedNotifyFn == OrigNotify);
    assert (gRtImpl.Hdr.CRC32 == OrigCrc);
    assert (gRtImpl.GetTime (&T, NULL) == EFI_SUCCESS);

    /* (c) CalculateCrc32 failure */
    gCalcCrcRc = EFI_DEVICE_ERROR;
    assert (PrivateTimeRuntimeDxeInitialize (NULL, NULL) == EFI_DEVICE_ERROR);
    gCalcCrcRc = EFI_SUCCESS;
    assert (gEventsOpen == 1);
    assert (gActiveEventHandle == OrigEvent);
    assert (gSavedNotifyFn == OrigNotify);
    assert (gRtImpl.Hdr.CRC32 == OrigCrc);
    assert (gRtImpl.GetTime (&T, NULL) == EFI_SUCCESS);

    /* (d) InstallProtocol failure */
    gInstallProtoRc = EFI_DEVICE_ERROR;
    assert (PrivateTimeRuntimeDxeInitialize (NULL, NULL) == EFI_DEVICE_ERROR);
    gInstallProtoRc = EFI_SUCCESS;
    assert (gEventsOpen == 1);
    assert (gActiveEventHandle == OrigEvent);
    assert (gSavedNotifyFn == OrigNotify);
    assert (gRtImpl.Hdr.CRC32 == OrigCrc);
    assert (gRtImpl.GetTime (&T, NULL) == EFI_SUCCESS);
  }

  printf ("SideKernelPkg C PrivateTimeRuntimeDxe self-tests passed (12/12)\n");
}

static int
RunRpcStdio (
  void
  )
{
  char  Line[512];

  gRpcMode      = 1;
  gMaxPollSpins = 1U;

  while (fgets (Line, sizeof (Line), stdin) != NULL) {
    if (strncmp (Line, "INIT ", 5) == 0) {
      unsigned long long  Epoch = 0;
      EFI_STATUS          St;
      if (sscanf (Line + 5, "%llu", &Epoch) != 1) {
        return 2;
      }
      memset (gUefiSnap, 0, sizeof (gUefiSnap));
      memset (gUefiMbox, 0, sizeof (gUefiMbox));
      ResetRtSentinels ();
      InitValidSkcl ((UINT64)Epoch);
      St = PrivateTimeRuntimeDxeInitialize (NULL, NULL);
      printf ("RES 0x%" PRIx64 "\n", St);
      fflush (stdout);
    } else if (strncmp (Line, "LOAD_SNAP ", 10) == 0) {
      if (!ParseHex (Line + 10, gUefiSnap, SIDEKERNEL_CLOCK_SNAPSHOT_SIZE)) {
        return 2;
      }
      printf ("OK\n");
      fflush (stdout);
    } else if (strncmp (Line, "GET", 3) == 0) {
      EFI_TIME               T;
      EFI_TIME_CAPABILITIES  Cap;
      EFI_STATUS             St;
      memset (&T, 0, sizeof (T));
      memset (&Cap, 0, sizeof (Cap));
      gRpcDidSync = 0;
      St          = gRtImpl.GetTime (&T, &Cap);
      printf (
        "GET_RES 0x%" PRIx64 " %u %u %u %u %u %u %u %d %u\n",
        St,
        (unsigned)T.Year,
        (unsigned)T.Month,
        (unsigned)T.Day,
        (unsigned)T.Hour,
        (unsigned)T.Minute,
        (unsigned)T.Second,
        (unsigned)T.Nanosecond,
        (int)T.TimeZone,
        (unsigned)T.Daylight
        );
      fflush (stdout);
    } else if (strncmp (Line, "SET ", 4) == 0) {
      EFI_TIME    T;
      EFI_STATUS  St;
      unsigned    Y, Mo, D, H, Mi, S, Ns, Dl, P1, P2;
      int         Tz;
      if (sscanf (Line + 4, "%u %u %u %u %u %u %u %d %u %u %u", &Y, &Mo, &D, &H, &Mi, &S, &Ns, &Tz, &Dl, &P1, &P2) != 11) {
        return 2;
      }
      memset (&T, 0, sizeof (T));
      T.Year       = (UINT16)Y;
      T.Month      = (UINT8)Mo;
      T.Day        = (UINT8)D;
      T.Hour       = (UINT8)H;
      T.Minute     = (UINT8)Mi;
      T.Second     = (UINT8)S;
      T.Pad1       = (UINT8)P1;
      T.Nanosecond = (UINT32)Ns;
      T.TimeZone   = (INT16)Tz;
      T.Daylight   = (UINT8)Dl;
      T.Pad2       = (UINT8)P2;
      gRpcDidSync  = 0;
      St           = gRtImpl.SetTime (&T);
      printf ("SET_RES 0x%" PRIx64 "\n", St);
      fflush (stdout);
    } else if (strncmp (Line, "QUIT", 4) == 0) {
      break;
    }
  }
  return 0;
}

int
main (
  int   argc,
  char  **argv
  )
{
  if ((argc == 2) && (strcmp (argv[1], "--rpc-stdio") == 0)) {
    return RunRpcStdio ();
  }
  RunSelfTests ();
  return 0;
}
