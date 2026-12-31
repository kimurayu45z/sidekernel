/** @file
  Partition-private ResetSystemLib (`Patch 0007`, R8-P1-13).

  Strict SideKernel safety contract:
  - ZERO writes to motherboard reset port 0xCF9
  - ZERO writes to legacy keyboard controller port 0x64
  - ZERO writes to shared ACPI FADT reset registers
  - Publishes a host-observable `SIDEKERNEL_RESET_MAILBOX` notification record
    (when bound to the partition epoch) using clear-body-publish ordering, then
    quiesces the calling partition CPU via an interrupt-disabled HLT loop.
  - Guest notification NEVER completes teardown on its own: the Linux host
    controller must fence DMA and confirm every leased CPU has returned.
**/

#ifdef SIDEKERNEL_HOST_TEST
#include <stdint.h>
#include <stddef.h>
#include <IndustryStandard/SideKernelResetAbi.h>
typedef uint32_t  UINT32;
typedef uint64_t  UINT64;
typedef size_t    UINTN;
typedef uint64_t  EFI_STATUS;
typedef void      VOID;
#define IN
#define OPTIONAL
#define STATIC  static
#define EFIAPI
#define EFI_SUCCESS            0ULL
#define EFI_INVALID_PARAMETER  (0x8000000000000000ULL | 2ULL)
#define EFI_NOT_FOUND          (0x8000000000000000ULL | 14ULL)
#define EFI_ERROR(Status)      (((Status) & 0x8000000000000000ULL) != 0ULL)
typedef enum {
  EfiResetCold,
  EfiResetWarm,
  EfiResetShutdown,
  EfiResetPlatformSpecific
} EFI_RESET_TYPE;
extern VOID HostOnResetQuiesce (UINT32 ReasonCode);
#define SK_RESET_FENCE()  __atomic_thread_fence (__ATOMIC_SEQ_CST)
#else
#include <PiDxe.h>
#include <Guid/EventGroup.h>
#include <Library/BaseLib.h>
#include <Library/CpuLib.h>
#include <Library/HobLib.h>
#include <Library/ResetSystemLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeLib.h>
#include <IndustryStandard/SideKernelResetAbi.h>
#define SK_RESET_FENCE()  MemoryFence ()
#endif

#define SK_RESET_PAGE_MASK  0xFFFULL

STATIC volatile UINT32                   mLastResetReason   = 0;
STATIC volatile SIDEKERNEL_RESET_MAILBOX *mResetMailbox     = NULL;
STATIC UINT64                            mResetEpoch        = 0;
STATIC UINT32                            mResetReqSeq       = 0;
STATIC UINT32                            mResetExhausted    = 0;
STATIC UINT32                            mResetVirtConverted = 0;
#ifndef SIDEKERNEL_HOST_TEST
STATIC EFI_EVENT                         mResetVirtualEvent = NULL;
#endif

VOID
EFIAPI
SideKernelResetBindMailbox (
  IN VOID    *MailboxBase,
  IN UINT64  Epoch
  )
{
  /* R9-P2-12: Unbinding with (NULL, 0) detaches the mailbox WITHOUT erasing the active epoch's
     sequence history; reset sequence ONLY when a distinct non-zero epoch is bound! */
  if (Epoch == 0ULL) {
    mResetMailbox = NULL;
    return;
  }
  if (Epoch != mResetEpoch) {
    mResetEpoch         = Epoch;
    mResetReqSeq        = 0U;
    mResetExhausted     = 0U;
    mResetVirtConverted = 0U;
  }
  mResetMailbox = (volatile SIDEKERNEL_RESET_MAILBOX *)MailboxBase;
}

/** Validates an `SKRH` v1 HOB payload and binds the reset mailbox if valid. */
EFI_STATUS
EFIAPI
SideKernelResetBindFromHobPayload (
  IN const SIDEKERNEL_RESET_HOB_PAYLOAD  *Hob
  )
{
  if (Hob == NULL) {
    return EFI_NOT_FOUND;
  }
  if ((Hob->Magic[0] != SIDEKERNEL_RESET_HOB_MAGIC_0) ||
      (Hob->Magic[1] != SIDEKERNEL_RESET_HOB_MAGIC_1) ||
      (Hob->Magic[2] != SIDEKERNEL_RESET_HOB_MAGIC_2) ||
      (Hob->Magic[3] != SIDEKERNEL_RESET_HOB_MAGIC_3) ||
      (Hob->Version != SIDEKERNEL_RESET_HOB_VERSION) ||
      (Hob->PayloadLength != SIDEKERNEL_RESET_HOB_PAYLOAD_SIZE) ||
      (Hob->Epoch == 0ULL) ||
      (Hob->MailboxPhys == 0ULL) ||
      ((Hob->MailboxPhys & SK_RESET_PAGE_MASK) != 0ULL) ||
      (Hob->Reserved != 0ULL))
  {
    return EFI_INVALID_PARAMETER;
  }

  SideKernelResetBindMailbox ((VOID *)(UINTN)Hob->MailboxPhys, Hob->Epoch);
  return EFI_SUCCESS;
}

/** Applies a one-shot virtual address conversion to the bound reset mailbox pointer. */
EFI_STATUS
EFIAPI
SideKernelResetApplyVirtualAddress (
  IN VOID  *NewVirtualBase
  )
{
  if (mResetMailbox == NULL) {
    return EFI_SUCCESS;
  }
  if (mResetVirtConverted != 0U) {
    return EFI_INVALID_PARAMETER;
  }
  if ((NewVirtualBase == NULL) || ((((UINTN)NewVirtualBase) & SK_RESET_PAGE_MASK) != 0ULL)) {
    mResetMailbox   = NULL;
    mResetExhausted = 1U;
    return EFI_INVALID_PARAMETER;
  }
  mResetMailbox       = (volatile SIDEKERNEL_RESET_MAILBOX *)NewVirtualBase;
  mResetVirtConverted = 1U;
  return EFI_SUCCESS;
}

#ifndef SIDEKERNEL_HOST_TEST
STATIC
VOID
EFIAPI
PrivateResetVirtualAddressChangeNotify (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  EFI_STATUS  Status;
  VOID        *MailboxPtr;

  (VOID)Event;
  (VOID)Context;

  if (mResetMailbox == NULL) {
    return;
  }

  MailboxPtr = (VOID *)mResetMailbox;
  Status     = EfiConvertPointer (0x0U, &MailboxPtr);
  if (EFI_ERROR (Status)) {
    mResetMailbox   = NULL;
    mResetExhausted = 1U;
    return;
  }

  (VOID)SideKernelResetApplyVirtualAddress (MailboxPtr);
}

EFI_STATUS
EFIAPI
PrivateResetSystemLibConstructor (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_HOB_GUID_TYPE                   *GuidHob;
  const SIDEKERNEL_RESET_HOB_PAYLOAD  *Payload;
  EFI_STATUS                          Status;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  /* Discover unique `gSideKernelResetHobGuid` (`SKRH` v1); fail closed on missing/duplicate/invalid HOB
     while returning EFI_SUCCESS so ResetSystem always quiesces cleanly via cli; hlt. */
  GuidHob = GetFirstGuidHob (&gSideKernelResetHobGuid);
  if (GuidHob == NULL) {
    return EFI_SUCCESS;
  }
  if (GetNextGuidHob (&gSideKernelResetHobGuid, GET_NEXT_HOB (GuidHob)) != NULL) {
    return EFI_SUCCESS;
  }
  if (GET_GUID_HOB_DATA_SIZE (GuidHob) != SIDEKERNEL_RESET_HOB_PAYLOAD_SIZE) {
    return EFI_SUCCESS;
  }

  Payload = (const SIDEKERNEL_RESET_HOB_PAYLOAD *)GET_GUID_HOB_DATA (GuidHob);
  Status  = gBS->CreateEventEx (
                   EVT_NOTIFY_SIGNAL,
                   TPL_NOTIFY,
                   PrivateResetVirtualAddressChangeNotify,
                   NULL,
                   &gEfiEventVirtualAddressChangeGuid,
                   &mResetVirtualEvent
                   );
  if (EFI_ERROR (Status)) {
    mResetVirtualEvent = NULL;
    return EFI_SUCCESS;
  }

  if (EFI_ERROR (SideKernelResetBindFromHobPayload (Payload))) {
    (VOID)gBS->CloseEvent (mResetVirtualEvent);
    mResetVirtualEvent = NULL;
  }

  return EFI_SUCCESS;
}
#endif

#ifdef SIDEKERNEL_HOST_TEST
VOID
EFIAPI
SideKernelResetSetSeqForTest (
  IN UINT32  Seq
  )
{
  mResetReqSeq    = Seq;
  mResetExhausted = 0U;
}
#endif

STATIC
VOID
PublishResetNotification (
  IN UINT32  ReasonCode
  )
{
  volatile SIDEKERNEL_RESET_MAILBOX  *Mbox = mResetMailbox;
  UINT32                             NextId;

  if ((Mbox == NULL) || (mResetEpoch == 0ULL) || (mResetExhausted != 0U)) {
    return;
  }

  /* R9-P2-12: Fail closed after UINT32_MAX instead of reusing/overwriting the terminal sequence! */
  if (mResetReqSeq == 0xFFFFFFFFU) {
    mResetExhausted = 1U;
    return;
  }
  NextId       = mResetReqSeq + 1U;
  mResetReqSeq = NextId;
  if (NextId == 0xFFFFFFFFU) {
    mResetExhausted = 1U;
  }

  /* Clear PublishedId -> write body -> fence -> publish PublishedId == RequestId. */
  Mbox->PublishedId = 0U;
  SK_RESET_FENCE ();
  Mbox->Magic[0]    = SIDEKERNEL_RESET_MAGIC_0;
  Mbox->Magic[1]    = SIDEKERNEL_RESET_MAGIC_1;
  Mbox->Magic[2]    = SIDEKERNEL_RESET_MAGIC_2;
  Mbox->Magic[3]    = SIDEKERNEL_RESET_MAGIC_3;
  Mbox->Version     = SIDEKERNEL_RESET_ABI_VERSION;
  Mbox->Flags       = 0U;
  Mbox->Epoch       = mResetEpoch;
  Mbox->ReasonCode  = ReasonCode;
  Mbox->RequestId   = NextId;
  SK_RESET_FENCE ();
  Mbox->PublishedId = NextId;
  SK_RESET_FENCE ();
}

STATIC
VOID
EFIAPI
PrivateQuiesceCpu (
  IN UINT32  ReasonCode
  )
{
  mLastResetReason = ReasonCode;
  PublishResetNotification (ReasonCode);
#ifdef SIDEKERNEL_HOST_TEST
  HostOnResetQuiesce (ReasonCode);
#else
  DisableInterrupts ();
  for (;;) {
    CpuSleep ();
  }
#endif
}

VOID
EFIAPI
ResetCold (
  VOID
  )
{
  PrivateQuiesceCpu (SIDEKERNEL_RESET_REASON_COLD);
}

VOID
EFIAPI
ResetWarm (
  VOID
  )
{
  PrivateQuiesceCpu (SIDEKERNEL_RESET_REASON_WARM);
}

VOID
EFIAPI
ResetShutdown (
  VOID
  )
{
  PrivateQuiesceCpu (SIDEKERNEL_RESET_REASON_SHUTDOWN);
}

VOID
EFIAPI
ResetPlatformSpecific (
  IN UINTN  DataSize,
  IN VOID   *ResetData
  )
{
  (VOID)DataSize;
  (VOID)ResetData;
  PrivateQuiesceCpu (SIDEKERNEL_RESET_REASON_PLATFORM);
}

VOID
EFIAPI
ResetSystem (
  IN EFI_RESET_TYPE  ResetType,
  IN EFI_STATUS      ResetStatus,
  IN UINTN           DataSize,
  IN VOID            *ResetData OPTIONAL
  )
{
  (VOID)ResetStatus;
  (VOID)DataSize;
  (VOID)ResetData;

  switch (ResetType) {
    case EfiResetWarm:
      ResetWarm ();
      break;
    case EfiResetCold:
      ResetCold ();
      break;
    case EfiResetShutdown:
      ResetShutdown ();
      break;
    case EfiResetPlatformSpecific:
    default:
      ResetPlatformSpecific (DataSize, ResetData);
      break;
  }
}
