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
typedef enum {
  EfiResetCold,
  EfiResetWarm,
  EfiResetShutdown,
  EfiResetPlatformSpecific
} EFI_RESET_TYPE;
extern VOID HostOnResetQuiesce (UINT32 ReasonCode);
#define SK_RESET_FENCE()  __atomic_thread_fence (__ATOMIC_SEQ_CST)
#else
#include <Base.h>
#include <Library/BaseLib.h>
#include <Library/CpuLib.h>
#include <Library/ResetSystemLib.h>
#include <IndustryStandard/SideKernelResetAbi.h>
#define SK_RESET_FENCE()  MemoryFence ()
#endif

STATIC volatile UINT32                   mLastResetReason = 0;
STATIC volatile SIDEKERNEL_RESET_MAILBOX *mResetMailbox   = NULL;
STATIC UINT64                            mResetEpoch      = 0;
STATIC UINT32                            mResetReqSeq     = 0;
STATIC UINT32                            mResetExhausted  = 0;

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
    mResetEpoch     = Epoch;
    mResetReqSeq    = 0U;
    mResetExhausted = 0U;
  }
  mResetMailbox = (volatile SIDEKERNEL_RESET_MAILBOX *)MailboxBase;
}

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
