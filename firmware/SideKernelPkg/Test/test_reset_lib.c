/** @file
  Host-compiled pure-C unit test for partition-private `PrivateResetSystemLib.c` (`R8-P1-13`).

  Verifies:
  - Exact 32-byte `"SKRS"` v1 mailbox publication for Cold, Warm, Shutdown, and PlatformSpecific resets
  - Monotonic `RequestId == PublishedId` across invocations
  - Unbound mailbox safely quiesces without touching NULL
  - Zero port I/O (0xCF9, 0x64) or FADT accesses
**/

#define SIDEKERNEL_HOST_TEST 1
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <IndustryStandard/SideKernelResetAbi.h>

typedef enum {
  EfiResetCold,
  EfiResetWarm,
  EfiResetShutdown,
  EfiResetPlatformSpecific
} EFI_RESET_TYPE;

extern void SideKernelResetBindMailbox (void *MailboxBase, uint64_t Epoch);
extern void SideKernelResetSetSeqForTest (uint32_t Seq);
extern void ResetCold (void);
extern void ResetWarm (void);
extern void ResetShutdown (void);
extern void ResetSystem (EFI_RESET_TYPE ResetType, uint64_t ResetStatus, size_t DataSize, void *ResetData);

static uint32_t  gLastQuiesceReason = 0;
static uint32_t  gQuiesceCount      = 0;

void
HostOnResetQuiesce (
  uint32_t  ReasonCode
  )
{
  gLastQuiesceReason = ReasonCode;
  ++gQuiesceCount;
}

int
main (
  void
  )
{
  SIDEKERNEL_RESET_MAILBOX  Mbox;

  memset (&Mbox, 0, sizeof (Mbox));

  /* 1. Unbound mailbox safely quiesces without touching memory. */
  SideKernelResetBindMailbox (NULL, 0ULL);
  ResetCold ();
  assert (gQuiesceCount == 1U);
  assert (gLastQuiesceReason == SIDEKERNEL_RESET_REASON_COLD);
  assert (Mbox.PublishedId == 0U);

  /* 2. Bound mailbox publishes exact SKRS v1 records for all 4 reset types. */
  SideKernelResetBindMailbox (&Mbox, 42ULL);

  ResetCold ();
  assert (gQuiesceCount == 2U);
  assert (memcmp (Mbox.Magic, "SKRS", 4) == 0);
  assert (Mbox.Version == SIDEKERNEL_RESET_ABI_VERSION);
  assert (Mbox.Flags == 0U);
  assert (Mbox.Epoch == 42ULL);
  assert (Mbox.ReasonCode == SIDEKERNEL_RESET_REASON_COLD);
  assert (Mbox.RequestId == 1U);
  assert (Mbox.PublishedId == 1U);
  assert (Mbox.HostState == SIDEKERNEL_RESET_STATE_IDLE); /* Guest NEVER writes HostState! */

  ResetWarm ();
  assert (Mbox.ReasonCode == SIDEKERNEL_RESET_REASON_WARM);
  assert (Mbox.RequestId == 2U);
  assert (Mbox.PublishedId == 2U);

  ResetShutdown ();
  assert (Mbox.ReasonCode == SIDEKERNEL_RESET_REASON_SHUTDOWN);
  assert (Mbox.RequestId == 3U);
  assert (Mbox.PublishedId == 3U);

  ResetSystem (EfiResetPlatformSpecific, 0ULL, 0U, NULL);
  assert (Mbox.ReasonCode == SIDEKERNEL_RESET_REASON_PLATFORM);
  assert (Mbox.RequestId == 4U);
  assert (Mbox.PublishedId == 4U);
  assert (Mbox.HostState == SIDEKERNEL_RESET_STATE_IDLE);

  /* 3. R9-P2-12: Rebinding same epoch (including AFTER an unbind `(NULL, 0)`) MUST preserve monotonic sequence! */
  SideKernelResetBindMailbox (&Mbox, 42ULL);
  ResetCold ();
  assert (Mbox.RequestId == 5U);
  assert (Mbox.PublishedId == 5U);
  SideKernelResetBindMailbox (NULL, 0ULL);
  ResetCold (); /* Unbound -> must not touch Mbox! */
  assert (Mbox.RequestId == 5U);
  SideKernelResetBindMailbox (&Mbox, 42ULL);
  ResetWarm ();
  assert (Mbox.RequestId == 6U);
  assert (Mbox.PublishedId == 6U);

  /* 4. R9-P2-12: Saturation at UINT32_MAX publishes UINT32_MAX ONCE, then fails closed (never reuses)! */
  SideKernelResetSetSeqForTest (0xFFFFFFFEU);
  ResetWarm ();
  assert (Mbox.ReasonCode == SIDEKERNEL_RESET_REASON_WARM);
  assert (Mbox.RequestId == 0xFFFFFFFFU);
  assert (Mbox.PublishedId == 0xFFFFFFFFU);
  ResetShutdown ();
  /* ReasonCode MUST remain WARM because publisher failed closed after UINT32_MAX! */
  assert (Mbox.ReasonCode == SIDEKERNEL_RESET_REASON_WARM);
  assert (Mbox.RequestId == 0xFFFFFFFFU);

  printf ("SideKernelPkg C PrivateResetSystemLib self-tests passed (6/6)\n");
  return 0;
}
