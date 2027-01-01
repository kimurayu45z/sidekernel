/** @file
  Host C11 ASan+UBSan self-tests for `SideKernelPciRomAbi.h` (`SKOR` v1 validator & lookup).
**/

#define SIDEKERNEL_HOST_TEST 1
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include <IndustryStandard/SideKernelPciRomAbi.h>

int
main (
  void
  )
{
  struct {
    SIDEKERNEL_PCI_ROM_HOB_HEADER  Hdr;
    SIDEKERNEL_PCI_ROM_HOB_ENTRY   Entries[2];
  } Buf;
  SK_ROM_U16                          Count = 0;
  const SIDEKERNEL_PCI_ROM_HOB_ENTRY  *Match;

  memset (&Buf, 0, sizeof (Buf));
  Buf.Hdr.Magic[0]   = 'S';
  Buf.Hdr.Magic[1]   = 'K';
  Buf.Hdr.Magic[2]   = 'O';
  Buf.Hdr.Magic[3]   = 'R';
  Buf.Hdr.Version    = SIDEKERNEL_PCI_ROM_HOB_VERSION;
  Buf.Hdr.EntryCount = 2U;
  Buf.Hdr.EntrySize  = SIDEKERNEL_PCI_ROM_ENTRY_SIZE;
  Buf.Hdr.Reserved   = 0U;

  Buf.Entries[0].Segment     = 0U;
  Buf.Entries[0].Bus         = 1U;
  Buf.Entries[0].DevFn       = 0x00U;
  Buf.Entries[0].RomPhysBase = 0x20800000ULL;
  Buf.Entries[0].RomByteLen  = 512U * 1024U;

  Buf.Entries[1].Segment     = 0U;
  Buf.Entries[1].Bus         = 6U;
  Buf.Entries[1].DevFn       = 0x08U;
  Buf.Entries[1].RomPhysBase = 0x20880000ULL;
  Buf.Entries[1].RomByteLen  = 256U * 1024U;

  /* 1. Valid 2-entry payload passes and resolves exact BDF matches only. */
  assert (SideKernelPciRomValidatePayload (&Buf, (SK_ROM_U32)sizeof (Buf), &Count) == 1);
  assert (Count == 2U);

  Match = SideKernelPciRomLookup (Buf.Entries, Count, 0U, 1U, 0x00U);
  assert (Match != NULL);
  assert (Match->RomPhysBase == 0x20800000ULL);
  assert (Match->RomByteLen == 512U * 1024U);

  Match = SideKernelPciRomLookup (Buf.Entries, Count, 0U, 6U, 0x08U);
  assert (Match != NULL);
  assert (Match->RomPhysBase == 0x20880000ULL);

  assert (SideKernelPciRomLookup (Buf.Entries, Count, 0U, 1U, 0x01U) == NULL);
  assert (SideKernelPciRomLookup (Buf.Entries, Count, 1U, 1U, 0x00U) == NULL);

  /* 2. Reject truncated length, bad magic, unaligned physical base, and oversized ROM. */
  assert (SideKernelPciRomValidatePayload (&Buf, (SK_ROM_U32)(sizeof (Buf) - 1U), &Count) == 0);

  Buf.Hdr.Magic[3] = 'X';
  assert (SideKernelPciRomValidatePayload (&Buf, (SK_ROM_U32)sizeof (Buf), &Count) == 0);
  Buf.Hdr.Magic[3] = 'R';

  Buf.Entries[0].RomPhysBase = 0x20800001ULL;
  assert (SideKernelPciRomValidatePayload (&Buf, (SK_ROM_U32)sizeof (Buf), &Count) == 0);
  Buf.Entries[0].RomPhysBase = 0x20800000ULL;

  Buf.Entries[0].RomByteLen = SIDEKERNEL_PCI_ROM_MAX_BYTES + 1ULL;
  assert (SideKernelPciRomValidatePayload (&Buf, (SK_ROM_U32)sizeof (Buf), &Count) == 0);
  Buf.Entries[0].RomByteLen = 512U * 1024U;

  /* 3. R38-P2-01: Reject duplicate BDF and overlapping page-aligned ROM ranges! */
  Buf.Entries[1].Segment = 0U;
  Buf.Entries[1].Bus     = 1U;
  Buf.Entries[1].DevFn   = 0x00U;
  assert (SideKernelPciRomValidatePayload (&Buf, (SK_ROM_U32)sizeof (Buf), &Count) == 0);
  Buf.Entries[1].Bus   = 6U;
  Buf.Entries[1].DevFn = 0x08U;

  Buf.Entries[1].RomPhysBase = 0x20840000ULL; /* Overlaps [0x20800000..0x20880000) */
  assert (SideKernelPciRomValidatePayload (&Buf, (SK_ROM_U32)sizeof (Buf), &Count) == 0);

  printf ("SideKernelPkg C SideKernelPciRomAbi self-tests passed (8/8)\n");
  return 0;
}
