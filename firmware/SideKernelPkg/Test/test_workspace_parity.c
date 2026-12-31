/** @file
  Host-compiled pure-C workspace selector parity test runner (`Patch 0002`).

  Modes:
  - No arguments: runs self-contained C unit assertions (Step 1, Step 2, Step 3,
    4 GiB crossing descriptor, missing SKOC rejection, overflow rejection).
  - `--hob-stdin`: reads binary packet from stdin:
      [u64 required_size][u64 max_end][u32 hob_len][u8 hob_bytes[hob_len]]
    runs `SkSelectWorkspaceFromHobBytes`, and prints:
      `OK <base_hex> <len_hex>\n` or `ERR <code>\n`.
**/

#define SIDEKERNEL_HOST_TEST 1
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <Library/WorkspaceSelectionLib.h>

static int
ReadExact (
  void    *Dst,
  size_t  Len
  )
{
  return fread (Dst, 1, Len, stdin) == Len;
}

static uint64_t
RdU64Le (
  const uint8_t  *B
  )
{
  return (uint64_t)B[0]
         | ((uint64_t)B[1] << 8)
         | ((uint64_t)B[2] << 16)
         | ((uint64_t)B[3] << 24)
         | ((uint64_t)B[4] << 32)
         | ((uint64_t)B[5] << 40)
         | ((uint64_t)B[6] << 48)
         | ((uint64_t)B[7] << 56);
}

static uint32_t
RdU32Le (
  const uint8_t  *B
  )
{
  return (uint32_t)B[0]
         | ((uint32_t)B[1] << 8)
         | ((uint32_t)B[2] << 16)
         | ((uint32_t)B[3] << 24);
}

static void
RunSelfTests (
  void
  )
{
  SK_PHYS_RANGE  Out;
  int            Rc;

  /* Case 1: Descriptor crossing 4 GiB with blocked Step 1/2 -> must clamp cleanly at 4 GiB! */
  {
    const SK_PHYS_RANGE  Res[2] = {
      { 0x40000000ULL, 0x02800000ULL }, /* 40 MiB containing pool (too small for 64 MiB) */
      { 0xF0000000ULL, 0x20000000ULL }  /* 512 MiB crossing 4 GiB [0xF000_0000..0x1_1000_0000) */
    };
    const SK_PHYS_RANGE  Occ[1] = {
      { 0x42400000ULL, 0x00040000ULL }
    };
    const SK_PHYS_RANGE  HobPool = { 0x42400000ULL, 0x00040000ULL };

    Rc = SkSelectEdk2Workspace (Res, 2, Occ, 1, HobPool, 0x04000000ULL, 0x100000000ULL, &Out);
    assert (Rc == SK_WS_OK);
    assert (Out.Base == 0xFC000000ULL);
    assert (Out.Length == 0x04000000ULL);
  }

  /* Case 2: Fragmented pool with zero collision-free 64 MiB slot -> SK_WS_ERR_NO_WORKSPACE. */
  {
    const SK_PHYS_RANGE  Res[1] = {
      { 0x40000000ULL, 0x04400000ULL }
    };
    const SK_PHYS_RANGE  Occ[2] = {
      { 0x40080000ULL, 0x00040000ULL },
      { 0x42000000ULL, 0x00020000ULL }
    };
    const SK_PHYS_RANGE  HobPool = { 0x40080000ULL, 0x00040000ULL };

    Rc = SkSelectEdk2Workspace (Res, 1, Occ, 2, HobPool, 0x04000000ULL, 0x100000000ULL, &Out);
    assert (Rc == SK_WS_ERR_NO_WORKSPACE);
  }

  /* Case 3: Step 2 immediately below PHIT pool when Step 1 is blocked. */
  {
    const SK_PHYS_RANGE  Res[1] = {
      { 0x40000000ULL, 0x08000000ULL }
    };
    const SK_PHYS_RANGE  Occ[1] = {
      { 0x47FC0000ULL, 0x00040000ULL }
    };
    const SK_PHYS_RANGE  HobPool = { 0x47FC0000ULL, 0x00040000ULL };

    Rc = SkSelectEdk2Workspace (Res, 1, Occ, 1, HobPool, 0x04000000ULL, 0x100000000ULL, &Out);
    assert (Rc == SK_WS_OK);
    assert (Out.Base == 0x43FC0000ULL);
    assert (Out.Length == 0x04000000ULL);
  }

  /* Case 4: Truncated HOB bytes rejected cleanly. */
  {
    uint8_t  Bad[16];
    memset (Bad, 0, sizeof (Bad));
    Rc = SkSelectWorkspaceFromHobBytes (Bad, sizeof (Bad), 0x04000000ULL, 0x100000000ULL, &Out);
    assert (Rc == SK_WS_ERR_MALFORMED_HOB);
  }

  /* Case 5 (R8-P1-06): Omitted HobPool from raw occupied list MUST still be subtracted in Step 3! */
  {
    const SK_PHYS_RANGE  Res[1] = {
      { 0x40000000ULL, 0x04000000ULL } /* 64 MiB */
    };
    const SK_PHYS_RANGE  HobPool = { 0x42000000ULL, 0x00040000ULL }; /* 256 KiB centered */

    Rc = SkSelectEdk2Workspace (Res, 1, NULL, 0, HobPool, 0x04000000ULL, 0x100000000ULL, &Out);
    assert (Rc == SK_WS_ERR_NO_WORKSPACE);
  }

  /* Case 6 (R8-P1-06): Trailing overflowing resource descriptor after valid containing descriptor MUST fail! */
  {
    const SK_PHYS_RANGE  Res[2] = {
      { 0x40000000ULL, 0x08000000ULL },
      { 0xFFFFFFFFFFFF0000ULL, 0x00020000ULL } /* wraps u64! */
    };
    const SK_PHYS_RANGE  HobPool = { 0x40000000ULL, 0x00040000ULL };

    Rc = SkSelectEdk2Workspace (Res, 2, NULL, 0, HobPool, 0x04000000ULL, 0x100000000ULL, &Out);
    assert (Rc == SK_WS_ERR_INVALID_ARG);
  }

  /* Case 7 (R8-P1-06 / R9-P2-06): Exact 128/129 resource & 256/257 occupied capacity boundaries! */
  {
    SK_PHYS_RANGE        Many[SK_WS_MAX_RESOURCES + 1U];
    SK_PHYS_RANGE        OccMany[SK_WS_MAX_OCCUPIED + 1U];
    const SK_PHYS_RANGE  BigRes[1] = { { 0x100000000ULL, 0x20000000ULL } };
    const SK_PHYS_RANGE  HobPool   = { 0x100000000ULL, 0x00040000ULL };
    size_t               I;
    for (I = 0; I <= SK_WS_MAX_RESOURCES; ++I) {
      Many[I].Base   = 0x100000000ULL + (uint64_t)I * 0x08000000ULL;
      Many[I].Length = 0x05000000ULL; /* 80 MiB (> 64 MiB workspace + 256 KiB PHIT) */
    }
    /* Exactly 128 resources MUST succeed; 129 MUST return SK_WS_ERR_CAPACITY! */
    Rc = SkSelectEdk2Workspace (Many, SK_WS_MAX_RESOURCES, NULL, 0, HobPool, 0x04000000ULL, 0x10000000000ULL, &Out);
    assert (Rc == SK_WS_OK);
    Rc = SkSelectEdk2Workspace (Many, SK_WS_MAX_RESOURCES + 1U, NULL, 0, HobPool, 0x04000000ULL, 0x10000000000ULL, &Out);
    assert (Rc == SK_WS_ERR_CAPACITY);

    for (I = 0; I <= SK_WS_MAX_OCCUPIED; ++I) {
      OccMany[I].Base   = 0x100040000ULL + (uint64_t)I * 0x1000ULL;
      OccMany[I].Length = 0x1000ULL;
    }
    /* Exactly 256 occupied ranges MUST succeed; 257 MUST return SK_WS_ERR_CAPACITY! */
    Rc = SkSelectEdk2Workspace (BigRes, 1, OccMany, SK_WS_MAX_OCCUPIED, HobPool, 0x04000000ULL, 0x10000000000ULL, &Out);
    assert (Rc == SK_WS_OK);
    Rc = SkSelectEdk2Workspace (BigRes, 1, OccMany, SK_WS_MAX_OCCUPIED + 1U, HobPool, 0x04000000ULL, 0x10000000000ULL, &Out);
    assert (Rc == SK_WS_ERR_CAPACITY);
  }

  printf ("SideKernelPkg C workspace selector self-tests passed (7/7)\n");
}

int
main (
  int   argc,
  char  **argv
  )
{
  if ((argc == 2) && (strcmp (argv[1], "--hob-stdin") == 0)) {
    uint8_t        Hdr[20];
    uint64_t       ReqSize;
    uint64_t       MaxEnd;
    uint32_t       HobLen;
    uint8_t        *Buf;
    SK_PHYS_RANGE  Out;
    int            Rc;

    if (!ReadExact (Hdr, sizeof (Hdr))) {
      fprintf (stderr, "ERR_EOF_HDR\n");
      return 2;
    }
    ReqSize = RdU64Le (&Hdr[0]);
    MaxEnd  = RdU64Le (&Hdr[8]);
    HobLen  = RdU32Le (&Hdr[16]);
    if (HobLen > 1048576U) {
      fprintf (stderr, "ERR_TOO_LARGE\n");
      return 2;
    }
    Buf = (uint8_t *)malloc (HobLen ? HobLen : 1U);
    if (Buf == NULL) {
      return 2;
    }
    if ((HobLen > 0) && !ReadExact (Buf, HobLen)) {
      free (Buf);
      fprintf (stderr, "ERR_EOF_BODY\n");
      return 2;
    }

    Rc = SkSelectWorkspaceFromHobBytes (Buf, HobLen, ReqSize, MaxEnd, &Out);
    free (Buf);
    if (Rc == SK_WS_OK) {
      printf ("OK 0x%" PRIx64 " 0x%" PRIx64 "\n", Out.Base, Out.Length);
    } else {
      printf ("ERR %d\n", Rc);
    }
    return 0;
  }

  RunSelfTests ();
  return 0;
}
