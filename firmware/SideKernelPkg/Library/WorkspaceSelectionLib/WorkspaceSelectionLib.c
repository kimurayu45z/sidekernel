/** @file
  Deterministic 3-step occupied-range-aware EDK II Universal Payload workspace
  selection library (`Patch 0002`, `R7-P0-04`, `R7-P1-11`).

  Matches Rust `sidekernel_payload::hob::select_edk2_workspace` and
  `decode_edk2_hob_list` bit-for-bit with zero heap allocation, strict PHIT
  ordering, checked overflow arithmetic, and complete `SKOC` vs `MemoryAllocation`
  + PHIT coverage validation.
**/

#include <Guid/SideKernelClock.h>
#include <Library/WorkspaceSelectionLib.h>

#ifndef EFI_HOB_TYPE_HANDOFF
#define EFI_HOB_TYPE_HANDOFF              0x0001U
#endif
#ifndef EFI_HOB_TYPE_MEMORY_ALLOCATION
#define EFI_HOB_TYPE_MEMORY_ALLOCATION    0x0002U
#endif
#ifndef EFI_HOB_TYPE_RESOURCE_DESCRIPTOR
#define EFI_HOB_TYPE_RESOURCE_DESCRIPTOR  0x0003U
#endif
#ifndef EFI_HOB_TYPE_GUID_EXTENSION
#define EFI_HOB_TYPE_GUID_EXTENSION       0x0004U
#endif
#ifndef EFI_HOB_TYPE_END_OF_HOB_LIST
#define EFI_HOB_TYPE_END_OF_HOB_LIST      0xFFFFU
#endif
#ifndef EFI_HOB_HANDOFF_VERSION
#define EFI_HOB_HANDOFF_VERSION           0x0009U
#endif
#ifndef EFI_RESOURCE_SYSTEM_MEMORY
#define EFI_RESOURCE_SYSTEM_MEMORY        0x00000000U
#endif
#define SK_SYSTEM_MEMORY_ATTR             0x00003C07U

static const SK_WS_U8 mSkocGuidBytes[16] = {
  0x53, 0x4B, 0x4F, 0x43, 0x81, 0x52, 0x4C, 0x4F,
  0x91, 0xC8, 0xD5, 0xD5, 0x4F, 0x8B, 0x3B, 0x22
};

static SK_WS_U16
ReadLe16 (
  const SK_WS_U8  *Buf,
  size_t          Off
  )
{
  return (SK_WS_U16)((SK_WS_U16)Buf[Off] | ((SK_WS_U16)Buf[Off + 1] << 8));
}

static SK_WS_U32
ReadLe32 (
  const SK_WS_U8  *Buf,
  size_t          Off
  )
{
  return (SK_WS_U32)Buf[Off]
         | ((SK_WS_U32)Buf[Off + 1] << 8)
         | ((SK_WS_U32)Buf[Off + 2] << 16)
         | ((SK_WS_U32)Buf[Off + 3] << 24);
}

static SK_WS_U64
ReadLe64 (
  const SK_WS_U8  *Buf,
  size_t          Off
  )
{
  return (SK_WS_U64)ReadLe32 (Buf, Off)
         | ((SK_WS_U64)ReadLe32 (Buf, Off + 4) << 32);
}

static int
CheckedAddU64 (
  SK_WS_U64  A,
  SK_WS_U64  B,
  SK_WS_U64  *Out
  )
{
  if (A > (~(SK_WS_U64)0ULL) - B) {
    return 0;
  }
  *Out = A + B;
  return 1;
}

static int
RangesOverlap (
  SK_WS_U64  AStart,
  SK_WS_U64  AEnd,
  SK_WS_U64  BStart,
  SK_WS_U64  BEnd
  )
{
  return (AStart < BEnd) && (BStart < AEnd);
}

static int
OverlapsAnyOccupied (
  SK_WS_U64            CandStart,
  SK_WS_U64            CandEnd,
  const SK_PHYS_RANGE  *Occupied,
  size_t               OccupiedCount
  )
{
  size_t     Idx;
  SK_WS_U64  OccEnd;

  for (Idx = 0; Idx < OccupiedCount; ++Idx) {
    if (Occupied[Idx].Length == 0) {
      continue;
    }
    if (!CheckedAddU64 (Occupied[Idx].Base, Occupied[Idx].Length, &OccEnd)) {
      return 1;
    }
    if (RangesOverlap (CandStart, CandEnd, Occupied[Idx].Base, OccEnd)) {
      return 1;
    }
  }
  return 0;
}

static void
SortIntervals (
  SK_PHYS_RANGE  *Items,
  size_t         Count
  )
{
  size_t         I;
  size_t         J;
  SK_PHYS_RANGE  Key;

  for (I = 1; I < Count; ++I) {
    Key = Items[I];
    J   = I;
    while (J > 0) {
      SK_PHYS_RANGE  Prev = Items[J - 1];
      if ((Prev.Base < Key.Base) || ((Prev.Base == Key.Base) && (Prev.Length <= Key.Length))) {
        break;
      }
      Items[J] = Prev;
      --J;
    }
    Items[J] = Key;
  }
}

/* Verifies that `[TargetBase, TargetEnd)` is 100% covered by the union of `Occupied[0..Count)`. */
static int
RangeFullyCoveredByOccupied (
  SK_WS_U64            TargetBase,
  SK_WS_U64            TargetEnd,
  const SK_PHYS_RANGE  *Occupied,
  size_t               OccupiedCount
  )
{
  SK_PHYS_RANGE  Overlapping[SK_WS_MAX_OCCUPIED];
  size_t         OvCount = 0;
  size_t         I;
  SK_WS_U64      Cursor;

  if (TargetEnd <= TargetBase) {
    return 0;
  }
  for (I = 0; I < OccupiedCount; ++I) {
    SK_WS_U64  OccEnd;
    if ((Occupied[I].Length == 0) || !CheckedAddU64 (Occupied[I].Base, Occupied[I].Length, &OccEnd)) {
      return 0;
    }
    if (RangesOverlap (TargetBase, TargetEnd, Occupied[I].Base, OccEnd)) {
      SK_WS_U64  S = (Occupied[I].Base > TargetBase) ? Occupied[I].Base : TargetBase;
      SK_WS_U64  E = (OccEnd < TargetEnd) ? OccEnd : TargetEnd;
      Overlapping[OvCount].Base   = S;
      Overlapping[OvCount].Length = E - S;
      ++OvCount;
    }
  }
  if (OvCount == 0) {
    return 0;
  }
  SortIntervals (Overlapping, OvCount);
  Cursor = TargetBase;
  for (I = 0; I < OvCount; ++I) {
    SK_WS_U64  OStart = Overlapping[I].Base;
    SK_WS_U64  OEnd   = OStart + Overlapping[I].Length;
    if (OStart > Cursor) {
      return 0;
    }
    if (OEnd > Cursor) {
      Cursor = OEnd;
    }
    if (Cursor >= TargetEnd) {
      return 1;
    }
  }
  return Cursor >= TargetEnd;
}

static void
ConsiderFreeInterval (
  SK_WS_U64      FreeStart,
  SK_WS_U64      FreeEnd,
  SK_WS_U64      RequiredSize,
  SK_WS_U64      MaxEnd,
  int            *HasBest,
  SK_PHYS_RANGE  *BestRange,
  SK_WS_U64      *BestEnd
  )
{
  SK_WS_U64  ClampedEnd;
  SK_WS_U64  FreeLen;
  SK_WS_U64  CandStart;
  SK_WS_U64  CandEnd;

  ClampedEnd = (FreeEnd < MaxEnd) ? FreeEnd : MaxEnd;
  if (ClampedEnd <= FreeStart) {
    return;
  }
  FreeLen = ClampedEnd - FreeStart;
  if (FreeLen < RequiredSize) {
    return;
  }
  CandStart = (ClampedEnd - RequiredSize) & ~0xFFFULL;
  if (CandStart < FreeStart) {
    return;
  }
  if (!CheckedAddU64 (CandStart, RequiredSize, &CandEnd)) {
    return;
  }
  if (!(*HasBest) || (CandEnd > *BestEnd)) {
    *HasBest          = 1;
    BestRange->Base   = CandStart;
    BestRange->Length = RequiredSize;
    *BestEnd          = CandEnd;
  }
}

int
SkSelectEdk2Workspace (
  const SK_PHYS_RANGE  *Resources,
  size_t               ResourceCount,
  const SK_PHYS_RANGE  *Occupied,
  size_t               OccupiedCount,
  SK_PHYS_RANGE        HobPool,
  SK_WS_U64            RequiredSize,
  SK_WS_U64            MaxEnd,
  SK_PHYS_RANGE        *OutRange
  )
{
  SK_WS_U64      HobEnd;
  SK_WS_U64      ContBase;
  SK_WS_U64      ContEnd;
  int            FoundCont;
  size_t         I;
  SK_WS_U64      AboveEnd;
  int            HasBest;
  SK_PHYS_RANGE  BestRange;
  SK_WS_U64      BestEnd;
  SK_PHYS_RANGE  ClampedOcc[SK_WS_MAX_OCCUPIED + 1U];

  if ((Resources == NULL) || (OutRange == NULL) || (ResourceCount == 0) ||
      (RequiredSize == 0) || ((RequiredSize & 0xFFFULL) != 0) ||
      (HobPool.Length == 0) || ((HobPool.Base & 0xFFFULL) != 0) ||
      ((HobPool.Length & 0xFFFULL) != 0))
  {
    return SK_WS_ERR_INVALID_ARG;
  }
  if ((OccupiedCount > 0) && (Occupied == NULL)) {
    return SK_WS_ERR_INVALID_ARG;
  }
  if ((ResourceCount > SK_WS_MAX_RESOURCES) || (OccupiedCount > SK_WS_MAX_OCCUPIED)) {
    return SK_WS_ERR_CAPACITY;
  }
  if (!CheckedAddU64 (HobPool.Base, HobPool.Length, &HobEnd)) {
    return SK_WS_ERR_INVALID_ARG;
  }

  /* Validate EVERY occupied interval upfront so Steps 1, 2, and 3 behave identically (R7-P1-11). */
  for (I = 0; I < OccupiedCount; ++I) {
    SK_WS_U64  OccEnd;
    if ((Occupied[I].Length == 0) || !CheckedAddU64 (Occupied[I].Base, Occupied[I].Length, &OccEnd)) {
      return SK_WS_ERR_INVALID_ARG;
    }
  }

  /* Validate EVERY resource descriptor upfront BEFORE locating FoundCont (R8-P1-06: prevents
     unchecked endpoint arithmetic in Step 3 on malformed trailing descriptors!). */
  for (I = 0; I < ResourceCount; ++I) {
    SK_WS_U64  ResEnd;
    if ((Resources[I].Length == 0) || !CheckedAddU64 (Resources[I].Base, Resources[I].Length, &ResEnd)) {
      return SK_WS_ERR_INVALID_ARG;
    }
  }

  /* Locate the tested SystemMemory descriptor containing HobPool. */
  FoundCont = 0;
  ContBase  = 0;
  ContEnd   = 0;
  for (I = 0; I < ResourceCount; ++I) {
    SK_WS_U64  ResEnd = Resources[I].Base + Resources[I].Length;
    if ((HobPool.Base >= Resources[I].Base) && (HobEnd <= ResEnd)) {
      FoundCont = 1;
      ContBase  = Resources[I].Base;
      ContEnd   = ResEnd;
      break;
    }
  }
  if (!FoundCont) {
    return SK_WS_ERR_NO_CONTAINING_DESC;
  }

  /* Step 1: Immediately above PHIT pool inside containing descriptor (<= MaxEnd). */
  if (CheckedAddU64 (HobEnd, RequiredSize, &AboveEnd) &&
      (AboveEnd <= ContEnd) &&
      (AboveEnd <= MaxEnd) &&
      !OverlapsAnyOccupied (HobEnd, AboveEnd, Occupied, OccupiedCount))
  {
    OutRange->Base   = HobEnd;
    OutRange->Length = RequiredSize;
    return SK_WS_OK;
  }

  /* Step 2: Immediately below PHIT pool inside containing descriptor (<= MaxEnd). */
  if ((HobPool.Base <= MaxEnd) && (HobPool.Base >= RequiredSize)) {
    SK_WS_U64  BelowStart = HobPool.Base - RequiredSize;
    if ((BelowStart >= ContBase) &&
        !OverlapsAnyOccupied (BelowStart, HobPool.Base, Occupied, OccupiedCount))
    {
      OutRange->Base   = BelowStart;
      OutRange->Length = RequiredSize;
      return SK_WS_OK;
    }
  }

  /* Step 3: Subtract all occupied ranges AND HobPool independently from every SystemMemory descriptor. */
  HasBest          = 0;
  BestRange.Base   = 0;
  BestRange.Length = 0;
  BestEnd          = 0;

  for (I = 0; I < ResourceCount; ++I) {
    SK_WS_U64  ResBase = Resources[I].Base;
    SK_WS_U64  ResEnd  = ResBase + Resources[I].Length;
    size_t     OccCountForRes;
    size_t     J;
    SK_WS_U64  Cursor;

    OccCountForRes = 0;
    for (J = 0; J < OccupiedCount; ++J) {
      SK_WS_U64  OccEnd = Occupied[J].Base + Occupied[J].Length;
      SK_WS_U64  S;
      SK_WS_U64  E;
      if (!RangesOverlap (ResBase, ResEnd, Occupied[J].Base, OccEnd)) {
        continue;
      }
      S = (Occupied[J].Base > ResBase) ? Occupied[J].Base : ResBase;
      E = (OccEnd < ResEnd) ? OccEnd : ResEnd;
      ClampedOcc[OccCountForRes].Base   = S;
      ClampedOcc[OccCountForRes].Length = E - S;
      ++OccCountForRes;
    }
    /* Always independently exclude HobPool even if raw caller omitted it (R7-P0-04). */
    if (RangesOverlap (ResBase, ResEnd, HobPool.Base, HobEnd)) {
      SK_WS_U64  S = (HobPool.Base > ResBase) ? HobPool.Base : ResBase;
      SK_WS_U64  E = (HobEnd < ResEnd) ? HobEnd : ResEnd;
      ClampedOcc[OccCountForRes].Base   = S;
      ClampedOcc[OccCountForRes].Length = E - S;
      ++OccCountForRes;
    }

    SortIntervals (ClampedOcc, OccCountForRes);

    Cursor = ResBase;
    for (J = 0; J < OccCountForRes; ++J) {
      SK_WS_U64  OStart = ClampedOcc[J].Base;
      SK_WS_U64  OEnd   = OStart + ClampedOcc[J].Length;
      if (OStart > Cursor) {
        ConsiderFreeInterval (Cursor, OStart, RequiredSize, MaxEnd, &HasBest, &BestRange, &BestEnd);
      }
      if (OEnd > Cursor) {
        Cursor = OEnd;
      }
    }
    if (Cursor < ResEnd) {
      ConsiderFreeInterval (Cursor, ResEnd, RequiredSize, MaxEnd, &HasBest, &BestRange, &BestEnd);
    }
  }

  if (!HasBest) {
    return SK_WS_ERR_NO_WORKSPACE;
  }

  *OutRange = BestRange;
  return SK_WS_OK;
}

static int
GuidEquals (
  const SK_WS_U8  *A,
  const SK_WS_U8  *B
  )
{
  size_t  I;
  for (I = 0; I < 16; ++I) {
    if (A[I] != B[I]) {
      return 0;
    }
  }
  return 1;
}

int
SkSelectWorkspaceFromHobBytes (
  const SK_WS_U8  *HobBytes,
  size_t          HobLen,
  SK_WS_U64       RequiredSize,
  SK_WS_U64       MaxEnd,
  SK_PHYS_RANGE   *OutRange
  )
{
  SK_PHYS_RANGE  Resources[SK_WS_MAX_RESOURCES];
  SK_PHYS_RANGE  Occupied[SK_WS_MAX_OCCUPIED];
  SK_PHYS_RANGE  MemAllocs[SK_WS_MAX_OCCUPIED];
  size_t         ResourceCount = 0;
  size_t         OccupiedCount = 0;
  size_t         AllocCount    = 0;
  int            SawSkoc       = 0;
  int            SawEnd        = 0;
  SK_WS_U64      MemTop;
  SK_WS_U64      MemBottom;
  SK_WS_U64      FreeTop;
  SK_WS_U64      FreeBottom;
  SK_WS_U64      EndPtr;
  SK_PHYS_RANGE  HobPool;
  size_t         Off = 0;
  size_t         I;

  if ((HobBytes == NULL) || (OutRange == NULL) || (HobLen < 64) || ((HobLen & 7U) != 0)) {
    return SK_WS_ERR_MALFORMED_HOB;
  }

  /* Validate full PHIT header & pointer ordering matching Rust decode_edk2_hob_list (R7-P1-11). */
  if ((ReadLe16 (HobBytes, 0) != EFI_HOB_TYPE_HANDOFF) ||
      (ReadLe16 (HobBytes, 2) != 56U) ||
      (ReadLe32 (HobBytes, 4) != 0U) ||
      (ReadLe32 (HobBytes, 8) != EFI_HOB_HANDOFF_VERSION))
  {
    return SK_WS_ERR_MALFORMED_HOB;
  }

  MemTop     = ReadLe64 (HobBytes, 16);
  MemBottom  = ReadLe64 (HobBytes, 24);
  FreeTop    = ReadLe64 (HobBytes, 32);
  FreeBottom = ReadLe64 (HobBytes, 40);
  EndPtr     = ReadLe64 (HobBytes, 48);

  if (!((MemBottom < EndPtr) &&
        (EndPtr < FreeBottom) &&
        (FreeBottom <= FreeTop) &&
        (FreeTop <= MemTop)))
  {
    return SK_WS_ERR_MALFORMED_HOB;
  }

  HobPool.Base   = MemBottom;
  HobPool.Length = MemTop - MemBottom;

  while (Off + 8 <= HobLen) {
    SK_WS_U16  Type = ReadLe16 (HobBytes, Off);
    SK_WS_U16  Len  = ReadLe16 (HobBytes, Off + 2);
    SK_WS_U32  Rsv  = ReadLe32 (HobBytes, Off + 4);
    size_t     NextOff;

    if ((Rsv != 0U) || (Len < 8U) || ((Len & 7U) != 0U) || ((size_t)Len > HobLen - Off)) {
      return SK_WS_ERR_MALFORMED_HOB;
    }
    NextOff = Off + (size_t)Len;

    if (Type == EFI_HOB_TYPE_HANDOFF) {
      if (Off != 0U) {
        return SK_WS_ERR_MALFORMED_HOB;
      }
    } else if (Type == EFI_HOB_TYPE_MEMORY_ALLOCATION) {
      SK_WS_U64  AllocBase;
      SK_WS_U64  AllocLen;
      SK_WS_U64  AllocEnd;

      if (Len != 48U) {
        return SK_WS_ERR_MALFORMED_HOB;
      }
      AllocBase = ReadLe64 (HobBytes, Off + 24);
      AllocLen  = ReadLe64 (HobBytes, Off + 32);
      if ((AllocLen == 0) || ((AllocBase & 0xFFFULL) != 0) || ((AllocLen & 0xFFFULL) != 0) ||
          !CheckedAddU64 (AllocBase, AllocLen, &AllocEnd))
      {
        return SK_WS_ERR_MALFORMED_HOB;
      }
      if (AllocCount >= SK_WS_MAX_OCCUPIED) {
        return SK_WS_ERR_CAPACITY;
      }
      MemAllocs[AllocCount].Base   = AllocBase;
      MemAllocs[AllocCount].Length = AllocLen;
      ++AllocCount;
    } else if (Type == EFI_HOB_TYPE_RESOURCE_DESCRIPTOR) {
      SK_WS_U32  ResType;
      SK_WS_U32  ResAttr;
      SK_WS_U64  ResBase;
      SK_WS_U64  ResLen;
      SK_WS_U64  ResEnd;

      if (Len != 48U) {
        return SK_WS_ERR_MALFORMED_HOB;
      }
      ResType = ReadLe32 (HobBytes, Off + 24);
      ResAttr = ReadLe32 (HobBytes, Off + 28);
      if (ResType == EFI_RESOURCE_SYSTEM_MEMORY) {
        if (ResAttr != SK_SYSTEM_MEMORY_ATTR) {
          return SK_WS_ERR_MALFORMED_HOB;
        }
        ResBase = ReadLe64 (HobBytes, Off + 32);
        ResLen  = ReadLe64 (HobBytes, Off + 40);
        if ((ResLen == 0) || ((ResBase & 0xFFFULL) != 0) || ((ResLen & 0xFFFULL) != 0) ||
            !CheckedAddU64 (ResBase, ResLen, &ResEnd))
        {
          return SK_WS_ERR_MALFORMED_HOB;
        }
        if (ResourceCount >= SK_WS_MAX_RESOURCES) {
          return SK_WS_ERR_CAPACITY;
        }
        Resources[ResourceCount].Base   = ResBase;
        Resources[ResourceCount].Length = ResLen;
        ++ResourceCount;
      }
    } else if (Type == EFI_HOB_TYPE_GUID_EXTENSION) {
      if (Len < 24U) {
        return SK_WS_ERR_MALFORMED_HOB;
      }
      if (GuidEquals (&HobBytes[Off + 8], mSkocGuidBytes)) {
        const SK_WS_U8  *Payload    = &HobBytes[Off + 24];
        size_t          PayloadLen  = (size_t)Len - 24U;
        SK_WS_U16       Ver;
        SK_WS_U16       Rsv0;
        SK_WS_U32       Count;
        SK_WS_U32       Rsv1;
        size_t          ExpectedLen;
        SK_WS_U32       Idx;

        if (SawSkoc || (PayloadLen < 16U)) {
          return SK_WS_ERR_MALFORMED_HOB;
        }
        if ((Payload[0] != SIDEKERNEL_OCCUPIED_MAGIC_0) ||
            (Payload[1] != SIDEKERNEL_OCCUPIED_MAGIC_1) ||
            (Payload[2] != SIDEKERNEL_OCCUPIED_MAGIC_2) ||
            (Payload[3] != SIDEKERNEL_OCCUPIED_MAGIC_3))
        {
          return SK_WS_ERR_MALFORMED_HOB;
        }
        Ver   = ReadLe16 (Payload, 4);
        Rsv0  = ReadLe16 (Payload, 6);
        Count = ReadLe32 (Payload, 8);
        Rsv1  = ReadLe32 (Payload, 12);
        if ((Ver != SIDEKERNEL_OCCUPIED_VERSION) || (Rsv0 != 0U) || (Rsv1 != 0U) || (Count == 0U)) {
          return SK_WS_ERR_MALFORMED_HOB;
        }
        if (Count > SK_WS_MAX_OCCUPIED) {
          return SK_WS_ERR_CAPACITY;
        }
        ExpectedLen = 16U + (size_t)Count * 24U;
        if (PayloadLen != ExpectedLen) {
          return SK_WS_ERR_MALFORMED_HOB;
        }
        for (Idx = 0; Idx < Count; ++Idx) {
          size_t     RecOff    = 16U + (size_t)Idx * 24U;
          SK_WS_U64  Base      = ReadLe64 (Payload, RecOff);
          SK_WS_U64  EntryLen  = ReadLe64 (Payload, RecOff + 8);
          SK_WS_U32  OwnerKind = ReadLe32 (Payload, RecOff + 16);
          SK_WS_U32  Flags     = ReadLe32 (Payload, RecOff + 20);
          SK_WS_U64  EntryEnd;

          if ((EntryLen == 0) || ((Base & 0xFFFULL) != 0) || ((EntryLen & 0xFFFULL) != 0) ||
              !CheckedAddU64 (Base, EntryLen, &EntryEnd) ||
              (OwnerKind < SKOC_OWNER_HOB_POOL) || (OwnerKind > SKOC_OWNER_PCI_OPTION_ROM) ||
              (Flags != 0U))
          {
            return SK_WS_ERR_MALFORMED_HOB;
          }
          Occupied[OccupiedCount].Base   = Base;
          Occupied[OccupiedCount].Length = EntryLen;
          ++OccupiedCount;
        }
        SawSkoc = 1;
      }
    } else if (Type == EFI_HOB_TYPE_END_OF_HOB_LIST) {
      SK_WS_U64  ActualEnd;
      SK_WS_U64  ActualFreeBottom;

      if ((Len != 8U) || (NextOff != HobLen)) {
        return SK_WS_ERR_MALFORMED_HOB;
      }
      if (!CheckedAddU64 (MemBottom, (SK_WS_U64)Off, &ActualEnd) ||
          !CheckedAddU64 (ActualEnd, 8ULL, &ActualFreeBottom) ||
          (ActualEnd != EndPtr) ||
          (ActualFreeBottom != FreeBottom))
      {
        return SK_WS_ERR_MALFORMED_HOB;
      }
      SawEnd = 1;
      break;
    }

    Off = NextOff;
  }

  if (!SawEnd) {
    return SK_WS_ERR_MALFORMED_HOB;
  }
  if (!SawSkoc) {
    return SK_WS_ERR_MISSING_SKOC;
  }

  /* R8-P1-06: Match Rust simulate_efi_memory_map invariants — reject overlapping SystemMemory
     descriptors, overlapping MemoryAllocation HOBs, and unbacked MemoryAllocation HOBs! */
  {
    size_t  J;
    for (I = 0; I < ResourceCount; ++I) {
      SK_WS_U64  REndI = Resources[I].Base + Resources[I].Length;
      for (J = I + 1U; J < ResourceCount; ++J) {
        SK_WS_U64  REndJ = Resources[J].Base + Resources[J].Length;
        if (RangesOverlap (Resources[I].Base, REndI, Resources[J].Base, REndJ)) {
          return SK_WS_ERR_MALFORMED_HOB;
        }
      }
    }
    for (I = 0; I < AllocCount; ++I) {
      SK_WS_U64  AEndI  = MemAllocs[I].Base + MemAllocs[I].Length;
      int        Backed = 0;
      for (J = I + 1U; J < AllocCount; ++J) {
        SK_WS_U64  AEndJ = MemAllocs[J].Base + MemAllocs[J].Length;
        if (RangesOverlap (MemAllocs[I].Base, AEndI, MemAllocs[J].Base, AEndJ)) {
          return SK_WS_ERR_MALFORMED_HOB;
        }
      }
      for (J = 0; J < ResourceCount; ++J) {
        SK_WS_U64  REndJ = Resources[J].Base + Resources[J].Length;
        if ((MemAllocs[I].Base >= Resources[J].Base) && (AEndI <= REndJ)) {
          Backed = 1;
          break;
        }
      }
      if (!Backed) {
        return SK_WS_ERR_MALFORMED_HOB;
      }
    }
  }

  /* R7-P0-04: Reject inconsistent SKOC omitting HobPool or ANY typed MemoryAllocation HOB! */
  if (!RangeFullyCoveredByOccupied (MemBottom, MemTop, Occupied, OccupiedCount)) {
    return SK_WS_ERR_INCONSISTENT_SKOC;
  }
  for (I = 0; I < AllocCount; ++I) {
    SK_WS_U64  ABase = MemAllocs[I].Base;
    SK_WS_U64  AEnd  = ABase + MemAllocs[I].Length;
    if (!RangeFullyCoveredByOccupied (ABase, AEnd, Occupied, OccupiedCount)) {
      return SK_WS_ERR_INCONSISTENT_SKOC;
    }
  }

  return SkSelectEdk2Workspace (
           Resources,
           ResourceCount,
           Occupied,
           OccupiedCount,
           HobPool,
           RequiredSize,
           MaxEnd,
           OutRange
           );
}
