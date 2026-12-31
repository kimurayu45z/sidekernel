/** @file
  Public header for SideKernel deterministic 3-step occupied-range-aware
  EDK II Universal Payload workspace selection (`Patch 0002`).
**/

#ifndef SIDEKERNEL_WORKSPACE_SELECTION_LIB_H_
#define SIDEKERNEL_WORKSPACE_SELECTION_LIB_H_

#ifdef SIDEKERNEL_HOST_TEST
#include <stddef.h>
#include <stdint.h>
typedef uint8_t  SK_WS_U8;
typedef uint16_t SK_WS_U16;
typedef uint32_t SK_WS_U32;
typedef uint64_t SK_WS_U64;
#else
#include <Base.h>
typedef UINT8  SK_WS_U8;
typedef UINT16 SK_WS_U16;
typedef UINT32 SK_WS_U32;
typedef UINT64 SK_WS_U64;
typedef UINTN  size_t;
#endif

#define SK_WS_OK                      0
#define SK_WS_ERR_INVALID_ARG        -1
#define SK_WS_ERR_MALFORMED_HOB      -2
#define SK_WS_ERR_MISSING_SKOC       -3
#define SK_WS_ERR_NO_CONTAINING_DESC -4
#define SK_WS_ERR_NO_WORKSPACE       -5
#define SK_WS_ERR_CAPACITY           -6
#define SK_WS_ERR_INCONSISTENT_SKOC  -7

#define SK_WS_MAX_RESOURCES          128U
#define SK_WS_MAX_OCCUPIED           256U

typedef struct {
  SK_WS_U64 Base;
  SK_WS_U64 Length;
} SK_PHYS_RANGE;

/**
  Selects a collision-free DXE workspace `[OutRange->Base, OutRange->Base + OutRange->Length)`
  matching Rust `sidekernel_payload::hob::select_edk2_workspace` bit-for-bit:
  - Step 1: immediately above `HobPool` within its containing tested SystemMemory descriptor (<= MaxEnd)
  - Step 2: immediately below `HobPool` within its containing tested SystemMemory descriptor (<= MaxEnd)
  - Step 3: subtract all `Occupied` intervals from every tested SystemMemory descriptor, clamp to
            `<= MaxEnd`, page-align down, and pick the candidate with the highest exclusive end.
**/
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
  );

/**
  Parses a raw PI HOB binary stream (PHIT + ResourceDescriptors + `SKOC` GUID HOB + End marker)
  and invokes `SkSelectEdk2Workspace` with zero heap allocation.
**/
int
SkSelectWorkspaceFromHobBytes (
  const SK_WS_U8  *HobBytes,
  size_t          HobLen,
  SK_WS_U64       RequiredSize,
  SK_WS_U64       MaxEnd,
  SK_PHYS_RANGE   *OutRange
  );

#endif /* SIDEKERNEL_WORKSPACE_SELECTION_LIB_H_ */
