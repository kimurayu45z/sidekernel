/*
 * SideKernel Stage 5B Child UEFI Application (`UNSIGNED.EFI` and `SIGNED.EFI`).
 *
 * Writes marker `0x534B3553` ("SK5S") to `0x7F20_0100` so the parent oracle and
 * host harness can prove whether `DxeImageVerificationLib` allowed execution.
 */

#include <stdint.h>

#define EFIAPI __attribute__((ms_abi))
#define EFI_SUCCESS 0ULL

#define CHILD_MARKER_PHYS 0x7F200100ULL
#define CHILD_MARKER_MAGIC 0x534B3553U /* "SK5S" */

uint64_t EFIAPI EfiMain(void *ImageHandle, void *SystemTable) {
  (void)ImageHandle;
  (void)SystemTable;
  volatile uint32_t *marker = (volatile uint32_t *)(uintptr_t)CHILD_MARKER_PHYS;
  *marker = CHILD_MARKER_MAGIC;
  __asm__ __volatile__("mfence" ::: "memory");
  return EFI_SUCCESS;
}
