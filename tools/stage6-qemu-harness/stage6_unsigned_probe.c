/*
 * SideKernel Stage 6C-2a Negative Pre-Seeded Secure Boot Probe.
 *
 * Deployed UNSIGNED as `\EFI\BOOT\BOOTX64.EFI` when pre-seeded `"SKNV"` NVRAM
 * already has `PK` + `KEK` + `db` enrolled (`SecureBoot == 1, SetupMode == 0`).
 *
 * `BdsDxe` + `DxeImageVerificationLib` MUST reject this binary BEFORE entry;
 * if `EfiMain` ever runs, it writes `"UNSG"` at `0x7F20_0000` so the test FAILS.
 */

#include <stdint.h>

#define EFIAPI __attribute__((ms_abi))
#define PROBE_PHYS 0x7F200000ULL

uint64_t EFIAPI EfiMain(void *ImageHandle, void *SystemTable) {
  (void)ImageHandle;
  (void)SystemTable;
  volatile uint8_t *p = (volatile uint8_t *)PROBE_PHYS;
  p[0] = 'U';
  p[1] = 'N';
  p[2] = 'S';
  p[3] = 'G';
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  for (;;) {
    __asm__ __volatile__("cli; hlt");
  }
}
