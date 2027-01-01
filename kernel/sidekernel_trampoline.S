/* SPDX-License-Identifier: GPL-2.0 */
/*
 * SideKernel relocatable x86_64 SIPI trampoline stored in `.rodata` (copied to `< 0xA0000`).
 *
 * Supports 4 modes selected via `struct sk_tramp_params.mode` at `SIPI_PHYS + 0x0800 + 0x30`:
 *   0 (`SK_TRAMP_MODE_BSP_BOOT`):      Intel SDM §10.12.5.1 x2APIC -> Disabled -> xAPIC step-down,
 *                                      enable xAPIC SVR `0x1FF`, set `entered_flag = 1`, enter
 *                                      64-bit long mode, load zero-limit IDT & full 64-bit CR3,
 *                                      and call `SideKernelPayload.elf(hob_phys)`.
 *   1 (`SK_TRAMP_MODE_AP_STEPDOWN`):   Intel SDM §10.12.5.1 x2APIC -> Disabled -> xAPIC step-down,
 *                                      enable xAPIC SVR `0x1FF`, set `entered_flag = 1`, and halt
 *                                      cleanly waiting for EDK II / Windows `INIT-SIPI-SIPI`.
 *   2 (`SK_TRAMP_MODE_RETURN_X2APIC`): Re-enable `IA32_APIC_BASE.EXTD = 1` + `MSR_X2APIC_SVR = 0x1FF`,
 *                                      set `entered_flag = 1`, and halt cleanly before `add_cpu()`.
 *   3 (`SK_TRAMP_MODE_RETURN_XAPIC`):  Enable xAPIC SVR `0x1FF`, set `entered_flag = 1`, and halt
 *                                      cleanly before `add_cpu()` on xAPIC-mode hosts (R26-P0-04).
 *
 * Stored strictly in `.rodata` so Linux 6.12 `objtool` never misinterprets real-mode/32-bit
 * trampoline instructions as host kernel `.text`.
 */
#include <linux/linkage.h>

#define MSR_IA32_APICBASE 0x0000001B
#define MSR_X2APIC_SVR    0x0000080F
#define LAPIC_SVR_PHYS    0xFEE000F0
#define APIC_EN_BIT       0x00000800
#define APIC_EXTD_BIT     0x00000400

.section .rodata, "a"
.balign 16
SYM_DATA_START(sk_sipi_trampoline_start)
.code16
	cli
	cld
	movw %cs, %ax
	movw %ax, %ds
	movw %ax, %es
	movw %ax, %ss

	/* Linear base = CS << 4 in %ebx (relocatable to any 4 KiB page < 0xA0000) */
	xorl %ebx, %ebx
	movw %cs, %bx
	shll $4, %ebx

	/* Patch GDTR32 base and protected-mode far-jump target in-place */
	leal (sk_tramp_gdt32 - sk_sipi_trampoline_start)(%ebx), %eax
	movl %eax, (sk_tramp_gdt32_ptr - sk_sipi_trampoline_start + 2)

	leal (sk_tramp_pm32 - sk_sipi_trampoline_start)(%ebx), %eax
	movl %eax, (sk_tramp_pm32_jmp - sk_sipi_trampoline_start + 2)

	lgdtl (sk_tramp_gdt32_ptr - sk_sipi_trampoline_start)
	movl %cr0, %eax
	orl  $0x00000001, %eax
	movl %eax, %cr0

sk_tramp_pm32_jmp:
	.byte 0x66, 0xEA
	.long 0x00000000
	.word 0x0008

.balign 8
sk_tramp_gdt32:
	.quad 0x0000000000000000
	.quad 0x00CF9A000000FFFF
	.quad 0x00CF92000000FFFF
sk_tramp_gdt32_end:

sk_tramp_gdt32_ptr:
	.word sk_tramp_gdt32_end - sk_tramp_gdt32 - 1
	.long 0x00000000

.code32
sk_tramp_pm32:
	movw $0x10, %ax
	movw %ax, %ds
	movw %ax, %es
	movw %ax, %ss
	movw %ax, %fs
	movw %ax, %gs

	/* Dispatch based on params.mode (+0x0830) */
	movl (0x0800 + 0x30)(%ebx), %esi
	cmpl $2, %esi
	je sk_tramp_restore_x2apic
	cmpl $3, %esi
	je sk_tramp_return_xapic

	/* Modes 0 & 1: Intel SDM Vol. 3A §10.12.5.1 core-local x2APIC -> Disabled -> xAPIC */
	movl $MSR_IA32_APICBASE, %ecx
	rdmsr
	testl $APIC_EXTD_BIT, %eax
	jz sk_tramp_xapic_svr
	andl $(~(APIC_EN_BIT | APIC_EXTD_BIT)), %eax
	wrmsr
	orl  $APIC_EN_BIT, %eax
	wrmsr

sk_tramp_xapic_svr:
	movl $LAPIC_SVR_PHYS, %edi
	movl $0x000001FF, (%edi)

	/* Stage 17: Unlock core-local Intel HWP (0x774) or AMD CPPC (0xC00102B3) if populated. */
	movl (0x0800 + 0x34)(%ebx), %ecx
	testl %ecx, %ecx
	jz sk_tramp_guest_perf_done
	movl (0x0800 + 0x38)(%ebx), %eax
	movl (0x0800 + 0x3C)(%ebx), %edx
	wrmsr
sk_tramp_guest_perf_done:

	/* Signal completion/entry to host (`params.entered_flag = 1`) */
	movl $1, (0x0800 + 0x2C)(%ebx)

	/* Mode 1 (`SK_TRAMP_MODE_AP_STEPDOWN`): park cleanly in xAPIC waiting for OS SIPI */
	cmpl $1, %esi
	je sk_tramp_park32

	/* Mode 0 (`SK_TRAMP_MODE_BSP_BOOT`): transition into 64-bit long mode */
	leal (sk_tramp_gdt64 - sk_sipi_trampoline_start)(%ebx), %eax
	movl %eax, (sk_tramp_gdt64_ptr - sk_sipi_trampoline_start + 2)(%ebx)

	leal (sk_tramp_lm64 - sk_sipi_trampoline_start)(%ebx), %eax
	movl %eax, (sk_tramp_lm64_jmp - sk_sipi_trampoline_start + 1)(%ebx)

	lgdt (sk_tramp_gdt64_ptr - sk_sipi_trampoline_start)(%ebx)

	/* Load identity-mapped 4-level CR3 from params.cr3_phys (+0x18, validated < 4 GiB) */
	movl (0x0800 + 0x18)(%ebx), %eax
	movl %eax, %cr3

	/* Enable PAE + OSFXSR + OSXMMEXCPT and explicitly clear CR4.VMXE (bit 13, R41-P0-02). */
	movl %cr4, %eax
	andl $0xFFFFDFFF, %eax
	orl  $0x00000620, %eax
	movl %eax, %cr4

	/* Enable EFER.LME | EFER.NXE */
	movl $0xC0000080, %ecx
	rdmsr
	orl  $0x00000900, %eax
	wrmsr

	/* Enable CR0.PG | CR0.WP | CR0.PE | CR0.MP, clear CD/NW/EM/TS */
	movl %cr0, %eax
	andl $0x9FFFFFF3, %eax
	orl  $0x80010003, %eax
	movl %eax, %cr0

sk_tramp_lm64_jmp:
	.byte 0xEA
	.long 0x00000000
	.word 0x0008

sk_tramp_return_xapic:
	/* Mode 3 (`SK_TRAMP_MODE_RETURN_XAPIC`): restore HWP/CPPC, halt & ack before add_cpu() */
	movl $LAPIC_SVR_PHYS, %edi
	movl $0x000001FF, (%edi)
	movl (0x0800 + 0x34)(%ebx), %ecx
	testl %ecx, %ecx
	jz sk_tramp_ret_xapic_done
	movl (0x0800 + 0x38)(%ebx), %eax
	movl (0x0800 + 0x3C)(%ebx), %edx
	wrmsr
sk_tramp_ret_xapic_done:
	movl $1, (0x0800 + 0x2C)(%ebx)
	jmp sk_tramp_park32

sk_tramp_restore_x2apic:
	/* Mode 2 (`SK_TRAMP_MODE_RETURN_X2APIC`): restore x2APIC + HWP/CPPC before add_cpu() */
	movl $MSR_IA32_APICBASE, %ecx
	rdmsr
	orl  $(APIC_EN_BIT | APIC_EXTD_BIT), %eax
	wrmsr
	movl $MSR_X2APIC_SVR, %ecx
	movl $0x000001FF, %eax
	xorl %edx, %edx
	wrmsr
	movl (0x0800 + 0x34)(%ebx), %ecx
	testl %ecx, %ecx
	jz sk_tramp_ret_x2apic_done
	movl (0x0800 + 0x38)(%ebx), %eax
	movl (0x0800 + 0x3C)(%ebx), %edx
	wrmsr
sk_tramp_ret_x2apic_done:
	movl $1, (0x0800 + 0x2C)(%ebx)

sk_tramp_park32:
	cli
	hlt
	jmp sk_tramp_park32

.balign 8
sk_tramp_gdt64:
	.quad 0x0000000000000000
	.quad 0x00AF9A000000FFFF
	.quad 0x00AF92000000FFFF
sk_tramp_gdt64_end:

sk_tramp_gdt64_ptr:
	.word sk_tramp_gdt64_end - sk_tramp_gdt64 - 1
	.long 0x00000000

.balign 8
sk_tramp_empty_idt64_ptr:
	.word 0x0000
	.quad 0x0000000000000000

.code64
sk_tramp_lm64:
	movw $0x10, %ax
	movw %ax, %ds
	movw %ax, %es
	movw %ax, %ss
	xorw %ax, %ax
	movw %ax, %fs
	movw %ax, %gs

	/* Zero-extend SIPI linear base in %rbx -> params at %rbx + 0x0800 */
	movl %ebx, %ebx

	/* R26-P2-01: Install zero-limit 64-bit IDT so early SEC faults never read physical 0x0. */
	lidt (sk_tramp_empty_idt64_ptr - sk_sipi_trampoline_start)(%rbx)

	leaq 0x0800(%rbx), %rsi

	/* R26-P0-03 defense-in-depth: reload full 64-bit CR3 in long mode. */
	movq 0x18(%rsi), %rdx
	movq %rdx, %cr3

	movq 0x00(%rsi), %rax /* entry_phys */
	movq 0x08(%rsi), %rcx /* hob_phys (Microsoft x64 ABI 1st arg for SideKernelPayload) */
	movq 0x10(%rsi), %rsp /* stack_top_phys */
	subq $0x20, %rsp      /* 32-byte Microsoft x64 shadow space */
	call *%rax

sk_tramp_halt:
	cli
	hlt
	jmp sk_tramp_halt
SYM_DATA_END_LABEL(sk_sipi_trampoline_start, SYM_L_GLOBAL, sk_sipi_trampoline_end)
