/*
 * SideKernel Stage 3 QEMU TCG Multikernel Handoff Shim (`-smp 3`, `-kernel shim64_stage3.elf`).
 *
 * Supports two compile-time APIC handoff modes:
 *   - Default (xAPIC MMIO): same as Stage 2, plus atomic broadcast-SIPI detection.
 *   - `-DSTAGE3_X2APIC=1`: Emulates a modern bare-metal Linux host running in hardware
 *     x2APIC mode (`IA32_APIC_BASE.EXTD = 1`) BEFORE SideKernel partition launch:
 *       1. Host CPU 0 wakes CPU 2 briefly via trampoline at 0x0000_7000 so CPU 2
 *          enables `IA32_APIC_BASE.EXTD = 1` + x2APIC SVR `0x80F = 0x1FF` and parks
 *          in `cli; hlt` (exact mirror of an offlined Linux AP in x2APIC mode).
 *       2. Host CPU 0 enables x2APIC on itself (`MSR 0x1B |= 0xC00`, `MSR 0x80F = 0x1FF`).
 *       3. Host CPU 0 sends directed x2APIC INIT + SIPI (`MSR 0x830`, dest = APIC ID 1)
 *          strictly to Partition BSP (CPU 1) at 0x0000_8000.
 *       4. CPU 1 enables x2APIC (`MSR 0x1B |= 0xC00`, `MSR 0x80F = 0x1FF`) BEFORE
 *          calling `SideKernelPayload.elf`, exercising every Patch 0004 constant-ECX
 *          x2APIC `wrmsr` (`0x80B`, `0x80F`, `0x830` masked, `0x832..0x83E`).
 *
 * Sentinel page at physical `0x7F20_1000`:
 *   +0x00: "HOST" (0x54534F48)
 *   +0x04: host_undisturbed (1)
 *   +0x08: cpu1_entered (atomic increment; MUST be 1)
 *   +0x0C: cpu2_x2apic_ready (1 in STAGE3_X2APIC mode, 0 in xAPIC mode)
 *   +0x10: cpu0_apic_base_lo (rdmsr 0x1B low32)
 *   +0x14: cpu1_apic_base_lo (rdmsr 0x1B low32 before entering SideKernelPayload)
 *   +0x18: cpu2_apic_base_lo (rdmsr 0x1B low32 after prep in STAGE3_X2APIC mode)
 */

.set MB_MAGIC,        0x1BADB002
.set MB_FLAGS,        0x00000000
.set MB_CHECKSUM,     -(MB_MAGIC + MB_FLAGS)
.set BOOT_PARAMS,     0x4010F000
.set HOST_SENTINEL,   0x7F201000
.set CPU2_TRAMP_PHYS, 0x00007000
.set TRAMP_PHYS,      0x00008000
.set LAPIC_BASE,      0xFEE00000
.set LAPIC_ICR_LOW,   (LAPIC_BASE + 0x300)
.set LAPIC_ICR_HIGH,  (LAPIC_BASE + 0x310)
.set LAPIC_SVR,       (LAPIC_BASE + 0x0F0)
.set MSR_APIC_BASE,   0x0000001B
.set MSR_X2APIC_SVR,  0x0000080F
.set MSR_X2APIC_ICR,  0x00000830

.section .multiboot, "a"
.align 4
    .long MB_MAGIC
    .long MB_FLAGS
    .long MB_CHECKSUM

.section .text
.code32
.global _start
_start:
    cli
    cld
    movl $tmp_stack_top, %esp

    /* 0. Mask legacy 8259A PIC (matches host Linux early boot) */
    movb $0xFF, %al
    outb %al, $0xA1
    outb %al, $0x21

    /* 1. Program Q35 MCH PCIEXBAR (00:00.0 offset 0x60 = 0xE000_0001, 0x64 = 0) */
    movl $0x80000064, %eax
    movw $0x0CF8, %dx
    outl %eax, %dx
    xorl %eax, %eax
    movw $0x0CFC, %dx
    outl %eax, %dx

    movl $0x80000060, %eax
    movw $0x0CF8, %dx
    outl %eax, %dx
    movl $0xE0000001, %eax
    movw $0x0CFC, %dx
    outl %eax, %dx

    /* 2. Program Q35 PCIe Root Port 00:02.0 (Bus 0 -> Bus 1..1, MMIO 0xD000_0000..0xD1FF_FFFF) */
    movl $0x80001018, %eax
    movw $0x0CF8, %dx
    outl %eax, %dx
    movl $0x00010100, %eax
    movw $0x0CFC, %dx
    outl %eax, %dx

    movl $0x80001020, %eax
    movw $0x0CF8, %dx
    outl %eax, %dx
    movl $0xD1F0D000, %eax
    movw $0x0CFC, %dx
    outl %eax, %dx

    movl $0x80001024, %eax
    movw $0x0CF8, %dx
    outl %eax, %dx
    movl $0x0000FFF0, %eax
    movw $0x0CFC, %dx
    outl %eax, %dx

    movl $0x80001004, %eax
    movw $0x0CF8, %dx
    outl %eax, %dx
    movl $0x00000006, %eax
    movw $0x0CFC, %dx
    outl %eax, %dx

    /* 3. Program isolated NVMe controller 01:00.0 (BAR0 = 0xD000_0000, CMD = MSE | BME) */
    movl $0x80010010, %eax
    movw $0x0CF8, %dx
    outl %eax, %dx
    movl $0xD0000000, %eax
    movw $0x0CFC, %dx
    outl %eax, %dx

    movl $0x80010014, %eax
    movw $0x0CF8, %dx
    outl %eax, %dx
    xorl %eax, %eax
    movw $0x0CFC, %dx
    outl %eax, %dx

    movl $0x80010004, %eax
    movw $0x0CF8, %dx
    outl %eax, %dx
    movl $0x00000006, %eax
    movw $0x0CFC, %dx
    outl %eax, %dx

    /* 4. Initialize host CPU 0 sentinel page */
    movl $HOST_SENTINEL, %edi
    movl $0x54534F48, 0(%edi)   /* "HOST" */
    movl $1, 4(%edi)            /* undisturbed = 1 */
    movl $0, 8(%edi)            /* cpu1_entered = 0 */
    movl $0, 12(%edi)           /* cpu2_x2apic_ready = 0 */
    movl $0, 16(%edi)           /* cpu0_apic_base_lo */
    movl $0, 20(%edi)           /* cpu1_apic_base_lo */
    movl $0, 24(%edi)           /* cpu2_apic_base_lo */

    /* Ensure host CPU 0 LAPIC is software-enabled (SVR bit 8) */
    movl $LAPIC_SVR, %edi
    movl (%edi), %eax
    orl  $0x100, %eax
    movl %eax, (%edi)

#ifdef STAGE3_X2APIC
    /* 4a. Enable x2APIC on CPU 0 (`MSR 0x1B |= EN | EXTD`, `MSR 0x80F = 0x1FF`) */
    movl $MSR_APIC_BASE, %ecx
    rdmsr
    orl  $0x00000C00, %eax
    wrmsr
    movl %eax, (HOST_SENTINEL + 16)

    movl $MSR_X2APIC_SVR, %ecx
    movl $0x000001FF, %eax
    xorl %edx, %edx
    wrmsr

    /* 4b. Pre-configure CPU 2 into x2APIC mode (vector 0x07 -> 0x0000_7000) so CPU 2
     *     matches an offlined bare-metal Linux AP with x2APIC already enabled. */
    movl $cpu2_prep_start, %esi
    movl $CPU2_TRAMP_PHYS, %edi
    movl $(cpu2_prep_end - cpu2_prep_start), %ecx
    rep movsb

    /* Directed x2APIC INIT to APIC ID 2 */
    movl $MSR_X2APIC_ICR, %ecx
    movl $2, %edx
    movl $0x00004500, %eax
    wrmsr
    movl $0x00040000, %ecx
10: pause
    decl %ecx
    jnz 10b

    /* Directed x2APIC SIPI to APIC ID 2 -> vector 0x07 (0x0000_7000) */
    movl $MSR_X2APIC_ICR, %ecx
    movl $2, %edx
    movl $0x00004607, %eax
    wrmsr

    /* Wait until CPU 2 reports x2APIC ready and parks */
11: pause
    cmpl $1, (HOST_SENTINEL + 12)
    jne 11b
#else
    movl $MSR_APIC_BASE, %ecx
    rdmsr
    movl %eax, (HOST_SENTINEL + 16)
#endif

    /* 5. Copy 16-bit partition-BSP trampoline to physical 0x0000_8000 */
    movl $ap_trampoline_start, %esi
    movl $TRAMP_PHYS, %edi
    movl $(ap_trampoline_end - ap_trampoline_start), %ecx
    rep movsb

#ifdef STAGE3_X2APIC
    /* 6. Send directed x2APIC INIT + SIPI (MSR 0x830) strictly to APIC ID 1 */
    movl $MSR_X2APIC_ICR, %ecx
    movl $1, %edx
    movl $0x00004500, %eax
    wrmsr
    movl $0x00040000, %ecx
1:  pause
    decl %ecx
    jnz 1b

    movl $MSR_X2APIC_ICR, %ecx
    movl $1, %edx
    movl $0x00004608, %eax
    wrmsr
    movl $0x00020000, %ecx
2:  pause
    decl %ecx
    jnz 2b
#else
    /* 6. Send directed xAPIC INIT + SIPI strictly to APIC ID 1 (NO_SHORTHAND = 0b00) */
    movl $0x01000000, (LAPIC_ICR_HIGH)
    movl $0x00004500, (LAPIC_ICR_LOW)
    movl $0x00040000, %ecx
1:  pause
    decl %ecx
    jnz 1b

    movl $0x01000000, (LAPIC_ICR_HIGH)
    movl $0x00004608, (LAPIC_ICR_LOW)
    movl $0x00020000, %ecx
2:  pause
    decl %ecx
    jnz 2b
#endif

    /* Host CPU 0 parks cleanly forever (zero SideKernel interference!) */
host_cpu0_park:
    cli
    hlt
    jmp host_cpu0_park

#ifdef STAGE3_X2APIC
/* ============================================================================
 * 16-bit Real Mode Trampoline for CPU 2 x2APIC pre-enable (`0x0000_7000`)
 * ============================================================================ */
.align 16
cpu2_prep_start:
.code16
    cli
    cld
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss

    lgdtl (CPU2_TRAMP_PHYS + (cpu2_gdt32_ptr - cpu2_prep_start))
    movl %cr0, %eax
    orl  $0x00000001, %eax
    movl %eax, %cr0

    .byte 0x66, 0xEA
    .long cpu2_prep_pm32
    .word 0x08

.align 8
cpu2_gdt32:
    .quad 0x0000000000000000
    .quad 0x00CF9A000000FFFF
    .quad 0x00CF92000000FFFF
cpu2_gdt32_end:

cpu2_gdt32_ptr:
    .word cpu2_gdt32_end - cpu2_gdt32 - 1
    .long CPU2_TRAMP_PHYS + (cpu2_gdt32 - cpu2_prep_start)
cpu2_prep_end:

.code32
cpu2_prep_pm32:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss

    /* Enable x2APIC on CPU 2 before SideKernel launches */
    movl $MSR_APIC_BASE, %ecx
    rdmsr
    orl  $0x00000C00, %eax
    wrmsr
    movl %eax, (HOST_SENTINEL + 24)

    movl $MSR_X2APIC_SVR, %ecx
    movl $0x000001FF, %eax
    xorl %edx, %edx
    wrmsr

    movl $1, (HOST_SENTINEL + 12)
cpu2_park_wait:
    cli
    hlt
    jmp cpu2_park_wait
#endif

/* ============================================================================
 * 16-bit Real Mode Trampoline copied to physical 0x0000_8000 (executed by CPU 1)
 * ============================================================================ */
.align 16
ap_trampoline_start:
.code16
    cli
    cld
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss

    lgdtl (TRAMP_PHYS + (tramp_gdt32_ptr - ap_trampoline_start))

    movl %cr0, %eax
    orl  $0x00000001, %eax      /* CR0.PE = 1 */
    movl %eax, %cr0

    .byte 0x66, 0xEA
    .long cpu1_pm32_entry
    .word 0x08

.align 8
tramp_gdt32:
    .quad 0x0000000000000000    /* 0x00: null */
    .quad 0x00CF9A000000FFFF    /* 0x08: 32-bit code (flat 4G) */
    .quad 0x00CF92000000FFFF    /* 0x10: 32-bit data (flat 4G) */
tramp_gdt32_end:

tramp_gdt32_ptr:
    .word tramp_gdt32_end - tramp_gdt32 - 1
    .long TRAMP_PHYS + (tramp_gdt32 - ap_trampoline_start)
ap_trampoline_end:

/* ============================================================================
 * Partition BSP (CPU 1) 32-bit -> 64-bit Long Mode handoff to SideKernelPayload
 * ============================================================================ */
.code32
cpu1_pm32_entry:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw %ax, %fs
    movw %ax, %gs

    /* Record CPU 1 entry atomically (any broadcast SIPI bumps above 1 and fails!) */
    lock incl (HOST_SENTINEL + 8)

#ifdef STAGE3_X2APIC
    /* Ensure CPU 1 enters SideKernelPayload with IA32_APIC_BASE.EXTD = 1 (and attempt
     * core-local BSP = 1 per Intel SDM Vol. 3A §10.4.4; QEMU TCG keeps bit 8 read-only
     * while bare-metal Intel CPUs accept R/W bit 8). Read back actual MSR value. */
    movl $MSR_APIC_BASE, %ecx
    rdmsr
    orl  $0x00000D00, %eax
    wrmsr
    rdmsr
    movl %eax, (HOST_SENTINEL + 20)

    movl $MSR_X2APIC_SVR, %ecx
    movl $0x000001FF, %eax
    xorl %edx, %edx
    wrmsr
#else
    movl $MSR_APIC_BASE, %ecx
    rdmsr
    orl  $0x00000900, %eax
    wrmsr
    rdmsr
    movl %eax, (HOST_SENTINEL + 20)
#endif

    lgdt gdt64_ptr

    movl (BOOT_PARAMS + 24), %eax
    movl %eax, %cr3

    /* CR4: PAE (bit 5) | OSFXSR (bit 9) | OSXMMEXCPT (bit 10) = 0x620 */
    movl %cr4, %eax
    orl  $0x00000620, %eax
    movl %eax, %cr4

    /* EFER: LME (bit 8) | NXE (bit 11) = 0x900 */
    movl $0xC0000080, %ecx
    rdmsr
    orl  $0x00000900, %eax
    wrmsr

    /* CR0: PG | WP | MP | PE; clear CD, NW, EM & TS */
    movl %cr0, %eax
    andl $0x9FFFFFF3, %eax
    orl  $0x80010003, %eax
    movl %eax, %cr0

    ljmp $0x08, $cpu1_long_mode_entry

.code64
cpu1_long_mode_entry:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    xorw %ax, %ax
    movw %ax, %fs
    movw %ax, %gs

    lidt empty_idt64_ptr(%rip)

    movq $BOOT_PARAMS, %rsi
    movq 0(%rsi), %rax          /* entry_phys */
    movq 8(%rsi), %rcx          /* MS x64 ABI arg1: hob_phys */
    movq 16(%rsi), %rsp         /* stack_top_phys */
    subq $0x20, %rsp            /* 32-byte MS x64 shadow space */

    call *%rax

cpu1_halt_forever:
    cli
    hlt
    jmp cpu1_halt_forever

.section .rodata
.align 16
gdt64:
    .quad 0x0000000000000000
    .quad 0x00AF9A000000FFFF
    .quad 0x00AF92000000FFFF
gdt64_end:

gdt64_ptr:
    .word gdt64_end - gdt64 - 1
    .long gdt64

.align 16
empty_idt64_ptr:
    .word 0
    .quad 0

.section .bss
.align 16
tmp_stack_bottom:
    .skip 4096
tmp_stack_top:
