/*
 * SideKernel Stage 2 QEMU TCG Multikernel Handoff Shim (`-smp 3`, `-kernel shim64.elf`).
 *
 * Emulates the exact bare-metal host Linux -> SideKernel handoff on a 3-CPU Q35 machine:
 *   - CPU 0 (Host Linux Sentinel):
 *       1. Programs Q35 PCIEXBAR (00:00.0 reg 0x60 = 0xE000_0001, 256 MiB ECAM at 0xE000_0000)
 *       2. Programs Q35 Root Port 00:02.0 (Bus 0 -> Bus 1..1, MMIO 0xD000_0000..0xD1FF_FFFF)
 *       3. Programs isolated NVMe controller 01:00.0 (BAR0 = 0xD000_0000, CMD = MSE | BME)
 *       4. Copies the 16->32->64-bit partition-BSP trampoline to physical 0x0000_8000 (vector 0x08)
 *       5. Sends directed physical INIT-SIPI-SIPI strictly to APIC ID 1 (partition BSP)
 *       6. Writes sentinel "HOST" + count=1 at 0x7F20_1000 and parks in `cli; hlt`
 *          (if SideKernel ever emitted a broadcast IPI, CPU 0 would be disturbed!)
 *   - CPU 1 (Partition BSP, APIC ID 1):
 *       Wakes at 0x0000_8000 -> 32-bit PM -> 64-bit Long Mode using staged CR3 ->
 *       loads MS x64 ABI stack + RCX = hob_phys and calls SideKernelPayload.elf entry_phys.
 *   - CPU 2 (Partition AP, APIC ID 2):
 *       Stays halted until woken exclusively by SideKernel's patched CpuDxe/MpInitLib via MADT!
 */

.set MB_MAGIC,        0x1BADB002
.set MB_FLAGS,        0x00000000
.set MB_CHECKSUM,     -(MB_MAGIC + MB_FLAGS)
.set BOOT_PARAMS,     0x4010F000
.set HOST_SENTINEL,   0x7F201000
.set TRAMP_PHYS,      0x00008000
.set LAPIC_BASE,      0xFEE00000
.set LAPIC_ICR_LOW,   (LAPIC_BASE + 0x300)
.set LAPIC_ICR_HIGH,  (LAPIC_BASE + 0x310)
.set LAPIC_SVR,       (LAPIC_BASE + 0x0F0)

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

    /* 0. Mask legacy 8259A PIC (as host Linux does during early boot; prevents
     *    unmasked SeaBIOS IRQ0 Vector 0x08 from firing into partition CPUs). */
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

    /* 4. Copy 16-bit partition-BSP trampoline to physical 0x0000_8000 */
    movl $ap_trampoline_start, %esi
    movl $TRAMP_PHYS, %edi
    movl $(ap_trampoline_end - ap_trampoline_start), %ecx
    rep movsb

    /* 5. Mark host CPU 0 sentinel ("HOST", boot_count = 1) BEFORE launching CPU 1 */
    movl $HOST_SENTINEL, %edi
    movl $0x54534F48, 0(%edi)   /* "HOST" */
    movl $1, 4(%edi)            /* undisturbed flag = 1 */
    movl $0, 8(%edi)            /* cpu1_entered flag = 0 */

    /* Ensure host CPU 0 LAPIC is software-enabled (SVR bit 8) */
    movl $LAPIC_SVR, %edi
    movl (%edi), %eax
    orl  $0x100, %eax
    movl %eax, (%edi)

    /* Send directed INIT IPI strictly to APIC ID 1 (NO_SHORTHAND = 0b00) */
    movl $0x01000000, (LAPIC_ICR_HIGH)
    movl $0x00004500, (LAPIC_ICR_LOW)    /* INIT, Level=Assert, NoShorthand */
    movl $0x00040000, %ecx
1:  pause
    decl %ecx
    jnz 1b

    /* Send directed SIPI #1 strictly to APIC ID 1 -> vector 0x08 (0x0000_8000) */
    movl $0x01000000, (LAPIC_ICR_HIGH)
    movl $0x00004608, (LAPIC_ICR_LOW)    /* STARTUP, Vector=0x08, NoShorthand */
    movl $0x00020000, %ecx
2:  pause
    decl %ecx
    jnz 2b

    /* Host CPU 0 parks cleanly forever (zero SideKernel interference!) */
host_cpu0_park:
    cli
    hlt
    jmp host_cpu0_park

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

    /* Load 32-bit GDT descriptor at fixed offset inside TRAMP_PHYS */
    lgdtl (TRAMP_PHYS + (tramp_gdt32_ptr - ap_trampoline_start))

    movl %cr0, %eax
    orl  $0x00000001, %eax      /* CR0.PE = 1 */
    movl %eax, %cr0

    /* Far jump to 32-bit protected mode entry in high shim (.text at 0x0010_xxxx) */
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

    /* Record CPU 1 entry atomically on sentinel page (0x7F20_1008 += 1) so
     * any stray broadcast SIPI at vector 0x08 increments above 1 and fails. */
    lock incl (HOST_SENTINEL + 8)

    /* Load 64-bit GDT and staged CR3 from BOOT_PARAMS+24 */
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

    /* CR0: PG (bit 31) | WP (bit 16) | MP (bit 1) | PE (bit 0); clear CD, NW, EM & TS */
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

    /* Load zero-limit IDTR so CpuDxe allocates a clean partition-private IDT instead
     * of inheriting hardware-reset IDTR { Base = 0, Limit = 0xFFFF } over host page 0. */
    lidt empty_idt64_ptr(%rip)

    movq $BOOT_PARAMS, %rsi
    movq 0(%rsi), %rax          /* entry_phys */
    movq 8(%rsi), %rcx          /* MS x64 ABI arg1: BootloaderParameter = hob_phys */
    movq 16(%rsi), %rsp         /* stack_top_phys (16-byte aligned) */
    subq $0x20, %rsp            /* 32-byte MS x64 shadow space; call pushes 8B -> rsp%16 == 8 */

    call *%rax

cpu1_halt_forever:
    cli
    hlt
    jmp cpu1_halt_forever

.section .rodata
.align 16
gdt64:
    .quad 0x0000000000000000    /* 0x00: null */
    .quad 0x00AF9A000000FFFF    /* 0x08: 64-bit code (L=1, P=1, DPL=0, RX) */
    .quad 0x00AF92000000FFFF    /* 0x10: 64-bit data (P=1, DPL=0, RW) */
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
