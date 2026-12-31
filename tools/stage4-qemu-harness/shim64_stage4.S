/*
 * SideKernel Stage 4B Multi-Root Windows 11 Peripherals Handoff Shim (`-smp 3`).
 *
 * Host CPU 0 configures 3 disjoint Q35 PCIe Root Ports + endpoints before waking CPU 1:
 *   - 00:02.0 -> Bus 1..1 (0xD000_0000..0xD1FF_FFFF) -> NVMe `01:00.0` (BAR0 = 0xD000_0000)
 *   - 00:03.0 -> Bus 2..2 (0xD200_0000..0xD3FF_FFFF) -> bochs-display `02:00.0`
 *       (BAR0 = 0xD200_0000 16 MiB linear FB, BAR2 = 0xD300_0000 4 KiB DISPI MMIO regs;
 *        programs Bochs DISPI MMIO at 0xD300_0500 for 1024x768x32 Bgrx8888, zero legacy VGA I/O)
 *   - 00:04.0 -> Bus 3..3 (0xD400_0000..0xD5FF_FFFF) -> qemu-xhci `03:00.0` (BAR0 = 0xD400_0000)
 * Then wakes Partition BSP (CPU 1) via directed physical INIT-SIPI-SIPI and parks forever.
 */

.set MB_MAGIC,        0x1BADB002
.set MB_FLAGS,        0x00000000
.set MB_CHECKSUM,     -(MB_MAGIC + MB_FLAGS)
.set BOOT_PARAMS,     0x4010F000
.set HOST_SENTINEL,   0x7F201000
.set TRAMP_PHYS,      0x00008000
.set CPU2_TRAMP_PHYS, 0x00007000
.set LAPIC_BASE,      0xFEE00000
.set LAPIC_ICR_LOW,   (LAPIC_BASE + 0x300)
.set LAPIC_ICR_HIGH,  (LAPIC_BASE + 0x310)
.set LAPIC_SVR,       (LAPIC_BASE + 0x0F0)
.set MSR_APIC_BASE,   0x0000001B
.set MSR_X2APIC_SVR,  0x0000080F
.set MSR_X2APIC_ICR,  0x00000830
.set BOCHS_DISPI_MMIO, 0xD3000500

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

    /* 0. Mask legacy 8259A PIC */
    movb $0xFF, %al
    outb %al, $0xA1
    outb %al, $0x21

    /* 1. Program Q35 MCH PCIEXBAR (00:00.0 offset 0x60 = 0xE000_0001) */
    movl $0x80000064, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    xorl %eax, %eax;        movw $0x0CFC, %dx; outl %eax, %dx
    movl $0x80000060, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    movl $0xE0000001, %eax; movw $0x0CFC, %dx; outl %eax, %dx

    /* 2. Root Port 00:02.0 -> Bus 1..1, MMIO 0xD000_0000..0xD1FF_FFFF */
    movl $0x80001018, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    movl $0x00010100, %eax; movw $0x0CFC, %dx; outl %eax, %dx
    movl $0x80001020, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    movl $0xD1F0D000, %eax; movw $0x0CFC, %dx; outl %eax, %dx
    movl $0x80001024, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    movl $0x0000FFF0, %eax; movw $0x0CFC, %dx; outl %eax, %dx
    movl $0x80001004, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    movl $0x00000006, %eax; movw $0x0CFC, %dx; outl %eax, %dx

    /* NVMe 01:00.0: BAR0 = 0xD000_0000, CMD = MSE | BME */
    movl $0x80010010, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    movl $0xD0000000, %eax; movw $0x0CFC, %dx; outl %eax, %dx
    movl $0x80010014, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    xorl %eax, %eax;        movw $0x0CFC, %dx; outl %eax, %dx
    movl $0x80010004, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    movl $0x00000006, %eax; movw $0x0CFC, %dx; outl %eax, %dx

    /* 3. Root Port 00:03.0 -> Bus 2..2, MMIO 0xD200_0000..0xD3FF_FFFF */
    movl $0x80001818, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    movl $0x00020200, %eax; movw $0x0CFC, %dx; outl %eax, %dx
    movl $0x80001820, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    movl $0xD3F0D200, %eax; movw $0x0CFC, %dx; outl %eax, %dx
    movl $0x80001824, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    movl $0x0000FFF0, %eax; movw $0x0CFC, %dx; outl %eax, %dx
    movl $0x80001804, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    movl $0x00000006, %eax; movw $0x0CFC, %dx; outl %eax, %dx

    /* bochs-display 02:00.0: BAR0 = 0xD200_0000 (16 MiB LFB), BAR2 = 0xD300_0000 (4 KiB MMIO) */
    movl $0x80020010, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    movl $0xD2000000, %eax; movw $0x0CFC, %dx; outl %eax, %dx
    movl $0x80020014, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    xorl %eax, %eax;        movw $0x0CFC, %dx; outl %eax, %dx
    movl $0x80020018, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    movl $0xD3000000, %eax; movw $0x0CFC, %dx; outl %eax, %dx
    movl $0x8002001C, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    xorl %eax, %eax;        movw $0x0CFC, %dx; outl %eax, %dx
    movl $0x80020004, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    movl $0x00000006, %eax; movw $0x0CFC, %dx; outl %eax, %dx

    /* Program Bochs DISPI MMIO regs @ 0xD300_0500: 1024x768x32 linear framebuffer */
    movl $BOCHS_DISPI_MMIO, %edi
    movw $0x0000, 8(%edi)   /* VBE_DISPI_INDEX_ENABLE (4) = 0 */
    movw $1024,   2(%edi)   /* VBE_DISPI_INDEX_XRES (1) = 1024 */
    movw $768,    4(%edi)   /* VBE_DISPI_INDEX_YRES (2) = 768 */
    movw $32,     6(%edi)   /* VBE_DISPI_INDEX_BPP (3) = 32 */
    movw $0x0041, 8(%edi)   /* VBE_DISPI_INDEX_ENABLE (4) = ENABLE | LFB_ENABLED */

    /* 4. Root Port 00:04.0 -> Bus 3..3, MMIO 0xD400_0000..0xD5FF_FFFF */
    movl $0x80002018, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    movl $0x00030300, %eax; movw $0x0CFC, %dx; outl %eax, %dx
    movl $0x80002020, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    movl $0xD5F0D400, %eax; movw $0x0CFC, %dx; outl %eax, %dx
    movl $0x80002024, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    movl $0x0000FFF0, %eax; movw $0x0CFC, %dx; outl %eax, %dx
    movl $0x80002004, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    movl $0x00000006, %eax; movw $0x0CFC, %dx; outl %eax, %dx

    /* qemu-xhci 03:00.0: BAR0 = 0xD400_0000, CMD = MSE | BME */
    movl $0x80030010, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    movl $0xD4000000, %eax; movw $0x0CFC, %dx; outl %eax, %dx
    movl $0x80030014, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    xorl %eax, %eax;        movw $0x0CFC, %dx; outl %eax, %dx
    movl $0x80030004, %eax; movw $0x0CF8, %dx; outl %eax, %dx
    movl $0x00000006, %eax; movw $0x0CFC, %dx; outl %eax, %dx

    /* 5. Copy 16-bit partition-BSP trampoline to physical 0x0000_8000 */
    movl $ap_trampoline_start, %esi
    movl $TRAMP_PHYS, %edi
    movl $(ap_trampoline_end - ap_trampoline_start), %ecx
    rep movsb

    /* 6. Mark Host CPU 0 sentinel ("HOST", undisturbed = 1, cpu1_entered = 0) */
    movl $HOST_SENTINEL, %edi
    movl $0x54534F48, 0(%edi)
    movl $1, 4(%edi)
    movl $0, 8(%edi)
    movl $0, 12(%edi)
    movl $0, 16(%edi)
    movl $0, 20(%edi)
    movl $0, 24(%edi)

    /* Enable Host CPU 0 LAPIC SVR */
    movl $LAPIC_SVR, %edi
    movl (%edi), %eax
    orl  $0x100, %eax
    movl %eax, (%edi)

#ifdef STAGE4_X2APIC
    /* 6a. Pre-enable hardware x2APIC on Host CPU 0 (`MSR 0x1B |= EN|EXTD`) */
    movl $MSR_APIC_BASE, %ecx
    rdmsr
    orl  $0x00000C00, %eax
    wrmsr
    movl %eax, (HOST_SENTINEL + 16)

    movl $MSR_X2APIC_SVR, %ecx
    movl $0x000001FF, %eax
    xorl %edx, %edx
    wrmsr

    /* 6b. Pre-configure AP CPU 2 into x2APIC mode (`0x0000_7000`) to simulate bare-metal BIOS x2APIC */
    movl $cpu2_prep_start, %esi
    movl $CPU2_TRAMP_PHYS, %edi
    movl $(cpu2_prep_end - cpu2_prep_start), %ecx
    rep movsb

    movl $MSR_X2APIC_ICR, %ecx
    movl $2, %edx
    movl $0x00004500, %eax
    wrmsr
    movl $0x00040000, %ecx
10: pause
    decl %ecx
    jnz 10b

    movl $MSR_X2APIC_ICR, %ecx
    movl $2, %edx
    movl $0x00004607, %eax
    wrmsr

11: pause
    cmpl $1, (HOST_SENTINEL + 12)
    jne 11b

    /* Directed x2APIC INIT + SIPI strictly to APIC ID 1 */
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
    movl $MSR_APIC_BASE, %ecx
    rdmsr
    movl %eax, (HOST_SENTINEL + 16)

    /* Directed physical INIT + SIPI strictly to APIC ID 1 */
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

host_cpu0_park:
    cli
    hlt
    jmp host_cpu0_park

#ifdef STAGE4_X2APIC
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

    movl $MSR_APIC_BASE, %ecx
    rdmsr
    orl  $0x00000C00, %eax
    wrmsr

    movl $MSR_X2APIC_SVR, %ecx
    movl $0x000001FF, %eax
    xorl %edx, %edx
    wrmsr

#ifdef STAGE4_X2APIC_STEPDOWN
    /*
     * Intel SDM Vol. 3A §10.12.5.1 core-local x2APIC -> Disabled -> xAPIC step-down
     * on offlined Partition AP (CPU 2) while Host CPU 0 stays in x2APIC (EXTD=1).
     * Because INIT does NOT clear EXTD, every partition CPU must step down before entry.
     */
    movl $MSR_APIC_BASE, %ecx
    rdmsr
    andl $0xFFFFF3FF, %eax
    wrmsr
    orl  $0x00000800, %eax
    wrmsr
    movl $LAPIC_SVR, %edi
    movl $0x000001FF, (%edi)
#endif

    movl $MSR_APIC_BASE, %ecx
    rdmsr
    movl %eax, (HOST_SENTINEL + 24)

    movl $1, (HOST_SENTINEL + 12)
cpu2_park_wait:
    cli
    hlt
    jmp cpu2_park_wait
#endif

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
    orl  $0x00000001, %eax
    movl %eax, %cr0
    .byte 0x66, 0xEA
    .long cpu1_pm32_entry
    .word 0x08

.align 8
tramp_gdt32:
    .quad 0x0000000000000000
    .quad 0x00CF9A000000FFFF
    .quad 0x00CF92000000FFFF
tramp_gdt32_end:

tramp_gdt32_ptr:
    .word tramp_gdt32_end - tramp_gdt32 - 1
    .long TRAMP_PHYS + (tramp_gdt32 - ap_trampoline_start)
ap_trampoline_end:

.code32
cpu1_pm32_entry:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw %ax, %fs
    movw %ax, %gs

    lock incl (HOST_SENTINEL + 8)

#ifdef STAGE4_X2APIC
    /* Pre-enable hardware x2APIC on Partition BSP CPU 1 before entering SideKernelPayload */
    movl $MSR_APIC_BASE, %ecx
    rdmsr
    orl  $0x00000C00, %eax
    wrmsr

    movl $MSR_X2APIC_SVR, %ecx
    movl $0x000001FF, %eax
    xorl %edx, %edx
    wrmsr

#ifdef STAGE4_X2APIC_STEPDOWN
    /* Intel SDM Vol. 3A §10.12.5.1 core-local x2APIC -> Disabled -> xAPIC step-down on BSP CPU 1 */
    movl $MSR_APIC_BASE, %ecx
    rdmsr
    andl $0xFFFFF3FF, %eax
    wrmsr
    orl  $0x00000800, %eax
    wrmsr
    movl $LAPIC_SVR, %edi
    movl $0x000001FF, (%edi)
#endif

    movl $MSR_APIC_BASE, %ecx
    rdmsr
    movl %eax, (HOST_SENTINEL + 20)
#else
    movl $MSR_APIC_BASE, %ecx
    rdmsr
    movl %eax, (HOST_SENTINEL + 20)
#endif

    lgdt gdt64_ptr
    movl (BOOT_PARAMS + 24), %eax
    movl %eax, %cr3
    movl %cr4, %eax
    orl  $0x00000620, %eax
    movl %eax, %cr4
    movl $0xC0000080, %ecx
    rdmsr
    orl  $0x00000900, %eax
    wrmsr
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
    movq 0(%rsi), %rax
    movq 8(%rsi), %rcx
    movq 16(%rsi), %rsp
    subq $0x20, %rsp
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
