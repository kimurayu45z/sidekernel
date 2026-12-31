ENTRY(_start)
SECTIONS {
  . = 0x00100000;
  .text : ALIGN(16) {
    KEEP(*(.multiboot))
    *(.text .text.*)
  }
  .rodata : ALIGN(16) {
    *(.rodata .rodata.*)
  }
  .data : ALIGN(16) {
    *(.data .data.*)
  }
  .bss : ALIGN(16) {
    *(.bss .bss.* COMMON)
  }
}
