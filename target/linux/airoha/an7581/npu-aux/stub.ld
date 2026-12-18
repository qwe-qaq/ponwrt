OUTPUT_ARCH(riscv)
ENTRY(_start)
SECTIONS
{
    . = 0x84400000;
    .text : { *(.text.entry) *(.text .text.*) }
    .rodata : { *(.rodata .rodata.*) }
    .data : { *(.data .data.*) }
    .bss : { *(.bss .bss.* COMMON) }
    /DISCARD/ : { *(.comment) *(.riscv.attributes) }
    ASSERT(SIZEOF(.text) + SIZEOF(.rodata) + SIZEOF(.data) <= 1024, "stub exceeds 1 KiB")
    ASSERT(SIZEOF(.bss) == 0, "stub must not have BSS")
}
