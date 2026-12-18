OUTPUT_ARCH(riscv)
ENTRY(_start)
SECTIONS
{
    . = 0x84420000;
    .text : { *(.text.entry) *(.text .text.*) }
    .rodata : { *(.rodata .rodata.* .srodata .srodata.*) }
    .data : { *(.data .data.* .sdata .sdata.*) }
    .bss : { *(.bss .bss.* .sbss .sbss.* COMMON) }
    /DISCARD/ : { *(.comment) *(.riscv.attributes) }
    ASSERT(. <= 0x84520000, "payload exceeds 1 MiB")
    ASSERT(SIZEOF(.rodata) == 0, "audit must contain no read-only data")
    ASSERT(SIZEOF(.data) == 0 && SIZEOF(.bss) == 0, "audit must be reentrant")
}
