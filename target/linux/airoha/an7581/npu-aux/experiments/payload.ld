OUTPUT_ARCH(riscv)
ENTRY(_start)
SECTIONS
{
    . = 0x84420000;
    .text : { *(.text.entry) *(.text .text.*) }
    .rodata : { *(.rodata .rodata.*) }
    .data : { *(.data .data.*) }
    .bss : { *(.bss .bss.* COMMON) }
    /DISCARD/ : { *(.comment) *(.riscv.attributes) }
    ASSERT(. <= 0x84520000, "payload exceeds 1 MiB")
    ASSERT(SIZEOF(.data) == 0 && SIZEOF(.bss) == 0, "payload must be reentrant")
}
