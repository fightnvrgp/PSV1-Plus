ENTRY(psv1_init)

SECTIONS
{
    . = 0x003AD000;

    .text : {
        *(.entry)
        *(.text*)
    }

    .rodata : {
        *(.rodata*)
    }

    .data : {
        *(.data*)
    }

    . = ALIGN(16);
    __bss_start = .;
    .bss (NOLOAD) : {
        *(.bss*)
        *(COMMON)
    }
    . = ALIGN(4);
    __bss_end = .;

    ASSERT(. <= 0x003AE988, "PSV1 resident runtime exceeds 0x1988-byte SysMem tail")

    /DISCARD/ : {
        *(.comment*)
        *(.ARM.attributes*)
        *(.eh_frame*)
    }
}
