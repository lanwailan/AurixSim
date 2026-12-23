ENTRY(_START)
MEMORY {
    PFLASH (rx) : ORIGIN = 0x80000000, LENGTH = 64K
    DSPR0  (rw) : ORIGIN = 0x70000000, LENGTH = 16K
}
SECTIONS {
    .text 0x80000000 : {
        KEEP(*(.start))
        *(.text*)
    } > PFLASH
}
