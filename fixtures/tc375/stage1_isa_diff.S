    .section .start, "ax", @progbits
    .global _START
    .align 2
_START:
    /* 1. Basic address setup: A10 = SP (0x70000F00), A15 = RAM base (0x70000000) */
    movh.a  %a10, hi:0x70000F00
    lea     %a10, [%a10]lo:0x70000F00
    movh.a  %a15, hi:0x70000000
    lea     %a15, [%a15]lo:0x70000000

    /* 1b. Test short ADD.A immediate (0xB0: 0xF2B0 -> A2=0xFFFFFFFF) & register (0x30: 0xF230) */
    mov.a   %a2, 0
    .short  0xF2B0                  /* add.a %a2, -1  -> A2 = 0xFFFFFFFF */
    .short  0xF230                  /* add.a %a2, %a15 -> A2 = 0x6FFFFFFF */
    .short  0x72B0                  /* add.a %a2, 7   -> A2 = 0x70000006 */

    /* 2. Test 32-bit MOV.AA (%a4 <- %a3, NOT %a0) */
    movh.a  %a0, 0x1111
    movh.a  %a3, 0x7000
    lea     %a3, [%a3]0x0020
    .word   0x40003001              /* explicit 32-bit mov.aa %a4, %a3 */

    /* 3. Test 16-bit & 32-bit loads/stores (ST.W, LD.W, ST.A, LD.A, ST.B/H, LD.BU/HU) */
    movh    %d2, 0xCAFE
    addi    %d2, %d2, -17730        /* 0xCAFE0000 + 0xFFFFBABE = 0xCAFDBABE */
    mov.u   %d3, 0xBABE
    or      %d2, %d2, %d3           /* d2 = 0xCAFDBABE */
    st.w    [%a3], %d2              /* 16-bit st.w */
    ld.w    %d5, [%a3]              /* 16-bit ld.w */
    st.a    [%a3], %a4              /* 16-bit st.a */
    ld.a    %a2, [%a3]              /* 16-bit ld.a -> must write A2, not D2 */
    st.w    [%a15]8, %d5            /* 16-bit st.w [%a15]8, %d5 */
    ld.w    %d6, [%a15]8            /* 16-bit ld.w %d6, [%a15]8 */
    ld.a    %a6, [%a15]8            /* 16-bit ld.a %a6, [%a15]8 */
    st.b    [%a15]16, %d2           /* 32-bit st.b */
    ld.bu   %d7, [%a15]16           /* 32-bit ld.bu */
    st.h    [%a3]4, %d2             /* 32-bit st.h */
    ld.hu   %d8, [%a3]4             /* 32-bit ld.hu */
    /* Legal halfword-aligned word store/load at 0x70000002 */
    st.w    [%a15]2, %d2            /* 32-bit st.w at +2 (legal in TC1.6.2) */
    ld.w    %d10, [%a15]2           /* 32-bit ld.w at +2 */

    /* 4. Test ALU, overflow/PSW flags, shifts, bitfield extract, comparisons */
    movh    %d1, 0x7FFF
    or      %d1, %d1, 0xFF
    mov     %d4, 1
    add     %d9, %d1, %d4
    mov     %d1, -1                 /* 0xFFFFFFFF */
    sub     %d9, %d1, %d4           /* -2 */
    sh      %d10, %d4, 4            /* 16 */
    sha     %d11, %d9, -1           /* -1 */
    clz     %d12, %d10              /* 27 */
    extr.u  %d13, %d2, 8, 8         /* 0xBA */
    extr    %d14, %d2, 8, 8         /* 0xFFFFFFBA */

    /* 5. Test 32-bit signed vs unsigned conditional branches (JLT / JLT.U / JGE / JGE.U) */
    mov     %d0, 0
    jlt     %d1, %d4, L_jlt_taken   /* signed -1 < 1 => TAKEN */
    or      %d0, %d0, 1
L_jlt_taken:
    jlt.u   %d1, %d4, L_jltu_bad    /* unsigned 0xFFFFFFFF < 1 => NOT TAKEN */
    j       L_jltu_ok
L_jltu_bad:
    or      %d0, %d0, 2
L_jltu_ok:
    jlt.u   %d4, %d1, L_jltu_taken  /* unsigned 1 < 0xFFFFFFFF => TAKEN */
    or      %d0, %d0, 4
L_jltu_taken:
    jge     %d1, %d4, L_jge_bad     /* signed -1 >= 1 => NOT TAKEN */
    j       L_jge_ok
L_jge_bad:
    or      %d0, %d0, 8
L_jge_ok:
    jge.u   %d1, %d4, L_jgeu_taken  /* unsigned 0xFFFFFFFF >= 1 => TAKEN */
    or      %d0, %d0, 16
L_jgeu_taken:
    jlt.u   %d4, 2, L_jltui_taken   /* unsigned 1 < 2 => TAKEN */
    or      %d0, %d0, 32
L_jltui_taken:
    jge.u   %d1, 15, L_jgeui_taken  /* unsigned 0xFFFFFFFF >= 15 => TAKEN */
    or      %d0, %d0, 64
L_jgeui_taken:

    /* 6. Test 16-bit JZ / JNZ (%d15 disp8: 0x6E/0xEE, and %d[a] disp4: 0x76/0xF6) */
    mov     %d15, 0
    .short  0x036E                  /* jz %d15, +6 (skips 4-byte or) */
    or      %d0, %d0, 128
    .short  0x03EE                  /* jnz %d15, +6 (not taken since d15 == 0) */
    mov     %d15, 3
    .short  0x03EE                  /* jnz %d15, +6 (taken, skips 4-byte or) */
    or      %d0, %d0, 256
    mov     %d3, 0
    .short  0x3376                  /* jz %d3, +6 (taken, skips 4-byte or) */
    or      %d0, %d0, 1
    .short  0x43F6                  /* jnz %d4, +6 (taken, skips 4-byte or) */
    or      %d0, %d0, 2

    /* 7. Initialize 5 CSA frames at 0x70000100..0x70000240 */
    movh.a  %a5, 0x7000
    lea     %a5, [%a5]0x0100
    movh    %d1, 0x0007
    addi    %d2, %d1, 5
    st.w    [%a5]0, %d2
    addi    %d2, %d1, 6
    st.w    [%a5]64, %d2
    addi    %d2, %d1, 7
    st.w    [%a5]128, %d2
    addi    %d2, %d1, 8
    st.w    [%a5]192, %d2
    mov     %d2, 0
    st.w    [%a5]256, %d2

    /* Program PCXI=0, FCX=0x00070004, LCX=0x00070008, PSW=0x00000B80, ICR=0x0000802A */
    mtcr    0xFE00, %d2             /* PCXI = 0 */
    addi    %d2, %d1, 4
    mtcr    0xFE38, %d2             /* FCX = 0x00070004 */
    addi    %d2, %d1, 8
    mtcr    0xFE3C, %d2             /* LCX = 0x00070008 */
    mov.u   %d2, 0x0B80
    mtcr    0xFE04, %d2             /* PSW = 0x00000B80 (CDE=1, CDC=0) */
    mov.u   %d2, 0x802A
    mtcr    0xFE2C, %d2             /* ICR = IE=1, CCPN=0x2A */
    isync

    /* Seed upper & lower regs before CALL */
    mov.u   %d8, 0x1234
    mov.u   %d9, 0x5678
    mov.u   %d12, 0xAAAA
    mov.u   %d0, 0x0101
    mov.u   %d7, 0x0707

    call    L_callee_outer

    /* After RET, check FCALL/FRET */
    fcall   L_fast_leaf

    /* Final marker and stop */
    mov.u   %d15, 0xBEEF
    debug

L_callee_outer:
    mov.u   %d8, 0x9999
    mov.u   %d9, 0x8888
    mov.u   %d2, 0x0005             /* IE=0, CCPN=5 */
    mtcr    0xFE2C, %d2
    isync
    svlcx
    mov.u   %d0, 0xDEAD
    mov.u   %d7, 0xDEAD
    call    L_callee_inner
    rslcx
    ret

L_callee_inner:
    add     %d12, %d12, %d4
    ret

L_fast_leaf:
    add     %d0, %d0, %d4
    fret
