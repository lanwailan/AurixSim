use std::fmt;

/// Returns `true` when the first fetched halfword begins a 32-bit TriCore instruction.
#[must_use]
pub const fn is_32bit(first_hw: u16) -> bool {
    (first_hw & 0x1) != 0
}

/// Decoded TriCore 1.6.2 instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insn {
    pub raw: u32,
    pub len: u8,
    pub op: Op,
}

/// Addressing mode for BO-format memory instructions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoAddrMode {
    ShortOff,
    PostInc,
    PreInc,
}

/// Access kind for BO-format load/store instructions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoMemKind {
    B,
    Bu,
    H,
    Hu,
    W,
    D,
    A,
    Da,
}

/// Accumulator operation for `AND/OR/XOR/SH.<cond>` instructions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccumOp {
    And,
    Or,
    Xor,
    Sh,
}

/// Comparison predicate for `AND/OR/XOR/SH.<cond>` instructions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    LtU,
    Ge,
    GeU,
}

/// Single-bit logical operation for BIT-format instructions (`0x87` / `0x07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitLogicOp {
    And,
    Andn,
    Nor,
    Or,
    Nand,
    Orn,
    Xnor,
    Xor,
}

/// Decoded TriCore 1.6.2 operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    // System, sync, and CSFR
    Nop16,
    Nop32,
    Dsync,
    Isync,
    Enable,
    Disable,
    DisableSave {
        a: u8,
    },
    Restore {
        a: u8,
    },
    Wait,
    Debug,
    Mfcr {
        c: u8,
        offset: u16,
    },
    Mtcr {
        offset: u16,
        a: u8,
    },

    // Context save/restore and calls
    Bisr16 {
        const8: u8,
    },
    Bisr32 {
        const9: u16,
    },
    Call {
        disp24: i32,
    },
    Calla {
        disp24: u32,
    },
    Calli {
        a: u8,
    },
    Fcall {
        disp24: i32,
    },
    Ret16,
    Ret32,
    Fret16,
    Fret32,
    Rfe16,
    Rfe32,
    Svlcx,
    Rslcx,

    // Jumps and branches
    J16 {
        disp8: i16,
    },
    J32 {
        disp24: i32,
    },
    Ja {
        disp24: u32,
    },
    Jl {
        disp24: i32,
    },
    Ji16 {
        a: u8,
    },
    Ji32 {
        a: u8,
    },
    Jli {
        a: u8,
    },
    Jeq {
        s1: u8,
        s2: u8,
        disp15: i32,
    },
    JeqImm {
        s1: u8,
        const4: i32,
        disp15: i32,
    },
    Jne {
        s1: u8,
        s2: u8,
        disp15: i32,
    },
    JneImm {
        s1: u8,
        const4: i32,
        disp15: i32,
    },
    Jlt {
        s1: u8,
        s2: u8,
        disp15: i32,
    },
    JltImm {
        s1: u8,
        const4: i32,
        disp15: i32,
    },
    JltU {
        s1: u8,
        s2: u8,
        disp15: i32,
    },
    JltUImm {
        s1: u8,
        const4: u32,
        disp15: i32,
    },
    Jge {
        s1: u8,
        s2: u8,
        disp15: i32,
    },
    JgeImm {
        s1: u8,
        const4: i32,
        disp15: i32,
    },
    JgeU {
        s1: u8,
        s2: u8,
        disp15: i32,
    },
    JgeUImm {
        s1: u8,
        const4: u32,
        disp15: i32,
    },
    JeqA {
        a: u8,
        b: u8,
        disp15: i32,
    },
    JneA {
        a: u8,
        b: u8,
        disp15: i32,
    },
    JzA {
        a: u8,
        disp15: i32,
    },
    JnzA {
        a: u8,
        disp15: i32,
    },
    Jz16 {
        b: u8,
        disp4: u16,
    },
    Jnz16 {
        b: u8,
        disp4: u16,
    },
    Jz16D15 {
        disp8: i16,
    },
    Jnz16D15 {
        disp8: i16,
    },
    JzT {
        s1: u8,
        pos: u8,
        disp15: i32,
    },
    JnzT {
        s1: u8,
        pos: u8,
        disp15: i32,
    },
    Loop {
        b: u8,
        disp15: i32,
    },

    // Address and data moves
    MovhA {
        c: u8,
        const16: u16,
    },
    Lea {
        a: u8,
        b: u8,
        off16: i16,
    },
    MovAA16 {
        c: u8,
        b: u8,
    },
    MovAA32 {
        c: u8,
        b: u8,
    },
    MovA16 {
        c: u8,
        b: u8,
    },
    MovA16Imm {
        c: u8,
        const4: u8,
    },
    MovD16 {
        c: u8,
        b: u8,
    },
    AddA16 {
        c: u8,
        b: u8,
    },
    AddA16Imm {
        c: u8,
        const4: i32,
    },
    AddA32 {
        c: u8,
        a: u8,
        b: u8,
    },
    SubA32 {
        c: u8,
        a: u8,
        b: u8,
    },
    AddscA {
        c: u8,
        b: u8,
        a: u8,
        n: u8,
    },
    Mov16Imm {
        c: u8,
        const4: i32,
    },
    Mov16Reg {
        c: u8,
        b: u8,
    },
    Mov32Imm {
        c: u8,
        const16: i32,
    },
    MovU {
        c: u8,
        const16: u16,
    },
    MovH {
        c: u8,
        const16: u16,
    },

    // ALU, logic, shift, bitfield
    Add16 {
        c: u8,
        b: u8,
    },
    Add16Imm {
        c: u8,
        const4: i32,
    },
    Add32 {
        c: u8,
        a: u8,
        b: u8,
    },
    Addi {
        c: u8,
        a: u8,
        const16: i32,
    },
    Sub16 {
        c: u8,
        b: u8,
    },
    Sub32 {
        c: u8,
        a: u8,
        b: u8,
    },
    RsubImm {
        c: u8,
        a: u8,
        const9: i32,
    },
    And16 {
        c: u8,
        b: u8,
    },
    And32 {
        c: u8,
        a: u8,
        b: u8,
    },
    AndImm {
        c: u8,
        a: u8,
        const9: u32,
    },
    Or16 {
        c: u8,
        b: u8,
    },
    Or32 {
        c: u8,
        a: u8,
        b: u8,
    },
    OrImm {
        c: u8,
        a: u8,
        const9: u32,
    },
    Xor16 {
        c: u8,
        b: u8,
    },
    Xor32 {
        c: u8,
        a: u8,
        b: u8,
    },
    XorImm {
        c: u8,
        a: u8,
        const9: u32,
    },
    Sh16 {
        c: u8,
        const4: i32,
    },
    Sh32 {
        c: u8,
        a: u8,
        b: u8,
    },
    ShImm {
        c: u8,
        a: u8,
        const9: i32,
    },
    ShaImm {
        c: u8,
        a: u8,
        const9: i32,
    },
    Clz {
        c: u8,
        a: u8,
    },
    ExtrUImm {
        c: u8,
        a: u8,
        pos: u8,
        width: u8,
    },
    ExtrImm {
        c: u8,
        a: u8,
        pos: u8,
        width: u8,
    },
    InsertRegPos {
        c: u8,
        a: u8,
        b: u8,
        d_pos: u8,
        width: u8,
    },
    ImaskRegPos {
        c: u8,
        b: u8,
        d_pos: u8,
        width: u8,
    },
    ExtrReg {
        c: u8,
        a: u8,
        d_pos: u8,
        width: u8,
    },
    ExtrUReg {
        c: u8,
        a: u8,
        d_pos: u8,
        width: u8,
    },
    Mul32 {
        c: u8,
        a: u8,
        b: u8,
    },
    Mul64 {
        c: u8,
        a: u8,
        b: u8,
    },
    MulU64 {
        c: u8,
        a: u8,
        b: u8,
    },
    Eq {
        c: u8,
        a: u8,
        b: u8,
    },
    EqImm {
        c: u8,
        a: u8,
        const9: i32,
    },
    Ne {
        c: u8,
        a: u8,
        b: u8,
    },
    Lt {
        c: u8,
        a: u8,
        b: u8,
    },
    LtU {
        c: u8,
        a: u8,
        b: u8,
    },

    // Load / Store
    LdW16 {
        c: u8,
        b: u8,
    },
    LdW16Off {
        c: u8,
        b: u8,
        off4: u8,
    },
    LdA16 {
        c: u8,
        b: u8,
    },
    LdA16Off {
        c: u8,
        b: u8,
        off4: u8,
    },
    LdW32Off16 {
        a: u8,
        b: u8,
        off16: i16,
    },
    LdW32Off10 {
        a: u8,
        b: u8,
        off10: i16,
    },
    LdBu32Off16 {
        a: u8,
        b: u8,
        off16: i16,
    },
    LdHu32Off16 {
        a: u8,
        b: u8,
        off16: i16,
    },
    LdA32Off16 {
        a: u8,
        b: u8,
        off16: i16,
    },
    LdA32Off10 {
        a: u8,
        b: u8,
        off10: i16,
    },
    StW16 {
        b: u8,
        a: u8,
    },
    StW16Off {
        b: u8,
        a: u8,
        off4: u8,
    },
    StA16 {
        b: u8,
        a: u8,
    },
    StW32Off16 {
        b: u8,
        a: u8,
        off16: i16,
    },
    StW32Off10 {
        b: u8,
        a: u8,
        off10: i16,
    },
    StB32Off16 {
        b: u8,
        a: u8,
        off16: i16,
    },
    StH32Off16 {
        b: u8,
        a: u8,
        off16: i16,
    },
    StA32Off16 {
        b: u8,
        a: u8,
        off16: i16,
    },
    StA32Off10 {
        b: u8,
        a: u8,
        off10: i16,
    },

    LdBu16 {
        c: u8,
        b: u8,
    },
    LdBu16PostInc {
        c: u8,
        b: u8,
    },
    LdH16 {
        c: u8,
        b: u8,
    },
    LdH16PostInc {
        c: u8,
        b: u8,
    },
    LdA16PostInc {
        c: u8,
        b: u8,
    },
    LdW16PostInc {
        c: u8,
        b: u8,
    },
    StB16PostInc {
        b: u8,
        a: u8,
    },
    StH16PostInc {
        b: u8,
        a: u8,
    },
    StA16PostInc {
        b: u8,
        a: u8,
    },
    StW16PostInc {
        b: u8,
        a: u8,
    },
    StB16 {
        b: u8,
        a: u8,
    },
    StH16 {
        b: u8,
        a: u8,
    },
    LdB32Off16 {
        a: u8,
        b: u8,
        off16: i16,
    },
    LdH32Off16 {
        a: u8,
        b: u8,
        off16: i16,
    },
    SubA16Imm {
        const8: u8,
    },
    Not16 {
        c: u8,
    },
    Sha16 {
        c: u8,
        const4: i32,
    },
    MovE16Imm {
        c: u8,
        const4: i32,
    },
    Mul16 {
        c: u8,
        b: u8,
    },
    Addih {
        c: u8,
        a: u8,
        const16: u16,
    },
    Mul32Imm {
        c: u8,
        a: u8,
        const9: i32,
    },
    Mul64Imm {
        c: u8,
        a: u8,
        const9: i32,
    },
    MulU64Imm {
        c: u8,
        a: u8,
        const9: u32,
    },
    InsertReg {
        c: u8,
        a: u8,
        b: u8,
        pos: u8,
        width: u8,
    },
    ImaskReg {
        c: u8,
        b: u8,
        pos: u8,
        width: u8,
    },
    InsertImm {
        c: u8,
        a: u8,
        const4: u8,
        pos: u8,
        width: u8,
    },
    ImaskImm {
        c: u8,
        const4: u8,
        pos: u8,
        width: u8,
    },
    DextrImm {
        c: u8,
        a: u8,
        b: u8,
        pos: u8,
    },
    Div {
        c: u8,
        a: u8,
        b: u8,
    },
    DivU {
        c: u8,
        a: u8,
        b: u8,
    },
    CaddImm {
        c: u8,
        s3: u8,
        a: u8,
        const9: i32,
    },
    CaddnImm {
        c: u8,
        s3: u8,
        a: u8,
        const9: i32,
    },
    SelImm {
        c: u8,
        s3: u8,
        a: u8,
        const9: i32,
    },
    SelnImm {
        c: u8,
        s3: u8,
        a: u8,
        const9: i32,
    },
    Cadd {
        c: u8,
        s3: u8,
        a: u8,
        b: u8,
    },
    Caddn {
        c: u8,
        s3: u8,
        a: u8,
        b: u8,
    },
    Csub {
        c: u8,
        s3: u8,
        a: u8,
        b: u8,
    },
    Csubn {
        c: u8,
        s3: u8,
        a: u8,
        b: u8,
    },
    Sel {
        c: u8,
        s3: u8,
        a: u8,
        b: u8,
    },
    Seln {
        c: u8,
        s3: u8,
        a: u8,
        b: u8,
    },
    LeaAbs {
        a: u8,
        addr: u32,
    },
    LdW32Abs {
        a: u8,
        addr: u32,
    },
    LdA32Abs {
        a: u8,
        addr: u32,
    },
    LdD32Abs {
        a: u8,
        addr: u32,
    },
    LdDa32Abs {
        a: u8,
        addr: u32,
    },
    InsT {
        c: u8,
        a: u8,
        b: u8,
        pos1: u8,
        pos2: u8,
        invert: bool,
    },
    BitLogicT {
        op: BitLogicOp,
        c: u8,
        a: u8,
        b: u8,
        pos1: u8,
        pos2: u8,
    },

    Madd32Imm {
        c: u8,
        s3: u8,
        a: u8,
        const9: i32,
    },
    Madd64Imm {
        c: u8,
        s3: u8,
        a: u8,
        const9: i32,
    },
    MaddU64Imm {
        c: u8,
        s3: u8,
        a: u8,
        const9: u32,
    },
    Madd32 {
        c: u8,
        s3: u8,
        a: u8,
        b: u8,
    },
    Madd64 {
        c: u8,
        s3: u8,
        a: u8,
        b: u8,
    },
    MaddU64 {
        c: u8,
        s3: u8,
        a: u8,
        b: u8,
    },
    DextrReg {
        c: u8,
        s3: u8,
        a: u8,
        b: u8,
    },
    ExtrRegPair {
        c: u8,
        s3: u8,
        a: u8,
        signed: bool,
    },
    InsertRegPair {
        c: u8,
        s3: u8,
        a: u8,
        b: u8,
    },

    Sha32 {
        c: u8,
        a: u8,
        b: u8,
    },
    Nand32 {
        c: u8,
        a: u8,
        b: u8,
    },
    Nor32 {
        c: u8,
        a: u8,
        b: u8,
    },
    Xnor32 {
        c: u8,
        a: u8,
        b: u8,
    },
    Andn32 {
        c: u8,
        a: u8,
        b: u8,
    },
    Orn32 {
        c: u8,
        a: u8,
        b: u8,
    },
    NandImm {
        c: u8,
        a: u8,
        const9: u32,
    },
    NorImm {
        c: u8,
        a: u8,
        const9: u32,
    },
    XnorImm {
        c: u8,
        a: u8,
        const9: u32,
    },
    AndnImm {
        c: u8,
        a: u8,
        const9: u32,
    },
    OrnImm {
        c: u8,
        a: u8,
        const9: u32,
    },
    AddImm {
        c: u8,
        a: u8,
        const9: i32,
    },
    NeImm {
        c: u8,
        a: u8,
        const9: i32,
    },
    LtImm {
        c: u8,
        a: u8,
        const9: i32,
    },
    LtUImm {
        c: u8,
        a: u8,
        const9: u32,
    },
    Ge {
        c: u8,
        a: u8,
        b: u8,
    },
    GeU {
        c: u8,
        a: u8,
        b: u8,
    },
    GeImm {
        c: u8,
        a: u8,
        const9: i32,
    },
    GeUImm {
        c: u8,
        a: u8,
        const9: u32,
    },
    Min {
        c: u8,
        a: u8,
        b: u8,
    },
    MinU {
        c: u8,
        a: u8,
        b: u8,
    },
    Max {
        c: u8,
        a: u8,
        b: u8,
    },
    MaxU {
        c: u8,
        a: u8,
        b: u8,
    },
    CmpF {
        c: u8,
        a: u8,
        b: u8,
    },
    MulF {
        c: u8,
        a: u8,
        b: u8,
    },
    DivF {
        c: u8,
        a: u8,
        b: u8,
    },
    AddF {
        c: u8,
        a: u8,
        b: u8,
    },
    SubF {
        c: u8,
        a: u8,
        b: u8,
    },
    MaddF {
        c: u8,
        s3: u8,
        a: u8,
        b: u8,
    },
    MsubF {
        c: u8,
        s3: u8,
        a: u8,
        b: u8,
    },
    Ftoi {
        c: u8,
        a: u8,
    },
    Ftou {
        c: u8,
        a: u8,
    },
    Ftoiz {
        c: u8,
        a: u8,
    },
    Ftouz {
        c: u8,
        a: u8,
    },
    Itof {
        c: u8,
        a: u8,
    },
    Utof {
        c: u8,
        a: u8,
    },

    LdBo {
        kind: BoMemKind,
        mode: BoAddrMode,
        a: u8,
        b: u8,
        off10: i16,
    },
    StBo {
        kind: BoMemKind,
        mode: BoAddrMode,
        b: u8,
        a: u8,
        off10: i16,
    },
    Ldmst {
        mode: BoAddrMode,
        a: u8,
        b: u8,
        off10: i16,
    },
    LeaOff10 {
        a: u8,
        b: u8,
        off10: i16,
    },
    Mov32Reg {
        c: u8,
        b: u8,
    },
    MovS64 {
        c: u8,
        b: u8,
    },
    Mov64 {
        c: u8,
        a: u8,
        b: u8,
    },
    Addx {
        c: u8,
        a: u8,
        b: u8,
    },
    Addc {
        c: u8,
        a: u8,
        b: u8,
    },
    Subx {
        c: u8,
        a: u8,
        b: u8,
    },
    Subc {
        c: u8,
        a: u8,
        b: u8,
    },
    AccumCondReg {
        acc: AccumOp,
        cmp: CmpOp,
        c: u8,
        a: u8,
        b: u8,
    },
    AccumCondImm {
        acc: AccumOp,
        cmp: CmpOp,
        c: u8,
        a: u8,
        const9: u32,
    },

    /// Valid length was determined, but the opcode is not yet implemented.
    Unknown,
}

#[inline]
const fn sign_ext(val: u32, bits: u32) -> i32 {
    let shift = 32 - bits;
    ((val << shift) as i32) >> shift
}

#[inline]
const fn bol_off16(raw: u32) -> i16 {
    let lo = (raw >> 16) & 0x3F;
    let mid = (raw >> 28) & 0xF;
    let hi = (raw >> 22) & 0x3F;
    ((hi << 10) | (mid << 6) | lo) as i16
}

#[inline]
const fn bo_off10(raw: u32) -> i16 {
    let lo = (raw >> 16) & 0x3F;
    let hi = (raw >> 28) & 0xF;
    sign_ext((hi << 6) | lo, 10) as i16
}

#[inline]
const fn b_disp24_signed(raw: u32) -> i32 {
    let lo = (raw >> 16) & 0xFFFF;
    let hi = (raw >> 8) & 0xFF;
    sign_ext((hi << 16) | lo, 24)
}

#[inline]
const fn b_disp24_abs(raw: u32) -> u32 {
    let lo = (raw >> 16) & 0xFFFF;
    let hi = (raw >> 8) & 0xFF;
    let disp24 = (hi << 16) | lo;
    ((disp24 & 0x00F0_0000) << 8) | ((disp24 & 0x000F_FFFF) << 1)
}

#[inline]
const fn br_disp15(raw: u32) -> i32 {
    sign_ext((raw >> 16) & 0x7FFF, 15)
}

#[inline]
const fn decode_accum_cond(op2: u8) -> Option<(AccumOp, CmpOp)> {
    match op2 {
        0x20 => Some((AccumOp::And, CmpOp::Eq)),
        0x21 => Some((AccumOp::And, CmpOp::Ne)),
        0x22 => Some((AccumOp::And, CmpOp::Lt)),
        0x23 => Some((AccumOp::And, CmpOp::LtU)),
        0x24 => Some((AccumOp::And, CmpOp::Ge)),
        0x25 => Some((AccumOp::And, CmpOp::GeU)),
        0x27 => Some((AccumOp::Or, CmpOp::Eq)),
        0x28 => Some((AccumOp::Or, CmpOp::Ne)),
        0x29 => Some((AccumOp::Or, CmpOp::Lt)),
        0x2A => Some((AccumOp::Or, CmpOp::LtU)),
        0x2B => Some((AccumOp::Or, CmpOp::Ge)),
        0x2C => Some((AccumOp::Or, CmpOp::GeU)),
        0x2F => Some((AccumOp::Xor, CmpOp::Eq)),
        0x30 => Some((AccumOp::Xor, CmpOp::Ne)),
        0x31 => Some((AccumOp::Xor, CmpOp::Lt)),
        0x32 => Some((AccumOp::Xor, CmpOp::LtU)),
        0x33 => Some((AccumOp::Xor, CmpOp::Ge)),
        0x34 => Some((AccumOp::Xor, CmpOp::GeU)),
        0x37 => Some((AccumOp::Sh, CmpOp::Eq)),
        0x38 => Some((AccumOp::Sh, CmpOp::Ne)),
        0x39 => Some((AccumOp::Sh, CmpOp::Lt)),
        0x3A => Some((AccumOp::Sh, CmpOp::LtU)),
        0x3B => Some((AccumOp::Sh, CmpOp::Ge)),
        0x3C => Some((AccumOp::Sh, CmpOp::GeU)),
        _ => None,
    }
}

/// Decodes a 16-bit TriCore instruction.
#[must_use]
pub const fn decode16(hw: u16) -> Insn {
    let raw = hw as u32;
    let op1 = (hw & 0xFF) as u8;
    let a = ((hw >> 8) & 0xF) as u8;
    let b = ((hw >> 12) & 0xF) as u8;

    let op = match op1 {
        0x00 => match b {
            0x0 => Op::Nop16,
            0x7 => Op::Fret16,
            0x8 => Op::Rfe16,
            0x9 => Op::Ret16,
            0xA => Op::Debug,
            _ => Op::Unknown,
        },
        0x02 => Op::Mov16Reg { c: a, b },
        0x04 => Op::LdBu16PostInc { c: a, b },
        0x06 => Op::Sh16 {
            c: a,
            const4: sign_ext(b as u32, 4),
        },
        0x14 => Op::LdBu16 { c: a, b },
        0x20 => Op::SubA16Imm {
            const8: ((hw >> 8) & 0xFF) as u8,
        },
        0x24 => Op::StB16PostInc { b, a },
        0x26 => Op::And16 { c: a, b },
        0x30 => Op::AddA16 { c: a, b },
        0x34 => Op::StB16 { b, a },
        0x3C => Op::J16 {
            disp8: sign_ext(((hw >> 8) & 0xFF) as u32, 8) as i16,
        },
        0x40 => Op::MovAA16 { c: a, b },
        0x42 => Op::Add16 { c: a, b },
        0x44 => Op::LdW16PostInc { c: a, b },
        0x46 => match b {
            0x0 => Op::Not16 { c: a },
            _ => Op::Unknown,
        },
        0x48 => Op::LdW16Off {
            c: a,
            b: 15,
            off4: b,
        },
        0x54 => Op::LdW16 { c: a, b },
        0x60 => Op::MovA16 { c: a, b },
        0x64 => Op::StW16PostInc { b, a },
        0x68 => Op::StW16Off { b: 15, a, off4: b },
        0x6E => Op::Jz16D15 {
            disp8: sign_ext(((hw >> 8) & 0xFF) as u32, 8) as i16,
        },
        0x74 => Op::StW16 { b, a },
        0x76 => Op::Jz16 { b, disp4: a as u16 },
        0x80 => Op::MovD16 { c: a, b },
        0x82 => Op::Mov16Imm {
            c: a,
            const4: sign_ext(b as u32, 4),
        },
        0x84 => Op::LdH16PostInc { c: a, b },
        0x86 => Op::Sha16 {
            c: a,
            const4: sign_ext(b as u32, 4),
        },
        0x94 => Op::LdH16 { c: a, b },
        0xA0 => Op::MovA16Imm { c: a, const4: b },
        0xA2 => Op::Sub16 { c: a, b },
        0xA4 => Op::StH16PostInc { b, a },
        0xA6 => Op::Or16 { c: a, b },
        0xB0 => Op::AddA16Imm {
            c: a,
            const4: sign_ext(b as u32, 4),
        },
        0xB4 => Op::StH16 { b, a },
        0xC2 => Op::Add16Imm {
            c: a,
            const4: sign_ext(b as u32, 4),
        },
        0xC4 => Op::LdA16PostInc { c: a, b },
        0xC6 => Op::Xor16 { c: a, b },
        0xC8 => Op::LdA16Off {
            c: a,
            b: 15,
            off4: b,
        },
        0xD2 => Op::MovE16Imm {
            c: a,
            const4: sign_ext(b as u32, 4),
        },
        0xD4 => Op::LdA16 { c: a, b },
        0xDC => match b {
            0x0 => Op::Ji16 { a },
            _ => Op::Unknown,
        },
        0xE0 => Op::Bisr16 {
            const8: ((hw >> 8) & 0xFF) as u8,
        },
        0xE2 => Op::Mul16 { c: a, b },
        0xE4 => Op::StA16PostInc { b, a },
        0xEE => Op::Jnz16D15 {
            disp8: sign_ext(((hw >> 8) & 0xFF) as u32, 8) as i16,
        },
        0xF4 => Op::StA16 { b, a },
        0xF6 => Op::Jnz16 { b, disp4: a as u16 },
        _ => Op::Unknown,
    };

    Insn { raw, len: 2, op }
}

/// Decodes a 32-bit TriCore instruction (little-endian word `lo | (hi << 16)`).
#[must_use]
pub const fn decode32(raw: u32) -> Insn {
    let op1 = (raw & 0xFF) as u8;
    let a = ((raw >> 8) & 0xF) as u8;
    let b = ((raw >> 12) & 0xF) as u8;
    let c = ((raw >> 28) & 0xF) as u8;
    let const16 = ((raw >> 12) & 0xFFFF) as u16;
    let const9_u = (raw >> 12) & 0x1FF;
    let const9_s = sign_ext(const9_u, 9);
    let op2_rc = ((raw >> 21) & 0x7F) as u8;
    let op2_rr = ((raw >> 20) & 0xFF) as u8;
    let bit31 = (raw >> 31) != 0;

    let op = match op1 {
        // System instructions (SYS format)
        0x0D => match (raw >> 22) & 0x3F {
            0x00 => Op::Nop32,
            0x03 => Op::Fret32,
            0x04 => Op::Debug,
            0x06 => Op::Ret32,
            0x07 => Op::Rfe32,
            0x08 => Op::Svlcx,
            0x09 => Op::Rslcx,
            0x0C => Op::Enable,
            0x0D => Op::Disable,
            0x0E => Op::Restore { a },
            0x0F => Op::DisableSave { a },
            0x12 => Op::Dsync,
            0x13 => Op::Isync,
            0x16 => Op::Wait,
            _ => Op::Unknown,
        },
        // Service routine (RC format, op1 = 0xAD)
        0xAD => match op2_rc {
            0x00 => Op::Bisr32 {
                const9: const9_u as u16,
            },
            _ => Op::Unknown,
        },
        // CSFR
        0x4D => Op::Mfcr { c, offset: const16 },
        0xCD => Op::Mtcr { offset: const16, a },

        // Address arithmetic (RR format, op1 = 0x01)
        0x01 => match op2_rr {
            0x00 => Op::MovAA32 { c, b },
            0x01 => Op::AddA32 { c, a, b },
            0x02 => Op::SubA32 { c, a, b },
            0x60 => Op::AddscA {
                c,
                b,
                a,
                n: ((raw >> 16) & 0x3) as u8,
            },
            _ => Op::Unknown,
        },

        // Data ALU (RR format, op1 = 0x0B)
        0x0B => match op2_rr {
            0x00 => Op::Add32 { c, a, b },
            0x04 => Op::Addx { c, a, b },
            0x05 => Op::Addc { c, a, b },
            0x08 => Op::Sub32 { c, a, b },
            0x0C => Op::Subx { c, a, b },
            0x0D => Op::Subc { c, a, b },
            0x10 => Op::Eq { c, a, b },
            0x11 => Op::Ne { c, a, b },
            0x12 => Op::Lt { c, a, b },
            0x13 => Op::LtU { c, a, b },
            0x14 => Op::Ge { c, a, b },
            0x15 => Op::GeU { c, a, b },
            0x18 => Op::Min { c, a, b },
            0x19 => Op::MinU { c, a, b },
            0x1A => Op::Max { c, a, b },
            0x1B => Op::MaxU { c, a, b },
            0x1F => Op::Mov32Reg { c, b },
            0x80 => Op::MovS64 { c, b },
            0x81 => Op::Mov64 { c, a, b },
            op2 => match decode_accum_cond(op2) {
                Some((acc, cmp)) => Op::AccumCondReg { acc, cmp, c, a, b },
                None => Op::Unknown,
            },
        },

        // Data Logic / Shift / CLZ (RR format, op1 = 0x0F)
        0x0F => match op2_rr {
            0x00 => Op::Sh32 { c, a, b },
            0x01 => Op::Sha32 { c, a, b },
            0x08 => Op::And32 { c, a, b },
            0x09 => Op::Nand32 { c, a, b },
            0x0A => Op::Or32 { c, a, b },
            0x0B => Op::Nor32 { c, a, b },
            0x0C => Op::Xor32 { c, a, b },
            0x0D => Op::Xnor32 { c, a, b },
            0x0E => Op::Andn32 { c, a, b },
            0x0F => Op::Orn32 { c, a, b },
            0x1B => Op::Clz { c, a },
            _ => Op::Unknown,
        },

        // Multiply (RC format op1 = 0x53, RR2 format op1 = 0x73)
        0x53 => match op2_rc {
            0x01 => Op::Mul32Imm {
                c,
                a,
                const9: const9_s,
            },
            0x02 => Op::MulU64Imm {
                c,
                a,
                const9: const9_u,
            },
            0x03 => Op::Mul64Imm {
                c,
                a,
                const9: const9_s,
            },
            _ => Op::Unknown,
        },
        0x73 => match (raw >> 16) & 0x3FF {
            0x00A => Op::Mul32 { c, a, b },
            0x068 => Op::MulU64 { c, a, b },
            0x06A => Op::Mul64 { c, a, b },
            _ => Op::Unknown,
        },

        // Divide & single-precision FPU (RR format op1 = 0x4B, RRR format op1 = 0x6B)
        0x4B => {
            let op2e = (((raw >> 16) & 0x3) << 8) | ((raw >> 20) & 0xFF);
            match op2e {
                0x100 => Op::CmpF { c, a, b },
                0x104 => Op::MulF { c, a, b },
                0x105 => Op::DivF { c, a, b },
                0x110 => Op::Ftoi { c, a },
                0x112 => Op::Ftou { c, a },
                0x113 => Op::Ftoiz { c, a },
                0x114 => Op::Itof { c, a },
                0x116 => Op::Utof { c, a },
                0x117 => Op::Ftouz { c, a },
                0x120 => Op::Div { c, a, b },
                0x121 => Op::DivU { c, a, b },
                _ => Op::Unknown,
            }
        }
        0x6B => {
            let s3 = ((raw >> 24) & 0xF) as u8;
            let op2e = (((raw >> 16) & 0x3) << 4) | ((raw >> 20) & 0xF);
            match op2e {
                0x12 => Op::AddF { c, a, b },
                0x13 => Op::SubF { c, a, b },
                0x16 => Op::MaddF { c, s3, a, b },
                0x17 => Op::MsubF { c, s3, a, b },
                _ => Op::Unknown,
            }
        }

        // Conditional add / select (RCR op1 = 0xAB, RRR op1 = 0x2B)
        0xAB => {
            let s3 = ((raw >> 24) & 0xF) as u8;
            match (raw >> 21) & 0x7 {
                0x0 => Op::CaddImm {
                    c,
                    s3,
                    a,
                    const9: const9_s,
                },
                0x1 => Op::CaddnImm {
                    c,
                    s3,
                    a,
                    const9: const9_s,
                },
                0x4 => Op::SelImm {
                    c,
                    s3,
                    a,
                    const9: const9_s,
                },
                0x5 => Op::SelnImm {
                    c,
                    s3,
                    a,
                    const9: const9_s,
                },
                _ => Op::Unknown,
            }
        }
        0x2B => {
            let s3 = ((raw >> 24) & 0xF) as u8;
            match (raw >> 20) & 0xF {
                0x0 => Op::Cadd { c, s3, a, b },
                0x1 => Op::Caddn { c, s3, a, b },
                0x2 => Op::Csub { c, s3, a, b },
                0x3 => Op::Csubn { c, s3, a, b },
                0x4 => Op::Sel { c, s3, a, b },
                0x5 => Op::Seln { c, s3, a, b },
                _ => Op::Unknown,
            }
        }

        // ALU immediate (RC format, op1 = 0x8B)
        0x8B => match op2_rc {
            0x00 => Op::AddImm {
                c,
                a,
                const9: const9_s,
            },
            0x08 => Op::RsubImm {
                c,
                a,
                const9: const9_s,
            },
            0x10 => Op::EqImm {
                c,
                a,
                const9: const9_s,
            },
            0x11 => Op::NeImm {
                c,
                a,
                const9: const9_s,
            },
            0x12 => Op::LtImm {
                c,
                a,
                const9: const9_s,
            },
            0x13 => Op::LtUImm {
                c,
                a,
                const9: const9_u,
            },
            0x14 => Op::GeImm {
                c,
                a,
                const9: const9_s,
            },
            0x15 => Op::GeUImm {
                c,
                a,
                const9: const9_u,
            },
            op2 => match decode_accum_cond(op2) {
                Some((acc, cmp)) => {
                    let imm = match cmp {
                        CmpOp::LtU | CmpOp::GeU => const9_u,
                        _ => const9_s as u32,
                    };
                    Op::AccumCondImm {
                        acc,
                        cmp,
                        c,
                        a,
                        const9: imm,
                    }
                }
                None => Op::Unknown,
            },
        },

        // Logic / Shift immediate (RC format, op1 = 0x8F)
        0x8F => match op2_rc {
            0x00 => Op::ShImm {
                c,
                a,
                const9: const9_s,
            },
            0x01 => Op::ShaImm {
                c,
                a,
                const9: const9_s,
            },
            0x08 => Op::AndImm {
                c,
                a,
                const9: const9_u,
            },
            0x09 => Op::NandImm {
                c,
                a,
                const9: const9_u,
            },
            0x0A => Op::OrImm {
                c,
                a,
                const9: const9_u,
            },
            0x0B => Op::NorImm {
                c,
                a,
                const9: const9_u,
            },
            0x0C => Op::XorImm {
                c,
                a,
                const9: const9_u,
            },
            0x0D => Op::XnorImm {
                c,
                a,
                const9: const9_u,
            },
            0x0E => Op::AndnImm {
                c,
                a,
                const9: const9_u,
            },
            0x0F => Op::OrnImm {
                c,
                a,
                const9: const9_u,
            },
            _ => Op::Unknown,
        },

        // RLC immediate moves & ADDI/ADDIH
        0x1B => Op::Addi {
            c,
            a,
            const16: const16 as i16 as i32,
        },
        0x3B => Op::Mov32Imm {
            c,
            const16: const16 as i16 as i32,
        },
        0x7B => Op::MovH { c, const16 },
        0x91 => Op::MovhA { c, const16 },
        0x9B => Op::Addih { c, a, const16 },
        0xBB => Op::MovU { c, const16 },

        // Bitfield extract / insert / imask / dextr (RRPW 0x37/0x77, RRPW reg-pos 0x57, RCPW 0xB7)
        0x37 => {
            let width = ((raw >> 16) & 0x1F) as u8;
            let pos = ((raw >> 23) & 0x1F) as u8;
            match (raw >> 21) & 0x3 {
                0x0 => Op::InsertReg {
                    c,
                    a,
                    b,
                    pos,
                    width,
                },
                0x1 => Op::ImaskReg { c, b, pos, width },
                0x2 => Op::ExtrImm { c, a, pos, width },
                0x3 => Op::ExtrUImm { c, a, pos, width },
                _ => Op::Unknown,
            }
        }
        0x57 => {
            let width = ((raw >> 16) & 0x1F) as u8;
            let d_pos = ((raw >> 24) & 0xF) as u8;
            match (raw >> 21) & 0x3 {
                0x0 => Op::InsertRegPos {
                    c,
                    a,
                    b,
                    d_pos,
                    width,
                },
                0x1 => Op::ImaskRegPos { c, b, d_pos, width },
                0x2 => Op::ExtrReg { c, a, d_pos, width },
                0x3 => Op::ExtrUReg { c, a, d_pos, width },
                _ => Op::Unknown,
            }
        }
        0x77 => {
            let pos = ((raw >> 23) & 0x1F) as u8;
            Op::DextrImm { c, a, b, pos }
        }
        0xB7 => {
            let width = ((raw >> 16) & 0x1F) as u8;
            let pos = ((raw >> 23) & 0x1F) as u8;
            match (raw >> 21) & 0x3 {
                0x0 => Op::InsertImm {
                    c,
                    a,
                    const4: b,
                    pos,
                    width,
                },
                0x1 => Op::ImaskImm {
                    c,
                    const4: b,
                    pos,
                    width,
                },
                _ => Op::Unknown,
            }
        }

        // Unconditional jumps and calls (B format)
        0x1D => Op::J32 {
            disp24: b_disp24_signed(raw),
        },
        0x5D => Op::Jl {
            disp24: b_disp24_signed(raw),
        },
        0x61 => Op::Fcall {
            disp24: b_disp24_signed(raw),
        },
        0x6D => Op::Call {
            disp24: b_disp24_signed(raw),
        },
        0x9D => Op::Ja {
            disp24: b_disp24_abs(raw),
        },
        0xED => Op::Calla {
            disp24: b_disp24_abs(raw),
        },

        // Indirect jump / call (RR format, op1 = 0x2D)
        0x2D => match (raw >> 20) & 0x3 {
            0x0 => Op::Calli { a },
            0x2 => Op::Jli { a },
            0x3 => Op::Ji32 { a },
            _ => Op::Unknown,
        },

        // Conditional branches (BRR / BRC / BRN / BO)
        0x5F => {
            let disp15 = br_disp15(raw);
            if bit31 {
                Op::Jne {
                    s1: a,
                    s2: b,
                    disp15,
                }
            } else {
                Op::Jeq {
                    s1: a,
                    s2: b,
                    disp15,
                }
            }
        }
        0xDF => {
            let disp15 = br_disp15(raw);
            let const4 = sign_ext(b as u32, 4);
            if bit31 {
                Op::JneImm {
                    s1: a,
                    const4,
                    disp15,
                }
            } else {
                Op::JeqImm {
                    s1: a,
                    const4,
                    disp15,
                }
            }
        }
        0x3F => {
            let disp15 = br_disp15(raw);
            if bit31 {
                Op::JltU {
                    s1: a,
                    s2: b,
                    disp15,
                }
            } else {
                Op::Jlt {
                    s1: a,
                    s2: b,
                    disp15,
                }
            }
        }
        0xBF => {
            let disp15 = br_disp15(raw);
            if bit31 {
                Op::JltUImm {
                    s1: a,
                    const4: b as u32,
                    disp15,
                }
            } else {
                Op::JltImm {
                    s1: a,
                    const4: sign_ext(b as u32, 4),
                    disp15,
                }
            }
        }
        0x7F => {
            let disp15 = br_disp15(raw);
            if bit31 {
                Op::JgeU {
                    s1: a,
                    s2: b,
                    disp15,
                }
            } else {
                Op::Jge {
                    s1: a,
                    s2: b,
                    disp15,
                }
            }
        }
        0xFF => {
            let disp15 = br_disp15(raw);
            if bit31 {
                Op::JgeUImm {
                    s1: a,
                    const4: b as u32,
                    disp15,
                }
            } else {
                Op::JgeImm {
                    s1: a,
                    const4: sign_ext(b as u32, 4),
                    disp15,
                }
            }
        }
        0x7D => {
            let disp15 = br_disp15(raw);
            if bit31 {
                Op::JneA { a, b, disp15 }
            } else {
                Op::JeqA { a, b, disp15 }
            }
        }
        0xBD => {
            let disp15 = br_disp15(raw);
            if bit31 {
                Op::JnzA { a, disp15 }
            } else {
                Op::JzA { a, disp15 }
            }
        }
        0x6F | 0xEF => {
            let disp15 = br_disp15(raw);
            let pos = (((raw >> 7) & 1) << 4 | ((raw >> 12) & 0xF)) as u8;
            if bit31 {
                Op::JnzT { s1: a, pos, disp15 }
            } else {
                Op::JzT { s1: a, pos, disp15 }
            }
        }
        0xFD => {
            if !bit31 {
                Op::Loop {
                    b,
                    disp15: br_disp15(raw),
                }
            } else {
                Op::Unknown
            }
        }

        // BOL loads / stores / LEA (16-bit signed offset)
        0x19 => Op::LdW32Off16 {
            a,
            b,
            off16: bol_off16(raw),
        },
        0x39 => Op::LdBu32Off16 {
            a,
            b,
            off16: bol_off16(raw),
        },
        0x59 => Op::StW32Off16 {
            b,
            a,
            off16: bol_off16(raw),
        },
        0x79 => Op::LdB32Off16 {
            a,
            b,
            off16: bol_off16(raw),
        },
        0x99 => Op::LdA32Off16 {
            a,
            b,
            off16: bol_off16(raw),
        },
        0xB9 => Op::LdHu32Off16 {
            a,
            b,
            off16: bol_off16(raw),
        },
        0xC9 => Op::LdH32Off16 {
            a,
            b,
            off16: bol_off16(raw),
        },
        0xD9 => Op::Lea {
            a,
            b,
            off16: bol_off16(raw),
        },
        0xE9 => Op::StB32Off16 {
            b,
            a,
            off16: bol_off16(raw),
        },
        0xF9 => Op::StH32Off16 {
            b,
            a,
            off16: bol_off16(raw),
        },
        0xB5 => Op::StA32Off16 {
            b,
            a,
            off16: bol_off16(raw),
        },

        // ABS format loads / LEA / LHA (18-bit absolute address)
        0x85 => {
            let off18 = ((raw >> 16) & 0x3F)
                | (((raw >> 28) & 0xF) << 6)
                | (((raw >> 22) & 0xF) << 10)
                | (((raw >> 12) & 0xF) << 14);
            let addr = ((off18 & 0x3_C000) << 14) | (off18 & 0x3FFF);
            match (raw >> 26) & 0x3 {
                0x0 => Op::LdW32Abs { a, addr },
                0x1 => Op::LdD32Abs { a, addr },
                0x2 => Op::LdA32Abs { a, addr },
                0x3 => Op::LdDa32Abs { a, addr },
                _ => Op::Unknown,
            }
        }
        0xC5 => {
            let off18 = ((raw >> 16) & 0x3F)
                | (((raw >> 28) & 0xF) << 6)
                | (((raw >> 22) & 0xF) << 10)
                | (((raw >> 12) & 0xF) << 14);
            match (raw >> 26) & 0x3 {
                0x0 => Op::LeaAbs {
                    a,
                    addr: ((off18 & 0x3_C000) << 14) | (off18 & 0x3FFF),
                },
                0x1 => Op::LeaAbs {
                    a,
                    addr: off18 << 14,
                },
                _ => Op::Unknown,
            }
        }
        // BIT format insert (INS.T / INSN.T, op1 = 0x67)
        0x67 => {
            let pos1 = ((raw >> 16) & 0x1F) as u8;
            let pos2 = ((raw >> 23) & 0x1F) as u8;
            match (raw >> 21) & 0x3 {
                0x0 => Op::InsT {
                    c,
                    a,
                    b,
                    pos1,
                    pos2,
                    invert: false,
                },
                0x1 => Op::InsT {
                    c,
                    a,
                    b,
                    pos1,
                    pos2,
                    invert: true,
                },
                _ => Op::Unknown,
            }
        }
        // BIT format single-bit logic (op1 = 0x87: AND.T/OR.T/NOR.T/ANDN.T; op1 = 0x07: NAND.T/ORN.T/XNOR.T/XOR.T)
        0x87 | 0x07 => {
            let pos1 = ((raw >> 16) & 0x1F) as u8;
            let pos2 = ((raw >> 23) & 0x1F) as u8;
            let bit_op = match (op1, (raw >> 21) & 0x3) {
                (0x87, 0x0) => BitLogicOp::And,
                (0x87, 0x1) => BitLogicOp::Or,
                (0x87, 0x2) => BitLogicOp::Nor,
                (0x87, 0x3) => BitLogicOp::Andn,
                (0x07, 0x0) => BitLogicOp::Nand,
                (0x07, 0x1) => BitLogicOp::Orn,
                (0x07, 0x2) => BitLogicOp::Xnor,
                _ => BitLogicOp::Xor,
            };
            Op::BitLogicT {
                op: bit_op,
                c,
                a,
                b,
                pos1,
                pos2,
            }
        }

        // MADD (RCR op1 = 0x13, RRR2 op1 = 0x03)
        0x13 => {
            let s3 = ((raw >> 24) & 0xF) as u8;
            match (raw >> 21) & 0x7 {
                0x1 => Op::Madd32Imm {
                    c,
                    s3,
                    a,
                    const9: const9_s,
                },
                0x2 => Op::MaddU64Imm {
                    c,
                    s3,
                    a,
                    const9: const9_u,
                },
                0x3 => Op::Madd64Imm {
                    c,
                    s3,
                    a,
                    const9: const9_s,
                },
                _ => Op::Unknown,
            }
        }
        0x03 => {
            let s3 = ((raw >> 24) & 0xF) as u8;
            match (raw >> 16) & 0xFF {
                0x0A => Op::Madd32 { c, s3, a, b },
                0x68 => Op::MaddU64 { c, s3, a, b },
                0x6A => Op::Madd64 { c, s3, a, b },
                _ => Op::Unknown,
            }
        }
        // RRRR extract / insert / dextr (op1 = 0x17)
        0x17 => {
            let s3 = ((raw >> 24) & 0xF) as u8;
            match (raw >> 21) & 0x7 {
                0x0 => Op::InsertRegPair { c, s3, a, b },
                0x2 => Op::ExtrRegPair {
                    c,
                    s3,
                    a,
                    signed: true,
                },
                0x3 => Op::ExtrRegPair {
                    c,
                    s3,
                    a,
                    signed: false,
                },
                0x4 => Op::DextrReg { c, s3, a, b },
                _ => Op::Unknown,
            }
        }

        // BO loads / stores / LDMST / LEA (10-bit signed offset: postinc 0x0x, preinc 0x1x, shortoff 0x2x)
        0x09 => {
            let op2 = (raw >> 22) & 0x3F;
            let off10 = bo_off10(raw);
            match op2 {
                0x24 => Op::LdW32Off10 { a, b, off10 },
                0x26 => Op::LdA32Off10 { a, b, off10 },
                _ => {
                    let mode = match op2 >> 4 {
                        0x0 => Some(BoAddrMode::PostInc),
                        0x1 => Some(BoAddrMode::PreInc),
                        0x2 => Some(BoAddrMode::ShortOff),
                        _ => None,
                    };
                    let kind = match op2 & 0xF {
                        0x0 => Some(BoMemKind::B),
                        0x1 => Some(BoMemKind::Bu),
                        0x2 => Some(BoMemKind::H),
                        0x3 => Some(BoMemKind::Hu),
                        0x4 => Some(BoMemKind::W),
                        0x5 => Some(BoMemKind::D),
                        0x6 => Some(BoMemKind::A),
                        0x7 => Some(BoMemKind::Da),
                        _ => None,
                    };
                    match (mode, kind) {
                        (Some(mode), Some(kind)) => Op::LdBo {
                            kind,
                            mode,
                            a,
                            b,
                            off10,
                        },
                        _ => Op::Unknown,
                    }
                }
            }
        }
        0x89 => {
            let op2 = (raw >> 22) & 0x3F;
            let off10 = bo_off10(raw);
            match op2 {
                0x24 => Op::StW32Off10 { b, a, off10 },
                0x26 => Op::StA32Off10 { b, a, off10 },
                _ => {
                    let mode = match op2 >> 4 {
                        0x0 => Some(BoAddrMode::PostInc),
                        0x1 => Some(BoAddrMode::PreInc),
                        0x2 => Some(BoAddrMode::ShortOff),
                        _ => None,
                    };
                    let kind = match op2 & 0xF {
                        0x0 => Some(BoMemKind::B),
                        0x2 => Some(BoMemKind::H),
                        0x4 => Some(BoMemKind::W),
                        0x5 => Some(BoMemKind::D),
                        0x6 => Some(BoMemKind::A),
                        0x7 => Some(BoMemKind::Da),
                        _ => None,
                    };
                    match (mode, kind) {
                        (Some(mode), Some(kind)) => Op::StBo {
                            kind,
                            mode,
                            b,
                            a,
                            off10,
                        },
                        _ => Op::Unknown,
                    }
                }
            }
        }
        0x49 => {
            let op2 = (raw >> 22) & 0x3F;
            let off10 = bo_off10(raw);
            match op2 {
                0x01 => Op::Ldmst {
                    mode: BoAddrMode::PostInc,
                    a,
                    b,
                    off10,
                },
                0x11 => Op::Ldmst {
                    mode: BoAddrMode::PreInc,
                    a,
                    b,
                    off10,
                },
                0x21 => Op::Ldmst {
                    mode: BoAddrMode::ShortOff,
                    a,
                    b,
                    off10,
                },
                0x28 => Op::LeaOff10 { a, b, off10 },
                _ => Op::Unknown,
            }
        }

        _ => Op::Unknown,
    };

    Insn { raw, len: 4, op }
}

impl fmt::Display for Insn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.op {
            Op::Nop16 | Op::Nop32 => write!(f, "nop"),
            Op::Dsync => write!(f, "dsync"),
            Op::Isync => write!(f, "isync"),
            Op::Enable => write!(f, "enable"),
            Op::Disable => write!(f, "disable"),
            Op::DisableSave { a } => write!(f, "disable %d{a}"),
            Op::Restore { a } => write!(f, "restore %d{a}"),
            Op::Wait => write!(f, "wait"),
            Op::Debug => write!(f, "debug"),
            Op::Mfcr { c, offset } => write!(f, "mfcr %d{c}, 0x{offset:04X}"),
            Op::Mtcr { offset, a } => write!(f, "mtcr 0x{offset:04X}, %d{a}"),
            Op::Bisr16 { const8 } => write!(f, "bisr 0x{const8:X}"),
            Op::Bisr32 { const9 } => write!(f, "bisr 0x{const9:X}"),
            Op::Call { disp24 } => write!(f, "call {:+}", disp24 * 2),
            Op::Calla { disp24 } => write!(f, "calla 0x{disp24:08X}"),
            Op::Calli { a } => write!(f, "calli %a{a}"),
            Op::Fcall { disp24 } => write!(f, "fcall {:+}", disp24 * 2),
            Op::Ret16 | Op::Ret32 => write!(f, "ret"),
            Op::Fret16 | Op::Fret32 => write!(f, "fret"),
            Op::Rfe16 | Op::Rfe32 => write!(f, "rfe"),
            Op::Svlcx => write!(f, "svlcx"),
            Op::Rslcx => write!(f, "rslcx"),
            Op::J16 { disp8 } => write!(f, "j {:+}", i32::from(disp8) * 2),
            Op::J32 { disp24 } => write!(f, "j {:+}", disp24 * 2),
            Op::Ja { disp24 } => write!(f, "ja 0x{disp24:08X}"),
            Op::Jl { disp24 } => write!(f, "jl {:+}", disp24 * 2),
            Op::Ji16 { a } | Op::Ji32 { a } => write!(f, "ji %a{a}"),
            Op::Jli { a } => write!(f, "jli %a{a}"),
            Op::Jeq { s1, s2, disp15 } => write!(f, "jeq %d{s1}, %d{s2}, {:+}", disp15 * 2),
            Op::JeqImm { s1, const4, disp15 } => {
                write!(f, "jeq %d{s1}, {const4}, {:+}", disp15 * 2)
            }
            Op::Jne { s1, s2, disp15 } => write!(f, "jne %d{s1}, %d{s2}, {:+}", disp15 * 2),
            Op::JneImm { s1, const4, disp15 } => {
                write!(f, "jne %d{s1}, {const4}, {:+}", disp15 * 2)
            }
            Op::Jlt { s1, s2, disp15 } => write!(f, "jlt %d{s1}, %d{s2}, {:+}", disp15 * 2),
            Op::JltImm { s1, const4, disp15 } => {
                write!(f, "jlt %d{s1}, {const4}, {:+}", disp15 * 2)
            }
            Op::JltU { s1, s2, disp15 } => write!(f, "jlt.u %d{s1}, %d{s2}, {:+}", disp15 * 2),
            Op::JltUImm { s1, const4, disp15 } => {
                write!(f, "jlt.u %d{s1}, {const4}, {:+}", disp15 * 2)
            }
            Op::Jge { s1, s2, disp15 } => write!(f, "jge %d{s1}, %d{s2}, {:+}", disp15 * 2),
            Op::JgeImm { s1, const4, disp15 } => {
                write!(f, "jge %d{s1}, {const4}, {:+}", disp15 * 2)
            }
            Op::JgeU { s1, s2, disp15 } => write!(f, "jge.u %d{s1}, %d{s2}, {:+}", disp15 * 2),
            Op::JgeUImm { s1, const4, disp15 } => {
                write!(f, "jge.u %d{s1}, {const4}, {:+}", disp15 * 2)
            }
            Op::JeqA { a, b, disp15 } => write!(f, "jeq.a %a{a}, %a{b}, {:+}", disp15 * 2),
            Op::JneA { a, b, disp15 } => write!(f, "jne.a %a{a}, %a{b}, {:+}", disp15 * 2),
            Op::JzA { a, disp15 } => write!(f, "jz.a %a{a}, {:+}", disp15 * 2),
            Op::JnzA { a, disp15 } => write!(f, "jnz.a %a{a}, {:+}", disp15 * 2),
            Op::Jz16 { b, disp4 } => write!(f, "jz %d{b}, +{}", disp4 * 2),
            Op::Jnz16 { b, disp4 } => write!(f, "jnz %d{b}, +{}", disp4 * 2),
            Op::Jz16D15 { disp8 } => write!(f, "jz %d15, {:+}", i32::from(disp8) * 2),
            Op::Jnz16D15 { disp8 } => write!(f, "jnz %d15, {:+}", i32::from(disp8) * 2),
            Op::JzT { s1, pos, disp15 } => write!(f, "jz.t %d{s1}, {pos}, {:+}", disp15 * 2),
            Op::JnzT { s1, pos, disp15 } => write!(f, "jnz.t %d{s1}, {pos}, {:+}", disp15 * 2),
            Op::Loop { b, disp15 } => write!(f, "loop %a{b}, {:+}", disp15 * 2),
            Op::MovhA { c, const16 } => write!(f, "movh.a %a{c}, 0x{const16:04X}"),
            Op::Lea { a, b, off16 } => write!(f, "lea %a{a}, [%a{b}]{off16}"),
            Op::MovAA16 { c, b } | Op::MovAA32 { c, b } => write!(f, "mov.aa %a{c}, %a{b}"),
            Op::MovA16 { c, b } => write!(f, "mov.a %a{c}, %d{b}"),
            Op::MovA16Imm { c, const4 } => write!(f, "mov.a %a{c}, {const4}"),
            Op::MovD16 { c, b } => write!(f, "mov.d %d{c}, %a{b}"),
            Op::AddA16 { c, b } => write!(f, "add.a %a{c}, %a{b}"),
            Op::AddA16Imm { c, const4 } => write!(f, "add.a %a{c}, {const4}"),
            Op::AddA32 { c, a, b } => write!(f, "add.a %a{c}, %a{a}, %a{b}"),
            Op::SubA32 { c, a, b } => write!(f, "sub.a %a{c}, %a{a}, %a{b}"),
            Op::AddscA { c, b, a, n } => write!(f, "addsc.a %a{c}, %a{b}, %d{a}, {n}"),
            Op::Mov16Imm { c, const4 } => write!(f, "mov %d{c}, {const4}"),
            Op::Mov16Reg { c, b } => write!(f, "mov %d{c}, %d{b}"),
            Op::Mov32Imm { c, const16 } => write!(f, "mov %d{c}, {const16}"),
            Op::MovU { c, const16 } => write!(f, "mov.u %d{c}, 0x{const16:04X}"),
            Op::MovH { c, const16 } => write!(f, "movh %d{c}, 0x{const16:04X}"),
            Op::Add16 { c, b } => write!(f, "add %d{c}, %d{b}"),
            Op::Add16Imm { c, const4 } => write!(f, "add %d{c}, {const4}"),
            Op::Add32 { c, a, b } => write!(f, "add %d{c}, %d{a}, %d{b}"),
            Op::Addi { c, a, const16 } => write!(f, "addi %d{c}, %d{a}, {const16}"),
            Op::Sub16 { c, b } => write!(f, "sub %d{c}, %d{b}"),
            Op::Sub32 { c, a, b } => write!(f, "sub %d{c}, %d{a}, %d{b}"),
            Op::RsubImm { c, a, const9 } => write!(f, "rsub %d{c}, %d{a}, {const9}"),
            Op::And16 { c, b } => write!(f, "and %d{c}, %d{b}"),
            Op::And32 { c, a, b } => write!(f, "and %d{c}, %d{a}, %d{b}"),
            Op::AndImm { c, a, const9 } => write!(f, "and %d{c}, %d{a}, 0x{const9:X}"),
            Op::Or16 { c, b } => write!(f, "or %d{c}, %d{b}"),
            Op::Or32 { c, a, b } => write!(f, "or %d{c}, %d{a}, %d{b}"),
            Op::OrImm { c, a, const9 } => write!(f, "or %d{c}, %d{a}, 0x{const9:X}"),
            Op::Xor16 { c, b } => write!(f, "xor %d{c}, %d{b}"),
            Op::Xor32 { c, a, b } => write!(f, "xor %d{c}, %d{a}, %d{b}"),
            Op::XorImm { c, a, const9 } => write!(f, "xor %d{c}, %d{a}, 0x{const9:X}"),
            Op::Sh16 { c, const4 } => write!(f, "sh %d{c}, {const4}"),
            Op::Sh32 { c, a, b } => write!(f, "sh %d{c}, %d{a}, %d{b}"),
            Op::ShImm { c, a, const9 } => write!(f, "sh %d{c}, %d{a}, {const9}"),
            Op::ShaImm { c, a, const9 } => write!(f, "sha %d{c}, %d{a}, {const9}"),
            Op::Clz { c, a } => write!(f, "clz %d{c}, %d{a}"),
            Op::ExtrUImm { c, a, pos, width } => write!(f, "extr.u %d{c}, %d{a}, {pos}, {width}"),
            Op::ExtrImm { c, a, pos, width } => write!(f, "extr %d{c}, %d{a}, {pos}, {width}"),
            Op::InsertRegPos {
                c,
                a,
                b,
                d_pos,
                width,
            } => {
                write!(f, "insert %d{c}, %d{a}, %d{b}, %d{d_pos}, {width}")
            }
            Op::ImaskRegPos { c, b, d_pos, width } => {
                write!(f, "imask %e{c}, %d{b}, %d{d_pos}, {width}")
            }
            Op::ExtrReg { c, a, d_pos, width } => {
                write!(f, "extr %d{c}, %d{a}, %d{d_pos}, {width}")
            }
            Op::ExtrUReg { c, a, d_pos, width } => {
                write!(f, "extr.u %d{c}, %d{a}, %d{d_pos}, {width}")
            }
            Op::Mul32 { c, a, b } => write!(f, "mul %d{c}, %d{a}, %d{b}"),
            Op::Mul64 { c, a, b } => write!(f, "mul %e{c}, %d{a}, %d{b}"),
            Op::MulU64 { c, a, b } => write!(f, "mul.u %e{c}, %d{a}, %d{b}"),
            Op::Eq { c, a, b } => write!(f, "eq %d{c}, %d{a}, %d{b}"),
            Op::EqImm { c, a, const9 } => write!(f, "eq %d{c}, %d{a}, {const9}"),
            Op::Ne { c, a, b } => write!(f, "ne %d{c}, %d{a}, %d{b}"),
            Op::Lt { c, a, b } => write!(f, "lt %d{c}, %d{a}, %d{b}"),
            Op::LtU { c, a, b } => write!(f, "lt.u %d{c}, %d{a}, %d{b}"),
            Op::LdW16 { c, b } => write!(f, "ld.w %d{c}, [%a{b}]"),
            Op::LdW16Off { c, b, off4 } => write!(f, "ld.w %d{c}, [%a{b}]{}", off4 * 4),
            Op::LdA16 { c, b } => write!(f, "ld.a %a{c}, [%a{b}]"),
            Op::LdA16Off { c, b, off4 } => write!(f, "ld.a %a{c}, [%a{b}]{}", off4 * 4),
            Op::LdW32Off16 { a, b, off16 } => write!(f, "ld.w %d{a}, [%a{b}]{off16}"),
            Op::LdW32Off10 { a, b, off10 } => write!(f, "ld.w %d{a}, [%a{b}]{off10}"),
            Op::LdBu32Off16 { a, b, off16 } => write!(f, "ld.bu %d{a}, [%a{b}]{off16}"),
            Op::LdHu32Off16 { a, b, off16 } => write!(f, "ld.hu %d{a}, [%a{b}]{off16}"),
            Op::LdA32Off16 { a, b, off16 } => write!(f, "ld.a %a{a}, [%a{b}]{off16}"),
            Op::LdA32Off10 { a, b, off10 } => write!(f, "ld.a %a{a}, [%a{b}]{off10}"),
            Op::StW16 { b, a } => write!(f, "st.w [%a{b}], %d{a}"),
            Op::StW16Off { b, a, off4 } => write!(f, "st.w [%a{b}]{}, %d{a}", off4 * 4),
            Op::StA16 { b, a } => write!(f, "st.a [%a{b}], %a{a}"),
            Op::StW32Off16 { b, a, off16 } => write!(f, "st.w [%a{b}]{off16}, %d{a}"),
            Op::StW32Off10 { b, a, off10 } => write!(f, "st.w [%a{b}]{off10}, %d{a}"),
            Op::StB32Off16 { b, a, off16 } => write!(f, "st.b [%a{b}]{off16}, %d{a}"),
            Op::StH32Off16 { b, a, off16 } => write!(f, "st.h [%a{b}]{off16}, %d{a}"),
            Op::StA32Off16 { b, a, off16 } => write!(f, "st.a [%a{b}]{off16}, %a{a}"),
            Op::StA32Off10 { b, a, off10 } => write!(f, "st.a [%a{b}]{off10}, %a{a}"),
            Op::LdBu16 { c, b } => write!(f, "ld.bu %d{c}, [%a{b}]"),
            Op::LdBu16PostInc { c, b } => write!(f, "ld.bu %d{c}, [%a{b}+]"),
            Op::LdH16 { c, b } => write!(f, "ld.h %d{c}, [%a{b}]"),
            Op::LdH16PostInc { c, b } => write!(f, "ld.h %d{c}, [%a{b}+]"),
            Op::LdA16PostInc { c, b } => write!(f, "ld.a %a{c}, [%a{b}+]"),
            Op::LdW16PostInc { c, b } => write!(f, "ld.w %d{c}, [%a{b}+]"),
            Op::StB16PostInc { b, a } => write!(f, "st.b [%a{b}+], %d{a}"),
            Op::StH16PostInc { b, a } => write!(f, "st.h [%a{b}+], %d{a}"),
            Op::StA16PostInc { b, a } => write!(f, "st.a [%a{b}+], %a{a}"),
            Op::StW16PostInc { b, a } => write!(f, "st.w [%a{b}+], %d{a}"),
            Op::StB16 { b, a } => write!(f, "st.b [%a{b}], %d{a}"),
            Op::StH16 { b, a } => write!(f, "st.h [%a{b}], %d{a}"),
            Op::LdB32Off16 { a, b, off16 } => write!(f, "ld.b %d{a}, [%a{b}]{off16}"),
            Op::LdH32Off16 { a, b, off16 } => write!(f, "ld.h %d{a}, [%a{b}]{off16}"),
            Op::SubA16Imm { const8 } => write!(f, "sub.a %a10, {const8}"),
            Op::Not16 { c } => write!(f, "not %d{c}"),
            Op::Sha16 { c, const4 } => write!(f, "sha %d{c}, {const4}"),
            Op::MovE16Imm { c, const4 } => write!(f, "mov %e{c}, {const4}"),
            Op::Mul16 { c, b } => write!(f, "mul %d{c}, %d{b}"),
            Op::Addih { c, a, const16 } => write!(f, "addih %d{c}, %d{a}, 0x{const16:04X}"),
            Op::Mul32Imm { c, a, const9 } => write!(f, "mul %d{c}, %d{a}, {const9}"),
            Op::Mul64Imm { c, a, const9 } => write!(f, "mul %e{c}, %d{a}, {const9}"),
            Op::MulU64Imm { c, a, const9 } => write!(f, "mul.u %e{c}, %d{a}, {const9}"),
            Op::InsertReg {
                c,
                a,
                b,
                pos,
                width,
            } => write!(f, "insert %d{c}, %d{a}, %d{b}, {pos}, {width}"),
            Op::ImaskReg { c, b, pos, width } => write!(f, "imask %e{c}, %d{b}, {pos}, {width}"),
            Op::InsertImm {
                c,
                a,
                const4,
                pos,
                width,
            } => write!(f, "insert %d{c}, %d{a}, {const4}, {pos}, {width}"),
            Op::ImaskImm {
                c,
                const4,
                pos,
                width,
            } => write!(f, "imask %e{c}, {const4}, {pos}, {width}"),
            Op::DextrImm { c, a, b, pos } => write!(f, "dextr %d{c}, %d{a}, %d{b}, {pos}"),
            Op::Div { c, a, b } => write!(f, "div %e{c}, %d{a}, %d{b}"),
            Op::DivU { c, a, b } => write!(f, "div.u %e{c}, %d{a}, %d{b}"),
            Op::CaddImm { c, s3, a, const9 } => write!(f, "cadd %d{c}, %d{s3}, %d{a}, {const9}"),
            Op::CaddnImm { c, s3, a, const9 } => write!(f, "caddn %d{c}, %d{s3}, %d{a}, {const9}"),
            Op::SelImm { c, s3, a, const9 } => write!(f, "sel %d{c}, %d{s3}, %d{a}, {const9}"),
            Op::SelnImm { c, s3, a, const9 } => write!(f, "seln %d{c}, %d{s3}, %d{a}, {const9}"),
            Op::Cadd { c, s3, a, b } => write!(f, "cadd %d{c}, %d{s3}, %d{a}, %d{b}"),
            Op::Caddn { c, s3, a, b } => write!(f, "caddn %d{c}, %d{s3}, %d{a}, %d{b}"),
            Op::Csub { c, s3, a, b } => write!(f, "csub %d{c}, %d{s3}, %d{a}, %d{b}"),
            Op::Csubn { c, s3, a, b } => write!(f, "csubn %d{c}, %d{s3}, %d{a}, %d{b}"),
            Op::Sel { c, s3, a, b } => write!(f, "sel %d{c}, %d{s3}, %d{a}, %d{b}"),
            Op::Seln { c, s3, a, b } => write!(f, "seln %d{c}, %d{s3}, %d{a}, %d{b}"),
            Op::LeaAbs { a, addr } => write!(f, "lea %a{a}, 0x{addr:08X}"),
            Op::LdW32Abs { a, addr } => write!(f, "ld.w %d{a}, 0x{addr:08X}"),
            Op::LdA32Abs { a, addr } => write!(f, "ld.a %a{a}, 0x{addr:08X}"),
            Op::LdD32Abs { a, addr } => write!(f, "ld.d %e{a}, 0x{addr:08X}"),
            Op::LdDa32Abs { a, addr } => write!(f, "ld.da %p{a}, 0x{addr:08X}"),
            Op::InsT {
                c,
                a,
                b,
                pos1,
                pos2,
                invert,
            } => {
                if invert {
                    write!(f, "insn.t %d{c}, %d{a}:{pos1}, %d{b}:{pos2}")
                } else {
                    write!(f, "ins.t %d{c}, %d{a}:{pos1}, %d{b}:{pos2}")
                }
            }
            Op::BitLogicT {
                op,
                c,
                a,
                b,
                pos1,
                pos2,
            } => {
                let mnem = match op {
                    BitLogicOp::And => "and.t",
                    BitLogicOp::Andn => "andn.t",
                    BitLogicOp::Nor => "nor.t",
                    BitLogicOp::Or => "or.t",
                    BitLogicOp::Nand => "nand.t",
                    BitLogicOp::Orn => "orn.t",
                    BitLogicOp::Xnor => "xnor.t",
                    BitLogicOp::Xor => "xor.t",
                };
                write!(f, "{mnem} %d{c}, %d{a}:{pos1}, %d{b}:{pos2}")
            }
            Op::Madd32Imm { c, s3, a, const9 } => write!(f, "madd %d{c}, %d{s3}, %d{a}, {const9}"),
            Op::Madd64Imm { c, s3, a, const9 } => write!(f, "madd %e{c}, %e{s3}, %d{a}, {const9}"),
            Op::MaddU64Imm { c, s3, a, const9 } => {
                write!(f, "madd.u %e{c}, %e{s3}, %d{a}, {const9}")
            }
            Op::Madd32 { c, s3, a, b } => write!(f, "madd %d{c}, %d{s3}, %d{a}, %d{b}"),
            Op::Madd64 { c, s3, a, b } => write!(f, "madd %e{c}, %e{s3}, %d{a}, %d{b}"),
            Op::MaddU64 { c, s3, a, b } => write!(f, "madd.u %e{c}, %e{s3}, %d{a}, %d{b}"),
            Op::DextrReg { c, s3, a, b } => write!(f, "dextr %d{c}, %d{a}, %d{b}, %d{s3}"),
            Op::ExtrRegPair { c, s3, a, signed } => {
                if signed {
                    write!(f, "extr %d{c}, %d{a}, %e{s3}")
                } else {
                    write!(f, "extr.u %d{c}, %d{a}, %e{s3}")
                }
            }
            Op::InsertRegPair { c, s3, a, b } => write!(f, "insert %d{c}, %d{a}, %d{b}, %e{s3}"),
            Op::Sha32 { c, a, b } => write!(f, "sha %d{c}, %d{a}, %d{b}"),
            Op::Nand32 { c, a, b } => write!(f, "nand %d{c}, %d{a}, %d{b}"),
            Op::Nor32 { c, a, b } => write!(f, "nor %d{c}, %d{a}, %d{b}"),
            Op::Xnor32 { c, a, b } => write!(f, "xnor %d{c}, %d{a}, %d{b}"),
            Op::Andn32 { c, a, b } => write!(f, "andn %d{c}, %d{a}, %d{b}"),
            Op::Orn32 { c, a, b } => write!(f, "orn %d{c}, %d{a}, %d{b}"),
            Op::NandImm { c, a, const9 } => write!(f, "nand %d{c}, %d{a}, 0x{const9:X}"),
            Op::NorImm { c, a, const9 } => write!(f, "nor %d{c}, %d{a}, 0x{const9:X}"),
            Op::XnorImm { c, a, const9 } => write!(f, "xnor %d{c}, %d{a}, 0x{const9:X}"),
            Op::AndnImm { c, a, const9 } => write!(f, "andn %d{c}, %d{a}, 0x{const9:X}"),
            Op::OrnImm { c, a, const9 } => write!(f, "orn %d{c}, %d{a}, 0x{const9:X}"),
            Op::AddImm { c, a, const9 } => write!(f, "add %d{c}, %d{a}, {const9}"),
            Op::NeImm { c, a, const9 } => write!(f, "ne %d{c}, %d{a}, {const9}"),
            Op::LtImm { c, a, const9 } => write!(f, "lt %d{c}, %d{a}, {const9}"),
            Op::LtUImm { c, a, const9 } => write!(f, "lt.u %d{c}, %d{a}, {const9}"),
            Op::Ge { c, a, b } => write!(f, "ge %d{c}, %d{a}, %d{b}"),
            Op::GeU { c, a, b } => write!(f, "ge.u %d{c}, %d{a}, %d{b}"),
            Op::GeImm { c, a, const9 } => write!(f, "ge %d{c}, %d{a}, {const9}"),
            Op::GeUImm { c, a, const9 } => write!(f, "ge.u %d{c}, %d{a}, {const9}"),
            Op::Min { c, a, b } => write!(f, "min %d{c}, %d{a}, %d{b}"),
            Op::MinU { c, a, b } => write!(f, "min.u %d{c}, %d{a}, %d{b}"),
            Op::Max { c, a, b } => write!(f, "max %d{c}, %d{a}, %d{b}"),
            Op::MaxU { c, a, b } => write!(f, "max.u %d{c}, %d{a}, %d{b}"),
            Op::CmpF { c, a, b } => write!(f, "cmp.f %d{c}, %d{a}, %d{b}"),
            Op::MulF { c, a, b } => write!(f, "mul.f %d{c}, %d{a}, %d{b}"),
            Op::DivF { c, a, b } => write!(f, "div.f %d{c}, %d{a}, %d{b}"),
            Op::AddF { c, a, b } => write!(f, "add.f %d{c}, %d{a}, %d{b}"),
            Op::SubF { c, a, b } => write!(f, "sub.f %d{c}, %d{a}, %d{b}"),
            Op::MaddF { c, s3, a, b } => write!(f, "madd.f %d{c}, %d{s3}, %d{a}, %d{b}"),
            Op::MsubF { c, s3, a, b } => write!(f, "msub.f %d{c}, %d{s3}, %d{a}, %d{b}"),
            Op::Ftoi { c, a } => write!(f, "ftoi %d{c}, %d{a}"),
            Op::Ftou { c, a } => write!(f, "ftou %d{c}, %d{a}"),
            Op::Ftoiz { c, a } => write!(f, "ftoiz %d{c}, %d{a}"),
            Op::Ftouz { c, a } => write!(f, "ftouz %d{c}, %d{a}"),
            Op::Itof { c, a } => write!(f, "itof %d{c}, %d{a}"),
            Op::Utof { c, a } => write!(f, "utof %d{c}, %d{a}"),
            Op::LdBo {
                kind,
                mode,
                a,
                b,
                off10,
            } => {
                let (mnem, reg) = match kind {
                    BoMemKind::B => ("ld.b", "d"),
                    BoMemKind::Bu => ("ld.bu", "d"),
                    BoMemKind::H => ("ld.h", "d"),
                    BoMemKind::Hu => ("ld.hu", "d"),
                    BoMemKind::W => ("ld.w", "d"),
                    BoMemKind::D => ("ld.d", "e"),
                    BoMemKind::A => ("ld.a", "a"),
                    BoMemKind::Da => ("ld.da", "p"),
                };
                match mode {
                    BoAddrMode::ShortOff => write!(f, "{mnem} %{reg}{a}, [%a{b}]{off10}"),
                    BoAddrMode::PostInc => write!(f, "{mnem} %{reg}{a}, [%a{b}+]{off10}"),
                    BoAddrMode::PreInc => write!(f, "{mnem} %{reg}{a}, [+%a{b}]{off10}"),
                }
            }
            Op::StBo {
                kind,
                mode,
                b,
                a,
                off10,
            } => {
                let (mnem, reg) = match kind {
                    BoMemKind::B | BoMemKind::Bu => ("st.b", "d"),
                    BoMemKind::H | BoMemKind::Hu => ("st.h", "d"),
                    BoMemKind::W => ("st.w", "d"),
                    BoMemKind::D => ("st.d", "e"),
                    BoMemKind::A => ("st.a", "a"),
                    BoMemKind::Da => ("st.da", "p"),
                };
                match mode {
                    BoAddrMode::ShortOff => write!(f, "{mnem} [%a{b}]{off10}, %{reg}{a}"),
                    BoAddrMode::PostInc => write!(f, "{mnem} [%a{b}+]{off10}, %{reg}{a}"),
                    BoAddrMode::PreInc => write!(f, "{mnem} [+%a{b}]{off10}, %{reg}{a}"),
                }
            }
            Op::Ldmst { mode, a, b, off10 } => match mode {
                BoAddrMode::ShortOff => write!(f, "ldmst [%a{b}]{off10}, %e{a}"),
                BoAddrMode::PostInc => write!(f, "ldmst [%a{b}+]{off10}, %e{a}"),
                BoAddrMode::PreInc => write!(f, "ldmst [+%a{b}]{off10}, %e{a}"),
            },
            Op::LeaOff10 { a, b, off10 } => write!(f, "lea %a{a}, [%a{b}]{off10}"),
            Op::Mov32Reg { c, b } => write!(f, "mov %d{c}, %d{b}"),
            Op::MovS64 { c, b } => write!(f, "mov %e{c}, %d{b}"),
            Op::Mov64 { c, a, b } => write!(f, "mov %e{c}, %d{a}, %d{b}"),
            Op::Addx { c, a, b } => write!(f, "addx %d{c}, %d{a}, %d{b}"),
            Op::Addc { c, a, b } => write!(f, "addc %d{c}, %d{a}, %d{b}"),
            Op::Subx { c, a, b } => write!(f, "subx %d{c}, %d{a}, %d{b}"),
            Op::Subc { c, a, b } => write!(f, "subc %d{c}, %d{a}, %d{b}"),
            Op::AccumCondReg { acc, cmp, c, a, b } => {
                let acc_s = match acc {
                    AccumOp::And => "and",
                    AccumOp::Or => "or",
                    AccumOp::Xor => "xor",
                    AccumOp::Sh => "sh",
                };
                let cmp_s = match cmp {
                    CmpOp::Eq => "eq",
                    CmpOp::Ne => "ne",
                    CmpOp::Lt => "lt",
                    CmpOp::LtU => "lt.u",
                    CmpOp::Ge => "ge",
                    CmpOp::GeU => "ge.u",
                };
                write!(f, "{acc_s}.{cmp_s} %d{c}, %d{a}, %d{b}")
            }
            Op::AccumCondImm {
                acc,
                cmp,
                c,
                a,
                const9,
            } => {
                let acc_s = match acc {
                    AccumOp::And => "and",
                    AccumOp::Or => "or",
                    AccumOp::Xor => "xor",
                    AccumOp::Sh => "sh",
                };
                let cmp_s = match cmp {
                    CmpOp::Eq => "eq",
                    CmpOp::Ne => "ne",
                    CmpOp::Lt => "lt",
                    CmpOp::LtU => "lt.u",
                    CmpOp::Ge => "ge",
                    CmpOp::GeU => "ge.u",
                };
                write!(f, "{acc_s}.{cmp_s} %d{c}, %d{a}, 0x{const9:X}")
            }
            Op::Unknown => write!(f, "unknown(0x{:08X}, len={})", self.raw, self.len),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_real_blinky_startup_instructions() {
        // Exact bytes from Blinky_LED_1_KIT_TC375_LK.elf (_START and __StartUpSoftware)
        assert!(is_32bit(0x0091));
        assert_eq!(
            decode32(0x2800_0091).op,
            Op::MovhA {
                c: 2,
                const16: 0x8000
            }
        );
        assert_eq!(
            decode32(0xA044_22D9).op,
            Op::Lea {
                a: 2,
                b: 2,
                off16: 1668
            }
        );
        assert!(!is_32bit(0x02DC));
        assert_eq!(decode16(0x02DC).op, Op::Ji16 { a: 2 });

        assert_eq!(
            decode32(0x1800_1091).op,
            Op::MovhA {
                c: 1,
                const16: 0x8001
            }
        );
        assert_eq!(
            decode32(0x0800_11D9).op,
            Op::Lea {
                a: 1,
                b: 1,
                off16: -32768
            }
        );
        assert_eq!(
            decode32(0x2098_003B).op,
            Op::Mov32Imm {
                c: 2,
                const16: 2432
            }
        );
        assert_eq!(
            decode32(0x0FE0_42CD).op,
            Op::Mtcr {
                offset: 0xFE04,
                a: 2
            }
        );
        assert_eq!(
            decode32(0x1610_2219).op,
            Op::LdW32Off16 {
                a: 2,
                b: 2,
                off16: 24656
            }
        );
        assert_eq!(
            decode32(0x3138_D07B).op,
            Op::MovH {
                c: 3,
                const16: 5005
            }
        );
        assert_eq!(decode16(0x2326).op, Op::And16 { c: 3, b: 2 });
        assert_eq!(
            decode32(0x8015_03DF).op,
            Op::JneImm {
                s1: 3,
                const4: 0,
                disp15: 21
            }
        );
        assert_eq!(
            decode32(0x310F_B28F).op,
            Op::AndImm {
                c: 3,
                a: 2,
                const9: 251
            }
        );
        assert_eq!(decode32(0x21B0_030F).op, Op::Clz { c: 2, a: 3 });
        assert_eq!(
            decode32(0x2101_F28B).op,
            Op::RsubImm {
                c: 2,
                a: 2,
                const9: 31
            }
        );
        assert_eq!(
            decode32(0x2262_0357).op,
            Op::ExtrUReg {
                c: 2,
                a: 3,
                d_pos: 2,
                width: 2
            }
        );
        assert_eq!(
            decode32(0x0008_42EF).op,
            Op::JzT {
                s1: 2,
                pos: 20,
                disp15: 8
            }
        );
        assert_eq!(
            decode32(0x4370_0237).op,
            Op::ExtrUImm {
                c: 4,
                a: 2,
                pos: 6,
                width: 16
            }
        );
        assert_eq!(decode32(0x0480_000D).op, Op::Dsync);
        assert_eq!(decode32(0x04C0_000D).op, Op::Isync);
        assert_eq!(decode32(0x0300_000D).op, Op::Enable);
        assert_eq!(decode16(0x9000).op, Op::Ret16);
        assert_eq!(decode32(0x17C1_006D).op, Op::Call { disp24: 0x17C1 });
        assert_eq!(decode32(0xFFE8_FF1D).op, Op::J32 { disp24: -24 });
        assert_eq!(decode32(0x0020_022D).op, Op::Jli { a: 2 });
    }

    #[test]
    fn decode_assembler_verified_review_fixes() {
        // Verified with tricore-elf-as -mtc162 + tricore-elf-objdump
        // SVLCX / RSLCX
        assert_eq!(decode32(0x0200_000D).op, Op::Svlcx);
        assert_eq!(decode32(0x0240_000D).op, Op::Rslcx);

        // 32-bit conditional branches: bit 31 selects signed vs unsigned
        assert_eq!(
            decode32(0x0002_213F).op,
            Op::Jlt {
                s1: 1,
                s2: 2,
                disp15: 2
            }
        );
        assert_eq!(
            decode32(0x8002_213F).op,
            Op::JltU {
                s1: 1,
                s2: 2,
                disp15: 2
            }
        );
        assert_eq!(
            decode32(0x0002_217F).op,
            Op::Jge {
                s1: 1,
                s2: 2,
                disp15: 2
            }
        );
        assert_eq!(
            decode32(0x8002_217F).op,
            Op::JgeU {
                s1: 1,
                s2: 2,
                disp15: 2
            }
        );
        assert_eq!(
            decode32(0x0002_F1BF).op,
            Op::JltImm {
                s1: 1,
                const4: -1,
                disp15: 2
            }
        );
        assert_eq!(
            decode32(0x8002_F1BF).op,
            Op::JltUImm {
                s1: 1,
                const4: 15,
                disp15: 2
            }
        );
        assert_eq!(
            decode32(0x0002_F1FF).op,
            Op::JgeImm {
                s1: 1,
                const4: -1,
                disp15: 2
            }
        );
        assert_eq!(
            decode32(0x8002_F1FF).op,
            Op::JgeUImm {
                s1: 1,
                const4: 15,
                disp15: 2
            }
        );

        // 16-bit loads/stores: LD.A / LD.W / ST.W / ST.A
        assert_eq!(decode16(0x32D4).op, Op::LdA16 { c: 2, b: 3 });
        assert_eq!(
            decode16(0x22C8).op,
            Op::LdA16Off {
                c: 2,
                b: 15,
                off4: 2
            }
        );
        assert_eq!(decode16(0x3254).op, Op::LdW16 { c: 2, b: 3 });
        assert_eq!(
            decode16(0x2248).op,
            Op::LdW16Off {
                c: 2,
                b: 15,
                off4: 2
            }
        );
        assert_eq!(decode16(0x3274).op, Op::StW16 { b: 3, a: 2 });
        assert_eq!(
            decode16(0x2268).op,
            Op::StW16Off {
                b: 15,
                a: 2,
                off4: 2
            }
        );
        assert_eq!(decode16(0x32F4).op, Op::StA16 { b: 3, a: 2 });

        // 16-bit JZ / JNZ: 0x6E/0xEE use %d15 + signed disp8; 0x76/0xF6 (SBR) use %d[b] + unsigned disp4 in bits [11:8]
        assert_eq!(decode16(0xFE6E).op, Op::Jz16D15 { disp8: -2 });
        assert_eq!(decode16(0x04EE).op, Op::Jnz16D15 { disp8: 4 });
        assert_eq!(decode16(0x2376).op, Op::Jz16 { b: 2, disp4: 3 });
        assert_eq!(decode16(0x43F6).op, Op::Jnz16 { b: 4, disp4: 3 });

        // 32-bit MOV.AA %a4, %a3 -> 0x40003001
        assert_eq!(decode32(0x4000_3001).op, Op::MovAA32 { c: 4, b: 3 });

        // 16-bit ADD.A: 0xB0 is immediate (signed const4), 0x30 is register-register
        assert_eq!(decode16(0xF2B0).op, Op::AddA16Imm { c: 2, const4: -1 });
        assert_eq!(decode16(0x74B0).op, Op::AddA16Imm { c: 4, const4: 7 });
        assert_eq!(decode16(0xF230).op, Op::AddA16 { c: 2, b: 15 });
        assert_eq!(decode16(0x3430).op, Op::AddA16 { c: 4, b: 3 });

        // BISR (16-bit & 32-bit), DISABLE %d[a], RESTORE %d[a]
        assert_eq!(decode16(0x13E0).op, Op::Bisr16 { const8: 0x13 });
        assert_eq!(decode32(0x0001_30AD).op, Op::Bisr32 { const9: 0x13 });
        assert_eq!(decode32(0x03C0_020D).op, Op::DisableSave { a: 2 });
        assert_eq!(decode32(0x0380_020D).op, Op::Restore { a: 2 });
    }
}
