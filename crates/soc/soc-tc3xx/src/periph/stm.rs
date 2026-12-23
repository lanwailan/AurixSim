use sim_core::{AccessCtx, AccessWidth, BusError, BusErrorKind, MmioDevice};

use super::scu::{check_mmio_width, width_mask};

/// TC375 STM0 (System Timer 0) base address and window size.
pub const STM0_BASE: u32 = 0xF000_1000;
pub const STM0_SIZE: u32 = 0x100;

const STM_ID_VALUE: u32 = 0x0000_C000;

const MASK_CLC_DISR: u32 = 1 << 0;
const MASK_CLC_DISS: u32 = 1 << 1;
const MASK_CLC_EDIS: u32 = 1 << 3;

const MASK_CMCON: u32 = 0x1F1F_1F1F;

const MASK_ICR_CMP0EN: u32 = 0x01;
const MASK_ICR_CMP0IR: u32 = 0x02;
const MASK_ICR_CMP0OS: u32 = 0x04;
const MASK_ICR_CMP1EN: u32 = 0x10;
const MASK_ICR_CMP1IR: u32 = 0x20;
const MASK_ICR_CMP1OS: u32 = 0x40;
const MASK_ICR_RW: u32 = MASK_ICR_CMP0EN | MASK_ICR_CMP0OS | MASK_ICR_CMP1EN | MASK_ICR_CMP1OS;
const RESET_ICR: u32 = MASK_ICR_CMP0IR | MASK_ICR_CMP1IR;

const MASK_KRST_RST: u32 = 1 << 0;
const MASK_KRST_RSTSTAT: u32 = 1 << 1;

/// TC375 System Timer (STM0) aligned with `tricore_stm.c` / `tricore_stm.h`.
#[derive(Debug, Clone)]
pub struct Stm {
    pub clc: u32,
    pub cap: u32,
    pub cmp: [u32; 2],
    pub cmcon: u32,
    pub icr: u32,
    pub ocs: u32,
    pub krst0: u32,
    pub krst1: u32,
    pub accen0: u32,
    pub accen1: u32,
    /// Current 64-bit STM counter ticks synchronized from `ClockTree`.
    pub ticks: u64,
}

impl Stm {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            clc: 0x0000_0000, // enabled (DISR=0, DISS=0)
            cap: 0,
            cmp: [0; 2],
            cmcon: 0,
            icr: RESET_ICR,
            ocs: 0,
            krst0: 0,
            krst1: 0,
            accen0: 0xFFFF_FFFF,
            accen1: 0,
            ticks: 0,
        }
    }

    fn kernel_reset(&mut self) {
        self.ticks = 0;
        self.cap = 0;
        self.cmp = [0; 2];
        self.cmcon = 0;
        self.icr = RESET_ICR;
        self.krst0 = MASK_KRST_RSTSTAT;
        self.krst1 = 0;
    }

    /// Advances the 64-bit STM counter by `delta_ticks` when module clock is enabled (`DISS == 0`).
    pub fn advance_ticks(&mut self, delta_ticks: u64) {
        if (self.clc & MASK_CLC_DISS) == 0 {
            self.ticks = self.ticks.wrapping_add(delta_ticks);
        }
    }

    const fn is_writable_reg(word_off: u32) -> bool {
        matches!(
            word_off,
            0x0000
                | 0x0030
                | 0x0034
                | 0x0038
                | 0x003C
                | 0x0040
                | 0x00E8
                | 0x00EC
                | 0x00F0
                | 0x00F4
                | 0x00F8
                | 0x00FC
        )
    }

    /// Side-effect-free read of writable STM0 registers for sub-word RMW merging.
    const fn read_reg32_pure(&self, word_off: u32) -> u32 {
        match word_off {
            0x0000 => self.clc,
            0x0030 => self.cmp[0],
            0x0034 => self.cmp[1],
            0x0038 => self.cmcon,
            0x003C => self.icr,
            0x0040 | 0x00EC => 0,
            0x00E8 => self.ocs,
            0x00F0 => self.krst1,
            0x00F4 => self.krst0,
            0x00F8 => self.accen1,
            0x00FC => self.accen0,
            _ => 0,
        }
    }
}

impl Default for Stm {
    fn default() -> Self {
        Self::new()
    }
}

impl MmioDevice for Stm {
    fn name(&self) -> &'static str {
        "STM0"
    }

    fn read(&mut self, ctx: &AccessCtx, offset: u32, width: AccessWidth) -> Result<u64, BusError> {
        check_mmio_width(ctx, STM0_BASE, offset, width, "STM0")?;
        let word_off = offset & !3;
        let val: u32 = match word_off {
            0x0000 => self.clc,
            0x0008 => STM_ID_VALUE,
            0x0010 | 0x0050 => {
                // TIM0 / TIM0SV: bits [31:0], latches upper [63:32] into CAP
                self.cap = (self.ticks >> 32) as u32;
                self.ticks as u32
            }
            0x0014 => {
                self.cap = (self.ticks >> 32) as u32;
                (self.ticks >> 4) as u32
            }
            0x0018 => {
                self.cap = (self.ticks >> 32) as u32;
                (self.ticks >> 8) as u32
            }
            0x001C => {
                self.cap = (self.ticks >> 32) as u32;
                (self.ticks >> 12) as u32
            }
            0x0020 => {
                self.cap = (self.ticks >> 32) as u32;
                (self.ticks >> 16) as u32
            }
            0x0024 => {
                self.cap = (self.ticks >> 32) as u32;
                (self.ticks >> 20) as u32
            }
            0x0028 => {
                // TIM6: upper 32 bits; reference stm_read_locked also latches CAP
                let hi = (self.ticks >> 32) as u32;
                self.cap = hi;
                hi
            }
            0x002C | 0x0054 => self.cap, // CAP / CAPSV
            0x0030 => self.cmp[0],
            0x0034 => self.cmp[1],
            0x0038 => self.cmcon,
            0x003C => self.icr,
            0x0040 => 0, // ISCR is write-only
            0x00E8 => self.ocs,
            0x00EC => 0, // KRSTCLR is write-only
            0x00F0 => self.krst1,
            0x00F4 => self.krst0,
            0x00F8 => self.accen1,
            0x00FC => self.accen0,
            _ => {
                return Err(BusError::new(
                    BusErrorKind::Unmapped,
                    ctx,
                    STM0_BASE + offset,
                    Some(STM0_BASE + offset),
                    width,
                    Some("STM0"),
                    format!("unimplemented STM0 register read at offset 0x{offset:03X}"),
                ));
            }
        };
        let shift = (offset & 3) * 8;
        Ok((u64::from(val) >> shift) & width_mask(width))
    }

    fn write(
        &mut self,
        ctx: &AccessCtx,
        offset: u32,
        width: AccessWidth,
        value: u64,
    ) -> Result<(), BusError> {
        check_mmio_width(ctx, STM0_BASE, offset, width, "STM0")?;
        let word_off = offset & !3;
        if !Self::is_writable_reg(word_off) {
            return Err(BusError::new(
                BusErrorKind::Unmapped,
                ctx,
                STM0_BASE + offset,
                Some(STM0_BASE + offset),
                width,
                Some("STM0"),
                format!("unimplemented STM0 register write at offset 0x{offset:03X}"),
            ));
        }
        let v = if width == AccessWidth::U32 && (offset & 3) == 0 {
            value as u32
        } else {
            let cur = self.read_reg32_pure(word_off);
            let shift = (offset & 3) * 8;
            let mask = (width_mask(width) as u32) << shift;
            (cur & !mask) | (((value as u32) << shift) & mask)
        };

        match word_off {
            0x0000 => {
                // CLC: EDIS + DISR writable, DISS mirrors DISR.
                let disr = v & MASK_CLC_DISR;
                let edis = v & MASK_CLC_EDIS;
                let diss = if disr != 0 { MASK_CLC_DISS } else { 0 };
                self.clc = disr | diss | edis;
            }
            0x0030 => self.cmp[0] = v,
            0x0034 => self.cmp[1] = v,
            0x0038 => self.cmcon = v & MASK_CMCON,
            0x003C => {
                // ICR: preserve read-only CMP0IR/CMP1IR flag bits.
                let ro_flags = self.icr & (MASK_ICR_CMP0IR | MASK_ICR_CMP1IR);
                self.icr = ro_flags | (v & MASK_ICR_RW);
            }
            0x0040 => {
                // ISCR: CMP0IRR=bit 0, CMP0IRS=bit 1, CMP1IRR=bit 2, CMP1IRS=bit 3
                if (v & 1) != 0 {
                    self.icr &= !MASK_ICR_CMP0IR;
                }
                if (v & 2) != 0 {
                    self.icr |= MASK_ICR_CMP0IR;
                }
                if (v & 4) != 0 {
                    self.icr &= !MASK_ICR_CMP1IR;
                }
                if (v & 8) != 0 {
                    self.icr |= MASK_ICR_CMP1IR;
                }
            }
            0x00E8 => self.ocs = v,
            0x00EC => {
                if (v & 1) != 0 {
                    self.krst0 &= !MASK_KRST_RSTSTAT;
                }
            }
            0x00F0 => {
                self.krst1 = v & MASK_KRST_RST;
                if (self.krst0 & MASK_KRST_RST) != 0 && (self.krst1 & MASK_KRST_RST) != 0 {
                    self.kernel_reset();
                }
            }
            0x00F4 => {
                self.krst0 = (self.krst0 & MASK_KRST_RSTSTAT) | (v & MASK_KRST_RST);
                if (self.krst0 & MASK_KRST_RST) != 0 && (self.krst1 & MASK_KRST_RST) != 0 {
                    self.kernel_reset();
                }
            }
            0x00F8 => self.accen1 = v,
            0x00FC => self.accen0 = v,
            _ => {
                return Err(BusError::new(
                    BusErrorKind::Unmapped,
                    ctx,
                    STM0_BASE + offset,
                    Some(STM0_BASE + offset),
                    width,
                    Some("STM0"),
                    format!("unimplemented STM0 register write at offset 0x{offset:03X}"),
                ));
            }
        }
        Ok(())
    }
}
