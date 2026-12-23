use sim_core::{AccessCtx, AccessWidth, BusError, BusErrorKind, MmioDevice};

use super::scu::{check_mmio_width, width_mask};

/// TC375 PMS (Power Management System) base address and window size.
pub const PMS_BASE: u32 = 0xF024_8000;
pub const PMS_SIZE: u32 = 0x400;

const PMS_ID_VALUE: u32 = 0x00F0_C001;
const PMS_EVRSTAT_HEALTHY: u32 = (1 << 0) | (1 << 2) | (1 << 9) | (1 << 21);
const PMS_ADC_NOMINAL_VAL: u32 = 0x00C6_9E6C;
const PMS_EVRSDSTAT0_NOMINAL: u32 = 0x0000_006C;
const PMS_DTSSTAT_NOMINAL: u32 = 0x0000_0800;

const PMS_MONBISTCTRL_TSTEN: u32 = 1 << 0;
const PMS_MONBISTCTRL_TSTCLR: u32 = 1 << 1;
const PMS_MONBISTSTAT_PASS: u32 = (1 << 0) | (1 << 3);

/// TC3xx UM Part 1 Tables 333..368 (`tricore_pms_evr.inc.c`):
/// `(data_mask, boot_default)` for `EVRSDCTRL0..11` (indices 0..12) and `EVRSDCOEFF0..9` (indices 12..22).
const EVR_WORDS: [(u32, u32); 22] = [
    (0x3FFF_FFFF, 0x3039_0001), // CTRL0
    (0x4FFF_FFFF, 0x0669_0708), // CTRL1
    (0x4FFF_0FFF, 0x0036_033B), // CTRL2
    (0x0FFF_FFFF, 0x0B69_0810), // CTRL3
    (0x0FFF_003F, 0x0036_0009), // CTRL4
    (0x0FFF_FFFF, 0x0B69_0808), // CTRL5
    (0x0077_FFFF, 0x0023_1C94), // CTRL6
    (0x07FF_03FF, 0x0000_00FE), // CTRL7
    (0x1333_3FFF, 0x1121_048E), // CTRL8
    (0x0000_07FF, 0x0000_0434), // CTRL9
    (0x3000_FFFF, 0x0000_5A82), // CTRL10
    (0x371F_1F1F, 0x1207_0909), // CTRL11
    (0x7FFF_FFFF, 0x3508_73B6), // COEFF0
    (0x7FFF_FFFF, 0x2294_6C46), // COEFF1
    (0x3FFF_FFFF, 0x3408_710E), // COEFF2
    (0xFFFF_FFFF, 0x0294_6C44), // COEFF3
    (0x3FFF_FFFF, 0x1B08_22B6), // COEFF4
    (0xFFFF_FFFF, 0x0294_6C46), // COEFF5
    (0x00FF_FFFF, 0x0097_1802), // COEFF6
    (0x0000_FFFF, 0x0000_D8F7), // COEFF7
    (0x00FF_FFFF, 0x0017_1002), // COEFF8
    (0x0000_FFFF, 0x0000_A0AF), // COEFF9
];

/// TC375 PMS peripheral aligned with `tricore_mtu.c` and `tricore_pms_evr.inc.c`.
#[derive(Debug, Clone)]
pub struct Pms {
    pub evrrstcon: u32,
    pub evrtrim: u32,
    pub monctrl: u32,
    pub monfilt: u32,
    pub pmsien: u32,
    pub mon_thresh: [u32; 6], // 0x078..=0x08C: UVMON, OVMON, UVMON2, OVMON2, HSMUVMON, HSMOVMON
    pub evr33con: u32,
    pub evroscctrl: u32,
    pub pmswcr: [u32; 5], // 0x0B4, 0x0B8, 0x0C0, 0x0C4, 0x0C8: PMSWCR0,2,3,4,5
    pub pmswstat: u32,
    pub pmswstat2: u32,
    pub pmswutcnt: u32,
    pub evr_words: [u32; 22], // EVRSDCTRL0..11 + EVRSDCOEFF0..9
    pub ag_stdby: [u32; 2],
    pub monbiststat: u32,
    pub cmd_stdby: u32,
    pub agfsp_stdby: [u32; 2],
    pub dtslim: u32,
    pub otss: u32,
    pub otsc: [u32; 2],
    pub accen0: u32,
}

impl Pms {
    #[must_use]
    pub fn new() -> Self {
        let mut evr_words = [0u32; 22];
        for (slot, &(_, boot)) in evr_words.iter_mut().zip(EVR_WORDS.iter()) {
            *slot = boot;
        }
        Self {
            evrrstcon: 0,
            evrtrim: 0,
            monctrl: 0,
            monfilt: 0,
            pmsien: 0,
            mon_thresh: [0; 6],
            evr33con: 0,
            evroscctrl: 0,
            pmswcr: [0; 5],
            pmswstat: 0x3 << 1, // HWCFGEVR = 3 (EVRC + EVR33 active)
            pmswstat2: 0,
            pmswutcnt: 0,
            evr_words,
            ag_stdby: [0; 2],
            monbiststat: 0,
            cmd_stdby: 0,
            agfsp_stdby: [0; 2],
            dtslim: 0,
            otss: 0,
            otsc: [0; 2],
            accen0: 0xFFFF_FFFF,
        }
    }

    fn evrstat(&self) -> u32 {
        // Reflects EVRSDCTRL2.LPM (bit 30) in EVRSTAT[22]; no external DCDCSYNCI & VEXT > 4V.
        PMS_EVRSTAT_HEALTHY | (((self.evr_words[2] >> 30) & 1) << 22)
    }

    fn pmswstat_read(&self) -> u32 {
        let cr3 = self.pmswcr[2];
        let cr4 = self.pmswcr[3];
        let cr5 = self.pmswcr[4];
        let mut stat = self.pmswstat;
        if (cr5 & (1 << 1)) != 0 {
            stat |= 1 << 6;
        }
        if (cr5 & (1 << 2)) != 0 {
            stat |= 1 << 8;
        }
        if (cr5 & (1 << 4)) != 0 {
            stat |= 1 << 11;
        }
        if (cr4 & (1 << 25)) != 0 {
            stat |= 1 << 16;
        }
        if (cr4 & (1 << 6)) != 0 {
            stat |= 1 << 18;
        }
        if (cr4 & (1 << 5)) != 0 {
            stat |= 1 << 19;
        }
        if (cr3 & (1 << 27)) != 0 {
            stat |= (1 << 24) | (1 << 25);
        }
        if (cr3 & (1 << 30)) != 0 {
            stat |= 1 << 26;
        }
        stat
    }

    fn pmswstat2_read(&self) -> u32 {
        let cr0 = self.pmswcr[0];
        let mut stat2 = self.pmswstat2 & 0x0000_FFFF;
        if (cr0 & (1 << 3)) != 0 {
            stat2 |= 1 << 12;
        }
        stat2 |= cr0 & (0x7 << 16);
        if (cr0 & (1 << 2)) != 0 {
            stat2 |= 1 << 19;
        }
        stat2 |= cr0 & 0xFFF0_0000;
        stat2
    }
}

impl Default for Pms {
    fn default() -> Self {
        Self::new()
    }
}

impl MmioDevice for Pms {
    fn name(&self) -> &'static str {
        "PMS"
    }

    fn read(&mut self, ctx: &AccessCtx, offset: u32, width: AccessWidth) -> Result<u64, BusError> {
        check_mmio_width(ctx, PMS_BASE, offset, width, "PMS")?;
        let word_off = offset & !3;
        let val: u32 = match word_off {
            0x008 => PMS_ID_VALUE,
            0x02C => self.evrstat(),
            0x034 => PMS_ADC_NOMINAL_VAL,
            0x03C => self.evrrstcon,
            0x044 => self.evrrstcon & 0x15FF_FFFF,
            0x04C => self.evrtrim,
            0x050 => self.evrtrim & 0x3FFF_FFFF,
            0x060 | 0x064 => PMS_ADC_NOMINAL_VAL,
            0x068 => self.monctrl,
            0x070 => self.monfilt,
            0x074 => self.pmsien,
            0x078..=0x08C => self.mon_thresh[((word_off - 0x078) / 4) as usize],
            0x090 => self.evr33con,
            0x0A0 => self.evroscctrl,
            0x0B4 => self.pmswcr[0],
            0x0B8 => self.pmswcr[1],
            0x0C0 => self.pmswcr[2],
            0x0C4 => self.pmswcr[3],
            0x0C8 => self.pmswcr[4],
            0x0D4 => self.pmswstat_read(),
            0x0D8 => self.pmswstat2_read(),
            0x0DC => self.pmswutcnt,
            0x0E8 => 0, // PMSWSTATCLR (WO)
            0x0FC => PMS_EVRSDSTAT0_NOMINAL,
            0x108..=0x134 => self.evr_words[((word_off - 0x108) / 4) as usize],
            0x148..=0x16C => self.evr_words[12 + ((word_off - 0x148) / 4) as usize],
            0x188 => self.ag_stdby[0],
            0x18C => self.ag_stdby[1],
            0x190 => self.monbiststat,
            0x198 => 0, // MONBISTCTRL
            0x19C => self.cmd_stdby,
            0x1A4 => self.agfsp_stdby[0],
            0x1A8 => self.agfsp_stdby[1],
            0x1C0 => PMS_DTSSTAT_NOMINAL,
            0x1C8 => self.dtslim,
            0x1E0 => self.otss,
            0x1E4 => self.otsc[0],
            0x1E8 => self.otsc[1],
            0x1F8 => 0, // ACCEN1 reserved
            0x1FC => self.accen0,
            _ => {
                return Err(BusError::new(
                    BusErrorKind::Unmapped,
                    ctx,
                    PMS_BASE + offset,
                    Some(PMS_BASE + offset),
                    width,
                    Some("PMS"),
                    format!("unimplemented PMS register read at offset 0x{offset:03X}"),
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
        check_mmio_width(ctx, PMS_BASE, offset, width, "PMS")?;
        let word_off = offset & !3;
        let v = if width == AccessWidth::U32 && (offset & 3) == 0 {
            value as u32
        } else {
            let cur = self.read(ctx, word_off, AccessWidth::U32)? as u32;
            let shift = (offset & 3) * 8;
            let mask = (width_mask(width) as u32) << shift;
            (cur & !mask) | (((value as u32) << shift) & mask)
        };

        match word_off {
            0x03C => self.evrrstcon = v & !((1 << 25) | (1 << 27) | (1 << 29)),
            0x04C => self.evrtrim = v & !(1 << 31),
            0x068 => self.monctrl = v,
            0x070 => self.monfilt = v,
            0x074 => self.pmsien = v,
            0x078..=0x08C => self.mon_thresh[((word_off - 0x078) / 4) as usize] = v,
            0x090 => self.evr33con = v,
            0x0A0 => self.evroscctrl = v,
            0x0B4 => self.pmswcr[0] = v & 0xFFF7_FFFC,
            0x0B8 => self.pmswcr[1] = v,
            0x0C0 => self.pmswcr[2] = v & !(1 << 28),
            0x0C4 => self.pmswcr[3] = v & !((1 << 0) | (1 << 1) | (1 << 4) | (1 << 24)),
            0x0C8 => self.pmswcr[4] = v & !(1 << 0),
            0x0E8 => {
                // PMSWSTATCLR: clear WKP/OVRUN in PMSWSTAT2, SCRST and INT flags in PMSWSTAT.
                self.pmswstat2 &= !(v & 0x0000_EFFF);
                if (v & (1 << 16)) != 0 {
                    self.pmswstat &= !(1 << 17);
                }
                self.pmswstat &= !(v & 0xF000_0000);
            }
            0x108..=0x134 => {
                let idx = ((word_off - 0x108) / 4) as usize;
                self.evr_words[idx] = v & EVR_WORDS[idx].0;
            }
            0x148..=0x16C => {
                let idx = 12 + ((word_off - 0x148) / 4) as usize;
                self.evr_words[idx] = v & EVR_WORDS[idx].0;
            }
            0x188 => self.ag_stdby[0] &= !v,
            0x18C => self.ag_stdby[1] &= !v,
            0x198 => {
                if (v & PMS_MONBISTCTRL_TSTCLR) != 0 {
                    self.monbiststat = 0;
                }
                if (v & PMS_MONBISTCTRL_TSTEN) != 0 {
                    self.monbiststat = PMS_MONBISTSTAT_PASS;
                    self.ag_stdby[0] |= 0x0000_FFF0;
                    self.ag_stdby[1] |= 0x0001_FFBF;
                }
            }
            0x19C => self.cmd_stdby = v & 0x7,
            0x1A4 => self.agfsp_stdby[0] = v & !(1 << 30),
            0x1A8 => self.agfsp_stdby[1] = v & !(1 << 30),
            0x1C8 => self.dtslim = v,
            0x1E0 => self.otss = v,
            0x1E4 => self.otsc[0] = v,
            0x1E8 => self.otsc[1] = v,
            0x1F8 => {} // ACCEN1 reserved
            0x1FC => self.accen0 = v,
            _ => {
                return Err(BusError::new(
                    BusErrorKind::Unmapped,
                    ctx,
                    PMS_BASE + offset,
                    Some(PMS_BASE + offset),
                    width,
                    Some("PMS"),
                    format!("unimplemented PMS register write at offset 0x{offset:03X}"),
                ));
            }
        }
        Ok(())
    }
}
