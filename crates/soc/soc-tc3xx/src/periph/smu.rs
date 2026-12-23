use sim_core::{AccessCtx, AccessWidth, BusError, BusErrorKind, MmioDevice};

use super::scu::{check_mmio_width, width_mask};

pub const SMU_BASE: u32 = 0xF003_6800;
pub const SMU_SIZE: u32 = 0x0800;

const SMU_NUM_ALARM_GROUPS: usize = 12;
const SMU_NUM_CF_REGS: usize = 3;

const SMU_REG_CLC: u32 = 0x000;
const SMU_REG_ID: u32 = 0x008;
const SMU_REG_CMD: u32 = 0x020;
const SMU_REG_STS: u32 = 0x024;
const SMU_REG_FSP: u32 = 0x028;
const SMU_REG_AGC: u32 = 0x02C;
const SMU_REG_RTC: u32 = 0x030;
const SMU_REG_KEYS: u32 = 0x034;
const SMU_REG_DBG: u32 = 0x038;
const SMU_REG_PCTL: u32 = 0x03C;
const SMU_REG_AFCNT: u32 = 0x040;
const SMU_REG_RTAC00: u32 = 0x060;
const SMU_REG_RTAC11: u32 = 0x06C;
const SMU_REG_AEX: u32 = 0x070;
const SMU_REG_AEXCLR: u32 = 0x074;
const SMU_REG_AGCF_BASE: u32 = 0x100;
const SMU_REG_AGCF_END: u32 = 0x18C;
const SMU_REG_AGFSP_BASE: u32 = 0x190;
const SMU_REG_AGFSP_END: u32 = 0x1BC;
const SMU_REG_AG_BASE: u32 = 0x1C0;
const SMU_REG_AG_END: u32 = 0x1EC;
const SMU_REG_AD_BASE: u32 = 0x200;
const SMU_REG_AD_END: u32 = 0x22C;
const SMU_REG_RMCTL: u32 = 0x300;
const SMU_REG_RMEF: u32 = 0x304;
const SMU_REG_RMSTS: u32 = 0x308;
const SMU_REG_OCS: u32 = 0x7E8;
const SMU_REG_ACCEN1: u32 = 0x7F8;
const SMU_REG_ACCEN0: u32 = 0x7FC;

const SMU_CLC_DISR: u32 = 1 << 0;
const SMU_CLC_DISS: u32 = 1 << 1;
const SMU_CLC_EDIS: u32 = 1 << 3;

const SMU_STS_CMD_MASK: u32 = 0x0000_000F;
const SMU_STS_ARG_SHIFT: u32 = 4;
const SMU_STS_ARG_MASK: u32 = 0x0000_00F0;
const SMU_STS_RES: u32 = 1 << 8;
const SMU_STS_ASCE: u32 = 1 << 9;
const SMU_STS_FSP_MASK: u32 = 0x3 << 10;
const SMU_STS_FSP_FAULT_FREE: u32 = 0x3 << 10;
const SMU_STS_W1C_MASK: u32 = (1 << 12) | (1 << 17) | (1 << 19);

const SMU_AGC_EFRST: u32 = 1 << 29;
const SMU_FSP_FIXED_LOW: u32 = 0x003F_FF00;

const SMU_KEYS_CFGLCK_UNLOCK: u32 = 0xBC;
const SMU_KEYS_PERLCK_LOCK: u32 = 0xFF;

const SMU_SSM_START: u8 = 0;
const SMU_SSM_RUN: u8 = 1;
const SMU_SSM_FAULT: u8 = 2;

const SMU_CMD_START: u32 = 0;
const SMU_CMD_ACTIVATE_FSP: u32 = 1;
const SMU_CMD_RELEASE_FSP: u32 = 2;
const SMU_CMD_ACTIVATE_PES: u32 = 3;
const SMU_CMD_ASCE: u32 = 5;
const SMU_CMD_TRIGGER_ALARM: u32 = 6;
const SMU_CMD_ALIVE_TEST: u32 = 7;

/// TC3xx Safety Management Unit (SMU_core at `0xF003_6800`, 0x800 bytes) aligned with `tricore_smu.c`.
#[derive(Debug, Clone)]
pub struct Smu {
    ssm: u8,
    asce_armed: bool,
    perm_locked: bool,
    clc: u32,
    sts: u32,
    fsp: u32,
    agc: u32,
    rtc: u32,
    keys: u32,
    pctl: u32,
    afcnt: u32,
    rtac: [u32; 4],
    aex: u32,
    agcf: [[u32; SMU_NUM_CF_REGS]; SMU_NUM_ALARM_GROUPS],
    agfsp: [u32; SMU_NUM_ALARM_GROUPS],
    ag: [u32; SMU_NUM_ALARM_GROUPS],
    ad: [u32; SMU_NUM_ALARM_GROUPS],
    rmctl: u32,
    rmef: u32,
    rmsts: u32,
    ocs: u32,
    accen0: u32,
}

impl Smu {
    #[must_use]
    pub fn new() -> Self {
        let mut agcf = [[0u32; SMU_NUM_CF_REGS]; SMU_NUM_ALARM_GROUPS];
        let mut agfsp = [0u32; SMU_NUM_ALARM_GROUPS];
        // TC3xx UM reset defaults for AG8 (watchdogs) and AG10 (SW alarms).
        agcf[8][0] = 0x0001_FC00;
        agcf[8][2] = 0x0001_FC00;
        agcf[10][1] = 0x0003_0000;
        agcf[10][2] = 0x0003_0000;
        agfsp[10] = 0x0003_0000;

        Self {
            ssm: SMU_SSM_START,
            asce_armed: false,
            perm_locked: false,
            clc: 0,
            sts: 0,
            fsp: SMU_FSP_FIXED_LOW,
            agc: 0,
            rtc: 0x003F_FF03,
            keys: 0,
            pctl: 0,
            afcnt: 0,
            rtac: [0x00A8_0108, 0x00C8_00B8, 0x00E8_00D8, 0x00F8_00F8],
            aex: 0,
            agcf,
            agfsp,
            ag: [0; SMU_NUM_ALARM_GROUPS],
            ad: [0; SMU_NUM_ALARM_GROUPS],
            rmctl: 0,
            rmef: 0,
            rmsts: 0,
            ocs: 0,
            accen0: 0xFFFF_FFFF,
        }
    }

    fn config_unlocked(&self) -> bool {
        !self.perm_locked && (self.keys & 0xFF) == SMU_KEYS_CFGLCK_UNLOCK
    }

    fn read_reg32(&self, offset: u32) -> Option<u32> {
        match offset {
            SMU_REG_CLC => Some(self.clc),
            SMU_REG_ID => Some(0x0099_C003),
            SMU_REG_CMD => Some(0),
            SMU_REG_STS => Some(self.sts),
            SMU_REG_FSP => Some(self.fsp),
            SMU_REG_AGC => Some(self.agc),
            SMU_REG_RTC => Some(self.rtc),
            SMU_REG_KEYS => Some(self.keys),
            SMU_REG_DBG => Some(u32::from(self.ssm)),
            SMU_REG_PCTL => Some(self.pctl),
            SMU_REG_AFCNT => Some(self.afcnt),
            SMU_REG_RTAC00..=SMU_REG_RTAC11 if (offset - SMU_REG_RTAC00).is_multiple_of(4) => {
                let idx = ((offset - SMU_REG_RTAC00) / 4) as usize;
                Some(self.rtac[idx])
            }
            SMU_REG_AEX => Some(self.aex),
            SMU_REG_AEXCLR => Some(0),
            SMU_REG_AGCF_BASE..=SMU_REG_AGCF_END
                if (offset - SMU_REG_AGCF_BASE).is_multiple_of(4) =>
            {
                let idx = ((offset - SMU_REG_AGCF_BASE) / 4) as usize;
                Some(self.agcf[idx / SMU_NUM_CF_REGS][idx % SMU_NUM_CF_REGS])
            }
            SMU_REG_AGFSP_BASE..=SMU_REG_AGFSP_END
                if (offset - SMU_REG_AGFSP_BASE).is_multiple_of(4) =>
            {
                let idx = ((offset - SMU_REG_AGFSP_BASE) / 4) as usize;
                Some(self.agfsp[idx])
            }
            SMU_REG_AG_BASE..=SMU_REG_AG_END if (offset - SMU_REG_AG_BASE).is_multiple_of(4) => {
                let idx = ((offset - SMU_REG_AG_BASE) / 4) as usize;
                Some(self.ag[idx])
            }
            SMU_REG_AD_BASE..=SMU_REG_AD_END if (offset - SMU_REG_AD_BASE).is_multiple_of(4) => {
                let idx = ((offset - SMU_REG_AD_BASE) / 4) as usize;
                Some(self.ad[idx])
            }
            SMU_REG_RMCTL => Some(self.rmctl),
            SMU_REG_RMEF => Some(self.rmef),
            SMU_REG_RMSTS => Some(self.rmsts),
            SMU_REG_OCS => Some(self.ocs),
            SMU_REG_ACCEN1 => Some(0), // Reserved on TC3xx
            SMU_REG_ACCEN0 => Some(self.accen0),
            _ => None,
        }
    }

    fn handle_cmd(&mut self, value: u32) {
        let cmd = value & SMU_STS_CMD_MASK;
        let arg = (value & SMU_STS_ARG_MASK) >> SMU_STS_ARG_SHIFT;
        self.sts &= !(SMU_STS_CMD_MASK | SMU_STS_ARG_MASK | SMU_STS_RES);
        self.sts |= (cmd & SMU_STS_CMD_MASK) | ((arg << SMU_STS_ARG_SHIFT) & SMU_STS_ARG_MASK);

        let accepted = match cmd {
            SMU_CMD_START => {
                if arg == 0 && self.ssm == SMU_SSM_START {
                    self.ssm = SMU_SSM_RUN;
                    true
                } else {
                    false
                }
            }
            SMU_CMD_ACTIVATE_FSP => {
                if arg == 0 {
                    self.sts &= !SMU_STS_FSP_MASK;
                    self.ssm = SMU_SSM_FAULT;
                    true
                } else {
                    false
                }
            }
            SMU_CMD_RELEASE_FSP => {
                if arg != 0 || (self.ssm == SMU_SSM_FAULT && (self.agc & SMU_AGC_EFRST) == 0) {
                    false
                } else {
                    self.sts |= SMU_STS_FSP_FAULT_FREE;
                    if self.ssm == SMU_SSM_FAULT {
                        self.ssm = SMU_SSM_RUN;
                    }
                    true
                }
            }
            SMU_CMD_ACTIVATE_PES => self.ssm == SMU_SSM_RUN,
            SMU_CMD_ASCE => {
                if arg == 0 {
                    self.asce_armed = true;
                    self.sts |= SMU_STS_ASCE;
                    true
                } else {
                    false
                }
            }
            SMU_CMD_TRIGGER_ALARM => {
                if arg < 16 {
                    self.ag[10] |= 1u32 << arg;
                    true
                } else {
                    false
                }
            }
            SMU_CMD_ALIVE_TEST => self.ssm == SMU_SSM_START && (arg == 0x5 || arg == 0xA),
            _ => false,
        };

        if !accepted {
            self.sts |= SMU_STS_RES;
        }
    }

    fn write_reg32(&mut self, offset: u32, value: u32) -> bool {
        match offset {
            SMU_REG_CLC => {
                let disr = value & SMU_CLC_DISR;
                let edis = value & SMU_CLC_EDIS;
                let diss = if disr != 0 { SMU_CLC_DISS } else { 0 };
                self.clc = disr | diss | edis;
                true
            }
            SMU_REG_ID | SMU_REG_DBG | SMU_REG_AFCNT | SMU_REG_AEX | SMU_REG_ACCEN1 => true,
            SMU_REG_CMD => {
                self.handle_cmd(value);
                true
            }
            SMU_REG_STS => {
                self.sts &= !(value & SMU_STS_W1C_MASK);
                true
            }
            SMU_REG_FSP => {
                if self.config_unlocked() {
                    self.fsp = value | SMU_FSP_FIXED_LOW;
                }
                true
            }
            SMU_REG_AGC => {
                if self.config_unlocked() {
                    self.agc = value & 0x3F3F_0777;
                }
                true
            }
            SMU_REG_RTC => {
                if self.config_unlocked() {
                    self.rtc = value & 0xFFFF_FF03;
                }
                true
            }
            SMU_REG_KEYS => {
                if !self.perm_locked {
                    let perlck = (value >> 8) & 0xFF;
                    let cfglck = value & 0xFF;
                    if perlck == SMU_KEYS_PERLCK_LOCK {
                        self.perm_locked = true;
                        self.keys = SMU_KEYS_PERLCK_LOCK << 8;
                    } else if cfglck == SMU_KEYS_CFGLCK_UNLOCK {
                        self.keys = SMU_KEYS_CFGLCK_UNLOCK;
                    } else {
                        self.keys = 0;
                    }
                }
                true
            }
            SMU_REG_PCTL => {
                if self.config_unlocked() {
                    self.pctl = value & 0x0000_00BF;
                }
                true
            }
            SMU_REG_RTAC00..=SMU_REG_RTAC11 if (offset - SMU_REG_RTAC00).is_multiple_of(4) => {
                if self.config_unlocked() {
                    let idx = ((offset - SMU_REG_RTAC00) / 4) as usize;
                    self.rtac[idx] = value & 0x01FF_01FF;
                }
                true
            }
            SMU_REG_AEXCLR => {
                self.aex &= !(value & 0x0FFF_0FFF);
                true
            }
            SMU_REG_AGCF_BASE..=SMU_REG_AGCF_END
                if (offset - SMU_REG_AGCF_BASE).is_multiple_of(4) =>
            {
                if self.config_unlocked() {
                    let idx = ((offset - SMU_REG_AGCF_BASE) / 4) as usize;
                    self.agcf[idx / SMU_NUM_CF_REGS][idx % SMU_NUM_CF_REGS] = value;
                }
                true
            }
            SMU_REG_AGFSP_BASE..=SMU_REG_AGFSP_END
                if (offset - SMU_REG_AGFSP_BASE).is_multiple_of(4) =>
            {
                if self.config_unlocked() {
                    let idx = ((offset - SMU_REG_AGFSP_BASE) / 4) as usize;
                    self.agfsp[idx] = value;
                }
                true
            }
            SMU_REG_AG_BASE..=SMU_REG_AG_END if (offset - SMU_REG_AG_BASE).is_multiple_of(4) => {
                let idx = ((offset - SMU_REG_AG_BASE) / 4) as usize;
                if self.asce_armed {
                    self.ag[idx] &= !value;
                    self.asce_armed = false;
                    self.sts &= !SMU_STS_ASCE;
                } else if self.ssm == SMU_SSM_START {
                    self.ag[idx] |= value;
                }
                true
            }
            SMU_REG_AD_BASE..=SMU_REG_AD_END if (offset - SMU_REG_AD_BASE).is_multiple_of(4) => {
                // AD* is read-only; writes are ignored.
                true
            }
            SMU_REG_RMCTL => {
                self.rmctl = value & 0x7FF;
                true
            }
            SMU_REG_RMEF => {
                // Write-0-to-clear (TC3xx UM / tricore_smu.c).
                self.rmef &= value & 0x7FF;
                true
            }
            SMU_REG_RMSTS => {
                // Write-0-to-clear (TC3xx UM / tricore_smu.c).
                self.rmsts &= value & 0x7FF;
                true
            }
            SMU_REG_OCS => {
                if (value & (1 << 3)) != 0 {
                    self.ocs = (self.ocs & !0x7) | (value & 0x7);
                }
                if (value & (1 << 28)) != 0 {
                    self.ocs = (self.ocs & !0x0F00_0000) | (value & 0x0F00_0000);
                }
                true
            }
            SMU_REG_ACCEN0 => {
                self.accen0 = value;
                true
            }
            _ => false,
        }
    }
}

impl Default for Smu {
    fn default() -> Self {
        Self::new()
    }
}

impl MmioDevice for Smu {
    fn name(&self) -> &'static str {
        "SMU"
    }

    fn read(&mut self, ctx: &AccessCtx, offset: u32, width: AccessWidth) -> Result<u64, BusError> {
        check_mmio_width(ctx, SMU_BASE, offset, width, "SMU")?;
        let aligned = offset & !0x3;
        let shift = (offset & 0x3) * 8;
        let Some(word) = self.read_reg32(aligned) else {
            return Err(BusError::new(
                BusErrorKind::Unmapped,
                ctx,
                SMU_BASE + offset,
                Some(SMU_BASE + offset),
                width,
                Some("SMU"),
                format!("unimplemented SMU register read at offset 0x{offset:03X}"),
            ));
        };
        Ok((u64::from(word) >> shift) & width_mask(width))
    }

    fn write(
        &mut self,
        ctx: &AccessCtx,
        offset: u32,
        width: AccessWidth,
        value: u64,
    ) -> Result<(), BusError> {
        check_mmio_width(ctx, SMU_BASE, offset, width, "SMU")?;
        let aligned = offset & !0x3;
        let shift = (offset & 0x3) * 8;
        let new_word = if width == AccessWidth::U32 && (offset & 0x3) == 0 {
            value as u32
        } else {
            let Some(cur) = self.read_reg32(aligned) else {
                return Err(BusError::new(
                    BusErrorKind::Unmapped,
                    ctx,
                    SMU_BASE + offset,
                    Some(SMU_BASE + offset),
                    width,
                    Some("SMU"),
                    format!("unimplemented SMU register write at offset 0x{offset:03X}"),
                ));
            };
            let field_mask = width_mask(width) as u32;
            (cur & !(field_mask << shift)) | (((value as u32) & field_mask) << shift)
        };
        if self.write_reg32(aligned, new_word) {
            Ok(())
        } else {
            Err(BusError::new(
                BusErrorKind::Unmapped,
                ctx,
                SMU_BASE + offset,
                Some(SMU_BASE + offset),
                width,
                Some("SMU"),
                format!("unimplemented SMU register write at offset 0x{offset:03X}"),
            ))
        }
    }
}
