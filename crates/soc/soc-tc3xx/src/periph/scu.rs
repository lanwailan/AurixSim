use sim_core::{AccessCtx, AccessWidth, BusError, BusErrorKind, MmioDevice};

/// TC375 SCU (System Control Unit) base address and window size.
pub const SCU_BASE: u32 = 0xF003_6000;
pub const SCU_SIZE: u32 = 0x400;

/// External crystal frequency on AURIX TC375 Lite Kit (20 MHz).
pub const TC375_XTAL_HZ: u64 = 20_000_000;
/// Internal backup clock frequency (100 MHz).
pub const TC375_EVR_HZ: u64 = 100_000_000;

const SCU_WDT_CON0_ENDINIT: u32 = 1 << 0;
const SCU_WDT_CON0_LCK: u32 = 1 << 1;

const SCU_WDT_CON1_CLRIRF: u32 = 1 << 1;
const SCU_WDT_CON1_DR: u32 = 1 << 3;
const SCU_WDT_CON1_PAR: u32 = 1 << 5;

const SCU_WDT_SR_AE: u32 = 1 << 0;
const SCU_WDT_SR_TO: u32 = 1 << 4;

const SCU_PLL_POWER: u32 = 1 << 16;
const SCU_CCU_UP: u32 = 1 << 30;
const SCU_COLD_HISTORY: u32 = 0x0B81_0000;

const SCU_NUM_CPUS: u32 = 3;

/// Watchdog + ENDINIT state block aligned with TC3xx UM 9.4.4-9.4.5 and `tricore_scu_wdt.inc.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchdogBlock {
    pub rel: u16,
    pub pw: u16,
    pub lck: bool,
    pub endinit: bool,
    pub con1: u32,
    pub active: u32,
    pub sr_flags: u32,
}

impl WatchdogBlock {
    /// Post-reset defaults: `REL=0xFFFC`, `PW=0x003C` (reads back as `0x0003` via XOR `0x3F`),
    /// `LCK=1`, `ENDINIT=1`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rel: 0xFFFC,
            pw: 0x003C,
            lck: true,
            endinit: true,
            con1: 0,
            active: 0,
            sr_flags: 0,
        }
    }

    /// Returns `true` when ENDINIT protection is currently cleared (unlocked for protected writes).
    #[must_use]
    pub const fn endinit_cleared(&self) -> bool {
        !self.endinit
    }

    /// Returns `true` when the watchdog is disabled (`DR` / `DS` bit 3).
    #[must_use]
    pub const fn is_disabled(&self) -> bool {
        (self.active & SCU_WDT_CON1_DR) != 0
    }

    /// `WDT*CON0` readback with TC3xx password inversion (`PW ^ 0x3F`).
    #[must_use]
    pub const fn read_con0(&self) -> u32 {
        ((self.rel as u32) << 16)
            | (((self.pw ^ 0x3F) as u32) << 2)
            | (if self.lck { SCU_WDT_CON0_LCK } else { 0 })
            | (if self.endinit {
                SCU_WDT_CON0_ENDINIT
            } else {
                0
            })
    }

    /// `WDT*SR` readback (`TIM[31:16] | active | sr_flags`).
    #[must_use]
    pub const fn read_sr(&self) -> u32 {
        ((self.rel as u32) << 16) | self.active | self.sr_flags
    }

    const fn next_pw(&self) -> u16 {
        let mut pw = self.pw as u32;
        if (self.active & SCU_WDT_CON1_PAR) != 0 {
            let feedback = (pw >> 13) ^ (pw >> 12) ^ (pw >> 11) ^ (pw >> 1);
            pw = ((pw << 1) | (feedback & 1)) & 0x3FFF;
        }
        pw as u16
    }

    /// Handles Password (`LCK=0, ENDINIT=1`), Check (`LCK=1, ENDINIT=1`), and Modify Access
    /// on `WDTCPU*CON0` / `WDTSCON0`.
    pub fn write_con0(&mut self, value: u32, is_safety: bool) {
        let lock = (value & SCU_WDT_CON0_LCK) != 0;
        let endinit = (value & SCU_WDT_CON0_ENDINIT) != 0;
        let pw = ((value >> 2) & 0x3FFF) as u16;
        let rel = (value >> 16) as u16;

        if self.lck {
            // Password (01) and Check (11) share password + reload validation.
            if !endinit || pw != self.next_pw() || rel != self.rel {
                self.sr_flags |= SCU_WDT_SR_AE;
                return;
            }
            self.pw = pw;
            if !lock {
                self.lck = false;
                self.sr_flags |= SCU_WDT_SR_TO;
                self.active &= !SCU_WDT_CON1_DR;
            }
            return;
        }

        // Modify access: always re-locks; LCK must be 1.
        self.lck = true;
        if !lock {
            self.sr_flags |= SCU_WDT_SR_AE;
            return;
        }
        self.pw = pw;
        self.rel = rel;
        self.endinit = endinit;
        if endinit {
            self.sr_flags = 0;
            if is_safety {
                self.con1 &= !SCU_WDT_CON1_CLRIRF;
            }
            self.active = self.con1 & !SCU_WDT_CON1_CLRIRF;
        }
    }

    /// Writes `WDTCPU*CON1` / `WDTSCON1` (only accepted when ENDINIT is open; staged until close).
    pub fn write_con1(&mut self, value: u32, is_safety: bool, sei_open: bool) {
        if !self.endinit || (is_safety && sei_open) {
            let mut mask = 0xFFEC_u32;
            if is_safety {
                mask |= SCU_WDT_CON1_CLRIRF;
            }
            self.con1 = value & mask;
        }
    }

    /// `EICON0` / `SEICON0` readback (fixed `0xFFFC` upper half, `PW ^ 0x3F`, `ENDINIT` at bit 1).
    #[must_use]
    pub const fn read_ei_con0(&self) -> u32 {
        0xFFFC_0000 | (((self.pw ^ 0x3F) as u32) << 2) | ((self.endinit as u32) << 1)
    }

    /// Handles global ENDINIT (`EICON0` / `SEICON0`) open/close writes.
    pub fn write_ei_con0(&mut self, value: u32) {
        let pw = ((value >> 2) & 0x3FFF) as u16;
        let close = (value & (1 << 1)) != 0;
        if self.endinit && !close && pw == self.pw && (value >> 16) == 0xFFFC {
            self.endinit = false;
            self.active &= !SCU_WDT_CON1_DR;
            self.sr_flags |= SCU_WDT_SR_TO;
        } else if !self.endinit && close {
            self.endinit = true;
            self.pw = pw;
            self.active = self.con1 | SCU_WDT_CON1_DR;
            self.sr_flags = 0;
        } else {
            self.sr_flags |= SCU_WDT_SR_AE;
        }
    }
}

impl Default for WatchdogBlock {
    fn default() -> Self {
        Self::new()
    }
}

/// TC375 System Control Unit (SCU) peripheral model aligned with `tricore_scu.c`.
#[derive(Debug, Clone)]
pub struct Scu {
    pub osccon: u32,
    pub syspllcon0: u32,
    pub syspllcon1: u32,
    pub syspllcon2: u32,
    pub perpllcon0: u32,
    pub perpllcon1: u32,
    /// Writable CCUCON0..11 bank.
    pub ccucon: [u32; 12],
    /// Shadow-latched active CCUCON0/3/4/5 values updated on `UP` (bit 30).
    pub ccu_active_con0: u32,
    pub ccu_active_con3: u32,
    pub ccu_active_con4: u32,
    pub ccu_active_con5: u32,
    pub rststat: u32,
    pub rstcon: u32,
    pub arstdis: u32,
    pub swrstcon: u32,
    pub rstcon2: u32,
    pub ststat: u32,
    pub pmcsr: [u32; 6],
    pub trapdis1: u32,
    pub trapstat: u32,
    pub trapdis0: u32,
    pub wdts: WatchdogBlock,
    pub wdtcpu: [WatchdogBlock; 3],
    pub eicon: WatchdogBlock,
    pub seicon: WatchdogBlock,
    pub clock_dirty: bool,
}

impl Scu {
    #[must_use]
    pub fn new() -> Self {
        let mut ccucon = [0u32; 12];
        // Cold-boot reset defaults (backup clock CLKSEL=0, before SSW runs).
        ccucon[0] = 0x0723_0113;
        ccucon[1] = 0x2121_0012;
        ccucon[2] = 0x0000_0001;
        ccucon[5] = 0x0000_0001;
        let active_cpu_mask = ((1u32 << SCU_NUM_CPUS) - 1) << 7;
        Self {
            osccon: 0x0000_011E,
            syspllcon0: 0x0001_0000, // PLLPWD=1
            syspllcon1: 0x0000_0005, // K2DIV=5
            syspllcon2: 0x0000_0000,
            perpllcon0: 0x0001_0000,
            perpllcon1: 0x0000_0000,
            ccucon,
            ccu_active_con0: ccucon[0],
            ccu_active_con3: 0,
            ccu_active_con4: 0,
            ccu_active_con5: ccucon[5],
            // Post-Boot ROM Power-On Reset status (PORST=1).
            rststat: 0x0001_0000,
            rstcon: 0x0000_0282,
            arstdis: 0x0000_0000,
            swrstcon: 0x0000_0000,
            // Absent CPU CSS bits [12:7] read 1 on cold boot.
            rstcon2: 0x1F80 & !active_cpu_mask,
            ststat: 0x0000_0000,
            pmcsr: [0; 6],
            trapdis1: 0x0000_0000,
            trapstat: 0x0000_0000,
            trapdis0: 0x0000_0000,
            wdts: WatchdogBlock::new(),
            wdtcpu: [WatchdogBlock::new(); 3],
            eicon: WatchdogBlock::new(),
            seicon: WatchdogBlock::new(),
            clock_dirty: true,
        }
    }

    /// Returns `true` when CPU ENDINIT protection is currently open.
    #[must_use]
    pub fn endinit_open(&self) -> bool {
        !self.eicon.endinit || self.wdtcpu.iter().any(|w| !w.endinit)
    }

    /// Returns `true` when Safety ENDINIT protection is currently open.
    #[must_use]
    pub const fn safety_open(&self) -> bool {
        !self.seicon.endinit || !self.wdts.endinit
    }

    fn is_implemented_write_reg(word_off: u32) -> bool {
        matches!(
            word_off,
            0x0010
                | 0x0014
                | 0x0018
                | 0x001C
                | 0x0020
                | 0x0024
                | 0x0028
                | 0x002C
                | 0x0030
                | 0x0034
                | 0x0040
                | 0x0044
                | 0x0048
                | 0x004C
                | 0x0050
                | 0x0058
                | 0x005C
                | 0x0060
                | 0x0064
                | 0x0080..=0x0094
                | 0x00C8..=0x00DC
                | 0x00E4
                | 0x0120
                | 0x0124
                | 0x0128
                | 0x012C
                | 0x0130
                | 0x024C
                | 0x0250
                | 0x0258
                | 0x025C
                | 0x0264
                | 0x0268
                | 0x029C
                | 0x02A0
                | 0x02A8
                | 0x02AC
                | 0x02B4
                | 0x02B8
        )
    }

    fn write_protected(&self, word_off: u32) -> bool {
        match word_off {
            0x0010..=0x004C | 0x0058 | 0x0080..=0x0094 => !self.safety_open(),
            0x005C..=0x0064 | 0x0120 | 0x0128 | 0x0130 => !self.endinit_open(),
            _ => false,
        }
    }

    /// Computes live `fPLL0` from `SYSPLLCON0`/`SYSPLLCON1` (returns 0 if powered down).
    #[must_use]
    pub fn sys_pll_freq_hz(&self) -> u64 {
        if (self.syspllcon0 & SCU_PLL_POWER) == 0 {
            return 0;
        }
        let insel = (self.syspllcon0 >> 30) & 0x3;
        let f_in = match insel {
            0 => TC375_EVR_HZ,
            1 => TC375_XTAL_HZ,
            _ => return 0,
        };
        let p = u64::from((self.syspllcon0 >> 24) & 0x7) + 1;
        let n = u64::from((self.syspllcon0 >> 9) & 0x7F) + 1;
        let k2 = u64::from(self.syspllcon1 & 0x7) + 1;
        (f_in * n) / (p * k2)
    }

    /// Computes live `fSOURCE0` from shadowed `CCUCON0.CLKSEL` (`0` = EVR 100 MHz, `1` = fPLL0).
    #[must_use]
    pub fn fsource0_hz(&self) -> u64 {
        match (self.ccu_active_con0 >> 28) & 0x3 {
            0 => TC375_EVR_HZ,
            1 => self.sys_pll_freq_hz(),
            _ => 0,
        }
    }

    /// Computes peripheral PLL output (`source`: 1 = fPLL1, 2 = fPLL2) divided by `divider`.
    #[must_use]
    fn peripheral_source_hz(&self, source: u32, divider: u64) -> u64 {
        if divider == 0 {
            return 0;
        }
        let clksel = (self.ccu_active_con0 >> 28) & 0x3;
        if clksel == 0 {
            return TC375_EVR_HZ / divider;
        }
        let input = (self.syspllcon0 >> 30) & 0x3;
        if clksel != 1 || (self.perpllcon0 & SCU_PLL_POWER) == 0 || input > 1 {
            return 0;
        }
        let mut hz = if input != 0 {
            TC375_XTAL_HZ
        } else {
            TC375_EVR_HZ
        };
        hz *= u64::from((self.perpllcon0 >> 9) & 0x7F) + 1;
        let mut div = divider * (u64::from((self.perpllcon0 >> 24) & 0x7) + 1);
        if source == 1 {
            div *= u64::from(self.perpllcon1 & 0x7) + 1;
            if (self.ccucon[1] & (1 << 7)) == 0 {
                div *= 2;
            }
        } else {
            div *= u64::from((self.perpllcon1 >> 8) & 0x7) + 1;
            if (self.perpllcon0 & 1) != 0 {
                div *= 2;
            } else {
                hz *= 5;
                div *= 8;
            }
        }
        hz / div
    }

    fn bus_hz(&self, shift: u32) -> u64 {
        let mut div = u64::from((self.ccu_active_con0 >> shift) & 0xF);
        let lp = (self.ccu_active_con0 >> 12) & 0x7;
        // LPDIV overrides SRI, SPB, and GTM dividers, never STMDIV.
        if shift != 0 && (1..=4).contains(&lp) {
            div = 30u64 << (lp - 1);
        } else if shift == 4 && div == 1 {
            return 2 * self.spb_freq_hz();
        }
        self.fsource0_hz().checked_div(div).unwrap_or(0)
    }

    /// Computes live SRI clock frequency (`fSRI`).
    #[must_use]
    pub fn sri_freq_hz(&self) -> u64 {
        self.bus_hz(8)
    }

    /// Computes live SPB clock frequency (`fSPB`).
    #[must_use]
    pub fn spb_freq_hz(&self) -> u64 {
        self.bus_hz(16)
    }

    /// Computes live Core 0 CPU frequency (`fCPU0 = fSRI * (64 - CPU0DIV) / 64`).
    #[must_use]
    pub fn cpu0_freq_hz(&self) -> u64 {
        let f_sri = self.sri_freq_hz();
        let cpu0div = u64::from(self.ccucon[6] & 0x3F);
        let f_cpu = (f_sri * (64 - cpu0div)) / 64;
        if f_cpu > 0 { f_cpu } else { TC375_EVR_HZ }
    }

    /// Computes live STM frequency (`fSTM = fSOURCE0 / STMDIV`).
    #[must_use]
    pub fn stm_freq_hz(&self) -> u64 {
        self.bus_hz(0)
    }

    /// Computes live ASCLIN fast (`slow=false`) or slow (`slow=true`) clock from `CCUCON2`.
    #[must_use]
    pub fn asclin_freq_hz(&self, slow: bool) -> u64 {
        let con = self.ccucon[2];
        let source = (con >> 12) & 0x3;
        let div = u64::from((con >> if slow { 8 } else { 0 }) & 0xF);
        if slow && source != 1 {
            return if source == 2 { TC375_XTAL_HZ } else { 0 };
        }
        match div {
            1..=6 | 8 | 10 | 12 | 15 => self.peripheral_source_hz(if slow { 1 } else { 2 }, div),
            _ => 0,
        }
    }

    fn syspllstat(&self) -> u32 {
        let powered = (self.syspllcon0 & SCU_PLL_POWER) != 0;
        let moden = (self.syspllcon0 & (1 << 2)) != 0;
        (if powered { 1 << 2 } else { 1 << 1 })
            | (1 << 5)
            | (if powered && moden { 1 << 7 } else { 0 })
    }

    fn perpllstat(&self) -> u32 {
        let powered = (self.perpllcon0 & SCU_PLL_POWER) != 0;
        (if powered { 1 << 2 } else { 1 << 1 }) | (1 << 4) | (1 << 5)
    }

    fn osccon_read(&self) -> u32 {
        let mode = (self.osccon >> 5) & 0x3;
        let oscres = (self.osccon >> 2) & 1;
        let mut val = self.osccon & !((1 << 1) | (1 << 8));
        if (mode == 0 || mode == 2) && oscres == 0 {
            val |= (1 << 1) | (1 << 8);
        }
        val
    }
}

impl Default for Scu {
    fn default() -> Self {
        Self::new()
    }
}

impl MmioDevice for Scu {
    fn name(&self) -> &'static str {
        "SCU"
    }

    fn read(&mut self, ctx: &AccessCtx, offset: u32, width: AccessWidth) -> Result<u64, BusError> {
        check_mmio_width(ctx, SCU_BASE, offset, width, "SCU")?;
        let word_off = offset & !3;
        let val: u32 = match word_off {
            0x0008 => 0x0040_C001, // SCU_ID
            0x0010 => self.osccon_read(),
            0x0014 => self.syspllstat(),
            0x0018 => self.syspllcon0,
            0x001C => self.syspllcon1,
            0x0020 => self.syspllcon2,
            0x0024 => self.perpllstat(),
            0x0028 => self.perpllcon0,
            0x002C => self.perpllcon1,
            0x0030 => self.ccucon[0] & !(1 << 31),
            0x0034 => self.ccucon[1] & !(1 << 31),
            0x0040 => self.ccucon[2] & !(1 << 31),
            0x0044 => self.ccucon[3] & !(1 << 31),
            0x0048 => self.ccucon[4] & !(1 << 31),
            0x004C => self.ccucon[5] & !(1 << 31),
            0x0050 => self.rststat,
            0x0058 => self.rstcon,
            0x005C => self.arstdis,
            0x0060 => self.swrstcon,
            0x0064 => self.rstcon2,
            0x0080..=0x0094 => {
                let idx = 6 + ((word_off - 0x0080) / 4) as usize;
                self.ccucon[idx] & !(1 << 31)
            }
            0x00C0 => self.ststat,
            0x00C8..=0x00DC => self.pmcsr[((word_off - 0x00C8) / 4) as usize],
            0x00E4 => 0, // PMSTAT0
            0x0120 => self.trapdis1,
            0x0124 => self.trapstat,
            0x0128 | 0x012C => 0, // TRAPSET / TRAPCLR are WO
            0x0130 => self.trapdis0,
            0x0140 => 0x8701_6300, // TC375 CHIPID
            0x024C => self.wdtcpu[0].read_con0(),
            0x0250 => self.wdtcpu[0].con1,
            0x0254 => self.wdtcpu[0].read_sr(),
            0x0258 => self.wdtcpu[1].read_con0(),
            0x025C => self.wdtcpu[1].con1,
            0x0260 => self.wdtcpu[1].read_sr(),
            0x0264 => self.wdtcpu[2].read_con0(),
            0x0268 => self.wdtcpu[2].con1,
            0x026C => self.wdtcpu[2].read_sr(),
            0x029C => self.eicon.read_ei_con0(),
            0x02A0 => self.eicon.con1,
            0x02A4 => self.eicon.read_sr(),
            0x02A8 => self.wdts.read_con0(),
            0x02AC => self.wdts.con1,
            0x02B0 => self.wdts.read_sr(),
            0x02B4 => self.seicon.read_ei_con0(),
            0x02B8 => self.seicon.con1,
            0x02BC => self.seicon.read_sr(),
            _ => {
                return Err(BusError::new(
                    BusErrorKind::Unmapped,
                    ctx,
                    SCU_BASE + offset,
                    Some(SCU_BASE + offset),
                    width,
                    Some("SCU"),
                    format!("unimplemented SCU register read at offset 0x{offset:03X}"),
                ));
            }
        };
        let shift = (offset & 3) * 8;
        let mask = width_mask(width);
        Ok((u64::from(val) >> shift) & mask)
    }

    fn write(
        &mut self,
        ctx: &AccessCtx,
        offset: u32,
        width: AccessWidth,
        value: u64,
    ) -> Result<(), BusError> {
        check_mmio_width(ctx, SCU_BASE, offset, width, "SCU")?;
        let word_off = offset & !3;
        if !Self::is_implemented_write_reg(word_off) {
            return Err(BusError::new(
                BusErrorKind::Unmapped,
                ctx,
                SCU_BASE + offset,
                Some(SCU_BASE + offset),
                width,
                Some("SCU"),
                format!("unimplemented SCU register write at offset 0x{offset:03X}"),
            ));
        }
        let v = if width == AccessWidth::U32 && (offset & 3) == 0 {
            value as u32
        } else {
            let cur = self.read(ctx, word_off, AccessWidth::U32)? as u32;
            let shift = (offset & 3) * 8;
            let mask = (width_mask(width) as u32) << shift;
            (cur & !mask) | (((value as u32) << shift) & mask)
        };

        if self.write_protected(word_off) {
            return Ok(());
        }

        match word_off {
            0x0010 => {
                self.osccon = (v & 0x0F9F_3EF8) | 0x102;
                self.clock_dirty = true;
            }
            0x0014 | 0x0024 | 0x0050 | 0x00E4 | 0x0124 => {}
            0x0018 => {
                self.syspllcon0 = v & 0xC701_FE04;
                self.clock_dirty = true;
            }
            0x001C => {
                self.syspllcon1 = v & 0x7;
                self.clock_dirty = true;
            }
            0x0020 => self.syspllcon2 = v & 0xFFFF,
            0x0028 => {
                self.perpllcon0 = v & 0x0701_FE01;
                self.clock_dirty = true;
            }
            0x002C => {
                self.perpllcon1 = v & 0x707;
                self.clock_dirty = true;
            }
            0x0030 => {
                self.ccucon[0] = v & 0x3FFF_7FFF;
                if (v & SCU_CCU_UP) != 0 {
                    self.ccu_active_con0 = self.ccucon[0];
                    self.ccu_active_con5 = self.ccucon[5];
                    self.clock_dirty = true;
                }
            }
            0x0034 => {
                self.ccucon[1] = v & 0x3F3F_0FBF;
                self.clock_dirty = true;
            }
            0x0040 => {
                self.ccucon[2] = v & 0x0700_3F0F;
                self.clock_dirty = true;
            }
            0x0044 => {
                self.ccucon[3] = v & 0x1F1F;
                if (v & SCU_CCU_UP) != 0 {
                    self.ccu_active_con3 = self.ccucon[3];
                }
            }
            0x0048 => {
                self.ccucon[4] = v & 0x03FF_FFFF;
                if (v & SCU_CCU_UP) != 0 {
                    self.ccu_active_con4 = self.ccucon[4];
                }
            }
            0x004C => {
                self.ccucon[5] = v & 0xFFF;
                if (v & SCU_CCU_UP) != 0 {
                    self.ccu_active_con0 = self.ccucon[0];
                    self.ccu_active_con5 = self.ccucon[5];
                    self.clock_dirty = true;
                }
            }
            0x0058 => {
                let stm_mask = ((1u32 << (2 * SCU_NUM_CPUS)) - 1) << 10;
                self.rstcon = v & (0x3CF | stm_mask);
            }
            0x005C => self.arstdis = v & ((1u32 << SCU_NUM_CPUS) - 1),
            0x0060 => self.swrstcon = v & 0xFF00,
            0x0064 => {
                // RSTCON2: bit 1 (CLRC) clears cold reset history bits in RSTSTAT.
                self.rstcon2 = (self.rstcon2 & 0x1F80) | (v & 0xFFFF_0001);
                if (v & (1 << 1)) != 0 {
                    self.rststat &= !SCU_COLD_HISTORY;
                }
            }
            0x0080..=0x0094 => {
                let idx = 6 + ((word_off - 0x0080) / 4) as usize;
                self.ccucon[idx] = v & 0x3F;
                if idx == 6 {
                    self.clock_dirty = true;
                }
            }
            0x00C8..=0x00DC => {
                self.pmcsr[((word_off - 0x00C8) / 4) as usize] = v & 0x3;
            }
            0x0120 => self.trapdis1 = v,
            0x0128 => self.trapstat |= v,
            0x012C => self.trapstat &= !v,
            0x0130 => self.trapdis0 = v,
            0x024C => self.wdtcpu[0].write_con0(v, false),
            0x0250 => self.wdtcpu[0].write_con1(v, false, false),
            0x0258 => self.wdtcpu[1].write_con0(v, false),
            0x025C => self.wdtcpu[1].write_con1(v, false, false),
            0x0264 => self.wdtcpu[2].write_con0(v, false),
            0x0268 => self.wdtcpu[2].write_con1(v, false, false),
            0x029C => self.eicon.write_ei_con0(v),
            0x02A0 => self.eicon.write_con1(v, false, false),
            0x02A8 => self.wdts.write_con0(v, true),
            0x02AC => {
                let sei_open = !self.seicon.endinit;
                self.wdts.write_con1(v, true, sei_open);
            }
            0x02B4 => self.seicon.write_ei_con0(v),
            0x02B8 => self.seicon.write_con1(v, false, false),
            _ => {
                return Err(BusError::new(
                    BusErrorKind::Unmapped,
                    ctx,
                    SCU_BASE + offset,
                    Some(SCU_BASE + offset),
                    width,
                    Some("SCU"),
                    format!("unimplemented SCU register write at offset 0x{offset:03X}"),
                ));
            }
        }
        Ok(())
    }
}

pub(crate) fn check_mmio_width(
    ctx: &AccessCtx,
    base: u32,
    offset: u32,
    width: AccessWidth,
    region: &'static str,
) -> Result<(), BusError> {
    if width == AccessWidth::U64 || (offset & 3) + width.bytes() > 4 {
        return Err(BusError::new(
            BusErrorKind::UnsupportedWidth,
            ctx,
            base + offset,
            Some(base + offset),
            width,
            Some(region),
            format!("unsupported {width} MMIO access on {region} at offset 0x{offset:03X}"),
        ));
    }
    Ok(())
}

pub(crate) const fn width_mask(width: AccessWidth) -> u64 {
    match width {
        AccessWidth::U8 => 0xFF,
        AccessWidth::U16 => 0xFFFF,
        AccessWidth::U32 => 0xFFFF_FFFF,
        AccessWidth::U64 => u64::MAX,
    }
}
