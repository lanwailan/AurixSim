use sim_core::{
    AccessCtx, AccessKind, Bus, BusError, CpuCore, IrqReturnEvent, MasterId, StepOutcome,
    StepResult,
};
use tricore_isa::{
    AccumOp, BitLogicOp, BoAddrMode, BoMemKind, CmpOp, Insn, Op, decode16, decode32, is_32bit,
};

// Core Special Function Register (CSFR) offsets (TC1.6.2)
pub const CSFR_PCXI: u16 = 0xFE00;
pub const CSFR_PSW: u16 = 0xFE04;
pub const CSFR_PC: u16 = 0xFE08;
pub const CSFR_SYSCON: u16 = 0xFE14;
pub const CSFR_CPU_ID: u16 = 0xFE18;
pub const CSFR_CORE_ID: u16 = 0xFE1C;
pub const CSFR_BIV: u16 = 0xFE20;
pub const CSFR_BTV: u16 = 0xFE24;
pub const CSFR_ISP: u16 = 0xFE28;
pub const CSFR_ICR: u16 = 0xFE2C;
pub const CSFR_FCX: u16 = 0xFE38;
pub const CSFR_LCX: u16 = 0xFE3C;
pub const CSFR_DCON0: u16 = 0x9040;
pub const CSFR_PCON0: u16 = 0x920C;
pub const CSFR_COMPAT: u16 = 0x9400;

// PSW flag masks
pub const PSW_C: u32 = 1 << 31;
pub const PSW_V: u32 = 1 << 30;
pub const PSW_SV: u32 = 1 << 29;
pub const PSW_AV: u32 = 1 << 28;
pub const PSW_SAV: u32 = 1 << 27;
pub const PSW_FX: u32 = 1 << 26;
pub const PSW_RM_MASK: u32 = 0x3 << 24;
pub const PSW_PRS2_BIT: u32 = 1 << 15;
pub const PSW_S_BIT: u32 = 1 << 14;
pub const PSW_PRS_MASK: u32 = 0x3 << 12;
pub const PSW_IO_SHIFT: u32 = 10;
pub const PSW_IO_MASK: u32 = 0x3 << PSW_IO_SHIFT;
pub const PSW_IS: u32 = 1 << 9;
pub const PSW_GW: u32 = 1 << 8;
pub const PSW_CDE: u32 = 1 << 7;
pub const PSW_CDC_MASK: u32 = 0x7F;

// SYSCON / BIV bitfields (TriCore 1.6.2)
pub const SYSCON_IS_BIT: u32 = 1 << 1;
pub const BIV_VSS_BIT: u32 = 1 << 0;

// COMPAT bitfields (TriCore 1.6.2)
pub const COMPAT_RM_BIT: u32 = 1 << 3;

// PCXI bitfields (TriCore 1.6.2)
pub const PCXI_LINK_MASK: u32 = 0x000F_FFFF;
pub const PCXI_UL_BIT: u32 = 1 << 20;
pub const PCXI_PIE_BIT: u32 = 1 << 21;
pub const PCXI_PCPN_SHIFT: u32 = 22;

// ICR bitfields (TriCore 1.6.2)
pub const ICR_CCPN_MASK: u32 = 0xFF;
pub const ICR_IE_BIT: u32 = 1 << 15;

// Internal Protection Trap (Class 1) TINs
pub const TRAP_CLASS_PROT: u8 = 1;
pub const TIN_PRIV: u8 = 1;

// Instruction Error Trap (Class 2) TINs
pub const TRAP_CLASS_INSN_ERR: u8 = 2;
pub const TIN_ALN: u8 = 4;

// Context Management Trap (Class 3) TINs
pub const TRAP_CLASS_CONTEXT: u8 = 3;
pub const TIN_FCD: u8 = 1;
pub const TIN_CDO: u8 = 2;
pub const TIN_CDU: u8 = 3;
pub const TIN_FCU: u8 = 4;
pub const TIN_CSU: u8 = 5;
pub const TIN_CTYP: u8 = 6;
pub const TIN_NEST: u8 = 7;

/// Result of attempting hardware interrupt entry on `TriCoreCpu`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrqTakeOutcome {
    /// Interrupt accepted, Upper Context saved, `ICR`/`PSW`/`PC` updated.
    Taken {
        from_pc: u32,
        vector_pc: u32,
        fcd: bool,
    },
    /// Architectural trap raised before/during entry (e.g., `FCU` when `FCX == 0`).
    Exception {
        pc: u32,
        class: u8,
        tin: u8,
        detail: String,
    },
}

/// Decodes a 20-bit CSA link pointer into a 64-byte aligned 32-bit effective address.
#[must_use]
pub const fn csa_ea(link: u32) -> u32 {
    (((link >> 16) & 0xF) << 28) | ((link & 0xFFFF) << 6)
}

/// Encodes a 64-byte aligned 32-bit address into a 20-bit CSA link pointer.
#[must_use]
pub const fn csa_link_from_ea(ea: u32) -> u32 {
    (((ea >> 28) & 0xF) << 16) | ((ea >> 6) & 0xFFFF)
}

/// Computes the TriCore `PSW.CDC` count mask from the leading-ones prefix of bits `[6:0]`.
#[inline]
const fn cdc_count_mask(cdc: u32) -> u32 {
    let shifted = (cdc & PSW_CDC_MASK) << (32 - 7);
    let leading_ones = (!shifted).leading_zeros();
    if leading_ones >= 7 {
        0
    } else {
        (1u32 << (7 - leading_ones)) - 1
    }
}

/// Increments `PSW.CDC`; returns `true` on Call Depth Overflow (`CDO`) without mutating `psw`.
#[must_use]
pub fn cdc_increment(psw: &mut u32) -> bool {
    if (*psw & PSW_CDC_MASK) == PSW_CDC_MASK {
        return false;
    }
    let next = psw.wrapping_add(1);
    let mask = cdc_count_mask(next);
    if (next & mask) == 0 {
        return true;
    }
    *psw = next;
    false
}

/// Decrements `PSW.CDC`; returns `true` on Call Depth Underflow (`CDU`) without mutating `psw`.
#[must_use]
pub fn cdc_decrement(psw: &mut u32) -> bool {
    if (*psw & PSW_CDC_MASK) == PSW_CDC_MASK {
        return false;
    }
    let mask = cdc_count_mask(*psw);
    if (*psw & mask) == 0 {
        return true;
    }
    *psw = psw.wrapping_sub(1);
    false
}

/// Returns `true` when `PSW.CDC.COUNT == 0` or `PSW.CDC == 0x7F` (disabled).
#[must_use]
pub const fn cdc_is_zero(psw: u32) -> bool {
    let cdc = psw & PSW_CDC_MASK;
    if cdc == PSW_CDC_MASK {
        return true;
    }
    let mask = cdc_count_mask(cdc);
    (cdc & mask) == 0
}

/// TriCore 1.6.2 CPU execution core (Stage 1 interpreter + CSA + CSFR).
#[derive(Debug, Clone)]
pub struct TriCoreCpu {
    pub master_id: MasterId,
    pub d: [u32; 16],
    pub a: [u32; 16],
    pub pc: u32,
    pub psw: u32,
    pub pcxi: u32,
    pub fcx: u32,
    pub lcx: u32,
    pub icr: u32,
    pub biv: u32,
    pub btv: u32,
    pub isp: u32,
    pub syscon: u32,
    pub pcon0: u32,
    pub dcon0: u32,
    pub compat: u32,
    pub core_id: u32,
    pub cpu_id: u32,
    last_rfe: Option<IrqReturnEvent>,
}

impl TriCoreCpu {
    /// Creates a TriCore 1.6.2 core in its post-reset architectural state.
    #[must_use]
    pub fn new(core_index: u8) -> Self {
        Self {
            master_id: MasterId::Cpu(core_index),
            d: [0; 16],
            a: [0; 16],
            pc: 0,
            psw: 0x0000_0B80, // Supervisor mode, IS=1, GW=1, CDE=1
            pcxi: 0,
            fcx: 0,
            lcx: 0,
            icr: 0,
            biv: 0,
            btv: 0,
            isp: 0,
            syscon: 0,
            pcon0: 0,
            dcon0: 0,
            compat: 0xFFFF_FFFF,
            core_id: u32::from(core_index),
            cpu_id: 0x00C0_C020, // TC1.6.2P revision identifier
            last_rfe: None,
        }
    }

    /// Consumes the `RFE` return metadata captured during the most recent `step`, if any.
    pub fn take_last_rfe(&mut self) -> Option<IrqReturnEvent> {
        self.last_rfe.take()
    }

    /// Returns `true` when this core has interrupts enabled (`ICR.IE == 1`) and
    /// `priority` strictly exceeds the current CPU priority (`ICR.CCPN`).
    /// Note: `priority == 0` can never exceed `ICR.CCPN >= 0`, matching TC3xx hardware.
    #[must_use]
    pub const fn can_accept_irq(&self, priority: u8) -> bool {
        (self.icr & ICR_IE_BIT) != 0 && priority > (self.icr & ICR_CCPN_MASK) as u8
    }

    /// Enters a TriCore 1.6.2 hardware interrupt with service request priority `priority`:
    /// saves Upper Context into `FCX`, switches to `ISP` if `PSW.IS == 0`, updates `PSW` and
    /// `ICR` (`IE=0`, `CCPN=priority`), and vectors `PC` using `BIV` and `BIV.VSS` (32B or 8B).
    pub fn take_irq(
        &mut self,
        bus: &mut dyn Bus,
        now_ns: u64,
        priority: u8,
    ) -> Result<IrqTakeOutcome, BusError> {
        let orig_pc = self.pc;
        let fcx_link = self.fcx & PCXI_LINK_MASK;
        if fcx_link == 0 {
            return Ok(IrqTakeOutcome::Exception {
                pc: orig_pc,
                class: TRAP_CLASS_CONTEXT,
                tin: TIN_FCU,
                detail: "FCU: free context list underflow (FCX=0) on IRQ entry".to_string(),
            });
        }

        let data_ctx = AccessCtx::new(self.master_id, AccessKind::Data, now_ns);
        let ea = csa_ea(fcx_link);
        let new_fcx = bus.read_u32(&data_ctx, ea)? & PCXI_LINK_MASK;

        // Hardware IRQ saves the pre-entry Upper Context without incrementing CDC.
        let frame = [
            self.pcxi, self.psw, self.a[10], self.a[11], self.d[8], self.d[9], self.d[10],
            self.d[11], self.a[12], self.a[13], self.a[14], self.a[15], self.d[12], self.d[13],
            self.d[14], self.d[15],
        ];
        for (i, word) in frame.iter().enumerate() {
            bus.write_u32(&data_ctx, ea.wrapping_add((i as u32) * 4), *word)?;
        }

        self.pcxi = self.pack_new_pcxi(true, fcx_link);
        self.fcx = new_fcx;
        self.a[11] = orig_pc;

        if (self.psw & PSW_IS) == 0 {
            self.a[10] = self.isp;
        }
        let mut new_psw = self.psw
            & !(PSW_IO_MASK | PSW_PRS_MASK | PSW_PRS2_BIT | PSW_CDC_MASK | PSW_GW | PSW_S_BIT);
        new_psw |= (2 << PSW_IO_SHIFT) | PSW_IS | PSW_CDE;
        if (self.syscon & SYSCON_IS_BIT) != 0 {
            new_psw |= PSW_S_BIT;
        }
        self.psw = new_psw;

        // Disable interrupts until ISR executes BISR/ENABLE and raise CCPN to accepted SRPN.
        self.icr = (self.icr & !(ICR_IE_BIT | ICR_CCPN_MASK)) | u32::from(priority);

        let shift = if (self.biv & BIV_VSS_BIT) != 0 { 3 } else { 5 };
        let vector_pc = (self.biv & !1) | (u32::from(priority) << shift);
        self.pc = vector_pc;

        let fcd = fcx_link == (self.lcx & PCXI_LINK_MASK);
        Ok(IrqTakeOutcome::Taken {
            from_pc: orig_pc,
            vector_pc,
            fcd,
        })
    }

    #[must_use]
    pub fn read_csfr(&self, offset: u16) -> Option<u32> {
        match offset {
            CSFR_PCXI => Some(self.pcxi),
            CSFR_PSW => Some(self.psw),
            CSFR_PC => Some(self.pc),
            CSFR_SYSCON => Some(self.syscon),
            CSFR_CPU_ID => Some(self.cpu_id),
            CSFR_CORE_ID => Some(self.core_id),
            CSFR_BIV => Some(self.biv),
            CSFR_BTV => Some(self.btv),
            CSFR_ISP => Some(self.isp),
            CSFR_ICR => Some(self.icr),
            CSFR_FCX => Some(self.fcx),
            CSFR_LCX => Some(self.lcx),
            CSFR_DCON0 => Some(self.dcon0),
            CSFR_PCON0 => Some(self.pcon0),
            CSFR_COMPAT => Some(self.compat),
            _ => None,
        }
    }

    pub fn write_csfr(&mut self, offset: u16, value: u32) -> bool {
        match offset {
            CSFR_PCXI => self.pcxi = value,
            CSFR_PSW => self.psw = value,
            CSFR_SYSCON => self.syscon = value,
            CSFR_BIV => self.biv = value,
            CSFR_BTV => self.btv = value,
            CSFR_ISP => self.isp = value,
            CSFR_ICR => self.icr = value,
            CSFR_FCX => self.fcx = value & PCXI_LINK_MASK,
            CSFR_LCX => self.lcx = value & PCXI_LINK_MASK,
            CSFR_DCON0 => self.dcon0 = value,
            CSFR_PCON0 => self.pcon0 = value,
            CSFR_COMPAT => self.compat = value,
            _ => return false,
        }
        true
    }

    fn update_arith_flags(&mut self, result: u32, overflow: bool) {
        self.psw &= !(PSW_V | PSW_AV);
        if overflow {
            self.psw |= PSW_V | PSW_SV;
        }
        let av = ((result ^ (result << 1)) >> 31) != 0;
        if av {
            self.psw |= PSW_AV | PSW_SAV;
        }
    }

    /// Rounds a finite `f32` according to TriCore `PSW.RM[25:24]`:
    /// `0` = round to nearest even, `1` = toward +inf, `2` = toward -inf, `3` = toward 0.
    #[inline]
    fn round_f32_by_psw(&self, fa: f32) -> f32 {
        match (self.psw >> 24) & 0x3 {
            0 => fa.round_ties_even(),
            1 => fa.ceil(),
            2 => fa.floor(),
            _ => fa.trunc(),
        }
    }

    /// Updates TriCore 1.6.2 FPU PSW flags matching QEMU `f_update_psw_flags`:
    /// `FS` (`PSW_C`, bit 31) reflects current op; `FI` (`PSW_V`, bit 30) and
    /// `FX` (`PSW_FX`, bit 26) are sticky.
    #[inline]
    fn update_fpu_flags(&mut self, invalid: bool, inexact: bool) {
        if invalid || inexact {
            self.psw |= PSW_C;
            if invalid {
                self.psw |= PSW_V;
            }
            if inexact {
                self.psw |= PSW_FX;
            }
        } else {
            self.psw &= !PSW_C;
        }
    }

    #[inline]
    fn ftoi_convert(&mut self, bits: u32, round_to_zero: bool) -> u32 {
        let raw = f32::from_bits(bits);
        let fa = if raw.is_subnormal() {
            0.0_f32.copysign(raw)
        } else {
            raw
        };
        // TC1.6.2 Vol. 2 pp. 3-408/3-412: unlike FTOI/FTOU, FTOIZ/FTOUZ also set FX on FI.
        if fa.is_nan() {
            self.update_fpu_flags(true, round_to_zero);
            return 0;
        }
        let rounded = if round_to_zero {
            fa.trunc()
        } else {
            self.round_f32_by_psw(fa)
        };
        if rounded >= 2_147_483_648.0_f32 {
            self.update_fpu_flags(true, round_to_zero);
            return i32::MAX as u32;
        }
        if rounded < -2_147_483_648.0_f32 {
            self.update_fpu_flags(true, round_to_zero);
            return i32::MIN as u32;
        }
        let inexact = rounded != fa;
        self.update_fpu_flags(false, inexact);
        (rounded as i32) as u32
    }

    #[inline]
    fn ftou_convert(&mut self, bits: u32, round_to_zero: bool) -> u32 {
        let raw = f32::from_bits(bits);
        let fa = if raw.is_subnormal() {
            0.0_f32.copysign(raw)
        } else {
            raw
        };
        // TC1.6.2 Vol. 2 pp. 3-408/3-412: unlike FTOI/FTOU, FTOIZ/FTOUZ also set FX on FI.
        if fa.is_nan() || fa < 0.0 {
            self.update_fpu_flags(true, round_to_zero);
            return 0;
        }
        let rounded = if round_to_zero {
            fa.trunc()
        } else {
            self.round_f32_by_psw(fa)
        };
        if rounded >= 4_294_967_296.0_f32 {
            self.update_fpu_flags(true, round_to_zero);
            return u32::MAX;
        }
        let inexact = rounded != fa;
        self.update_fpu_flags(false, inexact);
        rounded as u32
    }

    fn fetch_insn(&self, bus: &mut dyn Bus, now_ns: u64) -> Result<Insn, BusError> {
        let fetch_ctx = AccessCtx::new(self.master_id, AccessKind::Fetch, now_ns);
        let lo = bus.read_u16(&fetch_ctx, self.pc)?;
        if is_32bit(lo) {
            let hi = bus.read_u16(&fetch_ctx, self.pc.wrapping_add(2))?;
            let raw = u32::from(lo) | (u32::from(hi) << 16);
            Ok(decode32(raw))
        } else {
            Ok(decode16(lo))
        }
    }

    /// Packs new `PCXI` from current `ICR.CCPN`, `ICR.IE`, `upper` (UL bit), and `link`.
    #[inline]
    const fn pack_new_pcxi(&self, upper: bool, link: u32) -> u32 {
        let pcpn = (self.icr & ICR_CCPN_MASK) << PCXI_PCPN_SHIFT;
        let pie = if (self.icr & ICR_IE_BIT) != 0 {
            PCXI_PIE_BIT
        } else {
            0
        };
        let ul = if upper { PCXI_UL_BIT } else { 0 };
        (self.pcxi & 0xC000_0000) | pcpn | pie | ul | (link & PCXI_LINK_MASK)
    }

    /// Saves Upper Context (16 words) into the CSA pointed to by `FCX`, applying `PSW.CDC/CDE`
    /// rules for `CALL`/`CALLA`/`CALLI`. Returns `Ok(true)` if `FCD` (depletion) occurred.
    fn save_upper_context_for_call(
        &mut self,
        bus: &mut dyn Bus,
        data_ctx: &AccessCtx,
    ) -> Result<Result<bool, (u8, &'static str)>, BusError> {
        let fcx_link = self.fcx & PCXI_LINK_MASK;
        if fcx_link == 0 {
            return Ok(Err((TIN_FCU, "FCU: free context list underflow (FCX=0)")));
        }

        let mut next_psw = self.psw;
        // Saved PSW in CSA has CDE=1 and pre-increment CDC.
        let saved_psw = next_psw | PSW_CDE;
        if (next_psw & PSW_CDE) != 0 && cdc_increment(&mut next_psw) {
            return Ok(Err((TIN_CDO, "CDO: call depth overflow")));
        }
        next_psw |= PSW_CDE;

        let ea = csa_ea(fcx_link);
        let new_fcx = bus.read_u32(data_ctx, ea)? & PCXI_LINK_MASK;

        let frame = [
            self.pcxi, saved_psw, self.a[10], self.a[11], self.d[8], self.d[9], self.d[10],
            self.d[11], self.a[12], self.a[13], self.a[14], self.a[15], self.d[12], self.d[13],
            self.d[14], self.d[15],
        ];
        for (i, word) in frame.iter().enumerate() {
            bus.write_u32(data_ctx, ea.wrapping_add((i as u32) * 4), *word)?;
        }

        self.pcxi = self.pack_new_pcxi(true, fcx_link);
        self.fcx = new_fcx;
        self.psw = next_psw;

        let depleted = fcx_link == (self.lcx & PCXI_LINK_MASK);
        Ok(Ok(depleted))
    }

    /// Restores Upper Context (16 words) from `PCXI` for `RET`, enforcing `CDU`, `CSU`, `CTYP`.
    fn restore_upper_context_for_ret(
        &mut self,
        bus: &mut dyn Bus,
        data_ctx: &AccessCtx,
    ) -> Result<Result<(), (u8, &'static str)>, BusError> {
        let mut checked_psw = self.psw;
        if (checked_psw & PSW_CDE) != 0 && cdc_decrement(&mut checked_psw) {
            return Ok(Err((TIN_CDU, "CDU: call depth underflow")));
        }

        let pcxi_link = self.pcxi & PCXI_LINK_MASK;
        if pcxi_link == 0 {
            return Ok(Err((TIN_CSU, "CSU: call stack underflow (PCXI=0)")));
        }
        if (self.pcxi & PCXI_UL_BIT) == 0 {
            return Ok(Err((
                TIN_CTYP,
                "CTYP: expected upper context (UL=1) on RET",
            )));
        }

        // TC3xx User's Manual: when COMPAT.RM == 0, RET preserves current PSW.RM[25:24].
        let preserve_rm = (self.compat & COMPAT_RM_BIT) == 0;
        self.load_upper_context_frame(bus, data_ctx, pcxi_link, preserve_rm)?;
        Ok(Ok(()))
    }

    /// Restores Upper Context (16 words) from `PCXI` for `RFE`, enforcing `CSU`, `CTYP`, `NEST`.
    /// `RFE` is unaffected by `COMPAT.RM` and always restores `PSW.RM[25:24]` from the CSA.
    fn restore_upper_context_for_rfe(
        &mut self,
        bus: &mut dyn Bus,
        data_ctx: &AccessCtx,
    ) -> Result<Result<(), (u8, &'static str)>, BusError> {
        let pcxi_link = self.pcxi & PCXI_LINK_MASK;
        if pcxi_link == 0 {
            return Ok(Err((TIN_CSU, "CSU: call stack underflow (PCXI=0)")));
        }
        if (self.pcxi & PCXI_UL_BIT) == 0 {
            return Ok(Err((
                TIN_CTYP,
                "CTYP: expected upper context (UL=1) on RFE",
            )));
        }
        if (self.psw & PSW_CDE) != 0 && !cdc_is_zero(self.psw) {
            return Ok(Err((TIN_NEST, "NEST: non-zero call depth counter on RFE")));
        }

        let saved_ie = (self.pcxi & PCXI_PIE_BIT) != 0;
        let saved_pcpn = (self.pcxi >> PCXI_PCPN_SHIFT) & ICR_CCPN_MASK;
        self.load_upper_context_frame(bus, data_ctx, pcxi_link, false)?;
        self.icr =
            (self.icr & !(ICR_IE_BIT | ICR_CCPN_MASK)) | ((saved_ie as u32) << 15) | saved_pcpn;
        Ok(Ok(()))
    }

    fn load_upper_context_frame(
        &mut self,
        bus: &mut dyn Bus,
        data_ctx: &AccessCtx,
        pcxi_link: u32,
        preserve_rm: bool,
    ) -> Result<(), BusError> {
        let ea = csa_ea(pcxi_link);
        let mut frame = [0u32; 16];
        for (i, slot) in frame.iter_mut().enumerate() {
            *slot = bus.read_u32(data_ctx, ea.wrapping_add((i as u32) * 4))?;
        }

        // Link freed CSA back to head of free list
        bus.write_u32(data_ctx, ea, self.fcx & PCXI_LINK_MASK)?;
        self.fcx = pcxi_link;

        self.pcxi = frame[0];
        self.psw = if preserve_rm {
            (frame[1] & !PSW_RM_MASK) | (self.psw & PSW_RM_MASK)
        } else {
            frame[1]
        };
        self.a[10] = frame[2];
        self.a[11] = frame[3];
        self.d[8] = frame[4];
        self.d[9] = frame[5];
        self.d[10] = frame[6];
        self.d[11] = frame[7];
        self.a[12] = frame[8];
        self.a[13] = frame[9];
        self.a[14] = frame[10];
        self.a[15] = frame[11];
        self.d[12] = frame[12];
        self.d[13] = frame[13];
        self.d[14] = frame[14];
        self.d[15] = frame[15];
        Ok(())
    }

    /// Saves Lower Context (16 words) into the CSA pointed to by `FCX`.
    fn save_lower_context(
        &mut self,
        bus: &mut dyn Bus,
        data_ctx: &AccessCtx,
    ) -> Result<Result<bool, (u8, &'static str)>, BusError> {
        let fcx_link = self.fcx & PCXI_LINK_MASK;
        if fcx_link == 0 {
            return Ok(Err((TIN_FCU, "FCU: free context list underflow (FCX=0)")));
        }

        let ea = csa_ea(fcx_link);
        let new_fcx = bus.read_u32(data_ctx, ea)? & PCXI_LINK_MASK;

        let frame = [
            self.pcxi, self.a[11], self.a[2], self.a[3], self.d[0], self.d[1], self.d[2],
            self.d[3], self.a[4], self.a[5], self.a[6], self.a[7], self.d[4], self.d[5], self.d[6],
            self.d[7],
        ];
        for (i, word) in frame.iter().enumerate() {
            bus.write_u32(data_ctx, ea.wrapping_add((i as u32) * 4), *word)?;
        }

        self.pcxi = self.pack_new_pcxi(false, fcx_link);
        self.fcx = new_fcx;

        let depleted = fcx_link == (self.lcx & PCXI_LINK_MASK);
        Ok(Ok(depleted))
    }

    /// Restores Lower Context (16 words) from `PCXI` and returns the freed CSA to `FCX`.
    fn restore_lower_context(
        &mut self,
        bus: &mut dyn Bus,
        data_ctx: &AccessCtx,
    ) -> Result<Result<(), (u8, &'static str)>, BusError> {
        let pcxi_link = self.pcxi & PCXI_LINK_MASK;
        if pcxi_link == 0 {
            return Ok(Err((TIN_CSU, "CSU: call stack underflow (PCXI=0)")));
        }
        if (self.pcxi & PCXI_UL_BIT) != 0 {
            return Ok(Err((
                TIN_CTYP,
                "CTYP: expected lower context (UL=0) on RSLCX",
            )));
        }

        let ea = csa_ea(pcxi_link);
        let mut frame = [0u32; 16];
        for (i, slot) in frame.iter_mut().enumerate() {
            *slot = bus.read_u32(data_ctx, ea.wrapping_add((i as u32) * 4))?;
        }

        bus.write_u32(data_ctx, ea, self.fcx & PCXI_LINK_MASK)?;
        self.fcx = pcxi_link;

        self.pcxi = frame[0];
        self.a[11] = frame[1];
        self.a[2] = frame[2];
        self.a[3] = frame[3];
        self.d[0] = frame[4];
        self.d[1] = frame[5];
        self.d[2] = frame[6];
        self.d[3] = frame[7];
        self.a[4] = frame[8];
        self.a[5] = frame[9];
        self.a[6] = frame[10];
        self.a[7] = frame[11];
        self.d[4] = frame[12];
        self.d[5] = frame[13];
        self.d[6] = frame[14];
        self.d[7] = frame[15];

        Ok(Ok(()))
    }

    fn exec_bisr(
        &mut self,
        bus: &mut dyn Bus,
        data_ctx: &AccessCtx,
        orig_pc: u32,
        next_pc: u32,
        imm: u16,
        insn: Insn,
    ) -> StepResult {
        if ((self.psw & PSW_IO_MASK) >> PSW_IO_SHIFT) != 2 {
            return StepResult {
                cycles: 1,
                outcome: StepOutcome::Exception {
                    pc: orig_pc,
                    raw: insn.raw,
                    len: insn.len,
                    committed: false,
                    class: TRAP_CLASS_PROT,
                    tin: TIN_PRIV,
                    detail: "PRIV: BISR requires Supervisor mode".to_string(),
                },
            };
        }
        match self.save_lower_context(bus, data_ctx) {
            Err(error) => StepResult {
                cycles: 1,
                outcome: StepOutcome::BusFault { pc: orig_pc, error },
            },
            Ok(Err((tin, msg))) => StepResult {
                cycles: 1,
                outcome: StepOutcome::Exception {
                    pc: orig_pc,
                    raw: insn.raw,
                    len: insn.len,
                    committed: false,
                    class: TRAP_CLASS_CONTEXT,
                    tin,
                    detail: msg.to_string(),
                },
            },
            Ok(Ok(depleted)) => {
                self.icr = (self.icr & !ICR_CCPN_MASK) | ICR_IE_BIT | u32::from(imm & 0xFF);
                self.pc = next_pc;
                if depleted {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::Exception {
                            pc: orig_pc,
                            raw: insn.raw,
                            len: insn.len,
                            committed: true,
                            class: TRAP_CLASS_CONTEXT,
                            tin: TIN_FCD,
                            detail: "FCD: free context list depleted on BISR".to_string(),
                        },
                    };
                }
                StepResult::committed(1, orig_pc, insn.raw, insn.len)
            }
        }
    }

    fn exec_call(
        &mut self,
        bus: &mut dyn Bus,
        data_ctx: &AccessCtx,
        orig_pc: u32,
        next_pc: u32,
        target: u32,
        insn: Insn,
    ) -> StepResult {
        match self.save_upper_context_for_call(bus, data_ctx) {
            Err(error) => StepResult {
                cycles: 1,
                outcome: StepOutcome::BusFault { pc: orig_pc, error },
            },
            Ok(Err((tin, msg))) => StepResult {
                cycles: 1,
                outcome: StepOutcome::Exception {
                    pc: orig_pc,
                    raw: insn.raw,
                    len: insn.len,
                    committed: false,
                    class: TRAP_CLASS_CONTEXT,
                    tin,
                    detail: msg.to_string(),
                },
            },
            Ok(Ok(depleted)) => {
                self.a[11] = next_pc;
                self.pc = target & !1;
                if depleted {
                    StepResult {
                        cycles: 2,
                        outcome: StepOutcome::Exception {
                            pc: orig_pc,
                            raw: insn.raw,
                            len: insn.len,
                            committed: true,
                            class: TRAP_CLASS_CONTEXT,
                            tin: TIN_FCD,
                            detail: "FCD: free context list depleted (consumed LCX)".to_string(),
                        },
                    }
                } else {
                    StepResult::committed(2, orig_pc, insn.raw, insn.len)
                }
            }
        }
    }
}

#[inline]
fn check_align(addr: u32, align_mask: u32, orig_pc: u32, insn: Insn) -> Option<StepResult> {
    if (addr & align_mask) != 0 {
        let required = align_mask + 1;
        Some(StepResult {
            cycles: 1,
            outcome: StepOutcome::Exception {
                pc: orig_pc,
                raw: insn.raw,
                len: insn.len,
                committed: false,
                class: TRAP_CLASS_INSN_ERR,
                tin: TIN_ALN,
                detail: format!("ALN: misaligned {required}-byte access at 0x{addr:08X} ({insn})"),
            },
        })
    } else {
        None
    }
}

#[inline]
fn logical_shift(val: u32, count: i32) -> u32 {
    let shift = (count << 26) >> 26; // signed 6-bit shift count [-32, 31]
    if shift >= 0 {
        if shift >= 32 { 0 } else { val << shift }
    } else {
        let r = -shift;
        if r >= 32 { 0 } else { val >> r }
    }
}

#[inline]
fn arithmetic_shift(val: u32, count: i32) -> u32 {
    let shift = (count << 26) >> 26;
    if shift >= 0 {
        if shift >= 32 { 0 } else { val << shift }
    } else {
        let r = -shift;
        if r >= 32 {
            ((val as i32) >> 31) as u32
        } else {
            ((val as i32) >> r) as u32
        }
    }
}

#[inline]
fn extract_unsigned(val: u32, pos: u32, width: u32) -> u32 {
    if width == 0 || pos >= 32 {
        return 0;
    }
    let eff_width = width.min(32 - pos);
    let mask = if eff_width == 32 {
        u32::MAX
    } else {
        (1u32 << eff_width) - 1
    };
    (val >> pos) & mask
}

#[inline]
fn extract_signed(val: u32, pos: u32, width: u32) -> u32 {
    if width == 0 || pos >= 32 {
        return 0;
    }
    let eff_width = width.min(32 - pos);
    let raw = extract_unsigned(val, pos, eff_width);
    let shift = 32 - eff_width;
    (((raw << shift) as i32) >> shift) as u32
}

impl CpuCore for TriCoreCpu {
    fn master_id(&self) -> MasterId {
        self.master_id
    }

    fn pc(&self) -> u32 {
        self.pc
    }

    fn set_pc(&mut self, pc: u32) {
        self.pc = pc;
    }

    fn step(&mut self, bus: &mut dyn Bus, now_ns: u64) -> StepResult {
        self.last_rfe = None;
        let orig_pc = self.pc;
        let insn = match self.fetch_insn(bus, now_ns) {
            Ok(i) => i,
            Err(error) => {
                return StepResult {
                    cycles: 1,
                    outcome: StepOutcome::BusFault { pc: orig_pc, error },
                };
            }
        };

        let next_pc = orig_pc.wrapping_add(u32::from(insn.len));
        let data_ctx = AccessCtx::new(self.master_id, AccessKind::Data, now_ns);

        match insn.op {
            Op::Nop16 | Op::Nop32 | Op::Dsync | Op::Isync => {
                self.pc = next_pc;
            }
            Op::Enable => {
                self.icr |= ICR_IE_BIT;
                self.pc = next_pc;
            }
            Op::Disable => {
                self.icr &= !ICR_IE_BIT;
                self.pc = next_pc;
            }
            Op::DisableSave { a } => {
                self.d[usize::from(a)] = u32::from((self.icr & ICR_IE_BIT) != 0);
                self.icr &= !ICR_IE_BIT;
                self.pc = next_pc;
            }
            Op::Restore { a } => {
                if (self.d[usize::from(a)] & 1) != 0 {
                    self.icr |= ICR_IE_BIT;
                } else {
                    self.icr &= !ICR_IE_BIT;
                }
                self.pc = next_pc;
            }
            Op::Bisr16 { const8 } => {
                return self.exec_bisr(bus, &data_ctx, orig_pc, next_pc, u16::from(const8), insn);
            }
            Op::Bisr32 { const9 } => {
                return self.exec_bisr(bus, &data_ctx, orig_pc, next_pc, const9, insn);
            }
            Op::Wait => {
                self.pc = next_pc;
                return StepResult {
                    cycles: 1,
                    outcome: StepOutcome::Wait { pc: orig_pc },
                };
            }
            Op::Debug => {
                return StepResult {
                    cycles: 1,
                    outcome: StepOutcome::Breakpoint { pc: orig_pc },
                };
            }
            Op::Mfcr { c, offset } => {
                let Some(val) = self.read_csfr(offset) else {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::Unimplemented {
                            pc: orig_pc,
                            raw: insn.raw,
                            len: insn.len,
                            detail: format!("unimplemented CSFR read 0x{offset:04X}"),
                        },
                    };
                };
                self.d[usize::from(c)] = val;
                self.pc = next_pc;
            }
            Op::Mtcr { offset, a } => {
                let val = self.d[usize::from(a)];
                if !self.write_csfr(offset, val) {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::Unimplemented {
                            pc: orig_pc,
                            raw: insn.raw,
                            len: insn.len,
                            detail: format!("unimplemented CSFR write 0x{offset:04X}"),
                        },
                    };
                }
                self.pc = next_pc;
            }

            // Context / Calls / Returns
            Op::Call { disp24 } => {
                let target = orig_pc.wrapping_add((disp24 * 2) as u32);
                return self.exec_call(bus, &data_ctx, orig_pc, next_pc, target, insn);
            }
            Op::Calla { disp24 } => {
                return self.exec_call(bus, &data_ctx, orig_pc, next_pc, disp24, insn);
            }
            Op::Calli { a } => {
                let target = self.a[usize::from(a)];
                return self.exec_call(bus, &data_ctx, orig_pc, next_pc, target, insn);
            }
            Op::Fcall { disp24 } => {
                let new_sp = self.a[10].wrapping_sub(4);
                if let Some(fault) = check_align(new_sp, 3, orig_pc, insn) {
                    return fault;
                }
                if let Err(error) = bus.write_u32(&data_ctx, new_sp, self.a[11]) {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::BusFault { pc: orig_pc, error },
                    };
                }
                self.a[10] = new_sp;
                self.a[11] = next_pc;
                self.pc = orig_pc.wrapping_add((disp24 * 2) as u32) & !1;
            }
            Op::Ret16 | Op::Ret32 => {
                let target = self.a[11] & !1;
                match self.restore_upper_context_for_ret(bus, &data_ctx) {
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                    Ok(Err((tin, msg))) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::Exception {
                                pc: orig_pc,
                                raw: insn.raw,
                                len: insn.len,
                                committed: false,
                                class: TRAP_CLASS_CONTEXT,
                                tin,
                                detail: msg.to_string(),
                            },
                        };
                    }
                    Ok(Ok(())) => {
                        self.pc = target;
                    }
                }
            }
            Op::Fret16 | Op::Fret32 => {
                if let Some(fault) = check_align(self.a[10], 3, orig_pc, insn) {
                    return fault;
                }
                let target = self.a[11] & !1;
                let saved_ra = match bus.read_u32(&data_ctx, self.a[10]) {
                    Ok(v) => v,
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                };
                self.a[11] = saved_ra;
                self.a[10] = self.a[10].wrapping_add(4);
                self.pc = target;
            }
            Op::Rfe16 | Op::Rfe32 => {
                let target = self.a[11] & !1;
                let prev_ccpn = (self.icr & ICR_CCPN_MASK) as u8;
                match self.restore_upper_context_for_rfe(bus, &data_ctx) {
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                    Ok(Err((tin, msg))) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::Exception {
                                pc: orig_pc,
                                raw: insn.raw,
                                len: insn.len,
                                committed: false,
                                class: TRAP_CLASS_CONTEXT,
                                tin,
                                detail: msg.to_string(),
                            },
                        };
                    }
                    Ok(Ok(())) => {
                        self.pc = target;
                        self.last_rfe = Some(IrqReturnEvent {
                            now_ns,
                            from_pc: orig_pc,
                            return_pc: target,
                            prev_ccpn,
                            new_ccpn: (self.icr & ICR_CCPN_MASK) as u8,
                        });
                    }
                }
            }
            Op::Svlcx => match self.save_lower_context(bus, &data_ctx) {
                Err(error) => {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::BusFault { pc: orig_pc, error },
                    };
                }
                Ok(Err((tin, msg))) => {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::Exception {
                            pc: orig_pc,
                            raw: insn.raw,
                            len: insn.len,
                            committed: false,
                            class: TRAP_CLASS_CONTEXT,
                            tin,
                            detail: msg.to_string(),
                        },
                    };
                }
                Ok(Ok(depleted)) => {
                    self.pc = next_pc;
                    if depleted {
                        return StepResult {
                            cycles: 2,
                            outcome: StepOutcome::Exception {
                                pc: orig_pc,
                                raw: insn.raw,
                                len: insn.len,
                                committed: true,
                                class: TRAP_CLASS_CONTEXT,
                                tin: TIN_FCD,
                                detail: "FCD: free context list depleted on SVLCX".to_string(),
                            },
                        };
                    }
                }
            },
            Op::Rslcx => match self.restore_lower_context(bus, &data_ctx) {
                Err(error) => {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::BusFault { pc: orig_pc, error },
                    };
                }
                Ok(Err((tin, msg))) => {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::Exception {
                            pc: orig_pc,
                            raw: insn.raw,
                            len: insn.len,
                            committed: false,
                            class: TRAP_CLASS_CONTEXT,
                            tin,
                            detail: msg.to_string(),
                        },
                    };
                }
                Ok(Ok(())) => {
                    self.pc = next_pc;
                }
            },

            // Jumps & Branches
            Op::J16 { disp8 } => {
                self.pc = orig_pc.wrapping_add((i32::from(disp8) * 2) as u32);
            }
            Op::J32 { disp24 } => {
                self.pc = orig_pc.wrapping_add((disp24 * 2) as u32);
            }
            Op::Ja { disp24 } => {
                self.pc = disp24;
            }
            Op::Jl { disp24 } => {
                self.a[11] = next_pc;
                self.pc = orig_pc.wrapping_add((disp24 * 2) as u32);
            }
            Op::Ji16 { a } | Op::Ji32 { a } => {
                self.pc = self.a[usize::from(a)] & !1;
            }
            Op::Jli { a } => {
                let target = self.a[usize::from(a)] & !1;
                self.a[11] = next_pc;
                self.pc = target;
            }
            Op::Jeq { s1, s2, disp15 } => {
                if self.d[usize::from(s1)] == self.d[usize::from(s2)] {
                    self.pc = orig_pc.wrapping_add((disp15 * 2) as u32);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::JeqImm { s1, const4, disp15 } => {
                if self.d[usize::from(s1)] == const4 as u32 {
                    self.pc = orig_pc.wrapping_add((disp15 * 2) as u32);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::Jne { s1, s2, disp15 } => {
                if self.d[usize::from(s1)] != self.d[usize::from(s2)] {
                    self.pc = orig_pc.wrapping_add((disp15 * 2) as u32);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::JneImm { s1, const4, disp15 } => {
                if self.d[usize::from(s1)] != const4 as u32 {
                    self.pc = orig_pc.wrapping_add((disp15 * 2) as u32);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::Jlt { s1, s2, disp15 } => {
                if (self.d[usize::from(s1)] as i32) < (self.d[usize::from(s2)] as i32) {
                    self.pc = orig_pc.wrapping_add((disp15 * 2) as u32);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::JltImm { s1, const4, disp15 } => {
                if (self.d[usize::from(s1)] as i32) < const4 {
                    self.pc = orig_pc.wrapping_add((disp15 * 2) as u32);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::JltU { s1, s2, disp15 } => {
                if self.d[usize::from(s1)] < self.d[usize::from(s2)] {
                    self.pc = orig_pc.wrapping_add((disp15 * 2) as u32);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::JltUImm { s1, const4, disp15 } => {
                if self.d[usize::from(s1)] < const4 {
                    self.pc = orig_pc.wrapping_add((disp15 * 2) as u32);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::Jge { s1, s2, disp15 } => {
                if (self.d[usize::from(s1)] as i32) >= (self.d[usize::from(s2)] as i32) {
                    self.pc = orig_pc.wrapping_add((disp15 * 2) as u32);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::JgeImm { s1, const4, disp15 } => {
                if (self.d[usize::from(s1)] as i32) >= const4 {
                    self.pc = orig_pc.wrapping_add((disp15 * 2) as u32);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::JgeU { s1, s2, disp15 } => {
                if self.d[usize::from(s1)] >= self.d[usize::from(s2)] {
                    self.pc = orig_pc.wrapping_add((disp15 * 2) as u32);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::JgeUImm { s1, const4, disp15 } => {
                if self.d[usize::from(s1)] >= const4 {
                    self.pc = orig_pc.wrapping_add((disp15 * 2) as u32);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::JeqA { a, b, disp15 } => {
                if self.a[usize::from(a)] == self.a[usize::from(b)] {
                    self.pc = orig_pc.wrapping_add((disp15 * 2) as u32);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::JneA { a, b, disp15 } => {
                if self.a[usize::from(a)] != self.a[usize::from(b)] {
                    self.pc = orig_pc.wrapping_add((disp15 * 2) as u32);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::JzA { a, disp15 } => {
                if self.a[usize::from(a)] == 0 {
                    self.pc = orig_pc.wrapping_add((disp15 * 2) as u32);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::JnzA { a, disp15 } => {
                if self.a[usize::from(a)] != 0 {
                    self.pc = orig_pc.wrapping_add((disp15 * 2) as u32);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::Jz16 { b, disp4 } => {
                if self.d[usize::from(b)] == 0 {
                    self.pc = orig_pc.wrapping_add(u32::from(disp4) * 2);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::Jnz16 { b, disp4 } => {
                if self.d[usize::from(b)] != 0 {
                    self.pc = orig_pc.wrapping_add(u32::from(disp4) * 2);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::Jz16D15 { disp8 } => {
                if self.d[15] == 0 {
                    self.pc = orig_pc.wrapping_add((i32::from(disp8) * 2) as u32);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::Jnz16D15 { disp8 } => {
                if self.d[15] != 0 {
                    self.pc = orig_pc.wrapping_add((i32::from(disp8) * 2) as u32);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::JzT { s1, pos, disp15 } => {
                if ((self.d[usize::from(s1)] >> pos) & 1) == 0 {
                    self.pc = orig_pc.wrapping_add((disp15 * 2) as u32);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::JnzT { s1, pos, disp15 } => {
                if ((self.d[usize::from(s1)] >> pos) & 1) != 0 {
                    self.pc = orig_pc.wrapping_add((disp15 * 2) as u32);
                } else {
                    self.pc = next_pc;
                }
            }
            Op::Loop { b, disp15 } => {
                let idx = usize::from(b);
                let prev = self.a[idx];
                self.a[idx] = prev.wrapping_sub(1);
                if prev != 0 {
                    self.pc = orig_pc.wrapping_add((disp15 * 2) as u32);
                } else {
                    self.pc = next_pc;
                }
            }

            // Address & Data Moves
            Op::MovhA { c, const16 } => {
                self.a[usize::from(c)] = u32::from(const16) << 16;
                self.pc = next_pc;
            }
            Op::Lea { a, b, off16 } => {
                self.a[usize::from(a)] =
                    self.a[usize::from(b)].wrapping_add(i32::from(off16) as u32);
                self.pc = next_pc;
            }
            Op::MovAA16 { c, b } | Op::MovAA32 { c, b } => {
                self.a[usize::from(c)] = self.a[usize::from(b)];
                self.pc = next_pc;
            }
            Op::MovA16 { c, b } => {
                self.a[usize::from(c)] = self.d[usize::from(b)];
                self.pc = next_pc;
            }
            Op::MovA16Imm { c, const4 } => {
                self.a[usize::from(c)] = u32::from(const4);
                self.pc = next_pc;
            }
            Op::MovD16 { c, b } => {
                self.d[usize::from(c)] = self.a[usize::from(b)];
                self.pc = next_pc;
            }
            Op::AddA16 { c, b } => {
                let idx = usize::from(c);
                self.a[idx] = self.a[idx].wrapping_add(self.a[usize::from(b)]);
                self.pc = next_pc;
            }
            Op::AddA16Imm { c, const4 } => {
                let idx = usize::from(c);
                self.a[idx] = self.a[idx].wrapping_add(const4 as u32);
                self.pc = next_pc;
            }
            Op::AddA32 { c, a, b } => {
                self.a[usize::from(c)] =
                    self.a[usize::from(a)].wrapping_add(self.a[usize::from(b)]);
                self.pc = next_pc;
            }
            Op::SubA32 { c, a, b } => {
                self.a[usize::from(c)] =
                    self.a[usize::from(a)].wrapping_sub(self.a[usize::from(b)]);
                self.pc = next_pc;
            }
            Op::AddscA { c, b, a, n } => {
                let scaled = self.d[usize::from(a)].wrapping_shl(u32::from(n));
                self.a[usize::from(c)] = self.a[usize::from(b)].wrapping_add(scaled);
                self.pc = next_pc;
            }
            Op::Mov16Imm { c, const4 } => {
                self.d[usize::from(c)] = const4 as u32;
                self.pc = next_pc;
            }
            Op::Mov16Reg { c, b } => {
                self.d[usize::from(c)] = self.d[usize::from(b)];
                self.pc = next_pc;
            }
            Op::Mov32Imm { c, const16 } => {
                self.d[usize::from(c)] = const16 as u32;
                self.pc = next_pc;
            }
            Op::MovU { c, const16 } => {
                self.d[usize::from(c)] = u32::from(const16);
                self.pc = next_pc;
            }
            Op::MovH { c, const16 } => {
                self.d[usize::from(c)] = u32::from(const16) << 16;
                self.pc = next_pc;
            }

            // ALU / Logic / Shift / Bitfield
            Op::Add16 { c, b } => {
                let lhs = self.d[usize::from(c)] as i32;
                let rhs = self.d[usize::from(b)] as i32;
                let (res, ovf) = lhs.overflowing_add(rhs);
                self.d[usize::from(c)] = res as u32;
                self.update_arith_flags(res as u32, ovf);
                self.pc = next_pc;
            }
            Op::Add16Imm { c, const4 } => {
                let lhs = self.d[usize::from(c)] as i32;
                let (res, ovf) = lhs.overflowing_add(const4);
                self.d[usize::from(c)] = res as u32;
                self.update_arith_flags(res as u32, ovf);
                self.pc = next_pc;
            }
            Op::Add32 { c, a, b } => {
                let lhs = self.d[usize::from(a)] as i32;
                let rhs = self.d[usize::from(b)] as i32;
                let (res, ovf) = lhs.overflowing_add(rhs);
                self.d[usize::from(c)] = res as u32;
                self.update_arith_flags(res as u32, ovf);
                self.pc = next_pc;
            }
            Op::Addi { c, a, const16 } => {
                let lhs = self.d[usize::from(a)] as i32;
                let (res, ovf) = lhs.overflowing_add(const16);
                self.d[usize::from(c)] = res as u32;
                self.update_arith_flags(res as u32, ovf);
                self.pc = next_pc;
            }
            Op::Sub16 { c, b } => {
                let lhs = self.d[usize::from(c)] as i32;
                let rhs = self.d[usize::from(b)] as i32;
                let (res, ovf) = lhs.overflowing_sub(rhs);
                self.d[usize::from(c)] = res as u32;
                self.update_arith_flags(res as u32, ovf);
                self.pc = next_pc;
            }
            Op::Sub32 { c, a, b } => {
                let lhs = self.d[usize::from(a)] as i32;
                let rhs = self.d[usize::from(b)] as i32;
                let (res, ovf) = lhs.overflowing_sub(rhs);
                self.d[usize::from(c)] = res as u32;
                self.update_arith_flags(res as u32, ovf);
                self.pc = next_pc;
            }
            Op::RsubImm { c, a, const9 } => {
                let rhs = self.d[usize::from(a)] as i32;
                let (res, ovf) = const9.overflowing_sub(rhs);
                self.d[usize::from(c)] = res as u32;
                self.update_arith_flags(res as u32, ovf);
                self.pc = next_pc;
            }
            Op::And16 { c, b } => {
                self.d[usize::from(c)] &= self.d[usize::from(b)];
                self.pc = next_pc;
            }
            Op::And32 { c, a, b } => {
                self.d[usize::from(c)] = self.d[usize::from(a)] & self.d[usize::from(b)];
                self.pc = next_pc;
            }
            Op::AndImm { c, a, const9 } => {
                self.d[usize::from(c)] = self.d[usize::from(a)] & const9;
                self.pc = next_pc;
            }
            Op::Or16 { c, b } => {
                self.d[usize::from(c)] |= self.d[usize::from(b)];
                self.pc = next_pc;
            }
            Op::Or32 { c, a, b } => {
                self.d[usize::from(c)] = self.d[usize::from(a)] | self.d[usize::from(b)];
                self.pc = next_pc;
            }
            Op::OrImm { c, a, const9 } => {
                self.d[usize::from(c)] = self.d[usize::from(a)] | const9;
                self.pc = next_pc;
            }
            Op::Xor16 { c, b } => {
                self.d[usize::from(c)] ^= self.d[usize::from(b)];
                self.pc = next_pc;
            }
            Op::Xor32 { c, a, b } => {
                self.d[usize::from(c)] = self.d[usize::from(a)] ^ self.d[usize::from(b)];
                self.pc = next_pc;
            }
            Op::XorImm { c, a, const9 } => {
                self.d[usize::from(c)] = self.d[usize::from(a)] ^ const9;
                self.pc = next_pc;
            }
            Op::Sh16 { c, const4 } => {
                let idx = usize::from(c);
                self.d[idx] = logical_shift(self.d[idx], const4);
                self.pc = next_pc;
            }
            Op::Sh32 { c, a, b } => {
                self.d[usize::from(c)] =
                    logical_shift(self.d[usize::from(a)], self.d[usize::from(b)] as i32);
                self.pc = next_pc;
            }
            Op::ShImm { c, a, const9 } => {
                self.d[usize::from(c)] = logical_shift(self.d[usize::from(a)], const9);
                self.pc = next_pc;
            }
            Op::ShaImm { c, a, const9 } => {
                self.d[usize::from(c)] = arithmetic_shift(self.d[usize::from(a)], const9);
                self.pc = next_pc;
            }
            Op::Clz { c, a } => {
                self.d[usize::from(c)] = self.d[usize::from(a)].leading_zeros();
                self.pc = next_pc;
            }
            Op::ExtrUImm { c, a, pos, width } => {
                self.d[usize::from(c)] =
                    extract_unsigned(self.d[usize::from(a)], u32::from(pos), u32::from(width));
                self.pc = next_pc;
            }
            Op::ExtrImm { c, a, pos, width } => {
                self.d[usize::from(c)] =
                    extract_signed(self.d[usize::from(a)], u32::from(pos), u32::from(width));
                self.pc = next_pc;
            }
            Op::InsertRegPos {
                c,
                a,
                b,
                d_pos,
                width,
            } => {
                let pos = self.d[usize::from(d_pos)] & 0x1F;
                let dst = self.d[usize::from(a)];
                let src = self.d[usize::from(b)];
                let mask = (((1u64 << width) - 1) << pos) as u32;
                let shifted = (u64::from(src) << pos) as u32;
                self.d[usize::from(c)] = (dst & !mask) | (shifted & mask);
                self.pc = next_pc;
            }
            Op::ImaskRegPos { c, b, d_pos, width } => {
                let pos = self.d[usize::from(d_pos)] & 0x1F;
                let idx = usize::from(c & !1);
                self.d[idx] = self.d[usize::from(b)].wrapping_shl(pos);
                self.d[idx + 1] = (((1u64 << width) - 1) as u32).wrapping_shl(pos);
                self.pc = next_pc;
            }
            Op::ExtrReg { c, a, d_pos, width } => {
                let pos = self.d[usize::from(d_pos)] & 0x1F;
                self.d[usize::from(c)] =
                    extract_signed(self.d[usize::from(a)], pos, u32::from(width));
                self.pc = next_pc;
            }
            Op::ExtrUReg { c, a, d_pos, width } => {
                let pos = self.d[usize::from(d_pos)] & 0x1F;
                self.d[usize::from(c)] =
                    extract_unsigned(self.d[usize::from(a)], pos, u32::from(width));
                self.pc = next_pc;
            }
            Op::Mul32 { c, a, b } => {
                let lhs = self.d[usize::from(a)] as i32;
                let rhs = self.d[usize::from(b)] as i32;
                let (res, ovf) = lhs.overflowing_mul(rhs);
                self.d[usize::from(c)] = res as u32;
                self.update_arith_flags(res as u32, ovf);
                self.pc = next_pc;
            }
            Op::Mul64 { c, a, b } => {
                let idx = usize::from(c & !1);
                let res = i64::from(self.d[usize::from(a)] as i32)
                    * i64::from(self.d[usize::from(b)] as i32);
                self.d[idx] = res as u32;
                self.d[idx + 1] = (res >> 32) as u32;
                self.pc = next_pc;
            }
            Op::MulU64 { c, a, b } => {
                let idx = usize::from(c & !1);
                let res = u64::from(self.d[usize::from(a)]) * u64::from(self.d[usize::from(b)]);
                self.d[idx] = res as u32;
                self.d[idx + 1] = (res >> 32) as u32;
                self.pc = next_pc;
            }
            Op::Eq { c, a, b } => {
                self.d[usize::from(c)] =
                    u32::from(self.d[usize::from(a)] == self.d[usize::from(b)]);
                self.pc = next_pc;
            }
            Op::EqImm { c, a, const9 } => {
                self.d[usize::from(c)] = u32::from(self.d[usize::from(a)] == const9 as u32);
                self.pc = next_pc;
            }
            Op::Ne { c, a, b } => {
                self.d[usize::from(c)] =
                    u32::from(self.d[usize::from(a)] != self.d[usize::from(b)]);
                self.pc = next_pc;
            }
            Op::Lt { c, a, b } => {
                self.d[usize::from(c)] =
                    u32::from((self.d[usize::from(a)] as i32) < (self.d[usize::from(b)] as i32));
                self.pc = next_pc;
            }
            Op::LtU { c, a, b } => {
                self.d[usize::from(c)] = u32::from(self.d[usize::from(a)] < self.d[usize::from(b)]);
                self.pc = next_pc;
            }

            // Loads & Stores (TriCore 1.6.2 alignment: LD.A/ST.A require 4-byte;
            // LD.W/ST.W/LD.HU/ST.H require 2-byte; LD.BU/ST.B require 1-byte)
            Op::LdW16 { c, b } => {
                let addr = self.a[usize::from(b)];
                if let Some(fault) = check_align(addr, 1, orig_pc, insn) {
                    return fault;
                }
                match bus.read_u32(&data_ctx, addr) {
                    Ok(v) => {
                        self.d[usize::from(c)] = v;
                        self.pc = next_pc;
                    }
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                }
            }
            Op::LdW16Off { c, b, off4 } => {
                let addr = self.a[usize::from(b)].wrapping_add(u32::from(off4) * 4);
                if let Some(fault) = check_align(addr, 1, orig_pc, insn) {
                    return fault;
                }
                match bus.read_u32(&data_ctx, addr) {
                    Ok(v) => {
                        self.d[usize::from(c)] = v;
                        self.pc = next_pc;
                    }
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                }
            }
            Op::LdA16 { c, b } => {
                let addr = self.a[usize::from(b)];
                if let Some(fault) = check_align(addr, 3, orig_pc, insn) {
                    return fault;
                }
                match bus.read_u32(&data_ctx, addr) {
                    Ok(v) => {
                        self.a[usize::from(c)] = v;
                        self.pc = next_pc;
                    }
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                }
            }
            Op::LdA16Off { c, b, off4 } => {
                let addr = self.a[usize::from(b)].wrapping_add(u32::from(off4) * 4);
                if let Some(fault) = check_align(addr, 3, orig_pc, insn) {
                    return fault;
                }
                match bus.read_u32(&data_ctx, addr) {
                    Ok(v) => {
                        self.a[usize::from(c)] = v;
                        self.pc = next_pc;
                    }
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                }
            }
            Op::LdW32Off16 { a, b, off16 } => {
                let addr = self.a[usize::from(b)].wrapping_add(i32::from(off16) as u32);
                if let Some(fault) = check_align(addr, 1, orig_pc, insn) {
                    return fault;
                }
                match bus.read_u32(&data_ctx, addr) {
                    Ok(v) => {
                        self.d[usize::from(a)] = v;
                        self.pc = next_pc;
                    }
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                }
            }
            Op::LdW32Off10 { a, b, off10 } => {
                let addr = self.a[usize::from(b)].wrapping_add(i32::from(off10) as u32);
                if let Some(fault) = check_align(addr, 1, orig_pc, insn) {
                    return fault;
                }
                match bus.read_u32(&data_ctx, addr) {
                    Ok(v) => {
                        self.d[usize::from(a)] = v;
                        self.pc = next_pc;
                    }
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                }
            }
            Op::LdBu32Off16 { a, b, off16 } => {
                let addr = self.a[usize::from(b)].wrapping_add(i32::from(off16) as u32);
                match bus.read_u8(&data_ctx, addr) {
                    Ok(v) => {
                        self.d[usize::from(a)] = u32::from(v);
                        self.pc = next_pc;
                    }
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                }
            }
            Op::LdHu32Off16 { a, b, off16 } => {
                let addr = self.a[usize::from(b)].wrapping_add(i32::from(off16) as u32);
                if let Some(fault) = check_align(addr, 1, orig_pc, insn) {
                    return fault;
                }
                match bus.read_u16(&data_ctx, addr) {
                    Ok(v) => {
                        self.d[usize::from(a)] = u32::from(v);
                        self.pc = next_pc;
                    }
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                }
            }
            Op::LdA32Off16 { a, b, off16 } => {
                let addr = self.a[usize::from(b)].wrapping_add(i32::from(off16) as u32);
                if let Some(fault) = check_align(addr, 3, orig_pc, insn) {
                    return fault;
                }
                match bus.read_u32(&data_ctx, addr) {
                    Ok(v) => {
                        self.a[usize::from(a)] = v;
                        self.pc = next_pc;
                    }
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                }
            }
            Op::LdA32Off10 { a, b, off10 } => {
                let addr = self.a[usize::from(b)].wrapping_add(i32::from(off10) as u32);
                if let Some(fault) = check_align(addr, 3, orig_pc, insn) {
                    return fault;
                }
                match bus.read_u32(&data_ctx, addr) {
                    Ok(v) => {
                        self.a[usize::from(a)] = v;
                        self.pc = next_pc;
                    }
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                }
            }
            Op::StW16 { b, a } => {
                let addr = self.a[usize::from(b)];
                if let Some(fault) = check_align(addr, 1, orig_pc, insn) {
                    return fault;
                }
                if let Err(error) = bus.write_u32(&data_ctx, addr, self.d[usize::from(a)]) {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::BusFault { pc: orig_pc, error },
                    };
                }
                self.pc = next_pc;
            }
            Op::StW16Off { b, a, off4 } => {
                let addr = self.a[usize::from(b)].wrapping_add(u32::from(off4) * 4);
                if let Some(fault) = check_align(addr, 1, orig_pc, insn) {
                    return fault;
                }
                if let Err(error) = bus.write_u32(&data_ctx, addr, self.d[usize::from(a)]) {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::BusFault { pc: orig_pc, error },
                    };
                }
                self.pc = next_pc;
            }
            Op::StA16 { b, a } => {
                let addr = self.a[usize::from(b)];
                if let Some(fault) = check_align(addr, 3, orig_pc, insn) {
                    return fault;
                }
                if let Err(error) = bus.write_u32(&data_ctx, addr, self.a[usize::from(a)]) {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::BusFault { pc: orig_pc, error },
                    };
                }
                self.pc = next_pc;
            }
            Op::StW32Off16 { b, a, off16 } => {
                let addr = self.a[usize::from(b)].wrapping_add(i32::from(off16) as u32);
                if let Some(fault) = check_align(addr, 1, orig_pc, insn) {
                    return fault;
                }
                if let Err(error) = bus.write_u32(&data_ctx, addr, self.d[usize::from(a)]) {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::BusFault { pc: orig_pc, error },
                    };
                }
                self.pc = next_pc;
            }
            Op::StW32Off10 { b, a, off10 } => {
                let addr = self.a[usize::from(b)].wrapping_add(i32::from(off10) as u32);
                if let Some(fault) = check_align(addr, 1, orig_pc, insn) {
                    return fault;
                }
                if let Err(error) = bus.write_u32(&data_ctx, addr, self.d[usize::from(a)]) {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::BusFault { pc: orig_pc, error },
                    };
                }
                self.pc = next_pc;
            }
            Op::StB32Off16 { b, a, off16 } => {
                let addr = self.a[usize::from(b)].wrapping_add(i32::from(off16) as u32);
                if let Err(error) = bus.write_u8(&data_ctx, addr, self.d[usize::from(a)] as u8) {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::BusFault { pc: orig_pc, error },
                    };
                }
                self.pc = next_pc;
            }
            Op::StH32Off16 { b, a, off16 } => {
                let addr = self.a[usize::from(b)].wrapping_add(i32::from(off16) as u32);
                if let Some(fault) = check_align(addr, 1, orig_pc, insn) {
                    return fault;
                }
                if let Err(error) = bus.write_u16(&data_ctx, addr, self.d[usize::from(a)] as u16) {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::BusFault { pc: orig_pc, error },
                    };
                }
                self.pc = next_pc;
            }
            Op::StA32Off16 { b, a, off16 } => {
                let addr = self.a[usize::from(b)].wrapping_add(i32::from(off16) as u32);
                if let Some(fault) = check_align(addr, 3, orig_pc, insn) {
                    return fault;
                }
                if let Err(error) = bus.write_u32(&data_ctx, addr, self.a[usize::from(a)]) {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::BusFault { pc: orig_pc, error },
                    };
                }
                self.pc = next_pc;
            }
            Op::StA32Off10 { b, a, off10 } => {
                let addr = self.a[usize::from(b)].wrapping_add(i32::from(off10) as u32);
                if let Some(fault) = check_align(addr, 3, orig_pc, insn) {
                    return fault;
                }
                if let Err(error) = bus.write_u32(&data_ctx, addr, self.a[usize::from(a)]) {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::BusFault { pc: orig_pc, error },
                    };
                }
                self.pc = next_pc;
            }
            Op::LdBu16 { c, b } => {
                let addr = self.a[usize::from(b)];
                match bus.read_u8(&data_ctx, addr) {
                    Ok(v) => {
                        self.d[usize::from(c)] = u32::from(v);
                        self.pc = next_pc;
                    }
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                }
            }
            Op::LdBu16PostInc { c, b } => {
                let addr = self.a[usize::from(b)];
                match bus.read_u8(&data_ctx, addr) {
                    Ok(v) => {
                        self.d[usize::from(c)] = u32::from(v);
                        self.a[usize::from(b)] = addr.wrapping_add(1);
                        self.pc = next_pc;
                    }
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                }
            }
            Op::LdH16 { c, b } => {
                let addr = self.a[usize::from(b)];
                if let Some(fault) = check_align(addr, 1, orig_pc, insn) {
                    return fault;
                }
                match bus.read_u16(&data_ctx, addr) {
                    Ok(v) => {
                        self.d[usize::from(c)] = i32::from(v as i16) as u32;
                        self.pc = next_pc;
                    }
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                }
            }
            Op::LdH16PostInc { c, b } => {
                let addr = self.a[usize::from(b)];
                if let Some(fault) = check_align(addr, 1, orig_pc, insn) {
                    return fault;
                }
                match bus.read_u16(&data_ctx, addr) {
                    Ok(v) => {
                        self.d[usize::from(c)] = i32::from(v as i16) as u32;
                        self.a[usize::from(b)] = addr.wrapping_add(2);
                        self.pc = next_pc;
                    }
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                }
            }
            Op::LdA16PostInc { c, b } => {
                let addr = self.a[usize::from(b)];
                if let Some(fault) = check_align(addr, 3, orig_pc, insn) {
                    return fault;
                }
                match bus.read_u32(&data_ctx, addr) {
                    Ok(v) => {
                        self.a[usize::from(b)] = addr.wrapping_add(4);
                        self.a[usize::from(c)] = v;
                        self.pc = next_pc;
                    }
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                }
            }
            Op::StB16PostInc { b, a } => {
                let addr = self.a[usize::from(b)];
                if let Err(error) = bus.write_u8(&data_ctx, addr, self.d[usize::from(a)] as u8) {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::BusFault { pc: orig_pc, error },
                    };
                }
                self.a[usize::from(b)] = addr.wrapping_add(1);
                self.pc = next_pc;
            }
            Op::StH16PostInc { b, a } => {
                let addr = self.a[usize::from(b)];
                if let Some(fault) = check_align(addr, 1, orig_pc, insn) {
                    return fault;
                }
                if let Err(error) = bus.write_u16(&data_ctx, addr, self.d[usize::from(a)] as u16) {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::BusFault { pc: orig_pc, error },
                    };
                }
                self.a[usize::from(b)] = addr.wrapping_add(2);
                self.pc = next_pc;
            }
            Op::StA16PostInc { b, a } => {
                let addr = self.a[usize::from(b)];
                if let Some(fault) = check_align(addr, 3, orig_pc, insn) {
                    return fault;
                }
                if let Err(error) = bus.write_u32(&data_ctx, addr, self.a[usize::from(a)]) {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::BusFault { pc: orig_pc, error },
                    };
                }
                self.a[usize::from(b)] = addr.wrapping_add(4);
                self.pc = next_pc;
            }
            Op::LdW16PostInc { c, b } => {
                let addr = self.a[usize::from(b)];
                if let Some(fault) = check_align(addr, 1, orig_pc, insn) {
                    return fault;
                }
                match bus.read_u32(&data_ctx, addr) {
                    Ok(v) => {
                        self.d[usize::from(c)] = v;
                        self.a[usize::from(b)] = addr.wrapping_add(4);
                        self.pc = next_pc;
                    }
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                }
            }
            Op::StW16PostInc { b, a } => {
                let addr = self.a[usize::from(b)];
                if let Some(fault) = check_align(addr, 1, orig_pc, insn) {
                    return fault;
                }
                if let Err(error) = bus.write_u32(&data_ctx, addr, self.d[usize::from(a)]) {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::BusFault { pc: orig_pc, error },
                    };
                }
                self.a[usize::from(b)] = addr.wrapping_add(4);
                self.pc = next_pc;
            }
            Op::StB16 { b, a } => {
                let addr = self.a[usize::from(b)];
                if let Err(error) = bus.write_u8(&data_ctx, addr, self.d[usize::from(a)] as u8) {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::BusFault { pc: orig_pc, error },
                    };
                }
                self.pc = next_pc;
            }
            Op::StH16 { b, a } => {
                let addr = self.a[usize::from(b)];
                if let Some(fault) = check_align(addr, 1, orig_pc, insn) {
                    return fault;
                }
                if let Err(error) = bus.write_u16(&data_ctx, addr, self.d[usize::from(a)] as u16) {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::BusFault { pc: orig_pc, error },
                    };
                }
                self.pc = next_pc;
            }
            Op::LdB32Off16 { a, b, off16 } => {
                let addr = self.a[usize::from(b)].wrapping_add(i32::from(off16) as u32);
                match bus.read_u8(&data_ctx, addr) {
                    Ok(v) => {
                        self.d[usize::from(a)] = i32::from(v as i8) as u32;
                        self.pc = next_pc;
                    }
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                }
            }
            Op::LdH32Off16 { a, b, off16 } => {
                let addr = self.a[usize::from(b)].wrapping_add(i32::from(off16) as u32);
                if let Some(fault) = check_align(addr, 1, orig_pc, insn) {
                    return fault;
                }
                match bus.read_u16(&data_ctx, addr) {
                    Ok(v) => {
                        self.d[usize::from(a)] = i32::from(v as i16) as u32;
                        self.pc = next_pc;
                    }
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                }
            }
            Op::SubA16Imm { const8 } => {
                self.a[10] = self.a[10].wrapping_sub(u32::from(const8));
                self.pc = next_pc;
            }
            Op::Not16 { c } => {
                let idx = usize::from(c);
                self.d[idx] = !self.d[idx];
                self.pc = next_pc;
            }
            Op::Sha16 { c, const4 } => {
                let idx = usize::from(c);
                self.d[idx] = arithmetic_shift(self.d[idx], const4);
                self.pc = next_pc;
            }
            Op::MovE16Imm { c, const4 } => {
                let idx = usize::from(c & !1);
                self.d[idx] = const4 as u32;
                self.d[idx + 1] = (const4 >> 31) as u32;
                self.pc = next_pc;
            }
            Op::Mul16 { c, b } => {
                let lhs = self.d[usize::from(c)] as i32;
                let rhs = self.d[usize::from(b)] as i32;
                let (res, ovf) = lhs.overflowing_mul(rhs);
                self.d[usize::from(c)] = res as u32;
                self.update_arith_flags(res as u32, ovf);
                self.pc = next_pc;
            }
            Op::Addih { c, a, const16 } => {
                self.d[usize::from(c)] =
                    self.d[usize::from(a)].wrapping_add(u32::from(const16) << 16);
                self.pc = next_pc;
            }
            Op::Mul32Imm { c, a, const9 } => {
                let lhs = self.d[usize::from(a)] as i32;
                let (res, ovf) = lhs.overflowing_mul(const9);
                self.d[usize::from(c)] = res as u32;
                self.update_arith_flags(res as u32, ovf);
                self.pc = next_pc;
            }
            Op::Mul64Imm { c, a, const9 } => {
                let idx = usize::from(c & !1);
                let res = i64::from(self.d[usize::from(a)] as i32) * i64::from(const9);
                self.d[idx] = res as u32;
                self.d[idx + 1] = (res >> 32) as u32;
                self.pc = next_pc;
            }
            Op::MulU64Imm { c, a, const9 } => {
                let idx = usize::from(c & !1);
                let res = u64::from(self.d[usize::from(a)]) * u64::from(const9);
                self.d[idx] = res as u32;
                self.d[idx + 1] = (res >> 32) as u32;
                self.pc = next_pc;
            }
            Op::InsertReg {
                c,
                a,
                b,
                pos,
                width,
            } => {
                let dst = self.d[usize::from(a)];
                let src = self.d[usize::from(b)];
                if width == 0 {
                    self.d[usize::from(c)] = dst;
                } else if u32::from(pos) + u32::from(width) <= 32 {
                    let mask = ((1u64 << width) - 1) as u32;
                    self.d[usize::from(c)] = (dst & !(mask << pos)) | ((src & mask) << pos);
                }
                self.pc = next_pc;
            }
            Op::ImaskReg { c, b, pos, width } => {
                let idx = usize::from(c & !1);
                if u32::from(pos) + u32::from(width) <= 32 {
                    let mask = (((1u64 << width) - 1) as u32).wrapping_shl(u32::from(pos));
                    self.d[idx] = self.d[usize::from(b)].wrapping_shl(u32::from(pos));
                    self.d[idx + 1] = mask;
                }
                self.pc = next_pc;
            }
            Op::InsertImm {
                c,
                a,
                const4,
                pos,
                width,
            } => {
                let dst = self.d[usize::from(a)];
                let src = u32::from(const4);
                if width == 0 {
                    self.d[usize::from(c)] = dst;
                } else if u32::from(pos) + u32::from(width) <= 32 {
                    let mask = ((1u64 << width) - 1) as u32;
                    self.d[usize::from(c)] = (dst & !(mask << pos)) | ((src & mask) << pos);
                }
                self.pc = next_pc;
            }
            Op::ImaskImm {
                c,
                const4,
                pos,
                width,
            } => {
                let idx = usize::from(c & !1);
                if u32::from(pos) + u32::from(width) <= 32 {
                    let mask = (((1u64 << width) - 1) as u32).wrapping_shl(u32::from(pos));
                    self.d[idx] = u32::from(const4).wrapping_shl(u32::from(pos));
                    self.d[idx + 1] = mask;
                }
                self.pc = next_pc;
            }
            Op::DextrImm { c, a, b, pos } => {
                let combined =
                    (u64::from(self.d[usize::from(a)]) << 32) | u64::from(self.d[usize::from(b)]);
                self.d[usize::from(c)] = (combined >> (32 - u32::from(pos))) as u32;
                self.pc = next_pc;
            }
            Op::Div { c, a, b } => {
                let idx = usize::from(c & !1);
                let dividend = self.d[usize::from(a)] as i32;
                let divisor = self.d[usize::from(b)] as i32;
                let (q, r, ovf) = if divisor == 0 {
                    if dividend >= 0 {
                        (i32::MAX, 0, true)
                    } else {
                        (i32::MIN, 0, true)
                    }
                } else if dividend == i32::MIN && divisor == -1 {
                    (i32::MAX, 0, true)
                } else {
                    (dividend / divisor, dividend % divisor, false)
                };
                self.d[idx] = q as u32;
                self.d[idx + 1] = r as u32;
                self.psw &= !(PSW_V | PSW_AV);
                if ovf {
                    self.psw |= PSW_V | PSW_SV;
                }
                self.pc = next_pc;
            }
            Op::DivU { c, a, b } => {
                let idx = usize::from(c & !1);
                let dividend = self.d[usize::from(a)];
                let divisor = self.d[usize::from(b)];
                let (q, r, ovf) = match dividend.checked_div(divisor) {
                    Some(q) => (q, dividend % divisor, false),
                    None => (u32::MAX, 0, true),
                };
                self.d[idx] = q;
                self.d[idx + 1] = r;
                self.psw &= !(PSW_V | PSW_AV);
                if ovf {
                    self.psw |= PSW_V | PSW_SV;
                }
                self.pc = next_pc;
            }
            Op::CaddImm { c, s3, a, const9 } => {
                let lhs = self.d[usize::from(a)] as i32;
                if self.d[usize::from(s3)] != 0 {
                    let (res, ovf) = lhs.overflowing_add(const9);
                    self.d[usize::from(c)] = res as u32;
                    self.update_arith_flags(res as u32, ovf);
                } else {
                    self.d[usize::from(c)] = lhs as u32;
                }
                self.pc = next_pc;
            }
            Op::CaddnImm { c, s3, a, const9 } => {
                let lhs = self.d[usize::from(a)] as i32;
                if self.d[usize::from(s3)] == 0 {
                    let (res, ovf) = lhs.overflowing_add(const9);
                    self.d[usize::from(c)] = res as u32;
                    self.update_arith_flags(res as u32, ovf);
                } else {
                    self.d[usize::from(c)] = lhs as u32;
                }
                self.pc = next_pc;
            }
            Op::SelImm { c, s3, a, const9 } => {
                self.d[usize::from(c)] = if self.d[usize::from(s3)] != 0 {
                    self.d[usize::from(a)]
                } else {
                    const9 as u32
                };
                self.pc = next_pc;
            }
            Op::SelnImm { c, s3, a, const9 } => {
                self.d[usize::from(c)] = if self.d[usize::from(s3)] == 0 {
                    self.d[usize::from(a)]
                } else {
                    const9 as u32
                };
                self.pc = next_pc;
            }
            Op::Cadd { c, s3, a, b } => {
                let lhs = self.d[usize::from(a)] as i32;
                if self.d[usize::from(s3)] != 0 {
                    let rhs = self.d[usize::from(b)] as i32;
                    let (res, ovf) = lhs.overflowing_add(rhs);
                    self.d[usize::from(c)] = res as u32;
                    self.update_arith_flags(res as u32, ovf);
                } else {
                    self.d[usize::from(c)] = lhs as u32;
                }
                self.pc = next_pc;
            }
            Op::Caddn { c, s3, a, b } => {
                let lhs = self.d[usize::from(a)] as i32;
                if self.d[usize::from(s3)] == 0 {
                    let rhs = self.d[usize::from(b)] as i32;
                    let (res, ovf) = lhs.overflowing_add(rhs);
                    self.d[usize::from(c)] = res as u32;
                    self.update_arith_flags(res as u32, ovf);
                } else {
                    self.d[usize::from(c)] = lhs as u32;
                }
                self.pc = next_pc;
            }
            Op::Csub { c, s3, a, b } => {
                let lhs = self.d[usize::from(a)] as i32;
                if self.d[usize::from(s3)] != 0 {
                    let rhs = self.d[usize::from(b)] as i32;
                    let (res, ovf) = lhs.overflowing_sub(rhs);
                    self.d[usize::from(c)] = res as u32;
                    self.update_arith_flags(res as u32, ovf);
                } else {
                    self.d[usize::from(c)] = lhs as u32;
                }
                self.pc = next_pc;
            }
            Op::Csubn { c, s3, a, b } => {
                let lhs = self.d[usize::from(a)] as i32;
                if self.d[usize::from(s3)] == 0 {
                    let rhs = self.d[usize::from(b)] as i32;
                    let (res, ovf) = lhs.overflowing_sub(rhs);
                    self.d[usize::from(c)] = res as u32;
                    self.update_arith_flags(res as u32, ovf);
                } else {
                    self.d[usize::from(c)] = lhs as u32;
                }
                self.pc = next_pc;
            }
            Op::Sel { c, s3, a, b } => {
                self.d[usize::from(c)] = if self.d[usize::from(s3)] != 0 {
                    self.d[usize::from(a)]
                } else {
                    self.d[usize::from(b)]
                };
                self.pc = next_pc;
            }
            Op::Seln { c, s3, a, b } => {
                self.d[usize::from(c)] = if self.d[usize::from(s3)] == 0 {
                    self.d[usize::from(a)]
                } else {
                    self.d[usize::from(b)]
                };
                self.pc = next_pc;
            }
            Op::LeaAbs { a, addr } => {
                self.a[usize::from(a)] = addr;
                self.pc = next_pc;
            }
            Op::LdW32Abs { a, addr } => {
                if let Some(fault) = check_align(addr, 1, orig_pc, insn) {
                    return fault;
                }
                match bus.read_u32(&data_ctx, addr) {
                    Ok(v) => {
                        self.d[usize::from(a)] = v;
                        self.pc = next_pc;
                    }
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                }
            }
            Op::LdA32Abs { a, addr } => {
                if let Some(fault) = check_align(addr, 3, orig_pc, insn) {
                    return fault;
                }
                match bus.read_u32(&data_ctx, addr) {
                    Ok(v) => {
                        self.a[usize::from(a)] = v;
                        self.pc = next_pc;
                    }
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                }
            }
            Op::LdD32Abs { a, addr } => {
                if let Some(fault) = check_align(addr, 1, orig_pc, insn) {
                    return fault;
                }
                let val = match bus.read_u64(&data_ctx, addr) {
                    Ok(v) => v,
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                };
                let idx = usize::from(a & !1);
                self.d[idx] = val as u32;
                self.d[idx + 1] = (val >> 32) as u32;
                self.pc = next_pc;
            }
            Op::LdDa32Abs { a, addr } => {
                if let Some(fault) = check_align(addr, 3, orig_pc, insn) {
                    return fault;
                }
                let val = match bus.read_u64(&data_ctx, addr) {
                    Ok(v) => v,
                    Err(error) => {
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::BusFault { pc: orig_pc, error },
                        };
                    }
                };
                let idx = usize::from(a & !1);
                self.a[idx] = val as u32;
                self.a[idx + 1] = (val >> 32) as u32;
                self.pc = next_pc;
            }
            Op::InsT {
                c,
                a,
                b,
                pos1,
                pos2,
                invert,
            } => {
                let mut bit = (self.d[usize::from(b)] >> pos2) & 1;
                if invert {
                    bit ^= 1;
                }
                let dst = self.d[usize::from(a)];
                self.d[usize::from(c)] = (dst & !(1u32 << pos1)) | (bit << pos1);
                self.pc = next_pc;
            }
            Op::BitLogicT {
                op,
                c,
                a,
                b,
                pos1,
                pos2,
            } => {
                let b1 = (self.d[usize::from(a)] >> pos1) & 1;
                let b2 = (self.d[usize::from(b)] >> pos2) & 1;
                let res = match op {
                    BitLogicOp::And => b1 & b2,
                    BitLogicOp::Andn => b1 & (b2 ^ 1),
                    BitLogicOp::Nor => (b1 | b2) ^ 1,
                    BitLogicOp::Or => b1 | b2,
                    BitLogicOp::Nand => (b1 & b2) ^ 1,
                    BitLogicOp::Orn => b1 | (b2 ^ 1),
                    BitLogicOp::Xnor => (b1 ^ b2) ^ 1,
                    BitLogicOp::Xor => b1 ^ b2,
                };
                self.d[usize::from(c)] = res;
                self.pc = next_pc;
            }

            Op::Madd32Imm { c, s3, a, const9 } => {
                let acc = i64::from(self.d[usize::from(s3)] as i32);
                let prod = i64::from(self.d[usize::from(a)] as i32) * i64::from(const9);
                let res64 = acc + prod;
                let res = res64 as i32 as u32;
                let ovf = res64 < i64::from(i32::MIN) || res64 > i64::from(i32::MAX);
                self.d[usize::from(c)] = res;
                self.update_arith_flags(res, ovf);
                self.pc = next_pc;
            }
            Op::Madd64Imm { c, s3, a, const9 } => {
                let s3_idx = usize::from(s3 & !1);
                let c_idx = usize::from(c & !1);
                let acc =
                    (u64::from(self.d[s3_idx]) | (u64::from(self.d[s3_idx + 1]) << 32)) as i64;
                let prod = i64::from(self.d[usize::from(a)] as i32) * i64::from(const9);
                let (res, ovf) = acc.overflowing_add(prod);
                self.d[c_idx] = res as u32;
                self.d[c_idx + 1] = (res >> 32) as u32;
                self.update_arith_flags((res >> 32) as u32, ovf);
                self.pc = next_pc;
            }
            Op::MaddU64Imm { c, s3, a, const9 } => {
                let s3_idx = usize::from(s3 & !1);
                let c_idx = usize::from(c & !1);
                let acc = u64::from(self.d[s3_idx]) | (u64::from(self.d[s3_idx + 1]) << 32);
                let prod = u64::from(self.d[usize::from(a)]) * u64::from(const9);
                let (res, ovf) = acc.overflowing_add(prod);
                self.d[c_idx] = res as u32;
                self.d[c_idx + 1] = (res >> 32) as u32;
                self.update_arith_flags((res >> 32) as u32, ovf);
                self.pc = next_pc;
            }
            Op::Madd32 { c, s3, a, b } => {
                let acc = i64::from(self.d[usize::from(s3)] as i32);
                let prod = i64::from(self.d[usize::from(a)] as i32)
                    * i64::from(self.d[usize::from(b)] as i32);
                let res64 = acc + prod;
                let res = res64 as i32 as u32;
                let ovf = res64 < i64::from(i32::MIN) || res64 > i64::from(i32::MAX);
                self.d[usize::from(c)] = res;
                self.update_arith_flags(res, ovf);
                self.pc = next_pc;
            }
            Op::Madd64 { c, s3, a, b } => {
                let s3_idx = usize::from(s3 & !1);
                let c_idx = usize::from(c & !1);
                let acc =
                    (u64::from(self.d[s3_idx]) | (u64::from(self.d[s3_idx + 1]) << 32)) as i64;
                let prod = i64::from(self.d[usize::from(a)] as i32)
                    * i64::from(self.d[usize::from(b)] as i32);
                let (res, ovf) = acc.overflowing_add(prod);
                self.d[c_idx] = res as u32;
                self.d[c_idx + 1] = (res >> 32) as u32;
                self.update_arith_flags((res >> 32) as u32, ovf);
                self.pc = next_pc;
            }
            Op::MaddU64 { c, s3, a, b } => {
                let s3_idx = usize::from(s3 & !1);
                let c_idx = usize::from(c & !1);
                let acc = u64::from(self.d[s3_idx]) | (u64::from(self.d[s3_idx + 1]) << 32);
                let prod = u64::from(self.d[usize::from(a)]) * u64::from(self.d[usize::from(b)]);
                let (res, ovf) = acc.overflowing_add(prod);
                self.d[c_idx] = res as u32;
                self.d[c_idx + 1] = (res >> 32) as u32;
                self.update_arith_flags((res >> 32) as u32, ovf);
                self.pc = next_pc;
            }
            Op::DextrReg { c, s3, a, b } => {
                let pos = self.d[usize::from(s3)] & 0x1F;
                let combined =
                    (u64::from(self.d[usize::from(a)]) << 32) | u64::from(self.d[usize::from(b)]);
                self.d[usize::from(c)] = (combined >> (32 - pos)) as u32;
                self.pc = next_pc;
            }
            Op::ExtrRegPair { c, s3, a, signed } => {
                let s3_idx = usize::from(s3 & !1);
                let pos = self.d[s3_idx] & 0x1F;
                let width = self.d[s3_idx + 1] & 0x1F;
                let src = self.d[usize::from(a)];
                self.d[usize::from(c)] = if signed {
                    extract_signed(src, pos, width)
                } else {
                    extract_unsigned(src, pos, width)
                };
                self.pc = next_pc;
            }
            Op::InsertRegPair { c, s3, a, b } => {
                let s3_idx = usize::from(s3 & !1);
                let pos = self.d[s3_idx] & 0x1F;
                let width = self.d[s3_idx + 1] & 0x1F;
                let dst = self.d[usize::from(a)];
                let src = self.d[usize::from(b)];
                if width == 0 {
                    self.d[usize::from(c)] = dst;
                } else if pos + width <= 32 {
                    let mask = ((1u64 << width) - 1) as u32;
                    self.d[usize::from(c)] = (dst & !(mask << pos)) | ((src & mask) << pos);
                }
                self.pc = next_pc;
            }

            Op::Sha32 { c, a, b } => {
                self.d[usize::from(c)] =
                    arithmetic_shift(self.d[usize::from(a)], self.d[usize::from(b)] as i32);
                self.pc = next_pc;
            }
            Op::Nand32 { c, a, b } => {
                self.d[usize::from(c)] = !(self.d[usize::from(a)] & self.d[usize::from(b)]);
                self.pc = next_pc;
            }
            Op::Nor32 { c, a, b } => {
                self.d[usize::from(c)] = !(self.d[usize::from(a)] | self.d[usize::from(b)]);
                self.pc = next_pc;
            }
            Op::Xnor32 { c, a, b } => {
                self.d[usize::from(c)] = !(self.d[usize::from(a)] ^ self.d[usize::from(b)]);
                self.pc = next_pc;
            }
            Op::Andn32 { c, a, b } => {
                self.d[usize::from(c)] = self.d[usize::from(a)] & !self.d[usize::from(b)];
                self.pc = next_pc;
            }
            Op::Orn32 { c, a, b } => {
                self.d[usize::from(c)] = self.d[usize::from(a)] | !self.d[usize::from(b)];
                self.pc = next_pc;
            }
            Op::NandImm { c, a, const9 } => {
                self.d[usize::from(c)] = !(self.d[usize::from(a)] & const9);
                self.pc = next_pc;
            }
            Op::NorImm { c, a, const9 } => {
                self.d[usize::from(c)] = !(self.d[usize::from(a)] | const9);
                self.pc = next_pc;
            }
            Op::XnorImm { c, a, const9 } => {
                self.d[usize::from(c)] = !(self.d[usize::from(a)] ^ const9);
                self.pc = next_pc;
            }
            Op::AndnImm { c, a, const9 } => {
                self.d[usize::from(c)] = self.d[usize::from(a)] & !const9;
                self.pc = next_pc;
            }
            Op::OrnImm { c, a, const9 } => {
                self.d[usize::from(c)] = self.d[usize::from(a)] | !const9;
                self.pc = next_pc;
            }
            Op::AddImm { c, a, const9 } => {
                let lhs = self.d[usize::from(a)] as i32;
                let (res, ovf) = lhs.overflowing_add(const9);
                self.d[usize::from(c)] = res as u32;
                self.update_arith_flags(res as u32, ovf);
                self.pc = next_pc;
            }
            Op::NeImm { c, a, const9 } => {
                self.d[usize::from(c)] = u32::from(self.d[usize::from(a)] != const9 as u32);
                self.pc = next_pc;
            }
            Op::LtImm { c, a, const9 } => {
                self.d[usize::from(c)] = u32::from((self.d[usize::from(a)] as i32) < const9);
                self.pc = next_pc;
            }
            Op::LtUImm { c, a, const9 } => {
                self.d[usize::from(c)] = u32::from(self.d[usize::from(a)] < const9);
                self.pc = next_pc;
            }
            Op::Ge { c, a, b } => {
                self.d[usize::from(c)] =
                    u32::from((self.d[usize::from(a)] as i32) >= (self.d[usize::from(b)] as i32));
                self.pc = next_pc;
            }
            Op::GeU { c, a, b } => {
                self.d[usize::from(c)] =
                    u32::from(self.d[usize::from(a)] >= self.d[usize::from(b)]);
                self.pc = next_pc;
            }
            Op::GeImm { c, a, const9 } => {
                self.d[usize::from(c)] = u32::from((self.d[usize::from(a)] as i32) >= const9);
                self.pc = next_pc;
            }
            Op::GeUImm { c, a, const9 } => {
                self.d[usize::from(c)] = u32::from(self.d[usize::from(a)] >= const9);
                self.pc = next_pc;
            }
            Op::Min { c, a, b } => {
                let lhs = self.d[usize::from(a)] as i32;
                let rhs = self.d[usize::from(b)] as i32;
                self.d[usize::from(c)] = lhs.min(rhs) as u32;
                self.pc = next_pc;
            }
            Op::MinU { c, a, b } => {
                self.d[usize::from(c)] = self.d[usize::from(a)].min(self.d[usize::from(b)]);
                self.pc = next_pc;
            }
            Op::Max { c, a, b } => {
                let lhs = self.d[usize::from(a)] as i32;
                let rhs = self.d[usize::from(b)] as i32;
                self.d[usize::from(c)] = lhs.max(rhs) as u32;
                self.pc = next_pc;
            }
            Op::MaxU { c, a, b } => {
                self.d[usize::from(c)] = self.d[usize::from(a)].max(self.d[usize::from(b)]);
                self.pc = next_pc;
            }

            Op::CmpF { c, a, b } => {
                let fa = f32::from_bits(self.d[usize::from(a)]);
                let fb = f32::from_bits(self.d[usize::from(b)]);
                let mut res = if fa.is_nan() || fb.is_nan() {
                    1u32 << 3
                } else if fa < fb {
                    1u32 << 0
                } else if fa == fb {
                    1u32 << 1
                } else {
                    1u32 << 2
                };
                if fa.is_subnormal() {
                    res |= 1 << 4;
                }
                if fb.is_subnormal() {
                    res |= 1 << 5;
                }
                self.d[usize::from(c)] = res;
                self.pc = next_pc;
            }
            Op::MulF { c, a, b } => {
                let fa = f32::from_bits(self.d[usize::from(a)]);
                let fb = f32::from_bits(self.d[usize::from(b)]);
                self.d[usize::from(c)] = (fa * fb).to_bits();
                self.pc = next_pc;
            }
            Op::DivF { c, a, b } => {
                let fa = f32::from_bits(self.d[usize::from(a)]);
                let fb = f32::from_bits(self.d[usize::from(b)]);
                self.d[usize::from(c)] = (fa / fb).to_bits();
                self.pc = next_pc;
            }
            Op::AddF { c, a, b } => {
                let fa = f32::from_bits(self.d[usize::from(a)]);
                let fb = f32::from_bits(self.d[usize::from(b)]);
                self.d[usize::from(c)] = (fa + fb).to_bits();
                self.pc = next_pc;
            }
            Op::SubF { c, a, b } => {
                let fa = f32::from_bits(self.d[usize::from(a)]);
                let fb = f32::from_bits(self.d[usize::from(b)]);
                self.d[usize::from(c)] = (fa - fb).to_bits();
                self.pc = next_pc;
            }
            Op::MaddF { c, s3, a, b } => {
                let fs3 = f32::from_bits(self.d[usize::from(s3)]);
                let fa = f32::from_bits(self.d[usize::from(a)]);
                let fb = f32::from_bits(self.d[usize::from(b)]);
                self.d[usize::from(c)] = (fs3 + fa * fb).to_bits();
                self.pc = next_pc;
            }
            Op::MsubF { c, s3, a, b } => {
                let fs3 = f32::from_bits(self.d[usize::from(s3)]);
                let fa = f32::from_bits(self.d[usize::from(a)]);
                let fb = f32::from_bits(self.d[usize::from(b)]);
                self.d[usize::from(c)] = (fs3 - fa * fb).to_bits();
                self.pc = next_pc;
            }
            Op::Ftoi { c, a } => {
                let bits = self.d[usize::from(a)];
                self.d[usize::from(c)] = self.ftoi_convert(bits, false);
                self.pc = next_pc;
            }
            Op::Ftou { c, a } => {
                let bits = self.d[usize::from(a)];
                self.d[usize::from(c)] = self.ftou_convert(bits, false);
                self.pc = next_pc;
            }
            Op::Ftoiz { c, a } => {
                let bits = self.d[usize::from(a)];
                self.d[usize::from(c)] = self.ftoi_convert(bits, true);
                self.pc = next_pc;
            }
            Op::Ftouz { c, a } => {
                let bits = self.d[usize::from(a)];
                self.d[usize::from(c)] = self.ftou_convert(bits, true);
                self.pc = next_pc;
            }
            Op::Itof { c, a } => {
                let val = self.d[usize::from(a)] as i32;
                self.d[usize::from(c)] = (val as f32).to_bits();
                self.pc = next_pc;
            }
            Op::Utof { c, a } => {
                let val = self.d[usize::from(a)];
                self.d[usize::from(c)] = (val as f32).to_bits();
                self.pc = next_pc;
            }
            Op::LdBo {
                kind,
                mode,
                a,
                b,
                off10,
            } => {
                let base = self.a[usize::from(b)];
                let off = i32::from(off10) as u32;
                let addr = match mode {
                    BoAddrMode::ShortOff | BoAddrMode::PreInc => base.wrapping_add(off),
                    BoAddrMode::PostInc => base,
                };
                let align_mask = match kind {
                    BoMemKind::B | BoMemKind::Bu => 0,
                    BoMemKind::H | BoMemKind::Hu | BoMemKind::W | BoMemKind::D => 1,
                    BoMemKind::A | BoMemKind::Da => 3,
                };
                if let Some(fault) = check_align(addr, align_mask, orig_pc, insn) {
                    return fault;
                }
                match kind {
                    BoMemKind::B => match bus.read_u8(&data_ctx, addr) {
                        Ok(v) => self.d[usize::from(a)] = i32::from(v as i8) as u32,
                        Err(error) => {
                            return StepResult {
                                cycles: 1,
                                outcome: StepOutcome::BusFault { pc: orig_pc, error },
                            };
                        }
                    },
                    BoMemKind::Bu => match bus.read_u8(&data_ctx, addr) {
                        Ok(v) => self.d[usize::from(a)] = u32::from(v),
                        Err(error) => {
                            return StepResult {
                                cycles: 1,
                                outcome: StepOutcome::BusFault { pc: orig_pc, error },
                            };
                        }
                    },
                    BoMemKind::H => match bus.read_u16(&data_ctx, addr) {
                        Ok(v) => self.d[usize::from(a)] = i32::from(v as i16) as u32,
                        Err(error) => {
                            return StepResult {
                                cycles: 1,
                                outcome: StepOutcome::BusFault { pc: orig_pc, error },
                            };
                        }
                    },
                    BoMemKind::Hu => match bus.read_u16(&data_ctx, addr) {
                        Ok(v) => self.d[usize::from(a)] = u32::from(v),
                        Err(error) => {
                            return StepResult {
                                cycles: 1,
                                outcome: StepOutcome::BusFault { pc: orig_pc, error },
                            };
                        }
                    },
                    BoMemKind::W => match bus.read_u32(&data_ctx, addr) {
                        Ok(v) => self.d[usize::from(a)] = v,
                        Err(error) => {
                            return StepResult {
                                cycles: 1,
                                outcome: StepOutcome::BusFault { pc: orig_pc, error },
                            };
                        }
                    },
                    BoMemKind::D => {
                        let val = match bus.read_u64(&data_ctx, addr) {
                            Ok(v) => v,
                            Err(error) => {
                                return StepResult {
                                    cycles: 1,
                                    outcome: StepOutcome::BusFault { pc: orig_pc, error },
                                };
                            }
                        };
                        let idx = usize::from(a & !1);
                        self.d[idx] = val as u32;
                        self.d[idx + 1] = (val >> 32) as u32;
                    }
                    BoMemKind::A => match bus.read_u32(&data_ctx, addr) {
                        Ok(v) => self.a[usize::from(a)] = v,
                        Err(error) => {
                            return StepResult {
                                cycles: 1,
                                outcome: StepOutcome::BusFault { pc: orig_pc, error },
                            };
                        }
                    },
                    BoMemKind::Da => {
                        let val = match bus.read_u64(&data_ctx, addr) {
                            Ok(v) => v,
                            Err(error) => {
                                return StepResult {
                                    cycles: 1,
                                    outcome: StepOutcome::BusFault { pc: orig_pc, error },
                                };
                            }
                        };
                        let idx = usize::from(a & !1);
                        self.a[idx] = val as u32;
                        self.a[idx + 1] = (val >> 32) as u32;
                    }
                }
                if matches!(mode, BoAddrMode::PostInc | BoAddrMode::PreInc) {
                    self.a[usize::from(b)] = base.wrapping_add(off);
                }
                self.pc = next_pc;
            }
            Op::StBo {
                kind,
                mode,
                b,
                a,
                off10,
            } => {
                let base = self.a[usize::from(b)];
                let off = i32::from(off10) as u32;
                let addr = match mode {
                    BoAddrMode::ShortOff | BoAddrMode::PreInc => base.wrapping_add(off),
                    BoAddrMode::PostInc => base,
                };
                let align_mask = match kind {
                    BoMemKind::B | BoMemKind::Bu => 0,
                    BoMemKind::H | BoMemKind::Hu | BoMemKind::W | BoMemKind::D => 1,
                    BoMemKind::A | BoMemKind::Da => 3,
                };
                if let Some(fault) = check_align(addr, align_mask, orig_pc, insn) {
                    return fault;
                }
                let res = match kind {
                    BoMemKind::B | BoMemKind::Bu => {
                        bus.write_u8(&data_ctx, addr, self.d[usize::from(a)] as u8)
                    }
                    BoMemKind::H | BoMemKind::Hu => {
                        bus.write_u16(&data_ctx, addr, self.d[usize::from(a)] as u16)
                    }
                    BoMemKind::W => bus.write_u32(&data_ctx, addr, self.d[usize::from(a)]),
                    BoMemKind::D => {
                        let idx = usize::from(a & !1);
                        let val = u64::from(self.d[idx]) | (u64::from(self.d[idx + 1]) << 32);
                        bus.write_u64(&data_ctx, addr, val)
                    }
                    BoMemKind::A => bus.write_u32(&data_ctx, addr, self.a[usize::from(a)]),
                    BoMemKind::Da => {
                        let idx = usize::from(a & !1);
                        let val = u64::from(self.a[idx]) | (u64::from(self.a[idx + 1]) << 32);
                        bus.write_u64(&data_ctx, addr, val)
                    }
                };
                if let Err(error) = res {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::BusFault { pc: orig_pc, error },
                    };
                }
                if matches!(mode, BoAddrMode::PostInc | BoAddrMode::PreInc) {
                    self.a[usize::from(b)] = base.wrapping_add(off);
                }
                self.pc = next_pc;
            }
            Op::Ldmst { mode, a, b, off10 } => {
                let base = self.a[usize::from(b)];
                let off = i32::from(off10) as u32;
                let addr = match mode {
                    BoAddrMode::ShortOff | BoAddrMode::PreInc => base.wrapping_add(off),
                    BoAddrMode::PostInc => base,
                };
                if let Some(fault) = check_align(addr, 3, orig_pc, insn) {
                    return fault;
                }
                let idx = usize::from(a & !1);
                let val = self.d[idx];
                let mask = self.d[idx + 1];
                if let Err(error) = bus.atomic_ldmst(&data_ctx, addr, val, mask) {
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::BusFault { pc: orig_pc, error },
                    };
                }
                if matches!(mode, BoAddrMode::PostInc | BoAddrMode::PreInc) {
                    self.a[usize::from(b)] = base.wrapping_add(off);
                }
                self.pc = next_pc;
            }
            Op::LeaOff10 { a, b, off10 } => {
                self.a[usize::from(a)] =
                    self.a[usize::from(b)].wrapping_add(i32::from(off10) as u32);
                self.pc = next_pc;
            }
            Op::Mov32Reg { c, b } => {
                self.d[usize::from(c)] = self.d[usize::from(b)];
                self.pc = next_pc;
            }
            Op::MovS64 { c, b } => {
                let val = self.d[usize::from(b)];
                let idx = usize::from(c & !1);
                self.d[idx] = val;
                self.d[idx + 1] = ((val as i32) >> 31) as u32;
                self.pc = next_pc;
            }
            Op::Mov64 { c, a, b } => {
                let hi = self.d[usize::from(a)];
                let lo = self.d[usize::from(b)];
                let idx = usize::from(c & !1);
                self.d[idx] = lo;
                self.d[idx + 1] = hi;
                self.pc = next_pc;
            }
            Op::Addx { c, a, b } => {
                let lhs = self.d[usize::from(a)];
                let rhs = self.d[usize::from(b)];
                let sum = u64::from(lhs) + u64::from(rhs);
                let res = sum as u32;
                let ovf = ((lhs ^ res) & (rhs ^ res) & 0x8000_0000) != 0;
                self.d[usize::from(c)] = res;
                self.psw &= !PSW_C;
                if (sum >> 32) != 0 {
                    self.psw |= PSW_C;
                }
                self.update_arith_flags(res, ovf);
                self.pc = next_pc;
            }
            Op::Addc { c, a, b } => {
                let lhs = self.d[usize::from(a)];
                let rhs = self.d[usize::from(b)];
                let cin = u64::from((self.psw & PSW_C) != 0);
                let sum = u64::from(lhs) + u64::from(rhs) + cin;
                let res = sum as u32;
                let ovf = ((lhs ^ res) & (rhs ^ res) & 0x8000_0000) != 0;
                self.d[usize::from(c)] = res;
                self.psw &= !PSW_C;
                if (sum >> 32) != 0 {
                    self.psw |= PSW_C;
                }
                self.update_arith_flags(res, ovf);
                self.pc = next_pc;
            }
            Op::Subx { c, a, b } => {
                let lhs = self.d[usize::from(a)];
                let rhs = self.d[usize::from(b)];
                let sum = u64::from(lhs) + u64::from(!rhs) + 1;
                let res = sum as u32;
                let ovf = ((lhs ^ rhs) & (lhs ^ res) & 0x8000_0000) != 0;
                self.d[usize::from(c)] = res;
                self.psw &= !PSW_C;
                if (sum >> 32) != 0 {
                    self.psw |= PSW_C;
                }
                self.update_arith_flags(res, ovf);
                self.pc = next_pc;
            }
            Op::Subc { c, a, b } => {
                let lhs = self.d[usize::from(a)];
                let rhs = self.d[usize::from(b)];
                let cin = u64::from((self.psw & PSW_C) != 0);
                let sum = u64::from(lhs) + u64::from(!rhs) + cin;
                let res = sum as u32;
                let ovf = ((lhs ^ rhs) & (lhs ^ res) & 0x8000_0000) != 0;
                self.d[usize::from(c)] = res;
                self.psw &= !PSW_C;
                if (sum >> 32) != 0 {
                    self.psw |= PSW_C;
                }
                self.update_arith_flags(res, ovf);
                self.pc = next_pc;
            }
            Op::AccumCondReg { acc, cmp, c, a, b } => {
                let lhs = self.d[usize::from(a)];
                let rhs = self.d[usize::from(b)];
                let cond = u32::from(match cmp {
                    CmpOp::Eq => lhs == rhs,
                    CmpOp::Ne => lhs != rhs,
                    CmpOp::Lt => (lhs as i32) < (rhs as i32),
                    CmpOp::LtU => lhs < rhs,
                    CmpOp::Ge => (lhs as i32) >= (rhs as i32),
                    CmpOp::GeU => lhs >= rhs,
                });
                let idx = usize::from(c);
                let cur = self.d[idx];
                self.d[idx] = match acc {
                    AccumOp::And => (cur & !1) | ((cur & 1) & cond),
                    AccumOp::Or => (cur & !1) | ((cur & 1) | cond),
                    AccumOp::Xor => (cur & !1) | ((cur & 1) ^ cond),
                    AccumOp::Sh => (cur << 1) | cond,
                };
                self.pc = next_pc;
            }
            Op::AccumCondImm {
                acc,
                cmp,
                c,
                a,
                const9,
            } => {
                let lhs = self.d[usize::from(a)];
                let rhs = const9;
                let cond = u32::from(match cmp {
                    CmpOp::Eq => lhs == rhs,
                    CmpOp::Ne => lhs != rhs,
                    CmpOp::Lt => (lhs as i32) < (rhs as i32),
                    CmpOp::LtU => lhs < rhs,
                    CmpOp::Ge => (lhs as i32) >= (rhs as i32),
                    CmpOp::GeU => lhs >= rhs,
                });
                let idx = usize::from(c);
                let cur = self.d[idx];
                self.d[idx] = match acc {
                    AccumOp::And => (cur & !1) | ((cur & 1) & cond),
                    AccumOp::Or => (cur & !1) | ((cur & 1) | cond),
                    AccumOp::Xor => (cur & !1) | ((cur & 1) ^ cond),
                    AccumOp::Sh => (cur << 1) | cond,
                };
                self.pc = next_pc;
            }

            Op::Unknown => {
                return StepResult {
                    cycles: 1,
                    outcome: StepOutcome::Unimplemented {
                        pc: orig_pc,
                        raw: insn.raw,
                        len: insn.len,
                        detail: format!("unimplemented opcode: {insn}"),
                    },
                };
            }
        }

        StepResult::committed(1, orig_pc, insn.raw, insn.len)
    }
}

#[cfg(test)]
mod tests {
    use sim_core::{AccessWidth, BusErrorKind};

    use super::*;

    struct FlatRamBus {
        code_base: u32,
        code: Vec<u8>,
        ram_base: u32,
        ram: Vec<u8>,
    }

    impl FlatRamBus {
        fn new(code_base: u32, code: Vec<u8>, ram_base: u32, ram_size: usize) -> Self {
            Self {
                code_base,
                code,
                ram_base,
                ram: vec![0u8; ram_size],
            }
        }

        fn slice(&self, addr: u32, len: usize) -> Option<&[u8]> {
            if addr >= self.code_base && (addr - self.code_base) as usize + len <= self.code.len() {
                let off = (addr - self.code_base) as usize;
                return Some(&self.code[off..off + len]);
            }
            if addr >= self.ram_base && (addr - self.ram_base) as usize + len <= self.ram.len() {
                let off = (addr - self.ram_base) as usize;
                return Some(&self.ram[off..off + len]);
            }
            None
        }

        fn slice_mut(&mut self, addr: u32, len: usize) -> Option<&mut [u8]> {
            if addr >= self.ram_base && (addr - self.ram_base) as usize + len <= self.ram.len() {
                let off = (addr - self.ram_base) as usize;
                return Some(&mut self.ram[off..off + len]);
            }
            None
        }
    }

    impl Bus for FlatRamBus {
        fn read(
            &mut self,
            ctx: &AccessCtx,
            addr: u32,
            width: AccessWidth,
        ) -> Result<u64, BusError> {
            let len = width.bytes() as usize;
            let bytes = self.slice(addr, len).ok_or_else(|| {
                BusError::new(
                    BusErrorKind::Unmapped,
                    ctx,
                    addr,
                    None,
                    width,
                    None,
                    "unmapped in FlatRamBus",
                )
            })?;
            let mut buf = [0u8; 8];
            buf[..len].copy_from_slice(bytes);
            Ok(u64::from_le_bytes(buf))
        }

        fn write(
            &mut self,
            ctx: &AccessCtx,
            addr: u32,
            width: AccessWidth,
            value: u64,
        ) -> Result<(), BusError> {
            let len = width.bytes() as usize;
            let bytes = self.slice_mut(addr, len).ok_or_else(|| {
                BusError::new(
                    BusErrorKind::Unmapped,
                    ctx,
                    addr,
                    None,
                    width,
                    None,
                    "unmapped/readonly in FlatRamBus",
                )
            })?;
            bytes.copy_from_slice(&value.to_le_bytes()[..len]);
            Ok(())
        }

        fn atomic_ldmst(
            &mut self,
            ctx: &AccessCtx,
            addr: u32,
            value: u32,
            mask: u32,
        ) -> Result<(), BusError> {
            let bytes = self.slice_mut(addr, 4).ok_or_else(|| {
                BusError::new(
                    BusErrorKind::UnsupportedAtomic,
                    ctx,
                    addr,
                    None,
                    AccessWidth::U32,
                    None,
                    "unmapped/readonly atomic LDMST in FlatRamBus",
                )
            })?;
            let mut buf = [0u8; 4];
            buf.copy_from_slice(bytes);
            let old = u32::from_le_bytes(buf);
            let new_val = (old & !mask) | (value & mask);
            bytes.copy_from_slice(&new_val.to_le_bytes());
            Ok(())
        }
    }

    fn init_csa_list(bus: &mut FlatRamBus, base: u32, count: u32) -> (u32, u32) {
        let ctx = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 0);
        for i in 0..count {
            let ea = base + i * 64;
            let next_link = if i + 1 < count {
                csa_link_from_ea(base + (i + 1) * 64)
            } else {
                0
            };
            bus.write_u32(&ctx, ea, next_link).unwrap();
        }
        let fcx = csa_link_from_ea(base);
        let lcx = csa_link_from_ea(base + (count - 2) * 64);
        (fcx, lcx)
    }

    #[test]
    fn csa_upper_and_lower_save_restore_icr_pcxi_and_cdc_boundaries() {
        // Assembler-verified TriCore 1.6.2 encodings:
        // 0x00: call +8 (to 0x08) -> 6d 00 04 00
        // 0x04: nop16             -> 00 00
        // 0x06: rfe16             -> 00 80
        // 0x08: svlcx             -> 0d 00 00 02 (0x0200000D)
        // 0x0C: rslcx             -> 0d 00 40 02 (0x0240000D)
        // 0x10: ret16             -> 00 90
        let code = vec![
            0x6D, 0x00, 0x04, 0x00, // call +8
            0x00, 0x00, // nop16
            0x00, 0x80, // rfe16
            0x0D, 0x00, 0x00, 0x02, // svlcx (0x0200000D)
            0x0D, 0x00, 0x40, 0x02, // rslcx (0x0240000D)
            0x00, 0x90, // ret16
        ];
        let mut bus = FlatRamBus::new(0x8000_0000, code, 0x7000_0000, 0x1000);
        let (fcx, lcx) = init_csa_list(&mut bus, 0x7000_0000, 4);
        let ctx = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 0);

        let mut cpu = TriCoreCpu::new(0);
        cpu.pc = 0x8000_0000;
        cpu.fcx = fcx;
        cpu.lcx = lcx;
        cpu.icr = ICR_IE_BIT | 0x2A; // IE=1, CCPN=0x2A
        cpu.a[10] = 0x7000_0F00;
        cpu.a[11] = 0xDEAD_BEEF;
        cpu.d[8] = 0x8888_0008;
        cpu.d[15] = 0xFFFF_000F;
        cpu.a[15] = 0xAAAA_000F;
        cpu.d[0] = 0x1111_0000;
        cpu.d[7] = 0x7777_0007;

        // 1. CALL saves Upper Context into CSA[0], increments CDC (0->1), packs PCXI from ICR
        let r1 = cpu.step(&mut bus, 0);
        assert!(matches!(r1.outcome, StepOutcome::Committed { .. }));
        assert_eq!(cpu.pc, 0x8000_0008);
        assert_eq!(cpu.a[11], 0x8000_0004);
        assert_eq!(cpu.psw & PSW_CDC_MASK, 1);
        assert_eq!(
            cpu.pcxi,
            (0x2A << PCXI_PCPN_SHIFT) | PCXI_PIE_BIT | PCXI_UL_BIT | csa_link_from_ea(0x7000_0000)
        );
        // Saved PSW in CSA[0] word[1] must hold pre-increment CDC=0 with CDE=1.
        assert_eq!(bus.read_u32(&ctx, 0x7000_0000).unwrap(), 0);
        assert_eq!(bus.read_u32(&ctx, 0x7000_0004).unwrap(), 0x0000_0B80);
        assert_eq!(cpu.fcx, csa_link_from_ea(0x7000_0040));

        // Change ICR before SVLCX to verify SVLCX packs new PCXI from current ICR (not old PCXI!)
        cpu.icr = 0x05; // IE=0, CCPN=0x05
        let upper_pcxi = cpu.pcxi;

        // 2. SVLCX (0x0200000D) saves Lower Context into CSA[1]
        let r2 = cpu.step(&mut bus, 10);
        assert!(matches!(r2.outcome, StepOutcome::Committed { .. }));
        assert_eq!(
            cpu.pcxi,
            (0x05 << PCXI_PCPN_SHIFT) | csa_link_from_ea(0x7000_0040)
        );
        assert_eq!(cpu.pcxi & PCXI_UL_BIT, 0);
        assert_eq!(bus.read_u32(&ctx, 0x7000_0040).unwrap(), upper_pcxi);
        assert_eq!(cpu.fcx, csa_link_from_ea(0x7000_0080));

        // Clobber lower registers
        cpu.d[0] = 0xBAD0;
        cpu.d[7] = 0xBAD7;

        // 3. RSLCX (0x0240000D) restores Lower Context from CSA[1]
        let r3 = cpu.step(&mut bus, 20);
        assert!(matches!(r3.outcome, StepOutcome::Committed { .. }));
        assert_eq!(cpu.d[0], 0x1111_0000);
        assert_eq!(cpu.d[7], 0x7777_0007);
        assert_eq!(cpu.pcxi, upper_pcxi);

        // 4. NEST check: RFE while CDC.COUNT == 1 and CDE == 1 must raise TIN_NEST
        cpu.pc = 0x8000_0006; // rfe16
        let r_nest = cpu.step(&mut bus, 25);
        assert!(matches!(
            r_nest.outcome,
            StepOutcome::Exception {
                committed: false,
                class: TRAP_CLASS_CONTEXT,
                tin: TIN_NEST,
                ..
            }
        ));

        // 5. RET restores Upper Context from CSA[0] (CDC 1->0) and returns to 0x8000_0004
        cpu.pc = 0x8000_0010; // ret16
        let r4 = cpu.step(&mut bus, 30);
        assert!(matches!(r4.outcome, StepOutcome::Committed { .. }));
        assert_eq!(cpu.pc, 0x8000_0004);
        assert_eq!(cpu.a[11], 0xDEAD_BEEF);
        assert_eq!(cpu.d[8], 0x8888_0008);
        assert_eq!(cpu.psw & PSW_CDC_MASK, 0);
        assert_eq!(cpu.pcxi, 0);
        assert_eq!(cpu.fcx, csa_link_from_ea(0x7000_0000));

        // 6. CDU boundary: RET when CDC.COUNT == 0 and CDE == 1 must raise TIN_CDU
        cpu.pc = 0x8000_0010;
        let r_cdu = cpu.step(&mut bus, 35);
        assert!(matches!(
            r_cdu.outcome,
            StepOutcome::Exception {
                committed: false,
                class: TRAP_CLASS_CONTEXT,
                tin: TIN_CDU,
                ..
            }
        ));

        // 7. CDO boundary: CALL when CDC == 0x3F (6-bit counter saturated) must raise TIN_CDO
        cpu.pc = 0x8000_0000;
        cpu.psw = (cpu.psw & !PSW_CDC_MASK) | 0x3F | PSW_CDE;
        let r_cdo = cpu.step(&mut bus, 38);
        assert!(matches!(
            r_cdo.outcome,
            StepOutcome::Exception {
                committed: false,
                class: TRAP_CLASS_CONTEXT,
                tin: TIN_CDO,
                ..
            }
        ));

        // 8. FCD boundary: consuming LCX saves frame & updates pointers, then reports committed=true FCD
        cpu.psw = 0x0000_0B80;
        cpu.pc = 0x8000_0000;
        cpu.lcx = cpu.fcx;
        let r_fcd = cpu.step(&mut bus, 40);
        assert!(matches!(
            r_fcd.outcome,
            StepOutcome::Exception {
                committed: true,
                class: TRAP_CLASS_CONTEXT,
                tin: TIN_FCD,
                ..
            }
        ));
        assert_eq!(cpu.pc, 0x8000_0008);
        assert_eq!(cpu.pcxi & PCXI_LINK_MASK, csa_link_from_ea(0x7000_0000));

        // 9. FCU boundary: FCX == 0 faults pre-commit (committed=false)
        let saved_pcxi = cpu.pcxi;
        cpu.pc = 0x8000_0000;
        cpu.fcx = 0;
        let r_fcu = cpu.step(&mut bus, 50);
        assert!(matches!(
            r_fcu.outcome,
            StepOutcome::Exception {
                committed: false,
                class: TRAP_CLASS_CONTEXT,
                tin: TIN_FCU,
                ..
            }
        ));
        assert_eq!(cpu.pc, 0x8000_0000);
        assert_eq!(cpu.pcxi, saved_pcxi);

        // 10. CTYP boundary: RSLCX when top of PCXI is Upper (UL=1) fails with TIN_CTYP
        cpu.pc = 0x8000_000C; // rslcx
        let r_ctyp = cpu.step(&mut bus, 60);
        assert!(matches!(
            r_ctyp.outcome,
            StepOutcome::Exception {
                committed: false,
                class: TRAP_CLASS_CONTEXT,
                tin: TIN_CTYP,
                ..
            }
        ));

        // 11. CSU boundary: RET with CDC disabled (0x7F) and PCXI == 0 fails with TIN_CSU
        cpu.pcxi = 0;
        cpu.psw = (cpu.psw & !PSW_CDC_MASK) | 0x7F;
        cpu.pc = 0x8000_0010; // ret16
        let r_csu = cpu.step(&mut bus, 70);
        assert!(matches!(
            r_csu.outcome,
            StepOutcome::Exception {
                committed: false,
                class: TRAP_CLASS_CONTEXT,
                tin: TIN_CSU,
                ..
            }
        ));
    }

    #[test]
    fn assembler_verified_branches_16bit_loads_and_mov_aa_execute_accurately() {
        // Ground-truth encodings from `tricore-elf-as -mtc162`:
        // 0x00: 0x8002213F -> jlt.u %d1, %d2, +4 (branch to 0x04 if unsigned d1 < d2)
        // 0x04: 0x40003001 -> mov.aa %a4, %a3
        // 0x08: 0x32D4     -> ld.a %a2, [%a3]
        // 0x0A: 0x3254     -> ld.w %d2, [%a3]
        // 0x0C: 0x036E     -> jz %d15, +6 (to 0x12 if d15 == 0)
        // 0x0E: 0x0000     -> nop16
        // 0x10: 0x0000     -> nop16
        // 0x12: 0x02EE     -> jnz %d15, +4 (to 0x16 if d15 != 0)
        let mut code = Vec::new();
        code.extend_from_slice(&0x8002_213Fu32.to_le_bytes()); // jlt.u %d1, %d2, +4
        code.extend_from_slice(&0x4000_3001u32.to_le_bytes()); // mov.aa %a4, %a3
        code.extend_from_slice(&0x32D4u16.to_le_bytes()); // ld.a %a2, [%a3]
        code.extend_from_slice(&0x3254u16.to_le_bytes()); // ld.w %d2, [%a3]
        code.extend_from_slice(&0x036Eu16.to_le_bytes()); // jz %d15, +6
        code.extend_from_slice(&0x0000u16.to_le_bytes()); // nop
        code.extend_from_slice(&0x0000u16.to_le_bytes()); // nop
        code.extend_from_slice(&0x02EEu16.to_le_bytes()); // jnz %d15, +4

        let mut bus = FlatRamBus::new(0x8000_0000, code, 0x7000_0000, 0x100);
        let ctx = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 0);
        bus.write_u32(&ctx, 0x7000_0020, 0xCAFE_BABE).unwrap();

        let mut cpu = TriCoreCpu::new(0);
        cpu.pc = 0x8000_0000;
        // Signed: d1 (-1) < d2 (1), but UNSIGNED: d1 (0xFFFF_FFFF) > d2 (1) -> jlt.u MUST NOT branch!
        // Here +4 happens to equal next_pc, so let's test taking vs not-taking with disp=+6 too:
        // First test exact 0x8002_213F with d1=1, d2=0xFFFF_FFFF (unsigned 1 < 0xFFFF_FFFF => taken -> 0x04)
        cpu.d[1] = 1;
        cpu.d[2] = 0xFFFF_FFFF;
        cpu.a[0] = 0x1111_1111;
        cpu.a[3] = 0x7000_0020;
        cpu.d[15] = 0;

        cpu.step(&mut bus, 0);
        assert_eq!(cpu.pc, 0x8000_0004);

        // mov.aa %a4, %a3 must copy a3 (NOT a0!)
        cpu.step(&mut bus, 10);
        assert_eq!(cpu.a[4], 0x7000_0020);
        assert_eq!(cpu.pc, 0x8000_0008);

        // ld.a %a2, [%a3] writes address register a2, NOT d2
        cpu.step(&mut bus, 20);
        assert_eq!(cpu.a[2], 0xCAFE_BABE);
        assert_eq!(cpu.d[2], 0xFFFF_FFFF);

        // ld.w %d2, [%a3] writes data register d2
        cpu.step(&mut bus, 30);
        assert_eq!(cpu.d[2], 0xCAFE_BABE);

        // jz %d15, +6 (d15 == 0 -> jump from 0x0C to 0x12)
        cpu.step(&mut bus, 40);
        assert_eq!(cpu.pc, 0x8000_0012);

        // jnz %d15, +4 (d15 == 0 -> fall through to 0x14)
        cpu.step(&mut bus, 50);
        assert_eq!(cpu.pc, 0x8000_0014);
    }

    #[test]
    fn psw_overflow_and_sticky_flags_on_add() {
        // add %d2, %d2, %d3 => op1=0x0B, a=2, b=3, op2=0x00, c=2 => 0x2000320B
        let code = 0x2000_320Bu32.to_le_bytes().to_vec();
        let mut bus = FlatRamBus::new(0x8000_0000, code, 0x7000_0000, 0x100);
        let mut cpu = TriCoreCpu::new(0);
        cpu.pc = 0x8000_0000;
        cpu.d[2] = 0x7FFF_FFFF;
        cpu.d[3] = 1;

        let res = cpu.step(&mut bus, 0);
        assert!(matches!(res.outcome, StepOutcome::Committed { .. }));
        assert_eq!(cpu.d[2], 0x8000_0000);
        assert_ne!(cpu.psw & PSW_V, 0);
        assert_ne!(cpu.psw & PSW_SV, 0);
        assert_ne!(cpu.psw & PSW_AV, 0);
        assert_ne!(cpu.psw & PSW_SAV, 0);
    }

    #[test]
    fn ret_respects_compat_rm_and_rfe_is_unaffected() {
        // 0x00: call +8 (to 0x08) -> 6d 00 04 00
        // 0x04: nop16             -> 00 00
        // 0x06: rfe16             -> 00 80
        // 0x08: ret16             -> 00 90
        let code = vec![
            0x6D, 0x00, 0x04, 0x00, // call +8
            0x00, 0x00, // nop16
            0x00, 0x80, // rfe16
            0x00, 0x90, // ret16
        ];
        let mut bus = FlatRamBus::new(0x8000_0000, code, 0x7000_0000, 0x1000);
        let (fcx, lcx) = init_csa_list(&mut bus, 0x7000_0000, 4);

        // Case 1: COMPAT.RM == 0 -> RET preserves current PSW.RM[25:24], restores other PSW bits.
        let mut cpu = TriCoreCpu::new(0);
        cpu.pc = 0x8000_0000;
        cpu.fcx = fcx;
        cpu.lcx = lcx;
        // Caller has RM = 0b01 (0x0100_0000) and PSW_C = 1
        cpu.psw = 0x0000_0B80 | (1 << 24) | PSW_C;
        cpu.compat = !COMPAT_RM_BIT;

        assert!(matches!(
            cpu.step(&mut bus, 0).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.pc, 0x8000_0008);
        // Callee changes RM -> 0b10 (0x0200_0000) and clears PSW_C
        cpu.psw = (cpu.psw & !(PSW_RM_MASK | PSW_C)) | (2 << 24);
        assert!(matches!(
            cpu.step(&mut bus, 10).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.pc, 0x8000_0004);
        // RM must stay 0b10 (callee's current RM), while PSW_C and CDC=0 are restored from CSA
        assert_eq!(cpu.psw & PSW_RM_MASK, 2 << 24);
        assert_ne!(cpu.psw & PSW_C, 0);
        assert_eq!(cpu.psw & PSW_CDC_MASK, 0);

        // Case 2: COMPAT.RM == 1 -> RET restores PSW.RM[25:24] from CSA.
        cpu.pc = 0x8000_0000;
        cpu.psw = 0x0000_0B80 | (1 << 24);
        cpu.compat |= COMPAT_RM_BIT;
        assert!(matches!(
            cpu.step(&mut bus, 20).outcome,
            StepOutcome::Committed { .. }
        ));
        cpu.psw = (cpu.psw & !PSW_RM_MASK) | (3 << 24);
        assert!(matches!(
            cpu.step(&mut bus, 30).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.psw & PSW_RM_MASK, 1 << 24);

        // Case 3: COMPAT.RM == 0 -> RFE is unaffected and MUST restore PSW.RM[25:24] from CSA.
        // Push an upper context via CALL, then clear CDC to 0 (simulating trap/interrupt entry)
        // and execute RFE with COMPAT.RM == 0 and a different current RM.
        cpu.pc = 0x8000_0000;
        cpu.psw = 0x0000_0B80 | (1 << 24);
        cpu.compat = !COMPAT_RM_BIT;
        assert!(matches!(
            cpu.step(&mut bus, 40).outcome,
            StepOutcome::Committed { .. }
        ));
        // Simulate handler changing RM -> 0b11 and having CDC == 0 before RFE
        cpu.psw = (cpu.psw & !(PSW_RM_MASK | PSW_CDC_MASK)) | (3 << 24);
        cpu.pc = 0x8000_0006; // rfe16
        assert!(matches!(
            cpu.step(&mut bus, 50).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.pc, 0x8000_0004);
        assert_eq!(cpu.psw & PSW_RM_MASK, 1 << 24);
    }

    #[test]
    fn short_add_a_imm_and_reg_execute_accurately() {
        // Assembler-verified encodings (`tricore-elf-as -mtc162`):
        // 0x00: 0xF2B0 -> add.a %a2, -1
        // 0x02: 0x74B0 -> add.a %a4, 7
        // 0x04: 0xF230 -> add.a %a2, %a15
        // 0x06: 0x3430 -> add.a %a4, %a3
        let mut code = Vec::new();
        code.extend_from_slice(&0xF2B0u16.to_le_bytes());
        code.extend_from_slice(&0x74B0u16.to_le_bytes());
        code.extend_from_slice(&0xF230u16.to_le_bytes());
        code.extend_from_slice(&0x3430u16.to_le_bytes());

        let mut bus = FlatRamBus::new(0x8000_0000, code, 0x7000_0000, 0x100);
        let mut cpu = TriCoreCpu::new(0);
        cpu.pc = 0x8000_0000;
        cpu.a[2] = 0;
        cpu.a[3] = 0x0000_0009;
        cpu.a[4] = 0x7000_0000;
        cpu.a[15] = 0x0000_0010;

        // 0xF2B0: add.a %a2, -1 -> 0 + (-1) = 0xFFFF_FFFF
        assert!(matches!(
            cpu.step(&mut bus, 0).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.a[2], 0xFFFF_FFFF);
        assert_eq!(cpu.pc, 0x8000_0002);

        // 0x74B0: add.a %a4, 7 -> 0x7000_0007
        assert!(matches!(
            cpu.step(&mut bus, 10).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.a[4], 0x7000_0007);
        assert_eq!(cpu.pc, 0x8000_0004);

        // 0xF230: add.a %a2, %a15 -> 0xFFFF_FFFF + 0x10 = 0x0000_000F
        assert!(matches!(
            cpu.step(&mut bus, 20).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.a[2], 0x0000_000F);
        assert_eq!(cpu.pc, 0x8000_0006);

        // 0x3430: add.a %a4, %a3 -> 0x7000_0007 + 9 = 0x7000_0010
        assert!(matches!(
            cpu.step(&mut bus, 30).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.a[4], 0x7000_0010);
        assert_eq!(cpu.pc, 0x8000_0008);
    }

    #[test]
    fn memory_alignment_enforces_aln_and_allows_legal_addresses() {
        // Program layout:
        // 0x00: 0x32D4 -> ld.a %a2, [%a3]      (requires 4-byte alignment)
        // 0x02: 0x32F4 -> st.a [%a3], %a2      (requires 4-byte alignment)
        // 0x04: 0x3274 -> st.w [%a3], %d2      (requires 2-byte alignment)
        // 0x06: 0x3254 -> ld.w %d2, [%a3]      (requires 2-byte alignment)
        // 0x08: 0x0000_32F9 -> st.h [%a3]0, %d2 (requires 2-byte alignment)
        // 0x0C: 0x0000_32B9 -> ld.hu %d2, [%a3]0 (requires 2-byte alignment)
        // 0x10: 0x0000_32E9 -> st.b [%a3]0, %d2 (1-byte aligned)
        // 0x14: 0x0000_3239 -> ld.bu %d2, [%a3]0 (1-byte aligned)
        let mut code = Vec::new();
        code.extend_from_slice(&0x32D4u16.to_le_bytes()); // 0x00: ld.a %a2, [%a3]
        code.extend_from_slice(&0x32F4u16.to_le_bytes()); // 0x02: st.a [%a3], %a2
        code.extend_from_slice(&0x3274u16.to_le_bytes()); // 0x04: st.w [%a3], %d2
        code.extend_from_slice(&0x3254u16.to_le_bytes()); // 0x06: ld.w %d2, [%a3]
        code.extend_from_slice(&0x0000_32F9u32.to_le_bytes()); // 0x08: st.h [%a3]0, %d2
        code.extend_from_slice(&0x0000_32B9u32.to_le_bytes()); // 0x0C: ld.hu %d2, [%a3]0
        code.extend_from_slice(&0x0000_32E9u32.to_le_bytes()); // 0x10: st.b [%a3]0, %d2
        code.extend_from_slice(&0x0000_3239u32.to_le_bytes()); // 0x14: ld.bu %d2, [%a3]0

        let mut bus = FlatRamBus::new(0x8000_0000, code, 0x7000_0000, 0x100);
        let ctx = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 0);
        bus.write_u32(&ctx, 0x7000_0000, 0x1122_3344).unwrap();
        bus.write_u32(&ctx, 0x7000_0004, 0x5566_7788).unwrap();

        let mut cpu = TriCoreCpu::new(0);

        // --- Faulting cases (must raise pre-commit ALN: class 2, TIN 4) ---

        // 1. LD.A at 0x7000_0002 -> ALN, PC & A2 unchanged
        cpu.pc = 0x8000_0000;
        cpu.a[2] = 0xDEAD_BEEF;
        cpu.a[3] = 0x7000_0002;
        assert!(matches!(
            cpu.step(&mut bus, 0).outcome,
            StepOutcome::Exception {
                committed: false,
                class: TRAP_CLASS_INSN_ERR,
                tin: TIN_ALN,
                ..
            }
        ));
        assert_eq!(cpu.pc, 0x8000_0000);
        assert_eq!(cpu.a[2], 0xDEAD_BEEF);

        // 2. ST.A at 0x7000_0002 -> ALN, RAM untouched
        cpu.pc = 0x8000_0002;
        cpu.a[3] = 0x7000_0002;
        assert!(matches!(
            cpu.step(&mut bus, 10).outcome,
            StepOutcome::Exception {
                committed: false,
                class: TRAP_CLASS_INSN_ERR,
                tin: TIN_ALN,
                ..
            }
        ));
        assert_eq!(cpu.pc, 0x8000_0002);
        assert_eq!(bus.read_u32(&ctx, 0x7000_0000).unwrap(), 0x1122_3344);

        // 3. ST.W at 0x7000_0001 -> ALN, RAM untouched
        cpu.pc = 0x8000_0004;
        cpu.d[2] = 0xCAFE_BABE;
        cpu.a[3] = 0x7000_0001;
        assert!(matches!(
            cpu.step(&mut bus, 20).outcome,
            StepOutcome::Exception {
                committed: false,
                class: TRAP_CLASS_INSN_ERR,
                tin: TIN_ALN,
                ..
            }
        ));
        assert_eq!(cpu.pc, 0x8000_0004);
        assert_eq!(bus.read_u32(&ctx, 0x7000_0000).unwrap(), 0x1122_3344);

        // 4. LD.W at 0x7000_0001 -> ALN, D2 unchanged
        cpu.pc = 0x8000_0006;
        cpu.a[3] = 0x7000_0001;
        assert!(matches!(
            cpu.step(&mut bus, 30).outcome,
            StepOutcome::Exception {
                committed: false,
                class: TRAP_CLASS_INSN_ERR,
                tin: TIN_ALN,
                ..
            }
        ));
        assert_eq!(cpu.d[2], 0xCAFE_BABE);

        // 5. ST.H and LD.HU at 0x7000_0001 -> ALN
        cpu.pc = 0x8000_0008;
        cpu.a[3] = 0x7000_0001;
        assert!(matches!(
            cpu.step(&mut bus, 40).outcome,
            StepOutcome::Exception {
                committed: false,
                class: TRAP_CLASS_INSN_ERR,
                tin: TIN_ALN,
                ..
            }
        ));
        cpu.pc = 0x8000_000C;
        assert!(matches!(
            cpu.step(&mut bus, 50).outcome,
            StepOutcome::Exception {
                committed: false,
                class: TRAP_CLASS_INSN_ERR,
                tin: TIN_ALN,
                ..
            }
        ));

        // --- Legal cases (must commit accurately) ---

        // 6. ST.W and LD.W at 0x7000_0002 (halfword-aligned word access is legal in TC1.6.2)
        cpu.pc = 0x8000_0004;
        cpu.a[3] = 0x7000_0002;
        cpu.d[2] = 0xA1B2_C3D4;
        assert!(matches!(
            cpu.step(&mut bus, 60).outcome,
            StepOutcome::Committed { .. }
        ));
        cpu.d[2] = 0;
        assert!(matches!(
            cpu.step(&mut bus, 70).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.d[2], 0xA1B2_C3D4);

        // 7. ST.A and LD.A at 0x7000_0014 (4-byte aligned)
        cpu.pc = 0x8000_0002;
        cpu.a[3] = 0x7000_0014;
        cpu.a[2] = 0x8000_1234;
        assert!(matches!(
            cpu.step(&mut bus, 80).outcome,
            StepOutcome::Committed { .. }
        ));
        cpu.a[2] = 0;
        cpu.pc = 0x8000_0000;
        assert!(matches!(
            cpu.step(&mut bus, 90).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.a[2], 0x8000_1234);

        // 8. ST.H and LD.HU at 0x7000_001A (2-byte aligned)
        cpu.pc = 0x8000_0008;
        cpu.a[3] = 0x7000_001A;
        cpu.d[2] = 0x0000_BEEF;
        assert!(matches!(
            cpu.step(&mut bus, 100).outcome,
            StepOutcome::Committed { .. }
        ));
        cpu.d[2] = 0;
        assert!(matches!(
            cpu.step(&mut bus, 110).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.d[2], 0xBEEF);

        // 9. ST.B and LD.BU at 0x7000_001D (odd byte address is legal)
        cpu.pc = 0x8000_0010;
        cpu.a[3] = 0x7000_001D;
        cpu.d[2] = 0x5A;
        assert!(matches!(
            cpu.step(&mut bus, 120).outcome,
            StepOutcome::Committed { .. }
        ));
        cpu.d[2] = 0;
        assert!(matches!(
            cpu.step(&mut bus, 130).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.d[2], 0x5A);
    }

    #[test]
    fn stage2a_bitfield_bo_ldmst_64bit_and_accum_cond_instructions() {
        // Test newly added Stage 2a instructions:
        // 0x00: 0x2221_3057 -> imask %e2, %d3, %d2, 1 (pos=d2, width=1)
        // 0x04: 0x0840_3249 -> ldmst [%a3]0, %e2 (op1=0x49, op2=0x21<<22, a=2, b=3, off10=0)
        // 0x08: 0x0940_3289 -> st.d [%a3]0, %e2  (op1=0x89, op2=0x25<<22, a=2, b=3, off10=0)
        // 0x0C: 0x0940_3409 -> ld.d %e4, [%a3]0  (op1=0x09, op2=0x25<<22, a=4, b=3, off10=0)
        // 0x10: 0x6800_200B -> mov %e6, %d2      (op1=0x0B, op2=0x80, c=6, b=2, sign-extend 32->64)
        // 0x14: 0x8500_048B -> or.ne %d8, %d4, 0 (op1=0x8B, op2=0x28, c=8, a=4, const9=0)
        let mut code = Vec::new();
        code.extend_from_slice(&0x2221_3057u32.to_le_bytes()); // imask %e2, %d3, %d2, 1
        code.extend_from_slice(&0x0840_3249u32.to_le_bytes()); // ldmst [%a3]0, %e2
        code.extend_from_slice(&0x0940_3289u32.to_le_bytes()); // st.d [%a3]0, %e2
        code.extend_from_slice(&0x0940_3409u32.to_le_bytes()); // ld.d %e4, [%a3]0
        code.extend_from_slice(&0x6800_200Bu32.to_le_bytes()); // mov %e6, %d2 (MOVS_64)
        code.extend_from_slice(&0x8500_048Bu32.to_le_bytes()); // or.ne %d8, %d4, 0

        let mut bus = FlatRamBus::new(0x8000_0000, code, 0x7000_0000, 0x100);
        let ctx = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 0);
        bus.write_u32(&ctx, 0x7000_0010, 0xAAAA_0000).unwrap();

        let mut cpu = TriCoreCpu::new(0);
        cpu.pc = 0x8000_0000;
        cpu.a[3] = 0x7000_0010;
        cpu.d[2] = 5; // pos = 5
        cpu.d[3] = 1; // val = 1

        // 1. imask %e2, %d3, %d2, 1 -> d2 = 1 << 5 = 0x20, d3 = 1 << 5 = 0x20
        assert!(matches!(
            cpu.step(&mut bus, 0).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.d[2], 0x20);
        assert_eq!(cpu.d[3], 0x20);

        // 2. ldmst [%a3]0, %e2 -> RAM[0x7000_0010] = (0xAAAA_0000 & !0x20) | 0x20 = 0xAAAA_0020
        assert!(matches!(
            cpu.step(&mut bus, 10).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(bus.read_u32(&ctx, 0x7000_0010).unwrap(), 0xAAAA_0020);

        // 3. st.d [%a3]0, %e2 & ld.d %e4, [%a3]0
        cpu.d[2] = 0x8000_1234;
        cpu.d[3] = 0xCAFE_BABE;
        assert!(matches!(
            cpu.step(&mut bus, 20).outcome,
            StepOutcome::Committed { .. }
        ));
        assert!(matches!(
            cpu.step(&mut bus, 30).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.d[4], 0x8000_1234);
        assert_eq!(cpu.d[5], 0xCAFE_BABE);

        // 4. mov %e6, %d2 (MOVS_64): sign-extends 0x8000_1234 -> d6=0x8000_1234, d7=0xFFFF_FFFF
        assert!(matches!(
            cpu.step(&mut bus, 40).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.d[6], 0x8000_1234);
        assert_eq!(cpu.d[7], 0xFFFF_FFFF);

        // 5. or.ne %d8, %d4, 0: d8 was 0x1234_5670, d4 != 0 -> sets bit 0, preserves upper bits
        cpu.d[8] = 0x1234_5670;
        assert!(matches!(
            cpu.step(&mut bus, 50).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.d[8], 0x1234_5671);
    }

    #[test]
    fn ftoi_and_ftou_honor_psw_rounding_mode() {
        // RR format (op1 = 0x4B): op2e = (((raw >> 16) & 3) << 8) | ((raw >> 20) & 0xFF)
        // FTOI: op2e = 0x110; FTOU: op2e = 0x112
        let ftoi_raw: u32 = (2 << 28) | (0x10 << 20) | (1 << 16) | (1 << 8) | 0x4B;
        let ftou_raw: u32 = (3 << 28) | (0x12 << 20) | (1 << 16) | (1 << 8) | 0x4B;
        let mut code = Vec::new();
        code.extend_from_slice(&ftoi_raw.to_le_bytes());
        code.extend_from_slice(&ftou_raw.to_le_bytes());
        let mut bus = FlatRamBus::new(0x8000_0000, code, 0x7000_0000, 0x100);
        let mut cpu = TriCoreCpu::new(0);

        // 1.25f across all 4 PSW.RM[25:24] modes: RN(0)->1, RP(1)->2, RM(2)->1, RZ(3)->1
        for (rm, exp_i, exp_u) in [(0u32, 1i32, 1u32), (1, 2, 2), (2, 1, 1), (3, 1, 1)] {
            cpu.pc = 0x8000_0000;
            cpu.psw = (cpu.psw & !PSW_RM_MASK) | (rm << 24);
            cpu.d[1] = 1.25_f32.to_bits();
            assert!(matches!(
                cpu.step(&mut bus, 0).outcome,
                StepOutcome::Committed { .. }
            ));
            assert_eq!(cpu.d[2] as i32, exp_i, "FTOI(1.25) with RM={rm}");
            assert!(matches!(
                cpu.step(&mut bus, 10).outcome,
                StepOutcome::Committed { .. }
            ));
            assert_eq!(cpu.d[3], exp_u, "FTOU(1.25) with RM={rm}");
        }

        // -1.25f across all 4 PSW.RM[25:24] modes: RN(0)->-1, RP(1)->-1, RM(2)->-2, RZ(3)->-1
        for (rm, exp_i) in [(0u32, -1i32), (1, -1), (2, -2), (3, -1)] {
            cpu.pc = 0x8000_0000;
            cpu.psw = (cpu.psw & !PSW_RM_MASK) | (rm << 24);
            cpu.d[1] = (-1.25_f32).to_bits();
            assert!(matches!(
                cpu.step(&mut bus, 20).outcome,
                StepOutcome::Committed { .. }
            ));
            assert_eq!(cpu.d[2] as i32, exp_i, "FTOI(-1.25) with RM={rm}");
        }

        // PSW FPU flags vs locked QEMU (RM=1, initial PSW=0x0100_0B80):
        // 1. FTOI(1.25) -> 2, PSW = 0x8500_0B80 (FS | FX)
        cpu.pc = 0x8000_0000;
        cpu.psw = 0x0100_0B80;
        cpu.d[1] = 1.25_f32.to_bits();
        assert!(matches!(
            cpu.step(&mut bus, 30).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.d[2], 2);
        assert_eq!(cpu.psw, 0x8500_0B80);

        // 2. FTOI(2.0) -> 2, clears FS (bit 31) while preserving sticky FX (bit 26)
        cpu.pc = 0x8000_0000;
        cpu.d[1] = 2.0_f32.to_bits();
        assert!(matches!(
            cpu.step(&mut bus, 40).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.d[2], 2);
        assert_eq!(cpu.psw, 0x0500_0B80);

        // 3. FTOI(2.0) from clean PSW -> 2, PSW stays 0x0100_0B80
        cpu.pc = 0x8000_0000;
        cpu.psw = 0x0100_0B80;
        cpu.d[1] = 2.0_f32.to_bits();
        assert!(matches!(
            cpu.step(&mut bus, 50).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.d[2], 2);
        assert_eq!(cpu.psw, 0x0100_0B80);

        // 4. FTOI(+Inf) -> i32::MAX (0x7FFF_FFFF), PSW = 0xC100_0B80 (FS | FI, no FX)
        cpu.pc = 0x8000_0000;
        cpu.psw = 0x0100_0B80;
        cpu.d[1] = f32::INFINITY.to_bits();
        assert!(matches!(
            cpu.step(&mut bus, 60).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.d[2], i32::MAX as u32);
        assert_eq!(cpu.psw, 0xC100_0B80);

        // 5. FTOI(-Inf) -> i32::MIN (0x8000_0000), PSW = 0xC100_0B80 (FS | FI, no FX)
        cpu.pc = 0x8000_0000;
        cpu.psw = 0x0100_0B80;
        cpu.d[1] = f32::NEG_INFINITY.to_bits();
        assert!(matches!(
            cpu.step(&mut bus, 70).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.d[2], i32::MIN as u32);
        assert_eq!(cpu.psw, 0xC100_0B80);

        // 6. FTOI(NaN) -> 0, PSW = 0xC100_0B80 (FS | FI, no FX)
        cpu.pc = 0x8000_0000;
        cpu.psw = 0x0100_0B80;
        cpu.d[1] = f32::NAN.to_bits();
        assert!(matches!(
            cpu.step(&mut bus, 80).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.d[2], 0);
        assert_eq!(cpu.psw, 0xC100_0B80);

        // 7. FTOU(-0.25) -> 0, PSW = 0xC100_0B80 (FS | FI, no FX)
        cpu.pc = 0x8000_0004;
        cpu.psw = 0x0100_0B80;
        cpu.d[1] = (-0.25_f32).to_bits();
        assert!(matches!(
            cpu.step(&mut bus, 90).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.d[3], 0);
        assert_eq!(cpu.psw, 0xC100_0B80);
    }

    #[test]
    fn ftoiz_and_ftouz_set_fx_alongside_fi_on_invalid_inputs() {
        // FTOIZ: op2e = 0x113; FTOUZ: op2e = 0x117
        let ftoiz_raw: u32 = (2 << 28) | (0x13 << 20) | (1 << 16) | (1 << 8) | 0x4B;
        let ftouz_raw: u32 = (3 << 28) | (0x17 << 20) | (1 << 16) | (1 << 8) | 0x4B;
        let mut code = Vec::new();
        code.extend_from_slice(&ftoiz_raw.to_le_bytes());
        code.extend_from_slice(&ftouz_raw.to_le_bytes());
        let mut bus = FlatRamBus::new(0x8000_0000, code, 0x7000_0000, 0x100);
        let mut cpu = TriCoreCpu::new(0);

        // Normal exact & fractional cases (RM=1 should NOT affect round-to-zero instructions)
        for (bits, exp_i, exp_psw) in [
            (2.0_f32.to_bits(), 2u32, 0x0100_0B80u32),
            (1.75_f32.to_bits(), 1u32, 0x8500_0B80u32),
            ((-1.75_f32).to_bits(), (-1i32) as u32, 0x8500_0B80u32),
            (f32::INFINITY.to_bits(), i32::MAX as u32, 0xC500_0B80u32),
            (f32::NEG_INFINITY.to_bits(), i32::MIN as u32, 0xC500_0B80u32),
            (f32::NAN.to_bits(), 0u32, 0xC500_0B80u32),
            (3.0e9_f32.to_bits(), i32::MAX as u32, 0xC500_0B80u32),
            ((-3.0e9_f32).to_bits(), i32::MIN as u32, 0xC500_0B80u32),
        ] {
            cpu.pc = 0x8000_0000;
            cpu.psw = 0x0100_0B80;
            cpu.d[1] = bits;
            assert!(matches!(
                cpu.step(&mut bus, 0).outcome,
                StepOutcome::Committed { .. }
            ));
            assert_eq!(cpu.d[2], exp_i, "FTOIZ(0x{bits:08X})");
            assert_eq!(cpu.psw, exp_psw, "FTOIZ PSW(0x{bits:08X})");
        }

        for (bits, exp_u, exp_psw) in [
            (2.0_f32.to_bits(), 2u32, 0x0100_0B80u32),
            (1.75_f32.to_bits(), 1u32, 0x8500_0B80u32),
            ((-0.25_f32).to_bits(), 0u32, 0xC500_0B80u32),
            ((-1.0_f32).to_bits(), 0u32, 0xC500_0B80u32),
            (f32::INFINITY.to_bits(), u32::MAX, 0xC500_0B80u32),
            (f32::NEG_INFINITY.to_bits(), 0u32, 0xC500_0B80u32),
            (f32::NAN.to_bits(), 0u32, 0xC500_0B80u32),
            (5.0e9_f32.to_bits(), u32::MAX, 0xC500_0B80u32),
        ] {
            cpu.pc = 0x8000_0004;
            cpu.psw = 0x0100_0B80;
            cpu.d[1] = bits;
            assert!(matches!(
                cpu.step(&mut bus, 10).outcome,
                StepOutcome::Committed { .. }
            ));
            assert_eq!(cpu.d[3], exp_u, "FTOUZ(0x{bits:08X})");
            assert_eq!(cpu.psw, exp_psw, "FTOUZ PSW(0x{bits:08X})");
        }
    }

    #[test]
    fn double_word_store_oob_faults_atomically_without_mutating_low_word() {
        // 0x00: st.d [%a3]0, %e2 -> 0x0940_3289
        let code = 0x0940_3289u32.to_le_bytes().to_vec();
        let mut bus = FlatRamBus::new(0x8000_0000, code, 0x7000_0000, 0x100);
        let ctx = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 0);
        bus.write_u32(&ctx, 0x7000_00FC, 0x1122_3344).unwrap();

        let mut cpu = TriCoreCpu::new(0);
        cpu.pc = 0x8000_0000;
        cpu.a[3] = 0x7000_00FC;
        cpu.d[2] = 0xDEAD_BEEF;
        cpu.d[3] = 0xCAFE_BABE;
        assert!(matches!(
            cpu.step(&mut bus, 0).outcome,
            StepOutcome::BusFault {
                pc: 0x8000_0000,
                ..
            }
        ));
        assert_eq!(cpu.pc, 0x8000_0000);
        assert_eq!(bus.read_u32(&ctx, 0x7000_00FC).unwrap(), 0x1122_3344);
    }

    #[test]
    fn irq_entry_bisr_rslcx_rfe_round_trip_and_biv_vss_modes() {
        // Code at 0x8000_0000:
        //   0x00: disable %d2       -> (0x0F << 22) | (2 << 8) | 0x0D = 0x03C0_020D
        //   0x04: restore %d2       -> (0x0E << 22) | (2 << 8) | 0x0D = 0x0380_020D
        //   0x08: nop16             -> 0x0000
        // Vector at 0x8000_0100 + (3 << 5) = 0x8000_0160 (32-byte spacing, SRPN=3):
        //   0x160: bisr 0x13 (16b)  -> 0x13E0
        //   0x162: rslcx            -> 0x0240_000D
        //   0x166: rfe16            -> 0x8000
        let mut rom = vec![0u8; 0x200];
        rom[0x00..0x04].copy_from_slice(&0x03C0_020Du32.to_le_bytes());
        rom[0x04..0x08].copy_from_slice(&0x0380_020Du32.to_le_bytes());
        rom[0x08..0x0A].copy_from_slice(&0x0000u16.to_le_bytes());
        rom[0x160..0x162].copy_from_slice(&0x13E0u16.to_le_bytes());
        rom[0x162..0x166].copy_from_slice(&0x0240_000Du32.to_le_bytes());
        rom[0x166..0x168].copy_from_slice(&0x8000u16.to_le_bytes());

        let mut bus = FlatRamBus::new(0x8000_0000, rom, 0x7000_0000, 0x400);
        let ctx = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 0);
        // 4 CSAs at 0x7000_0000, 0x40, 0x80, 0xC0
        let link0 = csa_link_from_ea(0x7000_0000);
        let link1 = csa_link_from_ea(0x7000_0040);
        let link2 = csa_link_from_ea(0x7000_0080);
        let link3 = csa_link_from_ea(0x7000_00C0);
        bus.write_u32(&ctx, 0x7000_0000, link1).unwrap();
        bus.write_u32(&ctx, 0x7000_0040, link2).unwrap();
        bus.write_u32(&ctx, 0x7000_0080, link3).unwrap();
        bus.write_u32(&ctx, 0x7000_00C0, 0).unwrap();

        let mut cpu = TriCoreCpu::new(0);
        cpu.pc = 0x8000_0000;
        cpu.biv = 0x8000_0100; // VSS=0 (32-byte spacing)
        cpu.isp = 0x7000_0380;
        cpu.a[10] = 0x7000_0300; // user stack
        cpu.psw = 0x0000_0980; // Supervisor, IS=0, GW=1, CDE=1
        cpu.icr = ICR_IE_BIT | 1; // IE=1, CCPN=1
        cpu.fcx = link0;
        cpu.lcx = link3;
        cpu.d[4] = 0xCAFE_BABE;

        // 1. `disable %d2` captures IE=1 into d[2] and clears ICR.IE
        assert!(matches!(
            cpu.step(&mut bus, 10).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.d[2], 1);
        assert!(!cpu.can_accept_irq(3));

        // 2. `restore %d2` restores ICR.IE=1
        assert!(matches!(
            cpu.step(&mut bus, 20).outcome,
            StepOutcome::Committed { .. }
        ));
        assert!(!cpu.can_accept_irq(0)); // SRPN=0 never accepted
        assert!(!cpu.can_accept_irq(1)); // priority == CCPN not accepted
        assert!(cpu.can_accept_irq(3));

        // 3. Hardware IRQ entry (priority=3) saves Upper Context, switches A10->ISP, sets PSW.IS=1,
        // clears ICR.IE, sets ICR.CCPN=3, jumps to 0x8000_0160
        let taken = cpu.take_irq(&mut bus, 30, 3).unwrap();
        assert_eq!(
            taken,
            IrqTakeOutcome::Taken {
                from_pc: 0x8000_0008,
                vector_pc: 0x8000_0160,
                fcd: false,
            }
        );
        assert_eq!(cpu.pc, 0x8000_0160);
        assert_eq!(cpu.a[10], 0x7000_0380); // switched to ISP because PSW.IS was 0
        assert_eq!(cpu.a[11], 0x8000_0008);
        assert_ne!(cpu.psw & PSW_IS, 0);
        assert_eq!(cpu.icr & (ICR_IE_BIT | ICR_CCPN_MASK), 3);

        // 4. `bisr 0x13` saves Lower Context, sets ICR.IE=1 and ICR.CCPN=0x13
        assert!(matches!(
            cpu.step(&mut bus, 40).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.icr & (ICR_IE_BIT | ICR_CCPN_MASK), ICR_IE_BIT | 0x13);
        assert_eq!(cpu.pcxi & PCXI_UL_BIT, 0); // lower context on top
        cpu.d[4] = 0x1234_5678;

        // 5. `rslcx` restores Lower Context (d[4] back to 0xCAFE_BABE)
        assert!(matches!(
            cpu.step(&mut bus, 50).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.d[4], 0xCAFE_BABE);

        // 6. `rfe16` restores Upper Context, A10, PSW.IS=0, ICR (IE=1, CCPN=1), returns to 0x8000_0008
        assert!(matches!(
            cpu.step(&mut bus, 60).outcome,
            StepOutcome::Committed { .. }
        ));
        assert_eq!(cpu.pc, 0x8000_0008);
        assert_eq!(cpu.a[10], 0x7000_0300);
        assert_eq!(cpu.psw & PSW_IS, 0);
        assert_eq!(cpu.icr & (ICR_IE_BIT | ICR_CCPN_MASK), ICR_IE_BIT | 1);
        assert_eq!(cpu.fcx, link0);
        assert_eq!(
            cpu.take_last_rfe(),
            Some(IrqReturnEvent {
                now_ns: 60,
                from_pc: 0x8000_0166,
                return_pc: 0x8000_0008,
                prev_ccpn: 0x13,
                new_ccpn: 1,
            })
        );

        // 7. Verify BIV.VSS=1 (8-byte spacing) and already-on-IS preserves A10
        cpu.biv = 0x8000_0101;
        cpu.psw |= PSW_IS;
        cpu.a[10] = 0x7000_0340;
        let taken_vss = cpu.take_irq(&mut bus, 70, 5).unwrap();
        assert_eq!(
            taken_vss,
            IrqTakeOutcome::Taken {
                from_pc: 0x8000_0008,
                vector_pc: 0x8000_0128, // 0x8000_0100 | (5 << 3)
                fcd: false,
            }
        );
        assert_eq!(cpu.a[10], 0x7000_0340); // preserved because PSW.IS was already 1
    }
}
