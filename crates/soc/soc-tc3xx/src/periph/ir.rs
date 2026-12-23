use sim_core::{
    AccessCtx, AccessWidth, BusError, BusErrorKind, IrqController, IrqEvent, IrqEventKind,
    MmioDevice, PendingIrq,
};

use super::scu::{check_mmio_width, width_mask};

/// TC375 Interrupt Router (INT) register window (`0xF003_7000..0xF003_8000`).
pub const IR_INT_BASE: u32 = 0xF003_7000;
pub const IR_INT_SIZE: u32 = 0x1000;

/// TC375 Service Request Control (SRC) register window (`0xF003_8000..0xF003_A000`).
pub const IR_SRC_BASE: u32 = 0xF003_8000;
pub const IR_SRC_SIZE: u32 = 0x2000;

/// Number of TC375 SRC service request nodes covered by the `0xF003_8000..0xF003_A000` window.
pub const TC375_NUM_SRNS: usize = (IR_SRC_SIZE as usize) / 4;

/// TC375 SRC SRN indices (`addr = IR_SRC_BASE + srn * 4`).
pub const SRC_ASCLIN0_TX: u16 = 0x14; // 0xF003_8050
pub const SRC_ASCLIN0_RX: u16 = 0x15; // 0xF003_8054
pub const SRC_ASCLIN0_ERR: u16 = 0x16; // 0xF003_8058
pub const SRC_STM0_SR0: u16 = 0xC0; // 0xF003_8300
pub const SRC_STM0_SR1: u16 = 0xC1; // 0xF003_8304

/// TC3xx INT module ID (`IR` module number `0x00B9`, type `0xC0`, rev `0x13`).
pub const IR_INT_MOD_ID: u32 = 0x00B9_C013;

// TC3xx SRC bit definitions
pub const SRC_SRPN_MASK: u32 = 0xFF;
pub const SRC_SRE_BIT: u32 = 1 << 10;
pub const SRC_TOS_SHIFT: u32 = 11;
pub const SRC_TOS_MASK: u32 = 0x7 << SRC_TOS_SHIFT;
pub const SRC_SRR_BIT: u32 = 1 << 24;
pub const SRC_CLRR_BIT: u32 = 1 << 25;
pub const SRC_SETR_BIT: u32 = 1 << 26;
pub const SRC_IOV_BIT: u32 = 1 << 27;
pub const SRC_IOVCLR_BIT: u32 = 1 << 28;
pub const SRC_SWS_BIT: u32 = 1 << 29;
pub const SRC_SWSCLR_BIT: u32 = 1 << 30;

/// Writable persistent configuration bits of a TC3xx SRC register (`ECC`/`TOS`/`SRE`/`SRPN`).
const SRC_RW_MASK: u32 = 0x003F_3CFF;

/// TC375 Type-of-Service (TOS) target encoding:
/// `0 = CPU0`, `1 = DMA`, `2 = CPU1`, `3 = CPU2`.
pub const TOS_CPU0: u8 = 0;
pub const TOS_DMA: u8 = 1;
pub const TOS_CPU1: u8 = 2;
pub const TOS_CPU2: u8 = 3;

/// Maps a TC375 CPU core index (`0..=2`) to its architectural IR `TOS` code.
/// Note that `TOS = 1` is DMA, NOT CPU 1.
#[must_use]
pub const fn cpu_id_to_tos(cpu_id: u8) -> Option<u8> {
    match cpu_id {
        0 => Some(TOS_CPU0),
        1 => Some(TOS_CPU1),
        2 => Some(TOS_CPU2),
        _ => None,
    }
}

/// Maps a TC375 IR `TOS` code back to a CPU core index (`None` for DMA or reserved codes).
#[must_use]
pub const fn tos_to_cpu_id(tos: u8) -> Option<u8> {
    match tos {
        TOS_CPU0 => Some(0),
        TOS_CPU1 => Some(1),
        TOS_CPU2 => Some(2),
        _ => None,
    }
}

/// TC375 Interrupt Router (`IR`): manages `SRC_*` service request nodes, per-TOS arbitration,
/// `LWSR`/`LASR` status snapshots, and `IrqController` query/acknowledge semantics.
#[derive(Debug, Clone)]
pub struct InterruptRouter {
    src_regs: Vec<u32>,
    lwsr: [u32; 8],
    lasr: [u32; 8],
}

impl InterruptRouter {
    #[must_use]
    pub fn new() -> Self {
        Self {
            src_regs: vec![0u32; TC375_NUM_SRNS],
            lwsr: [0u32; 8],
            lasr: [0u32; 8],
        }
    }

    /// Reads raw SRC register value for `srn`.
    #[must_use]
    pub fn src_reg(&self, srn: u16) -> u32 {
        self.src_regs.get(usize::from(srn)).copied().unwrap_or(0)
    }

    /// Reads Latest Winning Service Request (`LWSR`) for `tos` (`0..8`).
    #[must_use]
    pub fn lwsr(&self, tos: u8) -> u32 {
        self.lwsr.get(usize::from(tos)).copied().unwrap_or(0)
    }

    /// Reads Latest Acknowledged Service Request (`LASR`) for `tos` (`0..8`).
    #[must_use]
    pub fn lasr(&self, tos: u8) -> u32 {
        self.lasr.get(usize::from(tos)).copied().unwrap_or(0)
    }

    fn apply_src_write_word(&mut self, srn: usize, value: u32) {
        let old = self.src_regs[srn];
        let mut next = (old & !SRC_RW_MASK) | (value & SRC_RW_MASK);

        let setr = (value & SRC_SETR_BIT) != 0;
        let clrr = (value & SRC_CLRR_BIT) != 0;
        if setr && !clrr {
            if (old & SRC_SRR_BIT) != 0 {
                next |= SRC_IOV_BIT;
            }
            next |= SRC_SRR_BIT | SRC_SWS_BIT;
        } else if clrr && !setr {
            next &= !SRC_SRR_BIT;
        }

        if (value & SRC_IOVCLR_BIT) != 0 {
            next &= !SRC_IOV_BIT;
        }
        if (value & SRC_SWSCLR_BIT) != 0 {
            next &= !SRC_SWS_BIT;
        }

        self.src_regs[srn] = next;
        self.recompute_lwsr();
    }

    /// Packs TC3xx `INT_LWSR_x` (`with_stat = true`, §16.6.2.1) or `INT_LASR_x` (`with_stat = false`, §16.6.2.2):
    /// `PN[7:0]`, `ECC[13:8]` (from `SRC.ECC[21:16]`), `ID[26:16]`, and optional `STAT[31]` (reserved `0` in `LASR`).
    #[inline]
    const fn pack_tc3x_winner(id: u16, src_reg: u32, with_stat: bool) -> u32 {
        let pn = src_reg & SRC_SRPN_MASK;
        let ecc = (src_reg >> 16) & 0x3F;
        let stat = if with_stat { 1u32 << 31 } else { 0 };
        stat | (((id as u32) & 0x7FF) << 16) | (ecc << 8) | pn
    }

    fn recompute_lwsr(&mut self) {
        let mut best_id = [u16::MAX; 8];
        let mut best_prio = [0u8; 8];

        for (idx, &reg) in self.src_regs.iter().enumerate() {
            if (reg & (SRC_SRE_BIT | SRC_SRR_BIT)) != (SRC_SRE_BIT | SRC_SRR_BIT) {
                continue;
            }
            let tos = ((reg & SRC_TOS_MASK) >> SRC_TOS_SHIFT) as usize;
            let prio = (reg & SRC_SRPN_MASK) as u8;
            // CPU targets never arbitrate SRPN == 0; DMA (TOS=1) uses SRPN as channel ID (0..127).
            if tos != usize::from(TOS_DMA) && prio == 0 {
                continue;
            }
            if tos < 8 && (best_id[tos] == u16::MAX || prio > best_prio[tos]) {
                best_id[tos] = idx as u16;
                best_prio[tos] = prio;
            }
        }

        for (tos, &id) in best_id.iter().enumerate() {
            if id == u16::MAX {
                self.lwsr[tos] = 0;
            } else {
                self.lwsr[tos] = Self::pack_tc3x_winner(id, self.src_regs[usize::from(id)], true);
            }
        }
    }

    /// Handles MMIO read on the `INT` register window (`0xF003_7000..0xF003_8000`).
    pub fn read_int(
        &mut self,
        ctx: &AccessCtx,
        offset: u32,
        width: AccessWidth,
    ) -> Result<u64, BusError> {
        check_mmio_width(ctx, IR_INT_BASE, offset, width, "IR_INT")?;
        let word_off = offset & !3;
        let val: u32 = if word_off == 0x0008 {
            IR_INT_MOD_ID
        } else if (0x0200..0x0280).contains(&word_off) {
            let x = ((word_off - 0x0200) / 0x10) as usize;
            let sub = (word_off - 0x0200) % 0x10;
            match sub {
                0x0 => self.lwsr[x],
                0x4 => self.lasr[x],
                _ => {
                    return Err(BusError::new(
                        BusErrorKind::Unmapped,
                        ctx,
                        IR_INT_BASE + offset,
                        Some(IR_INT_BASE + offset),
                        width,
                        Some("IR_INT"),
                        format!("unimplemented IR_INT register read at offset 0x{offset:03X}"),
                    ));
                }
            }
        } else {
            return Err(BusError::new(
                BusErrorKind::Unmapped,
                ctx,
                IR_INT_BASE + offset,
                Some(IR_INT_BASE + offset),
                width,
                Some("IR_INT"),
                format!("unimplemented IR_INT register read at offset 0x{offset:03X}"),
            ));
        };
        let shift = (offset & 3) * 8;
        Ok((u64::from(val) >> shift) & width_mask(width))
    }

    /// Handles MMIO write on the `INT` register window (`0xF003_7000..0xF003_8000`).
    pub fn write_int(
        &mut self,
        ctx: &AccessCtx,
        offset: u32,
        width: AccessWidth,
        _value: u64,
    ) -> Result<(), BusError> {
        check_mmio_width(ctx, IR_INT_BASE, offset, width, "IR_INT")?;
        Err(BusError::new(
            BusErrorKind::ReadOnly,
            ctx,
            IR_INT_BASE + offset,
            Some(IR_INT_BASE + offset),
            width,
            Some("IR_INT"),
            format!("IR_INT register at offset 0x{offset:03X} is read-only or unimplemented"),
        ))
    }

    /// Handles MMIO read on the `SRC` register window (`0xF003_8000..0xF003_A000`).
    pub fn read_src(
        &mut self,
        ctx: &AccessCtx,
        offset: u32,
        width: AccessWidth,
    ) -> Result<u64, BusError> {
        check_mmio_width(ctx, IR_SRC_BASE, offset, width, "IR_SRC")?;
        let srn = (offset >> 2) as usize;
        if srn >= self.src_regs.len() {
            return Err(BusError::new(
                BusErrorKind::OutOfBounds,
                ctx,
                IR_SRC_BASE + offset,
                Some(IR_SRC_BASE + offset),
                width,
                Some("IR_SRC"),
                format!("SRC index {srn} out of range"),
            ));
        }
        let val = self.src_regs[srn];
        let shift = (offset & 3) * 8;
        Ok((u64::from(val) >> shift) & width_mask(width))
    }

    /// Handles MMIO write on the `SRC` register window (`0xF003_8000..0xF003_A000`).
    pub fn write_src(
        &mut self,
        ctx: &AccessCtx,
        offset: u32,
        width: AccessWidth,
        value: u64,
    ) -> Result<(), BusError> {
        check_mmio_width(ctx, IR_SRC_BASE, offset, width, "IR_SRC")?;
        let srn = (offset >> 2) as usize;
        if srn >= self.src_regs.len() {
            return Err(BusError::new(
                BusErrorKind::OutOfBounds,
                ctx,
                IR_SRC_BASE + offset,
                Some(IR_SRC_BASE + offset),
                width,
                Some("IR_SRC"),
                format!("SRC index {srn} out of range"),
            ));
        }
        let word_val = if width == AccessWidth::U32 && (offset & 3) == 0 {
            value as u32
        } else {
            let cur = self.src_regs[srn];
            let shift = (offset & 3) * 8;
            let mask = (width_mask(width) as u32) << shift;
            (cur & !mask) | (((value as u32) << shift) & mask)
        };
        self.apply_src_write_word(srn, word_val);
        Ok(())
    }

    /// Explicit atomic `LDMST` on TC375 `SRC` registers (used by iLLD bitfield helpers).
    pub fn atomic_ldmst_src(
        &mut self,
        ctx: &AccessCtx,
        offset: u32,
        value: u32,
        mask: u32,
    ) -> Result<(), BusError> {
        if (offset & 3) != 0 {
            return Err(BusError::new(
                BusErrorKind::UnsupportedWidth,
                ctx,
                IR_SRC_BASE + offset,
                Some(IR_SRC_BASE + offset),
                AccessWidth::U32,
                Some("IR_SRC"),
                format!("unaligned atomic LDMST on IR_SRC at offset 0x{offset:03X}"),
            ));
        }
        let srn = (offset >> 2) as usize;
        if srn >= self.src_regs.len() {
            return Err(BusError::new(
                BusErrorKind::OutOfBounds,
                ctx,
                IR_SRC_BASE + offset,
                Some(IR_SRC_BASE + offset),
                AccessWidth::U32,
                Some("IR_SRC"),
                format!("SRC index {srn} out of range"),
            ));
        }
        let cur = self.src_regs[srn];
        let merged = (cur & !mask) | (value & mask);
        self.apply_src_write_word(srn, merged);
        Ok(())
    }
}

impl Default for InterruptRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl IrqController for InterruptRouter {
    fn submit_event(&mut self, event: IrqEvent) {
        let raised = match event.kind {
            IrqEventKind::Pulse => true,
            IrqEventKind::Level(high) => high,
        };
        if !raised {
            return;
        }
        let srn = usize::from(event.id);
        if srn >= self.src_regs.len() {
            return;
        }
        let mut reg = self.src_regs[srn];
        if (reg & SRC_SRR_BIT) != 0 {
            reg |= SRC_IOV_BIT;
        }
        reg |= SRC_SRR_BIT;
        self.src_regs[srn] = reg;
        self.recompute_lwsr();
    }

    fn pending_for_cpu(&self, cpu_id: u8) -> Option<PendingIrq> {
        let tos = usize::from(cpu_id_to_tos(cpu_id)?);
        let lwsr = self.lwsr[tos];
        if (lwsr & (1 << 31)) == 0 {
            return None;
        }
        let priority = (lwsr & 0xFF) as u8;
        if priority == 0 {
            return None;
        }
        let id = ((lwsr >> 16) & 0x7FF) as u16;
        Some(PendingIrq { id, priority })
    }

    fn acknowledge(&mut self, cpu_id: u8, id: u16) {
        let Some(tos) = cpu_id_to_tos(cpu_id) else {
            return;
        };
        let tos_idx = usize::from(tos);
        let srn = usize::from(id);
        if srn >= self.src_regs.len() {
            return;
        }
        // TC3xx UM §16.6.2.2: INT_LASR_x records ID[26:16], ECC[13:8], PN[7:0]; bit 31 is reserved (0).
        self.lasr[tos_idx] = Self::pack_tc3x_winner(id, self.src_regs[srn], false);
        self.src_regs[srn] &= !SRC_SRR_BIT;
        self.recompute_lwsr();
    }
}

/// Thin `MmioDevice` adapter for the `IR_INT` window (`0xF003_7000`).
pub struct IrIntWindow<'a>(pub &'a mut InterruptRouter);

impl MmioDevice for IrIntWindow<'_> {
    fn name(&self) -> &'static str {
        "IR_INT"
    }

    fn read(&mut self, ctx: &AccessCtx, offset: u32, width: AccessWidth) -> Result<u64, BusError> {
        self.0.read_int(ctx, offset, width)
    }

    fn write(
        &mut self,
        ctx: &AccessCtx,
        offset: u32,
        width: AccessWidth,
        value: u64,
    ) -> Result<(), BusError> {
        self.0.write_int(ctx, offset, width, value)
    }
}

/// Thin `MmioDevice` adapter for the `IR_SRC` window (`0xF003_8000`).
pub struct IrSrcWindow<'a>(pub &'a mut InterruptRouter);

impl MmioDevice for IrSrcWindow<'_> {
    fn name(&self) -> &'static str {
        "IR_SRC"
    }

    fn read(&mut self, ctx: &AccessCtx, offset: u32, width: AccessWidth) -> Result<u64, BusError> {
        self.0.read_src(ctx, offset, width)
    }

    fn write(
        &mut self,
        ctx: &AccessCtx,
        offset: u32,
        width: AccessWidth,
        value: u64,
    ) -> Result<(), BusError> {
        self.0.write_src(ctx, offset, width, value)
    }

    fn atomic_ldmst(
        &mut self,
        ctx: &AccessCtx,
        offset: u32,
        value: u32,
        mask: u32,
    ) -> Result<(), BusError> {
        self.0.atomic_ldmst_src(ctx, offset, value, mask)
    }
}
