use std::collections::VecDeque;

use sim_core::{
    AccessCtx, AccessWidth, BusError, BusErrorKind, IrqEvent, IrqEventKind, IrqSink, MmioDevice,
    UartTxEvent,
};

use super::ir::{SRC_ASCLIN0_ERR, SRC_ASCLIN0_RX, SRC_ASCLIN0_TX};
use super::scu::{check_mmio_width, width_mask};

/// TC375 ASCLIN0 base address and window size (`0xF000_0600..0xF000_0700`).
pub const ASCLIN0_BASE: u32 = 0xF000_0600;
pub const ASCLIN_SIZE: u32 = 0x100;

/// TC375 ASCLIN module ID (`0x0041_C014`).
const ASCLIN_ID_VALUE: u32 = 0x0041_C014;

/// Hardware FIFO depth (16 bytes for both TX and RX).
pub const ASCLIN_HW_FIFO_DEPTH: usize = 16;

// CLC bits
const CLC_DISR: u32 = 1 << 0;
const CLC_DISS: u32 = 1 << 1;
const CLC_EDIS: u32 = 1 << 3;

// IOCR bits
const IOCR_LB: u32 = 1 << 28;

// TXFIFOCON / RXFIFOCON bits
const FIFOCON_FLUSH: u32 = 1 << 0;
const FIFOCON_EN: u32 = 1 << 1;
const FIFOCON_FM_SHIFT: u32 = 4;
const FIFOCON_WIDTH_SHIFT: u32 = 6;
const FIFOCON_INTLEVEL_SHIFT: u32 = 8;
const FIFOCON_FILL_SHIFT: u32 = 16;
const FIFOCON_FILL_MASK: u32 = 0x1F << FIFOCON_FILL_SHIFT;

// FRAMECON bits
const FRAMECON_MODE_SHIFT: u32 = 16;
const FRAMECON_MODE_MASK: u32 = 0x3 << FRAMECON_MODE_SHIFT;
const FRAMECON_MODE_ASC: u32 = 1;
const FRAMECON_PEN: u32 = 1 << 30;

// CSR bits
const CSR_CLKSEL_MASK: u32 = 0x1F;
const CSR_CON_BIT: u32 = 1 << 31;

// FLAGS bits
pub const FLAGS_TH: u32 = 1 << 0;
pub const FLAGS_TR: u32 = 1 << 1;
pub const FLAGS_RH: u32 = 1 << 2;
pub const FLAGS_RR: u32 = 1 << 3;
pub const FLAGS_TC: u32 = 1 << 17;
pub const FLAGS_RFO: u32 = 1 << 26;
pub const FLAGS_RFU: u32 = 1 << 27;
pub const FLAGS_RFL: u32 = 1 << 28;
pub const FLAGS_TFO: u32 = 1 << 30;
pub const FLAGS_TFL: u32 = 1 << 31;

const ASCLIN_TX_INT_MASK: u32 = FLAGS_TH | FLAGS_TR | FLAGS_TFL;
const ASCLIN_RX_INT_MASK: u32 = FLAGS_RH | FLAGS_RR | FLAGS_RFL;
const ASCLIN_ERR_INT_MASK: u32 = FLAGS_TC | FLAGS_RFO | FLAGS_RFU | FLAGS_TFO;

const KRST_RST: u32 = 1 << 0;
const KRST_RSTSTAT: u32 = 1 << 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ActiveTxByte {
    byte: u8,
    remaining_ns: u64,
}

/// TC375 ASCLIN (UART/ASC) peripheral model with simulation-time TX FIFO shifting,
/// 16-byte TX/RX FIFOs, and decoupled `IrqEvent` emission.
#[derive(Debug, Clone)]
pub struct Asclin {
    pub channel: u8,
    pub base_addr: u32,
    pub tx_irq_id: u16,
    pub rx_irq_id: u16,
    pub err_irq_id: u16,

    pub clc: u32,
    pub iocr: u32,
    pub txfifocon: u32,
    pub rxfifocon: u32,
    pub bitcon: u32,
    pub framecon: u32,
    pub datcon: u32,
    pub brg: u32,
    pub brd: u32,
    pub lincon: u32,
    pub linbtimer: u32,
    pub linhtimer: u32,
    pub flags: u32,
    pub flagsenable: u32,
    pub csr: u32,
    pub ocs: u32,
    pub krst0: u32,
    pub krst1: u32,
    pub accen0: u32,
    pub accen1: u32,

    tx_fifo: VecDeque<u8>,
    rx_fifo: VecDeque<u8>,
    active_tx: Option<ActiveTxByte>,
    last_tick_ns: Option<u64>,
    pending_irqs: Vec<IrqEvent>,
    pending_tx_events: Vec<UartTxEvent>,
}

impl Asclin {
    #[must_use]
    pub fn new_asclin0() -> Self {
        Self::new(
            0,
            ASCLIN0_BASE,
            SRC_ASCLIN0_TX,
            SRC_ASCLIN0_RX,
            SRC_ASCLIN0_ERR,
        )
    }

    #[must_use]
    pub fn new(
        channel: u8,
        base_addr: u32,
        tx_irq_id: u16,
        rx_irq_id: u16,
        err_irq_id: u16,
    ) -> Self {
        Self {
            channel,
            base_addr,
            tx_irq_id,
            rx_irq_id,
            err_irq_id,
            // Disabled at reset (DISR=1, DISS=1); iLLD clears DISR and polls DISS==0.
            clc: CLC_DISR | CLC_DISS,
            iocr: 0,
            txfifocon: 0,
            rxfifocon: 0,
            bitcon: 0,
            framecon: 0,
            datcon: 0,
            brg: 0,
            brd: 0,
            lincon: 0,
            linbtimer: 0,
            linhtimer: 0,
            flags: 0,
            flagsenable: 0,
            csr: 0,
            ocs: 0,
            krst0: 0,
            krst1: 0,
            accen0: 0xFFFF_FFFF,
            accen1: 0,
            tx_fifo: VecDeque::with_capacity(ASCLIN_HW_FIFO_DEPTH),
            rx_fifo: VecDeque::with_capacity(ASCLIN_HW_FIFO_DEPTH),
            active_tx: None,
            last_tick_ns: None,
            pending_irqs: Vec::new(),
            pending_tx_events: Vec::new(),
        }
    }

    fn kernel_reset(&mut self) {
        self.iocr = 0;
        self.txfifocon = 0;
        self.rxfifocon = 0;
        self.bitcon = 0;
        self.framecon = 0;
        self.datcon = 0;
        self.brg = 0;
        self.brd = 0;
        self.lincon = 0;
        self.linbtimer = 0;
        self.linhtimer = 0;
        self.flags = 0;
        self.flagsenable = 0;
        self.csr = 0;
        self.tx_fifo.clear();
        self.rx_fifo.clear();
        self.active_tx = None;
        self.last_tick_ns = None;
        self.krst0 = KRST_RSTSTAT;
        self.krst1 = 0;
    }

    /// Returns `true` when the module clock is enabled (`CLC.DISS == 0`).
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        (self.clc & CLC_DISS) == 0
    }

    /// Selected clock source field `CSR.CLKSEL[4:0]`.
    #[must_use]
    pub const fn clksel(&self) -> u32 {
        self.csr & CSR_CLKSEL_MASK
    }

    /// Returns `true` when both module clock (`CLC.DISS == 0`) and kernel clock (`CSR.CLKSEL != 0`) are active.
    #[must_use]
    pub const fn is_clock_active(&self) -> bool {
        self.is_enabled() && self.clksel() != 0
    }

    /// Current TX FIFO byte count (`0..=16`).
    #[must_use]
    pub fn tx_fifo_len(&self) -> usize {
        self.tx_fifo.len()
    }

    /// Current RX FIFO byte count (`0..=16`).
    #[must_use]
    pub fn rx_fifo_len(&self) -> usize {
        self.rx_fifo.len()
    }

    /// Returns `true` if a byte is currently being shifted out on the TX wire.
    #[must_use]
    pub const fn has_active_tx(&self) -> bool {
        self.active_tx.is_some()
    }

    /// Computes nanoseconds required to transmit one ASC frame given input clock `f_in_hz`.
    #[must_use]
    pub fn frame_duration_ns(&self, f_in_hz: u64) -> u64 {
        if f_in_hz == 0 {
            return 0;
        }
        let prescaler = u64::from((self.bitcon & 0xFFF) + 1);
        let oversampling = u64::from(((self.bitcon >> 16) & 0xF) + 1);
        let num = u64::from(((self.brg >> 16) & 0xFFF).max(1));
        let den = u64::from((self.brg & 0xFFF).max(1));

        let data_bits = u64::from((self.datcon & 0xF) + 1);
        let parity_bits = u64::from((self.framecon & FRAMECON_PEN) != 0);
        let stop_bits = u64::from(((self.framecon >> 9) & 0x7).max(1));
        let total_bits = 1 + data_bits + parity_bits + stop_bits;

        // baud = f_in * num / (prescaler * den * oversampling)
        // duration_ns = total_bits * 1e9 / baud = total_bits * 1e9 * prescaler * den * oversampling / (f_in * num)
        let numer = u128::from(total_bits)
            * 1_000_000_000u128
            * u128::from(prescaler)
            * u128::from(den)
            * u128::from(oversampling);
        let denom = (u128::from(f_in_hz) * u128::from(num)).max(1);
        let ns = (numer / denom) as u64;
        ns.max(1)
    }

    fn pulse_enabled_irqs(&mut self, changed_flags: u32) {
        let fired = changed_flags & self.flagsenable;
        if (fired & ASCLIN_TX_INT_MASK) != 0 {
            self.pending_irqs.push(IrqEvent {
                id: self.tx_irq_id,
                kind: IrqEventKind::Pulse,
            });
        }
        if (fired & ASCLIN_RX_INT_MASK) != 0 {
            self.pending_irqs.push(IrqEvent {
                id: self.rx_irq_id,
                kind: IrqEventKind::Pulse,
            });
        }
        if (fired & ASCLIN_ERR_INT_MASK) != 0 {
            self.pending_irqs.push(IrqEvent {
                id: self.err_irq_id,
                kind: IrqEventKind::Pulse,
            });
        }
    }

    fn set_flags_and_pulse(&mut self, mask: u32) {
        self.flags |= mask;
        self.pulse_enabled_irqs(mask);
    }

    fn start_next_tx_if_idle(&mut self, f_in_hz: u64) {
        if self.active_tx.is_some() {
            return;
        }
        if !self.is_clock_active() || f_in_hz == 0 {
            return;
        }
        let mode = (self.framecon & FRAMECON_MODE_MASK) >> FRAMECON_MODE_SHIFT;
        if mode != FRAMECON_MODE_ASC || (self.txfifocon & FIFOCON_EN) == 0 {
            return;
        }
        let Some(byte) = self.tx_fifo.pop_front() else {
            return;
        };
        let dur_ns = self.frame_duration_ns(f_in_hz);
        self.active_tx = Some(ActiveTxByte {
            byte,
            remaining_ns: dur_ns,
        });

        let prev_len = self.tx_fifo.len() + 1;
        let fm = (self.txfifocon >> FIFOCON_FM_SHIFT) & 0x3;
        let intlevel = ((self.txfifocon >> FIFOCON_INTLEVEL_SHIFT) & 0xF) as usize;
        // TC3xx UM §36.3.2.3:
        // - Combined (FM=0) / Single (FM=1): emit TFL whenever a pop leaves fill <= INTLEVEL.
        // - Batch (FM=2): emit TFL only on the downward threshold crossing (> INTLEVEL -> <= INTLEVEL).
        let should_trigger = match fm {
            0 | 1 => self.tx_fifo.len() <= intlevel,
            2 => prev_len > intlevel && self.tx_fifo.len() <= intlevel,
            _ => false,
        };
        if should_trigger {
            self.set_flags_and_pulse(FLAGS_TFL);
        }
    }

    /// Advances simulation-time TX shifting, emitting completed bytes and TX FIFO IRQs.
    /// While module or kernel clock is off (`CLC.DISS != 0`, `CSR.CLKSEL == 0`, or `f_in_hz == 0`),
    /// shifting freezes cleanly without counting gated time or backfilling stale timestamps.
    pub fn tick(&mut self, now_ns: u64, f_in_hz: u64) {
        let prev_ns = self.last_tick_ns.unwrap_or(now_ns);
        self.last_tick_ns = Some(now_ns);
        if !self.is_clock_active() || f_in_hz == 0 {
            return;
        }

        let mut cursor_ns = prev_ns;
        let mut budget_ns = now_ns.saturating_sub(prev_ns);

        // Advance any currently shifting byte using only elapsed clocked time.
        while let Some(mut active) = self.active_tx {
            if budget_ns < active.remaining_ns {
                active.remaining_ns -= budget_ns;
                self.active_tx = Some(active);
                return;
            }
            budget_ns -= active.remaining_ns;
            cursor_ns = cursor_ns.saturating_add(active.remaining_ns);
            self.active_tx = None;

            self.pending_tx_events.push(UartTxEvent {
                now_ns: cursor_ns,
                channel: self.channel,
                byte: active.byte,
            });
            if (self.iocr & IOCR_LB) != 0 {
                self.receive_wire_byte(active.byte);
            }
            if self.tx_fifo.is_empty() {
                self.set_flags_and_pulse(FLAGS_TC);
                break;
            }
            self.start_next_tx_if_idle(f_in_hz);
        }

        // If idle and TX FIFO has newly queued data, begin shifting starting at `now_ns`.
        if self.active_tx.is_none() {
            self.start_next_tx_if_idle(f_in_hz);
        }
    }

    /// Injects a byte from the host / external UART peer into the ASCLIN RX path.
    /// Requires module enabled, kernel clock active (`CSR.CLKSEL != 0`), ASC mode, and `RXFIFOCON.ENI == 1`.
    pub fn inject_rx_byte(&mut self, byte: u8) -> bool {
        if !self.is_clock_active() || (self.rxfifocon & FIFOCON_EN) == 0 {
            return false;
        }
        let mode = (self.framecon & FRAMECON_MODE_MASK) >> FRAMECON_MODE_SHIFT;
        if mode != FRAMECON_MODE_ASC {
            return false;
        }
        self.receive_wire_byte(byte)
    }

    fn receive_wire_byte(&mut self, byte: u8) -> bool {
        if !self.is_clock_active() || (self.rxfifocon & FIFOCON_EN) == 0 {
            return false;
        }
        if self.rx_fifo.len() >= ASCLIN_HW_FIFO_DEPTH {
            self.set_flags_and_pulse(FLAGS_RFO);
            return false;
        }
        let prev_len = self.rx_fifo.len();
        self.rx_fifo.push_back(byte);
        let fm = (self.rxfifocon >> FIFOCON_FM_SHIFT) & 0x3;
        let intlevel = ((self.rxfifocon >> FIFOCON_INTLEVEL_SHIFT) & 0xF) as usize;
        // TC3xx UM §36.3.2.3:
        // - Combined (FM=0) / Single (FM=1): emit RFL whenever fill > INTLEVEL.
        // - Batch (FM=2): emit RFL only on upward threshold crossing (<= INTLEVEL -> > INTLEVEL).
        let should_trigger = match fm {
            0 | 1 => self.rx_fifo.len() > intlevel,
            2 => prev_len <= intlevel && self.rx_fifo.len() > intlevel,
            _ => false,
        };
        if should_trigger {
            self.set_flags_and_pulse(FLAGS_RFL);
        }
        true
    }

    /// Drains queued interrupt events into `sink`.
    pub fn drain_irqs(&mut self, sink: &mut impl IrqSink) {
        for ev in self.pending_irqs.drain(..) {
            sink.push(ev);
        }
    }

    /// Drains transmitted UART bytes completed in simulation time.
    pub fn drain_tx_events(&mut self) -> Vec<UartTxEvent> {
        std::mem::take(&mut self.pending_tx_events)
    }

    fn tx_inlet_bytes(&self) -> usize {
        match (self.txfifocon >> FIFOCON_WIDTH_SHIFT) & 0x3 {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => 4,
        }
    }

    fn rx_outlet_bytes(&self) -> usize {
        match (self.rxfifocon >> FIFOCON_WIDTH_SHIFT) & 0x3 {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => 4,
        }
    }

    fn write_txdata(&mut self, value: u32) {
        let count = self.tx_inlet_bytes();
        for i in 0..count {
            let b = ((value >> (i * 8)) & 0xFF) as u8;
            if self.tx_fifo.len() >= ASCLIN_HW_FIFO_DEPTH {
                self.set_flags_and_pulse(FLAGS_TFO);
                break;
            }
            self.tx_fifo.push_back(b);
        }
    }

    fn read_rxdata(&mut self, pop: bool) -> u32 {
        let count = self.rx_outlet_bytes();
        if count == 0 {
            return 0;
        }
        if pop && self.rx_fifo.is_empty() {
            self.set_flags_and_pulse(FLAGS_RFU);
            return 0;
        }
        let mut out = 0u32;
        for i in 0..count {
            let byte = if pop {
                self.rx_fifo.pop_front()
            } else {
                self.rx_fifo.get(i).copied()
            };
            if let Some(b) = byte {
                out |= u32::from(b) << (i * 8);
            }
        }
        out
    }

    fn read_csr(&self) -> u32 {
        let clksel = self.csr & CSR_CLKSEL_MASK;
        if clksel != 0 && self.is_enabled() {
            clksel | CSR_CON_BIT
        } else {
            clksel
        }
    }

    fn read_txfifocon(&self) -> u32 {
        let fill = (self.tx_fifo.len().min(ASCLIN_HW_FIFO_DEPTH) as u32) << FIFOCON_FILL_SHIFT;
        (self.txfifocon & !(FIFOCON_FILL_MASK | FIFOCON_FLUSH)) | fill
    }

    fn read_rxfifocon(&self) -> u32 {
        let fill = (self.rx_fifo.len().min(ASCLIN_HW_FIFO_DEPTH) as u32) << FIFOCON_FILL_SHIFT;
        (self.rxfifocon & !(FIFOCON_FILL_MASK | FIFOCON_FLUSH)) | fill
    }

    const fn is_writable_reg(word_off: u32) -> bool {
        matches!(
            word_off,
            0x0000
                | 0x0004
                | 0x000C
                | 0x0010
                | 0x0014
                | 0x0018
                | 0x001C
                | 0x0020
                | 0x0024
                | 0x0028
                | 0x002C
                | 0x0030
                | 0x0038
                | 0x003C
                | 0x0040
                | 0x0044
                | 0x004C
                | 0x00E8
                | 0x00EC
                | 0x00F0
                | 0x00F4
                | 0x00F8
                | 0x00FC
        )
    }

    fn read_reg32_pure(&self, word_off: u32) -> u32 {
        match word_off {
            0x0000 => self.clc,
            0x0004 => self.iocr,
            0x0008 => ASCLIN_ID_VALUE,
            0x000C => self.read_txfifocon(),
            0x0010 => self.read_rxfifocon(),
            0x0014 => self.bitcon,
            0x0018 => self.framecon,
            0x001C => self.datcon,
            0x0020 => self.brg,
            0x0024 => self.brd,
            0x0028 => self.lincon,
            0x002C => self.linbtimer,
            0x0030 => self.linhtimer,
            0x0034 => self.flags,
            0x0038 | 0x003C | 0x0044 | 0x00EC => 0,
            0x0040 => self.flagsenable,
            0x004C => self.read_csr(),
            0x00E8 => self.ocs,
            0x00F0 => self.krst1 & KRST_RST,
            0x00F4 => self.krst0 & (KRST_RST | KRST_RSTSTAT),
            0x00F8 => self.accen1,
            0x00FC => self.accen0,
            _ => 0,
        }
    }

    fn write_word(&mut self, word_off: u32, v: u32, now_ns: u64) {
        let was_clock_active = self.is_clock_active();
        match word_off {
            0x0000 => {
                let disr = v & CLC_DISR;
                let edis = v & CLC_EDIS;
                let diss = if disr != 0 { CLC_DISS } else { 0 };
                self.clc = disr | diss | edis;
            }
            0x0004 => self.iocr = v,
            0x000C => {
                self.txfifocon = v & !(FIFOCON_FILL_MASK | FIFOCON_FLUSH);
                if (v & FIFOCON_FLUSH) != 0 {
                    self.tx_fifo.clear();
                }
            }
            0x0010 => {
                self.rxfifocon = v & !(FIFOCON_FILL_MASK | FIFOCON_FLUSH);
                if (v & FIFOCON_FLUSH) != 0 {
                    self.rx_fifo.clear();
                }
            }
            0x0014 => self.bitcon = v,
            0x0018 => {
                self.framecon = v;
                let mode = (self.framecon & FRAMECON_MODE_MASK) >> FRAMECON_MODE_SHIFT;
                if mode != FRAMECON_MODE_ASC {
                    self.active_tx = None;
                }
            }
            0x001C => self.datcon = v,
            0x0020 => self.brg = v,
            0x0024 => self.brd = v,
            0x0028 => self.lincon = v,
            0x002C => self.linbtimer = v,
            0x0030 => self.linhtimer = v,
            0x0038 => self.set_flags_and_pulse(v),
            0x003C => self.flags &= !v,
            0x0040 => {
                let newly_enabled = v & !self.flagsenable;
                self.flagsenable = v;
                self.pulse_enabled_irqs(newly_enabled & self.flags);
            }
            0x0044 => self.write_txdata(v),
            0x004C => self.csr = v & CSR_CLKSEL_MASK,
            0x00E8 => self.ocs = v,
            0x00EC => {
                if (v & 1) != 0 {
                    self.krst0 &= !KRST_RSTSTAT;
                }
            }
            0x00F0 => {
                self.krst1 = v & KRST_RST;
                if (self.krst0 & KRST_RST) != 0 && (self.krst1 & KRST_RST) != 0 {
                    self.kernel_reset();
                }
            }
            0x00F4 => {
                self.krst0 = (self.krst0 & KRST_RSTSTAT) | (v & KRST_RST);
                if (self.krst0 & KRST_RST) != 0 && (self.krst1 & KRST_RST) != 0 {
                    self.kernel_reset();
                }
            }
            0x00F8 => self.accen1 = v,
            0x00FC => self.accen0 = v,
            _ => {}
        }
        // Re-anchor shift clock timestamp whenever clock transitions off <-> on so gated-off
        // duration is never counted toward frame shifting and TX events never predate clock-on.
        if was_clock_active != self.is_clock_active() {
            self.last_tick_ns = Some(now_ns);
        }
    }

    const fn supports_atomic_ldmst(word_off: u32) -> bool {
        matches!(
            word_off,
            0x0000
                | 0x0004
                | 0x000C
                | 0x0010
                | 0x0014
                | 0x0018
                | 0x001C
                | 0x0020
                | 0x0024
                | 0x0028
                | 0x002C
                | 0x0030
                | 0x0040
                | 0x004C
                | 0x00E8
                | 0x00F0
                | 0x00F4
                | 0x00F8
                | 0x00FC
        )
    }
}

impl Default for Asclin {
    fn default() -> Self {
        Self::new_asclin0()
    }
}

impl MmioDevice for Asclin {
    fn name(&self) -> &'static str {
        "ASCLIN"
    }

    fn read(&mut self, ctx: &AccessCtx, offset: u32, width: AccessWidth) -> Result<u64, BusError> {
        check_mmio_width(ctx, self.base_addr, offset, width, "ASCLIN")?;
        let word_off = offset & !3;
        let val: u32 = match word_off {
            0x0000 => self.clc,
            0x0004 => self.iocr,
            0x0008 => ASCLIN_ID_VALUE,
            0x000C => self.read_txfifocon(),
            0x0010 => self.read_rxfifocon(),
            0x0014 => self.bitcon,
            0x0018 => self.framecon,
            0x001C => self.datcon,
            0x0020 => self.brg,
            0x0024 => self.brd,
            0x0028 => self.lincon,
            0x002C => self.linbtimer,
            0x0030 => self.linhtimer,
            0x0034 => self.flags,
            0x0038 | 0x003C | 0x0044 | 0x00EC => 0,
            0x0040 => self.flagsenable,
            0x0048 => self.read_rxdata(true),
            0x004C => self.read_csr(),
            0x0050 => self.read_rxdata(false),
            0x00E8 => self.ocs,
            0x00F0 => self.krst1 & KRST_RST,
            0x00F4 => self.krst0 & (KRST_RST | KRST_RSTSTAT),
            0x00F8 => self.accen1,
            0x00FC => self.accen0,
            _ => {
                return Err(BusError::new(
                    BusErrorKind::Unmapped,
                    ctx,
                    self.base_addr + offset,
                    Some(self.base_addr + offset),
                    width,
                    Some("ASCLIN"),
                    format!(
                        "unimplemented ASCLIN{} register read at offset 0x{offset:03X}",
                        self.channel
                    ),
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
        check_mmio_width(ctx, self.base_addr, offset, width, "ASCLIN")?;
        let word_off = offset & !3;
        if !Self::is_writable_reg(word_off) {
            let is_ro = matches!(word_off, 0x0008 | 0x0034 | 0x0048 | 0x0050);
            let kind = if is_ro {
                BusErrorKind::ReadOnly
            } else {
                BusErrorKind::Unmapped
            };
            return Err(BusError::new(
                kind,
                ctx,
                self.base_addr + offset,
                Some(self.base_addr + offset),
                width,
                Some("ASCLIN"),
                format!(
                    "ASCLIN{} register write at offset 0x{offset:03X} is {}",
                    self.channel,
                    if is_ro { "read-only" } else { "unmapped" }
                ),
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
        self.write_word(word_off, v, ctx.now_ns);
        Ok(())
    }

    fn atomic_ldmst(
        &mut self,
        ctx: &AccessCtx,
        offset: u32,
        value: u32,
        mask: u32,
    ) -> Result<(), BusError> {
        if (offset & 3) != 0 || !Self::supports_atomic_ldmst(offset) {
            return Err(BusError::new(
                BusErrorKind::UnsupportedAtomic,
                ctx,
                self.base_addr + offset,
                Some(self.base_addr + offset),
                AccessWidth::U32,
                Some("ASCLIN"),
                format!(
                    "ASCLIN{} register at offset 0x{offset:03X} does not support atomic LDMST",
                    self.channel
                ),
            ));
        }
        let cur = self.read_reg32_pure(offset);
        let merged = (cur & !mask) | (value & mask);
        self.write_word(offset, merged, ctx.now_ns);
        Ok(())
    }
}
