pub mod asclin;
pub mod ir;
pub mod pms;
pub mod port;
pub mod scu;
pub mod smu;
pub mod stm;

use sim_core::{
    AccessCtx, AccessKind, AccessWidth, Bus, BusError, BusErrorKind, GpioEdge, IrqController,
    IrqEvent, MmioDevice, UartTxEvent,
};

use crate::Tc375Memory;
use asclin::{ASCLIN_SIZE, ASCLIN0_BASE, Asclin};
use ir::{IR_INT_BASE, IR_INT_SIZE, IR_SRC_BASE, IR_SRC_SIZE, InterruptRouter};
use pms::{PMS_BASE, PMS_SIZE, Pms};
use port::{PORT_SIZE, PORT00_BASE, PORT14_BASE, Port};
use scu::{SCU_BASE, SCU_SIZE, Scu};
use smu::{SMU_BASE, SMU_SIZE, Smu};
use stm::{STM0_BASE, STM0_SIZE, Stm};

/// Declarative TC375 Stage 2a/2b peripheral bank.
#[derive(Debug, Clone)]
pub struct Tc375Peripherals {
    pub scu: Scu,
    pub smu: Smu,
    pub stm0: Stm,
    pub asclin0: Asclin,
    pub ir: InterruptRouter,
    pub port00: Port,
    pub port14: Port,
    pub pms: Pms,
}

impl Tc375Peripherals {
    #[must_use]
    pub fn new() -> Self {
        Self {
            scu: Scu::new(),
            smu: Smu::new(),
            stm0: Stm::new(),
            asclin0: Asclin::new_asclin0(),
            ir: InterruptRouter::new(),
            port00: Port::new(0, PORT00_BASE),
            port14: Port::new(14, PORT14_BASE),
            pms: Pms::new(),
        }
    }

    /// Computes live input clock frequency (`Hz`) selected by `ASCLIN0.CSR.CLKSEL`.
    #[must_use]
    pub fn asclin0_input_clock_hz(&self) -> u64 {
        match self.asclin0.clksel() {
            0 => 0,
            1 => self.scu.spb_freq_hz(),
            2 => self.scu.asclin_freq_hz(false),
            4 | 8 => self.scu.asclin_freq_hz(true),
            _ => 0,
        }
    }

    /// Advances ASCLIN0 simulation-time state and commits all pending peripheral IRQ events into IR.
    pub fn tick_and_commit_irqs(&mut self, now_ns: u64) {
        let f_in = self.asclin0_input_clock_hz();
        self.asclin0.tick(now_ns, f_in);
        self.commit_pending_irqs();
    }

    /// Commits any pending peripheral IRQ events (from MMIO writes or ticks) into the Interrupt Router.
    pub fn commit_pending_irqs(&mut self) {
        let mut events: Vec<IrqEvent> = Vec::new();
        self.asclin0.drain_irqs(&mut events);
        for ev in events {
            self.ir.submit_event(ev);
        }
    }

    pub fn drain_gpio_edges(&mut self) -> Vec<GpioEdge> {
        let mut edges = self.port00.drain_edges();
        edges.extend(self.port14.drain_edges());
        edges
    }

    pub fn drain_uart_tx(&mut self) -> Vec<UartTxEvent> {
        self.asclin0.drain_tx_events()
    }

    fn dispatch_mut(&mut self, addr: u32, len: u64) -> Option<(&mut dyn MmioDevice, u32)> {
        let start = u64::from(addr);
        let end = start.checked_add(len)?;

        macro_rules! route {
            ($base:expr, $size:expr, $dev:expr) => {
                let win_start = u64::from($base);
                let win_end = win_start + u64::from($size);
                if start >= win_start && end <= win_end {
                    return Some((&mut $dev, addr - $base));
                }
            };
        }

        route!(ASCLIN0_BASE, ASCLIN_SIZE, self.asclin0);
        route!(STM0_BASE, STM0_SIZE, self.stm0);
        route!(SCU_BASE, SCU_SIZE, self.scu);
        route!(SMU_BASE, SMU_SIZE, self.smu);
        route!(PORT00_BASE, PORT_SIZE, self.port00);
        route!(PORT14_BASE, PORT_SIZE, self.port14);
        route!(PMS_BASE, PMS_SIZE, self.pms);
        None
    }

    fn in_window(addr: u32, len: u64, base: u32, size: u32) -> Option<u32> {
        let start = u64::from(addr);
        let end = start.checked_add(len)?;
        let win_start = u64::from(base);
        let win_end = win_start + u64::from(size);
        if start >= win_start && end <= win_end {
            Some(addr - base)
        } else {
            None
        }
    }
}

impl Default for Tc375Peripherals {
    fn default() -> Self {
        Self::new()
    }
}

/// Composite TC375 bus combining backing memory and declarative MMIO peripheral windows.
pub struct Tc375BusView<'a> {
    pub memory: &'a mut Tc375Memory,
    pub peripherals: &'a mut Tc375Peripherals,
}

impl Bus for Tc375BusView<'_> {
    fn read(&mut self, ctx: &AccessCtx, addr: u32, width: AccessWidth) -> Result<u64, BusError> {
        if addr >= 0xF000_0000 {
            if ctx.kind == AccessKind::Fetch {
                return Err(BusError::new(
                    BusErrorKind::ExecuteDenied,
                    ctx,
                    addr,
                    Some(addr),
                    width,
                    Some("SFR"),
                    "instruction fetch from peripheral SFR space is denied",
                ));
            }
            let len = u64::from(width.bytes());
            if let Some(off) = Tc375Peripherals::in_window(addr, len, IR_INT_BASE, IR_INT_SIZE) {
                return self.peripherals.ir.read_int(ctx, off, width);
            }
            if let Some(off) = Tc375Peripherals::in_window(addr, len, IR_SRC_BASE, IR_SRC_SIZE) {
                return self.peripherals.ir.read_src(ctx, off, width);
            }
            if let Some((dev, offset)) = self.peripherals.dispatch_mut(addr, len) {
                return dev.read(ctx, offset, width);
            }
        }
        self.memory.read(ctx, addr, width)
    }

    fn write(
        &mut self,
        ctx: &AccessCtx,
        addr: u32,
        width: AccessWidth,
        value: u64,
    ) -> Result<(), BusError> {
        if addr >= 0xF000_0000 {
            let len = u64::from(width.bytes());
            if let Some(off) = Tc375Peripherals::in_window(addr, len, IR_INT_BASE, IR_INT_SIZE) {
                return self.peripherals.ir.write_int(ctx, off, width, value);
            }
            if let Some(off) = Tc375Peripherals::in_window(addr, len, IR_SRC_BASE, IR_SRC_SIZE) {
                return self.peripherals.ir.write_src(ctx, off, width, value);
            }
            if let Some((dev, offset)) = self.peripherals.dispatch_mut(addr, len) {
                return dev.write(ctx, offset, width, value);
            }
        }
        self.memory.write(ctx, addr, width, value)
    }

    fn atomic_ldmst(
        &mut self,
        ctx: &AccessCtx,
        addr: u32,
        value: u32,
        mask: u32,
    ) -> Result<(), BusError> {
        if addr >= 0xF000_0000 {
            if let Some(off) = Tc375Peripherals::in_window(addr, 4, IR_SRC_BASE, IR_SRC_SIZE) {
                return self.peripherals.ir.atomic_ldmst_src(ctx, off, value, mask);
            }
            if let Some(off) = Tc375Peripherals::in_window(addr, 4, IR_INT_BASE, IR_INT_SIZE) {
                return Err(BusError::new(
                    BusErrorKind::UnsupportedAtomic,
                    ctx,
                    addr,
                    Some(addr),
                    AccessWidth::U32,
                    Some("IR_INT"),
                    format!("IR_INT register at offset 0x{off:03X} does not support atomic LDMST"),
                ));
            }
            if let Some((dev, offset)) = self.peripherals.dispatch_mut(addr, 4) {
                return dev
                    .atomic_ldmst(ctx, offset, value, mask)
                    .map_err(|mut err| {
                        if err.addr == offset && addr != offset {
                            err.addr = addr;
                            err.normalized_addr = Some(addr);
                        }
                        err
                    });
            }
            return Err(BusError::new(
                BusErrorKind::Unmapped,
                ctx,
                addr,
                Some(addr),
                AccessWidth::U32,
                Some("SFR"),
                "atomic LDMST to unmapped peripheral SFR address",
            ));
        }
        self.memory.atomic_ldmst(ctx, addr, value, mask)
    }
}
