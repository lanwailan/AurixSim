use sim_core::{AccessCtx, AccessWidth, BusError, BusErrorKind, GpioEdge, MmioDevice};

use super::scu::{check_mmio_width, width_mask};

/// TC375 Port P00 and P14 base addresses and window size.
pub const PORT00_BASE: u32 = 0xF003_A000;
pub const PORT14_BASE: u32 = 0xF003_AE00;
pub const PORT_SIZE: u32 = 0x100;

const PORT_ID_VALUE: u32 = 0x00C8_C001;
const PORT_PDR_RESET: u32 = 0x2222_2222;
const PORT_IOCR_MASK: u32 = 0xF8F8_F8F8;

/// TC375 GPIO Port peripheral aligned with `tricore_io.c`.
#[derive(Debug, Clone)]
pub struct Port {
    pub port_num: u8,
    pub base_addr: u32,
    pub out: u16,
    pub external_in: u16,
    /// Bitmask of pins actively driven externally (undriven input pins follow pull-up/pull-down).
    pub external_driven: u16,
    pub iocr: [u32; 4], // IOCR0, IOCR4, IOCR8, IOCR12
    pub pdr: [u32; 2],  // PDR0, PDR1
    pub esr: u32,
    pub pdisc: u32,
    pub pcsr: u32,
    pub accen0: u32,
    pub accen1: u32,
    pending_edges: Vec<GpioEdge>,
}

impl Port {
    #[must_use]
    pub const fn new(port_num: u8, base_addr: u32) -> Self {
        Self {
            port_num,
            base_addr,
            out: 0,
            external_in: 0,
            external_driven: 0,
            iocr: [0; 4],
            pdr: [PORT_PDR_RESET; 2],
            esr: 0,
            pdisc: 0,
            pcsr: 0,
            accen0: 0xFFFF_FFFF,
            accen1: 0,
            pending_edges: Vec::new(),
        }
    }

    const fn pin_pc(&self, pin: u8) -> u8 {
        let reg = self.iocr[(pin / 4) as usize];
        let shift = (pin % 4) * 8 + 3;
        ((reg >> shift) & 0x1F) as u8
    }

    /// Returns `true` if `pin` (0..16) is configured as an output in `IOCR*` (`PCx[4] == 1`).
    #[must_use]
    pub const fn is_output(&self, pin: u8) -> bool {
        if pin >= 16 {
            return false;
        }
        (self.pin_pc(pin) & 0x10) != 0
    }

    /// Current observed pin level (`PDISC` disables digital input; output reads `OUT`;
    /// undriven pull-up input `PC == 0b00010` floats HIGH).
    #[must_use]
    pub const fn pin_level(&self, pin: u8) -> bool {
        if pin >= 16 || ((self.pdisc >> pin) & 1) != 0 {
            return false;
        }
        if self.is_output(pin) {
            return ((self.out >> pin) & 1) != 0;
        }
        if ((self.external_driven >> pin) & 1) != 0 {
            return ((self.external_in >> pin) & 1) != 0;
        }
        // PC = 0b00010: input pull-up device connected.
        if self.pin_pc(pin) == 0b00010 {
            return true;
        }
        ((self.external_in >> pin) & 1) != 0
    }

    /// Drains recorded GPIO output edge events for observer delivery.
    pub fn drain_edges(&mut self) -> Vec<GpioEdge> {
        std::mem::take(&mut self.pending_edges)
    }

    fn update_out(&mut self, now_ns: u64, new_out: u16) {
        let changed = self.out ^ new_out;
        self.out = new_out;
        if changed != 0 {
            for pin in 0..16u8 {
                if ((changed >> pin) & 1) != 0 && self.is_output(pin) {
                    let level = ((new_out >> pin) & 1) != 0;
                    self.pending_edges.push(GpioEdge {
                        now_ns,
                        port: self.port_num,
                        pin,
                        level,
                    });
                }
            }
        }
    }

    fn apply_omr(&mut self, now_ns: u64, omr: u32) {
        let mut new_out = self.out;
        for pin in 0..16u8 {
            let ps = ((omr >> pin) & 1) != 0;
            let pcl = ((omr >> (pin + 16)) & 1) != 0;
            match (ps, pcl) {
                (true, false) => new_out |= 1 << pin,
                (false, true) => new_out &= !(1 << pin),
                (true, true) => new_out ^= 1 << pin, // atomic toggle
                (false, false) => {}
            }
        }
        self.update_out(now_ns, new_out);
    }

    fn read_in(&self) -> u32 {
        let mut val = 0u32;
        for pin in 0..16u8 {
            if self.pin_level(pin) {
                val |= 1 << pin;
            }
        }
        val
    }
}

impl MmioDevice for Port {
    fn name(&self) -> &'static str {
        "PORT"
    }

    fn read(&mut self, ctx: &AccessCtx, offset: u32, width: AccessWidth) -> Result<u64, BusError> {
        check_mmio_width(ctx, self.base_addr, offset, width, "PORT")?;
        let word_off = offset & !3;
        let val: u32 = match word_off {
            0x0000 => u32::from(self.out),
            0x0004 | 0x0070..=0x007C | 0x0080..=0x008C | 0x0090 | 0x0094 => 0, // OMR/OMSR/OMCR WO
            0x0008 => PORT_ID_VALUE,
            0x0010 => self.iocr[0],
            0x0014 => self.iocr[1],
            0x0018 => self.iocr[2],
            0x001C => self.iocr[3],
            0x0024 => self.read_in(),
            0x0040 => self.pdr[0],
            0x0044 => self.pdr[1],
            0x0050 => self.esr,
            0x0060 => self.pdisc,
            0x0064 => self.pcsr,
            0x00F8 => self.accen1,
            0x00FC => self.accen0,
            _ => {
                return Err(BusError::new(
                    BusErrorKind::Unmapped,
                    ctx,
                    self.base_addr + offset,
                    Some(self.base_addr + offset),
                    width,
                    Some("PORT"),
                    format!(
                        "unimplemented P{:02} register read at offset 0x{offset:03X}",
                        self.port_num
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
        check_mmio_width(ctx, self.base_addr, offset, width, "PORT")?;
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
            0x0000 => self.update_out(ctx.now_ns, v as u16),
            0x0004 => self.apply_omr(ctx.now_ns, v),
            0x0010 => self.iocr[0] = v & PORT_IOCR_MASK,
            0x0014 => self.iocr[1] = v & PORT_IOCR_MASK,
            0x0018 => self.iocr[2] = v & PORT_IOCR_MASK,
            0x001C => self.iocr[3] = v & PORT_IOCR_MASK,
            0x0040 => self.pdr[0] = v,
            0x0044 => self.pdr[1] = v,
            0x0050 => self.esr = v & 0xFFFF,
            0x0060 => self.pdisc = v & 0xFFFF,
            0x0064 => self.pcsr = v,
            0x0070..=0x007C => {
                // OMSR0/4/8/12: set 4-pin group bits [3:0]
                let shift = ((word_off - 0x0070) / 4) * 4;
                let set_bits = ((v & 0xF) as u16) << shift;
                self.update_out(ctx.now_ns, self.out | set_bits);
            }
            0x0080..=0x008C => {
                // OMCR0/4/8/12: clear 4-pin group bits [3:0]
                let shift = ((word_off - 0x0080) / 4) * 4;
                let clr_bits = ((v & 0xF) as u16) << shift;
                self.update_out(ctx.now_ns, self.out & !clr_bits);
            }
            0x0090 => {
                // OMSR: set all 16 pins
                self.update_out(ctx.now_ns, self.out | (v as u16));
            }
            0x0094 => {
                // OMCR: clear all 16 pins
                self.update_out(ctx.now_ns, self.out & !(v as u16));
            }
            0x00F8 => self.accen1 = v,
            0x00FC => self.accen0 = v,
            _ => {
                return Err(BusError::new(
                    BusErrorKind::Unmapped,
                    ctx,
                    self.base_addr + offset,
                    Some(self.base_addr + offset),
                    width,
                    Some("PORT"),
                    format!(
                        "unimplemented P{:02} register write at offset 0x{offset:03X}",
                        self.port_num
                    ),
                ));
            }
        }
        Ok(())
    }

    fn atomic_ldmst(
        &mut self,
        ctx: &AccessCtx,
        offset: u32,
        value: u32,
        mask: u32,
    ) -> Result<(), BusError> {
        match offset {
            0x0010..=0x001C if (offset & 3) == 0 => {
                let idx = ((offset - 0x0010) / 4) as usize;
                let old = self.iocr[idx];
                self.iocr[idx] = ((old & !mask) | (value & mask)) & PORT_IOCR_MASK;
                Ok(())
            }
            0x0040 | 0x0044 => {
                let idx = ((offset - 0x0040) / 4) as usize;
                let old = self.pdr[idx];
                self.pdr[idx] = (old & !mask) | (value & mask);
                Ok(())
            }
            _ => Err(BusError::new(
                BusErrorKind::UnsupportedAtomic,
                ctx,
                self.base_addr + offset,
                Some(self.base_addr + offset),
                AccessWidth::U32,
                Some("PORT"),
                format!(
                    "P{:02} register at offset 0x{offset:03X} does not support atomic LDMST",
                    self.port_num
                ),
            )),
        }
    }
}
