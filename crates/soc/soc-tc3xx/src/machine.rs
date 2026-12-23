use sim_core::{
    ClockTree, CpuCore, IrqController, IrqEnterEvent, Observer, StepOutcome, StepResult, Wants,
};
use sim_loader::ElfImage;
use tricore_cpu::{IrqTakeOutcome, TIN_FCD, TRAP_CLASS_CONTEXT, TriCoreCpu};

use crate::{
    PrepareError, PreparedCheckpoint, Tc375BusView, Tc375Memory, Tc375Peripherals, prepare_tc375,
};

/// Default TC375 Core 0 CPU clock frequency (300 MHz).
pub const TC375_CPU_FREQ_HZ: u64 = 300_000_000;

/// Clock domain index 0 in `ClockTree`: STM0 timer clock (`fSTM`).
const CLK_DOMAIN_STM: usize = 0;

/// Stop reason for `Tc375Machine::run`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopReason {
    StepBudgetReached,
    ObserverStopped,
    Wait {
        pc: u32,
    },
    Breakpoint {
        pc: u32,
    },
    Exception {
        pc: u32,
        committed: bool,
        class: u8,
        tin: u8,
        detail: String,
    },
    Unimplemented {
        pc: u32,
        raw: u32,
        len: u8,
        detail: String,
    },
    BusFault {
        pc: u32,
        error: sim_core::BusError,
    },
}

/// Summary returned after running `Tc375Machine`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunReport {
    pub executed_instructions: u64,
    pub total_cycles: u64,
    pub now_ns: u64,
    pub final_pc: u32,
    pub stop_reason: StopReason,
}

/// Single-core (Core 0) TC375 machine assembling memory bus, peripherals, clock tree, and TriCore 1.6.2 core.
pub struct Tc375Machine {
    pub memory: Tc375Memory,
    pub peripherals: Tc375Peripherals,
    pub clocks: ClockTree<1>,
    pub cpu0: TriCoreCpu,
    pub total_cycles: u64,
    pub executed_instructions: u64,
}

impl Tc375Machine {
    #[must_use]
    pub fn new() -> Self {
        let mut machine = Self {
            memory: Tc375Memory::new(),
            peripherals: Tc375Peripherals::new(),
            clocks: ClockTree::new(TC375_CPU_FREQ_HZ),
            cpu0: TriCoreCpu::new(0),
            total_cycles: 0,
            executed_instructions: 0,
        };
        machine.sync_clocks();
        machine
    }

    /// Loads and validates a TC375 ELF, positioning Core 0 at `_START` (`executed_instructions = 0`).
    pub fn prepare(
        &mut self,
        elf: &ElfImage,
        entry_override: Option<u32>,
    ) -> Result<PreparedCheckpoint, PrepareError> {
        let ckpt = prepare_tc375(&mut self.memory, elf, entry_override)?;
        self.peripherals = Tc375Peripherals::new();
        self.clocks = ClockTree::new(TC375_CPU_FREQ_HZ);
        self.sync_clocks();
        self.cpu0 = TriCoreCpu::new(0);
        self.cpu0.set_pc(ckpt.pc);
        self.total_cycles = 0;
        self.executed_instructions = 0;
        Ok(ckpt)
    }

    /// Current deterministic virtual time in nanoseconds derived from `ClockTree`.
    #[must_use]
    pub const fn now_ns(&self) -> u64 {
        self.clocks.now_ns()
    }

    fn sync_clocks(&mut self) {
        if !self.peripherals.scu.clock_dirty {
            return;
        }
        self.peripherals.scu.clock_dirty = false;
        let f_cpu = self.peripherals.scu.cpu0_freq_hz();
        let f_stm = self.peripherals.scu.stm_freq_hz();
        self.clocks.set_base_freq_hz(f_cpu);
        if f_stm == 0 {
            self.clocks.set_domain_ratio(CLK_DOMAIN_STM, 0, 1);
        } else {
            self.clocks.set_domain_ratio(CLK_DOMAIN_STM, f_stm, f_cpu);
        }
    }

    fn advance_time_and_peripherals(&mut self, cycles: u32) {
        self.total_cycles = self.total_cycles.saturating_add(u64::from(cycles));
        self.clocks.advance(u64::from(cycles));
        self.sync_clocks();
        let stm_delta = self.clocks.take_domain_delta(CLK_DOMAIN_STM);
        self.peripherals.stm0.advance_ticks(stm_delta);
        self.peripherals.tick_and_commit_irqs(self.now_ns());
    }

    /// Executes a single Core 0 instruction and advances deterministic virtual time and peripherals.
    pub fn step<'a>(&mut self, mut observer: Option<&mut (dyn Observer + 'a)>) -> StepResult {
        self.sync_clocks();
        let now_ns = self.now_ns();

        // 1. Commit any peripheral IRQ events queued before this step (e.g., host RX injection).
        self.peripherals.commit_pending_irqs();

        // 2. Arbitrate pending interrupts at instruction boundary before fetch.
        if let Some(pending) = self.peripherals.ir.pending_for_cpu(0)
            && self.cpu0.can_accept_irq(pending.priority)
        {
            let irq_outcome = {
                let mut bus = Tc375BusView {
                    memory: &mut self.memory,
                    peripherals: &mut self.peripherals,
                };
                self.cpu0.take_irq(&mut bus, now_ns, pending.priority)
            };
            match irq_outcome {
                Err(error) => {
                    self.advance_time_and_peripherals(1);
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::BusFault {
                            pc: self.cpu0.pc(),
                            error,
                        },
                    };
                }
                Ok(IrqTakeOutcome::Exception {
                    pc,
                    class,
                    tin,
                    detail,
                }) => {
                    self.advance_time_and_peripherals(1);
                    return StepResult {
                        cycles: 1,
                        outcome: StepOutcome::Exception {
                            pc,
                            raw: 0,
                            len: 0,
                            committed: false,
                            class,
                            tin,
                            detail,
                        },
                    };
                }
                Ok(IrqTakeOutcome::Taken {
                    from_pc,
                    vector_pc,
                    fcd,
                }) => {
                    self.peripherals.ir.acknowledge(0, pending.id);
                    if let Some(obs) = observer.as_deref_mut()
                        && obs.wants().contains(Wants::IRQ)
                    {
                        obs.on_irq_enter(IrqEnterEvent {
                            now_ns,
                            irq_id: pending.id,
                            priority: pending.priority,
                            from_pc,
                            vector_pc,
                        });
                    }
                    if fcd {
                        self.advance_time_and_peripherals(1);
                        return StepResult {
                            cycles: 1,
                            outcome: StepOutcome::Exception {
                                pc: from_pc,
                                raw: 0,
                                len: 0,
                                committed: true,
                                class: TRAP_CLASS_CONTEXT,
                                tin: TIN_FCD,
                                detail: "FCD: free context list depleted on IRQ entry".to_string(),
                            },
                        };
                    }
                }
            }
        }

        // 3. Execute one instruction.
        let res = {
            let mut bus = Tc375BusView {
                memory: &mut self.memory,
                peripherals: &mut self.peripherals,
            };
            self.cpu0.step(&mut bus, now_ns)
        };
        let rfe_event = self.cpu0.take_last_rfe();

        // 4. Advance virtual time, timers, and time-driven peripherals (ASCLIN0 TX shifter).
        self.advance_time_and_peripherals(res.cycles);

        // 5. Deliver non-intrusive observer events (GPIO, UART, IRQ return, INSN).
        let edges = self.peripherals.drain_gpio_edges();
        if !edges.is_empty()
            && let Some(obs) = observer.as_deref_mut()
            && obs.wants().contains(Wants::GPIO)
        {
            for edge in edges {
                obs.on_gpio_edge(edge);
                if obs.should_stop() {
                    break;
                }
            }
        }

        let uart_events = self.peripherals.drain_uart_tx();
        if !uart_events.is_empty()
            && let Some(obs) = observer.as_deref_mut()
            && obs.wants().contains(Wants::UART)
        {
            for ev in uart_events {
                obs.on_uart_tx(ev);
                if obs.should_stop() {
                    break;
                }
            }
        }

        if let Some(ev) = rfe_event
            && let Some(obs) = observer.as_deref_mut()
            && obs.wants().contains(Wants::IRQ)
        {
            obs.on_irq_return(ev);
        }

        match res.outcome {
            StepOutcome::Committed { pc, raw, len }
            | StepOutcome::Exception {
                pc,
                raw,
                len,
                committed: true,
                ..
            } => {
                self.executed_instructions += 1;
                if let Some(obs) = observer
                    && obs.wants().contains(Wants::INSN)
                {
                    obs.on_insn(pc, raw, len, res.cycles);
                }
            }
            _ => {}
        }
        res
    }

    /// Runs Core 0 for up to `max_steps` instructions, stopping cleanly on wait, trap,
    /// breakpoint, unimplemented opcode, or bus fault (e.g. first unmapped SFR access).
    pub fn run<'a>(
        &mut self,
        max_steps: u64,
        mut observer: Option<&mut (dyn Observer + 'a)>,
    ) -> RunReport {
        if observer.as_deref().is_some_and(Observer::should_stop) {
            return self.finish_report(StopReason::ObserverStopped);
        }
        for _ in 0..max_steps {
            let res = self.step(observer.as_deref_mut());
            match res.outcome {
                StepOutcome::Committed { .. } => {
                    if observer.as_deref().is_some_and(Observer::should_stop) {
                        return self.finish_report(StopReason::ObserverStopped);
                    }
                }
                StepOutcome::Wait { pc } => {
                    return self.finish_report(StopReason::Wait { pc });
                }
                StepOutcome::Breakpoint { pc } => {
                    return self.finish_report(StopReason::Breakpoint { pc });
                }
                StepOutcome::Exception {
                    pc,
                    committed,
                    class,
                    tin,
                    detail,
                    ..
                } => {
                    return self.finish_report(StopReason::Exception {
                        pc,
                        committed,
                        class,
                        tin,
                        detail,
                    });
                }
                StepOutcome::Unimplemented {
                    pc,
                    raw,
                    len,
                    detail,
                } => {
                    return self.finish_report(StopReason::Unimplemented {
                        pc,
                        raw,
                        len,
                        detail,
                    });
                }
                StepOutcome::BusFault { pc, error } => {
                    return self.finish_report(StopReason::BusFault { pc, error });
                }
            }
        }
        self.finish_report(StopReason::StepBudgetReached)
    }

    fn finish_report(&self, stop_reason: StopReason) -> RunReport {
        RunReport {
            executed_instructions: self.executed_instructions,
            total_cycles: self.total_cycles,
            now_ns: self.now_ns(),
            final_pc: self.cpu0.pc(),
            stop_reason,
        }
    }
}

impl Default for Tc375Machine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RegionId;
    use tricore_cpu::{CSFR_FCX, CSFR_LCX, CSFR_PCXI};

    struct CountingObserver {
        seen: Vec<(u32, u32, u8)>,
    }

    impl Observer for CountingObserver {
        fn wants(&self) -> Wants {
            Wants::INSN
        }

        fn on_insn(&mut self, pc: u32, raw: u32, len: u8, _cycles: u32) {
            self.seen.push((pc, raw, len));
        }
    }

    #[test]
    fn machine_counts_and_notifies_committed_fcd_instruction() {
        let mut machine = Tc375Machine::new();
        // Put a 32-bit `call +8` at 0x8000_0000 (`0x0004_006D`).
        let call_raw: u32 = 0x0004_006D;
        machine
            .memory
            .host_write_region(RegionId::PFlash, 0, &call_raw.to_le_bytes());

        // Set up a 2-node CSA list at 0x7000_0000 -> 0x7000_0040, with LCX == fcx
        // so CALL commits, saves upper context, advances PC to 0x8000_0008, and triggers FCD (class 3, tin 1).
        let fcx = 0x0007_0000_u32;
        let next_fcx = 0x0007_0001_u32;
        machine
            .memory
            .host_write_region(RegionId::Dspr0, 0, &next_fcx.to_le_bytes());
        machine
            .memory
            .host_write_region(RegionId::Dspr0, 0x40, &0_u32.to_le_bytes());

        machine.cpu0.set_pc(0x8000_0000);
        machine.cpu0.write_csfr(CSFR_PCXI, 0);
        machine.cpu0.write_csfr(CSFR_FCX, fcx);
        machine.cpu0.write_csfr(CSFR_LCX, fcx);

        let mut obs = CountingObserver { seen: Vec::new() };
        let report = machine.run(10, Some(&mut obs));

        assert_eq!(report.executed_instructions, 1);
        assert_eq!(report.final_pc, 0x8000_0008);
        assert_eq!(obs.seen, vec![(0x8000_0000, call_raw, 4)]);
        assert!(matches!(
            report.stop_reason,
            StopReason::Exception {
                pc: 0x8000_0000,
                committed: true,
                class: 3,
                tin: 1,
                ..
            }
        ));
    }

    #[test]
    fn peripherals_scu_stm_port_smu_pms_minimal_semantics() {
        use sim_core::{AccessCtx, AccessKind, Bus, GpioEdge, MasterId};

        let mut machine = Tc375Machine::new();
        let ctx = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 1_000);

        // 1. SCU_RSTSTAT readable & reports cold PORST by default
        let rststat = {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            bus.read_u32(&ctx, 0xF003_6050).unwrap()
        };
        assert_ne!(rststat, 0);

        // 2. STM0 TIM0 read latches CAP (upper 32 bits) consistently
        machine
            .peripherals
            .stm0
            .advance_ticks(0x0000_0002_1234_5678);
        let (tim0, cap) = {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            let lo = bus.read_u32(&ctx, 0xF000_1010).unwrap();
            let hi = bus.read_u32(&ctx, 0xF000_102C).unwrap();
            (lo, hi)
        };
        assert_eq!(tim0, 0x1234_5678);
        assert_eq!(cap, 0x0000_0002);

        // 3. PORT00: configure P00.5 as output push-pull (IOCR4 PC5 = 0x10 << 11) and toggle via OMR
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            bus.write_u32(&ctx, 0xF003_A014, 0x0000_8000).unwrap();
            bus.write_u32(&ctx, 0xF003_A004, 1 << 5).unwrap();
            bus.write_u32(&ctx, 0xF003_A004, (1 << 5) | (1 << 21))
                .unwrap();
        }
        let edges = machine.peripherals.drain_gpio_edges();
        assert_eq!(
            edges,
            vec![
                GpioEdge {
                    now_ns: 1_000,
                    port: 0,
                    pin: 5,
                    level: true,
                },
                GpioEdge {
                    now_ns: 1_000,
                    port: 0,
                    pin: 5,
                    level: false,
                },
            ]
        );

        // 4. SMU_ID readable & PMS_EVRSTAT (offset 0x02C) reports healthy power rails
        let (smu_id, evrstat) = {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            let id = bus.read_u32(&ctx, 0xF003_6808).unwrap();
            let evr = bus.read_u32(&ctx, 0xF024_802C).unwrap();
            (id, evr)
        };
        assert_eq!(smu_id, 0x0099_C003);
        assert_eq!(evrstat, 0x0020_0205);
    }

    #[test]
    fn peripherals_aligned_with_velasim_reference_semantics() {
        use sim_core::{AccessCtx, AccessKind, Bus, GpioEdge, MasterId};

        let mut machine = Tc375Machine::new();
        let ctx = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 2_000);

        // --- SCU: WDT password XOR 0x3F, ENDINIT protection, CCUCON0 UP latch, RSTCON2/SWRSTCON ---
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            // Reset WDTSCON0: REL=0xFFFC, PW=0x003C -> readback PW^0x3F = 0x0003 -> 0xFFFC_000F
            assert_eq!(bus.read_u32(&ctx, 0xF003_62A8).unwrap(), 0xFFFC_000F);

            // Bad password sets WDTSSR.AE (bit 0) and keeps Safety ENDINIT locked
            bus.write_u32(&ctx, 0xF003_62A8, 0xFFFC_0001).unwrap();
            assert_ne!(bus.read_u32(&ctx, 0xF003_62B0).unwrap() & 1, 0);

            // Protected write to CCUCON0 while Safety ENDINIT is locked is ignored
            let orig_ccu0 = bus.read_u32(&ctx, 0xF003_6030).unwrap();
            bus.write_u32(&ctx, 0xF003_6030, 0x4000_0001).unwrap();
            assert_eq!(bus.read_u32(&ctx, 0xF003_6030).unwrap(), orig_ccu0);

            // Unlock Safety WDT: Password access (PW=0x003C, LCK=0, ENDINIT=1) then Modify (ENDINIT=0, LCK=1)
            bus.write_u32(&ctx, 0xF003_62A8, 0xFFFC_00F1).unwrap();
            bus.write_u32(&ctx, 0xF003_62A8, 0xFFFC_00F2).unwrap();
            assert!(bus.peripherals.scu.safety_open());

            // Stage CCUCON0 without UP (bit 30): writable bank updates, active clock unchanged
            let prev_stm = bus.peripherals.scu.stm_freq_hz();
            bus.write_u32(&ctx, 0xF003_6030, 0x0723_0111).unwrap();
            assert_eq!(bus.read_u32(&ctx, 0xF003_6030).unwrap(), 0x0723_0111);
            assert_eq!(bus.peripherals.scu.stm_freq_hz(), prev_stm);

            // Commit CCUCON0 with UP=1: active clock updates (100 MHz / 1 = 100 MHz)
            bus.write_u32(&ctx, 0xF003_6030, 0x4723_0111).unwrap();
            assert_eq!(bus.peripherals.scu.stm_freq_hz(), 100_000_000);

            // Unlock CPU0 WDT and verify RSTCON2 (0x64) bit 1 (CLRC) clears RSTSTAT cold history
            bus.write_u32(&ctx, 0xF003_624C, 0xFFFC_00F1).unwrap();
            bus.write_u32(&ctx, 0xF003_624C, 0xFFFC_00F2).unwrap();
            assert_eq!(bus.read_u32(&ctx, 0xF003_6050).unwrap(), 0x0001_0000);
            bus.write_u32(&ctx, 0xF003_6064, 1 << 1).unwrap();
            assert_eq!(bus.read_u32(&ctx, 0xF003_6050).unwrap(), 0);
            // SWRSTCON at 0x60 masks to 0xFF00
            bus.write_u32(&ctx, 0xF003_6060, 0xFFFF_FFFF).unwrap();
            assert_eq!(bus.read_u32(&ctx, 0xF003_6060).unwrap(), 0x0000_FF00);
        }

        // --- STM0: ID, ICR flag preservation, ISCR, TIM6 CAP latch, KRST ---
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            assert_eq!(bus.read_u32(&ctx, 0xF000_1008).unwrap(), 0x0000_C000);
            assert_eq!(bus.read_u32(&ctx, 0xF000_103C).unwrap(), 0x0000_0022);
            // Writing ICR preserves read-only CMP0IR/CMP1IR flags
            bus.write_u32(&ctx, 0xF000_103C, 0x0000_0001).unwrap();
            assert_eq!(bus.read_u32(&ctx, 0xF000_103C).unwrap(), 0x0000_0023);
            // ISCR clears CMP0IR (bit 0) and CMP1IR (bit 2)
            bus.write_u32(&ctx, 0xF000_1040, 0x5).unwrap();
            assert_eq!(bus.read_u32(&ctx, 0xF000_103C).unwrap(), 0x0000_0001);
            // TIM6 latches CAP
            bus.peripherals.stm0.advance_ticks(0x0000_0005_0000_0001);
            assert_eq!(bus.read_u32(&ctx, 0xF000_1028).unwrap(), 5);
            assert_eq!(bus.read_u32(&ctx, 0xF000_102C).unwrap(), 5);
            // KRST0 + KRST1 resets counter and sets RSTSTAT
            bus.write_u32(&ctx, 0xF000_10F4, 1).unwrap();
            bus.write_u32(&ctx, 0xF000_10F0, 1).unwrap();
            assert_eq!(bus.read_u32(&ctx, 0xF000_1010).unwrap(), 0);
            assert_eq!(bus.read_u32(&ctx, 0xF000_10F4).unwrap(), 2);
            bus.write_u32(&ctx, 0xF000_10EC, 1).unwrap();
            assert_eq!(bus.read_u32(&ctx, 0xF000_10F4).unwrap(), 0);
        }

        // --- PORT00: PDR0 default, IOCR mask, OMSR/OMCR, pull-up + PDISC ---
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            assert_eq!(bus.read_u32(&ctx, 0xF003_A008).unwrap(), 0x00C8_C001);
            assert_eq!(bus.read_u32(&ctx, 0xF003_A040).unwrap(), 0x2222_2222);
            // Pin 0 as input pull-up (PC0 = 0b00010 -> 0x10), Pin 1 as output push-pull (PC1 = 0x10 -> 0x80 << 8)
            bus.write_u32(&ctx, 0xF003_A010, 0x0000_8017).unwrap();
            assert_eq!(bus.read_u32(&ctx, 0xF003_A010).unwrap(), 0x0000_8010);
            // Pin 0 floats HIGH via pull-up; PDISC disables digital input
            assert_eq!(bus.read_u32(&ctx, 0xF003_A024).unwrap() & 1, 1);
            bus.write_u32(&ctx, 0xF003_A060, 1).unwrap();
            assert_eq!(bus.read_u32(&ctx, 0xF003_A024).unwrap() & 1, 0);
            // OMSR sets pin 1, OMCR clears pin 1
            bus.write_u32(&ctx, 0xF003_A090, 1 << 1).unwrap();
            bus.write_u32(&ctx, 0xF003_A094, 1 << 1).unwrap();
        }
        assert_eq!(
            machine.peripherals.drain_gpio_edges(),
            vec![
                GpioEdge {
                    now_ns: 2_000,
                    port: 0,
                    pin: 1,
                    level: true,
                },
                GpioEdge {
                    now_ns: 2_000,
                    port: 0,
                    pin: 1,
                    level: false,
                },
            ]
        );

        // --- SMU: reset defaults, KEYS lock/unlock, CMD RES, RMEF W0C ---
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            assert_eq!(bus.read_u32(&ctx, 0xF003_6824).unwrap(), 0);
            assert_eq!(bus.read_u32(&ctx, 0xF003_6828).unwrap(), 0x003F_FF00);
            assert_eq!(bus.read_u32(&ctx, 0xF003_6830).unwrap(), 0x003F_FF03);
            // Unlock KEYS (0xBC), write FSP, relock with non-0xBC -> KEYS reads 0
            bus.write_u32(&ctx, 0xF003_6834, 0xBC).unwrap();
            bus.write_u32(&ctx, 0xF003_6828, 0x0000_0001).unwrap();
            assert_eq!(bus.read_u32(&ctx, 0xF003_6828).unwrap(), 0x003F_FF01);
            bus.write_u32(&ctx, 0xF003_6834, 0x12).unwrap();
            assert_eq!(bus.read_u32(&ctx, 0xF003_6834).unwrap(), 0);
            // ACTIVATE_FSP -> FAULT; RELEASE_FSP without AGC.EFRST sets RES (bit 8)
            bus.write_u32(&ctx, 0xF003_6820, 1).unwrap();
            bus.write_u32(&ctx, 0xF003_6820, 2).unwrap();
            assert_ne!(bus.read_u32(&ctx, 0xF003_6824).unwrap() & (1 << 8), 0);
        }

        // --- PMS: EVRSDCTRL boot defaults & masks, EVRSTAT LPM reflection, MONBIST ---
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            assert_eq!(bus.read_u32(&ctx, 0xF024_8108).unwrap(), 0x3039_0001);
            // Setting EVRSDCTRL2.LPM (bit 30) reflects in EVRSTAT bit 22
            bus.write_u32(&ctx, 0xF024_8110, 1 << 30).unwrap();
            assert_ne!(bus.read_u32(&ctx, 0xF024_802C).unwrap() & (1 << 22), 0);
            // MONBISTCTRL.TSTEN sets MONBISTSTAT = PASS (0x9) and latches AG_STDBY0/1
            bus.write_u32(&ctx, 0xF024_8198, 1).unwrap();
            assert_eq!(bus.read_u32(&ctx, 0xF024_8190).unwrap(), 0x9);
            assert_eq!(bus.read_u32(&ctx, 0xF024_8188).unwrap(), 0x0000_FFF0);
            assert_eq!(bus.read_u32(&ctx, 0xF024_818C).unwrap(), 0x0001_FFBF);
        }
    }

    struct BlinkyObserver {
        core0_main_pc: u32,
        reached_core0_main: bool,
        edges: Vec<sim_core::GpioEdge>,
    }

    impl Observer for BlinkyObserver {
        fn wants(&self) -> Wants {
            if self.reached_core0_main {
                Wants::GPIO
            } else {
                Wants::INSN.union(Wants::GPIO)
            }
        }

        fn on_insn(&mut self, pc: u32, _raw: u32, _len: u8, _cycles: u32) {
            if pc == self.core0_main_pc {
                self.reached_core0_main = true;
            }
        }

        fn on_gpio_edge(&mut self, edge: sim_core::GpioEdge) {
            if edge.port == 0 && edge.pin == 5 {
                self.edges.push(edge);
            }
        }
    }

    fn load_official_blinky_elf() -> ElfImage {
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let elf_path = manifest_dir.join("../../../fixtures/tc375/Blinky_LED_1_KIT_TC375_LK.elf");
        let bytes = std::fs::read(&elf_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", elf_path.display()));
        ElfImage::parse(&bytes).expect("official Blinky ELF must parse")
    }

    #[test]
    #[ignore = "requires a locally built official Blinky ELF; see fixtures/tc375/manifest.toml"]
    fn blinky_reaches_core0_main_configures_300mhz_pll_and_toggles_p00_5() {
        let elf = load_official_blinky_elf();
        let mut machine = Tc375Machine::new();
        let ckpt = machine.prepare(&elf, None).unwrap();
        assert_eq!(ckpt.pc, 0xA000_0000);

        let mut obs = BlinkyObserver {
            core0_main_pc: 0x8000_09F4,
            reached_core0_main: false,
            edges: Vec::new(),
        };
        let report = machine.run(100_000, Some(&mut obs));
        assert_eq!(report.stop_reason, StopReason::StepBudgetReached);
        assert!(obs.reached_core0_main, "must reach core0_main (0x800009F4)");
        assert_eq!(machine.peripherals.scu.cpu0_freq_hz(), 300_000_000);
        assert_eq!(machine.peripherals.scu.stm_freq_hz(), 100_000_000);
        assert!(
            obs.edges.len() >= 2,
            "expected initLED set-high + first blinkLED toggle on P00.5, got {:?}",
            obs.edges
        );
        assert!(obs.edges[0].level);
        assert!(!obs.edges[1].level);
    }

    /// Full Stage 2a acceptance test (opt in with `cargo test --release -- --ignored`):
    /// verifies real SSW -> `core0_main` -> >=3 consecutive alternating P00.5 steady-state toggles
    /// with ~500 ms simulated interval.
    #[cfg(not(debug_assertions))]
    #[test]
    #[ignore = "requires a locally built official Blinky ELF; see fixtures/tc375/manifest.toml"]
    fn blinky_stage2a_acceptance_three_500ms_p00_5_toggles() {
        let elf = load_official_blinky_elf();
        let mut machine = Tc375Machine::new();
        machine.prepare(&elf, None).unwrap();

        let mut obs = BlinkyObserver {
            core0_main_pc: 0x8000_09F4,
            reached_core0_main: false,
            edges: Vec::new(),
        };
        let mut remaining: u64 = 600_000_000;
        while remaining > 0 && obs.edges.len() < 5 {
            let chunk = remaining.min(100_000);
            let report = machine.run(chunk, Some(&mut obs));
            assert_eq!(report.stop_reason, StopReason::StepBudgetReached);
            remaining -= chunk;
        }

        assert!(obs.reached_core0_main, "must reach core0_main (0x800009F4)");
        assert!(
            obs.edges.len() >= 5,
            "expected at least 5 P00.5 edges (init + 4 toggles), got {}",
            obs.edges.len()
        );

        // Edges [1..5] are 4 consecutive alternating blinkLED toggles (3 steady-state ~500 ms intervals)
        for pair in obs.edges[1..5].windows(2) {
            assert_ne!(
                pair[0].level, pair[1].level,
                "consecutive P00.5 edges must alternate"
            );
            let delta_ns = pair[1].now_ns - pair[0].now_ns;
            assert!(
                (499_000_000..=501_000_000).contains(&delta_ns),
                "expected ~500 ms toggle interval, got {delta_ns} ns"
            );
        }
    }

    #[test]
    fn negative_regressions_state_unchanged_on_error() {
        use sim_core::{AccessCtx, AccessKind, Bus, BusErrorKind, MasterId};

        let mut machine = Tc375Machine::new();
        let ctx = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 5_000);

        // 1. ST.D to last word of DSPR0 (0x7003_BFFC) must fault atomically without mutating low word.
        let std_raw: u32 = 0x0940_3289; // st.d [%a3]0, %e2
        machine
            .memory
            .host_write_region(RegionId::PFlash, 0, &std_raw.to_le_bytes());
        let last_word_addr = crate::DSPR0_GLOBAL_BASE + crate::DSPR0_SIZE as u32 - 4;
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            bus.write_u32(&ctx, last_word_addr, 0x1122_3344).unwrap();
        }
        machine.cpu0.set_pc(0x8000_0000);
        machine.cpu0.a[3] = last_word_addr;
        machine.cpu0.d[2] = 0xDEAD_BEEF;
        machine.cpu0.d[3] = 0xCAFE_BABE;
        let report = machine.run(1, None);
        assert!(matches!(
            report.stop_reason,
            StopReason::BusFault {
                pc: 0x8000_0000,
                ref error,
            } if error.kind == BusErrorKind::OutOfBounds
        ));
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            assert_eq!(bus.read_u32(&ctx, last_word_addr).unwrap(), 0x1122_3344);
        }

        // 2. 64-bit write to SMU_CLC (0xF003_6800) must fail with UnsupportedWidth and leave CLC unchanged.
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            assert_eq!(bus.read_u32(&ctx, 0xF003_6800).unwrap(), 0);
            let err = bus
                .write_u64(&ctx, 0xF003_6800, 0x0000_0000_0000_0009)
                .unwrap_err();
            assert_eq!(err.kind, BusErrorKind::UnsupportedWidth);
            assert_eq!(bus.read_u32(&ctx, 0xF003_6800).unwrap(), 0);
        }

        // 3. 64-bit read from STM0_TIM0 (0xF000_1010) must fail with UnsupportedWidth and NOT latch CAP.
        machine
            .peripherals
            .stm0
            .advance_ticks(0x0000_0007_1234_5678);
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            let err = bus.read_u64(&ctx, 0xF000_1010).unwrap_err();
            assert_eq!(err.kind, BusErrorKind::UnsupportedWidth);
            assert_eq!(bus.read_u32(&ctx, 0xF000_102C).unwrap(), 0);
        }

        // 4. 64-bit MMIO accesses on SCU, PORT00, PMS must fail with UnsupportedWidth.
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            assert_eq!(
                bus.read_u64(&ctx, 0xF003_6008).unwrap_err().kind,
                BusErrorKind::UnsupportedWidth
            );
            assert_eq!(
                bus.write_u64(&ctx, 0xF003_A000, 1).unwrap_err().kind,
                BusErrorKind::UnsupportedWidth
            );
            assert_eq!(
                bus.read_u64(&ctx, 0xF024_8008).unwrap_err().kind,
                BusErrorKind::UnsupportedWidth
            );
        }

        // 5. Unimplemented SCU register 0xF003_6038 must fail with Unmapped on read, locked write, AND unlocked write.
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            assert!(!bus.peripherals.scu.safety_open());
            assert_eq!(
                bus.read_u32(&ctx, 0xF003_6038).unwrap_err().kind,
                BusErrorKind::Unmapped
            );
            assert_eq!(
                bus.write_u32(&ctx, 0xF003_6038, 0x1234).unwrap_err().kind,
                BusErrorKind::Unmapped
            );
            // Unlock Safety ENDINIT and verify write still returns Unmapped.
            bus.write_u32(&ctx, 0xF003_62A8, 0xFFFC_00F1).unwrap();
            bus.write_u32(&ctx, 0xF003_62A8, 0xFFFC_00F2).unwrap();
            assert!(bus.peripherals.scu.safety_open());
            assert_eq!(
                bus.write_u32(&ctx, 0xF003_6038, 0x1234).unwrap_err().kind,
                BusErrorKind::Unmapped
            );
        }

        // 6. LDMST on P00_IOCR4 (0xF003_A014) succeeds explicitly and updates only masked bits.
        let ldmst_raw: u32 = 0x0840_3249; // ldmst [%a3]0, %e2
        machine
            .memory
            .host_write_region(RegionId::PFlash, 0, &ldmst_raw.to_le_bytes());
        machine.peripherals.port00.iocr[1] = 0x0000_0080;
        machine.cpu0.set_pc(0x8000_0000);
        machine.cpu0.a[3] = 0xF003_A014; // P00_IOCR4
        machine.cpu0.d[2] = 0x0000_8000; // value: P00.5 push-pull output
        machine.cpu0.d[3] = 0x0000_F800; // mask: PC5 bits
        let report = machine.run(1, None);
        assert_eq!(report.stop_reason, StopReason::StepBudgetReached);
        assert_eq!(machine.peripherals.port00.iocr[1], 0x0000_8080);
        assert!(machine.peripherals.port00.is_output(5));

        // 7. LDMST on unsupported P00_OMR (0xF003_A004) fails with UnsupportedAtomic and does NOT toggle P00.5.
        machine.peripherals.drain_gpio_edges();
        assert!(!machine.peripherals.port00.pin_level(5));
        machine.cpu0.set_pc(0x8000_0000);
        machine.cpu0.a[3] = 0xF003_A004; // P00_OMR
        machine.cpu0.d[2] = 1 << 5;
        machine.cpu0.d[3] = 1 << 5;
        let report = machine.run(1, None);
        assert!(matches!(
            report.stop_reason,
            StopReason::BusFault {
                pc: 0x8000_0000,
                ref error,
            } if error.kind == BusErrorKind::UnsupportedAtomic
        ));
        assert!(!machine.peripherals.port00.pin_level(5));
        assert!(machine.peripherals.drain_gpio_edges().is_empty());

        // 8. Illegal byte write to read-only STM0 TIM0+1 (0xF000_1011) must fail WITHOUT latching CAP.
        machine.peripherals.stm0.cap = 0xDEAD_BEEF;
        machine.peripherals.stm0.ticks = 0x1234_5678_9ABC_DEF0;
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            let err = bus.write_u8(&ctx, 0xF000_1011, 0x55).unwrap_err();
            assert_eq!(err.kind, BusErrorKind::Unmapped);
            assert_eq!(bus.read_u32(&ctx, 0xF000_102C).unwrap(), 0xDEAD_BEEF);
        }
    }

    #[test]
    fn ir_arbitration_tos_mapping_srpn_zero_and_setr_clrr_semantics() {
        use crate::periph::ir::{
            IR_INT_MOD_ID, SRC_ASCLIN0_RX, SRC_ASCLIN0_TX, SRC_CLRR_BIT, SRC_IOV_BIT,
            SRC_IOVCLR_BIT, SRC_SETR_BIT, SRC_SRE_BIT, SRC_SRR_BIT, SRC_SWS_BIT, SRC_SWSCLR_BIT,
            SRC_TOS_SHIFT, TOS_CPU0, TOS_CPU1, TOS_CPU2, TOS_DMA,
        };
        use sim_core::{AccessCtx, AccessKind, Bus, IrqEvent, IrqEventKind, MasterId, PendingIrq};

        let mut machine = Tc375Machine::new();
        let ctx = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 0);

        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            // INT_ID readable; writes to IR_INT rejected as ReadOnly.
            assert_eq!(bus.read_u32(&ctx, 0xF003_7008).unwrap(), IR_INT_MOD_ID);
            assert_eq!(
                bus.write_u32(&ctx, 0xF003_7008, 0).unwrap_err().kind,
                sim_core::BusErrorKind::ReadOnly
            );

            // 1. TOS=1 (DMA) must NOT route to CPU0 or CPU1.
            bus.write_u32(
                &ctx,
                0xF003_8050,
                SRC_SETR_BIT | SRC_SRE_BIT | (u32::from(TOS_DMA) << SRC_TOS_SHIFT) | 10,
            )
            .unwrap();
        }
        assert_eq!(machine.peripherals.ir.pending_for_cpu(0), None);
        assert_eq!(machine.peripherals.ir.pending_for_cpu(1), None);

        // 2. TOS=2 -> CPU1, TOS=3 -> CPU2 (not TOS == core_id).
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            bus.write_u32(
                &ctx,
                0xF003_8050,
                SRC_SETR_BIT | SRC_SRE_BIT | (u32::from(TOS_CPU1) << SRC_TOS_SHIFT) | 12,
            )
            .unwrap();
            bus.write_u32(
                &ctx,
                0xF003_8054,
                SRC_SETR_BIT | SRC_SRE_BIT | (u32::from(TOS_CPU2) << SRC_TOS_SHIFT) | 7,
            )
            .unwrap();
        }
        assert_eq!(machine.peripherals.ir.pending_for_cpu(0), None);
        assert_eq!(
            machine.peripherals.ir.pending_for_cpu(1),
            Some(PendingIrq {
                id: SRC_ASCLIN0_TX,
                priority: 12
            })
        );
        assert_eq!(
            machine.peripherals.ir.pending_for_cpu(2),
            Some(PendingIrq {
                id: SRC_ASCLIN0_RX,
                priority: 7
            })
        );

        // 3. CPU target with SRPN=0 must never be delivered.
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            bus.write_u32(
                &ctx,
                0xF003_8050,
                SRC_SETR_BIT | SRC_SRE_BIT | (u32::from(TOS_CPU0) << SRC_TOS_SHIFT),
            )
            .unwrap();
        }
        assert_eq!(machine.peripherals.ir.pending_for_cpu(0), None);

        // 4. Priority arbitration, non-destructive query, acknowledge, and SETR/CLRR/IOV/SWS.
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            bus.write_u32(
                &ctx,
                0xF003_8050,
                SRC_CLRR_BIT | SRC_SRE_BIT | (u32::from(TOS_CPU0) << SRC_TOS_SHIFT) | 19,
            )
            .unwrap();
            bus.write_u32(
                &ctx,
                0xF003_8054,
                SRC_SETR_BIT | SRC_SRE_BIT | (u32::from(TOS_CPU0) << SRC_TOS_SHIFT) | 25,
            )
            .unwrap();
        }
        // Pulse TX twice -> sets SRR and then IOV
        machine.peripherals.ir.submit_event(IrqEvent {
            id: SRC_ASCLIN0_TX,
            kind: IrqEventKind::Pulse,
        });
        machine.peripherals.ir.submit_event(IrqEvent {
            id: SRC_ASCLIN0_TX,
            kind: IrqEventKind::Pulse,
        });
        assert_ne!(
            machine.peripherals.ir.src_reg(SRC_ASCLIN0_TX) & (SRC_SRR_BIT | SRC_IOV_BIT),
            0
        );
        assert_ne!(
            machine.peripherals.ir.src_reg(SRC_ASCLIN0_RX) & SRC_SWS_BIT,
            0
        );

        // Query winner (RX prio 25 > TX prio 19) twice without clearing SRR.
        let win1 = machine.peripherals.ir.pending_for_cpu(0);
        let win2 = machine.peripherals.ir.pending_for_cpu(0);
        assert_eq!(
            win1,
            Some(PendingIrq {
                id: SRC_ASCLIN0_RX,
                priority: 25
            })
        );
        assert_eq!(win1, win2);
        // TC3xx UM §16.6.2.1: INT_LWSR0 holds STAT[31]=1, ID[26:16]=0x15, PN[7:0]=0x19 (no TC4x VALID bit 12).
        assert_eq!(machine.peripherals.ir.lwsr(TOS_CPU0), 0x8015_0019);

        // Acknowledge winner -> clears RX SRR, records TC3xx INT_LASR0 (bit 31 reserved 0!), promotes TX (prio 19).
        machine.peripherals.ir.acknowledge(0, SRC_ASCLIN0_RX);
        assert_eq!(
            machine.peripherals.ir.src_reg(SRC_ASCLIN0_RX) & SRC_SRR_BIT,
            0
        );
        assert_eq!(machine.peripherals.ir.lasr(TOS_CPU0), 0x0015_0019);
        assert_eq!(machine.peripherals.ir.lasr(TOS_CPU0) & (1 << 31), 0);
        assert_eq!(
            machine.peripherals.ir.pending_for_cpu(0),
            Some(PendingIrq {
                id: SRC_ASCLIN0_TX,
                priority: 19
            })
        );

        // IOVCLR and SWSCLR clear sticky status bits; CLRR clears SRR.
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            bus.write_u32(
                &ctx,
                0xF003_8050,
                SRC_CLRR_BIT | SRC_IOVCLR_BIT | SRC_SRE_BIT | 19,
            )
            .unwrap();
            bus.write_u32(&ctx, 0xF003_8054, SRC_SWSCLR_BIT | SRC_SRE_BIT | 25)
                .unwrap();
        }
        assert_eq!(
            machine.peripherals.ir.src_reg(SRC_ASCLIN0_TX) & (SRC_SRR_BIT | SRC_IOV_BIT),
            0
        );
        assert_eq!(
            machine.peripherals.ir.src_reg(SRC_ASCLIN0_RX) & SRC_SWS_BIT,
            0
        );
        assert_eq!(machine.peripherals.ir.pending_for_cpu(0), None);
    }

    #[test]
    fn asclin0_clc_csr_tx_timing_independent_rx_irq_and_negative_regressions() {
        use crate::periph::asclin::{FLAGS_RFL, FLAGS_RFO, FLAGS_RFU, FLAGS_TC, FLAGS_TFL};
        use crate::periph::ir::{SRC_ASCLIN0_RX, SRC_SRE_BIT};
        use sim_core::{AccessCtx, AccessKind, Bus, BusErrorKind, MasterId};
        use tricore_cpu::{
            CSFR_BIV, CSFR_FCX, CSFR_ICR, CSFR_ISP, CSFR_LCX, ICR_IE_BIT, csa_link_from_ea,
        };

        let mut machine = Tc375Machine::new();
        let ctx = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 0);

        // 1. Reset state: CLC disabled (DISR=1, DISS=1), CSR CON=0; enable/disable toggle readback.
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            assert_eq!(bus.read_u32(&ctx, 0xF000_0600).unwrap(), 0x3);
            assert_eq!(bus.read_u32(&ctx, 0xF000_064C).unwrap(), 0x0);

            // Enable CLC, turn clock on -> CON=1, turn clock off -> CON=0, turn clock back on -> CON=1.
            bus.write_u32(&ctx, 0xF000_0600, 0x0).unwrap();
            assert_eq!(bus.read_u32(&ctx, 0xF000_0600).unwrap(), 0x0);
            bus.write_u32(&ctx, 0xF000_064C, 0x2).unwrap();
            assert_eq!(bus.read_u32(&ctx, 0xF000_064C).unwrap(), 0x8000_0002);
            bus.write_u32(&ctx, 0xF000_064C, 0x0).unwrap();
            assert_eq!(bus.read_u32(&ctx, 0xF000_064C).unwrap(), 0x0000_0000);
            bus.write_u32(&ctx, 0xF000_064C, 0x1).unwrap(); // fCLC = fSPB
            assert_eq!(bus.read_u32(&ctx, 0xF000_064C).unwrap(), 0x8000_0001);

            // Configure ASC 8N1, TX ENO=1 INW=1 INTLEVEL=0, RX ENI=1 OUTW=1 INTLEVEL=0.
            bus.write_u32(&ctx, 0xF000_0618, (1 << 16) | (1 << 9))
                .unwrap(); // FRAMECON: MODE=ASC, STOP=1
            bus.write_u32(&ctx, 0xF000_061C, 7).unwrap(); // DATCON: 8-bit
            bus.write_u32(&ctx, 0xF000_0614, (15 << 16) | 9).unwrap(); // BITCON: OS=16, PRESC=10
            bus.write_u32(&ctx, 0xF000_0620, (1 << 16) | 10).unwrap(); // BRG: num=1, den=10
            bus.write_u32(&ctx, 0xF000_060C, (1 << 6) | (1 << 1))
                .unwrap(); // TXFIFOCON
            bus.write_u32(&ctx, 0xF000_0610, (1 << 6) | (1 << 1))
                .unwrap(); // RXFIFOCON
            bus.write_u32(&ctx, 0xF000_0640, FLAGS_TFL | FLAGS_RFL)
                .unwrap();

            // 2. TXDATA queues into FIFO; must NOT emit immediately on write.
            bus.write_u32(&ctx, 0xF000_0644, u32::from(b'A')).unwrap();
            assert_eq!((bus.read_u32(&ctx, 0xF000_060C).unwrap() >> 16) & 0x1F, 1);

            // 3. Negative regressions: unsupported LDMST on TXDATA/FLAGS/RXDATA, read-only byte write to RXDATA+1.
            assert_eq!(
                bus.atomic_ldmst(&ctx, 0xF000_0644, b'Z' as u32, 0xFF)
                    .unwrap_err()
                    .kind,
                BusErrorKind::UnsupportedAtomic
            );
            assert_eq!(
                bus.atomic_ldmst(&ctx, 0xF000_0634, 0, 0xFF)
                    .unwrap_err()
                    .kind,
                BusErrorKind::UnsupportedAtomic
            );
            assert_eq!(
                bus.write_u8(&ctx, 0xF000_0649, 0xAA).unwrap_err().kind,
                BusErrorKind::ReadOnly
            );
            // FIFO still has only 'A' and RFU was NOT set by the rejected write.
            assert_eq!((bus.read_u32(&ctx, 0xF000_060C).unwrap() >> 16) & 0x1F, 1);
            assert_eq!(bus.read_u32(&ctx, 0xF000_0634).unwrap() & FLAGS_RFU, 0);
        }
        assert!(machine.peripherals.drain_uart_tx().is_empty());

        // Advance simulation time past frame duration -> 'A' shifts out, TFL & TC set.
        let dur = machine
            .peripherals
            .asclin0
            .frame_duration_ns(machine.peripherals.asclin0_input_clock_hz());
        assert!(dur > 0);
        machine.peripherals.tick_and_commit_irqs(1);
        assert!(machine.peripherals.drain_uart_tx().is_empty()); // still in flight!
        machine.peripherals.tick_and_commit_irqs(1 + dur);
        let tx = machine.peripherals.drain_uart_tx();
        assert_eq!(tx.len(), 1);
        assert_eq!(tx[0].byte, b'A');
        assert_ne!(
            machine.peripherals.asclin0.flags & (FLAGS_TFL | FLAGS_TC),
            0
        );

        // 4. Independent host -> firmware RX path + RX IRQ delivery into CPU0 ISR -> RFE.
        // Main loop at 0x8000_0000: `j .` (0x003C)
        // RX ISR at BIV(0x8000_0100) | (20 << 5) = 0x8000_0380:
        //   movh.a %a2, 0xF000     -> 0xF000_2091
        //   lea %a2, [%a2]0x0648   -> 0x0648_22D9? Use simple `rfe16` (0x8000) after verifying entry,
        //   and verify RXDATA/RXDATAD/RFU/RFO behavior directly.
        let mut pflash_code = vec![0u8; 0x400];
        pflash_code[0x00..0x02].copy_from_slice(&0x003Cu16.to_le_bytes()); // j +0
        pflash_code[0x380..0x382].copy_from_slice(&0x8000u16.to_le_bytes()); // rfe16 at SRPN=20
        machine
            .memory
            .host_write_region(RegionId::PFlash, 0, &pflash_code);

        // Set up CSA list in DSPR0
        let link0 = csa_link_from_ea(0x7000_0000);
        let link1 = csa_link_from_ea(0x7000_0040);
        machine
            .memory
            .host_write_region(RegionId::Dspr0, 0x00, &link1.to_le_bytes());
        machine
            .memory
            .host_write_region(RegionId::Dspr0, 0x40, &0u32.to_le_bytes());
        machine.cpu0.set_pc(0x8000_0000);
        machine.cpu0.write_csfr(CSFR_BIV, 0x8000_0100);
        machine.cpu0.write_csfr(CSFR_ISP, 0x7000_0800);
        machine.cpu0.write_csfr(CSFR_FCX, link0);
        machine.cpu0.write_csfr(CSFR_LCX, link1);
        machine.cpu0.write_csfr(CSFR_ICR, ICR_IE_BIT);

        // Enable SRC_ASCLIN0RX (0xF003_8054) with SRPN=20, TOS=0, SRE=1
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            bus.write_u32(&ctx, 0xF003_8054, SRC_SRE_BIT | 20).unwrap();
        }
        assert!(machine.peripherals.asclin0.inject_rx_byte(0x5A));
        assert!(machine.peripherals.asclin0.inject_rx_byte(0xA5));

        struct RxIrqObs {
            enters: Vec<sim_core::IrqEnterEvent>,
            returns: Vec<sim_core::IrqReturnEvent>,
        }
        impl Observer for RxIrqObs {
            fn wants(&self) -> Wants {
                Wants::IRQ
            }
            fn on_irq_enter(&mut self, event: sim_core::IrqEnterEvent) {
                self.enters.push(event);
            }
            fn on_irq_return(&mut self, event: sim_core::IrqReturnEvent) {
                self.returns.push(event);
            }
        }
        let mut obs = RxIrqObs {
            enters: Vec::new(),
            returns: Vec::new(),
        };
        let report = machine.run(2, Some(&mut obs));
        assert_eq!(report.stop_reason, StopReason::StepBudgetReached);
        assert_eq!(obs.enters.len(), 1);
        assert_eq!(obs.enters[0].irq_id, SRC_ASCLIN0_RX);
        assert_eq!(obs.enters[0].priority, 20);
        assert_eq!(obs.enters[0].vector_pc, 0x8000_0380);
        assert_eq!(obs.returns.len(), 1);
        assert_eq!(obs.returns[0].return_pc, 0x8000_0000);

        // Verify RXDATAD peeks without popping, RXDATA pops in FIFO order, and empty RXDATA sets RFU.
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            assert_eq!(bus.read_u32(&ctx, 0xF000_0650).unwrap(), 0x5A); // RXDATAD peek
            assert_eq!((bus.read_u32(&ctx, 0xF000_0610).unwrap() >> 16) & 0x1F, 2);
            assert_eq!(bus.read_u32(&ctx, 0xF000_0648).unwrap(), 0x5A); // RXDATA pop #1
            assert_eq!(bus.read_u32(&ctx, 0xF000_0648).unwrap(), 0xA5); // RXDATA pop #2
            assert_eq!((bus.read_u32(&ctx, 0xF000_0610).unwrap() >> 16) & 0x1F, 0);
            assert_eq!(bus.read_u32(&ctx, 0xF000_0648).unwrap(), 0); // underflow
            assert_ne!(bus.read_u32(&ctx, 0xF000_0634).unwrap() & FLAGS_RFU, 0);
        }

        // Verify RX FIFO overflow (17th byte rejected and sets RFO).
        for b in 0..16u8 {
            assert!(machine.peripherals.asclin0.inject_rx_byte(b));
        }
        assert!(!machine.peripherals.asclin0.inject_rx_byte(0xFF));
        assert_ne!(machine.peripherals.asclin0.flags & FLAGS_RFO, 0);
    }

    fn load_official_uart_vcom_elf() -> ElfImage {
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let elf_path = manifest_dir.join("../../../fixtures/tc375/UART_VCOM_1_KIT_TC375_LK.elf");
        let bytes = std::fs::read(&elf_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", elf_path.display()));
        ElfImage::parse(&bytes).expect("official UART VCOM ELF must parse")
    }

    /// Full Stage 2b acceptance test: runs official `UART_VCOM_1_KIT_TC375_LK.elf` from `_START`
    /// through real SSW, `core0_main`, `init_UART`, `send_UART_message`, and `asclin0_Tx_ISR`,
    /// verifying exact 12-byte `Hello World!` output in simulation time and TX ISR entry/return.
    #[test]
    #[ignore = "requires a locally built official UART VCOM ELF; see fixtures/tc375/manifest.toml"]
    fn uart_vcom_stage2b_acceptance_hello_world_and_tx_isr_round_trip() {
        use crate::periph::asclin::FLAGS_TC;
        use crate::periph::ir::SRC_ASCLIN0_TX;

        struct UartStage2bObserver {
            tx_events: Vec<sim_core::UartTxEvent>,
            irq_enters: Vec<sim_core::IrqEnterEvent>,
            irq_returns: Vec<sim_core::IrqReturnEvent>,
        }

        impl Observer for UartStage2bObserver {
            fn wants(&self) -> Wants {
                Wants::UART.union(Wants::IRQ)
            }

            fn on_uart_tx(&mut self, event: sim_core::UartTxEvent) {
                self.tx_events.push(event);
            }

            fn on_irq_enter(&mut self, event: sim_core::IrqEnterEvent) {
                self.irq_enters.push(event);
            }

            fn on_irq_return(&mut self, event: sim_core::IrqReturnEvent) {
                self.irq_returns.push(event);
            }
        }

        let elf = load_official_uart_vcom_elf();
        let mut machine = Tc375Machine::new();
        let ckpt = machine.prepare(&elf, None).unwrap();
        assert_eq!(ckpt.pc, 0xA000_0000);

        let mut obs = UartStage2bObserver {
            tx_events: Vec::new(),
            irq_enters: Vec::new(),
            irq_returns: Vec::new(),
        };
        // Run well past the 12th byte (~396k steps) into the steady-state while(1) loop
        // to ensure no trailing garbage bytes or spurious IRQs occur after `Hello World!`.
        let report = machine.run(550_000, Some(&mut obs));
        assert_eq!(report.stop_reason, StopReason::StepBudgetReached);
        assert_eq!(report.final_pc, 0x8000_1052);
        assert_eq!(machine.peripherals.asclin0.tx_fifo_len(), 0);
        assert!(!machine.peripherals.asclin0.has_active_tx());
        assert_ne!(machine.peripherals.asclin0.flags & FLAGS_TC, 0);

        let payload: Vec<u8> = obs.tx_events.iter().map(|e| e.byte).collect();
        assert_eq!(
            payload.as_slice(),
            b"Hello World!",
            "expected exact 12-byte Hello World! with no trailing bytes, got {:?}",
            String::from_utf8_lossy(&payload)
        );
        // Verify bytes are paced by simulation time (~86.9 us per byte @ 115200 baud, not instant)
        // and we observed at least 300 us of quiet time after the 12th byte.
        for pair in obs.tx_events.windows(2) {
            let dt = pair[1].now_ns - pair[0].now_ns;
            assert!(
                (80_000..=95_000).contains(&dt),
                "expected ~86.8 us byte interval at 115200 baud, got {dt} ns"
            );
        }
        assert!(
            report.now_ns - obs.tx_events[11].now_ns > 300_000,
            "must continue running well past the 12th byte"
        );

        // Verify ASCLIN0 TX ISR entered (__intvec_tc0_19 @ 0x802FE260, SRPN=19) and returned via RFE.
        assert_eq!(
            obs.irq_enters.len(),
            2,
            "expected 2 ASCLIN0 TX ISR entries with no spurious re-triggers"
        );
        assert_eq!(
            obs.irq_enters.len(),
            obs.irq_returns.len(),
            "every entered TX ISR must return cleanly via RFE"
        );
        for (enter, ret) in obs.irq_enters.iter().zip(obs.irq_returns.iter()) {
            assert_eq!(enter.irq_id, SRC_ASCLIN0_TX);
            assert_eq!(enter.priority, 19);
            assert_eq!(enter.vector_pc, 0x802F_E260);
            assert_eq!(ret.return_pc, enter.from_pc);
            assert_eq!(ret.prev_ccpn, 19);
            assert_eq!(ret.new_ccpn, 0);
        }
        // TC3xx UM §16.6.2.2: INT_LASR0 after acknowledging SRC_ASCLIN0_TX (0x14, SRPN=0x13) has bit 31 = 0.
        {
            use sim_core::{AccessCtx, AccessKind, Bus, MasterId};
            let ctx = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, report.now_ns);
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            assert_eq!(bus.read_u32(&ctx, 0xF003_7204).unwrap(), 0x0014_0013);
        }
    }

    #[test]
    fn asclin0_nonzero_fifo_threshold_combined_vs_batch_and_src_retrigger_and_irq_fcd_time() {
        use crate::periph::asclin::{FLAGS_RFL, FLAGS_TFL};
        use crate::periph::ir::{
            SRC_ASCLIN0_RX, SRC_ASCLIN0_TX, SRC_CLRR_BIT, SRC_IOV_BIT, SRC_SETR_BIT, SRC_SRE_BIT,
            SRC_SRR_BIT, SRC_SWS_BIT,
        };
        use sim_core::{AccessCtx, AccessKind, Bus, IrqEvent, MasterId};
        use tricore_cpu::{
            CSFR_BIV, CSFR_FCX, CSFR_ICR, CSFR_ISP, CSFR_LCX, ICR_IE_BIT, csa_link_from_ea,
        };

        // --- 1. ASCLIN0 non-zero TX FIFO threshold (INTLEVEL=2): Combined(FM=0), Single(FM=1), Batch(FM=2) ---
        for (fm, expected_fills) in [
            (0u32, vec![2usize, 1, 0]), // Combined: triggers at 2, 1, 0
            (1u32, vec![2usize, 1, 0]), // Single: triggers at 2, 1, 0
            (2u32, vec![2usize]),       // Batch: triggers ONLY on crossing >2 -> 2
        ] {
            let mut machine = Tc375Machine::new();
            let ctx = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 0);
            {
                let mut bus = Tc375BusView {
                    memory: &mut machine.memory,
                    peripherals: &mut machine.peripherals,
                };
                bus.write_u32(&ctx, 0xF000_0600, 0).unwrap(); // CLC enable
                bus.write_u32(&ctx, 0xF000_064C, 1).unwrap(); // CSR fCLC=fSPB
                bus.write_u32(&ctx, 0xF000_0618, (1 << 16) | (1 << 9))
                    .unwrap(); // ASC, 1 stop
                bus.write_u32(&ctx, 0xF000_061C, 7).unwrap(); // 8-bit
                bus.write_u32(&ctx, 0xF000_0614, (15 << 16) | 9).unwrap();
                bus.write_u32(&ctx, 0xF000_0620, (1 << 16) | 10).unwrap();
                // TXFIFOCON: INTLEVEL=2, INW=1, FM=fm, ENO=1
                bus.write_u32(&ctx, 0xF000_060C, (2 << 8) | (1 << 6) | (fm << 4) | 2)
                    .unwrap();
                bus.write_u32(&ctx, 0xF000_0640, FLAGS_TFL).unwrap();
                // Queue 4 bytes so pops leave remaining fills: 3, 2, 1, 0
                for b in b"ABCD" {
                    bus.write_u32(&ctx, 0xF000_0644, u32::from(*b)).unwrap();
                }
            }

            let f_in = machine.peripherals.asclin0_input_clock_hz();
            let dur = machine.peripherals.asclin0.frame_duration_ns(f_in);
            let mut triggered_fills = Vec::new();
            let mut now = 1u64;
            for _ in 0..4 {
                machine.peripherals.asclin0.tick(now, f_in);
                let mut irqs: Vec<IrqEvent> = Vec::new();
                machine.peripherals.asclin0.drain_irqs(&mut irqs);
                if irqs.iter().any(|e| e.id == SRC_ASCLIN0_TX) {
                    triggered_fills.push(machine.peripherals.asclin0.tx_fifo_len());
                }
                now += dur;
            }
            assert_eq!(
                triggered_fills, expected_fills,
                "TX FIFO INTLEVEL=2 mismatch for FM={fm}"
            );
        }

        // --- 2. ASCLIN0 non-zero RX FIFO threshold (INTLEVEL=2): Combined vs Batch ---
        for (fm, expected_fills) in [
            (0u32, vec![3usize, 4]), // Combined: triggers when fill > 2 (at 3 and 4)
            (2u32, vec![3usize]),    // Batch: triggers ONLY on crossing 2 -> 3
        ] {
            let mut machine = Tc375Machine::new();
            let ctx = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 0);
            {
                let mut bus = Tc375BusView {
                    memory: &mut machine.memory,
                    peripherals: &mut machine.peripherals,
                };
                bus.write_u32(&ctx, 0xF000_0600, 0).unwrap();
                bus.write_u32(&ctx, 0xF000_064C, 1).unwrap(); // CSR clock active
                bus.write_u32(&ctx, 0xF000_0618, (1 << 16) | (1 << 9))
                    .unwrap();
                bus.write_u32(&ctx, 0xF000_0610, (2 << 8) | (1 << 6) | (fm << 4) | 2)
                    .unwrap();
                bus.write_u32(&ctx, 0xF000_0640, FLAGS_RFL).unwrap();
            }
            let mut triggered_fills = Vec::new();
            for b in b"WXYZ" {
                assert!(machine.peripherals.asclin0.inject_rx_byte(*b));
                let mut irqs: Vec<IrqEvent> = Vec::new();
                machine.peripherals.asclin0.drain_irqs(&mut irqs);
                if irqs.iter().any(|e| e.id == SRC_ASCLIN0_RX) {
                    triggered_fills.push(machine.peripherals.asclin0.rx_fifo_len());
                }
            }
            assert_eq!(
                triggered_fills, expected_fills,
                "RX FIFO INTLEVEL=2 mismatch for FM={fm}"
            );
        }

        // --- 3. SRC already pending (SRR=1) + software SETR must set IOV ---
        let mut machine = Tc375Machine::new();
        let ctx = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 0);
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            // First SETR: SRR=1, SWS=1, IOV=0
            bus.write_u32(&ctx, 0xF003_8050, SRC_SETR_BIT | SRC_SRE_BIT | 10)
                .unwrap();
            let r1 = bus.read_u32(&ctx, 0xF003_8050).unwrap();
            assert_ne!(r1 & SRC_SRR_BIT, 0);
            assert_ne!(r1 & SRC_SWS_BIT, 0);
            assert_eq!(r1 & SRC_IOV_BIT, 0);

            // Second SETR while SRR=1: MUST set IOV=1
            bus.write_u32(&ctx, 0xF003_8050, SRC_SETR_BIT | SRC_SRE_BIT | 10)
                .unwrap();
            let r2 = bus.read_u32(&ctx, 0xF003_8050).unwrap();
            assert_ne!(r2 & SRC_SRR_BIT, 0);
            assert_ne!(r2 & SRC_IOV_BIT, 0);

            // Clean up before next probe
            bus.write_u32(&ctx, 0xF003_8050, SRC_CLRR_BIT | (1 << 28) | (1 << 30))
                .unwrap();
        }

        // --- 4. IRQ entry hitting FCD (FCX == LCX) must advance total_cycles, now_ns, and STM0 ---
        let mut machine = Tc375Machine::new();
        // Put 2 CSAs in DSPR0 with LCX == FCX so IRQ entry saves Upper Context and raises FCD.
        let link0 = csa_link_from_ea(0x7000_0000);
        let link1 = csa_link_from_ea(0x7000_0040);
        machine
            .memory
            .host_write_region(RegionId::Dspr0, 0x00, &link1.to_le_bytes());
        machine
            .memory
            .host_write_region(RegionId::Dspr0, 0x40, &0u32.to_le_bytes());
        machine.cpu0.set_pc(0x8000_0000);
        machine.cpu0.write_csfr(CSFR_BIV, 0x8000_0100);
        machine.cpu0.write_csfr(CSFR_ISP, 0x7000_0800);
        machine.cpu0.write_csfr(CSFR_FCX, link0);
        machine.cpu0.write_csfr(CSFR_LCX, link0);
        machine.cpu0.write_csfr(CSFR_ICR, ICR_IE_BIT);
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            bus.write_u32(&ctx, 0xF003_8050, SRC_SETR_BIT | SRC_SRE_BIT | 5)
                .unwrap();
        }

        let before_cycles = machine.total_cycles;
        let before_ns = machine.now_ns();
        let res = machine.step(None);
        assert_eq!(res.cycles, 1);
        assert!(matches!(
            res.outcome,
            StepOutcome::Exception {
                pc: 0x8000_0000,
                committed: true,
                class: 3,
                tin: 1,
                ..
            }
        ));
        // Context saved, SRC acknowledged, PC vectored, AND total_cycles/now_ns advanced!
        assert_eq!(machine.cpu0.pc(), 0x8000_0100 | (5 << 5));
        assert_eq!(
            machine.peripherals.ir.src_reg(SRC_ASCLIN0_TX) & SRC_SRR_BIT,
            0
        );
        assert_eq!(machine.total_cycles, before_cycles + 1);
        assert!(
            machine.now_ns() > before_ns,
            "now_ns must advance on IRQ FCD (before={before_ns}, after={})",
            machine.now_ns()
        );
    }

    #[test]
    fn scu_cpu_freq_switch_preserves_stm_ticks_and_asclin_clock_off_gates_rx_tx() {
        use crate::periph::asclin::{FLAGS_RFL, FLAGS_TFL};
        use sim_core::{AccessCtx, AccessKind, Bus, MasterId};

        // --- 1. Real SCU register probe: CPU alternates 75 / 62.5 MHz while STM stays 100 MHz ---
        // Default EVR = 100 MHz, SRIDIV = 1 (fSRI = 100 MHz), STMDIV = 1 (fSTM = 100 MHz):
        //   CPU0DIV = 16 -> fCPU0 = 100 MHz * (64 - 16) / 64 = 75 MHz
        //   CPU0DIV = 24 -> fCPU0 = 100 MHz * (64 - 24) / 64 = 62.5 MHz
        let mut machine = Tc375Machine::new();
        // Put `j .` (16-bit 0x003C, 1 cycle) at 0x8000_0000
        machine
            .memory
            .host_write_region(RegionId::PFlash, 0, &0x003Cu16.to_le_bytes());
        machine.cpu0.set_pc(0x8000_0000);
        let ctx = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 0);
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            // Unlock Safety ENDINIT (WDTSCON0 @ 0xF003_62A8)
            bus.write_u32(&ctx, 0xF003_62A8, 0xFFFC_00F1).unwrap();
            bus.write_u32(&ctx, 0xF003_62A8, 0xFFFC_00F2).unwrap();
            // Commit CCUCON0 with CLKSEL=0 (EVR 100 MHz), SRIDIV=1, STMDIV=1, UP=1
            bus.write_u32(&ctx, 0xF003_6030, 0x4723_0111).unwrap();
        }
        assert_eq!(machine.peripherals.scu.stm_freq_hz(), 100_000_000);

        for _ in 0..150 {
            {
                let mut bus = Tc375BusView {
                    memory: &mut machine.memory,
                    peripherals: &mut machine.peripherals,
                };
                bus.write_u32(&ctx, 0xF003_6080, 16).unwrap(); // CCUCON6.CPU0DIV = 16 -> 75 MHz
            }
            assert_eq!(machine.peripherals.scu.cpu0_freq_hz(), 75_000_000);
            assert!(matches!(
                machine.step(None).outcome,
                StepOutcome::Committed { .. }
            ));

            {
                let mut bus = Tc375BusView {
                    memory: &mut machine.memory,
                    peripherals: &mut machine.peripherals,
                };
                bus.write_u32(&ctx, 0xF003_6080, 24).unwrap(); // CCUCON6.CPU0DIV = 24 -> 62.5 MHz
            }
            assert_eq!(machine.peripherals.scu.cpu0_freq_hz(), 62_500_000);
            assert!(matches!(
                machine.step(None).outcome,
                StepOutcome::Committed { .. }
            ));
        }
        assert_eq!(machine.now_ns(), 4_400);
        assert_eq!(machine.peripherals.stm0.ticks, 440);

        // --- 2. ASCLIN0 clock-off (CSR = 0) gates RX injection AND freezes TX without stale backfill ---
        let mut machine = Tc375Machine::new();
        let ctx0 = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 0);
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            bus.write_u32(&ctx0, 0xF000_0600, 0).unwrap(); // CLC enable
            bus.write_u32(&ctx0, 0xF000_0618, (1 << 16) | (1 << 9))
                .unwrap(); // ASC, 1 stop
            bus.write_u32(&ctx0, 0xF000_061C, 7).unwrap(); // 8-bit
            bus.write_u32(&ctx0, 0xF000_0614, (15 << 16) | 9).unwrap();
            bus.write_u32(&ctx0, 0xF000_0620, (1 << 16) | 10).unwrap();
            bus.write_u32(&ctx0, 0xF000_060C, (1 << 6) | 2).unwrap(); // TX ENO=1, INW=1
            bus.write_u32(&ctx0, 0xF000_0610, (1 << 6) | 2).unwrap(); // RX ENI=1, OUTW=1
            bus.write_u32(&ctx0, 0xF000_0640, FLAGS_TFL | FLAGS_RFL)
                .unwrap();
            bus.write_u32(&ctx0, 0xF000_064C, 0).unwrap(); // CSR = 0 (clock OFF)
        }

        // RX injection while CSR=0 must fail cleanly without mutating FIFO or raising RFL/IRQ.
        assert!(!machine.peripherals.asclin0.inject_rx_byte(0x42));
        assert_eq!(machine.peripherals.asclin0.rx_fifo_len(), 0);
        assert_eq!(machine.peripherals.asclin0.flags & FLAGS_RFL, 0);
        machine.peripherals.commit_pending_irqs();
        assert_eq!(machine.peripherals.ir.pending_for_cpu(0), None);

        // Turn clock ON at t=100, start shifting a TX byte (duration = `dur`), advance 500 ns, then gate CSR=0.
        let ctx100 = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 100);
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            bus.write_u32(&ctx100, 0xF000_064C, 1).unwrap(); // CSR = fCLC (clock ON)
            bus.write_u32(&ctx100, 0xF000_0644, u32::from(b'Q'))
                .unwrap();
        }
        let f_in = machine.peripherals.asclin0_input_clock_hz();
        let dur = machine.peripherals.asclin0.frame_duration_ns(f_in);
        assert!(dur > 1_000);
        machine.peripherals.asclin0.tick(100, f_in); // starts shifting at t=100
        machine.peripherals.asclin0.tick(600, f_in); // 500 ns elapsed, remaining = dur - 500
        assert!(machine.peripherals.drain_uart_tx().is_empty());

        // Gate clock OFF at t=600 and let time pass far beyond `100 + dur`.
        let ctx600 = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 600);
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            bus.write_u32(&ctx600, 0xF000_064C, 0).unwrap(); // CSR = 0 (clock OFF)
        }
        let t_reopen = 600 + dur * 5;
        machine.peripherals.asclin0.tick(t_reopen, 0);
        assert!(machine.peripherals.drain_uart_tx().is_empty());

        // Re-enable clock at `t_reopen`: must NOT backfill immediately at `t_reopen` with a stale timestamp!
        let ctx_reopen = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, t_reopen);
        {
            let mut bus = Tc375BusView {
                memory: &mut machine.memory,
                peripherals: &mut machine.peripherals,
            };
            bus.write_u32(&ctx_reopen, 0xF000_064C, 1).unwrap(); // CSR = fCLC (clock ON)
        }
        machine.peripherals.asclin0.tick(t_reopen, f_in);
        assert!(
            machine.peripherals.drain_uart_tx().is_empty(),
            "re-enabling clock must not immediately backfill frame using gated-off time"
        );

        // Advance remaining clocked duration (`dur - 500`) -> emits cleanly with timestamp >= `t_reopen`.
        let expected_emit_ns = t_reopen + (dur - 500);
        machine.peripherals.asclin0.tick(expected_emit_ns - 1, f_in);
        assert!(machine.peripherals.drain_uart_tx().is_empty());
        machine.peripherals.asclin0.tick(expected_emit_ns, f_in);
        let events = machine.peripherals.drain_uart_tx();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].byte, b'Q');
        assert_eq!(events[0].now_ns, expected_emit_ns);
        assert!(events[0].now_ns >= t_reopen);
    }
}
