use std::fmt;

/// Identifies the bus master initiating a memory transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MasterId {
    Cpu(u8),
    Dma(u8),
}

impl fmt::Display for MasterId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cpu(id) => write!(f, "cpu{id}"),
            Self::Dma(id) => write!(f, "dma{id}"),
        }
    }
}

/// Distinguishes instruction fetch from data access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccessKind {
    Fetch,
    Data,
}

impl fmt::Display for AccessKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fetch => write!(f, "fetch"),
            Self::Data => write!(f, "data"),
        }
    }
}

/// Supported transaction widths on the 32-bit bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccessWidth {
    U8,
    U16,
    U32,
    U64,
}

impl AccessWidth {
    #[must_use]
    pub const fn bytes(self) -> u32 {
        match self {
            Self::U8 => 1,
            Self::U16 => 2,
            Self::U32 => 4,
            Self::U64 => 8,
        }
    }
}

impl fmt::Display for AccessWidth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}B", self.bytes())
    }
}

/// Context attached to every bus transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessCtx {
    pub master_id: MasterId,
    pub kind: AccessKind,
    pub now_ns: u64,
}

impl AccessCtx {
    #[must_use]
    pub const fn new(master_id: MasterId, kind: AccessKind, now_ns: u64) -> Self {
        Self {
            master_id,
            kind,
            now_ns,
        }
    }
}

/// Structured classification of bus transaction failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusErrorKind {
    AddressOverflow,
    Unmapped,
    InvalidLocalView,
    OutOfBounds,
    ReadOnly,
    ExecuteDenied,
    UnsupportedWidth,
    UnsupportedAtomic,
}

impl fmt::Display for BusErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AddressOverflow => write!(f, "address_overflow"),
            Self::Unmapped => write!(f, "unmapped"),
            Self::InvalidLocalView => write!(f, "invalid_local_view"),
            Self::OutOfBounds => write!(f, "out_of_bounds"),
            Self::ReadOnly => write!(f, "read_only"),
            Self::ExecuteDenied => write!(f, "execute_denied"),
            Self::UnsupportedWidth => write!(f, "unsupported_width"),
            Self::UnsupportedAtomic => write!(f, "unsupported_atomic"),
        }
    }
}

/// Detailed bus error preserving original/normalized address, width, master, and reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BusError {
    pub kind: BusErrorKind,
    pub master_id: MasterId,
    pub access_kind: AccessKind,
    pub addr: u32,
    pub normalized_addr: Option<u32>,
    pub width: AccessWidth,
    pub region: Option<&'static str>,
    pub detail: String,
}

impl BusError {
    #[must_use]
    pub fn new(
        kind: BusErrorKind,
        ctx: &AccessCtx,
        addr: u32,
        normalized_addr: Option<u32>,
        width: AccessWidth,
        region: Option<&'static str>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            master_id: ctx.master_id,
            access_kind: ctx.kind,
            addr,
            normalized_addr,
            width,
            region,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for BusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "bus error ({}) master={} access={} addr=0x{:08X}",
            self.kind, self.master_id, self.access_kind, self.addr
        )?;
        if let Some(norm) = self.normalized_addr {
            write!(f, " normalized_addr=0x{norm:08X}")?;
        }
        write!(f, " width={}", self.width)?;
        if let Some(region) = self.region {
            write!(f, " region={region}")?;
        }
        write!(f, ": {}", self.detail)
    }
}

impl std::error::Error for BusError {}

/// Architecture-neutral memory bus contract.
pub trait Bus {
    fn read(&mut self, ctx: &AccessCtx, addr: u32, width: AccessWidth) -> Result<u64, BusError>;
    fn write(
        &mut self,
        ctx: &AccessCtx,
        addr: u32,
        width: AccessWidth,
        value: u64,
    ) -> Result<(), BusError>;

    fn read_u8(&mut self, ctx: &AccessCtx, addr: u32) -> Result<u8, BusError> {
        self.read(ctx, addr, AccessWidth::U8).map(|v| v as u8)
    }

    fn read_u16(&mut self, ctx: &AccessCtx, addr: u32) -> Result<u16, BusError> {
        self.read(ctx, addr, AccessWidth::U16).map(|v| v as u16)
    }

    fn read_u32(&mut self, ctx: &AccessCtx, addr: u32) -> Result<u32, BusError> {
        self.read(ctx, addr, AccessWidth::U32).map(|v| v as u32)
    }

    fn read_u64(&mut self, ctx: &AccessCtx, addr: u32) -> Result<u64, BusError> {
        self.read(ctx, addr, AccessWidth::U64)
    }

    fn write_u8(&mut self, ctx: &AccessCtx, addr: u32, value: u8) -> Result<(), BusError> {
        self.write(ctx, addr, AccessWidth::U8, u64::from(value))
    }

    fn write_u16(&mut self, ctx: &AccessCtx, addr: u32, value: u16) -> Result<(), BusError> {
        self.write(ctx, addr, AccessWidth::U16, u64::from(value))
    }

    fn write_u32(&mut self, ctx: &AccessCtx, addr: u32, value: u32) -> Result<(), BusError> {
        self.write(ctx, addr, AccessWidth::U32, u64::from(value))
    }

    fn write_u64(&mut self, ctx: &AccessCtx, addr: u32, value: u64) -> Result<(), BusError> {
        self.write(ctx, addr, AccessWidth::U64, value)
    }

    /// Explicit atomic load-modify-store (`LDMST`): `new = (old & !mask) | (value & mask)`.
    /// Backends that support atomic transactions must override this method explicitly;
    /// unsupported targets fail before reading or mutating any state.
    fn atomic_ldmst(
        &mut self,
        ctx: &AccessCtx,
        addr: u32,
        _value: u32,
        _mask: u32,
    ) -> Result<(), BusError> {
        Err(BusError::new(
            BusErrorKind::UnsupportedAtomic,
            ctx,
            addr,
            None,
            AccessWidth::U32,
            None,
            "target does not support atomic LDMST",
        ))
    }
}

/// Outcome of a single CPU instruction step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepOutcome {
    /// Instruction committed normally.
    Committed { pc: u32, raw: u32, len: u8 },
    /// CPU entered a wait / idle state (`WAIT` / `WFI`).
    Wait { pc: u32 },
    /// Hit a debug breakpoint at `pc`.
    Breakpoint { pc: u32 },
    /// Architectural exception / trap raised.
    /// `committed` distinguishes post-commit traps (e.g., TriCore FCD) from faulting instructions (e.g., FCU).
    Exception {
        pc: u32,
        raw: u32,
        len: u8,
        committed: bool,
        class: u8,
        tin: u8,
        detail: String,
    },
    /// Encountered an instruction that is not yet decoded or implemented.
    Unimplemented {
        pc: u32,
        raw: u32,
        len: u8,
        detail: String,
    },
    /// Bus transaction faulted during fetch or data access.
    BusFault { pc: u32, error: BusError },
}

/// Result returned by `CpuCore::step`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepResult {
    pub cycles: u32,
    pub outcome: StepOutcome,
}

impl StepResult {
    #[must_use]
    pub const fn committed(cycles: u32, pc: u32, raw: u32, len: u8) -> Self {
        Self {
            cycles,
            outcome: StepOutcome::Committed { pc, raw, len },
        }
    }
}

/// Architecture-neutral CPU execution core contract.
pub trait CpuCore {
    fn master_id(&self) -> MasterId;
    fn pc(&self) -> u32;
    fn set_pc(&mut self, pc: u32);
    fn step(&mut self, bus: &mut dyn Bus, now_ns: u64) -> StepResult;
}

/// Memory-mapped I/O peripheral contract (register offsets relative to peripheral base).
pub trait MmioDevice {
    fn name(&self) -> &'static str;
    fn read(&mut self, ctx: &AccessCtx, offset: u32, width: AccessWidth) -> Result<u64, BusError>;
    fn write(
        &mut self,
        ctx: &AccessCtx,
        offset: u32,
        width: AccessWidth,
        value: u64,
    ) -> Result<(), BusError>;

    /// Explicit atomic load-modify-store (`LDMST`) at register `offset`.
    /// Peripherals must opt in explicitly only for registers that support atomic RMW.
    fn atomic_ldmst(
        &mut self,
        ctx: &AccessCtx,
        offset: u32,
        _value: u32,
        _mask: u32,
    ) -> Result<(), BusError> {
        Err(BusError::new(
            BusErrorKind::UnsupportedAtomic,
            ctx,
            offset,
            None,
            AccessWidth::U32,
            Some(self.name()),
            format!(
                "{} register at offset 0x{offset:03X} does not support atomic LDMST",
                self.name()
            ),
        ))
    }
}

const MAX_REM_DEN: u128 = 1u128 << 60;
/// Highly composite fallback denominator (< 2^50, divisible by 1..=16 and 10^9) used only if
/// the exact LCM across many unrelated prime frequencies/ratios would exceed `MAX_REM_DEN`.
const FALLBACK_REM_DEN: u128 = 720_720_000_000_000;

const fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Exact rational accumulator for `acc + rem_num/rem_den + (delta_cycles * mul) / div`,
/// keeping `0 <= new_rem_num < new_rem_den <= MAX_REM_DEN`.
const fn add_scaled_fraction(
    acc: u64,
    rem_num: u128,
    rem_den: u128,
    delta_cycles: u64,
    mul: u64,
    div: u64,
) -> (u64, u128, u128) {
    if div == 0 || delta_cycles == 0 || mul == 0 {
        return (acc, rem_num, rem_den);
    }
    let d = div as u128;
    let scaled = (delta_cycles as u128) * (mul as u128);
    let whole = scaled / d;
    let r = scaled % d;
    if r == 0 {
        return (acc.saturating_add(whole as u64), rem_num, rem_den);
    }

    let gd = gcd_u128(r, d);
    let r_red = r / gd;
    let d_red = d / gd;

    let g = gcd_u128(rem_den, d_red);
    let den_left = rem_den / g;
    let den_right = d_red / g;

    if let Some(lcm) = den_left.checked_mul(d_red)
        && lcm <= MAX_REM_DEN
    {
        let sum_num = rem_num * den_right + r_red * den_left;
        let carry = sum_num / lcm;
        let new_rem = sum_num % lcm;
        let total = acc
            .saturating_add(whole as u64)
            .saturating_add(carry as u64);
        if new_rem == 0 {
            return (total, 0, 1);
        }
        let gr = gcd_u128(new_rem, lcm);
        return (total, new_rem / gr, lcm / gr);
    }

    let q_old = (rem_num * FALLBACK_REM_DEN + rem_den / 2) / rem_den;
    let q_new = (r_red * FALLBACK_REM_DEN + d_red / 2) / d_red;
    let sum = q_old + q_new;
    let carry = sum / FALLBACK_REM_DEN;
    let new_rem = sum % FALLBACK_REM_DEN;
    let total = acc
        .saturating_add(whole as u64)
        .saturating_add(carry as u64);
    if new_rem == 0 {
        (total, 0, 1)
    } else {
        let gr = gcd_u128(new_rem, FALLBACK_REM_DEN);
        (total, new_rem / gr, FALLBACK_REM_DEN / gr)
    }
}

/// Zero-drift integer-divider clock tree tracking `N` derived clock domains from a base clock.
///
/// Both global virtual time (`now_ns`) and every derived domain preserve exact rational
/// sub-unit remainders (`rem_num / rem_den`) across dynamic base frequency and ratio switches,
/// eliminating truncation drift.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClockTree<const N: usize> {
    base_freq_hz: u64,
    total_base_cycles: u64,
    anchor_cycles: [u64; N],
    anchor_ticks: [u64; N],
    tick_rem_num: [u128; N],
    tick_rem_den: [u128; N],
    mul: [u64; N],
    div: [u64; N],
    done: [u64; N],
    accumulated_ns: u64,
    ns_rem_num: u128,
    ns_rem_den: u128,
    ns_anchor_cycles: u64,
}

impl<const N: usize> ClockTree<N> {
    #[must_use]
    pub const fn new(base_freq_hz: u64) -> Self {
        Self {
            base_freq_hz,
            total_base_cycles: 0,
            anchor_cycles: [0; N],
            anchor_ticks: [0; N],
            tick_rem_num: [0; N],
            tick_rem_den: [1; N],
            mul: [1; N],
            div: [1; N],
            done: [0; N],
            accumulated_ns: 0,
            ns_rem_num: 0,
            ns_rem_den: 1,
            ns_anchor_cycles: 0,
        }
    }

    #[must_use]
    pub const fn base_freq_hz(&self) -> u64 {
        self.base_freq_hz
    }

    #[must_use]
    pub const fn total_base_cycles(&self) -> u64 {
        self.total_base_cycles
    }

    /// Advances the base clock by `cycles`.
    pub fn advance(&mut self, cycles: u64) {
        self.total_base_cycles = self.total_base_cycles.saturating_add(cycles);
    }

    /// Current deterministic virtual time in nanoseconds (preserving exact sub-ns carry).
    #[must_use]
    pub const fn now_ns(&self) -> u64 {
        if self.base_freq_hz == 0 {
            return self.accumulated_ns;
        }
        let delta_cycles = self.total_base_cycles.saturating_sub(self.ns_anchor_cycles);
        let f = self.base_freq_hz as u128;
        let scaled = (delta_cycles as u128) * 1_000_000_000;
        let whole = (scaled / f) as u64;
        if self.ns_rem_num == 0 {
            return self.accumulated_ns.saturating_add(whole);
        }
        let r = scaled % f;
        // Since ns_rem_den <= 2^60 and f < 2^64, both sides are strictly < 2^125 < u128::MAX.
        let carry = if self.ns_rem_num * f + r * self.ns_rem_den >= self.ns_rem_den * f {
            1
        } else {
            0
        };
        self.accumulated_ns
            .saturating_add(whole)
            .saturating_add(carry)
    }

    /// Updates base frequency without losing elapsed virtual time or sub-nanosecond phase.
    pub fn set_base_freq_hz(&mut self, new_freq_hz: u64) {
        if new_freq_hz == 0 || new_freq_hz == self.base_freq_hz {
            return;
        }
        let delta_cycles = self.total_base_cycles.saturating_sub(self.ns_anchor_cycles);
        let (ns, rem_num, rem_den) = add_scaled_fraction(
            self.accumulated_ns,
            self.ns_rem_num,
            self.ns_rem_den,
            delta_cycles,
            1_000_000_000,
            self.base_freq_hz,
        );
        self.accumulated_ns = ns;
        self.ns_rem_num = rem_num;
        self.ns_rem_den = rem_den;
        self.ns_anchor_cycles = self.total_base_cycles;
        self.base_freq_hz = new_freq_hz;
    }

    /// Configures domain `idx` ratio `domain_freq = base_freq * mul / div` seamlessly,
    /// preserving all ticks and sub-tick fractional phase accumulated before the switch.
    pub fn set_domain_ratio(&mut self, idx: usize, mul: u64, div: u64) {
        if idx >= N || div == 0 {
            return;
        }
        if u128::from(self.mul[idx]) * u128::from(div)
            == u128::from(mul) * u128::from(self.div[idx])
        {
            return;
        }
        let delta = self
            .total_base_cycles
            .saturating_sub(self.anchor_cycles[idx]);
        let (ticks, rem_num, rem_den) = add_scaled_fraction(
            self.anchor_ticks[idx],
            self.tick_rem_num[idx],
            self.tick_rem_den[idx],
            delta,
            self.mul[idx],
            self.div[idx],
        );
        self.anchor_ticks[idx] = ticks;
        self.tick_rem_num[idx] = rem_num;
        self.tick_rem_den[idx] = rem_den;
        self.anchor_cycles[idx] = self.total_base_cycles;
        self.mul[idx] = mul;
        self.div[idx] = div;
    }

    /// Total accumulated ticks in domain `idx` as of `total_base_cycles` (with exact sub-tick carry).
    #[must_use]
    pub const fn domain_ticks(&self, idx: usize) -> u64 {
        if self.div[idx] == 0 {
            return self.anchor_ticks[idx];
        }
        let delta = self
            .total_base_cycles
            .saturating_sub(self.anchor_cycles[idx]);
        let d = self.div[idx] as u128;
        let scaled = (delta as u128) * (self.mul[idx] as u128);
        let whole = (scaled / d) as u64;
        if self.tick_rem_num[idx] == 0 {
            return self.anchor_ticks[idx].saturating_add(whole);
        }
        let r = scaled % d;
        // Since tick_rem_den <= 2^60 and d < 2^64, both sides are strictly < 2^125 < u128::MAX.
        let carry = if self.tick_rem_num[idx] * d + r * self.tick_rem_den[idx]
            >= self.tick_rem_den[idx] * d
        {
            1
        } else {
            0
        };
        self.anchor_ticks[idx]
            .saturating_add(whole)
            .saturating_add(carry)
    }

    /// Consumes and returns newly elapsed ticks for domain `idx` since the last poll.
    pub fn take_domain_delta(&mut self, idx: usize) -> u64 {
        let total = self.domain_ticks(idx);
        let delta = total.saturating_sub(self.done[idx]);
        self.done[idx] = total;
        delta
    }
}

/// Interrupt request event published by a peripheral to an interrupt sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrqEventKind {
    /// Edge-triggered service request pulse (e.g. TC3xx SRN trigger).
    Pulse,
    /// Level-triggered line assertion/deassertion.
    Level(bool),
}

/// Abstract interrupt event emitted by a peripheral without holding the controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrqEvent {
    pub id: u16,
    pub kind: IrqEventKind,
}

/// Sink collecting interrupt events emitted by peripherals during MMIO or tick callbacks.
pub trait IrqSink {
    fn push(&mut self, event: IrqEvent);

    fn pulse(&mut self, id: u16) {
        self.push(IrqEvent {
            id,
            kind: IrqEventKind::Pulse,
        });
    }
}

impl IrqSink for Vec<IrqEvent> {
    fn push(&mut self, event: IrqEvent) {
        Vec::push(self, event);
    }
}

/// Highest-priority pending interrupt candidate queried from an interrupt controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingIrq {
    pub id: u16,
    pub priority: u8,
}

/// Architecture-neutral interrupt controller contract.
/// Querying a candidate does NOT clear pending state; the machine calls `acknowledge`
/// only after the target CPU actually accepts the interrupt.
pub trait IrqController {
    fn submit_event(&mut self, event: IrqEvent);
    fn pending_for_cpu(&self, cpu_id: u8) -> Option<PendingIrq>;
    fn acknowledge(&mut self, cpu_id: u8, id: u16);
}

/// Recorded GPIO output edge event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GpioEdge {
    pub now_ns: u64,
    pub port: u8,
    pub pin: u8,
    pub level: bool,
}

/// Recorded UART transmitted byte event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UartTxEvent {
    pub now_ns: u64,
    pub channel: u8,
    pub byte: u8,
}

/// Recorded hardware interrupt entry event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrqEnterEvent {
    pub now_ns: u64,
    pub irq_id: u16,
    pub priority: u8,
    pub from_pc: u32,
    pub vector_pc: u32,
}

/// Recorded interrupt/exception return (`RFE`) event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrqReturnEvent {
    pub now_ns: u64,
    pub from_pc: u32,
    pub return_pc: u32,
    pub prev_ccpn: u8,
    pub new_ccpn: u8,
}

/// Bitmask declaring which runtime events an `Observer` subscribes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Wants(u32);

impl Wants {
    pub const NONE: Self = Self(0);
    pub const INSN: Self = Self(1 << 0);
    pub const GPIO: Self = Self(1 << 1);
    pub const UART: Self = Self(1 << 2);
    pub const IRQ: Self = Self(1 << 3);

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Non-intrusive execution observer (trace, differential testing, GPIO/UART/IRQ capture).
pub trait Observer {
    fn wants(&self) -> Wants {
        Wants::NONE
    }

    fn on_insn(&mut self, _pc: u32, _raw: u32, _len: u8, _cycles: u32) {}

    fn on_gpio_edge(&mut self, _edge: GpioEdge) {}

    fn on_uart_tx(&mut self, _event: UartTxEvent) {}

    fn on_irq_enter(&mut self, _event: IrqEnterEvent) {}

    fn on_irq_return(&mut self, _event: IrqReturnEvent) {}

    /// Returns `true` when the observer wants the machine run loop to stop immediately.
    fn should_stop(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_tree_zero_drift_and_dynamic_divider_switch() {
        let mut clk: ClockTree<2> = ClockTree::new(300_000_000);
        // Domain 0: STM at fCPU / 3 = 100 MHz
        clk.set_domain_ratio(0, 1, 3);
        let mut stm_sum = 0u64;
        for _ in 0..300 {
            clk.advance(1);
            stm_sum += clk.take_domain_delta(0);
        }
        assert_eq!(stm_sum, 100);
        assert_eq!(clk.domain_ticks(0), 100);
        assert_eq!(clk.now_ns(), 1_000);

        // Switch divider to /6 (50 MHz) and advance 600 more cycles -> +100 STM ticks (total 200).
        clk.set_domain_ratio(0, 1, 6);
        clk.advance(600);
        assert_eq!(clk.take_domain_delta(0), 100);
        assert_eq!(clk.domain_ticks(0), 200);
        assert_eq!(clk.now_ns(), 3_000);
    }

    #[test]
    fn clock_tree_repeated_identical_ratio_preserves_fractional_phase() {
        let mut clk: ClockTree<1> = ClockTree::new(300_000_000);
        clk.set_domain_ratio(0, 1, 3);
        let mut ticks = 0u64;
        for _ in 0..30 {
            clk.advance(1);
            // Repeatedly re-applying the same or equivalent ratio must not drop sub-tick phase.
            clk.set_domain_ratio(0, 100_000_000, 300_000_000);
            ticks += clk.take_domain_delta(0);
        }
        assert_eq!(ticks, 10);
        assert_eq!(clk.domain_ticks(0), 10);
    }

    #[test]
    fn clock_tree_dynamic_frequency_switching_preserves_sub_nanosecond_phase() {
        // 1 cycle @ 300 MHz (10/3 ns) + 1 cycle @ 240 MHz (25/6 ns) = 7.5 ns/round.
        // Across 100 alternating rounds, exact elapsed time must be 750 ns (zero drift).
        let mut clk: ClockTree<1> = ClockTree::new(300_000_000);
        for _ in 0..100 {
            clk.set_base_freq_hz(300_000_000);
            clk.advance(1);
            clk.set_base_freq_hz(240_000_000);
            clk.advance(1);
        }
        assert_eq!(clk.now_ns(), 750);

        // Also verify mid-period `now_ns()` reflects carried fractional nanoseconds without switching.
        let mut clk2: ClockTree<1> = ClockTree::new(300_000_000);
        clk2.advance(1); // 3 + 1/3 ns
        assert_eq!(clk2.now_ns(), 3);
        clk2.set_base_freq_hz(240_000_000);
        clk2.advance(1); // 7 + 1/2 ns
        assert_eq!(clk2.now_ns(), 7);
        clk2.set_base_freq_hz(300_000_000);
        clk2.advance(1); // 10 + 5/6 ns
        assert_eq!(clk2.now_ns(), 10);
        clk2.set_base_freq_hz(240_000_000);
        clk2.advance(1); // 15 ns exact
        assert_eq!(clk2.now_ns(), 15);
    }

    #[test]
    fn clock_tree_derived_domain_preserves_sub_tick_phase_across_cpu_freq_switches() {
        // CPU alternates 75 MHz / 62.5 MHz (1 cycle each) while derived STM stays at 100 MHz:
        // per round: 40/3 + 16 = 88/3 ns, STM = 4/3 + 8/5 = 44/15 ticks.
        // Over 150 rounds: exact 4,400 ns and exact 440 STM ticks (zero drift).
        let mut clk: ClockTree<1> = ClockTree::new(75_000_000);
        let mut stm_sum = 0u64;
        for _ in 0..150 {
            clk.set_base_freq_hz(75_000_000);
            clk.set_domain_ratio(0, 100_000_000, 75_000_000);
            clk.advance(1);
            stm_sum += clk.take_domain_delta(0);

            clk.set_base_freq_hz(62_500_000);
            clk.set_domain_ratio(0, 100_000_000, 62_500_000);
            clk.advance(1);
            stm_sum += clk.take_domain_delta(0);
        }
        assert_eq!(clk.now_ns(), 4_400);
        assert_eq!(clk.domain_ticks(0), 440);
        assert_eq!(stm_sum, 440);
    }
}
