mod gdb_client;

use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use sim_core::{AccessCtx, AccessKind, Bus, MasterId, StepOutcome};
use sim_loader::ElfImage;
use soc_tc3xx::Tc375Machine;
use tricore_cpu::TriCoreCpu;

pub use gdb_client::{GdbClient, TriCoreRegSnapshot};

/// Expected kind of intentional early stop in differential verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectedEarlyStopKind {
    Breakpoint,
    Wait,
}

impl fmt::Display for ExpectedEarlyStopKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Breakpoint => write!(f, "breakpoint"),
            Self::Wait => write!(f, "wait"),
        }
    }
}

/// Explicit expectation for an intentional early stop (e.g., `DEBUG` or `WAIT` sentinel).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedEarlyStop {
    pub kind: ExpectedEarlyStopKind,
    pub steps: u64,
    pub pc: u32,
}

/// Configuration for running single-step differential verification against QEMU.
#[derive(Debug, Clone)]
pub struct QemuDiffConfig {
    pub qemu_bin: PathBuf,
    pub machine: String,
    pub elf_path: PathBuf,
    pub max_steps: u64,
    pub ram_regions: Vec<(u32, usize)>,
    pub entry_override: Option<u32>,
    /// When `None` (default), `DiffReport::passed()` requires running the full `max_steps`.
    /// When `Some`, early stop is permitted only if stop kind, step count, and PC all match.
    pub expected_stop: Option<ExpectedEarlyStop>,
}

/// First architectural or memory mismatch observed between AurixSim and QEMU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffMismatch {
    pub step: u64,
    pub pc_before: u32,
    pub insn_raw: u32,
    pub insn_len: u8,
    pub diffs: Vec<String>,
}

/// Structured stop reason for a differential verification run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffStopReason {
    StepBudgetReached,
    Breakpoint {
        pc: u32,
    },
    Wait {
        pc: u32,
    },
    BusFault {
        pc: u32,
        detail: String,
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
    InitialStateMismatch,
    Mismatch,
}

impl DiffStopReason {
    /// Returns `true` when this stop reason matches an explicit early-stop expectation.
    #[must_use]
    pub const fn matches_expected(&self, exp: ExpectedEarlyStop) -> bool {
        match (self, exp.kind) {
            (Self::Breakpoint { pc }, ExpectedEarlyStopKind::Breakpoint) => *pc == exp.pc,
            (Self::Wait { pc }, ExpectedEarlyStopKind::Wait) => *pc == exp.pc,
            _ => false,
        }
    }
}

impl fmt::Display for DiffStopReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StepBudgetReached => write!(f, "step_budget_reached"),
            Self::Breakpoint { pc } => write!(f, "breakpoint(0x{pc:08X})"),
            Self::Wait { pc } => write!(f, "wait(0x{pc:08X})"),
            Self::BusFault { pc, detail } => write!(f, "bus_fault(0x{pc:08X}, {detail})"),
            Self::Exception {
                pc,
                committed,
                class,
                tin,
                detail,
            } => write!(
                f,
                "exception(0x{pc:08X}, committed={committed}, class={class}, tin={tin}, {detail})"
            ),
            Self::Unimplemented {
                pc,
                raw,
                len,
                detail,
            } => write!(
                f,
                "unimplemented(0x{pc:08X}, raw=0x{raw:08X}, len={len}, {detail})"
            ),
            Self::InitialStateMismatch => write!(f, "initial_state_mismatch"),
            Self::Mismatch => write!(f, "mismatch"),
        }
    }
}

/// Summary of a single-step differential verification run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffReport {
    pub qemu_version: String,
    pub init_notes: Vec<String>,
    pub requested_max_steps: u64,
    pub expected_stop: Option<ExpectedEarlyStop>,
    pub steps_compared: u64,
    pub final_pc: u32,
    pub stop_reason: DiffStopReason,
    pub ram_bytes_compared: usize,
    pub mismatch: Option<DiffMismatch>,
}

impl DiffReport {
    /// Returns `true` ONLY when:
    /// - zero mismatches were observed,
    /// - at least 1 step was compared, AND
    /// - either `expected_stop` is `None` and the full `requested_max_steps` ran to
    ///   `StepBudgetReached`, or `expected_stop` is `Some(exp)` and stop kind, step count,
    ///   and final PC all match `exp`.
    #[must_use]
    pub const fn passed(&self) -> bool {
        if self.mismatch.is_some() || self.steps_compared == 0 {
            return false;
        }
        match self.expected_stop {
            None => {
                matches!(self.stop_reason, DiffStopReason::StepBudgetReached)
                    && self.steps_compared == self.requested_max_steps
            }
            Some(exp) => {
                exp.steps > 0
                    && self.steps_compared == exp.steps
                    && self.stop_reason.matches_expected(exp)
            }
        }
    }

    /// Returns a machine-readable failure kind and diagnostic message when `!self.passed()`.
    #[must_use]
    pub fn failure_summary(&self) -> Option<(&'static str, String)> {
        if let Some(m) = &self.mismatch {
            return Some((
                "state_mismatch",
                format!("{} field(s) diverged at step {}", m.diffs.len(), m.step),
            ));
        }

        if let Some(exp) = self.expected_stop {
            if exp.steps == 0 {
                return Some((
                    "zero_steps_compared",
                    "expected stop steps must be at least 1".to_string(),
                ));
            }
            if self.steps_compared != exp.steps || !self.stop_reason.matches_expected(exp) {
                return Some((
                    "stop_expectation_mismatch",
                    format!(
                        "expected {} at pc=0x{:08X} after {} step(s), got {} (final_pc=0x{:08X}) after {} step(s)",
                        exp.kind,
                        exp.pc,
                        exp.steps,
                        self.stop_reason,
                        self.final_pc,
                        self.steps_compared
                    ),
                ));
            }
            return None;
        }

        if self.requested_max_steps == 0
            && matches!(self.stop_reason, DiffStopReason::StepBudgetReached)
        {
            return Some((
                "zero_steps_compared",
                "0 steps compared (stop_reason=step_budget_reached); at least 1 step is required to pass"
                    .to_string(),
            ));
        }

        if !matches!(self.stop_reason, DiffStopReason::StepBudgetReached) {
            return Some((
                "early_stop",
                format!(
                    "stopped early after {} of {} requested step(s): {}",
                    self.steps_compared, self.requested_max_steps, self.stop_reason
                ),
            ));
        }

        if self.steps_compared == 0 {
            return Some((
                "zero_steps_compared",
                format!(
                    "0 steps compared (stop_reason={}); at least 1 step is required to pass",
                    self.stop_reason
                ),
            ));
        }

        if self.steps_compared != self.requested_max_steps {
            return Some((
                "incomplete_run",
                format!(
                    "compared {} of {} requested step(s)",
                    self.steps_compared, self.requested_max_steps
                ),
            ));
        }

        None
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Single-step differential runner comparing `Tc375Machine` against `qemu-system-tricore`
/// over `-gdb stdio` (no network sockets required).
pub struct DiffRunner;

impl DiffRunner {
    pub fn run(config: &QemuDiffConfig) -> Result<DiffReport, String> {
        let elf_bytes = std::fs::read(&config.elf_path)
            .map_err(|e| format!("failed to read ELF {}: {e}", config.elf_path.display()))?;
        let elf = ElfImage::parse(&elf_bytes)
            .map_err(|e| format!("failed to parse ELF {}: {e}", config.elf_path.display()))?;

        let mut machine = Tc375Machine::new();
        machine
            .prepare(&elf, config.entry_override)
            .map_err(|e| format!("failed to prepare Tc375Machine: {e}"))?;

        let qemu_version = query_qemu_version(&config.qemu_bin)?;

        let mut child = Command::new(&config.qemu_bin)
            .args([
                "-M",
                &config.machine,
                "-display",
                "none",
                "-S",
                "-gdb",
                "stdio",
                "-kernel",
            ])
            .arg(&config.elf_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to spawn QEMU {}: {e}", config.qemu_bin.display()))?;

        let child_stdin = child
            .stdin
            .take()
            .ok_or_else(|| "failed to open QEMU stdin".to_string())?;
        let child_stdout = child
            .stdout
            .take()
            .ok_or_else(|| "failed to open QEMU stdout".to_string())?;
        let _guard = ChildGuard(child);

        let mut gdb = GdbClient::new(child_stdout, child_stdin);

        // Check initial state before step 1. Local QEMU fork (v1.0.0-dirty) initializes
        // FCX=0x000D0280 as a placeholder; normalize QEMU FCX to architectural reset 0
        // and record this explicitly in `init_notes`.
        let mut init_notes = Vec::new();
        let mut init_qemu = gdb
            .read_regs()
            .map_err(|e| format!("failed to read initial QEMU regs: {e}"))?;
        if init_qemu.fcx != machine.cpu0.fcx {
            init_notes.push(format!(
                "normalized_qemu_reset_fcx=0x{:08X}->0x{:08X}",
                init_qemu.fcx, machine.cpu0.fcx
            ));
            gdb.write_reg(33, machine.cpu0.fcx)
                .map_err(|e| format!("failed to normalize QEMU reset FCX: {e}"))?;
            init_qemu = gdb
                .read_regs()
                .map_err(|e| format!("failed to re-read initial QEMU regs: {e}"))?;
        }
        let init_diffs = compare_regs(&machine.cpu0, &init_qemu);
        if !init_diffs.is_empty() {
            gdb.kill();
            return Ok(DiffReport {
                qemu_version,
                init_notes,
                requested_max_steps: config.max_steps,
                expected_stop: config.expected_stop,
                steps_compared: 0,
                final_pc: machine.cpu0.pc,
                stop_reason: DiffStopReason::InitialStateMismatch,
                ram_bytes_compared: 0,
                mismatch: Some(DiffMismatch {
                    step: 0,
                    pc_before: machine.cpu0.pc,
                    insn_raw: 0,
                    insn_len: 0,
                    diffs: init_diffs,
                }),
            });
        }

        let mut steps_compared = 0u64;
        let mut stop_reason = DiffStopReason::StepBudgetReached;

        for step_idx in 1..=config.max_steps {
            let pc_before = machine.cpu0.pc;
            let res = machine.step(None);

            let (raw, len) = match res.outcome {
                StepOutcome::Committed { raw, len, .. } => (raw, len),
                StepOutcome::Breakpoint { pc } => {
                    stop_reason = DiffStopReason::Breakpoint { pc };
                    break;
                }
                StepOutcome::Wait { pc } => {
                    stop_reason = DiffStopReason::Wait { pc };
                    break;
                }
                StepOutcome::BusFault { pc, error } => {
                    stop_reason = DiffStopReason::BusFault {
                        pc,
                        detail: error.to_string(),
                    };
                    break;
                }
                StepOutcome::Exception {
                    pc,
                    committed,
                    class,
                    tin,
                    detail,
                    ..
                } => {
                    stop_reason = DiffStopReason::Exception {
                        pc,
                        committed,
                        class,
                        tin,
                        detail,
                    };
                    break;
                }
                StepOutcome::Unimplemented {
                    pc,
                    raw,
                    len,
                    detail,
                } => {
                    stop_reason = DiffStopReason::Unimplemented {
                        pc,
                        raw,
                        len,
                        detail,
                    };
                    break;
                }
            };

            let _stop_reply = gdb
                .step()
                .map_err(|e| format!("QEMU single-step failed at step {step_idx}: {e}"))?;
            let qregs = gdb
                .read_regs()
                .map_err(|e| format!("QEMU reg read failed at step {step_idx}: {e}"))?;

            let mut diffs = compare_regs(&machine.cpu0, &qregs);
            if !config.ram_regions.is_empty() {
                compare_ram(&mut machine, &mut gdb, &config.ram_regions, &mut diffs)?;
            }

            if !diffs.is_empty() {
                gdb.kill();
                return Ok(DiffReport {
                    qemu_version,
                    init_notes,
                    requested_max_steps: config.max_steps,
                    expected_stop: config.expected_stop,
                    steps_compared,
                    final_pc: machine.cpu0.pc,
                    stop_reason: DiffStopReason::Mismatch,
                    ram_bytes_compared: config.ram_regions.iter().map(|(_, l)| *l).sum(),
                    mismatch: Some(DiffMismatch {
                        step: step_idx,
                        pc_before,
                        insn_raw: raw,
                        insn_len: len,
                        diffs,
                    }),
                });
            }

            steps_compared = step_idx;
        }

        // Final RAM comparison at stop point
        let mut final_diffs = Vec::new();
        if !config.ram_regions.is_empty() {
            compare_ram(
                &mut machine,
                &mut gdb,
                &config.ram_regions,
                &mut final_diffs,
            )?;
        }
        let ram_bytes_compared: usize = config.ram_regions.iter().map(|(_, l)| *l).sum();
        gdb.kill();

        let mismatch = if final_diffs.is_empty() {
            None
        } else {
            Some(DiffMismatch {
                step: steps_compared,
                pc_before: machine.cpu0.pc,
                insn_raw: 0,
                insn_len: 0,
                diffs: final_diffs,
            })
        };

        Ok(DiffReport {
            qemu_version,
            init_notes,
            requested_max_steps: config.max_steps,
            expected_stop: config.expected_stop,
            steps_compared,
            final_pc: machine.cpu0.pc,
            stop_reason,
            ram_bytes_compared,
            mismatch,
        })
    }
}

fn query_qemu_version(qemu_bin: &Path) -> Result<String, String> {
    let out = Command::new(qemu_bin)
        .arg("--version")
        .output()
        .map_err(|e| format!("failed to run {} --version: {e}", qemu_bin.display()))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    Ok(stdout
        .lines()
        .next()
        .unwrap_or("unknown")
        .trim()
        .to_string())
}

fn compare_regs(cpu: &TriCoreCpu, q: &TriCoreRegSnapshot) -> Vec<String> {
    let mut diffs = Vec::new();
    if cpu.pc != q.pc {
        diffs.push(format!("PC: sim=0x{:08X} qemu=0x{:08X}", cpu.pc, q.pc));
    }
    for i in 0..16 {
        if cpu.d[i] != q.d[i] {
            diffs.push(format!(
                "D{i}: sim=0x{:08X} qemu=0x{:08X}",
                cpu.d[i], q.d[i]
            ));
        }
    }
    for i in 0..16 {
        if cpu.a[i] != q.a[i] {
            diffs.push(format!(
                "A{i}: sim=0x{:08X} qemu=0x{:08X}",
                cpu.a[i], q.a[i]
            ));
        }
    }
    if cpu.psw != q.psw {
        diffs.push(format!("PSW: sim=0x{:08X} qemu=0x{:08X}", cpu.psw, q.psw));
    }
    if cpu.pcxi != q.pcxi {
        diffs.push(format!(
            "PCXI: sim=0x{:08X} qemu=0x{:08X}",
            cpu.pcxi, q.pcxi
        ));
    }
    if cpu.fcx != q.fcx {
        diffs.push(format!("FCX: sim=0x{:08X} qemu=0x{:08X}", cpu.fcx, q.fcx));
    }
    if cpu.lcx != q.lcx {
        diffs.push(format!("LCX: sim=0x{:08X} qemu=0x{:08X}", cpu.lcx, q.lcx));
    }
    if cpu.icr != q.icr {
        diffs.push(format!("ICR: sim=0x{:08X} qemu=0x{:08X}", cpu.icr, q.icr));
    }
    diffs
}

fn compare_ram<R: Read, W: Write>(
    machine: &mut Tc375Machine,
    gdb: &mut GdbClient<R, W>,
    regions: &[(u32, usize)],
    diffs: &mut Vec<String>,
) -> Result<(), String> {
    let ctx = AccessCtx::new(MasterId::Cpu(0), AccessKind::Data, 0);
    for &(base, len) in regions {
        let qbytes = gdb
            .read_mem(base, len)
            .map_err(|e| format!("QEMU RAM read failed at 0x{base:08X}: {e}"))?;
        for (i, &qb) in qbytes.iter().enumerate() {
            let addr = base.wrapping_add(i as u32);
            let sb = machine
                .memory
                .read_u8(&ctx, addr)
                .map_err(|e| format!("AurixSim RAM read failed at 0x{addr:08X}: {e}"))?;
            if sb != qb {
                diffs.push(format!("RAM[0x{addr:08X}]: sim=0x{sb:02X} qemu=0x{qb:02X}"));
                if diffs.len() >= 16 {
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_report(
        requested_max_steps: u64,
        steps_compared: u64,
        final_pc: u32,
        stop_reason: DiffStopReason,
        expected_stop: Option<ExpectedEarlyStop>,
    ) -> DiffReport {
        DiffReport {
            qemu_version: "test".to_string(),
            init_notes: Vec::new(),
            requested_max_steps,
            expected_stop,
            steps_compared,
            final_pc,
            stop_reason,
            ram_bytes_compared: 0,
            mismatch: None,
        }
    }

    #[test]
    fn diff_verdict_rejects_zero_steps_and_early_stops() {
        // --max-steps 0 -> 0 steps compared MUST NOT pass
        let zero = base_report(0, 0, 0x8000_0000, DiffStopReason::StepBudgetReached, None);
        assert!(!zero.passed());
        assert_eq!(zero.failure_summary().unwrap().0, "zero_steps_compared");

        // First instruction unimplemented (0 steps) MUST NOT pass
        let unimpl0 = base_report(
            10,
            0,
            0x8000_0000,
            DiffStopReason::Unimplemented {
                pc: 0x8000_0000,
                raw: 0x00FE,
                len: 2,
                detail: "unimplemented".to_string(),
            },
            None,
        );
        assert!(!unimpl0.passed());
        assert_eq!(unimpl0.failure_summary().unwrap().0, "early_stop");

        // Early stop after N steps on BusFault / Exception MUST NOT pass
        let bus_fault = base_report(
            50,
            8,
            0x8000_0698,
            DiffStopReason::BusFault {
                pc: 0x8000_0698,
                detail: "unmapped".to_string(),
            },
            None,
        );
        assert!(!bus_fault.passed());
        assert_eq!(bus_fault.failure_summary().unwrap().0, "early_stop");

        let exc = base_report(
            10,
            4,
            0x8000_0010,
            DiffStopReason::Exception {
                pc: 0x8000_0010,
                committed: false,
                class: 2,
                tin: 4,
                detail: "ALN".to_string(),
            },
            None,
        );
        assert!(!exc.passed());
        assert_eq!(exc.failure_summary().unwrap().0, "early_stop");

        // Default mode MUST reject unexpected early Breakpoint / Wait (e.g. NOP; DEBUG / NOP; WAIT with max_steps=3)
        let unexpected_bp = base_report(
            3,
            1,
            0x8000_0002,
            DiffStopReason::Breakpoint { pc: 0x8000_0002 },
            None,
        );
        assert!(!unexpected_bp.passed());
        assert_eq!(unexpected_bp.failure_summary().unwrap().0, "early_stop");

        let unexpected_wait = base_report(
            3,
            1,
            0x8000_0002,
            DiffStopReason::Wait { pc: 0x8000_0002 },
            None,
        );
        assert!(!unexpected_wait.passed());
        assert_eq!(unexpected_wait.failure_summary().unwrap().0, "early_stop");

        // Full budget completion with >= 1 step MUST pass in default mode
        assert!(base_report(8, 8, 0x8000_0698, DiffStopReason::StepBudgetReached, None).passed());

        // Explicit early stop passes ONLY when stop kind, step count, and PC all match
        let exp_bp = ExpectedEarlyStop {
            kind: ExpectedEarlyStopKind::Breakpoint,
            steps: 104,
            pc: 0x8000_015E,
        };
        assert!(
            base_report(
                500,
                104,
                0x8000_015E,
                DiffStopReason::Breakpoint { pc: 0x8000_015E },
                Some(exp_bp),
            )
            .passed()
        );

        let exp_wait = ExpectedEarlyStop {
            kind: ExpectedEarlyStopKind::Wait,
            steps: 1,
            pc: 0x8000_0002,
        };
        // WAIT advances final_pc past the 32-bit WAIT instruction while reporting stop PC 0x8000_0002.
        assert!(
            base_report(
                3,
                1,
                0x8000_0006,
                DiffStopReason::Wait { pc: 0x8000_0002 },
                Some(exp_wait),
            )
            .passed()
        );

        // Wrong stop kind, wrong step count, or wrong PC MUST fail
        let wrong_kind = base_report(
            3,
            1,
            0x8000_0002,
            DiffStopReason::Breakpoint { pc: 0x8000_0002 },
            Some(exp_wait),
        );
        assert!(!wrong_kind.passed());
        assert_eq!(
            wrong_kind.failure_summary().unwrap().0,
            "stop_expectation_mismatch"
        );

        let wrong_steps = base_report(
            500,
            103,
            0x8000_015E,
            DiffStopReason::Breakpoint { pc: 0x8000_015E },
            Some(exp_bp),
        );
        assert!(!wrong_steps.passed());
        assert_eq!(
            wrong_steps.failure_summary().unwrap().0,
            "stop_expectation_mismatch"
        );

        let wrong_pc = base_report(
            500,
            104,
            0x8000_0160,
            DiffStopReason::Breakpoint { pc: 0x8000_0160 },
            Some(exp_bp),
        );
        assert!(!wrong_pc.passed());
        assert_eq!(
            wrong_pc.failure_summary().unwrap().0,
            "stop_expectation_mismatch"
        );
    }
}
