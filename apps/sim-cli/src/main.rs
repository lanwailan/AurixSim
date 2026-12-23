use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use sim_core::{GpioEdge, IrqEnterEvent, IrqReturnEvent, Observer, UartTxEvent, Wants};
use sim_debug::{DiffRunner, ExpectedEarlyStop, ExpectedEarlyStopKind, QemuDiffConfig};
use sim_loader::{ElfImage, SymbolLookup};
use soc_tc3xx::{PlannedSegmentAction, StopReason, Tc375Machine, Tc375Memory, prepare_tc375};
use tricore_isa::{decode16, decode32};

enum Command {
    Inspect {
        elf_path: PathBuf,
    },
    Prepare {
        soc: String,
        elf_path: PathBuf,
        entry_override: Option<u32>,
    },
    Run {
        soc: String,
        elf_path: PathBuf,
        entry_override: Option<u32>,
        max_steps: u64,
        trace: bool,
        gpio: bool,
        max_gpio_edges: Option<usize>,
        uart: bool,
        max_uart_bytes: Option<usize>,
        irq: bool,
    },
    Diff {
        soc: String,
        elf_path: PathBuf,
        qemu_bin: PathBuf,
        machine: String,
        entry_override: Option<u32>,
        max_steps: u64,
        ram_regions: Vec<(u32, usize)>,
        expected_stop: Option<ExpectedEarlyStop>,
    },
}

struct CliError {
    stage: &'static str,
    kind: String,
    message: String,
}

impl CliError {
    fn new(stage: &'static str, kind: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            stage,
            kind: kind.into(),
            message: message.into(),
        }
    }
}

struct RunObserver {
    trace: bool,
    gpio: bool,
    edge_limit: Option<usize>,
    gpio_edges: Vec<GpioEdge>,
    uart: bool,
    uart_limit: Option<usize>,
    uart_events: Vec<UartTxEvent>,
    irq: bool,
    irq_enters: Vec<IrqEnterEvent>,
    irq_returns: Vec<IrqReturnEvent>,
}

impl Observer for RunObserver {
    fn wants(&self) -> Wants {
        let mut w = Wants::NONE;
        if self.trace {
            w = w.union(Wants::INSN);
        }
        if self.gpio {
            w = w.union(Wants::GPIO);
        }
        if self.uart {
            w = w.union(Wants::UART);
        }
        if self.irq {
            w = w.union(Wants::IRQ);
        }
        w
    }

    fn on_insn(&mut self, pc: u32, raw: u32, len: u8, cycles: u32) {
        let insn = if len == 2 {
            decode16(raw as u16)
        } else {
            decode32(raw)
        };
        if len == 2 {
            println!(
                "trace pc=0x{pc:08X} raw=0x{:04X}     cycles={cycles} {insn}",
                raw as u16
            );
        } else {
            println!("trace pc=0x{pc:08X} raw=0x{raw:08X} cycles={cycles} {insn}");
        }
    }

    fn on_gpio_edge(&mut self, edge: GpioEdge) {
        if self
            .edge_limit
            .is_some_and(|limit| self.gpio_edges.len() >= limit)
        {
            return;
        }
        let delta_ns = self
            .gpio_edges
            .iter()
            .rev()
            .find(|e| e.port == edge.port && e.pin == edge.pin)
            .map(|prev| edge.now_ns.saturating_sub(prev.now_ns));
        self.gpio_edges.push(edge);
        if self.gpio {
            match delta_ns {
                Some(dt) => println!(
                    "gpio P{:02}.{}={} now_ns={} delta_ns={}",
                    edge.port,
                    edge.pin,
                    u8::from(edge.level),
                    edge.now_ns,
                    dt
                ),
                None => println!(
                    "gpio P{:02}.{}={} now_ns={}",
                    edge.port,
                    edge.pin,
                    u8::from(edge.level),
                    edge.now_ns
                ),
            }
        }
    }

    fn on_uart_tx(&mut self, event: UartTxEvent) {
        if self
            .uart_limit
            .is_some_and(|limit| self.uart_events.len() >= limit)
        {
            return;
        }
        self.uart_events.push(event);
        if self.uart {
            let ch = if event.byte.is_ascii_graphic() || event.byte == b' ' {
                format!("'{}'", event.byte as char)
            } else {
                format!("0x{:02X}", event.byte)
            };
            println!(
                "uart ch={} byte=0x{:02X} ({}) now_ns={}",
                event.channel, event.byte, ch, event.now_ns
            );
        }
    }

    fn on_irq_enter(&mut self, event: IrqEnterEvent) {
        self.irq_enters.push(event);
        if self.irq {
            println!(
                "irq_enter id=0x{:03X} srpn={} from_pc=0x{:08X} vector_pc=0x{:08X} now_ns={}",
                event.irq_id, event.priority, event.from_pc, event.vector_pc, event.now_ns
            );
        }
    }

    fn on_irq_return(&mut self, event: IrqReturnEvent) {
        self.irq_returns.push(event);
        if self.irq {
            println!(
                "irq_return from_pc=0x{:08X} return_pc=0x{:08X} prev_ccpn={} new_ccpn={} now_ns={}",
                event.from_pc, event.return_pc, event.prev_ccpn, event.new_ccpn, event.now_ns
            );
        }
    }

    fn should_stop(&self) -> bool {
        self.edge_limit
            .is_some_and(|limit| self.gpio_edges.len() >= limit)
            || self
                .uart_limit
                .is_some_and(|limit| self.uart_events.len() >= limit)
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!(
                "stage={} error_kind={} {}",
                err.stage, err.kind, err.message
            );
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), CliError> {
    let args: Vec<String> = env::args().skip(1).collect();
    let cmd = parse_args(&args)?;

    match cmd {
        Command::Inspect { elf_path } => run_inspect(&elf_path),
        Command::Prepare {
            soc,
            elf_path,
            entry_override,
        } => run_prepare(&soc, &elf_path, entry_override),
        Command::Run {
            soc,
            elf_path,
            entry_override,
            max_steps,
            trace,
            gpio,
            max_gpio_edges,
            uart,
            max_uart_bytes,
            irq,
        } => run_execute(
            &soc,
            &elf_path,
            entry_override,
            max_steps,
            trace,
            gpio,
            max_gpio_edges,
            uart,
            max_uart_bytes,
            irq,
        ),
        Command::Diff {
            soc,
            elf_path,
            qemu_bin,
            machine,
            entry_override,
            max_steps,
            ram_regions,
            expected_stop,
        } => run_diff(
            &soc,
            &elf_path,
            &qemu_bin,
            &machine,
            entry_override,
            max_steps,
            ram_regions,
            expected_stop,
        ),
    }
}

fn parse_args(args: &[String]) -> Result<Command, CliError> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(CliError::new(
            "cli",
            "missing_subcommand",
            "usage: sim-cli <inspect|prepare|run> [options]",
        ));
    };

    match sub {
        "inspect" => {
            let mut elf_path: Option<PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--elf" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            CliError::new("cli", "missing_arg_value", "--elf requires a path")
                        })?;
                        elf_path = Some(PathBuf::from(val));
                        i += 2;
                    }
                    other => {
                        return Err(CliError::new(
                            "cli",
                            "unknown_argument",
                            format!("unknown argument for inspect: {other}"),
                        ));
                    }
                }
            }
            let elf_path = elf_path.ok_or_else(|| {
                CliError::new(
                    "cli",
                    "missing_required_arg",
                    "inspect requires --elf <path>",
                )
            })?;
            Ok(Command::Inspect { elf_path })
        }
        "prepare" => {
            let mut soc: Option<String> = None;
            let mut elf_path: Option<PathBuf> = None;
            let mut entry_override: Option<u32> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--soc" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            CliError::new("cli", "missing_arg_value", "--soc requires a target")
                        })?;
                        soc = Some(val.clone());
                        i += 2;
                    }
                    "--elf" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            CliError::new("cli", "missing_arg_value", "--elf requires a path")
                        })?;
                        elf_path = Some(PathBuf::from(val));
                        i += 2;
                    }
                    "--entry" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            CliError::new("cli", "missing_arg_value", "--entry requires an address")
                        })?;
                        entry_override = Some(parse_u32_addr(val)?);
                        i += 2;
                    }
                    other => {
                        return Err(CliError::new(
                            "cli",
                            "unknown_argument",
                            format!("unknown argument for prepare: {other}"),
                        ));
                    }
                }
            }
            let soc = soc.ok_or_else(|| {
                CliError::new(
                    "cli",
                    "missing_required_arg",
                    "prepare requires --soc <target>",
                )
            })?;
            let elf_path = elf_path.ok_or_else(|| {
                CliError::new(
                    "cli",
                    "missing_required_arg",
                    "prepare requires --elf <path>",
                )
            })?;
            Ok(Command::Prepare {
                soc,
                elf_path,
                entry_override,
            })
        }
        "run" => {
            let mut soc: Option<String> = None;
            let mut elf_path: Option<PathBuf> = None;
            let mut entry_override: Option<u32> = None;
            let mut max_steps: u64 = 10_000;
            let mut trace = false;
            let mut gpio = false;
            let mut max_gpio_edges: Option<usize> = None;
            let mut uart = false;
            let mut max_uart_bytes: Option<usize> = None;
            let mut irq = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--soc" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            CliError::new("cli", "missing_arg_value", "--soc requires a target")
                        })?;
                        soc = Some(val.clone());
                        i += 2;
                    }
                    "--elf" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            CliError::new("cli", "missing_arg_value", "--elf requires a path")
                        })?;
                        elf_path = Some(PathBuf::from(val));
                        i += 2;
                    }
                    "--entry" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            CliError::new("cli", "missing_arg_value", "--entry requires an address")
                        })?;
                        entry_override = Some(parse_u32_addr(val)?);
                        i += 2;
                    }
                    "--max-steps" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            CliError::new(
                                "cli",
                                "missing_arg_value",
                                "--max-steps requires an integer",
                            )
                        })?;
                        max_steps = val.parse::<u64>().map_err(|_| {
                            CliError::new(
                                "cli",
                                "invalid_max_steps",
                                format!("invalid --max-steps value: `{val}`"),
                            )
                        })?;
                        i += 2;
                    }
                    "--trace" => {
                        trace = true;
                        i += 1;
                    }
                    "--gpio" => {
                        gpio = true;
                        i += 1;
                    }
                    "--max-gpio-edges" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            CliError::new(
                                "cli",
                                "missing_arg_value",
                                "--max-gpio-edges requires an integer",
                            )
                        })?;
                        let n = val.parse::<usize>().map_err(|_| {
                            CliError::new(
                                "cli",
                                "invalid_max_gpio_edges",
                                format!("invalid --max-gpio-edges value: `{val}`"),
                            )
                        })?;
                        gpio = true;
                        max_gpio_edges = Some(n);
                        i += 2;
                    }
                    "--uart" => {
                        uart = true;
                        i += 1;
                    }
                    "--max-uart-bytes" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            CliError::new(
                                "cli",
                                "missing_arg_value",
                                "--max-uart-bytes requires an integer",
                            )
                        })?;
                        let n = val.parse::<usize>().map_err(|_| {
                            CliError::new(
                                "cli",
                                "invalid_max_uart_bytes",
                                format!("invalid --max-uart-bytes value: `{val}`"),
                            )
                        })?;
                        uart = true;
                        max_uart_bytes = Some(n);
                        i += 2;
                    }
                    "--irq" => {
                        irq = true;
                        i += 1;
                    }
                    other => {
                        return Err(CliError::new(
                            "cli",
                            "unknown_argument",
                            format!("unknown argument for run: {other}"),
                        ));
                    }
                }
            }
            let soc = soc.ok_or_else(|| {
                CliError::new("cli", "missing_required_arg", "run requires --soc <target>")
            })?;
            let elf_path = elf_path.ok_or_else(|| {
                CliError::new("cli", "missing_required_arg", "run requires --elf <path>")
            })?;
            Ok(Command::Run {
                soc,
                elf_path,
                entry_override,
                max_steps,
                trace,
                gpio,
                max_gpio_edges,
                uart,
                max_uart_bytes,
                irq,
            })
        }
        "diff" => {
            let mut soc: Option<String> = None;
            let mut elf_path: Option<PathBuf> = None;
            let mut qemu_bin: Option<PathBuf> = None;
            let mut machine = "tc37x".to_string();
            let mut entry_override: Option<u32> = None;
            let mut max_steps: u64 = 1_000;
            let mut ram_regions: Vec<(u32, usize)> = Vec::new();
            let mut expect_stop_kind: Option<ExpectedEarlyStopKind> = None;
            let mut expect_steps: Option<u64> = None;
            let mut expect_pc: Option<u32> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--soc" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            CliError::new("cli", "missing_arg_value", "--soc requires a target")
                        })?;
                        soc = Some(val.clone());
                        i += 2;
                    }
                    "--elf" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            CliError::new("cli", "missing_arg_value", "--elf requires a path")
                        })?;
                        elf_path = Some(PathBuf::from(val));
                        i += 2;
                    }
                    "--qemu" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            CliError::new("cli", "missing_arg_value", "--qemu requires a path")
                        })?;
                        qemu_bin = Some(PathBuf::from(val));
                        i += 2;
                    }
                    "--machine" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            CliError::new("cli", "missing_arg_value", "--machine requires a name")
                        })?;
                        machine = val.clone();
                        i += 2;
                    }
                    "--entry" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            CliError::new("cli", "missing_arg_value", "--entry requires an address")
                        })?;
                        entry_override = Some(parse_u32_addr(val)?);
                        i += 2;
                    }
                    "--max-steps" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            CliError::new(
                                "cli",
                                "missing_arg_value",
                                "--max-steps requires an integer",
                            )
                        })?;
                        max_steps = val.parse::<u64>().map_err(|_| {
                            CliError::new(
                                "cli",
                                "invalid_max_steps",
                                format!("invalid --max-steps value: `{val}`"),
                            )
                        })?;
                        i += 2;
                    }
                    "--ram" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            CliError::new("cli", "missing_arg_value", "--ram requires addr:len")
                        })?;
                        let (a, l) = val.split_once(':').ok_or_else(|| {
                            CliError::new(
                                "cli",
                                "invalid_ram_range",
                                format!("--ram expects <addr>:<len>, got `{val}`"),
                            )
                        })?;
                        let addr = parse_u32_addr(a)?;
                        let len = parse_u32_addr(l)? as usize;
                        ram_regions.push((addr, len));
                        i += 2;
                    }
                    "--expect-stop" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            CliError::new(
                                "cli",
                                "missing_arg_value",
                                "--expect-stop requires `breakpoint` or `wait`",
                            )
                        })?;
                        expect_stop_kind = Some(match val.as_str() {
                            "breakpoint" => ExpectedEarlyStopKind::Breakpoint,
                            "wait" => ExpectedEarlyStopKind::Wait,
                            other => {
                                return Err(CliError::new(
                                    "cli",
                                    "invalid_expect_stop",
                                    format!(
                                        "invalid --expect-stop `{other}` (expected `breakpoint` or `wait`)"
                                    ),
                                ));
                            }
                        });
                        i += 2;
                    }
                    "--expect-steps" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            CliError::new(
                                "cli",
                                "missing_arg_value",
                                "--expect-steps requires an integer",
                            )
                        })?;
                        expect_steps = Some(val.parse::<u64>().map_err(|_| {
                            CliError::new(
                                "cli",
                                "invalid_expect_steps",
                                format!("invalid --expect-steps value: `{val}`"),
                            )
                        })?);
                        i += 2;
                    }
                    "--expect-pc" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            CliError::new(
                                "cli",
                                "missing_arg_value",
                                "--expect-pc requires an address",
                            )
                        })?;
                        expect_pc = Some(parse_u32_addr(val)?);
                        i += 2;
                    }
                    other => {
                        return Err(CliError::new(
                            "cli",
                            "unknown_argument",
                            format!("unknown argument for diff: {other}"),
                        ));
                    }
                }
            }
            let soc = soc.ok_or_else(|| {
                CliError::new(
                    "cli",
                    "missing_required_arg",
                    "diff requires --soc <target>",
                )
            })?;
            let elf_path = elf_path.ok_or_else(|| {
                CliError::new("cli", "missing_required_arg", "diff requires --elf <path>")
            })?;
            let qemu_bin = qemu_bin.ok_or_else(|| {
                CliError::new("cli", "missing_required_arg", "diff requires --qemu <path>")
            })?;
            let expected_stop = match (expect_stop_kind, expect_steps, expect_pc) {
                (None, None, None) => None,
                (Some(kind), Some(steps), Some(pc)) => Some(ExpectedEarlyStop { kind, steps, pc }),
                _ => {
                    return Err(CliError::new(
                        "cli",
                        "incomplete_expect_stop",
                        "--expect-stop, --expect-steps, and --expect-pc must all be specified together",
                    ));
                }
            };
            Ok(Command::Diff {
                soc,
                elf_path,
                qemu_bin,
                machine,
                entry_override,
                max_steps,
                ram_regions,
                expected_stop,
            })
        }
        other => Err(CliError::new(
            "cli",
            "unknown_subcommand",
            format!(
                "unknown subcommand `{other}` (expected `inspect`, `prepare`, `run`, or `diff`)"
            ),
        )),
    }
}

fn parse_u32_addr(raw: &str) -> Result<u32, CliError> {
    let cleaned = raw.replace('_', "");
    let parsed = if let Some(hex) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16)
    } else {
        cleaned.parse::<u32>()
    };
    parsed.map_err(|_| {
        CliError::new(
            "cli",
            "invalid_entry_address",
            format!("invalid 32-bit address for --entry: `{raw}`"),
        )
    })
}

fn read_and_parse_elf(path: &PathBuf) -> Result<ElfImage, CliError> {
    let bytes = fs::read(path).map_err(|e| {
        CliError::new(
            "io",
            "file_read_failed",
            format!("failed to read `{}`: {e}", path.display()),
        )
    })?;
    ElfImage::parse(&bytes)
        .map_err(|e| CliError::new("elf_parse", e.kind.to_string(), e.to_string()))
}

fn run_inspect(elf_path: &PathBuf) -> Result<(), CliError> {
    let elf = read_and_parse_elf(elf_path)?;

    println!("elf_class=ELFCLASS32");
    println!("endianness=ELFDATA2LSB");
    println!("e_type=ET_EXEC");
    println!("e_machine=EM_TRICORE");
    println!("e_flags=0x{:08X}", elf.e_flags);
    println!("e_entry=0x{:08X}", elf.e_entry);
    match elf.find_start_symbol() {
        SymbolLookup::Unique(sym) => println!("start_symbol=0x{:08X}", sym.value),
        SymbolLookup::NotFound => println!("start_symbol=missing"),
        SymbolLookup::Ambiguous(syms) => {
            let addrs: Vec<String> = syms.iter().map(|s| format!("0x{:08X}", s.value)).collect();
            println!("start_symbol=ambiguous({})", addrs.join(","));
        }
    }
    println!("pt_load_count={}", elf.segments.len());
    for seg in &elf.segments {
        println!(
            "segment[{}] offset=0x{:08X} lma=0x{:08X} vma=0x{:08X} filesz=0x{:X} memsz=0x{:X} flags={}",
            seg.ph_index,
            seg.p_offset,
            seg.p_paddr,
            seg.p_vaddr,
            seg.p_filesz,
            seg.p_memsz,
            seg.flags_string()
        );
    }
    Ok(())
}

fn run_prepare(soc: &str, elf_path: &PathBuf, entry_override: Option<u32>) -> Result<(), CliError> {
    if soc != "tc375" {
        return Err(CliError::new(
            "cli",
            "unsupported_soc",
            format!("unsupported --soc `{soc}` (currently supports `tc375`)"),
        ));
    }

    let elf = read_and_parse_elf(elf_path)?;
    let mut memory = Tc375Memory::new();
    let ckpt = prepare_tc375(&mut memory, &elf, entry_override)
        .map_err(|e| CliError::new(e.stage, e.kind.to_string(), e.to_string()))?;

    println!("soc={}", ckpt.soc);
    println!("entry_source={}", ckpt.entry_source);
    println!("e_entry=0x{:08X}", ckpt.e_entry);
    println!("start_symbol=0x{:08X}", ckpt.start_symbol);
    println!("pt_load_count={}", ckpt.plan.segments.len());
    for seg in &ckpt.plan.segments {
        match &seg.action {
            PlannedSegmentAction::Write {
                region,
                normalized_addr,
                data,
                ..
            } => {
                println!(
                    "segment[{}] action=write target={} raw_lma=0x{:08X} normalized_addr=0x{:08X} write_len=0x{:X} vma=0x{:08X} memsz=0x{:X} flags={}",
                    seg.ph_index,
                    region.name(),
                    seg.p_paddr,
                    normalized_addr,
                    data.len(),
                    seg.p_vaddr,
                    seg.p_memsz,
                    seg.flags
                );
            }
            PlannedSegmentAction::LayoutOnly => {
                println!(
                    "segment[{}] action=layout_only target=none raw_lma=0x{:08X} write_len=0x0 vma=0x{:08X} memsz=0x{:X} flags={}",
                    seg.ph_index, seg.p_paddr, seg.p_vaddr, seg.p_memsz, seg.flags
                );
            }
        }
    }
    println!("status={}", ckpt.status);
    println!("pc=0x{:08X}", ckpt.pc);
    println!("normalized_pc=0x{:08X}", ckpt.normalized_pc);
    println!("entry_segment={}", ckpt.entry_segment_index);
    println!("entry_file_offset=0x{:08X}", ckpt.entry_file_offset);
    println!("entry_halfword=0x{:04X}", ckpt.entry_halfword);
    println!("now_ns={}", ckpt.now_ns);
    println!("executed_instructions={}", ckpt.executed_instructions);

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_execute(
    soc: &str,
    elf_path: &PathBuf,
    entry_override: Option<u32>,
    max_steps: u64,
    trace: bool,
    gpio: bool,
    max_gpio_edges: Option<usize>,
    uart: bool,
    max_uart_bytes: Option<usize>,
    irq: bool,
) -> Result<(), CliError> {
    if soc != "tc375" {
        return Err(CliError::new(
            "cli",
            "unsupported_soc",
            format!("unsupported --soc `{soc}` (currently supports `tc375`)"),
        ));
    }

    let elf = read_and_parse_elf(elf_path)?;
    let mut machine = Tc375Machine::new();
    let ckpt = machine
        .prepare(&elf, entry_override)
        .map_err(|e| CliError::new(e.stage, e.kind.to_string(), e.to_string()))?;

    println!("soc={}", ckpt.soc);
    println!("entry_pc=0x{:08X}", ckpt.pc);

    let started = Instant::now();
    let mut observer = RunObserver {
        trace,
        gpio,
        edge_limit: max_gpio_edges,
        gpio_edges: Vec::new(),
        uart,
        uart_limit: max_uart_bytes,
        uart_events: Vec::new(),
        irq,
        irq_enters: Vec::new(),
        irq_returns: Vec::new(),
    };
    let report =
        if trace || gpio || max_gpio_edges.is_some() || uart || max_uart_bytes.is_some() || irq {
            machine.run(max_steps, Some(&mut observer))
        } else {
            machine.run(max_steps, None)
        };
    let elapsed = started.elapsed();
    let mips = if elapsed.as_secs_f64() > 0.0 {
        (report.executed_instructions as f64) / elapsed.as_secs_f64() / 1_000_000.0
    } else {
        0.0
    };

    println!("executed_instructions={}", report.executed_instructions);
    println!("total_cycles={}", report.total_cycles);
    println!("now_ns={}", report.now_ns);
    println!("wall_ms={:.2}", elapsed.as_secs_f64() * 1000.0);
    println!("speed_mips={:.2}", mips);
    if gpio {
        println!("gpio_edges_count={}", observer.gpio_edges.len());
    }
    if uart {
        let bytes: Vec<u8> = observer.uart_events.iter().map(|e| e.byte).collect();
        let text = String::from_utf8_lossy(&bytes);
        let hex: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
        println!("uart_tx_bytes_count={}", bytes.len());
        println!("uart_tx_text={text}");
        println!("uart_tx_hex={hex}");
    }
    if irq {
        println!("irq_enter_count={}", observer.irq_enters.len());
        println!("irq_return_count={}", observer.irq_returns.len());
    }
    println!("final_pc=0x{:08X}", report.final_pc);
    println!("psw=0x{:08X}", machine.cpu0.psw);
    println!("a1=0x{:08X}", machine.cpu0.a[1]);
    println!("a2=0x{:08X}", machine.cpu0.a[2]);
    println!("d2=0x{:08X}", machine.cpu0.d[2]);
    match report.stop_reason {
        StopReason::StepBudgetReached => println!("stop_reason=step_budget_reached"),
        StopReason::ObserverStopped => println!("stop_reason=observer_stopped"),
        StopReason::Wait { pc } => println!("stop_reason=wait pc=0x{pc:08X}"),
        StopReason::Breakpoint { pc } => println!("stop_reason=breakpoint pc=0x{pc:08X}"),
        StopReason::Exception {
            pc,
            committed,
            class,
            tin,
            detail,
        } => {
            println!(
                "stop_reason=exception pc=0x{pc:08X} committed={committed} class={class} tin={tin} detail={detail}"
            );
        }
        StopReason::Unimplemented {
            pc,
            raw,
            len,
            detail,
        } => {
            println!(
                "stop_reason=unimplemented pc=0x{pc:08X} raw=0x{raw:08X} len={len} detail={detail}"
            );
        }
        StopReason::BusFault { pc, error } => {
            println!("stop_reason=bus_fault pc=0x{pc:08X} detail={error}");
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_diff(
    soc: &str,
    elf_path: &Path,
    qemu_bin: &Path,
    machine: &str,
    entry_override: Option<u32>,
    max_steps: u64,
    ram_regions: Vec<(u32, usize)>,
    expected_stop: Option<ExpectedEarlyStop>,
) -> Result<(), CliError> {
    if soc != "tc375" {
        return Err(CliError::new(
            "cli",
            "unsupported_soc",
            format!("unsupported --soc `{soc}` (currently supports `tc375`)"),
        ));
    }

    let report = DiffRunner::run(&QemuDiffConfig {
        qemu_bin: qemu_bin.to_path_buf(),
        machine: machine.to_string(),
        elf_path: elf_path.to_path_buf(),
        max_steps,
        ram_regions,
        entry_override,
        expected_stop,
    })
    .map_err(|msg| CliError::new("diff", "diff_runner_error", msg))?;

    println!("qemu_version={}", report.qemu_version);
    println!("machine={machine}");
    for note in &report.init_notes {
        println!("init_note={note}");
    }
    println!("steps_compared={}", report.steps_compared);
    println!("final_pc=0x{:08X}", report.final_pc);
    println!("ram_bytes_compared={}", report.ram_bytes_compared);
    println!("stop_reason={}", report.stop_reason);

    if let Some(m) = &report.mismatch {
        eprintln!(
            "DIFF_MISMATCH step={} pc_before=0x{:08X} raw=0x{:08X} len={}",
            m.step, m.pc_before, m.insn_raw, m.insn_len
        );
        for d in &m.diffs {
            eprintln!("  {d}");
        }
    }

    if let Some((kind, msg)) = report.failure_summary() {
        println!("diff_status=FAIL");
        return Err(CliError::new("diff", kind, msg));
    }

    println!("diff_status=PASS");
    Ok(())
}
