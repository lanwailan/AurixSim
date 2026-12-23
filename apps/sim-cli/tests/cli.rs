use std::fs;
use std::path::PathBuf;
use std::process::Command;

use object::elf::{EM_ARM, PF_R, PF_X, PT_LOAD};
use sim_loader::synthetic::{SyntheticElfBuilder, SyntheticSegment, SyntheticSymbol};

fn temp_elf_path(name: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "aurix_sim_stage0_{}_{name}.elf",
        std::process::id()
    ));
    path
}

fn sim_cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_sim-cli")
}

#[test]
fn cli_inspect_and_prepare_succeed_on_valid_synthetic_elf() {
    let path = temp_elf_path("valid");
    let bytes = SyntheticElfBuilder::new(0xA000_0000)
        .with_flags(0x0000_0004)
        .add_segment(SyntheticSegment {
            p_type: PT_LOAD.0,
            p_paddr: 0x8000_0000,
            p_vaddr: 0xA000_0000,
            p_memsz: 4,
            p_flags: PF_R.0 | PF_X.0,
            data: vec![0x34, 0x12, 0x00, 0x90],
        })
        .add_symbol(SyntheticSymbol::defined("_START", 0x8000_0000))
        .build();
    fs::write(&path, bytes).unwrap();

    let inspect = Command::new(sim_cli_bin())
        .args(["inspect", "--elf"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        inspect.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&inspect.stderr)
    );
    let inspect_stdout = String::from_utf8_lossy(&inspect.stdout);
    assert!(inspect_stdout.contains("e_machine=EM_TRICORE"));
    assert!(inspect_stdout.contains("e_flags=0x00000004"));
    assert!(inspect_stdout.contains("e_entry=0xA0000000"));
    assert!(inspect_stdout.contains("start_symbol=0x80000000"));

    let prepare = Command::new(sim_cli_bin())
        .args(["prepare", "--soc", "tc375", "--elf"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        prepare.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&prepare.stderr)
    );
    let prepare_stdout = String::from_utf8_lossy(&prepare.stdout);
    assert!(prepare_stdout.contains("entry_source=e_entry"));
    assert!(prepare_stdout.contains("status=READY_AT_START"));
    assert!(prepare_stdout.contains("pc=0xA0000000"));
    assert!(prepare_stdout.contains("entry_halfword=0x1234"));
    assert!(prepare_stdout.contains("now_ns=0"));
    assert!(prepare_stdout.contains("executed_instructions=0"));

    // Explicit --entry override using cached alias also succeeds.
    let prepare_override = Command::new(sim_cli_bin())
        .args([
            "prepare",
            "--soc",
            "tc375",
            "--elf",
            path.to_str().unwrap(),
            "--entry",
            "0x8000_0000",
        ])
        .output()
        .unwrap();
    assert!(prepare_override.status.success());
    let override_stdout = String::from_utf8_lossy(&prepare_override.stdout);
    assert!(override_stdout.contains("entry_source=cli_override"));
    assert!(override_stdout.contains("status=READY_AT_START"));
    assert!(override_stdout.contains("pc=0x80000000"));

    let _ = fs::remove_file(&path);
}

#[test]
fn cli_rejects_wrong_machine_and_mismatched_entry_without_ready_status() {
    let bad_arch = temp_elf_path("bad_arch");
    let bytes = SyntheticElfBuilder::new(0x8000_0000)
        .with_machine(EM_ARM.0)
        .build();
    fs::write(&bad_arch, bytes).unwrap();

    let out = Command::new(sim_cli_bin())
        .args(["inspect", "--elf"])
        .arg(&bad_arch)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("error_kind=unsupported_machine"));
    let _ = fs::remove_file(&bad_arch);

    let mismatch = temp_elf_path("mismatch");
    let mismatch_bytes = SyntheticElfBuilder::new(0x8000_0000)
        .add_segment(SyntheticSegment {
            p_type: PT_LOAD.0,
            p_paddr: 0x8000_0000,
            p_vaddr: 0x8000_0000,
            p_memsz: 0x20,
            p_flags: PF_R.0 | PF_X.0,
            data: vec![0x00; 0x20],
        })
        .add_symbol(SyntheticSymbol::defined("_START", 0x8000_0010))
        .build();
    fs::write(&mismatch, mismatch_bytes).unwrap();

    let prep = Command::new(sim_cli_bin())
        .args(["prepare", "--soc", "tc375", "--elf"])
        .arg(&mismatch)
        .output()
        .unwrap();
    assert!(!prep.status.success());
    let stdout = String::from_utf8_lossy(&prep.stdout);
    let stderr = String::from_utf8_lossy(&prep.stderr);
    assert!(!stdout.contains("READY_AT_START"));
    assert!(stderr.contains("error_kind=entry_start_mismatch"));
    let _ = fs::remove_file(&mismatch);
}

#[test]
#[ignore = "requires a locally built official Blinky ELF; see fixtures/tc375/manifest.toml"]
fn cli_run_max_gpio_edges_stops_at_exact_edge_count() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let blinky = manifest_dir.join("../../fixtures/tc375/Blinky_LED_1_KIT_TC375_LK.elf");

    let out = Command::new(sim_cli_bin())
        .args([
            "run",
            "--soc",
            "tc375",
            "--elf",
            blinky.to_str().unwrap(),
            "--max-steps",
            "200000",
            "--max-gpio-edges",
            "1",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let gpio_lines: Vec<&str> = stdout.lines().filter(|l| l.starts_with("gpio ")).collect();
    assert_eq!(
        gpio_lines.len(),
        1,
        "expected exactly 1 gpio edge line, got:\n{stdout}"
    );
    assert!(stdout.contains("gpio_edges_count=1"));
    assert!(stdout.contains("stop_reason=observer_stopped"));
}

#[test]
#[ignore = "requires a locally built official UART VCOM ELF; see fixtures/tc375/manifest.toml"]
fn cli_run_uart_vcom_outputs_hello_world_and_tx_isr_round_trip() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let uart_elf = manifest_dir.join("../../fixtures/tc375/UART_VCOM_1_KIT_TC375_LK.elf");

    let out = Command::new(sim_cli_bin())
        .args([
            "run",
            "--soc",
            "tc375",
            "--elf",
            uart_elf.to_str().unwrap(),
            "--max-steps",
            "600000",
            "--max-uart-bytes",
            "12",
            "--irq",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("uart_tx_bytes_count=12"),
        "expected 12 UART bytes, got:\n{stdout}"
    );
    assert!(
        stdout.contains("uart_tx_text=Hello World!"),
        "expected Hello World!, got:\n{stdout}"
    );
    assert!(
        stdout.contains("uart_tx_hex=48656C6C6F20576F726C6421"),
        "expected exact Hello World! hex, got:\n{stdout}"
    );
    assert!(
        stdout.contains("irq_enter id=0x014 srpn=19"),
        "expected ASCLIN0 TX ISR entry, got:\n{stdout}"
    );
    assert!(
        stdout.contains("irq_return from_pc=0x80006732"),
        "expected ASCLIN0 TX ISR RFE return, got:\n{stdout}"
    );
    assert!(stdout.contains("irq_enter_count=2"));
    assert!(stdout.contains("irq_return_count=2"));
    assert!(stdout.contains("stop_reason=observer_stopped"));

    // Also run past the 12th byte without `--max-uart-bytes` to prove exact 12-byte output
    // with no trailing garbage bytes or extra spurious TX IRQs.
    let full = Command::new(sim_cli_bin())
        .args([
            "run",
            "--soc",
            "tc375",
            "--elf",
            uart_elf.to_str().unwrap(),
            "--max-steps",
            "550000",
            "--uart",
            "--irq",
        ])
        .output()
        .unwrap();
    assert!(
        full.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&full.stderr)
    );
    let full_stdout = String::from_utf8_lossy(&full.stdout);
    assert!(full_stdout.contains("uart_tx_bytes_count=12"));
    assert!(full_stdout.contains("uart_tx_text=Hello World!"));
    assert!(full_stdout.contains("irq_enter_count=2"));
    assert!(full_stdout.contains("irq_return_count=2"));
    assert!(full_stdout.contains("stop_reason=step_budget_reached"));
}
