# AurixSim

面向 MCU 固件开发与测试的 Rust 仿真器。目前支持 **Infineon AURIX TC375 Lite Kit / TriCore 1.6.2 / Core 0** 的部分指令和外设，尚不是完整的芯片模型。

当前基线：锁定的 QEMU 指令差分用例通过；官方 Blinky 单核样例观察到约 500 ms 的稳态翻转；官方 UART VCOM 单核样例输出 `Hello World!` 并完成 TX 中断进入和返回。这些是样例级验证，不代表全量指令、外设或多核兼容。

- [架构与开发路线图](docs/architecture.md)
- [TC375 固件来源与差分复现参数](fixtures/tc375/manifest.toml)
- [Stage 0 验收记录](docs/stage-0-evidence.md)

## 构建与测试

已用 Rust 1.96.0 验证。默认测试不需要第三方固件或 QEMU；依赖缓存后可加 `--offline`。

```bash
cargo build --locked --release -p sim-cli
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

## CLI 示例

```bash
# 查看 ELF 头、_START 与 PT_LOAD 布局
target/release/sim-cli inspect --elf /path/to/firmware.elf

# 装载并校验 TC375 Core 0 入口，不执行固件
target/release/sim-cli prepare --soc tc375 --elf /path/to/firmware.elf

# 运行固件并观察 UART 输出和中断
target/release/sim-cli run --soc tc375 --elf /path/to/firmware.elf --max-steps 1200000 --uart --irq
```

## 官方固件与差分验收

仓库不分发 Infineon 固件产物或 SDK。参考[夹具清单](fixtures/tc375/manifest.toml)中的上游版本、工具链和单核宏，在本地构建 `Blinky_LED_1_KIT_TC375_LK.elf` 和 `UART_VCOM_1_KIT_TC375_LK.elf`，放入 `fixtures/tc375/`，然后显式运行固件验收：

```bash
cargo test --locked --release --workspace -- --ignored
```

Stage 1 差分所需的汇编和链接脚本已入库。按夹具清单的 `build_commands` 构建 ELF，再运行 `verify_command`，将 `<qemu-system-tricore>` 替换为本地参考二进制的路径。

## 许可

AurixSim 源代码可按 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 任一许可使用。第三方固件和工具遵循各自的许可。
