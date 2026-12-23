# Stage 0 验收证据记录

> **当前总状态**：**A–D 全部通过；E 已使用官方 `Infineon/AURIX_code_examples` 固定提交 `6e5c8acaa59361d51160cc5e1e4e6715b774ce26` 的真实单核 GCC ELF 跑通**（均在 `_START` 取指后、执行前停止：`status=READY_AT_START`, `executed_instructions=0`）。注：两份 ELF 使用官方仓库自带的 `Lcf_Gnuc_Tricore_Tc.lsl` 与 `tricore-elf-gcc 11.3.1` 构建，**不是** Windows/ADS IDE + TASKING 构建产物；若后续补充 ADS/TASKING 产物，可按同命令追加核验。

## 1. 环境与工具版本

- `rustc`: `rustc 1.96.0 (ac68faa20 2026-05-25)`
- `cargo`: `cargo 1.96.0 (30a34c682 2026-05-25)`
- `rustfmt`: `rustfmt 1.9.0-stable (ac68faa20c 2026-05-25)`
- `clippy`: `clippy 0.1.96 (ac68faa20c 2026-05-25)`
- 第三方依赖：`Cargo.lock` 仅锁定 `object 0.40.0`（`read_core` + `elf`）及其传递依赖 `memchr 2.8.4`，全量测试可离线执行。
- 固件交叉编译工具链：`tricore-elf-gcc (GCC) 11.3.1 20221230`（`NoMore201/tricore-gcc-toolchain` `11.3.1-20250101`）+ 官方仓库内 `Lcf_Gnuc_Tricore_Tc.lsl`（未修改），iLLD 版本 `iLLD_1_0_1_17_0`。

## 2. 离线代码质量与单元测试

```bash
cargo fmt --all -- --check
cargo clippy --locked --offline --workspace --all-targets -- -D warnings
cargo test --locked --offline --workspace
```

执行结果（全部退出码 `0`）：

- `cargo fmt --all -- --check`：通过
- `cargo clippy --locked --offline --workspace --all-targets -- -D warnings`：0 warnings / 0 errors
- `cargo test --locked --offline --workspace`：12/12 通过（`sim-loader` 7 passed、`soc-tc3xx` 3 passed、`sim-cli` 2 passed）

## 3. 真实官方源码编译与 Stage 0 验证（验收项 E）

### 编译配置

- 上游仓库：`https://github.com/Infineon/AURIX_code_examples` @ `6e5c8acaa59361d51160cc5e1e4e6715b774ce26`
- 编译选项：`-mtc162 -O0 -g -DIFX_CFG_SSW_ENABLE_TRICORE1=0 -DIFX_CFG_SSW_ENABLE_TRICORE2=0 -DIFXCPU_CFG_ALLCORE_DONE=0x1`
- 单核宏抽检（`tricore-elf-objdump -d`）：两份 ELF 的 `__StartUpSoftware_Phase6` 均直接 `ji %a2` 跳转至 `__Core0_start`，未生成 Core 1/Core 2 启动调用。
- 本地未入库产物路径：
  - `fixtures/tc375/Blinky_LED_1_KIT_TC375_LK.elf` / `.hex`
  - `fixtures/tc375/UART_VCOM_1_KIT_TC375_LK.elf` / `.hex`

### 独立工具与 `sim-cli` 对照结果

| 夹具 | ELF SHA-256（前 16 位） | `PT_LOAD` | `e_entry` / `_START` | 入口段与文件偏移 | `objdump` 首条指令 | `sim-cli prepare` 关键输出 |
| --- | --- | --- | --- | --- | --- | --- |
| `Blinky_LED_1_KIT_TC375_LK.elf` | `26da45555f44ae3b` | 29 | `0xA0000000` / `0xA0000000` | `segment[18]` (`0x00004DD8`) | `91 00 00 28` (`movh.a %a2,32768`) | `status=READY_AT_START`, `normalized_pc=0x80000000`, `entry_halfword=0x0091`, `now_ns=0`, `executed_instructions=0` |
| `UART_VCOM_1_KIT_TC375_LK.elf` | `26b0556763da5a7a` | 30 | `0xA0000000` / `0xA0000000` | `segment[19]` (`0x00008598`) | `91 00 00 28` (`movh.a %a2,32768`) | `status=READY_AT_START`, `normalized_pc=0x80000000`, `entry_halfword=0x0091`, `now_ns=0`, `executed_instructions=0` |

### 真实 GNU ld 布局观察（已实测兼容）

1. **段 0 落在 DSPR2**：`GNU ld` 将 ELF 头/程序头映射为 `segment[0]`（`Blinky` 位于 `0x50014A2C` 长度 `0x3D4`；`UART_VCOM` 位于 `0x50014A0C` 长度 `0x3F4`），均完整落在 TC375 DSPR2 96 KiB 窗口内。
2. **真实 `LMA != VMA` 与 `.bss` 尾零**：`UART_VCOM` 的 `segment[10]`（`.data` + `.bss`）具有 `vma=0x70000000`、`lma=0x80000200`、`filesz=0x570`、`memsz=0x77C`，`soc-tc3xx` 严格按 LMA 写入 `PFlash 0x80000200` 且未提前污染 DSPR0。
3. **UCB / BMHD 与 DFlash0**：两份 ELF 均包含 8 个 BMHD 段落在 `UCB`（`0xAF400000`–`0xAF4017F4`），未包含 `DFlash0` 段。

## 4. 验收项对照表

| 验收项 | 状态 | 说明 |
| --- | --- | --- |
| A. ELF 解析 | **通过** | 覆盖全部合成正反例，离线可复现 |
| B. Per-Master | **通过** | 覆盖 TC375 Core 0/1/2、DMA、PFlash/UCB/DLMU 及边界/权限拒绝 |
| C. 装载安全性 | **通过** | 两阶段 `LoadPlan` 验证原子性、哨兵不变与别名冲突检测 |
| D. 入口 | **通过** | 覆盖 `_START` 别名等价、对齐、单 `PF_X` 段文件支持与 Core 0 取指 |
| E. 两份真实 ELF | **已通过（GCC 真实产物）** | 两份官方 TC375 示例单核 GCC ELF 均通过 `inspect` 与 `prepare`；尚未追加 ADS/TASKING 产物比对 |
