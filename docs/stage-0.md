# Stage 0 开发任务书：TC375 ELF 装载与入口验证

> **交付目标**：在 Rust Workspace 中实现「解析官方 ADS ELF → 生成并应用 TC375 装载计划 → 通过 Core 0 总线取到 `_START` 的首个半字」。两份固定的官方单核构建都要通过。**在取指后、执行前停止**；不能把此结果称为启动成功、进入 `core0_main` 或跑通点灯。完整设计见 [架构文档](architecture.md)。

## 1. 做什么，不做什么

| 现在做 | 留到后续 |
| --- | --- |
| 四个 Rust 成员、可离线使用的合成 ELF 测试、TC375 静态存储窗口、最小总线、ELF 装载和两个 CLI 子命令 | TriCore 解码及执行、寄存器复位状态、虚拟时间推进、差分执行器、MMIO、IRQ、外设；不创建空壳 crate |
| 记录两个真实 ELF 的来源、构建配置、地址、哈希和验证日志 | 模拟 Boot ROM、选择 BMHD、运行次核、执行 SSW/C 初始化或适配 Stellar |

只交付本阶段，不开始 Stage 1。编码前尽早并行确认真实样例的获取与构建路径；没有 ADS/工具链时仍可先完成合成用例，但**真实样例验收不得跳过**。

## 2. T0：固定真实夹具，先核对产物

| 项目 | 官方工程 |
| --- | --- |
| 点灯 | [`Blinky_LED_1_KIT_TC375_LK`](https://github.com/Infineon/AURIX_code_examples/tree/6e5c8acaa59361d51160cc5e1e4e6715b774ce26/code_examples/Blinky_LED_1_KIT_TC375_LK) |
| UART TX | [`UART_VCOM_1_KIT_TC375_LK`](https://github.com/Infineon/AURIX_code_examples/tree/6e5c8acaa59361d51160cc5e1e4e6715b774ce26/code_examples/UART_VCOM_1_KIT_TC375_LK) |

1. 用支持该工程的 ADS / TASKING 构建环境，从上述固定提交取得工程；两份均构建带符号和链接 map 的 `Debug` ELF，保留构建日志。不要用 `master`、其他型号样例或手改 ELF 替代。不要要求 macOS/Linux Rust 开发机本身安装 ADS；可从有工具链的环境交接产物。
2. 在项目构建配置中为**所有相关编译单元**定义 `IFX_CFG_SSW_ENABLE_TRICORE1=0`、`IFX_CFG_SSW_ENABLE_TRICORE2=0`、`IFXCPU_CFG_ALLCORE_DONE=0x1`。核对预处理结果或可审计构建日志，确认 Core 0 仍启用，次核启动分支被编译掉且同步掩码生效。保留应用、iLLD、SSW 源码和上游链接脚本不变；若工具链不能通过项目配置做到，记录阻塞，不通过模拟器补写同步位来绕过。
3. 用独立 ELF 工具（如 `readelf -W -h -l -s`、等价 `llvm-readelf` 或 TASKING 工具）检查实际文件。记录 `e_entry`、`e_flags`、`_START`、各 `PT_LOAD` 的 offset、LMA、VMA、文件尺寸、内存尺寸和权限；用 map 核对 PFlash 段、RAM 运行区域、可用的 init/copy table 以及实际包含的 BMHD 段。链接脚本的 Core 0 启动地址 `0xA000_0000` 是交叉检查线索，**不是写死 PC 的依据**。若实际 TASKING 文件布局与下文契约不符，先以独立工具和 map 确认并记录差异，再更新契约和回归测试；不要加通用静默兼容分支。
4. 将来源与构建记录写入 `fixtures/tc375/manifest.toml`：每份至少含工程路径/提交、器件与板型、ADS/TASKING/iLLD 版本、构建 profile/宏配置、ELF SHA‑256、`e_entry`、`_START`、实际选择的入口和 ELF/map 获取方式。版本、哈希和地址来自实际构建，不凭空填写。默认不提交第三方 ELF、map 或 SDK；除非已确认分发许可，否则通过本地路径传入，仓库只维护来源和可复现步骤。

## 3. T1：创建最小 Workspace

| 成员 | 最小交付 |
| --- | --- |
| `crates/sim-core` | `MasterId::{Cpu(u8), Dma(u8)}`、`AccessCtx`、访问类型/宽度、`Bus` 与结构化 `BusError`；不依赖其余成员 |
| `crates/sim-loader` | ELF 解析、`PT_LOAD` 元数据与文件字节视图、按名查找 `_START`；不依赖 SoC，不负责写内存 |
| `crates/soc/soc-tc3xx` | TC375 内存映射、两阶段装载计划、Core 0 `prepare`；依赖 `sim-core` 和 `sim-loader` |
| `apps/sim-cli` | `inspect`/`prepare` 命令、报告和错误退出；组装上述组件，不在 CLI 中手写地址表 |

提交根 `Cargo.toml`、`Cargo.lock`、工具链/运行说明及 `.gitignore`。用 Rust 标准库和一个成熟的 ELF 解析依赖即可；对解析库结果仍须执行本阶段约束检查。不给未来的 CPU、IRQ、虚拟化或 JIT 提前冻结接口。Rust 测试不得下载固件、调用 ADS 或依赖 QEMU；依赖在本地缓存后，测试应可离线运行。

## 4. T2：实现 TC375 地址视图

以下用「起址 + 大小」表示半开区间，数值与 [官方 TC375 样例链接脚本](https://github.com/Infineon/AURIX_code_examples/blob/6e5c8acaa59361d51160cc5e1e4e6715b774ce26/code_examples/Blinky_LED_1_KIT_TC375_LK/Lcf_Tasking_Tricore_Tc.lsl#L154-L267)交叉核对。每组别名必须共享后端，不分配第二份 RAM/ROM。

| 后端 | 全局起址 | 别名与大小 |
| --- | --- | --- |
| PFlash | `0x8000_0000` | `0xA000_0000`，合计 6 MiB；Stage 0 可作连续只读镜像 |
| UCB | `0xAF40_0000` | 独立窗口，24 KiB，只读；如 ELF 含 BMHD 数据，保留原字节，不做选择、校验或模拟启动 |
| DFlash0 | `0xAF00_0000` | 256 KiB，仅真实夹具需要时实现独立窗口；不是 UCB 或 PFlash 别名 |
| DSPR0/1/2 | `0x7000_0000` / `0x6000_0000` / `0x5000_0000` | 本地均从 `0xD000_0000` 起，按 `Cpu(n)` 选择；240/240/96 KiB |
| PSPR0/1/2 | `0x7010_0000` / `0x6010_0000` / `0x5010_0000` | 本地均从 `0xC000_0000` 起，按 `Cpu(n)` 选择；各 64 KiB |
| DLMU0/1/2 | `0x9000_0000` / `0x9001_0000` / `0x9002_0000` | `0xB000_0000` / `0xB001_0000` / `0xB002_0000`，各 64 KiB |

- `AccessCtx` 有 `master_id`、`kind`（`Fetch`/`Data`）、`now_ns`；支持小端 1/2/4/8 字节。真实入口仅使用 `Cpu(0)`，`now_ns=0`。测试可构造 `Cpu(1)` 等地址视图，不创建或调度其他 CPU。没有本地视图的发起者（如 `Dma(0)`）访问 `0xC`/`0xD` 私有窗口必须报错。
- 在访问前检查**整个**地址范围与后端；越界、溢出、跨所建窗口、未映射（包括 SFR）和写只读区均显式失败，且写失败不得改变内存。读取未知地址不返回 0。用明确权限限制入口只从 PFlash 取指；通用 `Bus` 不统一施加 `addr % width == 0` 作为 TriCore 指令对齐规则。Stage 0 不实现原子 RMW。
- 装载是独立宿主路径，可初始化 ROM；guest 普通写不能使用宿主路径。RAM 预设值与 C 启动初始化是两件事；在测试中给 RAM 预先放入非零哨兵，以证明装载路径未清 `.bss` 或偷做 `.data` 拷贝。

## 5. T3：实现 ELF 解析、装载和入口准备

### 5.1 文件与装载策略

1. 接受 `ELFCLASS32`、小端、`ET_EXEC`、`EM_TRICORE`，拒绝非目标文件、动态装载需求和截断文件。`e_flags` 纳入报告；不能只凭 `e_machine` 声明文件已被验证为 TC1.6.2。`PT_LOAD` 是写入的唯一依据；节/符号表只作诊断和入口校验，不单独装载节。
2. 用 checked 运算检查 header 表、文件范围 `[p_offset, p_offset + p_filesz)`、32 位地址范围 `[p_vaddr, p_vaddr + p_memsz)`、`[p_paddr, p_paddr + p_filesz)` 及 `p_filesz <= p_memsz`；半开端点用较宽整数表示。以 `p_paddr` 为装载地址（LMA），非空范围必须完整归属于一个已映射、可由宿主装载的后端；本地别名用 Core 0 视图。`p_vaddr`（VMA）用于布局报告和入口校验，不是写入目标。`p_filesz=0` 时只记录布局，不路由 LMA；不补写文件尾，不把 `.data` 写入独立 VMA，也不主动清 `.bss`。若 LMA/VMA 本就是同一物理区，按 LMA 正常写入文件字节。LMA 不支持时不得退回用 VMA。
3. 先验完所有段并生成 `LoadPlan`，再统一写入已校验的镜像，避免后面的段失败而留下半个镜像。重叠按归一化后的物理地址检测，包括 PFlash 缓存/非缓存别名：相同字节可合并，不同字节报错；报告两个来源段及冲突地址。计划失败时目标镜像应保持原样。

### 5.2 `_START` 检查点

1. Stage 0 验收使用未剥离 ELF，必须能解析唯一、已定义的 `_START`。`prepare` 默认选用 `e_entry`，但它必须与 `_START` 相等或是同一 PFlash 偏移的另一个别名。若不一致，报出两个地址。只有在 T0 人工核对链接 map 后才为真实夹具使用 `--entry <地址>`，并把覆盖值写入 manifest；CLI 自身只根据 ELF 校验覆盖值是否匹配 `_START`（允许别名），不读取 map。绝不自动跳到 `core0_main`。
2. 保留所选 PC 的原始 guest 地址，要求半字对齐。首半字必须在**同一个** `PF_X` 段的文件支持范围内：按 PFlash 别名等价计算入口相对该段 VMA 的非负偏移 `delta`，要求 `delta + 2 <= p_filesz`，且该段 `p_paddr + delta` 处的两个物理 PFlash 字节与入口指向的两个物理字节相同。不接受其他段恰好写了相同内容、`p_memsz` 尾部或 ROM 填充值作为证据。通过校验后经 Core 0 总线取半字；验收时用独立工具报告的段偏移定位 `p_offset + delta`，读取两个原始文件字节，按小端拼接并比对。`prepare` 不调用外部工具。
3. 报告状态 `READY_AT_START`、实际 `pc`、`entry_halfword`、`now_ns=0`、`executed_instructions=0`。任何失败均不输出 `READY_AT_START`，不做假解码、假单步或假复位寄存器初始化。

## 6. T4：CLI 和可复现命令

```bash
set -eu
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace

# BLINKY_ELF 与 UART_ELF 由交接人设置为固定构建产物的路径
for elf in "$BLINKY_ELF" "$UART_ELF"; do
  cargo run --locked -q -p sim-cli -- inspect --elf "$elf"
  cargo run --locked -q -p sim-cli -- prepare --soc tc375 --elf "$elf"
done
```

若某份夹具确需覆盖，保存该文件默认入口被拒绝的证据，并将循环中的 `prepare` 对该文件替换为 `cargo run --locked -q -p sim-cli -- prepare --soc tc375 --elf "$elf" --entry "$VERIFIED_ENTRY"`，其中 `VERIFIED_ENTRY` 为 manifest 核准值。

| 命令 | 最小输出 |
| --- | --- |
| `inspect --elf <path>` | ELF class/endian/type/machine、`e_flags`、`e_entry`、`_START`（若有）及逐 `PT_LOAD` 的 offset、LMA、VMA、filesz、memsz、flags；解析成功不等于 SoC 可装载 |
| `prepare --soc tc375 --elf <path> [--entry <addr>]` | 入口来源、按段的实际目标与写入长度、`READY_AT_START` 状态及检查点字段。默认输出应便于存档和在集成测试中断言，不夹宿主时钟 |

失败走 stderr 和非零退出。在可能时报告阶段、段号、原始地址、归一化地址、访问尺寸和错误原因；不要只打印 `load failed` 或 panic。负向 CLI 测试至少锁定退出状态和错误类别，不依赖错误句子的全部措辞。

## 7. T5：验收清单与交接

| 验收项 | 通过条件 |
| --- | --- |
| A. ELF 解析 | 合成正例及错误格式/架构、截断、错误尺寸、文件和地址范围越界均有测试；不依赖真实工具链 |
| B. Per‑Master | Core 0 的本地 DSPR/PSPR 分别与各自全局地址一致；同一局部地址在两个 CPU 视图读到不同的值；DMA 本地别名报错；PFlash、DLMU 两套别名一致，UCB 独立，guest 写 ROM 拒绝 |
| C. 装载安全性 | 合成 ELF 有 LMA≠VMA、`p_filesz=0` 及 `p_memsz>p_filesz` 用例；验证只写文件字节、RAM 哨兵不变；相同别名内容允许，冲突或后段越界时镜像未被部分修改 |
| D. 入口 | 可经 cached/uncached 任一合法 PFlash 视图取到正确半字；奇地址、`e_entry`/`_START` 不匹配、只落在零填充尾部、半字跨文件有效范围等负例均失败。显式覆盖仍要经过同样校验 |
| E. 两份真实 ELF | 两份实际 SHA‑256 对应 manifest；`inspect` 的有效字段与独立 ELF 工具相符；`prepare` 均报告 `READY_AT_START`，入口、首半字和独立工具/链接 map 证据一致。没有官方二进制时，E 标为未验收，不以合成用例替代 |

交接提交中包含源码、测试、夹具 manifest，以及 `docs/stage-0-evidence.md`：实际执行命令、工具版本、两份 ELF 的入口/首半字、已观察到的布局差异、通过/失败或阻塞项。对未知格式或地址说明缺哪条真实证据，不要扩大默认映射来消掉报错。**A–E 全过才算 Stage 0 完成。** Stage 1 从已确认的 `_START` 继续，引入最小解释器、可定位的首个未实现指令报告和 QEMU ISA 差分；不在本阶段实现这些能力。
