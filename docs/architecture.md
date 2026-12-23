# 车规级多架构 MCU 仿真平台架构设计文档

> **项目定位**：基于 Rust 构建的可扩展车规级 MCU 仿真平台。首发锁定 **Infineon AURIX TC375 Lite Kit / TriCore 1.6.2 / Core 0**；为 **ST Stellar（SR6x / Arm Cortex-R52 + Cortex-M4）** 保留扩展边界，不把后者的兼容性列为 MVP 承诺。首轮开发按 [Stage 0 开发任务书](stage-0.md) 执行。

---

## 1. 背景与设计目标

### 1.1 为什么从第一天就做多架构解耦

AURIX TC3xx 与 ST Stellar（SR6P/SR6G/SR6E）是当前区域控制器与动力域最具代表性的两代车规 MCU。两者在 **CPU 架构上完全不同**，但在 **仿真基础设施和部分车规外设 IP 上高度重叠**：

| 维度 | Infineon AURIX TC3xx（首发） | ST Stellar SR6x（后期扩展） | 架构设计启示 |
| :--- | :--- | :--- | :--- |
| **主核 ISA** | TriCore 1.6.2（16/32 位混合、CSA 硬件链表） | Arm Cortex-R52（ARMv8-R AArch32、EL2 虚拟化、MPU） | CPU 执行核必须完全插件化 |
| **异构协核** | HSM（Arm Cortex-M3） | DME / DSPH（Arm Cortex-M4） | 调度器需原生支持异构多核 |
| **本地内存视图** | Core 私有 DSPR/PSPR 本地别名（`0xD`/`0xC`；Core 0 的全局窗口在 `0x7`） | Core 私有 TCM 本地视图 | 总线需支持 **Per-Master 地址视图** |
| **中断体系** | IR（SRC 节点 + 优先级仲裁 + `BIV` 向量表） | R52 与 M4 的中断接口按具体 SR6x 型号核实 | 外设只发出抽象 `IrqId`，中断控制器按 SoC 替换 |
| **候选复用外设 IP** | MCMCAN（Bosch M_CAN）、GTM | 待按具体 SR6x 型号和 IP 版本核实 | 共享可验证的 IP 核心，不假定寄存器、消息 RAM、时钟和中断接线等价 |
| **外部虚拟设备** | UART、CAN、GPIO、Ethernet | UART、CAN、GPIO、Ethernet | 共享宿主 I/O 抽象；PTY/SocketCAN 等适配由宿主平台决定 |

### 1.2 MVP 目标与非目标

**MVP 里程碑（Stage 0 ~ 2b）**：
- 锁定 **TC375（TriCore 1.6.2）单核 Core 0 + 纯解释器**。固定英飞凌 ADS 官方 `Blinky_LED_1_KIT_TC375_LK` 与 `UART_VCOM_1_KIT_TC375_LK` 两个工程的来源和构建产物。
- 保留应用和 iLLD 源码；允许通过项目构建配置禁用 Core 1/2 的 SSW 启动并把同步掩码设为 Core 0。默认上游多核构建不是首发兼容目标；不在模拟器中补写同步变量或伪装次核已启动。
- 从 **Boot ROM 之后的固件 `_START`** 进入，真正执行 Core 0 的 iLLD SSW 与 C 初始化。加载镜像、准备复位入口、执行启动代码是三个不同的验收点。
  1. **里程碑 2a**：运行官方 Blinky 单核构建，证实启动到达 `core0_main`，并验证 P00.5 的实际翻转周期。
  2. **里程碑 2b**：运行官方 UART VCOM 单核构建，证实 ASCLIN0 TX 路径、中断进入与返回，以及宿主端收到精确字节。该样例只发不收；宿主到固件的 RX 使用独立测试，不由此样例验收。

**MVP 明确非目标**：
- 不追求周期精确（Cycle-Accurate）流水线建模，采用指令级功能精确（Instruction-Accurate）+ 虚拟时钟推进；
- MVP 不执行 Boot ROM、不仿真 BMHD 启动选择、锁步、Core 1/2、GTM 或 HSM，也不验证默认三核 ADS 构建；
- 不兼容 AURIX 1G（TC2xx / TriCore 1.6.1），避免寄存器与启动链分叉。

---

## 2. 总体分层架构

系统划分为五组逻辑职责。下图箭头表示 Cargo 依赖方向，不表示编号越大的层才能被依赖。`sim-core` 定义架构无关契约，不依赖 CPU、SoC 或宿主后端；SoC 是组装点，应用是入口：

```mermaid
flowchart TB
    subgraph L1["应用与交互层"]
        CLI["apps/sim-cli (CLI / 终端串口 / SocketCAN)"]
        WEB["apps/sim-web (后期 Wasm 前端)"]
    end

    subgraph L2["仿真引擎与调试基础设施"]
        CORE["sim-core (CpuCore / Bus / Clock / Scheduler / Machine)"]
        LOADER["sim-loader (ELF / HEX / SREC)"]
        DEBUG["sim-debug (GDB RSP / Trace / 差分测试)"]
        JIT["sim-jit (后期 Block Cache / 宿主发射器)"]
    end

    subgraph L3["SoC 组装层 (芯片实例)"]
        TC3XX["soc/tc3xx (TC375 / TC397 总线与专属外设)"]
        STELLAR["soc/stellar (后期 SR6x 总线与专属外设)"]
    end

    subgraph L4["CPU 架构后端层"]
        TRICORE["arch/tricore (tricore-isa + tricore-cpu)"]
        ARM["arch/arm (后期 arm-r52 / arm-m)"]
    end

    subgraph L5["可复用外设 IP 与宿主机后端"]
        PCOMM["periph/common (UART / CAN / GPIO 虚拟后端)"]
        MCAN["periph/mcan (Bosch M_CAN 通用 IP)"]
        GTM["periph/gtm (后期 Bosch GTM)"]
    end

    CLI --> CORE
    CLI --> TC3XX
    CLI --> DEBUG
    CLI --> LOADER
    WEB --> CORE

    TC3XX --> CORE
    TC3XX --> LOADER
    TC3XX --> TRICORE
    TC3XX --> PCOMM
    TC3XX --> MCAN

    STELLAR --> CORE
    STELLAR --> ARM
    STELLAR --> PCOMM
    STELLAR --> MCAN
    STELLAR --> GTM

    TRICORE --> CORE
    ARM --> CORE
    DEBUG --> CORE
    JIT --> CORE
```

### 2.1 Cargo Workspace 目录规划

```text
aurix-sim/
├── Cargo.toml                  # Workspace 根配置
├── docs/
│   ├── architecture.md         # 本架构文档
│   └── stage-0.md              # Stage 0 开发任务书
├── crates/
│   ├── sim-core/               # 核心抽象：CpuCore, Bus, MmioDevice, IrqSink, VirtualClock, Machine
│   ├── sim-loader/             # 首发 ELF32/LE；后期再扩展格式
│   ├── sim-debug/              # 调试与验证：多架构 GDB RSP, Trace, 差分测试 DiffRunner
│   ├── sim-jit/                # (后期) 通用 Block Cache + A64/x64 机器码发射原语
│   ├── arch/
│   │   ├── tricore-isa/        # TriCore 1.6.2 纯解码器与指令 IR 定义（无状态、可独立单测）
│   │   ├── tricore-cpu/        # TriCore 执行核：D0-D15/A0-A15, CSFR, CSA, Trap/IRQ 语义
│   │   └── arm-cpu/            # (后期) Cortex-R52 (ARMv8-R) / Cortex-M3/M4 执行核
│   ├── periph/
│   │   ├── periph-common/      # 宿主机 I/O 抽象：UartBackend, CanBackend, GpioObserver
│   │   ├── ip-mcan/            # (后期) Bosch M_CAN 核心逻辑
│   │   └── ip-gtm/             # (后期) Bosch GTM 核心逻辑
│   └── soc/
│       ├── soc-tc3xx/          # TC375/TC397 总线路由、段别名、SCU/STM/IR/ASCLIN/PORT 及 Machine 组装
│       └── soc-stellar/        # (后期) Stellar SR6x 总线、中断、外设及 Machine 组装
├── apps/
│   ├── sim-cli/                # 统一入口：通过 --soc tc375 / --soc stellar-sr6p7 选择目标芯片
│   └── sim-wasm/               # (Stage 2+) 浏览器 Wasm 裸 C ABI 封装（零 wasm-bindgen）
└── web/                        # (Stage 2+) 零构建静态网页工作台（Web Worker + GPIO/VCD + 串口终端）
```

Stage 0 只创建 `sim-core`、`sim-loader`、`soc-tc3xx`、`sim-cli` 四个成员，不创建未来组件的空 crate。`sim-loader` 解析文件，不依赖 SoC；`soc-tc3xx` 决定 TC375 装载与上电准备策略，不把板级分支埋进通用 ELF 解析器。

---

## 3. 核心抽象与接口契约（`sim-core`）

本节约束的是仿真边界和可观察行为，不要求 Stage 0 一次实现全部接口。Stage 0 的必需接口以开发任务书为准。

### 3.1 CPU 执行核抽象（`CpuCore`）

- `CpuCore::step` 每次尝试执行一条指令：输入可变总线和当前虚拟时间，返回**本次实际消耗周期**及结果（正常提交、进入等待、断点、架构异常或未实现）。累计耗时不编码在 `Continue` 变体里；异常结果应能区分指令未提交与提交后进入异常。断点和未实现指令应报告原始 PC；未实现指令还应报告编码及长度。
- CPU 内核负责架构语义（寄存器、对齐检查、异常/中断现场与异常返回），`Machine` 负责在边界决定何时递交中断与推进时间。寄存器快照可服务调试和差分；GDB 描述属于目标适配，不是 Stage 0 的 CPU trait 义务。
- MVP 不提供默认的 `run_budget`。后续批跑必须报告累计耗时与停止原因，并在事件截止时间、可观察 I/O、异常和断点边界退出，不能只循环 `step` 后丢掉前序耗时。

### 3.2 Per-Master 总线与 MMIO 抽象（`Bus` / `MmioDevice`）

TC3xx 私有 DSPR/PSPR 与 Stellar 私有 TCM 都需要「**同一局部地址、不同发起者映射到不同后端**」。在总线输入中区分 CPU 与 DMA 标识，不能用“未识别就按 Core 0”作为回退：

```rust
pub struct AccessCtx {
    pub master_id: MasterId, // Cpu(u8) 或 Dma(u8)
    pub kind: AccessKind,    // Fetch 或 Data；读/写由方法区分
    pub now_ns: u64,         // 全局仿真时间，不是某个核的周期数
}

pub trait Bus {
    fn read(&mut self, ctx: &AccessCtx, addr: u32, width: AccessWidth) -> Result<u64, BusError>;
    fn write(&mut self, ctx: &AccessCtx, addr: u32, width: AccessWidth, value: u64) -> Result<(), BusError>;
}
```

- `AccessWidth` 为 1/2/4/8 字节；TC375 小端。一次访问先校验整个范围、权限和后端支持的宽度；错误应保留原地址和原因，跨区访问不得留下部分写入。CPU 指令的对齐规则不由通用总线猜测，设备/总线仍可拒绝自身不支持的事务。
- 原子操作由支持它的后端显式实现（例如共享 RAM 的 TriCore `LDMST`、`SWAP.W`、`CMPSWAP.W`）。不提供“普通读再普通写”的通用默认实现；不支持的 MMIO 原子事务直接报错。`ST.T` 是字节上的位操作；Arm 的 exclusive monitor 后续单独设计。
- `MmioDevice` 的读、写和定时回调都可向可变 `IrqSink`/事件缓冲区投递效果；不直接借用 IRQ 控制器。读 `RXDATA` 造成 FIFO 出队，也能产生待提交的 IRQ 变化。调试器的无副作用读取以后使用单独通道，不等同于 guest MMIO 读。

### 3.3 中断解耦模型（`IrqSink` / `IrqController`）

- **产生**：外设只发布带源标识的脉冲或电平变化，不持有控制器。`Machine` 在指令边界提交事件；直接写 SRC 的 `SETR` 等操作也必须保持与普通外设请求一致的可观察顺序。
- **仲裁与应答**：SoC 控制器按本机编码路由，查询候选不清挂起。CPU 检查本核屏蔽和优先级，接受后再对选中的源执行应答；异常返回由 CPU 处理，不等同于清外设 flag。用事件缓冲和顺序借用分开 CPU、总线与控制器，不引入共享循环引用。

### 3.4 异构多核调度、时钟树与非侵入式观测（`VirtualClock` / `ClockTree` / `Observer`）

- **统一时间与零漂移分频**：使用 `u64` 仿真纳秒；推进只依赖确定的 guest 周期/事件，不依赖宿主墙钟。Stage 2 引入多外设时钟域（TC375 `fCPU`/`fSTM`/`fSPB`/`fASCLIN` 及后期 Stellar 时钟域）时，借鉴 `esp32sim` 的整数分频累计记账（`ClockTree<const N>`）：按全局基准周期除以分频器与已递交计数 `done[i]` 求差，避免浮点与单步截断漂移；固件动态改写 `CCUCON` 分频时先结清旧基准再切换新基准，保持既有计数连续。
- **单核边界**：`Machine` 按「提交到期事件 → 仲裁 IRQ → 执行指令或异常入口 → 结算消耗并推进时间」循环。同刻事件按入队顺序处理；进入等待后若有下一确定事件可跳到其时间，没有时显式返回等待，不自旋。Stage 0 仅验证装载与入口，时间停在 0；CPU 步进从 Stage 1 引入，外设调度按需要实现。
- **非侵入式观察器（`Observer + Wants`，Stage 1/2 引入）**：借鉴 `esp32sim` 的位掩码订阅模型，将差分比对、Trace、GPIO 边沿记录（P00.5 翻转周期与 VCD 导出）、UART 字节捕获解耦为独立 `Observer`。仅当存在观察器订阅逐指令事件（`Wants::INSN`）时才强制单步，其余场景零主循环开销。
- **多核**：固定量子轮转与事件截止线之后再设计，先不让单核解释器依赖未来的跨核时间片策略。

### 3.5 后期基本块缓存与 JIT 边界（Stage 4）

- 不因未来 JIT 冻结 Stage 0~2 的解释器状态布局与 `sim-core::Bus` 安全契约；不提前将 `unsafe` 软件 TLB 裸指针耦合进通用总线。
- Stage 4 引入高速执行时，优先采用 `esp32sim` 验证过的 **32 字节紧凑基本块缓存（直映射 + Victim Slot）** 与 **256 字节页写版本号失效**（在 `ISYNC`、异常/中断变更与外设 `block_break` 处截断基本块），并以独立可选扩展 Trait（如 `FastMemView` / `fetch_ahead`）按需接入。
- JIT 与解释器复用架构语义；CSA、MMIO 与异常等路径先走共享实现，且不绕过事件、权限或调试边界。

---

## 4. 首发目标：AURIX TC3xx（TC375）子系统设计

### 4.1 内存映射与段别名归一化（`soc-tc3xx/src/bus.rs`）

按**精确窗口**做别名归一化，不可对整段 `0xA` 或整个 `0xB` 盲目清位。以下是首批 ELF 相关的模型范围；设备完整地址表以 [Infineon TC37x 器件附录和 TC3xx 手册](https://documentation.infineon.com/aurixtc3xx/docs/qmd1702366622648)以及固定样例的链接脚本为准。

| 区域 | 全局地址与大小 | 别名 / Stage 0 行为 |
| :--- | :--- | :--- |
| PFlash | `0x8000_0000` 起 6 MiB，两 bank 各 3 MiB | `0xA000_0000` 起同一物理内容；Stage 0 不仿真缓存和 Flash 控制器 |
| DFlash0 | `0xAF00_0000` 起 256 KiB | 独立区域；Stage 0 只在固定 ELF 需要时映射 |
| UCB | `0xAF40_0000` 起 24 KiB | 独立只读镜像；按原样装载 BMHD 数据，不虚构全 0 启动头，不执行启动选择 |
| Core 0/1/2 DSPR | `0x7000_0000` / `0x6000_0000` / `0x5000_0000`；240/240/96 KiB | 各核私有 `0xD000_0000` 视图；其他核仅可作为装载目标/测试 master，不执行 |
| Core 0/1/2 PSPR | `0x7010_0000` / `0x6010_0000` / `0x5010_0000`；各 64 KiB | 各核私有 `0xC000_0000` 视图；同一核的本地与全局地址共享后端 |
| DLMU0/1/2 | `0x9000_0000` / `0x9001_0000` / `0x9002_0000`；各 64 KiB | `0xB000_0000` / `0xB001_0000` / `0xB002_0000` 为各自别名；不等同于整个 LMU 地址空间 |
| 外设 SFR | 按 TC375 设备窗口逐一注册 | Stage 0 不映射任何外设；未知访问报错，不能当 RAM 或默默返回 0 |

**装载/启动**：首发只接受固定样例所用的 ELF32 小端 TriCore 可执行文件。解析 `PT_LOAD`，按经真实样例确认的 `p_paddr`（LMA）写入文件字节，保留 `p_vaddr`（VMA）与 `p_memsz` 作运行布局和报告；不将 `p_memsz - p_filesz` 写入 Flash 或预清零 RAM，也不替 SSW 把 `.data` 拷到运行地址。无效或不合约的地址显式报错，不隐式回退到 VMA。`_START` 是入口契约；只有当 `e_entry` 与经 ELF 符号/链接 map 核对的 `_START` 一致（允许 PFlash 别名等价）时，才按 `e_entry` 准备启动，否则须使用经过同样校验的显式覆盖。Stage 0 只取入口首半字并停止；Stage 1 可有限步试跑来定位首个启动依赖，Stage 2a 才验收执行完 Core 0 SSW。详细装载规则见 [Stage 0 开发任务书](stage-0.md)。

**对齐规则**：按 TriCore 指令类别、操作数和目标区域区分。普通数据寄存器字访存可有半字对齐用例，但不能外推到地址寄存器、原子指令、CSA 或外设事务；ISA 对齐错误按手册映射到 `ALN`，不能把设备访问错误全部当成 `ALN`。

### 4.2 TriCore 1.6.2 解码器（`arch/tricore-isa`）

- **指令长度判定**：由首半字最低位 `insn & 0x1` 决定（`0` = 16-bit，`1` = 32-bit）。
- **两级分发策略与反汇编核对**：
  - 第一级按 `op1 = insn & 0xFF` 分发主格式（覆盖约 30 种格式）；32-bit 指令第二级按高位 `op2` 分发具体操作码；
  - 产出定长 `Copy` 指令结构 `Insn`，可用声明式表或 `build.rs` 生成位域解析；以厂商 ISA 手册为规范依据，用 QEMU 验证行为，不直接移植参考实现；
  - 借鉴 `esp32sim` 的 `disasm` 回归方法：Stage 1 配套轻量化反汇编格式化器，对真实固件代码段做解码比对，在进入执行前先清零位域提取错误。
- **按需补齐机制**：只取首半字决定长度，32 位指令再取第二半字；未实现指令记录 PC、编码、长度和可用的 ELF 符号，按固定固件实际执行路径补齐。

### 4.3 TriCore 执行核与 CSA（`arch/tricore-cpu`）

- **寄存器文件**：通用数据寄存器 `D0..D15`、地址寄存器 `A0..A15`（含 `A10` SP、`A11` RA）、`PC`、`PSW`（含 `C/V/SV/AV/SAV` 标志与调用深度计数 `CDC`）、以及 CSFR 空间（`PCXI`、`FCX`、`LCX`、`ICR`、`BIV`、`BTV`、`ISP`、`SYSCON`、`PCON0`、`DCON0` 等，通过 `MFCR`/`MTCR` 访问）。
- **CSA 硬件上下文链表（Stage 1 实现本节的帧、链表和错误边界；完整异常向量后续实现）**：
  - 链节地址解码公式：`EA = ((link >> 16) & 0xF) << 28 | (link & 0xFFFF) << 6`（64 字节对齐）；
  - **Upper 帧（16 字，按内存顺序）**：`PCXI, PSW, A10, A11, D8..D11, A12..A15, D12..D15`。普通 `CALL`/`CALLA`/`CALLI` 分配，`RET` 恢复；硬件 IRQ 和通常的 Trap 入口自动保存 Upper，`RFE` 走异常恢复路径。`FCALL*`/`FRET` 则经 `A10` 栈保存/恢复 `A11`，不分配 CSA。
  - **Lower 帧（16 字，按内存顺序）**：`PCXI, A11, A2, A3, D0..D3, A4..A7, D4..D7`。`SVLCX`/`RSLCX` 操作 Lower；使用 `BISR` 的 ISR 按指令语义保存 Lower。TC1.6.2 的 `PCXI.UL` 在 **bit 20**（`PIE` 为 bit 21，`PCPN` 为 `[29:22]`）；恢复时校验上下文类型。
  - **耗尽不是下溢**：保存前 `FCX` 链指针为空时触发 `FCU`，不能正常保存；本次消费 `LCX` 所指 CSA 时，完成原保存操作后再报告/进入 `FCD`。Stage 1 可在对应架构状态处结构化停机，但不能抹掉已写入的帧或已更新的链指针。测试同时覆盖 16 字内容、自由链/已用链、正常回收和错误边界。

参考：[TriCore 架构手册](https://documentation.infineon.com/aurixtc3xx/docs/qmd1702366622648)、[Infineon FCD/FCU 说明](https://community.infineon.com/t5/Knowledge-Base-Articles/What-happens-when-there-is-not-enough-free-context-AURIX-MCU/ta-p/341078)。

### 4.4 MVP 关键外设规格（`soc-tc3xx/src/periph/`）

按锁定的单核 ELF 将实际 SSW 和样例访问形成寄存器清单；下列为起点，不是闭集。PMS 初始化/状态、看门狗禁用、时钟轮询等如在固定构建上可达，就实现其最小可观测行为；不靠全局默认零值隐藏访问。Stage 2 挂载外设时采用声明式单表注册（借鉴 `esp32sim` 的 `device_set!` 思路），由同一张 SoC 外设表统一生成 MMIO 地址分发、中断源映射、时钟 tick 与定时 deadline，避免多处表定义失步。

1. **SCU（System Control Unit）**：
   - **Watchdog / ENDINIT**：对样例访问的 CPU/Safety Watchdog 和 ENDINIT 寄存器实现解锁、更新、重锁及读回；允许省略不影响目标路径的密码校验和复位计时，但记录简化项，不把全部保护寄存器视为任意可写。
   - **PLL 与时钟**：对固定样例所写的 PLL、CCUCON 源/分频及更新序列提供一致的锁定和读回状态；可用确定性的立即完成近似，不用无条件固定 `LOCK`/`LCK` 遮盖失配。STM/ASCLIN 与固件读到的时钟树要一致。
   - **复位状态**：为 post‑Boot ROM 入口建立经过手册/样例核对的状态，不伪造 SSW 已初始化的 `FCX`、栈或 RAM 数据。
2. **STM0（System Timer）**：
   - 64 位递增计数器按 STM 时钟惰性计算；`TIM0..TIM5` 读时锁存高部至 `CAP`，而非直接读当前高位。2a 优先验证轮询延时和跨低 32 位回绕；`CMP0/CMP1` 比较事件在有相应用例时接入，不作为 Blinky 前置。
3. **PORT（P00 / P02 / P14 等常用端口）**：
   - 支持 `IOCR*`、`OUT`、`IN`；`OMR` 同一位的置位和清零位都写 1 表示**翻转**，同一事务内原子更新。对 P00.5 记录引脚电平和虚拟时间，板级 LED 映射为低有效。
4. **IR（Interrupt Router，前置至里程碑 2b）**：
   - 实现样例用到的 `SRC_*`，区分外设请求、`SRR` 挂起、`SETR`/`CLRR` 软件操作和 CPU 应答；按 TC375 的 TOS 编码路由，不能把 `TOS` 当 Core ID。CPU 目标的 `SRPN=0` 不递交，CPU 只接受开启且优先级高于 `ICR.CCPN` 的请求。
   - 入口保存 Upper 和先前的 `ICR.IE/CCPN`，按 CPU 规则更新中断状态/中断栈；向量按 `BIV.VSS` 计算：`(BIV & !1) | (SRPN << shift)`，32 字节间距 `shift=5`，8 字节 `shift=3`。2b 至少支持固定 ELF 的模式，未支持模式显式报错。`RFE` 恢复并返回，不能用简单跳转替代。
5. **ASCLIN0（串口，里程碑 2b）**：
   - `CLC.DISR/DISS` 与 `CSR.CLKSEL/CON` 要有一致的开/关读回（iLLD 会先关再开）；实现实际触达的 `FRAMECON`/`BITCON`/`BRG`、FIFO 控制和 `FLAGS`/`FLAGSENABLE`/`FLAGSCLEAR` 等行为。
   - `TXDATA` 入 FIFO，由仿真时间上的发送推进驱动字节输出与 FIFO 请求；按阈值/使能变化上报 `SRC_ASCLIN0TX`，不可每次寄存器写直接输出或硬编码字符串。用可捕获输出后端做测试，终端后端只作展示；需要 RX 时用独立固件验证。

---

## 5. 面向 ST Stellar（SR6x）的扩展性校验

后期接入 ST Stellar（以 SR6P7 / SR6G7 为例）时，各模块的复用与新增边界如下：

| 模块 | 复用情况 | Stellar 接入时的具体工作 |
| :--- | :--- | :--- |
| `sim-core`、`sim-loader`、`sim-debug`、`periph-common` | **优先复用，待具体型号验证** | 复用地址视图、镜像解析和调试基础设施；装载策略、寄存器描述与异常边界按目标适配 |
| `periph/ip-mcan`、`periph/ip-gtm` | **候选 IP 复用** | 先核对具体 IP 版本与变体，再划分核心、消息 RAM 及 SoC 胶水 |
| `crates/arch/arm-cpu` | **新增** | 实现 Arm Cortex-R52（ARMv8-R AArch32、EL2/EL1/EL0 银行寄存器、MPU、Generic Timer）及 Cortex-M4（Thumb-2） |
| `crates/soc/soc-stellar` | **新增** | 实现具体型号的内存图（NVM、私有 TCM、System RAM）及其启动、中断、时钟与串口；控制器型号和寄存器需查该 SKU 手册 |

> `AccessCtx` 将来可补充权限属性，但不能代替 [Cortex-R52 的 EL1/EL2 MPU](https://developer.arm.com/documentation/100026/latest/)。架构保护、权限合成和异常归 CPU 后端；SoC 总线负责物理地址视图及设备侧访问规则。首发只用两个测试 master 证明地址抽象有效，不预先固化虚拟化字段和 IRQ 接口。

---

## 6. 验证策略与分阶段开发路线图

### 6.1 差分测试前置（质量核心）

Stage 1 第一批指令完成后，在 `sim-debug` 搭建 `DiffRunner`：
- **固定环境**：Stage 1 正式锁定 `lanwailan/qemu-aurix-tc3xx` fork 的 commit `38cfb9d56ebd0c3fde8eff6cb52666263c1adcd8`（base QEMU `9e888198363d89048baf3776b7784f2680703609`，由干净 `git archive` 离线 `--release` 编译，`qemu-system-tricore` SHA-256 为 `40ac422bbe81747ce33879710467821d4cfc64918c39143661edf54cc45979e2`，参数 `-M tc37x -display none -S -gdb stdio -kernel <elf>`；该 fork 不提供上游 `tricore_testboard`，默认 `tc37x` 即 `KIT_AURIX_TC375_LK` / `tc3x` 核）。
- **初态差异锁定**：该 QEMU fork 复位时将 `FCX` 置为非架构复位值 `0x000D0280`（架构复位为 `0x00000000`）；`DiffRunner` 在第 1 步前通过 GDB RSP 将其归一化为 `0x00000000` 并在 `init_notes` 中显式记录，其余寄存器（`PC`/`D0..D15`/`A0..A15`/`PSW`/`PCXI`/`LCX`/`ICR`）须完全一致。
- **判定契约**：默认要求跑满 `--max-steps` 且至少比对 1 步才可返回 `PASS`；允许在 `DEBUG`/`WAIT` 哨兵处提前结束时，必须通过 `--expect-stop`、`--expect-steps`、`--expect-pc` 同时显式校验停因、步数与 PC，否则一律返回 `FAIL` 与非零退出码。
- **覆盖和证据**：比对 `PC`、`D0..D15`、`A0..A15`、`PSW`、`PCXI/FCX/LCX/ICR` 及被修改的 RAM（含 CSA）；夹具源码、链接脚本、构建命令与 SHA-256 统一记录于 `fixtures/tc375/manifest.toml`。不允许把整个指令类别静默跳过。
- **参考边界**：QEMU 是 ISA 差分参考，不是 TC375 整机真值。启动、IRQ、外设和架构边界另用手册、定向测试或 TC375 Lite Kit/TSIM 观测验收。

### 6.2 分阶段里程碑

| 阶段 | 预计周期 | 核心交付 | 验收标准 |
| :--- | :--- | :--- | :--- |
| **Stage 0：镜像装载与入口闭环** | 0.5 ~ 1 周（有 ADS 产物时） | 四个 Workspace 成员、TC375 存储映射、ELF 装载器、`inspect`/`prepare` CLI、夹具记录 | 无 ADS 也能跑合成用例；两份固定单核官方 ELF 均成功检查并经 Core 0 总线取到 `_START` 首半字，不执行固件。无真实夹具不能宣告完成 |
| **Stage 1：最小指令集闭环 + 差分测试** | Stage 0 后复估 | TriCore 解码/解释器、虚拟步进、常用算术/逻辑/跳转/访存/CSFR、上下文帧/链表、`DiffRunner` | 锁定 ISA 用例集无未解释差异；CSA 边界有定向测试；能报告真实 ELF 的首个缺失指令或启动依赖 |
| **Stage 2a：官方 Blinky 单核构建** | Stage 1 后复估 | 跑实际 SSW/C 初始化，补齐实测启动依赖及 STM/PORT | 到达 `core0_main`，验证真实初始化及同步路径，P00.5 至少记录三次连续交替翻转，稳态间隔约 500 ms 仿真时间 |
| **Stage 2b：官方 UART VCOM 单核构建** | Stage 2a 后复估 | 最小 IR、CPU IRQ/`BISR`/`RFE`、ASCLIN0 TX 与宿主输出 | 精确输出 12 字节 `Hello World!`，并观察 ASCLIN0 TX ISR 进入和返回；不以该样例验收 RX |
| **Stage 3：完整异常与 GDB 调试** | 后续复估 | Trap 向量表、抢占、GDB RSP | 可设置断点、单步、查看寄存器和内存；按覆盖清单回归 |
| **Stage 4：性能、多核与 Stellar 扩展** | 持续迭代 | 按器件增量实现多核、Block Cache/JIT、共享 IP 与 Stellar | 先分别验收 TC375 多核与选定 SR6x 的最小固件启动，再评估 OS/性能目标 |

---

## 7. 浏览器端仿真架构（Wasm + Web Worker，Stage 2+）

在 Stage 1/2a 跑通单核 `Machine` 主循环后，引入零构建的网页端仿真能力，支持开发者直接在浏览器中拖放上传 ELF 查看 LED/GPIO 波形与串口输出，不依赖本地安装任何工具链。

### 7.1 总体传输与运行模型

- **纯静态前端 + Web Worker**：网页端采用无打包器的纯静态 HTML/JS（可直接部署至静态站点），仿真引擎编译为单个 `wasm32-unknown-unknown` 模块运行在独立 Web Worker 中，不阻塞 UI 渲染。
- **裸 C ABI + 统一消息队列（零 `wasm-bindgen`）**：`apps/sim-wasm` 仅暴露极薄 C ABI（`sim_alloc`/`sim_free`、`sim_new(soc)`、`sim_load_elf`、`sim_prepare`、`sim_run(cycles)`、`sim_out_take`、`sim_in_uart`、`sim_gpio_trace_*`）。仿真侧所有串口文本、GPIO 边沿和状态帧统一写入 outbox 队列，由 Worker 每次执行切片后批量 `postMessage` 到页面；该 JSON/二进制消息协议与原生模式共享。
- **墙钟调速与防雪崩切片**：Worker 按目标芯片主频计算时间片周期数，每次运行切片后让出事件循环（约 25 ms），若浏览器标签页切后台导致落后超过阈值（如 0.5 s）则自动 resync，避免补跑卡死。

### 7.2 借鉴与复用边界（`mikroverk/esp32sim`，MIT 许可）

| 组件 | 策略 | 说明 |
| :--- | :--- | :--- |
| `pacing.mjs` + `worker.js` 调速切片循环 | **直接复用并裁剪** | 保留墙钟调速、resync、MIPS 统计与 ELF 字节传输；移除 BLE/WiFi/显示/WASM-JIT 钩子 |
| `gpiotrace.js`（Canvas 波形 + VCD 导出） | **直接复用** | 接入 `Observer` 上报的 `[ns, pin, level]` 流，直接支撑 TC375 `P00.5` 翻转周期与后续 PWM/SPI 时序分析 |
| `terminal.js`（`xterm.js` 串口终端） | **直接复用** | 对接 ASCLIN0 与后期 Stellar 串口输出/输入 |
| `wasm-build.sh` + `wasm-test.mjs` | **复用思路** | 接入 Node 侧无头冒烟测试，纳入 CI 防止 Wasm 端回归 |
| `apps/sim-wasm` 胶水层与车规面板 UI | **按车规场景重写** | 聚焦 LED/按键、CPU 寄存器/PC/CSA、GPIO/VCD 波形、UART 终端与后期 CAN 报文监控 |
| LCD/音频/摄像头/BLE/WiFi 面板与 `wasm-jit` | **明确不引入** | 消费电子外设与浏览器动态 Wasm-JIT 复杂度过高，不纳入车规 MVP |

> **开源合规**：直接复用 `mikroverk/esp32sim`（MIT）的任何前端脚本或代码片段时，须在对应文件头及仓库根目录 `THIRD_PARTY_NOTICES.md` 中保留原始 MIT 版权与许可声明。
