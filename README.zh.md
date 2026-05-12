# SylQ-SV — SystemVerilog 符号执行引擎

> **原始论文**：ASPLOS 2025 *"SylQ-SV: Scaling Symbolic Execution of Hardware Designs with Query Caching"*，作者 Kaki Ryan & Cynthia Sturton（北卡罗来纳大学教堂山分校）。  
> 本仓库在原版引擎基础上新增安全导向特性：信息流追踪（IFT）、时序 SVA 支持、k-归纳形式化证明、结构化 JSON 输出、污点图可视化，以及 JasperGold TCL → SVA 转换工具。

---

## 目录

- [SylQ-SV 做什么](#sylq-sv-做什么)
- [仓库结构](#仓库结构)
- [引擎架构](#引擎架构)
- [安装](#安装)
- [快速开始](#快速开始)
- [CLI 参数说明](#cli-参数说明)
- [测试设计文件](#测试设计文件)
- [测试套件](#测试套件)
- [基准测试结果](#基准测试结果)
- [工具](#工具)
- [引用](#引用)

---

## SylQ-SV 做什么

SylQ-SV 对 SystemVerilog（及 Verilog）RTL 设计进行**有界符号执行**，用于检查硬件安全属性。流程：

1. 用 **pyslang**（Slang SV 编译器的 Python 绑定）解析 RTL。
2. 为每个 `always` 块构建**控制流图（CFG）**并探索所有可行路径。
3. 用 **Z3 位向量约束**编码寄存器状态，通过 **ITE（if-then-else）编码**跨时钟周期传播。
4. 对照符号路径条件检查嵌入的 `assert` / `assert property` 语句。
5. 输出反例、结构化 JSON 结果及（可选的）污点图。

### 核心特性

| 特性 | CLI 参数 | 说明 |
|------|---------|------|
| 多周期 BMC | 位置参数 `<N>` | 展开 N 个时钟周期 |
| SVA 并发断言（`\|->`） | 自动检测 | 时序蕴含算子 |
| 信息流追踪（IFT） | `--taint-source` / `--taint-sink` | 检测秘密信息泄漏 |
| k-归纳形式化证明 | `--k-induction` | 通过 SymbiYosys + smtbmc |
| 多 SMT 求解器后端 | `--solver z3\|yices2\|portfolio` | Z3、Yices2 或并行竞速 |
| 结构化 JSON 输出 | `--output-json FILE` | 适用于 CI 流水线 |
| 污点图可视化 | `--taint-graph BASE` | DOT + JSON 格式 |
| 查询缓存（UBTree） | 自动 | SAT/UNSAT 单调性缓存 |
| 查询切片与归一化 | 自动 | 影响锥 + 规范键 |
| 并行 `always` 块探索 | 自动 | T-12 并行调度 |
| LazyPaths 内存安全迭代 | 自动 | 避免指数路径数 OOM |
| JasperGold TCL → SVA 转换 | `tools/tcl_to_sva.py` | 批量属性迁移 |

---

## 仓库结构

```
SylQ-SV/
├── main.py                        # CLI 入口
├── engine/                        # 符号执行引擎核心
│   ├── execution_engine.py        # 顶层调度器（1830 行）
│   ├── cfg.py                     # CFG 构建 + LazyPaths
│   ├── dfs_iterator.py            # 栈式 DFS 跨模块迭代器
│   ├── basic_block_visitor.py     # PySlang AST → 基本块
│   ├── combinational.py           # 组合逻辑元数据
│   ├── execution_manager.py       # 跨模块共享状态
│   ├── symbolic_state.py          # Z3 符号变量存储
│   ├── feasibility_independence.py# 可行性检查工具
│   ├── parallel_exploration.py    # always 块并行探索
│   ├── ubtree_cache.py            # UBTree SAT/UNSAT 结果缓存
│   ├── query_slicing.py           # 影响锥查询切片
│   ├── query_normalization.py     # 规范缓存键归一化
│   ├── solver_backend.py          # Z3 / Yices2 / Portfolio 后端
│   └── kinduction.py              # k-归纳（通过 SymbiYosys）
├── helpers/
│   ├── rvalue_to_z3.py            # PySlang 语义 AST → Z3 表达式
│   ├── slang_helpers.py           # 模块初始化、分支缓存
│   ├── taint_graph.py             # 污点图 DOT + JSON 构建
│   ├── visitor_helpers.py         # AST 遍历工具
│   └── utils.py                   # 位向量符号工具
├── tools/
│   └── tcl_to_sva.py              # JasperGold TCL → SystemVerilog SVA
├── testing/                       # pytest 单元测试（438 个）
│   ├── test_t01_multicycle_advance.py
│   ├── test_t02_skipped_assertions.py
│   ├── test_t03_symbol_uniqueness.py
│   ├── test_t04_signal_widths.py
│   ├── test_t05_ift_taint.py
│   ├── test_t06_coi_filter.py
│   ├── test_t07_normalization_fast_path.py
│   ├── test_t08_solver_backend.py
│   ├── test_t09_boolean_concurrent.py
│   ├── test_t10_ubtree_cache.py
│   ├── test_t11_temporal_sva.py
│   ├── test_t12_parallel_exploration.py
│   ├── test_t13_hierarchical_modules.py
│   ├── test_t14_output_json.py
│   ├── test_t15_cfg_lazy_paths.py
│   ├── test_t16_kinduction.py
│   └── test_tcl_to_sva.py
├── designs/
│   ├── test-designs/              # 独立 SV/V 测试设计（见下文）
│   └── benchmarks/                # Git 子模块：HWSec-UNC/verification-benchmarks
│       ├── hackatdac18/           # Hack@DAC 2018 SoC（PULPissimo / RISC-V）
│       ├── hackatdac19/
│       ├── hackatdac21/
│       └── or1200/                # OpenRISC 1200 CPU（含注入漏洞版本）
├── scripts/                       # 缓存实验辅助脚本
├── setup.sh                       # 环境配置脚本
└── requirements.txt               # Python 依赖
```

---

## 引擎架构

```
main.py（CLI）
    │
    ▼
ExecutionEngine（顶层调度器）
    ├── pyslang 解析器  →  AST
    ├── CFG 构建器     →  按 always 块构建 CFG（路径数超限时用 LazyPaths）
    ├── ITE 状态编码   →  多周期寄存器状态传播
    ├── DFSCrossModuleIterator（栈式跨模块路径组合）
    │       ├── UBTree 缓存    →  跳过冗余 SAT 调用
    │       ├── 查询切片器     →  影响锥约束化简
    │       └── 归一化器       →  规范缓存键
    ├── 断言检查器     →  Z3 / Yices2 / Portfolio
    ├── IFT 引擎       →  污点变量注入 + sink 检测
    ├── k-归纳         →  sby + yosys-smtbmc（BMC 后）
    └── 输出           →  控制台 / JSON / DOT 污点图
```

### 核心组件详解

**`engine/execution_engine.py`**（1830 行）— 主调度器。驱动逐周期符号执行，调用 CFG 构建器和基本块访问器，通过 ITE 编码在周期间推进寄存器状态，调用 DFS 迭代器进行跨模块路径组合，并分派断言检查和 IFT sink 检测。

**`engine/cfg.py`** — 将 pyslang `always` 块 AST 转换为 networkx 有向图。节点为基本块，边表示控制流。`LazyPaths` 将 `nx.all_simple_paths` 封装为可重入懒生成器，避免物化指数数量的路径。

**`engine/dfs_iterator.py`** — 对各模块合并路径结果进行笛卡尔积的栈式 DFS。支持早期剪枝（UNSAT 部分合并直接丢弃）、叶级缓存（最深层模块路径跨兄弟分支复用）和有界内存（`O(深度)` 栈帧 vs `O(乘积大小)` 物化列表）。

**`engine/ubtree_cache.py`** — 基于单调性的 SAT 结果缓存：若约束集 S 为 UNSAT，则其任何超集也 UNSAT；若 S 为 SAT，则其任何子集也 SAT。结果以归一化的 Z3 表达式字符串为键。

**`engine/query_slicing.py`** — 加权快速并查集结构（论文 §4.2.2）。在每个分支点，只包含与分支条件共享符号变量的约束，减少求解器查询规模。

**`engine/query_normalization.py`** — 三阶段归一化（论文 §4.2.3）：拼接范式 → 算术范式 → 字典序排序 → 变量重命名。产生规范缓存键，允许不同探索顺序之间的缓存命中。

**`engine/solver_backend.py`** — 可插拔 SMT 后端：Z3（纯 Python）、Yices2（子进程 SMT-LIB2）或 Portfolio（两者并行线程竞速，以最快答案为准）。通过 `--solver` 参数或 `SYLQ_SOLVER` 环境变量控制。

**`engine/kinduction.py`** — 当 SylQ-SV BMC 未发现违反后，写入 `.sby` 配置并调用 SymbiYosys（`sby`）通过 `yosys-smtbmc` 完成 k-归纳证明。仅支持即时断言（不支持 SVA 并发断言，因为 Yosys 支持的 SV 子集较小）。

**`helpers/rvalue_to_z3.py`** — 将 pyslang 语义表达式节点转换为 Z3 位向量表达式。处理整数算术、位选取、拼接、逻辑/关系运算符及 SVA `|->` 时序模式。

**`helpers/taint_graph.py`** — 在污点检测后从 all_stores 构建有向信号依赖图。生成 Graphviz DOT 和 JSON。节点按污点状态着色（红色=源，橙色=汇，黄色=被污染的中间信号）。

---

## 安装

### 环境要求

- Linux（在 Ubuntu 20.04 / 22.04 上测试）
- Python 3.10+
- 建议 8 GB+ 内存

### 安装步骤

```bash
git clone --recurse-submodules https://github.com/<your-org>/SylQ-SV.git
cd SylQ-SV

# 创建并激活虚拟环境
python3 -m venv venv312
source venv312/bin/activate

# 安装 Python 依赖
pip install -r requirements.txt

# 安装 pyslang（仓库内含 Python 3.12 / manylinux 预编译包）
pip install pyslang-7.0-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl

# 可选：安装 OSS CAD Suite（用于 Yices2 + sby k-归纳）
# https://github.com/YosysHQ/oss-cad-suite-build/releases
# 默认安装路径：/opt/oss-cad-suite
```

### 验证安装

```bash
source venv312/bin/activate
python3 -m pytest testing/ --tb=short -q
# 预期：438 passed
```

---

## 快速开始

### 1. 断言违反检测

```bash
source venv312/bin/activate
# 1 周期：CWE-1279（未准备好时启动加密）
python3 -m main 1 --sv designs/test-designs/cwe1279_crypto_before_ready.sv
# → Result: ASSERTION VIOLATION FOUND

# 2 周期：多周期状态机属性
python3 -m main 2 --sv designs/test-designs/multi_cycle_state.sv
# → Result: ASSERTION VIOLATION FOUND（仅在第 2 周期可达）
```

### 2. 信息流追踪

```bash
# 密钥直接泄漏到输出
python3 -m main 1 --sv designs/test-designs/ift_key_leak.sv \
    --taint-source "ift_key_leak.secret_key" \
    --taint-sink   "ift_key_leak.data_out"
# → IFT TAINT FLOW DETECTED

# 无泄漏（掩码输出）
python3 -m main 1 --sv designs/test-designs/ift_no_leak.sv \
    --taint-source "ift_no_leak.secret_key" \
    --taint-sink   "ift_no_leak.data_out"
# → no taint flow detected
```

### 3. k-归纳形式化证明

```bash
python3 -m main 1 --sv designs/test-designs/smoke_assert.sv \
    --k-induction --k-steps 20
# → PROVED: holds for all reachable states and all time
```

### 4. 多求解器后端

```bash
python3 -m main 1 --sv designs/test-designs/cwe1279_crypto_before_ready.sv --solver z3
python3 -m main 1 --sv designs/test-designs/cwe1279_crypto_before_ready.sv --solver yices2
python3 -m main 1 --sv designs/test-designs/cwe1279_crypto_before_ready.sv --solver portfolio
```

### 5. 结构化 JSON 输出

```bash
python3 -m main 1 --sv designs/test-designs/cwe1279_crypto_before_ready.sv \
    --output-json /tmp/result.json
cat /tmp/result.json
# 字段：status, assertion, counterexample, path_depth_cycles, path_condition, solver_time_s
```

### 6. TCL → SVA 转换（JasperGold 迁移）

```bash
python3 tools/tcl_to_sva.py designs/benchmarks/hackatdac18/properties.tcl \
    --clk clk --rst rst --module hackatdac_props --bind-top mr_soc --summary \
    -o designs/benchmarks/hackatdac18/hackatdac_props.sv
# 将 Hack@DAC 2018 的 20 条 TCL 属性转换为 SystemVerilog SVA
```

---

## CLI 参数说明

```
python3 -m main <周期数> [选项] <文件.sv>

位置参数：
  <周期数>               BMC 展开的时钟周期数

核心选项：
  --sv                   启用 SystemVerilog 解析器（pyslang）
  --top MODULE           顶层模块名（有歧义时使用）
  --log-level LEVEL      DEBUG / INFO / WARNING / ERROR（默认：INFO）

IFT 选项：
  --taint-source MODULE.SIGNAL[:LABEL]   标记污点源信号（可重复）
  --taint-sink   MODULE.SIGNAL           标记污点汇信号（可重复）
  --taint-graph  OUTPUT_BASE             将污点图写入 .dot 和 .json

求解器选项：
  --solver BACKEND       z3 | yices2 | portfolio（默认：z3）

输出选项：
  --output-json FILE     将结构化 JSON 结果写入文件

k-归纳：
  --k-induction          BMC 无违反后运行 sby 证明
  --k-steps N            k-归纳的 BMC 深度（默认：20）

探索限制：
  --explore_time SECS    路径探索的挂钟超时（秒）
  --max-cross-module-paths N   DFS 达到 N 条全局路径组合后停止
```

---

## 测试设计文件

所有独立设计文件位于 `designs/test-designs/`：

| 文件 | 用途 | 预期结果 |
|------|------|----------|
| `smoke_assert.sv` | 基础断言检查（冒烟测试）| No violations |
| `multi_cycle_state.sv` | 2 周期 ITE 状态传播 | VIOLATION（仅第 2 周期）|
| `cwe1279_crypto_before_ready.sv` | CWE-1279：未准备好时启动加密 | VIOLATION |
| `cwe1280_access_check_after_access.sv` | CWE-1280：访问后才检查 | VIOLATION |
| `concurrent_assert_skipped.sv` | T-02：跳过 SVA 可见性 | 1 验证，1 SKIPPED |
| `ift_key_leak.sv` | IFT：密钥直接泄漏 | TAINT DETECTED |
| `ift_no_leak.sv` | IFT：掩码输出（无流）| no taint |
| `ift_cross_module.sv` | IFT：3 模块跨模块流 | TAINT DETECTED |
| `temporal_assert_t11.sv` | SVA `\|->` 时序（违反）| VIOLATION |
| `temporal_assert_holds_t11.sv` | SVA `\|->` 时序（FPV）| VIOLATION（初始态未约束）|
| `t09_p4_gpio_lock.sv` | Hack@DAC p4：GPIO 锁绕过 | VIOLATION |
| `t09_p9_debug_auth.sv` | Hack@DAC p9：调试认证（31/32 位）| VIOLATION |
| `t09_p10_debug_temporal.sv` | Hack@DAC p10：时序调试检查 | VIOLATION |
| `t09_p15_rtc_seconds.sv` | Hack@DAC p15：RTC 秒溢出 | VIOLATION |
| `t09_p28_jtag_tautology.sv` | Hack@DAC p28：JTAG 恒真式 | No violations |
| `t12_parallel_bench.sv` | T-12：always 块并行探索 | VIOLATION |
| `t12_bench_heavy.sv` | T-12 重型：1296 路径，内存安全 | No violations（约 337s）|
| `t16_counter_violated.sv` | k-归纳：BMC 发现违反 | VIOLATION |
| `smoke_assert.sv`（k-ind）| k-归纳：sby 证明 | PROVED |
| `or1200_1_alu_comp3_unsigned_bug.sv` | or1200 Bug-21：ALU 比较错误 | VIOLATION |
| `or1200_2_spr_privilege_bypass.sv` | or1200：SPR 特权绕过 | VIOLATION |
| `or1200_3_alu_comp2_correct.sv` | or1200：COMP2 正确性 | No violations |
| `or1200_4_ift_attack_enable.sv` | or1200 IFT：attack_enable 污点 | TAINT DETECTED |
| `or1200_5_epcr_delay_slot_bug23.sv` | or1200 Bug-23：EPCR 寄存器损坏 | VIOLATION |

---

## 测试套件

```bash
source venv312/bin/activate
python3 -m pytest testing/ --tb=short -q   # 438 个测试，约 48s
```

| 测试文件 | 覆盖内容 | 测试数 |
|---------|---------|-------|
| `test_t01_multicycle_advance.py` | ITE 周期状态编码 | 15 |
| `test_t02_skipped_assertions.py` | 并发断言跳过可见性 | 18 |
| `test_t03_symbol_uniqueness.py` | 反例信号命名唯一性 | 14 |
| `test_t04_signal_widths.py` | pyslang `bitWidth` 信号扫描 | 20 |
| `test_t05_ift_taint.py` | IFT 污点注入与传播 | 28 |
| `test_t06_coi_filter.py` | 影响锥查询切片 | 23 |
| `test_t07_normalization_fast_path.py` | 缓存键归一化 | 18 |
| `test_t08_solver_backend.py` | Z3 / Yices2 / Portfolio 后端 | 24 |
| `test_t09_boolean_concurrent.py` | 布尔与并发 SVA | 16 |
| `test_t10_ubtree_cache.py` | UBTree SAT/UNSAT 单调性缓存 | 25 |
| `test_t11_temporal_sva.py` | SVA `\|->` 时序有界展开 | 36 |
| `test_t12_parallel_exploration.py` | 并行 always 块调度 | 22 |
| `test_t13_hierarchical_modules.py` | 跨模块层次遍历 | 20 |
| `test_t14_output_json.py` | 结构化 JSON 结果输出 | 22 |
| `test_t15_cfg_lazy_paths.py` | LazyPaths 内存安全 CFG 迭代 | 21 |
| `test_t16_kinduction.py` | k-归纳（通过 SymbiYosys）| 19 |
| `test_tcl_to_sva.py` | JasperGold TCL → SVA 转换 | 52 |

---

## 基准测试结果

测试环境：Python 3.12 + Z3 4.13 + Yices2 2.6 + sby（OSS CAD Suite），2026-05-12。

### 单元测试

```
438 passed in 47.56s
```

### or1200 OpenRISC CPU（真实工业级设计，含注入漏洞）

| 测试 | 漏洞 | 结果 | 耗时 |
|------|------|------|------|
| ALU COMP3 无符号比较 | Bug-21：`a_lt_b` 公式不完整 | VIOLATION | 0.059s |
| SPR 特权绕过 | `sp_attack_enable[0]` 绕过 SR_SM | VIOLATION | 0.056s |
| ALU COMP2 正确性 | 默认路径正确（无伪阳性）| No violations | 0.125s |
| IFT：`attack_enable → spr_allowed` | 攻击能力污染访问门控 | TAINT DETECTED | 0.057s |
| EPCR 延迟槽损坏 | Bug-23：`wb_pc` 在异常时被覆盖 | VIOLATION | 0.145s |

### Hack@DAC 2018 属性

| 属性 | 漏洞 | 结果 |
|------|------|------|
| p4 GPIO 锁 | CWE-1207 | VIOLATION |
| p9 调试认证 | CWE-1221：仅检查 31/32 位 | VIOLATION |
| p10 调试时序 | CWE-1298：`passchk\|->bitindex` | VIOLATION |
| p15 RTC 秒 | CWE-1247 | VIOLATION |
| p28 JTAG 恒真式 | CWE-1262 | No violations（恒真式）|

### 求解器后端对比（cwe1279_crypto_before_ready.sv）

| 后端 | 结果 | 耗时 |
|------|------|------|
| Z3 | VIOLATION | 0.062s |
| Yices2 | VIOLATION | 0.057s |
| Portfolio（Z3‖Yices2）| VIOLATION | 0.060s |

### k-归纳

| 设计 | 结果 |
|------|------|
| `smoke_assert.sv`（6 条路径，BMC 无违反）| **PROVED**（k=20）|
| `t16_counter_violated.sv` | VIOLATION（BMC，不触发 k-归纳）|

### 重型路径探索（内存安全验证）

| 设计 | 路径数 | 耗时 | 结果 |
|------|-------|------|------|
| `t12_bench_heavy.sv`（4 个 always_ff × 6 路径 = 6⁴=1296）| 1296 | 336.7s | No violations，无 OOM |

### TCL → SVA 转换

```
Hack@DAC 2018 properties.tcl → 转换 20 条属性
  14 条布尔断言 + 5 条时序（|->）+ 1 条 cover
  输出为带 bind 语句的 SystemVerilog SVA 模块
```

---

## 工具

### `tools/tcl_to_sva.py` — JasperGold TCL → SystemVerilog SVA

将 JasperGold 格式的 TCL 属性文件（`assert -name NAME {EXPR}` / `cover -name NAME {EXPR}`）转换为带 SVA `assert property` / `cover property` 语句的独立 SystemVerilog 模块。

```bash
python3 tools/tcl_to_sva.py <input.tcl> \
    --clk CLK --rst RST \
    --module MODULE_NAME \
    [--bind-top TOP_MODULE] \
    [--no-covers] \
    [--summary] \
    -o output.sv
```

特性：
- 多行花括号表达式解析
- `|->` 时序算子检测 → SVA `assert property (@(posedge clk) ...)`
- 布尔断言 → `assert property (@(posedge clk) EXPR)`
- 可选生成 `bind TOP_MODULE MODULE_NAME inst(...)` 语句
- `--summary` 将解析统计打印到 stderr

---

## 引用

```bibtex
@inproceedings{Ryan2025Sylq,
  author    = {Ryan, Kaki and Sturton, Cynthia},
  title     = {{SylQ-SV}: Scaling Symbolic Execution of Hardware Designs with Query Caching},
  year      = {2025},
  publisher = {ACM},
  booktitle = {Proceedings of the International Conference on Architectural Support
               for Programming Languages and Operating Systems (ASPLOS)}
}
```

---

*本仓库在原版引擎基础上新增安全导向特性（IFT、时序 SVA、k-归纳、JSON 输出、污点图、TCL→SVA）——438 个单元测试，已在 Hack@DAC 2018 和 or1200 基准上验证。*
