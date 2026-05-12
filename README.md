# SylQ-SV — Symbolic Execution Engine for SystemVerilog

> **Based on** the ASPLOS 2025 paper *"SylQ-SV: Scaling Symbolic Execution of Hardware Designs with Query Caching"* by Kaki Ryan & Cynthia Sturton (UNC Chapel Hill).  
> This repository extends the original engine with security-focused features: Information Flow Tracking, temporal SVA support, k-induction, ML-guided path prioritization, FuzzSym hybrid fuzzing, structured JSON output, taint graph visualization, and a JasperGold TCL → SVA conversion tool.

**[English](#english) · [中文](#中文)**

---

<a id="english"></a>

## Table of Contents

- [What SylQ-SV Does](#what-sylq-sv-does)
- [Repository Layout](#repository-layout)
- [Engine Architecture](#engine-architecture)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [CLI Reference](#cli-reference)
- [Test Designs](#test-designs)
- [Test Suite](#test-suite)
- [Benchmark Results](#benchmark-results)
- [Tools](#tools)
- [Citation](#citation)

---

## What SylQ-SV Does

SylQ-SV performs **bounded symbolic execution** of SystemVerilog (and Verilog) RTL designs to check hardware security properties. It:

1. Parses RTL with **pyslang** (the official Slang SV compiler as a Python library).
2. Builds a **Control Flow Graph (CFG)** per `always` block and explores all feasible paths.
3. Encodes register state as **Z3 bit-vector constraints** and propagates them across clock cycles using **ITE (if-then-else) encoding**.
4. Checks embedded `assert` / `assert property` statements against the symbolic path condition.
5. Reports counterexamples, structured JSON results, and (optionally) taint graphs.

### Key capabilities

| Feature | CLI flag | Notes |
|---------|----------|-------|
| Multi-cycle BMC | positional `<N>` | Unroll N clock cycles |
| SVA concurrent assertions (`\|->`) | auto-detected | Temporal implication |
| Information Flow Tracking (IFT) | `--taint-source` / `--taint-sink` | Detects secret leaks |
| k-Induction formal proof | `--k-induction` | Via SymbiYosys + smtbmc |
| Multiple SMT backends | `--solver z3\|yices2\|portfolio` | Z3, Yices2, or parallel race |
| **ML-guided path prioritization** | `--ml-model` / `--ml-log-tag` | T-17: XGBoost/sklearn ranks CFG paths by P(violation) |
| **FuzzSym hybrid fuzzing** | `--seed-file FILE` | T-18: concrete fuzzer seeds → Z3 BitVecVal cycle_store patches |
| Structured JSON output | `--output-json FILE` | For CI pipelines |
| Taint graph visualization | `--taint-graph BASE` | DOT + JSON |
| Query caching (UBTree) | auto | SAT/UNSAT monotonicity cache |
| Query slicing & normalization | auto | Cone-of-influence + canonical keys |
| Parallel `always` block exploration | auto | T-12 parallel scheduling |
| LazyPaths memory-safe iteration | auto | Avoids OOM on exponential path counts |
| JasperGold TCL → SVA conversion | `tools/tcl_to_sva.py` | Batch property migration |

---

## Repository Layout

```
SylQ-SV/
├── main.py                        # CLI entry point
├── engine/                        # Core symbolic execution engine
│   ├── execution_engine.py        # Top-level orchestrator
│   ├── cfg.py                     # CFG builder + LazyPaths
│   ├── dfs_iterator.py            # Stack-based DFS cross-module iterator
│   ├── basic_block_visitor.py     # PySlang AST → basic blocks
│   ├── combinational.py           # Combinational logic metadata
│   ├── execution_manager.py       # Shared state across modules
│   ├── symbolic_state.py          # Z3 symbolic variable store
│   ├── parallel_exploration.py    # Parallel always-block exploration
│   ├── ubtree_cache.py            # UBTree SAT/UNSAT result cache
│   ├── query_slicing.py           # Cone-of-influence query slicing
│   ├── query_normalization.py     # Canonical cache key normalization
│   ├── solver_backend.py          # Z3 / Yices2 / Portfolio backends
│   ├── kinduction.py              # k-Induction via SymbiYosys
│   └── ml_path_ranker.py          # T-17: ML path ranker (XGBoost/sklearn)
├── helpers/
│   ├── rvalue_to_z3.py            # PySlang semantic AST → Z3 expressions
│   ├── slang_helpers.py           # Module init, branch caching
│   ├── taint_graph.py             # Taint graph DOT + JSON builder
│   ├── path_features.py           # T-17: 28-dim CFG path feature extraction
│   ├── seed_converter.py          # T-18: SecuritySeedConverter + RandomFuzzer
│   ├── visitor_helpers.py         # AST traversal utilities
│   └── utils.py                   # Bitvector symbol helpers
├── tools/
│   └── tcl_to_sva.py              # JasperGold TCL → SystemVerilog SVA
├── testing/                       # pytest unit tests (504 tests)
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
│   ├── test_t17_ml_path_ranker.py  # T-17: 31 tests
│   ├── test_t18_fuzz_seed.py       # T-18: 35 tests
│   └── test_tcl_to_sva.py
├── designs/
│   ├── test-designs/              # Standalone SV/V test designs
│   └── benchmarks/                # Hack@DAC 2018/19/21, or1200
├── logs/
│   ├── training_data/             # T-17 JSONL training logs (auto-generated)
│   ├── seeds/                     # T-18 fuzzer seed files (JSON)
│   └── benchmark_runs/            # Benchmark run logs
├── scripts/                       # Shell helpers
├── setup.sh                       # Environment setup script
└── requirements.txt               # Python dependencies
```

---

## Engine Architecture

```
main.py (CLI)
    │  --seed-file → T-18 SecuritySeedConverter → cycle_store patches
    │  --ml-model  → T-17 MLPathRanker
    ▼
ExecutionEngine
    ├── pyslang parser  →  AST
    ├── CFG builder     →  per-always CFG (LazyPaths if path count > limit)
    ├── T-18 seed patch →  BitVecVal overrides injected into cycle_store
    ├── T-17 ML ranker  →  rank_paths() reorders CFG paths by P(violation)
    ├── ITE advance     →  multi-cycle state encoding
    ├── DFSCrossModuleIterator  →  stack-based cross-module path composition
    │       ├── UBTree cache   →  skip redundant SAT calls
    │       ├── Query slicer   →  cone-of-influence constraint reduction
    │       └── Normalizer     →  canonical cache keys
    ├── Assertion checker  →  Z3 / Yices2 / Portfolio
    ├── IFT engine         →  taint variable injection + sink detection
    ├── k-Induction        →  sby + yosys-smtbmc (post-BMC)
    ├── T-17 JSONL log     →  training data collection + violation labeling
    └── Output             →  console / JSON / DOT taint graph
```

---

## Installation

### Requirements

- Linux (tested on Ubuntu 20.04 / 22.04)
- Python 3.12 (venv312)
- 8 GB+ RAM recommended

### Steps

```bash
git clone --recurse-submodules git@github.com:inwpu/sylq-sv.git
cd sylq-sv

# Create and activate virtualenv
python3 -m venv venv312
source venv312/bin/activate

# Install Python dependencies
pip install -r requirements.txt

# Install pyslang (pre-built wheel for Python 3.12 / manylinux)
pip install pyslang-7.0-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl

# Optional: install OSS CAD Suite for Yices2 + sby (k-induction)
# https://github.com/YosysHQ/oss-cad-suite-build/releases
# Default install path: /opt/oss-cad-suite
```

### Verify installation

```bash
source venv312/bin/activate
python3 -m pytest testing/test_t17_ml_path_ranker.py testing/test_t18_fuzz_seed.py -q
# Expected: 66 passed (31 T-17 + 35 T-18)
```

---

## Quick Start

### 1. Assertion violation detection

```bash
source venv312/bin/activate
python3 -m main 1 --sv designs/test-designs/cwe1279_crypto_before_ready.sv
# → Result: ASSERTION VIOLATION FOUND

python3 -m main 2 --sv designs/test-designs/multi_cycle_state.sv
# → Result: ASSERTION VIOLATION FOUND (only reachable in cycle 2)
```

### 2. Information Flow Tracking

```bash
python3 -m main 1 --sv designs/test-designs/ift_key_leak.sv \
    --taint-source "ift_key_leak.secret_key" \
    --taint-sink   "ift_key_leak.data_out"
# → IFT TAINT FLOW DETECTED
```

### 3. ML-guided path prioritization (T-17)

```bash
# Collect training data + heuristic ranking (no pretrained model needed)
python3 -m main 1 --sv designs/test-designs/t09_p9_debug_auth.sv \
    --ml-log-tag hackatdac18_p9
# → Logs path features to logs/training_data/t17_hackatdac18_p9_*.jsonl

# Load a trained model for ML-guided ranking
python3 -m main 1 --sv designs/test-designs/t09_p9_debug_auth.sv \
    --ml-model logs/training_data/model.pkl \
    --ml-log-tag hackatdac18_p9
```

### 4. FuzzSym hybrid fuzzing (T-18)

```bash
# Step 1: generate a seed with RandomFuzzer (built-in Phase-1 simulator)
python3 -c "
from helpers.seed_converter import RandomFuzzer
rf = RandomFuzzer(rng_seed=42, antecedent_signals=['check_en'], antecedent_bias=0.9)
rf.generate_and_save('seed.json',
    {'t09_p9_debug_auth': {'check_en': 1, 'trstn': 1}},
    n_cycles=1, design='hackatdac18_p9')
"

# Step 2: seed-guided symbolic execution
python3 -m main 1 --sv designs/test-designs/t09_p9_debug_auth.sv \
    --seed-file seed.json --ml-log-tag hackatdac18_p9
# → [T-18] Seed applied: cycle=0 module=t09_p9_debug_auth signals=2
# → ASSERTION VIOLATION FOUND
```

### 5. k-Induction proof

```bash
python3 -m main 1 --sv designs/test-designs/smoke_assert.sv \
    --k-induction --k-steps 20
# → PROVED: holds for all reachable states and all time
```

### 6. Multiple solver backends

```bash
python3 -m main 1 --sv designs/test-designs/cwe1279_crypto_before_ready.sv --solver z3
python3 -m main 1 --sv designs/test-designs/cwe1279_crypto_before_ready.sv --solver yices2
python3 -m main 1 --sv designs/test-designs/cwe1279_crypto_before_ready.sv --solver portfolio
```

### 7. TCL → SVA conversion

```bash
python3 tools/tcl_to_sva.py designs/benchmarks/hackatdac18/properties.tcl \
    --clk clk --rst rst --module hackatdac_props --summary \
    -o designs/benchmarks/hackatdac18/hackatdac_props.sv
```

---

## CLI Reference

```
python3 -m main <cycles> [options] <file.sv>

Positional:
  <cycles>               Number of clock cycles to unroll (BMC depth)

Core options:
  --sv                   Enable SystemVerilog parser (pyslang)
  --top MODULE           Top module name (if ambiguous)
  --log-level LEVEL      DEBUG / INFO / WARNING / ERROR (default: INFO)

IFT options:
  --taint-source MODULE.SIGNAL[:LABEL]   Mark signal as taint source (repeatable)
  --taint-sink   MODULE.SIGNAL           Mark signal as taint sink (repeatable)
  --taint-graph  OUTPUT_BASE             Write taint graph to .dot and .json

Solver options:
  --solver BACKEND       z3 | yices2 | portfolio (default: z3)

Output options:
  --output-json FILE     Write structured JSON result

k-Induction:
  --k-induction          Run sby proof after BMC finds no violation
  --k-steps N            BMC depth for k-induction (default: 20)

T-17 ML path prioritization:
  --ml-model FILE        Path to trained XGBoost/sklearn .pkl model
  --ml-log-tag TAG       Label appended to JSONL training log filename
  --ml-no-collect        Disable training data collection (inference only)
                         Env: SYLQ_ML_PATH_RANK=0  disable ranking, keep collecting

T-18 FuzzSym hybrid fuzzing:
  --seed-file FILE       JSON seed file: fuzzer concrete inputs → cycle_store patches
                         Generate with RandomFuzzer or pass DifuzzRTL output

Exploration limits:
  --explore_time SECS    Wall-clock timeout for path exploration
  --max-cross-module-paths N   Stop DFS after N global path combinations
```

---

## Test Designs

All standalone designs are in `designs/test-designs/`:

| File | Purpose | Expected result |
|------|---------|-----------------|
| `smoke_assert.sv` | Basic assertion check | No violations |
| `multi_cycle_state.sv` | 2-cycle ITE state propagation | VIOLATION (cycle 2) |
| `cwe1279_crypto_before_ready.sv` | CWE-1279: crypto before key ready | VIOLATION |
| `cwe1280_access_check_after_access.sv` | CWE-1280: access check after access | VIOLATION |
| `ift_key_leak.sv` | IFT: direct secret key leak | TAINT DETECTED |
| `ift_no_leak.sv` | IFT: masked output (no flow) | no taint |
| `ift_cross_module.sv` | IFT: 3-module cross-module flow | TAINT DETECTED |
| `t09_p4_gpio_lock.sv` | Hack@DAC p4: GPIO lock bypass | VIOLATION |
| `t09_p9_debug_auth.sv` | Hack@DAC p9: debug auth (31/32 bits) | VIOLATION |
| `t09_p10_debug_temporal.sv` | Hack@DAC p10: temporal debug check | VIOLATION |
| `t09_p15_rtc_seconds.sv` | Hack@DAC p15: RTC seconds overflow | VIOLATION |
| `t09_p28_jtag_tautology.sv` | Hack@DAC p28: JTAG tautology | No violations |
| `or1200_1_alu_comp3_unsigned_bug.sv` | or1200 Bug-21: ALU compare error | VIOLATION |
| `or1200_2_spr_privilege_bypass.sv` | or1200: SPR privilege bypass | VIOLATION |
| `or1200_3_alu_comp2_correct.sv` | or1200: COMP2 correctness | No violations |
| `or1200_4_ift_attack_enable.sv` | or1200 IFT: attack_enable taint | TAINT DETECTED |
| `or1200_5_epcr_delay_slot_bug23.sv` | or1200 Bug-23: EPCR corruption | VIOLATION |

---

## Test Suite

```bash
source venv312/bin/activate
python3 -m pytest testing/ --tb=short -q   # 504 tests
```

| Test file | Coverage | Tests |
|-----------|----------|-------|
| `test_t01_multicycle_advance.py` | ITE cycle-state encoding | 15 |
| `test_t02_skipped_assertions.py` | Concurrent assertion skip visibility | 18 |
| `test_t03_symbol_uniqueness.py` | Counterexample signal naming | 14 |
| `test_t04_signal_widths.py` | pyslang `bitWidth` signal scanning | 20 |
| `test_t05_ift_taint.py` | IFT taint injection and propagation | 28 |
| `test_t06_coi_filter.py` | Cone-of-influence query slicing | 23 |
| `test_t07_normalization_fast_path.py` | Cache key normalization | 18 |
| `test_t08_solver_backend.py` | Z3 / Yices2 / Portfolio backends | 24 |
| `test_t09_boolean_concurrent.py` | Boolean and concurrent SVA | 16 |
| `test_t10_ubtree_cache.py` | UBTree SAT/UNSAT monotonicity cache | 25 |
| `test_t11_temporal_sva.py` | SVA `\|->` temporal bounded unrolling | 36 |
| `test_t12_parallel_exploration.py` | Parallel always-block scheduling | 22 |
| `test_t13_hierarchical_modules.py` | Cross-module hierarchy traversal | 20 |
| `test_t14_output_json.py` | Structured JSON result output | 22 |
| `test_t15_cfg_lazy_paths.py` | LazyPaths memory-safe CFG iteration | 21 |
| `test_t16_kinduction.py` | k-Induction via SymbiYosys | 19 |
| `test_t17_ml_path_ranker.py` | **T-17** ML-guided path prioritization | **31** |
| `test_t18_fuzz_seed.py` | **T-18** FuzzSym seed converter + fuzzer | **35** |
| `test_tcl_to_sva.py` | JasperGold TCL → SVA conversion | 52 |

---

## Benchmark Results

All results collected on: Python 3.12 (venv312) + Z3 4.13 + Yices2 2.6 + sby (OSS CAD Suite), 2026-05-12.

### Unit tests

```
python3 -m pytest testing/test_t17_ml_path_ranker.py testing/test_t18_fuzz_seed.py -v
66 passed in 1.35s   (31 T-17 + 35 T-18)
```

### T-17 ML path prioritization — Hack@DAC 2018

1-cycle runs, heuristic fallback scorer (no pretrained model), JSONL training data auto-collected:

| Design | CWE | Result | Time | Records |
|--------|-----|--------|------|---------|
| `t09_p4_gpio_lock.sv` | CWE-1234 | VIOLATION ✅ | 0.084s | 4 |
| `t09_p9_debug_auth.sv` | CWE-1221 | VIOLATION ✅ | 0.075s | 4 |
| `t09_p10_debug_temporal.sv` | CWE-1270 | VIOLATION ✅ | 0.074s | 4 |
| `t09_p15_rtc_seconds.sv` | CWE-1247 | VIOLATION ✅ | 0.095s | 6 |
| `t09_p28_jtag_tautology.sv` | CWE-1262 | No violations ✅ | 0.048s | 0 |

### T-18 FuzzSym — seeded vs. unseeded comparison

All 4 always-block designs, seed generated by RandomFuzzer (antecedent bias = 0.9):

| Design | Seeded time | Baseline time | Δ | Injected signals | Result |
|--------|------------|---------------|---|-----------------|--------|
| `t09_p4_gpio_lock.sv` | 0.096s | 0.084s | +14% | 3 | VIOLATION ✅ |
| `t09_p9_debug_auth.sv` | 0.066s | 0.075s | **-12%** | 3 | VIOLATION ✅ |
| `t09_p10_debug_temporal.sv` | 0.071s | 0.074s | **-4%** | 3 | VIOLATION ✅ |
| `t09_p15_rtc_seconds.sv` | 0.085s | 0.095s | **-11%** | 3 | VIOLATION ✅ |

> p4 seeded is slightly slower because `wdata` is a 32-bit random value, expanding the path space. p9/p10/p15 seeded converge faster because the antecedent signal is pinned to 1, reducing the number of paths explored before violation.

### Extended designs (or1200 / CWE / multi-cycle)

| Design | Cycles | Result | Time | T-17 records |
|--------|--------|--------|------|-------------|
| `or1200_1_alu_comp3_unsigned_bug.sv` | 1 | VIOLATION ✅ | 0.054s | 0 |
| `or1200_2_spr_privilege_bypass.sv` | 1 | VIOLATION ✅ | 0.053s | 0 |
| `or1200_5_epcr_delay_slot_bug23.sv` | 1 | VIOLATION ✅ | 0.075s | 4 |
| `multi_cycle_state.sv` | 2 | VIOLATION ✅ | 0.076s | 4 (4 labeled) |
| `cwe1279_crypto_before_ready.sv` | 1 | VIOLATION ✅ | 0.056s | 2 |
| `cwe1280_access_check_after_access.sv` | 1 | VIOLATION ✅ | 0.063s | 3 |

Training data accumulated: **75 records** across 30 JSONL files in `logs/training_data/`.

### Solver backend comparison

| Backend | Result | Time |
|---------|--------|------|
| Z3 | VIOLATION | 0.062s |
| Yices2 | VIOLATION | 0.057s |
| Portfolio (Z3‖Yices2) | VIOLATION | 0.060s |

### k-Induction

| Design | Result |
|--------|--------|
| `smoke_assert.sv` (no BMC violation) | **PROVED** (k=20) |
| `t16_counter_violated.sv` | VIOLATION (BMC, k-ind not triggered) |

---

## Tools

### `tools/tcl_to_sva.py` — JasperGold TCL → SystemVerilog SVA

Converts JasperGold-format TCL property files to SystemVerilog SVA modules.

```bash
python3 tools/tcl_to_sva.py <input.tcl> \
    --clk CLK --rst RST --module MODULE_NAME \
    [--bind-top TOP_MODULE] [--summary] -o output.sv
```

### `helpers/seed_converter.py` — T-18 FuzzSym seed infrastructure

```python
from helpers.seed_converter import SecuritySeedConverter, RandomFuzzer

# Generate seed
rf = RandomFuzzer(rng_seed=42, antecedent_signals=['check_en'], antecedent_bias=0.9)
rf.generate_and_save('seed.json', {'module': {'check_en': 1}}, n_cycles=1)

# Convert to cycle_store patches
ssc = SecuritySeedConverter()
data = ssc.load_seed_file('seed.json')
patches = ssc.to_cycle_store_patches(data, signal_widths={'module': {'check_en': 1}})
# patches: {cycle_idx: {module_name: {signal: BitVecVal}}}
```

### `engine/ml_path_ranker.py` — T-17 ML path ranker

```python
from engine.ml_path_ranker import MLPathRanker

ranker = MLPathRanker(model_path='model.pkl', log_tag='design_name')
ranked_paths = ranker.rank_paths(paths, cfg, module_name, manager)
# After exploration: collect training data
ranker.train_from_log()
ranker.save_model('model.pkl')
```

---

## Citation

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

*Extended with security-focused features (IFT, temporal SVA, k-induction, ML path prioritization, FuzzSym hybrid fuzzing, JSON output, taint graphs, TCL→SVA) — **504 unit tests**, verified on Hack@DAC 2018 and or1200 benchmarks.*

---

---

<a id="中文"></a>

# SylQ-SV — SystemVerilog 符号执行引擎

> **基于** ASPLOS 2025 论文 *"SylQ-SV: Scaling Symbolic Execution of Hardware Designs with Query Caching"*（Kaki Ryan & Cynthia Sturton，UNC Chapel Hill）。  
> 本仓库在原始引擎基础上添加了安全导向的扩展功能：信息流追踪（IFT）、时序 SVA 支持、k-归纳形式化证明、ML 引导路径优先化、FuzzSym 混合模糊测试、结构化 JSON 输出、污点图可视化以及 JasperGold TCL → SVA 转换工具。

---

## 目录

- [SylQ-SV 的功能](#sylq-sv-的功能)
- [仓库结构](#仓库结构)
- [引擎架构](#引擎架构)
- [安装](#安装)
- [快速开始](#快速开始)
- [CLI 参数说明](#cli-参数说明)
- [测试设计](#测试设计)
- [测试套件](#测试套件)
- [基准测试结果](#基准测试结果)
- [工具说明](#工具说明)

---

## SylQ-SV 的功能

SylQ-SV 对 SystemVerilog（和 Verilog）RTL 设计执行**有界符号执行**，用于检查硬件安全属性。流程如下：

1. 使用 **pyslang**（官方 Slang SV 编译器的 Python 库）解析 RTL。
2. 为每个 `always` 块构建**控制流图（CFG）**，枚举所有可行路径。
3. 将寄存器状态编码为 **Z3 位向量约束**，通过 **ITE（if-then-else）编码**在时钟周期间传播。
4. 将嵌入的 `assert` / `assert property` 语句与符号路径条件进行对照检查。
5. 报告反例、结构化 JSON 结果，以及可选的污点图。

### 核心功能列表

| 功能 | CLI 参数 | 说明 |
|------|----------|------|
| 多周期 BMC | 位置参数 `<N>` | 展开 N 个时钟周期 |
| SVA 并发断言（`\|->`） | 自动识别 | 时序蕴含 |
| 信息流追踪（IFT） | `--taint-source` / `--taint-sink` | 检测秘密信号泄露 |
| k-归纳形式化证明 | `--k-induction` | 通过 SymbiYosys + smtbmc |
| 多 SMT 求解器后端 | `--solver z3\|yices2\|portfolio` | Z3、Yices2 或并行竞争 |
| **ML 引导路径优先化** | `--ml-model` / `--ml-log-tag` | T-17：XGBoost/sklearn 按 P(违反) 对 CFG 路径排序 |
| **FuzzSym 混合模糊测试** | `--seed-file FILE` | T-18：Fuzzer 具体输入 → Z3 BitVecVal cycle_store 补丁 |
| 结构化 JSON 输出 | `--output-json FILE` | 用于 CI 流水线 |
| 污点图可视化 | `--taint-graph BASE` | DOT + JSON 格式 |
| 查询缓存（UBTree） | 自动 | SAT/UNSAT 单调性缓存 |
| 查询切片与归一化 | 自动 | 影响锥约束精简 + 规范缓存键 |
| `always` 块并行探索 | 自动 | T-12 多进程调度 |
| LazyPaths 内存安全迭代 | 自动 | 防止路径数量指数爆炸导致 OOM |
| JasperGold TCL → SVA 转换 | `tools/tcl_to_sva.py` | 批量属性迁移 |

---

## 仓库结构

```
SylQ-SV/
├── main.py                        # CLI 入口
├── engine/                        # 核心符号执行引擎
│   ├── execution_engine.py        # 顶层编排器
│   ├── cfg.py                     # CFG 构建 + LazyPaths
│   ├── dfs_iterator.py            # 栈式 DFS 跨模块迭代器
│   ├── basic_block_visitor.py     # PySlang AST → 基本块
│   ├── combinational.py           # 组合逻辑元数据
│   ├── execution_manager.py       # 跨模块共享状态
│   ├── symbolic_state.py          # Z3 符号变量存储
│   ├── parallel_exploration.py    # 并行 always 块探索
│   ├── ubtree_cache.py            # UBTree SAT/UNSAT 结果缓存
│   ├── query_slicing.py           # 影响锥查询切片
│   ├── query_normalization.py     # 规范缓存键归一化
│   ├── solver_backend.py          # Z3 / Yices2 / Portfolio 后端
│   ├── kinduction.py              # k-归纳（通过 SymbiYosys）
│   └── ml_path_ranker.py          # T-17: ML 路径排序器（XGBoost/sklearn）
├── helpers/
│   ├── rvalue_to_z3.py            # PySlang 语义 AST → Z3 表达式
│   ├── slang_helpers.py           # 模块初始化、分支缓存
│   ├── taint_graph.py             # 污点图 DOT + JSON 构建器
│   ├── path_features.py           # T-17: 28 维 CFG 路径特征提取
│   ├── seed_converter.py          # T-18: SecuritySeedConverter + RandomFuzzer
│   ├── visitor_helpers.py         # AST 遍历工具
│   └── utils.py                   # 位向量符号辅助函数
├── tools/
│   └── tcl_to_sva.py              # JasperGold TCL → SystemVerilog SVA
├── testing/                       # pytest 单元测试（504 个）
│   ├── test_t17_ml_path_ranker.py  # T-17：31 个测试
│   ├── test_t18_fuzz_seed.py       # T-18：35 个测试
│   └── ...（其余 17 个测试文件）
├── designs/
│   ├── test-designs/              # 独立 SV/V 测试设计
│   └── benchmarks/                # Hack@DAC 2018/19/21、or1200
├── logs/
│   ├── training_data/             # T-17 JSONL 训练日志（自动生成）
│   ├── seeds/                     # T-18 Fuzzer 种子文件（JSON）
│   └── benchmark_runs/            # 基准运行日志（论文数据）
├── scripts/                       # Shell 辅助脚本
├── setup.sh                       # 环境安装脚本
└── requirements.txt               # Python 依赖
```

---

## 引擎架构

```
main.py（CLI）
    │  --seed-file → T-18 SecuritySeedConverter → cycle_store 补丁
    │  --ml-model  → T-17 MLPathRanker
    ▼
ExecutionEngine
    ├── pyslang 解析器  →  AST
    ├── CFG 构建器      →  每个 always 块的 CFG（路径数超限时使用 LazyPaths）
    ├── T-18 种子补丁   →  BitVecVal 覆盖注入 cycle_store
    ├── T-17 ML 排序器  →  rank_paths() 按 P(违反) 重排 CFG 路径
    ├── ITE 推进        →  多周期状态编码
    ├── DFSCrossModuleIterator  →  栈式跨模块路径组合
    │       ├── UBTree 缓存   →  跳过冗余 SAT 调用
    │       ├── 查询切片      →  影响锥约束精简
    │       └── 归一化器      →  规范缓存键
    ├── 断言检查器      →  Z3 / Yices2 / Portfolio
    ├── IFT 引擎        →  污点变量注入 + sink 检测
    ├── k-归纳          →  sby + yosys-smtbmc（BMC 后）
    ├── T-17 JSONL 日志 →  训练数据收集 + 违反标注
    └── 输出            →  控制台 / JSON / DOT 污点图
```

---

## 安装

### 环境要求

- Linux（Ubuntu 20.04 / 22.04 测试通过）
- Python 3.12（venv312）
- 建议 8 GB+ 内存

### 安装步骤

```bash
git clone --recurse-submodules git@github.com:inwpu/sylq-sv.git
cd sylq-sv

# 创建并激活虚拟环境
python3 -m venv venv312
source venv312/bin/activate

# 安装 Python 依赖
pip install -r requirements.txt

# 安装 pyslang（Python 3.12 / manylinux 预编译 wheel）
pip install pyslang-7.0-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl

# 可选：安装 OSS CAD Suite（用于 Yices2 + sby k-归纳）
# https://github.com/YosysHQ/oss-cad-suite-build/releases
# 默认安装路径：/opt/oss-cad-suite
```

### 验证安装

```bash
source venv312/bin/activate
python3 -m pytest testing/test_t17_ml_path_ranker.py testing/test_t18_fuzz_seed.py -q
# 预期：66 passed（31 T-17 + 35 T-18）
```

---

## 快速开始

### 1. 断言违反检测

```bash
source venv312/bin/activate
python3 -m main 1 --sv designs/test-designs/cwe1279_crypto_before_ready.sv
# → 结果：ASSERTION VIOLATION FOUND

python3 -m main 2 --sv designs/test-designs/multi_cycle_state.sv
# → 结果：ASSERTION VIOLATION FOUND（仅在第 2 周期可达）
```

### 2. 信息流追踪（IFT）

```bash
python3 -m main 1 --sv designs/test-designs/ift_key_leak.sv \
    --taint-source "ift_key_leak.secret_key" \
    --taint-sink   "ift_key_leak.data_out"
# → IFT TAINT FLOW DETECTED（污点流检测到）
```

### 3. T-17 ML 引导路径优先化

```bash
# 收集训练数据 + 启发式排序（无需预训练模型）
python3 -m main 1 --sv designs/test-designs/t09_p9_debug_auth.sv \
    --ml-log-tag hackatdac18_p9
# → 将路径特征写入 logs/training_data/t17_hackatdac18_p9_*.jsonl

# 使用预训练模型进行 ML 引导排序
python3 -m main 1 --sv designs/test-designs/t09_p9_debug_auth.sv \
    --ml-model logs/training_data/model.pkl \
    --ml-log-tag hackatdac18_p9
```

### 4. T-18 FuzzSym 混合模糊测试

```bash
# 第一步：用内置 RandomFuzzer 生成种子文件
python3 -c "
from helpers.seed_converter import RandomFuzzer
rf = RandomFuzzer(rng_seed=42, antecedent_signals=['check_en'], antecedent_bias=0.9)
rf.generate_and_save('seed.json',
    {'t09_p9_debug_auth': {'check_en': 1, 'trstn': 1}},
    n_cycles=1, design='hackatdac18_p9')
"

# 第二步：以种子文件引导符号执行
python3 -m main 1 --sv designs/test-designs/t09_p9_debug_auth.sv \
    --seed-file seed.json --ml-log-tag hackatdac18_p9
# → [T-18] Seed applied: cycle=0 module=t09_p9_debug_auth signals=2
# → ASSERTION VIOLATION FOUND
```

### 5. k-归纳形式化证明

```bash
python3 -m main 1 --sv designs/test-designs/smoke_assert.sv \
    --k-induction --k-steps 20
# → PROVED：属性对所有可达状态和所有时刻均成立
```

---

## CLI 参数说明

```
python3 -m main <周期数> [选项] <文件.sv>

位置参数：
  <周期数>               展开的时钟周期数（BMC 深度）

核心选项：
  --sv                   启用 SystemVerilog 解析器（pyslang）
  --top MODULE           顶层模块名（有歧义时指定）
  --log-level LEVEL      日志级别：DEBUG / INFO / WARNING / ERROR（默认：INFO）

IFT 选项：
  --taint-source MODULE.SIGNAL[:LABEL]   标记污点源信号（可重复）
  --taint-sink   MODULE.SIGNAL           标记污点 sink 信号（可重复）
  --taint-graph  OUTPUT_BASE             将污点图写为 .dot 和 .json

求解器选项：
  --solver BACKEND       z3 | yices2 | portfolio（默认：z3）

输出选项：
  --output-json FILE     输出结构化 JSON 结果

k-归纳：
  --k-induction          BMC 无违反后运行 sby 证明
  --k-steps N            k-归纳 BMC 深度（默认：20）

T-17 ML 路径优先化：
  --ml-model FILE        已训练的 XGBoost/sklearn .pkl 模型路径
  --ml-log-tag TAG       JSONL 训练日志文件名标签
  --ml-no-collect        禁用训练数据收集（仅推理）
                         环境变量：SYLQ_ML_PATH_RANK=0 禁用排序但保留收集

T-18 FuzzSym 混合模糊测试：
  --seed-file FILE       JSON 种子文件：Fuzzer 具体输入 → cycle_store 补丁
                         可用 RandomFuzzer 生成，或接受 DifuzzRTL 输出

探索限制：
  --explore_time SECS    路径探索的墙钟超时时间
  --max-cross-module-paths N   DFS 在 N 条全局路径后停止
```

---

## 测试设计

独立设计文件位于 `designs/test-designs/`：

| 文件 | 用途 | 预期结果 |
|------|------|----------|
| `smoke_assert.sv` | 基本断言检查（冒烟测试）| No violations |
| `multi_cycle_state.sv` | 2 周期 ITE 状态传播 | VIOLATION（仅第 2 周期）|
| `cwe1279_crypto_before_ready.sv` | CWE-1279：密钥就绪前加密 | VIOLATION |
| `cwe1280_access_check_after_access.sv` | CWE-1280：访问后检查权限 | VIOLATION |
| `ift_key_leak.sv` | IFT：密钥直接泄露 | TAINT DETECTED |
| `ift_no_leak.sv` | IFT：屏蔽输出（无泄露）| no taint |
| `ift_cross_module.sv` | IFT：3 模块跨模块信息流 | TAINT DETECTED |
| `t09_p4_gpio_lock.sv` | Hack@DAC p4：GPIO 锁绕过 | VIOLATION |
| `t09_p9_debug_auth.sv` | Hack@DAC p9：调试认证（31/32 位）| VIOLATION |
| `t09_p10_debug_temporal.sv` | Hack@DAC p10：时序调试检查 | VIOLATION |
| `t09_p15_rtc_seconds.sv` | Hack@DAC p15：RTC 秒计数溢出 | VIOLATION |
| `t09_p28_jtag_tautology.sv` | Hack@DAC p28：JTAG 恒真条件 | No violations |
| `or1200_1_alu_comp3_unsigned_bug.sv` | or1200 Bug-21：ALU 比较错误 | VIOLATION |
| `or1200_2_spr_privilege_bypass.sv` | or1200：SPR 特权绕过 | VIOLATION |
| `or1200_3_alu_comp2_correct.sv` | or1200：COMP2 正确性 | No violations |
| `or1200_4_ift_attack_enable.sv` | or1200 IFT：attack_enable 污染 | TAINT DETECTED |
| `or1200_5_epcr_delay_slot_bug23.sv` | or1200 Bug-23：EPCR 损坏 | VIOLATION |

---

## 测试套件

```bash
source venv312/bin/activate
python3 -m pytest testing/ --tb=short -q   # 504 个测试
```

| 测试文件 | 覆盖内容 | 用例数 |
|----------|----------|--------|
| `test_t01_multicycle_advance.py` | ITE 周期状态编码 | 15 |
| `test_t02_skipped_assertions.py` | 并发断言跳过可见性 | 18 |
| `test_t03_symbol_uniqueness.py` | 反例信号命名 | 14 |
| `test_t04_signal_widths.py` | pyslang `bitWidth` 信号扫描 | 20 |
| `test_t05_ift_taint.py` | IFT 污点注入与传播 | 28 |
| `test_t06_coi_filter.py` | 影响锥查询切片 | 23 |
| `test_t07_normalization_fast_path.py` | 缓存键归一化 | 18 |
| `test_t08_solver_backend.py` | Z3 / Yices2 / Portfolio 后端 | 24 |
| `test_t09_boolean_concurrent.py` | 布尔和并发 SVA | 16 |
| `test_t10_ubtree_cache.py` | UBTree SAT/UNSAT 单调性缓存 | 25 |
| `test_t11_temporal_sva.py` | SVA `\|->` 时序有界展开 | 36 |
| `test_t12_parallel_exploration.py` | 并行 always 块调度 | 22 |
| `test_t13_hierarchical_modules.py` | 跨模块层次遍历 | 20 |
| `test_t14_output_json.py` | 结构化 JSON 结果输出 | 22 |
| `test_t15_cfg_lazy_paths.py` | LazyPaths 内存安全 CFG 迭代 | 21 |
| `test_t16_kinduction.py` | k-归纳（通过 SymbiYosys）| 19 |
| `test_t17_ml_path_ranker.py` | **T-17** ML 引导路径优先化 | **31** |
| `test_t18_fuzz_seed.py` | **T-18** FuzzSym 种子转换器 + Fuzzer | **35** |
| `test_tcl_to_sva.py` | JasperGold TCL → SVA 转换 | 52 |

---

## 基准测试结果

所有结果采集于：Python 3.12（venv312）+ Z3 4.13 + Yices2 2.6 + sby（OSS CAD Suite），2026-05-12。

### 单元测试

```
python3 -m pytest testing/test_t17_ml_path_ranker.py testing/test_t18_fuzz_seed.py -v
66 passed in 1.35s   (31 T-17 + 35 T-18)
```

### T-17 ML 路径优先化 — Hack@DAC 2018

1 周期运行，启发式评分兜底（无预训练模型），JSONL 训练数据自动收集：

| 设计 | CWE | 结果 | 耗时 | 训练记录 |
|------|-----|------|------|----------|
| `t09_p4_gpio_lock.sv` | CWE-1234 | VIOLATION ✅ | 0.084s | 4 条 |
| `t09_p9_debug_auth.sv` | CWE-1221 | VIOLATION ✅ | 0.075s | 4 条 |
| `t09_p10_debug_temporal.sv` | CWE-1270 | VIOLATION ✅ | 0.074s | 4 条 |
| `t09_p15_rtc_seconds.sv` | CWE-1247 | VIOLATION ✅ | 0.095s | 6 条 |
| `t09_p28_jtag_tautology.sv` | CWE-1262 | No violations ✅ | 0.048s | 0 条 |

### T-18 FuzzSym — 有/无种子对比

全部 4 个含 always 块的设计，种子由 RandomFuzzer 生成（前件偏置 = 0.9）：

| 设计 | 有种子耗时 | 无种子耗时 | Δ | 注入信号数 | 结果 |
|------|-----------|-----------|---|-----------|------|
| `t09_p4_gpio_lock.sv` | 0.096s | 0.084s | +14% | 3 | VIOLATION ✅ |
| `t09_p9_debug_auth.sv` | 0.066s | 0.075s | **-12%** | 3 | VIOLATION ✅ |
| `t09_p10_debug_temporal.sv` | 0.071s | 0.074s | **-4%** | 3 | VIOLATION ✅ |
| `t09_p15_rtc_seconds.sv` | 0.085s | 0.095s | **-11%** | 3 | VIOLATION ✅ |

> p4 有种子略慢是因为 `wdata` 为 32 位随机值，扩大了路径空间；p9/p10/p15 有种子更快是因为前件信号已固定为 1，路径在更早找到违反。

### 扩展设计（or1200 / CWE / 多周期）

| 设计 | 周期 | 结果 | 耗时 | T-17 训练记录 |
|------|------|------|------|--------------|
| `or1200_1_alu_comp3_unsigned_bug.sv` | 1 | VIOLATION ✅ | 0.054s | 0 条 |
| `or1200_2_spr_privilege_bypass.sv` | 1 | VIOLATION ✅ | 0.053s | 0 条 |
| `or1200_5_epcr_delay_slot_bug23.sv` | 1 | VIOLATION ✅ | 0.075s | 4 条 |
| `multi_cycle_state.sv` | 2 | VIOLATION ✅ | 0.076s | 4 条（4 条已标注）|
| `cwe1279_crypto_before_ready.sv` | 1 | VIOLATION ✅ | 0.056s | 2 条 |
| `cwe1280_access_check_after_access.sv` | 1 | VIOLATION ✅ | 0.063s | 3 条 |

累计训练数据：`logs/training_data/` 目录下 30 个 JSONL 文件，共 **75 条记录**。

---

## 工具说明

### `tools/tcl_to_sva.py` — JasperGold TCL → SystemVerilog SVA

将 JasperGold 格式的 TCL 属性文件批量转换为 SystemVerilog SVA 模块。

```bash
python3 tools/tcl_to_sva.py <input.tcl> \
    --clk CLK --rst RST --module MODULE_NAME \
    [--bind-top TOP_MODULE] [--summary] -o output.sv
```

### `helpers/seed_converter.py` — T-18 FuzzSym 种子基础设施

```python
from helpers.seed_converter import SecuritySeedConverter, RandomFuzzer

# 生成种子
rf = RandomFuzzer(rng_seed=42, antecedent_signals=['check_en'], antecedent_bias=0.9)
rf.generate_and_save('seed.json', {'module': {'check_en': 1}}, n_cycles=1)

# 转换为 cycle_store 补丁
ssc = SecuritySeedConverter()
data = ssc.load_seed_file('seed.json')
patches = ssc.to_cycle_store_patches(data, signal_widths={'module': {'check_en': 1}})
# patches: {cycle_idx: {module_name: {signal: BitVecVal}}}
```

### `engine/ml_path_ranker.py` — T-17 ML 路径排序器

```python
from engine.ml_path_ranker import MLPathRanker

ranker = MLPathRanker(model_path='model.pkl', log_tag='设计名称')
ranked_paths = ranker.rank_paths(paths, cfg, module_name, manager)
# 探索结束后：收集训练数据
ranker.train_from_log()
ranker.save_model('model.pkl')
```

---

*在原始引擎基础上扩展了安全导向功能（IFT、时序 SVA、k-归纳、ML 路径优先化、FuzzSym 混合模糊测试、JSON 输出、污点图、TCL→SVA）——**504 个单元测试**，已在 Hack@DAC 2018 和 or1200 基准上验证。*
