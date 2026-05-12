"""
T-17: Static feature extraction from CFG paths for ML-guided path prioritization.

Each CFG path is mapped to a 28-dimensional float feature vector organized into
four classes:

  A (indices 0-5):   Path complexity — derived from edge structure of the path
  B (indices 6-13):  Security sensitivity — signal name pattern matching
  C (indices 14-19): Historical statistics — per-module stats from manager
  D (indices 20-27): Structural features — CFG topology and module hierarchy

All features are floats. Binary indicators use 1.0 / 0.0.
"""

import re
from typing import Any, List, Optional

# Security-relevant signal name patterns (B-class features)
# Order matters: index here maps to b1..b8 names below
_SECURITY_PATTERNS: List[tuple] = [
    ("csr",   re.compile(
        r"csr|mstatus|mtvec|mepc|mcause|mie|mip|mscratch|satp|pmpaddr|pmpcfg"
        r"|medeleg|mideleg|mcounteren|scounteren|sstatus|stvec|sepc|scause",
        re.I)),
    ("priv",  re.compile(
        r"priv|privilege|mode|supervisor|user|machine|mpp|spp|tsr|tvm|tw"
        r"|umode|smode|mmode|prv|current_priv",
        re.I)),
    ("pmp",   re.compile(r"\bpmp", re.I)),
    ("debug", re.compile(r"jtag|debug|dbg|\btap\b|tck|tdi|tdo|tms|trst|dmcontrol", re.I)),
    ("key",   re.compile(r"\bkey\b|secret|crypto|aes|sha|hmac|otp|fuse|seed|keymgr", re.I)),
    ("exc",   re.compile(
        r"exception|interrupt|trap|\birq\b|\bnmi\b|mret|sret|uret|fence\.i|sfence",
        re.I)),
]

# Canonical feature names for logging and model inspection (28 dimensions)
FEATURE_NAMES: List[str] = [
    # A: path complexity (6)
    "a1_branch_case_edges",   # total branch + case edges in the path
    "a2_branch_depth",        # true/false branch edges only
    "a3_path_bb_length",      # number of real basic blocks
    "a4_case_arm_count",      # case-edge count (non-true/false branches)
    "a5_true_branch_ratio",   # true-branch fraction among all branch edges
    "a6_hist_smt_time_est",   # historical avg SMT time for this module (0 if unknown)
    # B: security sensitivity (8)
    "b1_has_csr_signal",      # CSR / privilege register name in BBs
    "b2_has_priv_signal",     # privilege mode / level signal in BBs
    "b3_sec_signal_total",    # total distinct security categories matched
    "b4_no_security_signal",  # 1.0 iff NO security signal found (distance proxy)
    "b5_spir_overlap_count",  # how many SPIR hint signals appear in BB text
    "b6_has_pmp_signal",      # PMP-related signal in BBs
    "b7_has_exc_logic",       # exception / interrupt signal in BBs
    "b8_has_debug_iface",     # JTAG / debug interface signal in BBs
    # C: historical statistics (6)
    "c1_module_violation_rate",    # fraction of past paths in module that violated
    "c2_similar_violation_rate",   # same as c1 (refined in future work)
    "c3_avg_smt_time",             # historical avg SMT time (seconds)
    "c4_cache_hit_rate",           # fraction of past SAT checks that hit cache
    "c5_module_violation_count",   # total violation count for this module so far
    "c6_hierarchy_depth",          # number of dots in hierarchical module path
    # D: structural features (8)
    "d1_is_combinational",    # 1.0 if always_comb block, 0.0 if always_ff
    "d2_piecewise_count",     # number of CFGs for this module (piecewise components)
    "d3_total_cfg_branches",  # total branch-point nodes in the CFG
    "d4_is_long_path",        # 1.0 if path length > total_cfg_branches + 1
    "d5_total_cfg_branches2", # duplicate of d3 (second weight slot for tree splits)
    "d6_no_security_signal2", # duplicate of b4 (second slot for structural trees)
    "d7_is_combinational2",   # duplicate of d1
    "d8_hierarchy_depth2",    # duplicate of c6
]

assert len(FEATURE_NAMES) == 28, "FEATURE_NAMES must have exactly 28 entries"


def _bb_text(cfg: Any, bb_idx: int) -> str:
    """Return a single string with the text of all AST nodes in basic block bb_idx."""
    if bb_idx < 0:
        return ""
    bbl = getattr(cfg, "basic_block_list", [])
    if bb_idx >= len(bbl):
        return ""
    parts: List[str] = []
    for node in bbl[bb_idx]:
        try:
            parts.append(str(node))
        except Exception:
            pass
    return " ".join(parts)


def extract_path_features(
    path: list,
    cfg: Any,
    module_name: str = "",
    manager: Any = None,
    spir_hints: Optional[List[str]] = None,
) -> List[float]:
    """Extract the 28-dimensional feature vector from one CFG path.

    Parameters
    ----------
    path        : CFG path as returned by cfg.get_paths() — list of basic-block
                  indices including -1 (dummy start) and -2 (dummy end).
    cfg         : CFG object with .graph, .basic_block_list, .is_combinational.
    module_name : Hierarchical module path (e.g. ``"top.core.alu"``).
    manager     : ExecutionManager; when present, historical stats are read from
                  manager._ml_stats[module_name].
    spir_hints  : List of signal names from SPIR properties (Paper 1 output).
                  When supplied, b5_spir_overlap_count counts how many appear
                  in the path's basic block text.

    Returns
    -------
    List[float] with exactly 28 elements in the order of FEATURE_NAMES.
    """
    graph = getattr(cfg, "graph", None)
    is_comb = float(bool(getattr(cfg, "is_combinational", False)))

    # --- Real basic blocks (excluding dummy -1, -2 sentinels) ---
    real_bbs = [n for n in path if n >= 0]
    path_len = float(len(real_bbs))

    # --- Edge analysis: count branch and case edges ---
    branch_count = 0   # true-branch + false-branch edges
    true_count = 0
    case_count = 0     # case-label edges (not true/false)

    if graph is not None:
        for i in range(len(path) - 1):
            u, v = path[i], path[i + 1]
            ed = graph.get_edge_data(u, v)
            if ed is None:
                continue
            cond = ed.get("condition")
            if cond == "true":
                branch_count += 1
                true_count += 1
            elif cond == "false":
                branch_count += 1
            elif cond is not None:
                # CaseLabel / DefaultLabel
                case_count += 1

    # --- CFG-level: total branch points (nodes with out-degree > 1) ---
    total_cfg_branches = 0
    if graph is not None:
        total_cfg_branches = sum(
            1 for n in graph.nodes() if n >= 0 and graph.out_degree(n) > 1
        )

    # --- Security signal matching in the path's basic blocks ---
    bb_text_all = " ".join(_bb_text(cfg, bb) for bb in real_bbs)

    sec_hits: dict = {}
    for name, pat in _SECURITY_PATTERNS:
        sec_hits[name] = 1.0 if pat.search(bb_text_all) else 0.0

    sec_total = sum(sec_hits.values())
    no_security = 1.0 if sec_total == 0.0 else 0.0

    # --- SPIR signal hint overlap ---
    spir_overlap = 0.0
    if spir_hints:
        bb_lower = bb_text_all.lower()
        for sig in spir_hints:
            if sig and sig.lower() in bb_lower:
                spir_overlap += 1.0

    # --- Historical statistics from manager._ml_stats ---
    hist_viol_rate = 0.0
    hist_avg_smt = 0.0
    hist_cache_hit = 0.0
    hist_viol_count = 0.0
    piecewise_count = 1.0

    if manager is not None:
        ml_stats = getattr(manager, "_ml_stats", {})
        mod = ml_stats.get(module_name, {})
        hist_viol_rate  = float(mod.get("violation_rate",  0.0))
        hist_avg_smt    = float(mod.get("avg_smt_time",    0.0))
        hist_cache_hit  = float(mod.get("cache_hit_rate",  0.0))
        hist_viol_count = float(mod.get("violation_count", 0.0))
        # piecewise_count: number of CFGs built for this module
        piecewise_count = float(
            getattr(manager, "_cfg_count_for_module", {}).get(module_name, 1)
        )

    hierarchy_depth = float(module_name.count("."))
    true_ratio = true_count / max(branch_count, 1)
    is_long = 1.0 if path_len > (total_cfg_branches + 1) else 0.0

    return [
        # A: path complexity (6)
        float(branch_count + case_count),  # a1
        float(branch_count),               # a2
        path_len,                          # a3
        float(case_count),                 # a4
        true_ratio,                        # a5
        hist_avg_smt,                      # a6
        # B: security sensitivity (8)
        sec_hits["csr"],                   # b1
        sec_hits["priv"],                  # b2
        sec_total,                         # b3
        no_security,                       # b4
        spir_overlap,                      # b5
        sec_hits["pmp"],                   # b6
        sec_hits["exc"],                   # b7
        sec_hits["debug"],                 # b8
        # C: historical statistics (6)
        hist_viol_rate,                    # c1
        hist_viol_rate,                    # c2 (same for now)
        hist_avg_smt,                      # c3
        hist_cache_hit,                    # c4
        hist_viol_count,                   # c5
        hierarchy_depth,                   # c6
        # D: structural features (8)
        is_comb,                           # d1
        piecewise_count,                   # d2
        float(total_cfg_branches),         # d3
        is_long,                           # d4
        float(total_cfg_branches),         # d5 (second slot)
        no_security,                       # d6 (IFT sink distance proxy)
        is_comb,                           # d7
        hierarchy_depth,                   # d8
    ]
