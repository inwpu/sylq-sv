"""T-12: Parallel always-block exploration using forked processes.

Z3's global context is NOT thread-safe (concurrent expression creation or
solver operations on the same context cause segfaults).  Using threads is
therefore unsafe.

Instead we use multiprocessing with the 'fork' start method (Linux default):
  - Each worker is a forked copy of the parent process and inherits its full
    Z3 state (no pickling of inputs needed).
  - Results (Z3 ExprRef objects) are serialised to SMT-LIB2 text before
    being returned through a multiprocessing.Queue (plain strings ARE
    picklable).
  - The main process reconstructs Z3 ExprRef via parse_smt2_string(), which
    creates semantically equivalent expressions in the main context.

Per-process manager isolation:
  explore_block() mutates three fields: curr_module, ignore, abandon.
  A copy.copy(manager) per worker isolates these without deep-copying the
  large read-only parts (reg_decls, signal_widths, assertions, etc.).

Environment variables:
  SYLQ_PARALLEL_BLOCKS   — "0" to disable (default "1" = enabled)
  SYLQ_PARALLEL_WORKERS  — max worker processes (default 0 = min(n_cfgs, cpu_count))
"""

from __future__ import annotations

import copy
import multiprocessing as mp
import os
from typing import Any, List, Optional

from z3 import Solver, ExprRef, BitVec, parse_smt2_string

_ENABLED: bool = os.environ.get("SYLQ_PARALLEL_BLOCKS", "1") != "0"
_MAX_WORKERS: int = int(os.environ.get("SYLQ_PARALLEL_WORKERS", "0"))

# Globals set in the parent process BEFORE forking — inherited by workers.
_g_engine: Any = None
_g_visitor: Any = None
_g_manager: Any = None
_g_state_template: Any = None
_g_module_name: str = ""
_g_cfgs: List[Any] = []
_g_modules_dict: dict = {}


# ---------------------------------------------------------------------------
# Serialisation helpers
# ---------------------------------------------------------------------------

def _serialize_results(results: List[dict]) -> List[dict]:
    """Convert explore_block results to a picklable representation.

    Each path dict {pc, store} is converted to {pc_smt2, store_smt2, store_plain}:
      pc_smt2    — SMT-LIB2 text encoding the path-condition constraints
      store_smt2 — SMT-LIB2 text encoding Z3-valued store entries as
                   equalities  __store__<sig> == val
      store_plain — {sig: str} for non-Z3 (string/int) store entries
    """
    out = []
    for path in results:
        pc: List[ExprRef] = path.get("pc", [])
        store: dict = path.get("store", {})

        # --- PC ---
        pc_smt2 = ""
        if pc:
            try:
                s = Solver()
                for c in pc:
                    s.add(c)
                pc_smt2 = s.to_smt2()
            except Exception:
                pc_smt2 = ""

        # --- Store ---
        z3_vals: dict = {}
        plain_vals: dict = {}
        for sig, val in store.items():
            if hasattr(val, "sort"):
                z3_vals[sig] = val
            else:
                plain_vals[sig] = str(val) if val is not None else ""

        store_smt2 = ""
        if z3_vals:
            try:
                sv = Solver()
                for sig, val in z3_vals.items():
                    bv_size = val.sort().size() if hasattr(val.sort(), "size") else 1
                    proxy = BitVec(f"__store__{sig}", bv_size)
                    sv.add(proxy == val)
                store_smt2 = sv.to_smt2()
            except Exception:
                for sig, val in z3_vals.items():
                    plain_vals[sig] = str(val)

        entry = {
            "pc_smt2": pc_smt2,
            "store_smt2": store_smt2,
            "store_plain": plain_vals,
        }
        # T-17: pass through ML record dict (plain JSON-serializable types, no Z3)
        if "_ml_record" in path:
            entry["_ml_record"] = path["_ml_record"]
        out.append(entry)
    return out


def _deserialize_results(serialized: List[dict]) -> List[dict]:
    """Reconstruct explore_block results in the caller's Z3 context.

    parse_smt2_string() creates ExprRef objects in the default (main) Z3
    context, which is what the merge step expects.
    """
    out = []
    for path in serialized:
        # --- PC ---
        pc_smt2 = path.get("pc_smt2", "")
        if pc_smt2:
            try:
                pc = list(parse_smt2_string(pc_smt2))
            except Exception:
                pc = []
        else:
            pc = []

        # --- Store ---
        store: dict = {}
        store_smt2 = path.get("store_smt2", "")
        if store_smt2:
            try:
                eqs = list(parse_smt2_string(store_smt2))
                for eq in eqs:
                    children = eq.children()
                    if len(children) == 2:
                        lhs, rhs = children
                        sig = str(lhs)
                        if sig.startswith("__store__"):
                            sig = sig[len("__store__"):]
                        store[sig] = rhs
            except Exception:
                pass

        for sig, val in path.get("store_plain", {}).items():
            store[sig] = val

        result = {"pc": pc, "store": store}
        # T-17: pass through ML record dict (already JSON-serializable)
        if "_ml_record" in path:
            result["_ml_record"] = path["_ml_record"]
        out.append(result)
    return out


# ---------------------------------------------------------------------------
# Worker entry-point (runs in the forked child process)
# ---------------------------------------------------------------------------

def _worker_explore(cfg_index: int, result_queue: "mp.Queue") -> None:
    """Explore one CFG in the forked child process; push serialised result."""
    try:
        cfg = _g_cfgs[cfg_index]
        local_manager = copy.copy(_g_manager)
        raw = _g_engine.explore_block(
            _g_visitor, local_manager, _g_state_template,
            _g_module_name, cfg, _g_modules_dict,
        )
        result_queue.put((cfg_index, _serialize_results(raw), None))
    except Exception as exc:
        result_queue.put((cfg_index, [], str(exc)))


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def parallel_explore_blocks(
    engine: Any,
    visitor: Any,
    manager: Any,
    state_template: Any,
    module_name: str,
    cfgs: List[Any],
    modules_dict: dict,
) -> List[List[dict]]:
    """Return one list-of-path-results per CFG, in the same order as *cfgs*.

    Uses forked child processes so workers inherit parent Z3 state without
    pickling.  Results are serialised via SMT-LIB2 and reconstructed in the
    main process.

    Falls back to sequential execution when:
      - SYLQ_PARALLEL_BLOCKS=0
      - Only one CFG (no benefit)
    """
    if not _ENABLED or len(cfgs) <= 1:
        return [
            engine.explore_block(
                visitor, manager, state_template, module_name, cfg, modules_dict
            )
            for cfg in cfgs
        ]

    n = len(cfgs)
    n_workers = _MAX_WORKERS if _MAX_WORKERS > 0 else min(n, os.cpu_count() or 4)

    # Set globals BEFORE forking so workers inherit current values.
    global _g_engine, _g_visitor, _g_manager, _g_state_template
    global _g_module_name, _g_cfgs, _g_modules_dict
    _g_engine = engine
    _g_visitor = visitor
    _g_manager = manager
    _g_state_template = state_template
    _g_module_name = module_name
    _g_cfgs = cfgs
    _g_modules_dict = modules_dict

    ctx = mp.get_context("fork")
    result_queue: mp.Queue = ctx.Queue()

    # Spawn workers in batches of n_workers to cap parallelism
    results: dict = {}
    pending = list(range(n))

    while pending:
        batch = pending[:n_workers]
        pending = pending[n_workers:]

        processes = []
        for i in batch:
            p = ctx.Process(target=_worker_explore, args=(i, result_queue))
            p.start()
            processes.append((i, p))

        for _, p in processes:
            p.join()

        # Detect crashed workers (exitcode != 0, no result in queue)
        for i, p in processes:
            if p.exitcode != 0 and i not in results:
                results[i] = []  # worker crashed; treat as no feasible paths

        # Drain queue
        while not result_queue.empty():
            try:
                cfg_index, serialized, error = result_queue.get_nowait()
                if error:
                    results[cfg_index] = []
                else:
                    results[cfg_index] = _deserialize_results(serialized)
            except Exception:
                break

    return [results.get(i, []) for i in range(n)]
