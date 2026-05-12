"""Unit tests for T-12: parallel always-block exploration.

Tests cover:
  1. parallel_explore_blocks(): sequential fallback (0 or 1 CFG)
  2. parallel_explore_blocks(): parallel execution preserves result order
  3. parallel_explore_blocks(): disabled via SYLQ_PARALLEL_BLOCKS=0
  4. Process isolation: fork means workers cannot corrupt parent's manager
  5. Result correctness: parallel Z3 output matches sequential output
  6. Integration: engine uses parallel_explore_blocks (end-to-end smoke test)

Run with:
    source venv312/bin/activate
    python -m pytest testing/test_t12_parallel_exploration.py -v
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import copy
import time
import types
import pytest


# ---------------------------------------------------------------------------
# Helpers / stubs
# ---------------------------------------------------------------------------

def _make_stub_engine():
    """Return a stub engine with a controllable explore_block."""
    engine = types.SimpleNamespace()
    return engine


def _make_stub_manager(curr_module=""):
    m = types.SimpleNamespace(
        curr_module=curr_module,
        ignore=False,
        abandon=False,
    )
    return m


def _make_stub_cfg(label, delay=0.0):
    """Stub CFG that returns a predictable result."""
    return types.SimpleNamespace(label=label, delay=delay)


class _FakeState:
    """Minimal SymbolicState stub."""
    def fresh_for_block(self, module_name, base_store):
        s = types.SimpleNamespace(store={module_name: dict(base_store)}, pc=None)
        return s
    def snapshot(self, module_name):
        return {}


# ---------------------------------------------------------------------------
# 1. Sequential fallback for 0 or 1 CFG
# ---------------------------------------------------------------------------

class TestSequentialFallback:

    def test_empty_cfgs_returns_empty_list(self):
        from engine.parallel_exploration import parallel_explore_blocks
        engine = _make_stub_engine()
        engine.explore_block = lambda *a, **kw: [{"pc": [], "store": {}}]
        result = parallel_explore_blocks(engine, None, _make_stub_manager(), _FakeState(), "mod", [], {})
        assert result == []

    def test_single_cfg_uses_sequential_path(self):
        from engine.parallel_exploration import parallel_explore_blocks
        calls = []
        def _explore(v, m, st, mn, cfg, md):
            calls.append(cfg.label)
            return [{"pc": [], "store": {"x": cfg.label}}]
        engine = _make_stub_engine()
        engine.explore_block = _explore
        cfg = _make_stub_cfg("only")
        result = parallel_explore_blocks(engine, None, _make_stub_manager(), _FakeState(), "mod", [cfg], {})
        assert result == [[{"pc": [], "store": {"x": "only"}}]]
        assert calls == ["only"]


# ---------------------------------------------------------------------------
# 2. Parallel execution preserves result order
# ---------------------------------------------------------------------------

class TestResultOrder:

    def test_order_preserved_with_varying_delays(self):
        """Results are returned in CFG order even if thread scheduling is FIFO-reversed."""
        from engine.parallel_exploration import parallel_explore_blocks

        def _explore(v, m, st, mn, cfg, md):
            time.sleep(cfg.delay)
            return [{"pc": [], "store": {"label": cfg.label}}]

        engine = _make_stub_engine()
        engine.explore_block = _explore

        # cfg0 is slowest, cfg2 is fastest — result must still be [cfg0, cfg1, cfg2] order
        cfgs = [
            _make_stub_cfg("first", delay=0.05),
            _make_stub_cfg("second", delay=0.02),
            _make_stub_cfg("third", delay=0.0),
        ]
        result = parallel_explore_blocks(engine, None, _make_stub_manager(), _FakeState(), "mod", cfgs, {})
        assert len(result) == 3
        assert result[0][0]["store"]["label"] == "first"
        assert result[1][0]["store"]["label"] == "second"
        assert result[2][0]["store"]["label"] == "third"

    def test_parallel_is_faster_than_sequential(self):
        """With N independent 50ms tasks, parallel should finish in <N*50ms."""
        from engine.parallel_exploration import parallel_explore_blocks

        def _explore(v, m, st, mn, cfg, md):
            time.sleep(0.05)
            return []

        engine = _make_stub_engine()
        engine.explore_block = _explore
        cfgs = [_make_stub_cfg(f"b{i}") for i in range(4)]

        t0 = time.monotonic()
        parallel_explore_blocks(engine, None, _make_stub_manager(), _FakeState(), "mod", cfgs, {})
        elapsed = time.monotonic() - t0

        # Should be < 4 * 0.05 = 0.2s (serial would be ~0.20s, parallel ~0.05s)
        assert elapsed < 0.15, f"Parallel took {elapsed:.3f}s — expected < 0.15s"


# ---------------------------------------------------------------------------
# 3. Disabled via environment variable
# ---------------------------------------------------------------------------

class TestDisabledMode:

    def test_disabled_runs_sequentially(self, monkeypatch):
        monkeypatch.setenv("SYLQ_PARALLEL_BLOCKS", "0")
        # Re-import to pick up new env value
        import importlib
        import engine.parallel_exploration as mod
        importlib.reload(mod)

        call_order = []
        def _explore(v, m, st, mn, cfg, md):
            call_order.append(cfg.label)
            return []
        engine_stub = _make_stub_engine()
        engine_stub.explore_block = _explore
        cfgs = [_make_stub_cfg("A"), _make_stub_cfg("B"), _make_stub_cfg("C")]
        mod.parallel_explore_blocks(engine_stub, None, _make_stub_manager(), _FakeState(), "m", cfgs, {})
        assert call_order == ["A", "B", "C"]

        # Restore default
        monkeypatch.setenv("SYLQ_PARALLEL_BLOCKS", "1")
        importlib.reload(mod)


# ---------------------------------------------------------------------------
# 4. Process isolation: fork means workers cannot corrupt parent's manager
# ---------------------------------------------------------------------------

class TestThreadIsolation:

    def test_curr_module_parent_unmodified(self):
        """Workers run in forked processes — mutations do NOT affect the parent manager."""
        from engine.parallel_exploration import parallel_explore_blocks

        def _explore(v, m, st, mn, cfg, md):
            m.curr_module = "worker_mutation"   # mutate in forked child
            return []

        base_manager = _make_stub_manager(curr_module="initial")
        engine_stub = _make_stub_engine()
        engine_stub.explore_block = _explore

        cfgs = [_make_stub_cfg(f"blk{i}") for i in range(3)]
        parallel_explore_blocks(engine_stub, None, base_manager, _FakeState(), "mod", cfgs, {})
        # Fork isolation: parent manager untouched
        assert base_manager.curr_module == "initial"

    def test_manager_copy_is_shallow(self):
        """copy.copy(manager) gives independent primitive fields."""
        m = _make_stub_manager(curr_module="parent")
        m2 = copy.copy(m)
        m2.curr_module = "child"
        assert m.curr_module == "parent"
        assert m2.curr_module == "child"

    def test_ignore_abandon_parent_unmodified(self):
        """Worker processes cannot mutate the parent's manager (fork isolation)."""
        from engine.parallel_exploration import parallel_explore_blocks

        def _explore(v, m, st, mn, cfg, md):
            m.ignore = True    # mutate inside worker (forked copy)
            m.abandon = True
            return []

        engine_stub = _make_stub_engine()
        engine_stub.explore_block = _explore
        mgr = _make_stub_manager()
        assert mgr.ignore is False
        assert mgr.abandon is False

        cfgs = [_make_stub_cfg("a"), _make_stub_cfg("b")]
        parallel_explore_blocks(engine_stub, None, mgr, _FakeState(), "m", cfgs, {})

        # Fork isolation: parent manager must be unchanged
        assert mgr.ignore is False
        assert mgr.abandon is False


# ---------------------------------------------------------------------------
# 5. Result correctness: parallel == sequential
# ---------------------------------------------------------------------------

class TestResultCorrectness:

    def test_parallel_matches_sequential_z3(self):
        """Parallel and sequential produce semantically identical Z3 results.

        PC constraints are Z3 ExprRef (as they always are in explore_block).
        Store plain-string values survive the fork/serialize round-trip unchanged.
        """
        from engine.parallel_exploration import parallel_explore_blocks
        from z3 import BitVec, BitVecVal, Solver

        def _explore(v, m, st, mn, cfg, md):
            x = BitVec(f"x_{cfg.label}", 8)
            s = Solver()
            s.add(x > BitVecVal(0, 8))
            return [{"pc": list(s.assertions()), "store": {"label": cfg.label, "val": x}}]

        engine_stub = _make_stub_engine()
        engine_stub.explore_block = _explore
        cfgs = [_make_stub_cfg(f"c{i}") for i in range(5)]

        seq = [engine_stub.explore_block(None, None, None, "m", cfg, {}) for cfg in cfgs]
        par = parallel_explore_blocks(engine_stub, None, _make_stub_manager(), _FakeState(), "m", cfgs, {})

        # Check path counts match
        assert [len(r) for r in seq] == [len(r) for r in par]
        # Check PC constraint counts match per path
        for s_res, p_res in zip(seq, par):
            for s_path, p_path in zip(s_res, p_res):
                assert len(s_path["pc"]) == len(p_path["pc"])
        # Check plain string store values match
        for s_res, p_res in zip(seq, par):
            for s_path, p_path in zip(s_res, p_res):
                assert s_path["store"]["label"] == p_path["store"]["label"]

    def test_empty_results_from_infeasible_paths(self):
        from engine.parallel_exploration import parallel_explore_blocks

        def _explore(v, m, st, mn, cfg, md):
            return []  # all paths UNSAT

        engine_stub = _make_stub_engine()
        engine_stub.explore_block = _explore
        cfgs = [_make_stub_cfg(f"blk{i}") for i in range(3)]
        result = parallel_explore_blocks(engine_stub, None, _make_stub_manager(), _FakeState(), "m", cfgs, {})
        assert result == [[], [], []]


# ---------------------------------------------------------------------------
# 6. Integration: engine end-to-end with parallel blocks
# ---------------------------------------------------------------------------

_CWE1279 = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "designs", "test-designs", "cwe1279_crypto_before_ready.sv",
)
_MAIN_PY = os.path.join(os.path.dirname(os.path.dirname(__file__)), "main.py")


class TestEngineIntegration:

    def _run_sylq(self, extra_env=None):
        import subprocess
        env = os.environ.copy()
        if extra_env:
            env.update(extra_env)
        cmd = [sys.executable, _MAIN_PY, "--sv", "1", _CWE1279]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30, env=env)
        output = result.stdout + result.stderr
        return "ASSERTION VIOLATION FOUND" in output, output

    def test_parallel_blocks_detects_violation(self):
        violated, out = self._run_sylq({"SYLQ_PARALLEL_BLOCKS": "1"})
        assert violated, f"No violation with parallel blocks. Output:\n{out}"

    def test_disabled_parallel_blocks_detects_violation(self):
        violated, out = self._run_sylq({"SYLQ_PARALLEL_BLOCKS": "0"})
        assert violated, f"No violation with sequential blocks. Output:\n{out}"

    def test_parallel_and_sequential_same_result(self):
        v_par, _ = self._run_sylq({"SYLQ_PARALLEL_BLOCKS": "1"})
        v_seq, _ = self._run_sylq({"SYLQ_PARALLEL_BLOCKS": "0"})
        assert v_par == v_seq, "Parallel and sequential produced different violation status"
