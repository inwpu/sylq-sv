"""
Unit tests for T-01 fix: multi-cycle register state propagation.

Tests verify that _build_ite_cycle_store correctly encodes all feasible
cycle-N end states into an ITE expression for cycle N+1, rather than
picking only the first merged path (the pre-fix behaviour).

Run with:
    source venv312/bin/activate
    python -m pytest testing/test_t01_multicycle_advance.py -v
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
from z3 import BitVec, BitVecVal, And, If, Solver, sat, is_expr, simplify

from engine.execution_engine import ExecutionEngine


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _w(n: int, width: int = 8):
    """Shorthand: concrete Z3 bitvector value."""
    return BitVecVal(n, width)


def _sym(name: str, width: int = 8):
    """Shorthand: fresh symbolic bitvector."""
    return BitVec(name, width)


def _sat(constraints: list) -> bool:
    s = Solver()
    for c in constraints:
        s.add(c)
    return s.check() == sat


# ---------------------------------------------------------------------------
# _build_ite_cycle_store tests
# ---------------------------------------------------------------------------

class TestBuildIteCycleStore:

    def test_empty_paths_returns_empty(self):
        result = ExecutionEngine._build_ite_cycle_store([], reg_decls={"r"})
        assert result == {}

    def test_single_path_returned_directly(self):
        """Single path: store carried verbatim (identical to pre-fix behaviour)."""
        r_val = _w(0xAB)
        paths = [{"pc": [], "store": {"r": r_val, "inp": _sym("inp")}}]
        result = ExecutionEngine._build_ite_cycle_store(paths, reg_decls={"r"})
        assert "r" in result
        assert str(result["r"]) == str(r_val)

    def test_single_path_non_reg_excluded(self):
        """Non-register signals must NOT appear in the combined store."""
        paths = [{"pc": [], "store": {"r": _w(1), "inp": _sym("inp")}}]
        result = ExecutionEngine._build_ite_cycle_store(paths, reg_decls={"r"})
        assert "inp" not in result

    def test_two_paths_produce_ite(self):
        """Two paths with different register values must yield an ITE expression."""
        sel = _sym("sel", 1)
        paths = [
            {"pc": [sel == 1],  "store": {"r": _w(0xAB)}},
            {"pc": [sel == 0],  "store": {"r": _w(0x00)}},
        ]
        result = ExecutionEngine._build_ite_cycle_store(paths, reg_decls={"r"})
        r_expr = result["r"]

        # The expression must be a Z3 expression (not a plain int / BitVecVal).
        assert is_expr(r_expr), "Expected a Z3 expression, got plain value"

        # When sel=1: r must equal 0xAB
        assert _sat([sel == 1, r_expr == _w(0xAB)])
        assert not _sat([sel == 1, r_expr == _w(0x00)])

        # When sel=0: r must equal 0x00
        assert _sat([sel == 0, r_expr == _w(0x00)])
        assert not _sat([sel == 0, r_expr == _w(0xAB)])

    def test_three_paths_all_reachable(self):
        """All three paths' register values must be reachable from the ITE result."""
        a = _sym("a", 2)
        paths = [
            {"pc": [a == 0], "store": {"r": _w(10)}},
            {"pc": [a == 1], "store": {"r": _w(20)}},
            {"pc": [a == 2], "store": {"r": _w(30)}},
        ]
        result = ExecutionEngine._build_ite_cycle_store(paths, reg_decls={"r"})
        r_expr = result["r"]

        assert _sat([a == 0, r_expr == _w(10)])
        assert _sat([a == 1, r_expr == _w(20)])
        assert _sat([a == 2, r_expr == _w(30)])

        # Each path must be exclusive under its own PC.
        assert not _sat([a == 0, r_expr == _w(20)])
        assert not _sat([a == 1, r_expr == _w(10)])

    def test_identical_values_no_ite(self):
        """If both paths produce the same register value, no ITE is needed."""
        sel = _sym("sel", 1)
        paths = [
            {"pc": [sel == 1], "store": {"r": _w(5)}},
            {"pc": [sel == 0], "store": {"r": _w(5)}},
        ]
        result = ExecutionEngine._build_ite_cycle_store(paths, reg_decls={"r"})
        r_expr = result["r"]
        # Must simplify to the concrete value 5.
        simplified = simplify(r_expr)
        assert str(simplified) == "5", f"Expected '5', got '{simplified}'"

    def test_empty_pc_path_used_as_unconditional_base(self):
        """A path with empty PC is unconditionally reachable and becomes the base."""
        sel = _sym("sel", 1)
        paths = [
            {"pc": [sel == 1], "store": {"r": _w(0xFF)}},
            {"pc": [],         "store": {"r": _w(0x00)}},  # unconditional fallback
        ]
        result = ExecutionEngine._build_ite_cycle_store(paths, reg_decls={"r"})
        r_expr = result["r"]

        # When sel=1: ITE picks 0xFF.
        assert _sat([sel == 1, r_expr == _w(0xFF)])
        # When sel=0 (empty-PC path applies as else): 0x00.
        assert _sat([sel == 0, r_expr == _w(0x00)])

    def test_multiple_registers_encoded_independently(self):
        """ITE encoding must be applied independently for each register."""
        sel = _sym("sel", 1)
        paths = [
            {"pc": [sel == 1], "store": {"r1": _w(1), "r2": _w(10)}},
            {"pc": [sel == 0], "store": {"r1": _w(0), "r2": _w(20)}},
        ]
        result = ExecutionEngine._build_ite_cycle_store(paths, reg_decls={"r1", "r2"})

        # r1: 1 when sel=1, 0 when sel=0
        assert _sat([sel == 1, result["r1"] == _w(1)])
        assert _sat([sel == 0, result["r1"] == _w(0)])

        # r2: 10 when sel=1, 20 when sel=0
        assert _sat([sel == 1, result["r2"] == _w(10)])
        assert _sat([sel == 0, result["r2"] == _w(20)])

    def test_non_reg_signals_absent(self):
        """Input wires must never appear in the combined store."""
        sel = _sym("sel", 1)
        paths = [
            {"pc": [sel == 1], "store": {"r": _w(1), "wire_a": _sym("wa"), "wire_b": _sym("wb")}},
            {"pc": [sel == 0], "store": {"r": _w(0), "wire_a": _sym("wa2"), "wire_b": _sym("wb2")}},
        ]
        result = ExecutionEngine._build_ite_cycle_store(paths, reg_decls={"r"})
        assert "wire_a" not in result
        assert "wire_b" not in result
        assert "r" in result

    def test_capped_paths_still_covers_collected_range(self):
        """Even when fewer than all paths are collected, the ITE covers those collected."""
        sel = _sym("sel", 8)
        # Simulate 5 paths; only first 3 would be collected if cap=3
        paths = [
            {"pc": [sel == i], "store": {"r": _w(i * 10)}}
            for i in range(5)
        ][:3]  # simulate the cap
        result = ExecutionEngine._build_ite_cycle_store(paths, reg_decls={"r"})
        r_expr = result["r"]

        assert _sat([sel == 0, r_expr == _w(0)])
        assert _sat([sel == 1, r_expr == _w(10)])
        assert _sat([sel == 2, r_expr == _w(20)])


# ---------------------------------------------------------------------------
# Regression: pre-fix behaviour would fail two_paths test
# ---------------------------------------------------------------------------

class TestPreFixRegression:

    def test_first_path_only_misses_second_state(self):
        """Demonstrate what the pre-fix code did: only first path's value carried."""
        sel = _sym("sel", 1)
        paths = [
            {"pc": [sel == 1], "store": {"r": _w(0xAB)}},  # first path
            {"pc": [sel == 0], "store": {"r": _w(0x00)}},  # second path (was dropped)
        ]
        # Pre-fix: would only use paths[0]["store"]["r"] = 0xAB
        pre_fix_r = paths[0]["store"]["r"]

        # Pre-fix value is concrete 0xAB — it cannot represent 0x00.
        assert not _sat([pre_fix_r == _w(0x00)]), \
            "Pre-fix value incorrectly satisfies second-path constraint"

        # Post-fix ITE CAN represent both.
        result = ExecutionEngine._build_ite_cycle_store(paths, reg_decls={"r"})
        assert _sat([sel == 0, result["r"] == _w(0x00)]), \
            "ITE result must satisfy second-path constraint"
