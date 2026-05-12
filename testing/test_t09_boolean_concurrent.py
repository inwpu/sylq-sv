"""Unit tests for T-09: pure boolean concurrent SVA assertions (no |->).

Tests cover:
  1. Tautology design: assert property (@(posedge clk) expr) that is always true
     → SylQ-SV reports NO VIOLATION (was SKIPPED before T-09 fix)
  2. Violation design: assert property (@(posedge clk) valid) where valid is
     unconstrained → SylQ-SV reports ASSERTION VIOLATION FOUND
  3. Unit: _collect_concurrent_assertions_semantic recognizes SimpleAssertionExpr
     and produces temporal_info with operator='boolean'
  4. Unit: _build_temporal_z3 evaluates operator='boolean' to a Z3 bool expression

Run with:
    source venv312/bin/activate
    python -m pytest testing/test_t09_boolean_concurrent.py -v
"""

import sys
import os
import subprocess
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest

_DESIGNS = os.path.join(os.path.dirname(os.path.dirname(__file__)), "designs", "test-designs")
_MAIN_PY = os.path.join(os.path.dirname(os.path.dirname(__file__)), "main.py")

_TAUTOLOGY = os.path.join(_DESIGNS, "t09_p28_jtag_tautology.sv")
_VIOLATION  = os.path.join(_DESIGNS, "t09_boolean_violation.sv")


def _run_sylq(sv_file, timeout=30):
    result = subprocess.run(
        [sys.executable, _MAIN_PY, "--sv", "1", sv_file],
        capture_output=True, text=True, timeout=timeout,
    )
    output = result.stdout + result.stderr
    return output


# ---------------------------------------------------------------------------
# 1. Integration: tautology design — should pass (no violation, not SKIPPED)
# ---------------------------------------------------------------------------

class TestTautologyDesign:

    def test_tautology_no_violation(self):
        out = _run_sylq(_TAUTOLOGY)
        assert "ASSERTION VIOLATION" not in out, f"Unexpected violation:\n{out}"
        assert "All paths explored, no violations" in out, f"Expected clean pass:\n{out}"

    def test_tautology_not_skipped(self):
        out = _run_sylq(_TAUTOLOGY)
        # The assertion must be verified, not skipped
        assert "SKIPPED" not in out or "0 SKIPPED" in out, (
            f"Assertion was skipped (T-09 not applied):\n{out}"
        )

    def test_tautology_assertion_verified(self):
        out = _run_sylq(_TAUTOLOGY)
        assert "Assertions verified: 1" in out, f"Expected 1 verified assertion:\n{out}"


# ---------------------------------------------------------------------------
# 2. Integration: violation design — must find the violation
# ---------------------------------------------------------------------------

class TestViolationDesign:

    def test_violation_detected(self):
        out = _run_sylq(_VIOLATION)
        assert "ASSERTION VIOLATION FOUND" in out, f"Expected violation:\n{out}"

    def test_violation_not_skipped(self):
        out = _run_sylq(_VIOLATION)
        assert "SKIPPED" not in out or "0 SKIPPED" in out, (
            f"Assertion was skipped:\n{out}"
        )


# ---------------------------------------------------------------------------
# 3. Unit: _collect_concurrent_assertions_semantic — SimpleAssertionExpr handling
# ---------------------------------------------------------------------------

class TestCollectConcurrentAssertionsSemantic:

    def _make_stub_simple_assertion_expr(self, inner_expr):
        """Minimal stub matching the pyslang SimpleAssertionExpr interface."""
        node = types.SimpleNamespace(
            kind=type('K', (), {'__str__': lambda s: 'StatementKind.ConcurrentAssertion'})(),
            sourceRange=None,
        )
        simple_expr = types.SimpleNamespace(
            kind=type('K', (), {'__str__': lambda s: 'AssertionExprKind.Simple'})(),
            expr=inner_expr,
        )
        prop_spec = types.SimpleNamespace(expr=simple_expr)
        node.propertySpec = prop_spec
        return node

    def test_simple_expr_produces_boolean_operator(self):
        """SimpleAssertionExpr is collected with operator='boolean'."""
        from engine.execution_engine import ExecutionEngine

        inner_expr = types.SimpleNamespace(kind="ExpressionKind.BinaryOp")
        node = self._make_stub_simple_assertion_expr(inner_expr)

        assertions_list = []

        class _FakeBody:
            def visit(self, fn):
                fn(node)

        engine = object.__new__(ExecutionEngine)
        engine._collect_concurrent_assertions_semantic(_FakeBody(), "mymod", assertions_list)

        assert len(assertions_list) == 1
        entry = assertions_list[0]
        assert 'temporal_info' in entry, f"Expected temporal_info; got: {entry}"
        assert entry['temporal_info']['operator'] == 'boolean'
        assert entry['temporal_info']['delay'] == 0
        assert entry['temporal_info']['ant_semantic_expr'] is None
        assert entry['temporal_info']['con_semantic_expr'] is inner_expr

    def test_simple_expr_no_inner_produces_skip(self):
        """SimpleAssertionExpr with no .expr field is skipped gracefully."""
        from engine.execution_engine import ExecutionEngine

        node = types.SimpleNamespace(
            kind=type('K', (), {'__str__': lambda s: 'StatementKind.ConcurrentAssertion'})(),
            sourceRange=None,
        )
        simple_expr = types.SimpleNamespace(
            kind=type('K', (), {'__str__': lambda s: 'AssertionExprKind.Simple'})(),
        )
        # No .expr attribute
        prop_spec = types.SimpleNamespace(expr=simple_expr)
        node.propertySpec = prop_spec

        assertions_list = []

        class _FakeBody:
            def visit(self, fn):
                fn(node)

        engine = object.__new__(ExecutionEngine)
        engine._collect_concurrent_assertions_semantic(_FakeBody(), "mymod", assertions_list)

        assert len(assertions_list) == 1
        assert 'skip_reason' in assertions_list[0]


# ---------------------------------------------------------------------------
# 4. Unit: _build_temporal_z3 with operator='boolean'
# ---------------------------------------------------------------------------

class TestBuildTemporalZ3Boolean:

    def _make_engine(self):
        from engine.execution_engine import ExecutionEngine
        return object.__new__(ExecutionEngine)

    def test_boolean_true_returns_true_expr(self):
        """operator='boolean' with a Z3-true expression returns a satisfiable Z3 bool."""
        from z3 import BitVec, BitVecVal, is_bool, Solver, sat

        engine = self._make_engine()

        # Stub con_semantic_expr — we need semantic_expr_to_z3 to succeed.
        # Easiest: mock by using a pre-built Z3 value.  Patch the helper.
        from helpers import rvalue_to_z3 as r2z3
        orig = r2z3.semantic_expr_to_z3

        x = BitVec("x_bool_test", 8)
        # Expression: x > 0 — satisfiable but not always true
        import z3 as _z3
        def _fake_setz3(expr, store, module_name):
            return x > BitVecVal(0, 8)

        r2z3.semantic_expr_to_z3 = _fake_setz3
        try:
            temporal_info = {
                'operator': 'boolean',
                'delay': 0,
                'ant_semantic_expr': None,
                'con_semantic_expr': object(),  # placeholder
            }
            result = engine._build_temporal_z3(temporal_info, {}, "m")
            assert result is not None
            s = Solver()
            s.add(_z3.Not(result))  # try to violate
            assert s.check() == sat  # can be violated — x == 0
        finally:
            r2z3.semantic_expr_to_z3 = orig

    def test_boolean_no_con_expr_returns_none(self):
        engine = self._make_engine()
        temporal_info = {
            'operator': 'boolean',
            'delay': 0,
            'ant_semantic_expr': None,
            'con_semantic_expr': None,
        }
        result = engine._build_temporal_z3(temporal_info, {}, "m")
        assert result is None

    def test_boolean_delay_nonzero_returns_none(self):
        engine = self._make_engine()
        temporal_info = {
            'operator': 'boolean',
            'delay': 2,
            'ant_semantic_expr': None,
            'con_semantic_expr': object(),
        }
        result = engine._build_temporal_z3(temporal_info, {}, "m")
        assert result is None
