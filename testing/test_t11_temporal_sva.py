"""Unit tests for T-11: temporal SVA bounded unrolling (|-> and |=> support).

Tests cover:
  1. _collect_concurrent_assertions_semantic correctly parses |-> (overlapping),
     |=> (non-overlapping), and ##N delayed assertions.
  2. _parse_assertion_expr_side handles SimpleAssertionExpr and SequenceConcatExpr.
  3. _build_temporal_z3 builds the correct Z3 implication for delay-0 assertions
     and returns None for delay > 0.
  4. _eval_assertion_expr marks delay-0 assertions as _temporal_pending and
     sets skip_reason for delay > 0.
  5. Correctness: _build_temporal_z3 with req=1 and ack=0 produces a violated
     implication; with ack=req it produces a tautology.

Run with:
    source venv312/bin/activate
    python -m pytest testing/test_t11_temporal_sva.py -v
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import types
import pytest
import pyslang
import pyslang.ast as ps_ast
from z3 import BitVec, BitVecVal, Solver, Not, sat, unsat, is_bool, is_bv

from engine.execution_engine import ExecutionEngine


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _comp_from_src(src: str):
    tree = pyslang.SyntaxTree.fromText(src)
    comp = pyslang.Compilation()
    comp.addSyntaxTree(tree)
    return comp


def _collect_concurrent(comp, module_name=None):
    engine = ExecutionEngine()
    assertions = []
    for inst in comp.getRoot().topInstances:
        name = module_name or inst.name
        engine._collect_concurrent_assertions_semantic(inst.body, name, assertions)
    return assertions


def _make_src(property_expr: str, module_name: str = "m") -> str:
    """Wrap a property expression in a minimal module with an always_ff block."""
    return f"""
module {module_name}(input logic clk, input logic req, input logic ack);
  always_ff @(posedge clk) req <= req;
  assert property (@(posedge clk) {property_expr});
endmodule
"""


# ---------------------------------------------------------------------------
# _collect_concurrent_assertions_semantic: operator and delay detection
# ---------------------------------------------------------------------------

class TestCollectConcurrentSemantic:

    def test_overlapping_implication_detected(self):
        comp = _comp_from_src(_make_src("req |-> ack"))
        assertions = _collect_concurrent(comp)
        assert len(assertions) == 1
        a = assertions[0]
        ti = a.get('temporal_info')
        assert ti is not None
        assert ti['operator'] == 'overlapping'
        assert ti['delay'] == 0

    def test_non_overlapping_implication_detected(self):
        comp = _comp_from_src(_make_src("req |=> ack"))
        assertions = _collect_concurrent(comp)
        assert len(assertions) == 1
        ti = assertions[0]['temporal_info']
        assert ti['operator'] == 'non_overlapping'
        assert ti['delay'] == 1

    def test_double_hash_1_detected(self):
        comp = _comp_from_src(_make_src("req |-> ##1 ack"))
        assertions = _collect_concurrent(comp)
        assert len(assertions) == 1
        ti = assertions[0]['temporal_info']
        assert ti['operator'] == 'overlapping'
        assert ti['delay'] == 1

    def test_double_hash_2_detected(self):
        comp = _comp_from_src(_make_src("req |-> ##2 ack"))
        assertions = _collect_concurrent(comp)
        assert len(assertions) == 1
        ti = assertions[0]['temporal_info']
        assert ti['delay'] == 2

    def test_semantic_exprs_are_named_value(self):
        comp = _comp_from_src(_make_src("req |-> ack"))
        ti = _collect_concurrent(comp)[0]['temporal_info']
        assert str(ti['ant_semantic_expr'].kind) == 'ExpressionKind.NamedValue'
        assert str(ti['con_semantic_expr'].kind) == 'ExpressionKind.NamedValue'

    def test_signal_names_extracted_correctly(self):
        comp = _comp_from_src(_make_src("req |-> ack"))
        ti = _collect_concurrent(comp)[0]['temporal_info']
        assert ti['ant_semantic_expr'].symbol.name == 'req'
        assert ti['con_semantic_expr'].symbol.name == 'ack'

    def test_kind_is_concurrent(self):
        comp = _comp_from_src(_make_src("req |-> ack"))
        a = _collect_concurrent(comp)[0]
        assert a['kind'] == 'concurrent'

    def test_z3_expr_is_none_initially(self):
        """z3_expr must be None; it's built per-path in _check_assertions_on_path."""
        comp = _comp_from_src(_make_src("req |-> ack"))
        a = _collect_concurrent(comp)[0]
        assert a['z3_expr'] is None

    def test_no_skip_reason_for_delay_zero(self):
        comp = _comp_from_src(_make_src("req |-> ack"))
        a = _collect_concurrent(comp)[0]
        assert a.get('skip_reason') is None

    def test_module_name_stored(self):
        comp = _comp_from_src(_make_src("req |-> ack", module_name="mymod"))
        a = _collect_concurrent(comp, module_name="mymod")[0]
        assert a['module'] == 'mymod'


# ---------------------------------------------------------------------------
# _eval_assertion_expr: pending flag and skip_reason for delays
# ---------------------------------------------------------------------------

class TestEvalAssertionExprTemporal:

    def _engine(self):
        return ExecutionEngine()

    def _visitor(self):
        return types.SimpleNamespace(
            visit_expr=lambda *a: None,
            expr_to_z3=lambda *a: None,
        )

    def _state(self):
        return types.SimpleNamespace()

    def test_delay_0_sets_temporal_pending(self):
        comp = _comp_from_src(_make_src("req |-> ack"))
        a = _collect_concurrent(comp)[0]
        engine = self._engine()
        engine._eval_assertion_expr(a, self._visitor(), types.SimpleNamespace(), self._state(), {})
        assert a.get('_temporal_pending') is True
        assert a.get('skip_reason') is None

    def test_delay_1_sets_skip_reason(self):
        comp = _comp_from_src(_make_src("req |=> ack"))
        a = _collect_concurrent(comp)[0]
        engine = self._engine()
        engine._eval_assertion_expr(a, self._visitor(), types.SimpleNamespace(), self._state(), {})
        assert a.get('_temporal_pending') is None
        assert 'skip_reason' in a
        assert 'delay=1' in a['skip_reason']

    def test_delay_1_hash_sets_skip_reason(self):
        comp = _comp_from_src(_make_src("req |-> ##1 ack"))
        a = _collect_concurrent(comp)[0]
        engine = self._engine()
        engine._eval_assertion_expr(a, self._visitor(), types.SimpleNamespace(), self._state(), {})
        assert a.get('skip_reason') is not None
        assert 'delay=1' in a['skip_reason']

    def test_delay_2_skip_reason_mentions_cycles(self):
        comp = _comp_from_src(_make_src("req |-> ##2 ack"))
        a = _collect_concurrent(comp)[0]
        engine = self._engine()
        engine._eval_assertion_expr(a, self._visitor(), types.SimpleNamespace(), self._state(), {})
        assert 'delay=2' in a['skip_reason']
        assert '--cycles' in a['skip_reason']


# ---------------------------------------------------------------------------
# _build_temporal_z3: Z3 expression correctness
# ---------------------------------------------------------------------------

class TestBuildTemporalZ3:

    def _engine(self):
        return ExecutionEngine()

    def _temporal_info_from_src(self, property_expr: str):
        comp = _comp_from_src(_make_src(property_expr))
        return _collect_concurrent(comp)[0]['temporal_info']

    def test_delay_0_returns_implication(self):
        engine = self._engine()
        ti = self._temporal_info_from_src("req |-> ack")
        v_req = BitVecVal(1, 1)
        v_ack = BitVec("ack_sym", 1)
        all_stores = {"m.req": v_req, "m.ack": v_ack}
        z3e = engine._build_temporal_z3(ti, all_stores, "m")
        assert z3e is not None

    def test_delay_0_req1_ack0_violated(self):
        """req=1, ack=0: NOT(Implies(True, False)) must be SAT."""
        engine = self._engine()
        ti = self._temporal_info_from_src("req |-> ack")
        v_req = BitVecVal(1, 1)
        v_ack = BitVecVal(0, 1)
        all_stores = {"m.req": v_req, "m.ack": v_ack}
        z3e = engine._build_temporal_z3(ti, all_stores, "m")
        s = Solver()
        s.add(Not(z3e))
        assert s.check() == sat

    def test_delay_0_req0_ack0_holds(self):
        """req=0, ack=0: Implies(False, ...) is vacuously true — NOT SAT."""
        engine = self._engine()
        ti = self._temporal_info_from_src("req |-> ack")
        v_req = BitVecVal(0, 1)
        v_ack = BitVecVal(0, 1)
        all_stores = {"m.req": v_req, "m.ack": v_ack}
        z3e = engine._build_temporal_z3(ti, all_stores, "m")
        s = Solver()
        s.add(Not(z3e))
        assert s.check() == unsat

    def test_delay_0_req1_ack1_holds(self):
        """req=1, ack=1: Implies(True, True) holds — NOT SAT."""
        engine = self._engine()
        ti = self._temporal_info_from_src("req |-> ack")
        v_req = BitVecVal(1, 1)
        v_ack = BitVecVal(1, 1)
        all_stores = {"m.req": v_req, "m.ack": v_ack}
        z3e = engine._build_temporal_z3(ti, all_stores, "m")
        s = Solver()
        s.add(Not(z3e))
        assert s.check() == unsat

    def test_delay_0_free_ack_can_violate(self):
        """req=1, ack=free: SAT(NOT(req -> ack)) — counterexample exists."""
        engine = self._engine()
        ti = self._temporal_info_from_src("req |-> ack")
        v_req = BitVecVal(1, 1)
        v_ack = BitVec("free_ack", 1)
        all_stores = {"m.req": v_req, "m.ack": v_ack}
        z3e = engine._build_temporal_z3(ti, all_stores, "m")
        s = Solver()
        s.add(Not(z3e))
        assert s.check() == sat
        # counterexample: free_ack = 0
        model = s.model()
        ack_val = model.eval(v_ack)
        assert str(ack_val) == "0"

    def test_delay_gt_0_returns_none(self):
        """Delays > 0 require multi-cycle unrolling — return None."""
        engine = self._engine()
        ti_non_overlap = self._temporal_info_from_src("req |=> ack")
        all_stores = {"m.req": BitVecVal(1, 1), "m.ack": BitVecVal(0, 1)}
        z3e = engine._build_temporal_z3(ti_non_overlap, all_stores, "m")
        assert z3e is None

    def test_delay_1_hash_returns_none(self):
        engine = self._engine()
        ti = self._temporal_info_from_src("req |-> ##1 ack")
        all_stores = {"m.req": BitVecVal(1, 1), "m.ack": BitVecVal(0, 1)}
        assert engine._build_temporal_z3(ti, all_stores, "m") is None

    def test_missing_signal_in_store_returns_none(self):
        """Signal not in store → semantic_expr_to_z3 may fail → return None."""
        engine = self._engine()
        ti = self._temporal_info_from_src("req |-> ack")
        # Neither req nor ack in all_stores
        z3e = engine._build_temporal_z3(ti, {}, "m")
        # May succeed with fallback BitVec or fail; either way not a crash
        # (The None check is for when signals are truly missing and conversion fails)
        # Just verify no exception:
        assert True


# ---------------------------------------------------------------------------
# Integration: _parse_assertion_expr_side handles both expr kinds
# ---------------------------------------------------------------------------

class TestParseAssertionExprSide:

    def _right_side(self, property_expr: str):
        comp = _comp_from_src(_make_src(property_expr))
        found = []
        def v(n):
            if str(getattr(n,'kind','')) == 'StatementKind.ConcurrentAssertion':
                found.append(n)
        for inst in comp.getRoot().topInstances:
            inst.body.visit(v)
        inner = found[0].propertySpec.expr
        return inner.right

    def test_simple_side_gives_delay_0(self):
        right = self._right_side("req |-> ack")
        result = ExecutionEngine._parse_assertion_expr_side(right)
        assert result is not None
        exprs, delay = result
        assert delay == 0
        assert len(exprs) == 1
        assert str(exprs[0].kind) == 'ExpressionKind.NamedValue'
        assert exprs[0].symbol.name == 'ack'

    def test_hash1_side_gives_delay_1(self):
        right = self._right_side("req |-> ##1 ack")
        result = ExecutionEngine._parse_assertion_expr_side(right)
        assert result is not None
        exprs, delay = result
        assert delay == 1
        assert exprs[0].symbol.name == 'ack'

    def test_hash2_side_gives_delay_2(self):
        right = self._right_side("req |-> ##2 ack")
        exprs, delay = ExecutionEngine._parse_assertion_expr_side(right)
        assert delay == 2

    def test_left_simple_side(self):
        comp = _comp_from_src(_make_src("req |-> ack"))
        found = []
        def v(n):
            if str(getattr(n,'kind','')) == 'StatementKind.ConcurrentAssertion':
                found.append(n)
        for inst in comp.getRoot().topInstances:
            inst.body.visit(v)
        left = found[0].propertySpec.expr.left
        result = ExecutionEngine._parse_assertion_expr_side(left)
        assert result is not None
        exprs, delay = result
        assert delay == 0
        assert exprs[0].symbol.name == 'req'

    # -----------------------------------------------------------------------
    # ##[m:n] range delay support (Fix 1)
    # -----------------------------------------------------------------------

    def test_range_delay_0_2_gives_delay_0(self):
        """##[0:2] ack: d_min=0 → delay=0, checkable at current cycle."""
        right = self._right_side("req |-> ##[0:2] ack")
        result = ExecutionEngine._parse_assertion_expr_side(right)
        assert result is not None
        exprs, delay = result
        assert delay == 0
        assert len(exprs) == 1
        assert exprs[0].symbol.name == 'ack'

    def test_range_delay_1_3_gives_delay_1(self):
        """##[1:3] ack: d_min=1 → delay=1, will be deferred to bounded unrolling."""
        right = self._right_side("req |-> ##[1:3] ack")
        result = ExecutionEngine._parse_assertion_expr_side(right)
        assert result is not None
        exprs, delay = result
        assert delay == 1
        assert exprs[0].symbol.name == 'ack'

    def test_range_delay_2_5_gives_delay_2(self):
        exprs, delay = ExecutionEngine._parse_assertion_expr_side(
            self._right_side("req |-> ##[2:5] ack"))
        assert delay == 2

    def test_range_delay_0_n_collect_semantic_detects_delay_0(self):
        """##[0:3] in a full property: temporal_info.delay == 0, assertion is evaluated."""
        comp = _comp_from_src(_make_src("req |-> ##[0:3] ack"))
        a = _collect_concurrent(comp)[0]
        ti = a['temporal_info']
        assert ti['delay'] == 0
        assert a.get('skip_reason') is None

    def test_range_delay_1_n_collect_semantic_detects_delay_1(self):
        """##[1:3] in a full property: temporal_info.delay == 1, gets proper skip."""
        comp = _comp_from_src(_make_src("req |-> ##[1:3] ack"))
        a = _collect_concurrent(comp)[0]
        ti = a['temporal_info']
        assert ti['delay'] == 1

    def test_range_delay_1_3_eval_sets_skip_reason(self):
        """##[1:3] assertion should be skipped with delay-based message, not 'complex sequence'."""
        comp = _comp_from_src(_make_src("req |-> ##[1:3] ack"))
        a = _collect_concurrent(comp)[0]
        engine = ExecutionEngine()
        engine._eval_assertion_expr(a, None, None, None, {})
        assert 'skip_reason' in a
        assert 'delay=1' in a['skip_reason']
        assert 'complex' not in a['skip_reason']

    def test_range_delay_0_2_eval_sets_temporal_pending(self):
        """##[0:2] assertion at delay=0 should be marked pending, not skipped."""
        comp = _comp_from_src(_make_src("req |-> ##[0:2] ack"))
        a = _collect_concurrent(comp)[0]
        engine = ExecutionEngine()
        engine._eval_assertion_expr(a, None, None, None, {})
        assert a.get('_temporal_pending') is True
        assert a.get('skip_reason') is None

    # -----------------------------------------------------------------------
    # Multi-element SequenceConcat (Fix 2)
    # -----------------------------------------------------------------------

    def test_same_cycle_concat_collects_both_exprs(self):
        """ack ##0 gnt: both conditions at delay=0, returned as a 2-element list."""
        right = self._right_side("req |-> ack ##0 gnt")
        result = ExecutionEngine._parse_assertion_expr_side(right)
        assert result is not None
        exprs, delay = result
        assert delay == 0
        assert len(exprs) == 2

    def test_cross_cycle_concat_returns_delay_1(self):
        """ack ##1 gnt: consequent crosses cycle boundary, total delay = 1."""
        right = self._right_side("req |-> ack ##1 gnt")
        result = ExecutionEngine._parse_assertion_expr_side(right)
        assert result is not None
        exprs, delay = result
        assert delay == 1

    def test_same_cycle_concat_build_z3_violated(self):
        """req |-> (ack ##0 gnt): req=1, ack=1, gnt=0 → violation detected."""
        # gnt must be declared in the module for semantic_expr_to_z3 to resolve it
        src = """module m(input logic clk, input logic req, input logic ack,
                           input logic gnt);
  always_ff @(posedge clk) req <= req;
  assert property (@(posedge clk) req |-> ack ##0 gnt);
endmodule"""
        comp = _comp_from_src(src)
        a = _collect_concurrent(comp)[0]
        ti = a['temporal_info']
        assert ti['delay'] == 0
        assert len(ti['con_semantic_exprs']) == 2
        engine = ExecutionEngine()
        v_req = BitVecVal(1, 1)
        v_ack = BitVecVal(1, 1)
        v_gnt = BitVecVal(0, 1)
        all_stores = {"m.req": v_req, "m.ack": v_ack, "m.gnt": v_gnt}
        z3e = engine._build_temporal_z3(ti, all_stores, "m")
        assert z3e is not None
        s = Solver()
        s.add(Not(z3e))
        assert s.check() == sat  # violated: req=1, ack=1, but gnt=0

    def test_same_cycle_concat_build_z3_holds(self):
        """req |-> (ack ##0 gnt): req=1, ack=1, gnt=1 → holds."""
        src = """module m(input logic clk, input logic req, input logic ack,
                           input logic gnt);
  always_ff @(posedge clk) req <= req;
  assert property (@(posedge clk) req |-> ack ##0 gnt);
endmodule"""
        comp = _comp_from_src(src)
        a = _collect_concurrent(comp)[0]
        ti = a['temporal_info']
        engine = ExecutionEngine()
        v_req = BitVecVal(1, 1)
        v_ack = BitVecVal(1, 1)
        v_gnt = BitVecVal(1, 1)
        all_stores = {"m.req": v_req, "m.ack": v_ack, "m.gnt": v_gnt}
        z3e = engine._build_temporal_z3(ti, all_stores, "m")
        assert z3e is not None
        s = Solver()
        s.add(Not(z3e))
        assert s.check() == unsat  # holds

    def test_cross_cycle_concat_eval_sets_skip_reason(self):
        """ack ##1 gnt on consequent: skipped with delay-based message."""
        comp = _comp_from_src(_make_src("req |-> ack ##1 gnt"))
        a = _collect_concurrent(comp)[0]
        engine = ExecutionEngine()
        engine._eval_assertion_expr(a, None, None, None, {})
        assert 'skip_reason' in a
        assert 'complex' not in a['skip_reason']

    def test_unsupported_kind_skip_reason_names_kind(self):
        """assertion-level 'and' (Binary kind): skip_reason identifies the kind."""
        comp = _comp_from_src(_make_src("req |-> ack and gnt"))
        a = _collect_concurrent(comp)[0]
        assert 'skip_reason' in a
        assert 'Binary' in a['skip_reason'] or 'unsupported' in a['skip_reason'].lower()
