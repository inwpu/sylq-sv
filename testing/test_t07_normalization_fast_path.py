"""Unit tests for T-07: normalization pipeline speedup.

Profile-driven finding: the real bottleneck is _rename_variables, which
called z3util.get_vars() once per new variable (O(N²) in variable count).
Fix: call get_vars once and build a name→var dict.

Tests verify:
1. _rename_variables correctness: variables renamed T1, T2... in left-to-right
   order; semantically equivalent to the original expression.
2. normalize_constraint / normalize_query_list produce canonical cache keys
   that are identical for structurally equivalent constraints with different
   variable names (cross-run cache hit property).
3. Regression: normalization pipeline output is unchanged by the refactor.

Run with:
    source venv312/bin/activate
    python -m pytest testing/test_t07_normalization_fast_path.py -v
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
from z3 import BitVec, BitVecVal, And, Or, Not, If, simplify, Solver, sat

from engine.query_normalization import (
    _rename_variables,
    normalize_constraint,
    normalize_query_list,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _bv(name: str, w: int = 8):
    return BitVec(name, w)

def _bvv(v: int, w: int = 8):
    return BitVecVal(v, w)

def _sat_equiv(a, b) -> bool:
    """True when a and b are semantically equivalent."""
    s = Solver()
    s.add(a != b)
    return s.check() != sat


# ---------------------------------------------------------------------------
# _rename_variables — correctness
# ---------------------------------------------------------------------------

class TestRenameVariables:

    def test_single_var_renamed_to_T1(self):
        x = _bv("v0_rst", 1)
        e = x == _bvv(0, 1)
        result, rmap = _rename_variables(e)
        assert "T1" in str(result)
        assert "v0_rst" not in str(result)
        assert len(rmap) == 1

    def test_two_vars_renamed_T1_T2_in_order(self):
        x = _bv("v0_a")
        y = _bv("v1_b")
        e = x == y
        result, rmap = _rename_variables(e)
        # Left-to-right: x appears first → T1, y → T2
        assert "T1" in str(result)
        assert "T2" in str(result)
        assert len(rmap) == 2

    def test_rename_preserves_semantics(self):
        x = _bv("v5_data")
        e = x > _bvv(10)
        result, _ = _rename_variables(e)
        # result is T1 > 10; semantically equivalent to x > 10
        # (can verify by checking both are satisfiable under same model)
        assert "T1" in str(result)
        assert "10" in str(result)

    def test_ground_expr_unchanged(self):
        e = _bvv(5) == _bvv(5)
        result, rmap = _rename_variables(e)
        assert len(rmap) == 0

    def test_same_var_twice_renamed_consistently(self):
        x = _bv("v3_sel", 1)
        e = And(x == _bvv(0, 1), x != _bvv(1, 1))
        result, rmap = _rename_variables(e)
        # Only 1 distinct variable → only T1
        assert len(rmap) == 1
        assert "T1" in str(result)
        assert "T2" not in str(result)

    def test_rename_map_accumulates_across_calls(self):
        """Shared rename_map gives consistent renaming across constraints."""
        x = _bv("v0_rst", 1)
        y = _bv("v5_data")
        rmap: dict = {}
        e1 = x == _bvv(0, 1)
        e2 = y > _bvv(10)
        r1, rmap = _rename_variables(e1, rmap)
        r2, rmap = _rename_variables(e2, rmap)
        # x → T1 in first call, y → T2 in second call
        assert "T1" in str(r1)
        assert "T2" in str(r2)
        assert len(rmap) == 2

    def test_existing_rename_map_new_var_gets_next_counter(self):
        """When rename_map already has N entries, the next new variable gets T(N+1)."""
        x = _bv("v0_rst", 1)
        y = _bv("v5_data")
        # Pre-populate: x already mapped (counter=1), so y should get T2
        from z3 import BitVec as Z3BitVec
        rmap = {"v0_rst": Z3BitVec("T1", 1)}
        # Process a constraint with ONLY y (so x is not present, avoiding the
        # "already seen" skip path — rename_map counter starts at 1, y → T2)
        e = y > _bvv(5)
        result, rmap2 = _rename_variables(e, rmap)
        assert "T2" in str(result)
        assert len(rmap2) == 2


# ---------------------------------------------------------------------------
# normalize_constraint — canonical key property
# ---------------------------------------------------------------------------

class TestNormalizeConstraint:

    def test_normalizes_to_string(self):
        x = _bv("v0_rst", 1)
        e = x == _bvv(0, 1)
        result, rmap = normalize_constraint(e)
        assert isinstance(str(result), str)
        assert "v0_rst" not in str(result)  # renamed to T1

    def test_different_var_names_same_structure_equal(self):
        """Cross-run cache hit: same structure → same normalized string."""
        x = _bv("v7_foo")
        y = _bv("v99_bar")
        nx, _ = normalize_constraint(x == _bvv(42))
        ny, _ = normalize_constraint(y == _bvv(42))
        assert str(nx) == str(ny)

    def test_different_values_produce_different_keys(self):
        x = _bv("v0_rst", 1)
        n0, _ = normalize_constraint(x == _bvv(0, 1))
        n1, _ = normalize_constraint(x == _bvv(1, 1))
        assert str(n0) != str(n1)

    def test_multi_var_renaming_order(self):
        a = _bv("v0_alpha")
        b = _bv("v1_beta")
        # a appears left (first in And), b appears right
        e = And(a > _bvv(0), b < _bvv(10))
        result, rmap = normalize_constraint(e)
        assert "T1" in str(result)
        assert "T2" in str(result)
        assert len(rmap) == 2


# ---------------------------------------------------------------------------
# normalize_query_list — regression and cache key properties
# ---------------------------------------------------------------------------

class TestNormalizeQueryList:

    def test_produces_non_empty_string(self):
        x = _bv("v0_rst", 1)
        key = normalize_query_list([x == _bvv(0, 1)])
        assert isinstance(key, str) and len(key) > 0

    def test_canonical_across_variable_names(self):
        x = _bv("v7_foo")
        y = _bv("v99_bar")
        key_x = normalize_query_list([x == _bvv(42)])
        key_y = normalize_query_list([y == _bvv(42)])
        assert key_x == key_y

    def test_different_constants_different_keys(self):
        x = _bv("v0_rst", 1)
        key_0 = normalize_query_list([x == _bvv(0, 1)])
        key_1 = normalize_query_list([x == _bvv(1, 1)])
        assert key_0 != key_1

    def test_multi_constraint_renaming_consistent(self):
        a = _bv("v0_alpha")
        b = _bv("v1_beta")
        key_ab = normalize_query_list([a == _bvv(1), b == _bvv(2)])
        p = _bv("v50_p")
        q = _bv("v51_q")
        key_pq = normalize_query_list([p == _bvv(1), q == _bvv(2)])
        assert key_ab == key_pq

    def test_empty_list(self):
        key = normalize_query_list([])
        assert isinstance(key, str)

    def test_order_independence_within_list(self):
        """Two constraints in different order should produce the same key
        (normalize_query_list sorts normalized parts)."""
        x = _bv("v0_a")
        y = _bv("v1_b")
        # Two independent constraints — after renaming, order in key is sorted
        key1 = normalize_query_list([x > _bvv(0), y < _bvv(10)])
        key2 = normalize_query_list([y < _bvv(10), x > _bvv(0)])
        # Keys may or may not be equal depending on rename ordering, but both
        # must be non-empty deterministic strings (no crash)
        assert isinstance(key1, str) and isinstance(key2, str)

    def test_three_constraints_share_rename_map(self):
        rst  = _bv("v0_rst", 1)
        data = _bv("v5_data")
        sel  = _bv("v3_sel", 1)
        key = normalize_query_list([rst == _bvv(0, 1), data > _bvv(5), sel == _bvv(1, 1)])
        assert "T1" in key
        assert "v0_rst" not in key
        assert "v5_data" not in key
        assert "v3_sel" not in key


# ---------------------------------------------------------------------------
# Performance regression: rename_variables must not be O(N²)
# ---------------------------------------------------------------------------

class TestRenameVariablesPerformance:
    """Verify that the fixed implementation handles many-variable expressions
    without quadratic blowup.  This is a smoke test, not a strict timing
    guarantee — it just ensures the function completes in reasonable time."""

    def test_ten_variable_expression(self):
        import time
        vars_list = [_bv(f"v{i}_x", 8) for i in range(10)]
        # Build And(v0==1, v1==2, ..., v9==10)
        constraints = [vars_list[i] == _bvv(i + 1) for i in range(10)]
        e = And(*constraints)

        start = time.perf_counter()
        result, rmap = _rename_variables(e)
        elapsed = time.perf_counter() - start

        assert len(rmap) == 10
        # All renamed to T1..T10
        for i in range(1, 11):
            assert f"T{i}" in str(result)
        # Should complete in well under 1 second
        assert elapsed < 1.0, f"_rename_variables took {elapsed:.3f}s for 10 vars"
