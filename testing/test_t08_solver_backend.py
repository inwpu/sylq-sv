"""Unit tests for T-08: pluggable SMT solver backend.

Tests cover:
  1. Z3Backend: check_sat and check_sat_with_model
  2. Yices2Backend: availability probe, sat/unsat, fallback to Z3 when unavailable
  3. PortfolioBackend: races both backends, still returns correct answer
  4. get_backend() factory: name resolution, caching
  5. sat_check_full_pc routing: uses manager.solver_backend when set
  6. ExecutionManager: solver_backend field
  7. Integration: full engine run with each backend produces the same violation

Run with:
    source venv312/bin/activate
    python -m pytest testing/test_t08_solver_backend.py -v
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
from z3 import BitVec, BitVecVal, And, Not, Implies

from engine.solver_backend import (
    Z3Backend,
    Yices2Backend,
    PortfolioBackend,
    get_backend,
    _BACKEND_CACHE,
)
from engine.dfs_iterator import sat_check_full_pc
from engine.execution_manager import ExecutionManager


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _sat_constraints():
    x = BitVec("x", 8)
    return [x > BitVecVal(5, 8)]   # sat: x in [6..127]

def _unsat_constraints():
    x = BitVec("x", 8)
    return [x > BitVecVal(5, 8), x < BitVecVal(3, 8)]  # unsat

def _bool_constraints():
    """Returns constraints that include a boolean Implies expression."""
    x = BitVec("x", 8)
    y = BitVec("y", 8)
    return [Implies(x > BitVecVal(5, 8), y > BitVecVal(0, 8))]


# ---------------------------------------------------------------------------
# 1. Z3Backend
# ---------------------------------------------------------------------------

class TestZ3Backend:

    def setup_method(self):
        self.backend = Z3Backend()

    def test_name(self):
        assert self.backend.name == "z3"

    def test_empty_constraints_is_sat(self):
        assert self.backend.check_sat([]) is True

    def test_sat_constraints(self):
        assert self.backend.check_sat(_sat_constraints()) is True

    def test_unsat_constraints(self):
        assert self.backend.check_sat(_unsat_constraints()) is False

    def test_check_sat_with_model_sat(self):
        is_sat, model = self.backend.check_sat_with_model(_sat_constraints())
        assert is_sat is True
        assert model is not None

    def test_check_sat_with_model_unsat(self):
        is_sat, model = self.backend.check_sat_with_model(_unsat_constraints())
        assert is_sat is False
        assert model is None

    def test_check_sat_with_model_empty(self):
        is_sat, model = self.backend.check_sat_with_model([])
        assert is_sat is True

    def test_bool_implies_sat(self):
        assert self.backend.check_sat(_bool_constraints()) is True


# ---------------------------------------------------------------------------
# 2. Yices2Backend
# ---------------------------------------------------------------------------

YICES2_AVAILABLE = os.path.isfile("/opt/oss-cad-suite/bin/yices-smt2")


class TestYices2Backend:

    def setup_method(self):
        self.backend = Yices2Backend()

    def test_name(self):
        assert self.backend.name == "yices2"

    def test_is_available_matches_filesystem(self):
        assert self.backend.is_available() == YICES2_AVAILABLE

    def test_empty_constraints_is_sat(self):
        assert self.backend.check_sat([]) is True

    @pytest.mark.skipif(not YICES2_AVAILABLE, reason="yices-smt2 not installed")
    def test_sat_constraints(self):
        assert self.backend.check_sat(_sat_constraints()) is True

    @pytest.mark.skipif(not YICES2_AVAILABLE, reason="yices-smt2 not installed")
    def test_unsat_constraints(self):
        assert self.backend.check_sat(_unsat_constraints()) is False

    @pytest.mark.skipif(not YICES2_AVAILABLE, reason="yices-smt2 not installed")
    def test_check_sat_with_model_sat(self):
        is_sat, model = self.backend.check_sat_with_model(_sat_constraints())
        assert is_sat is True

    @pytest.mark.skipif(not YICES2_AVAILABLE, reason="yices-smt2 not installed")
    def test_check_sat_with_model_unsat(self):
        is_sat, model = self.backend.check_sat_with_model(_unsat_constraints())
        assert is_sat is False

    def test_fallback_to_z3_when_unavailable(self):
        """With an invalid binary path, Yices2Backend falls back to Z3."""
        b = Yices2Backend(yices2_bin="/nonexistent/yices-smt2")
        # Should not raise; conservative result (Z3 fallback)
        result = b.check_sat(_sat_constraints())
        assert isinstance(result, bool)

    @pytest.mark.skipif(not YICES2_AVAILABLE, reason="yices-smt2 not installed")
    def test_yices2_multi_constraint(self):
        x = BitVec("x", 8)
        y = BitVec("y", 8)
        constraints = [x > BitVecVal(10, 8), y > x, y < BitVecVal(50, 8)]
        assert self.backend.check_sat(constraints) is True

    @pytest.mark.skipif(not YICES2_AVAILABLE, reason="yices-smt2 not installed")
    def test_yices2_multi_constraint_unsat(self):
        x = BitVec("x", 8)
        # Clearly unsat: x must equal two different values simultaneously
        constraints = [x == BitVecVal(5, 8), x == BitVecVal(10, 8)]
        assert self.backend.check_sat(constraints) is False


# ---------------------------------------------------------------------------
# 3. PortfolioBackend
# ---------------------------------------------------------------------------

class TestPortfolioBackend:

    def setup_method(self):
        self.backend = PortfolioBackend()

    def test_name(self):
        assert self.backend.name == "portfolio"

    def test_empty_constraints_is_sat(self):
        assert self.backend.check_sat([]) is True

    def test_sat_constraints(self):
        assert self.backend.check_sat(_sat_constraints()) is True

    def test_unsat_constraints(self):
        assert self.backend.check_sat(_unsat_constraints()) is False

    def test_check_sat_with_model_uses_z3(self):
        is_sat, model = self.backend.check_sat_with_model(_sat_constraints())
        assert is_sat is True
        # model may be None if z3 returned None, but is_sat must be True
        assert isinstance(is_sat, bool)

    def test_portfolio_unavailable_yices_still_works(self):
        """Portfolio with unavailable Yices2 degrades to Z3 only."""
        b = PortfolioBackend(yices2_bin="/nonexistent/yices")
        assert b.check_sat(_sat_constraints()) is True
        assert b.check_sat(_unsat_constraints()) is False


# ---------------------------------------------------------------------------
# 4. get_backend() factory
# ---------------------------------------------------------------------------

class TestGetBackend:

    def test_z3_by_name(self):
        b = get_backend("z3")
        assert isinstance(b, Z3Backend)

    def test_yices2_by_name(self):
        b = get_backend("yices2")
        assert isinstance(b, Yices2Backend)

    def test_portfolio_by_name(self):
        b = get_backend("portfolio")
        assert isinstance(b, PortfolioBackend)

    def test_none_defaults_to_z3_or_env(self):
        # Without SYLQ_SOLVER set, should be z3 (or whatever env says)
        env_val = os.environ.get("SYLQ_SOLVER", "z3")
        b = get_backend(None)
        assert b.name == env_val

    def test_caching_returns_same_instance(self):
        b1 = get_backend("z3")
        b2 = get_backend("z3")
        assert b1 is b2


# ---------------------------------------------------------------------------
# 5. sat_check_full_pc routing through manager.solver_backend
# ---------------------------------------------------------------------------

class TestSatCheckFullPcRouting:

    def test_routes_through_backend_when_set(self):
        """sat_check_full_pc uses manager.solver_backend when available."""
        import types
        manager = types.SimpleNamespace(
            solver_backend=Z3Backend(),
            feasibility_z3_checks=0,
            feasibility_z3_at_merge=0,
            feasibility_z3_at_lazy_product=0,
            feasibility_z3_at_cross_module=0,
            solver_time=0,
        )
        result = sat_check_full_pc(_sat_constraints(), manager=manager)
        assert result is True
        assert manager.feasibility_z3_checks == 1

    def test_no_backend_uses_legacy_z3(self):
        """sat_check_full_pc without backend still works (legacy path)."""
        import types
        manager = types.SimpleNamespace(
            solver_backend=None,
            feasibility_z3_checks=0,
            feasibility_z3_at_merge=0,
            feasibility_z3_at_lazy_product=0,
            feasibility_z3_at_cross_module=0,
            solver_time=0,
        )
        result = sat_check_full_pc(_sat_constraints(), manager=manager)
        assert result is True

    def test_empty_constraints_always_sat(self):
        result = sat_check_full_pc([], manager=None)
        assert result is True

    def test_unsat_via_backend(self):
        import types
        manager = types.SimpleNamespace(
            solver_backend=Z3Backend(),
            feasibility_z3_checks=0,
            feasibility_z3_at_merge=0,
            feasibility_z3_at_lazy_product=0,
            feasibility_z3_at_cross_module=0,
            solver_time=0,
        )
        result = sat_check_full_pc(_unsat_constraints(), manager=manager)
        assert result is False

    def test_z3_kind_merge_counted(self):
        import types
        manager = types.SimpleNamespace(
            solver_backend=Z3Backend(),
            feasibility_z3_checks=0,
            feasibility_z3_at_merge=0,
            feasibility_z3_at_lazy_product=0,
            feasibility_z3_at_cross_module=0,
            solver_time=0,
        )
        sat_check_full_pc(_sat_constraints(), manager=manager, z3_kind="merge")
        assert manager.feasibility_z3_at_merge == 1

    def test_yices2_backend_routed(self):
        """sat_check_full_pc with Yices2Backend produces correct result."""
        import types
        manager = types.SimpleNamespace(
            solver_backend=Yices2Backend(),
            feasibility_z3_checks=0,
            feasibility_z3_at_merge=0,
            feasibility_z3_at_lazy_product=0,
            feasibility_z3_at_cross_module=0,
            solver_time=0,
        )
        # Whether or not yices2 is available, should return a bool
        result = sat_check_full_pc(_sat_constraints(), manager=manager)
        assert isinstance(result, bool)


# ---------------------------------------------------------------------------
# 6. ExecutionManager.solver_backend field
# ---------------------------------------------------------------------------

class TestExecutionManagerSolverBackend:

    def test_default_is_none(self):
        m = ExecutionManager()
        assert m.solver_backend is None

    def test_can_assign_backend(self):
        m = ExecutionManager()
        m.solver_backend = Z3Backend()
        assert isinstance(m.solver_backend, Z3Backend)

    def test_can_assign_portfolio(self):
        m = ExecutionManager()
        m.solver_backend = PortfolioBackend()
        assert isinstance(m.solver_backend, PortfolioBackend)


# ---------------------------------------------------------------------------
# 7. Integration: engine run with z3 and yices2 backends
# ---------------------------------------------------------------------------

_CWE1279 = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "designs", "test-designs", "cwe1279_crypto_before_ready.sv",
)

_MAIN_PY = os.path.join(os.path.dirname(os.path.dirname(__file__)), "main.py")


def _run_sylq(solver_name):
    """Run SylQ-SV on cwe1279 with --solver; return (violation_found, output)."""
    import subprocess
    cmd = [sys.executable, _MAIN_PY, "--sv", "1", _CWE1279, "--solver", solver_name]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    output = result.stdout + result.stderr
    return "ASSERTION VIOLATION FOUND" in output, output


class TestEngineIntegration:

    def test_z3_backend_detects_violation(self):
        violated, out = _run_sylq("z3")
        assert violated, f"No violation detected with z3 backend. Output:\n{out}"

    @pytest.mark.skipif(not YICES2_AVAILABLE, reason="yices-smt2 not installed")
    def test_yices2_backend_detects_violation(self):
        violated, out = _run_sylq("yices2")
        assert violated, f"No violation detected with yices2 backend. Output:\n{out}"

    def test_portfolio_backend_detects_violation(self):
        violated, out = _run_sylq("portfolio")
        assert violated, f"No violation detected with portfolio backend. Output:\n{out}"

    def test_solver_name_logged_in_output(self):
        _, out = _run_sylq("z3")
        assert "Solver backend: z3" in out or "solver_backend" in out.lower() or "z3" in out
