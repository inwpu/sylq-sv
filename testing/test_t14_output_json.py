"""T-14: Structured JSON counterexample output (--output-json).

Tests cover:
  1. violation_info populated on manager after assertion violation detected
  2. Required keys present and correctly typed
  3. no_violation result doc when no assertion fails
  4. --output-json flag writes valid JSON file (integration via subprocess)
  5. counterexample values are JSON-serialisable (int, not Z3 BitVecNumRef)

Run with:
    source venv312/bin/activate
    python -m pytest testing/test_t14_output_json.py -v
"""

import sys
import os
import json
import types
import tempfile
import subprocess

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
from z3 import BitVecVal, BoolVal

from engine.execution_engine import ExecutionEngine
from engine.execution_manager import ExecutionManager


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_manager():
    mgr = ExecutionManager()
    mgr.assertion_violation = False
    mgr.solver_time = 0.0
    mgr.assertion_solver_time = 0.0
    mgr.cycle = 1
    return mgr


def _stub_visitor():
    return types.SimpleNamespace()


def _run_check(assertions, all_stores, cycle=1, solver_time=0.0, assert_solver_time=0.0):
    """Call _check_assertions_on_path with correct signature; return manager."""
    mgr = _make_manager()
    mgr.assertions = assertions
    mgr.cycle = cycle
    mgr.solver_time = solver_time
    mgr.assertion_solver_time = assert_solver_time
    engine = ExecutionEngine()
    engine._check_assertions_on_path(mgr, _stub_visitor(), [], all_stores, {})
    return mgr


VIOLATION_SV = "designs/test-designs/temporal_assert_t11.sv"
# A tautological design: assert (a |-> a) always holds
HOLDS_SV_INLINE = """module trivial_holds(input logic clk, input logic a);
  always_ff @(posedge clk) a <= a;
  assert property (@(posedge clk) a |-> a);
endmodule"""


# ---------------------------------------------------------------------------
# Unit: violation_info structure
# ---------------------------------------------------------------------------

class TestViolationInfo:

    def _violated_mgr(self, module="mymod", kind="immediate", source="m.sv:1",
                       cycle=1, solver_time=0.0, assert_solver_time=0.0):
        assertions = [{
            'z3_expr': BoolVal(False),   # always violated
            'kind': kind,
            'module': module,
            'source': source,
            'source_range': None,
        }]
        return _run_check(assertions, {f"{module}.x": BitVecVal(5, 8)},
                          cycle=cycle, solver_time=solver_time,
                          assert_solver_time=assert_solver_time)

    def test_violation_sets_flag(self):
        mgr = self._violated_mgr()
        assert mgr.assertion_violation is True

    def test_violation_info_present(self):
        mgr = self._violated_mgr()
        assert hasattr(mgr, 'violation_info')

    def test_violation_info_required_keys(self):
        mgr = self._violated_mgr()
        for key in ("status", "assertion", "counterexample",
                    "path_depth_cycles", "path_condition", "solver_time_s"):
            assert key in mgr.violation_info, f"missing key: {key}"

    def test_status_is_violation(self):
        assert self._violated_mgr().violation_info["status"] == "violation"

    def test_assertion_subkeys(self):
        mgr = self._violated_mgr(module="uart", kind="concurrent", source="uart.sv:55")
        a = mgr.violation_info["assertion"]
        assert a["module"] == "uart"
        assert a["kind"] == "concurrent"
        assert a["source"] == "uart.sv:55"
        assert a["index"] == 1
        assert a["of"] == 1

    def test_path_depth_cycles_reflects_manager_cycle(self):
        mgr = self._violated_mgr(cycle=3)
        assert mgr.violation_info["path_depth_cycles"] == 3

    def test_solver_time_subkeys(self):
        mgr = self._violated_mgr(solver_time=0.12, assert_solver_time=0.34)
        st = mgr.violation_info["solver_time_s"]
        assert "feasibility" in st
        assert "assertions" in st

    def test_counterexample_is_dict(self):
        mgr = self._violated_mgr()
        assert isinstance(mgr.violation_info["counterexample"], dict)

    def test_counterexample_values_json_serialisable(self):
        """All counterexample values must be JSON-serialisable without custom encoder."""
        mgr = self._violated_mgr()
        ce = mgr.violation_info["counterexample"]
        raw = json.dumps(ce)   # raises if not serialisable
        assert isinstance(json.loads(raw), dict)

    def test_full_doc_json_roundtrip(self):
        """Full violation_info is JSON-serialisable with default=str fallback."""
        mgr = self._violated_mgr()
        raw = json.dumps(mgr.violation_info, indent=2, default=str)
        loaded = json.loads(raw)
        assert loaded["status"] == "violation"

    def test_two_assertions_index_and_of(self):
        """With 2 assertions, second one violated: index=2, of=2."""
        assertions = [
            {'z3_expr': BoolVal(True),  'kind': 'immediate', 'module': 'm',
             'source': 'm.sv:1', 'source_range': None},
            {'z3_expr': BoolVal(False), 'kind': 'immediate', 'module': 'm',
             'source': 'm.sv:2', 'source_range': None},
        ]
        mgr = _run_check(assertions, {})
        info = mgr.violation_info
        assert info["assertion"]["index"] == 2
        assert info["assertion"]["of"] == 2


# ---------------------------------------------------------------------------
# Unit: no-violation result doc (constructed in main.py)
# ---------------------------------------------------------------------------

class TestNoViolationDoc:

    def test_no_violation_doc_shape(self):
        doc = {"status": "no_violation", "assertions_verified": 5, "assertions_skipped": 0}
        loaded = json.loads(json.dumps(doc))
        assert loaded["status"] == "no_violation"
        assert loaded["assertions_verified"] == 5

    def test_violation_doc_full_roundtrip(self):
        doc = {
            "status": "violation",
            "assertion": {"module": "m", "kind": "immediate", "source": "m.sv:1",
                          "index": 1, "of": 1},
            "counterexample": {"m.a": 1, "m.b": 0},
            "path_depth_cycles": 2,
            "path_condition": "a == 1",
            "solver_time_s": {"feasibility": 0.001, "assertions": 0.002},
        }
        loaded = json.loads(json.dumps(doc, indent=2, default=str))
        assert loaded["status"] == "violation"
        assert loaded["counterexample"]["m.a"] == 1

    def test_no_violation_flag_not_set_on_clean_manager(self):
        mgr = _run_check(
            [{'z3_expr': BoolVal(True), 'kind': 'immediate', 'module': 'm',
              'source': 's', 'source_range': None}],
            {}
        )
        assert not mgr.assertion_violation
        assert not hasattr(mgr, 'violation_info')


# ---------------------------------------------------------------------------
# Integration: --output-json via subprocess
# ---------------------------------------------------------------------------

def _run_cli(sv_content_or_path, extra_args=None, is_file=False):
    """Run main.py, write JSON to temp file; return (returncode, content_or_None)."""
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as jf:
        json_path = jf.name

    cwd = os.path.dirname(os.path.dirname(__file__))

    if is_file:
        sv_path = sv_content_or_path
    else:
        with tempfile.NamedTemporaryFile(suffix=".sv", delete=False, mode='w') as sf:
            sf.write(sv_content_or_path)
            sv_path = sf.name

    cmd = [sys.executable, "-m", "main", "--sv", "1", sv_path, "--output-json", json_path]
    if extra_args:
        cmd.extend(extra_args)

    result = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd, timeout=60)

    content = None
    try:
        with open(json_path) as f:
            content = json.load(f)
    except Exception:
        pass
    try:
        os.unlink(json_path)
    except Exception:
        pass
    if not is_file:
        try:
            os.unlink(sv_path)
        except Exception:
            pass

    return result.returncode, content


VIOLATION_SRC = """module cli_viol(input logic clk, input logic ack);
  logic req;
  always_ff @(posedge clk) req <= 1'b1;
  assert property (@(posedge clk) req |-> ack);
endmodule"""

HOLDS_SRC = """module cli_holds(input logic clk);
  logic a;
  always_ff @(posedge clk) a <= a;
  assert property (@(posedge clk) a |-> a);
endmodule"""


class TestOutputJsonCLI:

    def test_violation_json_written(self):
        """--output-json writes valid JSON when a violation is found."""
        _, content = _run_cli(VIOLATION_SRC)
        assert content is not None, "JSON file not written or invalid"

    def test_violation_status_field(self):
        _, content = _run_cli(VIOLATION_SRC)
        assert content is not None
        assert content.get("status") == "violation"

    def test_violation_json_has_counterexample(self):
        _, content = _run_cli(VIOLATION_SRC)
        assert content is not None
        assert "counterexample" in content
        assert isinstance(content["counterexample"], dict)

    def test_violation_json_assertion_keys(self):
        _, content = _run_cli(VIOLATION_SRC)
        assert content is not None
        a = content.get("assertion", {})
        for key in ("module", "kind", "source"):
            assert key in a, f"missing assertion key: {key}"

    def test_violation_json_path_depth_present(self):
        _, content = _run_cli(VIOLATION_SRC)
        assert content is not None
        assert "path_depth_cycles" in content

    def test_no_violation_status(self):
        """--output-json writes no_violation when assertion trivially holds."""
        _, content = _run_cli(HOLDS_SRC)
        assert content is not None, "JSON file not written or invalid"
        assert content.get("status") == "no_violation"

    def test_no_violation_verified_count(self):
        _, content = _run_cli(HOLDS_SRC)
        assert content is not None
        assert "assertions_verified" in content

    def test_json_is_valid_json(self):
        """Output must parse as JSON (not Python repr or raw log)."""
        _, content = _run_cli(VIOLATION_SRC)
        assert content is not None   # json.load succeeded

    @pytest.mark.skipif(not os.path.exists(VIOLATION_SV), reason="design file not found")
    def test_violation_design_file(self):
        """Test against the dedicated T-11 violation design file."""
        _, content = _run_cli(VIOLATION_SV, is_file=True)
        assert content is not None
        assert content.get("status") == "violation"
