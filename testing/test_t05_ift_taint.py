"""T-05 / T-19 unit tests: IFT taint tracking and Taint Graph output.

Tests use real z3 / pyslang (same approach as T-01..T-04 tests).
Imports from venv312 via sys.path configuration in conftest or inline.
"""

import sys
import os
import json
import threading
import tempfile

# Ensure project root is on path
_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import pytest
from z3 import BitVec, BitVecVal, Solver, And, Or, Not, is_expr
from z3 import z3util

from helpers.utils import make_taint_symbol, fresh_symbol


# ---------------------------------------------------------------------------
# make_taint_symbol tests
# ---------------------------------------------------------------------------

class TestMakeTaintSymbol:
    def test_name_contains_taint_prefix(self):
        sym = make_taint_symbol("key")
        assert str(sym).startswith("TAINT_")

    def test_name_contains_signal_name(self):
        sym = make_taint_symbol("secret_key")
        assert "secret_key" in str(sym)

    def test_label_appears_in_name(self):
        sym = make_taint_symbol("key", label="aes")
        name = str(sym)
        assert "TAINT_" in name
        assert "aes" in name
        assert "key" in name

    def test_default_width_32(self):
        sym = make_taint_symbol("k")
        assert sym.size() == 32

    def test_custom_width(self):
        sym = make_taint_symbol("k", width=8)
        assert sym.size() == 8

    def test_custom_width_64(self):
        sym = make_taint_symbol("bus", width=64)
        assert sym.size() == 64

    def test_is_z3_bitvec(self):
        sym = make_taint_symbol("data")
        assert is_expr(sym)

    def test_dot_in_name_sanitized(self):
        sym = make_taint_symbol("top.key", label="sec")
        name = str(sym)
        assert "." not in name  # dots replaced by _

    def test_distinct_symbols_for_different_signals(self):
        s1 = make_taint_symbol("key")
        s2 = make_taint_symbol("data")
        assert str(s1) != str(s2)


# ---------------------------------------------------------------------------
# Taint propagation via z3util.get_vars
# ---------------------------------------------------------------------------

class TestTaintPropagation:
    """Verify that TAINT_ variables propagate through Z3 symbolic expressions."""

    def test_direct_assignment_carries_taint(self):
        key = make_taint_symbol("key", "secret", width=8)
        out = key  # direct assignment
        vars_in_out = z3util.get_vars(out)
        taint_vars = [v for v in vars_in_out if str(v).startswith("TAINT_")]
        assert taint_vars, "TAINT_ var should appear in direct copy"

    def test_arithmetic_carries_taint(self):
        key = make_taint_symbol("key", "secret", width=8)
        mask = BitVec("mask", 8)
        out = key ^ mask  # XOR with non-tainted value
        vars_in_out = z3util.get_vars(out)
        taint_vars = [v for v in vars_in_out if str(v).startswith("TAINT_")]
        assert taint_vars, "TAINT_ should survive XOR"

    def test_no_taint_when_source_excluded(self):
        x = BitVec("plain_x", 8)
        y = BitVec("plain_y", 8)
        out = x + y
        vars_in_out = z3util.get_vars(out)
        taint_vars = [v for v in vars_in_out if str(v).startswith("TAINT_")]
        assert not taint_vars, "No taint in purely plain expression"

    def test_concat_carries_taint(self):
        from z3 import Concat
        key = make_taint_symbol("key", "s", width=4)
        pad = BitVecVal(0, 4)
        out = Concat(pad, key)
        vars_in_out = z3util.get_vars(out)
        assert any(str(v).startswith("TAINT_") for v in vars_in_out)

    def test_taint_does_not_flow_through_constant_replacement(self):
        key = make_taint_symbol("key", "s", width=8)
        # If output is hardwired to constant, no taint
        out = BitVecVal(0xFF, 8)
        vars_in_out = z3util.get_vars(out)
        assert not any(str(v).startswith("TAINT_") for v in vars_in_out)

    def test_two_taint_sources_both_detected(self):
        k1 = make_taint_symbol("key1", "s1", width=8)
        k2 = make_taint_symbol("key2", "s2", width=8)
        out = k1 + k2
        vars_in_out = z3util.get_vars(out)
        taint_vars = [str(v) for v in vars_in_out if str(v).startswith("TAINT_")]
        assert len(taint_vars) == 2

    def test_label_extraction_from_name(self):
        sym = make_taint_symbol("sig", label="aes_key", width=8)
        name = str(sym)  # e.g. TAINT_aes_key_sig
        parts = name.split("_")
        # parts[0]='TAINT', parts[1]='aes' (first piece of label)
        assert parts[0] == "TAINT"


# ---------------------------------------------------------------------------
# _check_taint_on_path logic (unit-tested via mock manager)
# ---------------------------------------------------------------------------

class _MockManager:
    """Minimal stand-in for ExecutionManager for taint-checking tests."""
    def __init__(self, taint_var_names, taint_sinks, taint_graph_output=None):
        self.taint_var_names = set(taint_var_names)
        self._taint_var_names = set(taint_var_names)
        self.taint_sinks = taint_sinks
        self.taint_graph_output = taint_graph_output
        self.taint_violation = False
        self.taint_sources = []


class TestCheckTaintOnPath:
    """Test _check_taint_on_path logic by calling it directly via ExecutionEngine."""

    def _engine(self):
        from engine.execution_engine import ExecutionEngine
        return ExecutionEngine()

    def _all_stores(self, module, signal, expr):
        return {f"{module}.{signal}": expr}

    def test_detects_direct_taint_flow(self):
        engine = self._engine()
        key = make_taint_symbol("key", "secret", width=8)
        manager = _MockManager(
            taint_var_names={str(key)},
            taint_sinks=[("mod", "data_out")],
        )
        stores = self._all_stores("mod", "data_out", key)
        result = engine._check_taint_on_path(manager, stores)
        assert result is True
        assert manager.taint_violation is True

    def test_detects_indirect_taint_flow(self):
        engine = self._engine()
        key = make_taint_symbol("key", "s", width=8)
        plaintext = BitVec("plaintext", 8)
        ciphertext = key ^ plaintext  # taint flows through XOR
        manager = _MockManager(
            taint_var_names={str(key)},
            taint_sinks=[("mod", "output")],
        )
        stores = self._all_stores("mod", "output", ciphertext)
        result = engine._check_taint_on_path(manager, stores)
        assert result is True

    def test_no_flow_when_sink_clean(self):
        engine = self._engine()
        key = make_taint_symbol("key", "s", width=8)
        clean = BitVec("clean_signal", 8)
        manager = _MockManager(
            taint_var_names={str(key)},
            taint_sinks=[("mod", "output")],
        )
        stores = self._all_stores("mod", "output", clean)
        result = engine._check_taint_on_path(manager, stores)
        assert result is False
        assert manager.taint_violation is False

    def test_no_flow_when_no_taint_sinks(self):
        engine = self._engine()
        key = make_taint_symbol("key", "s", width=8)
        manager = _MockManager(taint_var_names={str(key)}, taint_sinks=[])
        stores = self._all_stores("mod", "output", key)
        result = engine._check_taint_on_path(manager, stores)
        assert result is False

    def test_module_qualified_key_lookup(self):
        engine = self._engine()
        key = make_taint_symbol("k", "s", width=8)
        manager = _MockManager(
            taint_var_names={str(key)},
            taint_sinks=[("aes_core", "out")],
        )
        stores = {"aes_core.out": key, "aes_core.internal": BitVec("x", 8)}
        result = engine._check_taint_on_path(manager, stores)
        assert result is True

    def test_fallback_signal_only_lookup(self):
        engine = self._engine()
        key = make_taint_symbol("k", "s", width=8)
        manager = _MockManager(
            taint_var_names={str(key)},
            taint_sinks=[(None, "out")],  # no module specified
        )
        stores = {"some_module.out": key}
        result = engine._check_taint_on_path(manager, stores)
        assert result is True

    def test_string_expression_not_tainted(self):
        """String values in store (non-Z3) must not crash and should not report taint."""
        engine = self._engine()
        key = make_taint_symbol("k", "s", width=8)
        manager = _MockManager(
            taint_var_names={str(key)},
            taint_sinks=[("mod", "out")],
        )
        stores = {"mod.out": "some_string_value"}  # non-Z3
        result = engine._check_taint_on_path(manager, stores)
        assert result is False

    def test_sink_missing_from_store_no_crash(self):
        engine = self._engine()
        key = make_taint_symbol("k", "s", width=8)
        manager = _MockManager(
            taint_var_names={str(key)},
            taint_sinks=[("mod", "nonexistent")],
        )
        result = engine._check_taint_on_path(manager, {})
        assert result is False


# ---------------------------------------------------------------------------
# T-19 Taint Graph output
# ---------------------------------------------------------------------------

class TestTaintGraph:
    def _stores_with_flow(self):
        key = make_taint_symbol("key", "secret", width=8)
        intermediate = key ^ BitVec("mask", 8)
        out = intermediate
        return (
            {
                "mod.key": key,
                "mod.intermediate": intermediate,
                "mod.out": out,
            },
            [key],
            "out",
        )

    def test_dot_file_written(self):
        from helpers.taint_graph import build_and_write_taint_graph
        stores, tainted_vars, sink = self._stores_with_flow()
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "tg")
            build_and_write_taint_graph(stores, tainted_vars, sink, base)
            assert os.path.exists(f"{base}.dot")

    def test_json_file_written(self):
        from helpers.taint_graph import build_and_write_taint_graph
        stores, tainted_vars, sink = self._stores_with_flow()
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "tg")
            build_and_write_taint_graph(stores, tainted_vars, sink, base)
            assert os.path.exists(f"{base}.json")

    def test_json_contains_flow_detected_true(self):
        from helpers.taint_graph import build_and_write_taint_graph
        stores, tainted_vars, sink = self._stores_with_flow()
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "tg")
            build_and_write_taint_graph(stores, tainted_vars, sink, base)
            with open(f"{base}.json") as f:
                data = json.load(f)
            assert data["flow_detected"] is True

    def test_json_contains_sink(self):
        from helpers.taint_graph import build_and_write_taint_graph
        stores, tainted_vars, sink = self._stores_with_flow()
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "tg")
            build_and_write_taint_graph(stores, tainted_vars, sink, base)
            with open(f"{base}.json") as f:
                data = json.load(f)
            assert data["sink"] == "out"

    def test_json_tainted_signals_non_empty(self):
        from helpers.taint_graph import build_and_write_taint_graph
        stores, tainted_vars, sink = self._stores_with_flow()
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "tg")
            build_and_write_taint_graph(stores, tainted_vars, sink, base)
            with open(f"{base}.json") as f:
                data = json.load(f)
            assert len(data["tainted_signals"]) > 0

    def test_dot_contains_taint_prefix(self):
        from helpers.taint_graph import build_and_write_taint_graph
        stores, tainted_vars, sink = self._stores_with_flow()
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "tg")
            build_and_write_taint_graph(stores, tainted_vars, sink, base)
            with open(f"{base}.dot") as f:
                content = f.read()
            assert "TAINT_" in content

    def test_dot_contains_sink_node(self):
        from helpers.taint_graph import build_and_write_taint_graph
        stores, tainted_vars, sink = self._stores_with_flow()
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "tg")
            build_and_write_taint_graph(stores, tainted_vars, sink, base)
            with open(f"{base}.dot") as f:
                content = f.read()
            assert "mod.out" in content

    def test_no_crash_empty_stores(self):
        from helpers.taint_graph import build_and_write_taint_graph
        key = make_taint_symbol("k", "s", width=8)
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "tg")
            build_and_write_taint_graph({}, [key], "out", base)
            # should not raise; json will report no tainted signals
            with open(f"{base}.json") as f:
                data = json.load(f)
            assert data["tainted_signals"] == {}

    def test_json_taint_sources_listed(self):
        from helpers.taint_graph import build_and_write_taint_graph
        stores, tainted_vars, sink = self._stores_with_flow()
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "tg")
            build_and_write_taint_graph(stores, tainted_vars, sink, base)
            with open(f"{base}.json") as f:
                data = json.load(f)
            assert len(data["taint_sources"]) == 1
            assert data["taint_sources"][0].startswith("TAINT_")


# ---------------------------------------------------------------------------
# CLI parsing smoke test
# ---------------------------------------------------------------------------

class TestCLIParsing:
    """Verify that --taint-source / --taint-sink parsing produces correct tuples."""

    def _parse_source(self, raw: str) -> tuple:
        label = ""
        if ":" in raw:
            raw, label = raw.rsplit(":", 1)
        if "." in raw:
            mod, sig = raw.split(".", 1)
            mod = mod or None
        else:
            mod, sig = None, raw
        return (mod, sig, label or sig)

    def _parse_sink(self, raw: str) -> tuple:
        if "." in raw:
            mod, sig = raw.split(".", 1)
            mod = mod or None
        else:
            mod, sig = None, raw
        return (mod, sig)

    def test_source_with_module_and_label(self):
        result = self._parse_source("aes_core.secret_key:aes")
        assert result == ("aes_core", "secret_key", "aes")

    def test_source_module_only(self):
        result = self._parse_source("aes_core.secret_key")
        assert result == ("aes_core", "secret_key", "secret_key")

    def test_source_signal_only(self):
        result = self._parse_source("secret_key")
        assert result[0] is None
        assert result[1] == "secret_key"

    def test_sink_with_module(self):
        result = self._parse_sink("aes_core.data_out")
        assert result == ("aes_core", "data_out")

    def test_sink_signal_only(self):
        result = self._parse_sink("data_out")
        assert result == (None, "data_out")
