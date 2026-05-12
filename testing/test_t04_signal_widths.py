"""Unit tests for T-04: correct signal widths in advance_cycle.

Tests cover:
  - advance_cycle uses signal_widths when provided
  - advance_cycle falls back to 32 when width unknown (backward-compatible)
  - 1-bit, 8-bit, 32-bit, and 64-bit signals produce BitVecs of the correct size
  - Registers carry forward unchanged (width unchanged by advance_cycle)
  - Signal widths are collected from pyslang type.bitWidth during engine setup
  - Width collection integration: visit produces a correct name→width dict

Run with:
    source venv312/bin/activate
    python -m pytest testing/test_t04_signal_widths.py -v
"""

import sys
import os
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from z3 import BitVec, BitVecRef, BitVecVal
from engine.symbolic_state import SymbolicState


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_state(module: str, store: dict) -> SymbolicState:
    s = SymbolicState()
    s.store = {module: dict(store)}
    s.pending_nba = {}
    s.dirty = {}
    return s


def _bitvec_width(bv) -> int:
    """Extract width from a Z3 BitVecRef."""
    assert isinstance(bv, BitVecRef), f"Expected BitVecRef, got {type(bv)}"
    return bv.size()


# ---------------------------------------------------------------------------
# Tests: advance_cycle signal width correctness
# ---------------------------------------------------------------------------

class TestAdvanceCycleWidths(unittest.TestCase):

    MODULE = 'dut'

    def _advance(self, signals: dict, reg_decls: set, widths: dict) -> dict:
        """Build a state, advance one cycle, return the next store."""
        state = _make_state(self.MODULE, signals)
        next_s = state.advance_cycle(self.MODULE, reg_decls, signal_widths=widths)
        return next_s.store[self.MODULE]

    # --- Fallback (no widths provided) ---

    def test_no_widths_fallback_to_32(self):
        """Without signal_widths, input wires default to 32 bits."""
        store = {'req': BitVec('req_c0', 32)}
        nxt = self._advance(store, reg_decls=set(), widths={})
        self.assertEqual(_bitvec_width(nxt['req']), 32)

    def test_none_widths_fallback_to_32(self):
        """signal_widths=None is handled gracefully and defaults to 32."""
        state = _make_state(self.MODULE, {'data': BitVec('d', 32)})
        nxt = state.advance_cycle(self.MODULE, set(), signal_widths=None)
        self.assertEqual(_bitvec_width(nxt.store[self.MODULE]['data']), 32)

    # --- Correct widths applied ---

    def test_1bit_input_wire(self):
        """1-bit signal (e.g. req, ack, clk) must produce 1-bit BitVec."""
        store = {'req': BitVec('req_c0', 1)}
        nxt = self._advance(store, reg_decls=set(), widths={'req': 1})
        self.assertEqual(_bitvec_width(nxt['req']), 1)

    def test_8bit_input_wire(self):
        store = {'data8': BitVec('d8', 8)}
        nxt = self._advance(store, reg_decls=set(), widths={'data8': 8})
        self.assertEqual(_bitvec_width(nxt['data8']), 8)

    def test_32bit_input_wire(self):
        store = {'data32': BitVec('d32', 32)}
        nxt = self._advance(store, reg_decls=set(), widths={'data32': 32})
        self.assertEqual(_bitvec_width(nxt['data32']), 32)

    def test_64bit_input_wire(self):
        """64-bit signals (e.g. CVA6 data bus) must produce 64-bit BitVec."""
        store = {'data64': BitVec('d64', 64)}
        nxt = self._advance(store, reg_decls=set(), widths={'data64': 64})
        self.assertEqual(_bitvec_width(nxt['data64']), 64)

    def test_mixed_widths(self):
        """Multiple signals with different widths all get correct sizes."""
        store = {
            'req':    BitVec('req_c0', 1),
            'data8':  BitVec('d8', 8),
            'data32': BitVec('d32', 32),
            'data64': BitVec('d64', 64),
        }
        widths = {'req': 1, 'data8': 8, 'data32': 32, 'data64': 64}
        nxt = self._advance(store, reg_decls=set(), widths=widths)
        self.assertEqual(_bitvec_width(nxt['req']),    1)
        self.assertEqual(_bitvec_width(nxt['data8']),  8)
        self.assertEqual(_bitvec_width(nxt['data32']), 32)
        self.assertEqual(_bitvec_width(nxt['data64']), 64)

    def test_partial_widths_unknown_fallback_32(self):
        """Signals absent from widths dict still fall back to 32 bits."""
        store = {'known': BitVec('k', 8), 'unknown': BitVec('u', 32)}
        nxt = self._advance(store, reg_decls=set(), widths={'known': 8})
        self.assertEqual(_bitvec_width(nxt['known']),   8)
        self.assertEqual(_bitvec_width(nxt['unknown']), 32)

    # --- Registers carry forward unchanged ---

    def test_register_carries_forward_unchanged(self):
        """Registers must be carried forward as-is; advance_cycle must not touch their width."""
        reg_val = BitVec('flag_c1', 4)
        store = {'flag': reg_val, 'req': BitVec('req_c1', 1)}
        nxt = self._advance(store, reg_decls={'flag'}, widths={'flag': 4, 'req': 1})
        # Register: same object carried forward
        self.assertIs(nxt['flag'], reg_val)
        # Input wire: fresh, 1-bit
        self.assertIsNot(nxt['req'], store['req'])
        self.assertEqual(_bitvec_width(nxt['req']), 1)

    def test_only_registers_no_input_wires(self):
        """If all signals are registers, advance_cycle returns them all unchanged."""
        s_a = BitVec('a', 8)
        s_b = BitVec('b', 16)
        store = {'a': s_a, 'b': s_b}
        nxt = self._advance(store, reg_decls={'a', 'b'}, widths={'a': 8, 'b': 16})
        self.assertIs(nxt['a'], s_a)
        self.assertIs(nxt['b'], s_b)

    # --- Fresh names are unique across cycles ---

    def test_fresh_names_differ_across_cycles(self):
        """Two successive advance_cycle calls must produce distinct BitVec names for the same wire."""
        store1 = {'req': BitVec('req_c1', 1)}
        nxt1 = _make_state(self.MODULE, store1).advance_cycle(
            self.MODULE, set(), signal_widths={'req': 1})
        store2 = {'req': BitVec('req_c2', 1)}
        nxt2 = _make_state(self.MODULE, store2).advance_cycle(
            self.MODULE, set(), signal_widths={'req': 1})
        self.assertNotEqual(str(nxt1.store[self.MODULE]['req']),
                            str(nxt2.store[self.MODULE]['req']))

    # --- Width accuracy matters for SMT constraints ---

    def test_1bit_bitvec_comparison_stays_1bit(self):
        """A 1-bit fresh wire compared to 1'b1 must not require zero-extension."""
        store = {'req': BitVec('req_c0', 1)}
        nxt = self._advance(store, reg_decls=set(), widths={'req': 1})
        req_new = nxt['req']
        self.assertEqual(req_new.size(), 1)
        # This comparison should be well-typed (no width mismatch)
        cmp = req_new == BitVecVal(1, 1)
        self.assertIsNotNone(cmp)


# ---------------------------------------------------------------------------
# Tests: pyslang width collection integration
# ---------------------------------------------------------------------------

class TestWidthCollection(unittest.TestCase):

    def _collect_widths(self, sv_text: str, module_name: str) -> dict:
        """Parse sv_text with pyslang, visit the module instance, return {name: width}."""
        import pyslang.driver as ps_driver
        import pyslang.ast as ps_ast

        sv_path = '/tmp/test_t04_widths.sv'
        f_path  = '/tmp/test_t04_widths.F'
        with open(sv_path, 'w') as f:
            f.write(sv_text)
        with open(f_path, 'w') as f:
            f.write(sv_path + '\n')

        driver = ps_driver.Driver()
        driver.addStandardArgs()
        driver.processCommandFiles(f_path, True, True)
        driver.processOptions()
        driver.parseAllSources()
        comp = driver.createCompilation()
        driver.reportCompilation(comp, False)

        root = comp.getRoot()
        instance = next(t for t in root.topInstances if t.name == module_name)

        widths = {}
        def _visitor(sym):
            kind = getattr(sym, 'kind', None)
            if kind in (ps_ast.SymbolKind.Variable, ps_ast.SymbolKind.Port,
                        ps_ast.SymbolKind.Net):
                name = getattr(sym, 'name', None)
                typ  = getattr(sym, 'type', None)
                bw   = getattr(typ, 'bitWidth', None) if typ else None
                if name and bw:
                    widths[name] = int(bw)

        instance.visit(_visitor)
        return widths

    def test_1bit_ports_detected(self):
        sv = """
module dut(input logic clk, input logic req);
endmodule
"""
        w = self._collect_widths(sv, 'dut')
        self.assertEqual(w.get('clk'), 1)
        self.assertEqual(w.get('req'), 1)

    def test_8bit_port_detected(self):
        sv = """
module dut(input logic clk, input logic [7:0] data);
endmodule
"""
        w = self._collect_widths(sv, 'dut')
        self.assertEqual(w.get('data'), 8)

    def test_32bit_port_detected(self):
        sv = """
module dut(input logic [31:0] addr);
endmodule
"""
        w = self._collect_widths(sv, 'dut')
        self.assertEqual(w.get('addr'), 32)

    def test_64bit_port_detected(self):
        sv = """
module dut(input logic [63:0] bus64);
endmodule
"""
        w = self._collect_widths(sv, 'dut')
        self.assertEqual(w.get('bus64'), 64)

    def test_internal_reg_width_detected(self):
        sv = """
module dut(input logic clk);
    logic [7:0] counter;
    always @(posedge clk) counter <= counter + 1;
endmodule
"""
        w = self._collect_widths(sv, 'dut')
        self.assertEqual(w.get('counter'), 8)

    def test_mixed_widths_all_detected(self):
        sv = """
module dut(
    input logic clk,
    input logic [7:0]  data8,
    input logic [31:0] data32,
    input logic [63:0] data64
);
endmodule
"""
        w = self._collect_widths(sv, 'dut')
        self.assertEqual(w.get('clk'),    1)
        self.assertEqual(w.get('data8'),  8)
        self.assertEqual(w.get('data32'), 32)
        self.assertEqual(w.get('data64'), 64)


if __name__ == '__main__':
    unittest.main()
