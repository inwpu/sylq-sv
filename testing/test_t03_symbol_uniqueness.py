"""Unit tests for T-03: deterministic, collision-free symbolic variable naming.

Tests cover:
  - fresh_symbol() always returns distinct names
  - Names follow the v{n} / v{n}_{signal} format
  - init_symbol() backward-compatible alias still produces unique names
  - Thread-safe: concurrent calls produce no duplicates
  - advance_cycle() uses readable, unique BitVec names for input wires
  - Counter monotonically increases across the session

Run with:
    source venv312/bin/activate
    python -m pytest testing/test_t03_symbol_uniqueness.py -v
"""

import sys
import os
import threading
import re
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import helpers.utils as utils_mod
from helpers.utils import fresh_symbol, init_symbol


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _reset_counter(value: int = 0):
    """Reset the module-level counter for isolated test runs."""
    with utils_mod._symbol_lock:
        utils_mod._symbol_counter = value


# ---------------------------------------------------------------------------
# Tests: fresh_symbol()
# ---------------------------------------------------------------------------

class TestFreshSymbol(unittest.TestCase):

    def test_returns_string(self):
        self.assertIsInstance(fresh_symbol(), str)

    def test_no_signal_name_format(self):
        _reset_counter(0)
        name = fresh_symbol()
        self.assertRegex(name, r'^v\d+$')

    def test_with_signal_name_format(self):
        _reset_counter(0)
        name = fresh_symbol('req')
        self.assertRegex(name, r'^v\d+_req$')

    def test_signal_name_embedded(self):
        name = fresh_symbol('my_signal')
        self.assertIn('my_signal', name)

    def test_successive_calls_differ(self):
        a = fresh_symbol('x')
        b = fresh_symbol('x')
        self.assertNotEqual(a, b)

    def test_counter_monotonically_increases(self):
        _reset_counter(10)
        names = [fresh_symbol() for _ in range(5)]
        nums = [int(re.search(r'\d+', n).group()) for n in names]
        self.assertEqual(nums, sorted(nums))
        self.assertEqual(nums[0], 10)
        self.assertEqual(nums[-1], 14)

    def test_large_batch_all_unique(self):
        batch = [fresh_symbol('sig') for _ in range(1000)]
        self.assertEqual(len(set(batch)), 1000)

    def test_mixed_signals_all_unique(self):
        names = [fresh_symbol(s) for s in ['a', 'b', 'a', 'b', 'a']]
        self.assertEqual(len(set(names)), 5)

    def test_empty_signal_name(self):
        name = fresh_symbol('')
        self.assertRegex(name, r'^v\d+$')

    def test_no_random_chars(self):
        """Names must not contain random alphanumeric noise (old format was 16 random chars)."""
        for _ in range(50):
            name = fresh_symbol('sig')
            # Should only have v, digits, underscore, and the signal name characters
            self.assertRegex(name, r'^v\d+_[a-zA-Z0-9_]+$')


# ---------------------------------------------------------------------------
# Tests: init_symbol() backward compatibility
# ---------------------------------------------------------------------------

class TestInitSymbol(unittest.TestCase):

    def test_returns_string(self):
        self.assertIsInstance(init_symbol(), str)

    def test_unique_across_calls(self):
        names = [init_symbol() for _ in range(100)]
        self.assertEqual(len(set(names)), 100)

    def test_format_is_v_prefix(self):
        name = init_symbol()
        self.assertTrue(name.startswith('v'), f"Expected 'v' prefix, got: {name!r}")


# ---------------------------------------------------------------------------
# Tests: thread safety
# ---------------------------------------------------------------------------

class TestThreadSafety(unittest.TestCase):

    def test_concurrent_calls_no_duplicates(self):
        results = []
        lock = threading.Lock()

        def worker():
            local = [fresh_symbol('t') for _ in range(200)]
            with lock:
                results.extend(local)

        threads = [threading.Thread(target=worker) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(results), 2000)
        self.assertEqual(len(set(results)), 2000, "Duplicate symbol names detected under concurrency")


# ---------------------------------------------------------------------------
# Tests: advance_cycle BitVec names
# ---------------------------------------------------------------------------

class TestAdvanceCycleSymbolNames(unittest.TestCase):

    def test_input_wire_bitvec_name_contains_signal(self):
        """advance_cycle must produce a BitVec whose name embeds the signal name."""
        from z3 import BitVec
        from engine.symbolic_state import SymbolicState

        state = SymbolicState()
        module = 'test_mod'
        # Populate store with one register and one input wire
        reg_decls = {'flag'}
        state.store[module] = {
            'flag': BitVec('flag_init', 1),  # register — will be carried forward
            'req':  BitVec('req_init', 32),  # input wire — must get fresh name
        }
        state.pending_nba = {}
        state.dirty = {}

        next_state = state.advance_cycle(module, reg_decls)
        req_val = next_state.store[module].get('req')
        self.assertIsNotNone(req_val)

        name = str(req_val)
        self.assertNotIn('object at 0x', name)
        # The Z3 BitVec name should embed 'req'
        self.assertIn('req', name, f"Expected 'req' in BitVec name, got: {name!r}")

    def test_input_wire_bitvec_names_unique_across_cycles(self):
        """Two successive advance_cycle calls must produce distinct BitVec names for the same wire."""
        from z3 import BitVec
        from engine.symbolic_state import SymbolicState

        module = 'mod'
        reg_decls = set()

        state1 = SymbolicState()
        state1.store[module] = {'data': BitVec('data_c0', 32)}
        state1.pending_nba = {}
        state1.dirty = {}
        next1 = state1.advance_cycle(module, reg_decls)

        state2 = SymbolicState()
        state2.store[module] = {'data': BitVec('data_c1', 32)}
        state2.pending_nba = {}
        state2.dirty = {}
        next2 = state2.advance_cycle(module, reg_decls)

        name1 = str(next1.store[module]['data'])
        name2 = str(next2.store[module]['data'])
        self.assertNotEqual(name1, name2)


if __name__ == '__main__':
    unittest.main()
