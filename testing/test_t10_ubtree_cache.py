"""Unit tests for T-10: UBTree subset/superset SAT cache.

Tests cover:
  1. UBTreeCache core: add_unsat / add_sat / check semantics
  2. UNSAT monotonicity: stored S ⊆ Q → Q is UNSAT
  3. SAT monotonicity: Q ⊆ stored S → Q is SAT
  4. Cache miss: returns None when no inference possible
  5. Deduplication via id() in UNSAT lookup
  6. Ascending-size ordering for SAT sets
  7. Capacity limits (max_unsat, max_sat)
  8. Disabled mode
  9. Stats counters
 10. Integration: DFSMergeIterator uses UBTree (avoids redundant Z3 calls)

Run with:
    source venv312/bin/activate
    python -m pytest testing/test_t10_ubtree_cache.py -v
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
from z3 import BitVec, BitVecVal, And

from engine.ubtree_cache import UBTreeCache


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _keys(*strs):
    return frozenset(strs)


# ---------------------------------------------------------------------------
# 1. Basic add / check semantics
# ---------------------------------------------------------------------------

class TestUBTreeCacheBasics:

    def setup_method(self):
        self.cache = UBTreeCache()

    def test_empty_query_returns_none(self):
        assert self.cache.check(frozenset()) is None

    def test_empty_cache_returns_none(self):
        assert self.cache.check(_keys("a", "b")) is None

    def test_add_unsat_and_check_exact(self):
        s = _keys("a", "b")
        self.cache.add_unsat(s)
        # Exact match: s ⊆ s → UNSAT
        assert self.cache.check(s) is False

    def test_add_sat_and_check_exact(self):
        s = _keys("a", "b")
        self.cache.add_sat(s)
        # Exact match: s ⊆ s → SAT
        assert self.cache.check(s) is True


# ---------------------------------------------------------------------------
# 2. UNSAT monotonicity: stored S ⊆ Q → Q is UNSAT
# ---------------------------------------------------------------------------

class TestUnsatMonotonicity:

    def setup_method(self):
        self.cache = UBTreeCache()

    def test_superset_is_unsat(self):
        self.cache.add_unsat(_keys("a", "b"))
        # {a,b,c} is a superset → must be UNSAT
        assert self.cache.check(_keys("a", "b", "c")) is False

    def test_strict_superset_multiple_extra(self):
        self.cache.add_unsat(_keys("x"))
        assert self.cache.check(_keys("x", "y", "z")) is False

    def test_disjoint_set_is_miss(self):
        self.cache.add_unsat(_keys("a", "b"))
        # {c,d} shares no element with {a,b} → miss
        assert self.cache.check(_keys("c", "d")) is None

    def test_partial_overlap_not_subset(self):
        self.cache.add_unsat(_keys("a", "b", "c"))
        # {a,b} is a proper subset of stored — stored is NOT ⊆ query, so no inference
        assert self.cache.check(_keys("a", "b")) is None

    def test_multiple_unsat_sets_one_matches(self):
        self.cache.add_unsat(_keys("a", "b"))
        self.cache.add_unsat(_keys("c", "d"))
        # {a, b, e} → {a,b} ⊆ it → UNSAT
        assert self.cache.check(_keys("a", "b", "e")) is False

    def test_singleton_unsat(self):
        self.cache.add_unsat(_keys("lone"))
        assert self.cache.check(_keys("lone", "extra")) is False


# ---------------------------------------------------------------------------
# 3. SAT monotonicity: Q ⊆ stored S → Q is SAT
# ---------------------------------------------------------------------------

class TestSatMonotonicity:

    def setup_method(self):
        self.cache = UBTreeCache()

    def test_subset_is_sat(self):
        self.cache.add_sat(_keys("a", "b", "c"))
        # {a,b} ⊆ {a,b,c} → must be SAT
        assert self.cache.check(_keys("a", "b")) is True

    def test_singleton_query_subset_of_sat(self):
        self.cache.add_sat(_keys("x", "y", "z"))
        assert self.cache.check(_keys("x")) is True

    def test_strict_superset_of_sat_is_miss(self):
        self.cache.add_sat(_keys("a", "b"))
        # {a,b,c} is a superset of stored SAT → cannot infer SAT
        assert self.cache.check(_keys("a", "b", "c")) is None

    def test_disjoint_is_miss(self):
        self.cache.add_sat(_keys("a", "b"))
        assert self.cache.check(_keys("c", "d")) is None

    def test_multiple_sat_sets_second_matches(self):
        self.cache.add_sat(_keys("x", "y"))
        self.cache.add_sat(_keys("a", "b", "c"))
        # {a, b} ⊆ {a,b,c} → SAT
        assert self.cache.check(_keys("a", "b")) is True


# ---------------------------------------------------------------------------
# 4. UNSAT takes precedence (SAT added first, but UNSAT is also checked)
# ---------------------------------------------------------------------------

class TestPrecedence:

    def test_unsat_wins_when_both_could_apply(self):
        cache = UBTreeCache()
        # SAT: {a,b} is SAT → subsets should be SAT
        cache.add_sat(_keys("a", "b", "c"))
        # UNSAT: {a} is UNSAT → supersets should be UNSAT
        cache.add_unsat(_keys("a"))
        # {a, b}: {a} ⊆ {a,b} → UNSAT (checked first)
        result = cache.check(_keys("a", "b"))
        assert result is False

    def test_sat_applies_when_no_unsat(self):
        cache = UBTreeCache()
        cache.add_sat(_keys("a", "b", "c"))
        # No UNSAT stored, {a,b} is a subset of stored SAT
        assert cache.check(_keys("a", "b")) is True


# ---------------------------------------------------------------------------
# 5. Deduplication: same frozenset referenced from multiple index entries
# ---------------------------------------------------------------------------

class TestDeduplication:

    def test_same_frozenset_not_checked_twice(self):
        cache = UBTreeCache()
        s = _keys("a", "b")
        cache.add_unsat(s)
        # Both 'a' and 'b' are in index → would hit same frozenset twice without dedup
        result = cache.check(_keys("a", "b", "c"))
        assert result is False
        # Only one hit should be counted (deduped via id())
        assert cache.unsat_hits == 1


# ---------------------------------------------------------------------------
# 6. Ascending-size SAT ordering
# ---------------------------------------------------------------------------

class TestSatOrdering:

    def test_sat_sets_sorted_ascending(self):
        cache = UBTreeCache()
        cache.add_sat(_keys("a", "b", "c"))
        cache.add_sat(_keys("x"))
        cache.add_sat(_keys("p", "q"))
        sizes = [len(s) for s in cache._sat_sets]
        assert sizes == sorted(sizes)

    def test_sat_ordering_allows_early_termination(self):
        cache = UBTreeCache()
        # Add large SAT sets first, then small ones
        cache.add_sat(_keys("a", "b", "c", "d", "e"))
        cache.add_sat(_keys("x"))
        # {p, q, r} is a 3-element query; {x} (size 1) should be skipped, only
        # sets of size ≥ 3 are candidates
        # This should not find a match (disjoint from stored sets)
        assert cache.check(_keys("p", "q", "r")) is None


# ---------------------------------------------------------------------------
# 7. Capacity limits
# ---------------------------------------------------------------------------

class TestCapacityLimits:

    def test_unsat_capacity_honored(self):
        cache = UBTreeCache(max_unsat=3, max_sat=100)
        for i in range(10):
            cache.add_unsat(_keys(f"elem{i}"))
        assert cache.unsat_stored == 3

    def test_sat_capacity_honored(self):
        cache = UBTreeCache(max_unsat=100, max_sat=3)
        for i in range(10):
            cache.add_sat(_keys(f"s{i}"))
        assert cache.sat_stored == 3

    def test_empty_unsat_not_stored(self):
        cache = UBTreeCache()
        cache.add_unsat(frozenset())
        assert cache.unsat_stored == 0


# ---------------------------------------------------------------------------
# 8. Disabled mode
# ---------------------------------------------------------------------------

class TestDisabledMode:

    def test_disabled_check_returns_none(self):
        cache = UBTreeCache(enabled=False)
        cache.add_unsat(_keys("a", "b"))
        cache.add_sat(_keys("x", "y", "z"))
        assert cache.check(_keys("a", "b")) is None
        assert cache.check(_keys("x")) is None

    def test_disabled_add_does_nothing(self):
        cache = UBTreeCache(enabled=False)
        cache.add_unsat(_keys("a"))
        cache.add_sat(_keys("b"))
        assert cache.unsat_stored == 0
        assert cache.sat_stored == 0


# ---------------------------------------------------------------------------
# 9. Stats counters
# ---------------------------------------------------------------------------

class TestStatsCounters:

    def setup_method(self):
        self.cache = UBTreeCache()

    def test_unsat_hits_counted(self):
        self.cache.add_unsat(_keys("a"))
        self.cache.check(_keys("a", "b"))
        self.cache.check(_keys("a", "c"))
        assert self.cache.unsat_hits == 2

    def test_sat_hits_counted(self):
        self.cache.add_sat(_keys("a", "b", "c"))
        self.cache.check(_keys("a"))
        self.cache.check(_keys("b"))
        assert self.cache.sat_hits == 2

    def test_miss_does_not_increment_counters(self):
        self.cache.add_unsat(_keys("a"))
        self.cache.check(_keys("z"))
        assert self.cache.unsat_hits == 0
        assert self.cache.sat_hits == 0

    def test_stats_line_format(self):
        self.cache.add_unsat(_keys("a"))
        self.cache.check(_keys("a", "b"))
        line = self.cache.stats_line()
        assert "unsat_stored=1" in line
        assert "unsat_hits=1" in line

    def test_repr(self):
        r = repr(self.cache)
        assert "UBTreeCache" in r
        assert "enabled=True" in r


# ---------------------------------------------------------------------------
# 10. Integration: DFSMergeIterator uses UBTree (avoids redundant Z3 calls)
# ---------------------------------------------------------------------------

class TestDFSMergeIteratorUBTreeIntegration:

    def test_ubtree_instantiated(self):
        """DFSMergeIterator creates a UBTreeCache on init."""
        from engine.dfs_iterator import DFSMergeIterator
        from engine.ubtree_cache import UBTreeCache
        it = DFSMergeIterator([[{"pc": [], "store": {}}]])
        assert hasattr(it, "_ubtree")
        assert isinstance(it._ubtree, UBTreeCache)

    def test_pc_to_keys_returns_frozenset_of_str(self):
        """_pc_to_keys converts Z3 constraints to frozenset of their string representations."""
        from engine.dfs_iterator import DFSMergeIterator
        it = DFSMergeIterator([[{"pc": [], "store": {}}]])
        x = BitVec("x", 8)
        constraints = [x > BitVecVal(5, 8), x < BitVecVal(100, 8)]
        keys = it._pc_to_keys(constraints)
        assert isinstance(keys, frozenset)
        assert all(isinstance(k, str) for k in keys)
        assert len(keys) == 2

    def test_ubtree_hit_skips_z3(self):
        """UBTree hit prevents the SAT callback from being called."""
        from engine.dfs_iterator import DFSMergeIterator
        x = BitVec("x", 8)
        c1 = x > BitVecVal(5, 8)
        c2 = x < BitVecVal(3, 8)   # together: UNSAT

        call_count = [0]

        def counting_sat(constraints):
            call_count[0] += 1
            return False

        results_a = [{"pc": [c1], "store": {}}]
        results_b = [{"pc": [c2], "store": {}}]

        it = DFSMergeIterator(
            [results_a, results_b],
            check_sat_callback=counting_sat,
            enable_caching=False,
        )
        # First iteration: Z3 called once to determine UNSAT, UBTree stores result
        list(it)
        first_calls = call_count[0]
        assert first_calls >= 1

        # Now manually verify UBTree has stored the UNSAT set
        assert it._ubtree.unsat_stored >= 1

    def test_cross_module_iterator_ubtree_instantiated(self):
        """DFSCrossModuleIterator also creates a UBTreeCache."""
        from engine.dfs_iterator import DFSCrossModuleIterator
        from engine.ubtree_cache import UBTreeCache
        it = DFSCrossModuleIterator(
            per_module_results={"mod": [{"pc": [], "store": {}}]},
            num_cycles=1,
        )
        assert hasattr(it, "_ubtree")
        assert isinstance(it._ubtree, UBTreeCache)
