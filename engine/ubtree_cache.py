"""T-10: UBTree-style subset/superset cache for SAT query results.

Core monotonicity properties (sound for any SMT solver):

  UNSAT monotonicity:
    If a constraint set S is UNSAT, then any superset S ∪ {extra…} is also UNSAT.
    ⟹ When checking Q, if any stored UNSAT set S ⊆ Q, return UNSAT immediately.

  SAT monotonicity:
    If a constraint set S is SAT, then any subset S' ⊆ S is also SAT.
    ⟹ When checking Q, if Q ⊆ any stored SAT set S, return SAT immediately.

This allows the merge step (DFSMergeIterator) to skip Z3 calls for queries
that are provably UNSAT or SAT from previously seen results.

Element keys are str(Z3_ExprRef).  Within a single analysis run Z3 uses
hash-consing, so identical logical constraints produce the same string.

Environment variables:
  SYLQ_UBTREE          — "0" to disable (default "1" = enabled)
  SYLQ_UBTREE_MAX_UNSAT — max stored UNSAT sets (default 10000)
  SYLQ_UBTREE_MAX_SAT  — max stored SAT sets (default 3000)
"""

from __future__ import annotations

import os
from collections import defaultdict
from typing import Dict, FrozenSet, List, Optional

_ENABLED: bool = os.environ.get("SYLQ_UBTREE", "1") != "0"
_MAX_UNSAT: int = int(os.environ.get("SYLQ_UBTREE_MAX_UNSAT", "10000"))
_MAX_SAT: int = int(os.environ.get("SYLQ_UBTREE_MAX_SAT", "3000"))


class UBTreeCache:
    """Subset/superset SAT result cache.

    Thread safety: not thread-safe; intended for single-threaded DFS merge.
    """

    def __init__(
        self,
        max_unsat: int = _MAX_UNSAT,
        max_sat: int = _MAX_SAT,
        enabled: bool = _ENABLED,
    ) -> None:
        self._enabled = enabled
        self._max_unsat = max_unsat
        self._max_sat = max_sat

        # UNSAT index: elem → list of stored UNSAT frozensets containing that elem.
        # Allows O(|query|) candidate lookup: only check UNSAT sets that share at
        # least one element with the query (necessary for the subset relation).
        self._unsat_index: Dict[str, List[FrozenSet[str]]] = defaultdict(list)
        self._unsat_count: int = 0

        # SAT sets stored in ascending size order so we can short-circuit early:
        # if stored SAT set is smaller than query it cannot be a superset of query.
        self._sat_sets: List[FrozenSet[str]] = []

        # Statistics
        self.unsat_hits: int = 0
        self.sat_hits: int = 0
        self.unsat_stored: int = 0
        self.sat_stored: int = 0

    @property
    def enabled(self) -> bool:
        return self._enabled

    # ------------------------------------------------------------------
    # Storage
    # ------------------------------------------------------------------

    def add_unsat(self, keys: FrozenSet[str]) -> None:
        """Record a constraint set that is known UNSAT."""
        if not self._enabled or not keys or self._unsat_count >= self._max_unsat:
            return
        for elem in keys:
            self._unsat_index[elem].append(keys)
        self._unsat_count += 1
        self.unsat_stored += 1

    def add_sat(self, keys: FrozenSet[str]) -> None:
        """Record a constraint set that is known SAT."""
        if not self._enabled or self.sat_stored >= self._max_sat:
            return
        # Maintain ascending-size order via linear insertion (sets are small)
        n = len(keys)
        i = len(self._sat_sets)
        while i > 0 and len(self._sat_sets[i - 1]) > n:
            i -= 1
        self._sat_sets.insert(i, keys)
        self.sat_stored += 1

    # ------------------------------------------------------------------
    # Lookup
    # ------------------------------------------------------------------

    def check(self, keys: FrozenSet[str]) -> Optional[bool]:
        """Return False (UNSAT), True (SAT), or None (unknown).

        False — some stored UNSAT set is a subset of *keys*; the query must be UNSAT.
        True  — *keys* is a subset of some stored SAT set; the query must be SAT.
        None  — cache miss; caller must invoke the solver.
        """
        if not self._enabled or not keys:
            return None

        # --- UNSAT check ---
        # Visit each stored UNSAT set that shares ≥1 element with *keys*.
        # A stored set S is a candidate only if S ∩ keys ≠ ∅; if S ⊆ keys,
        # then query is UNSAT.  Use a seen-ids set to avoid re-checking the
        # same stored frozenset when multiple of its elements appear in *keys*.
        seen_ids: set = set()
        for elem in keys:
            for stored in self._unsat_index.get(elem, []):
                sid = id(stored)
                if sid in seen_ids:
                    continue
                seen_ids.add(sid)
                if stored <= keys:          # stored ⊆ keys → UNSAT propagates
                    self.unsat_hits += 1
                    return False

        # --- SAT check ---
        # keys must be a subset of some stored SAT set.
        # Stored sets are sorted ascending by size; skip those smaller than keys.
        n = len(keys)
        for stored in self._sat_sets:
            if len(stored) < n:
                continue                    # stored smaller → cannot contain keys
            if keys <= stored:              # keys ⊆ stored → SAT propagates
                self.sat_hits += 1
                return True

        return None

    # ------------------------------------------------------------------
    # Diagnostics
    # ------------------------------------------------------------------

    def stats_line(self) -> str:
        return (
            f"UBTree(T-10): unsat_stored={self.unsat_stored} "
            f"sat_stored={self.sat_stored} "
            f"unsat_hits={self.unsat_hits} sat_hits={self.sat_hits}"
        )

    def __repr__(self) -> str:
        return (
            f"UBTreeCache(enabled={self._enabled}, "
            f"unsat={self._unsat_count}/{self._max_unsat}, "
            f"sat={self.sat_stored}/{self._max_sat})"
        )
