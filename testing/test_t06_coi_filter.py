"""Unit tests for T-06: COI structural-variable filter in merge independence check.

Tests verify that:
1. _is_structural_var / filter_structural_vars correctly classify clk/rst symbols.
2. may_disjoint_skip_merge fires when blocks share ONLY structural variables
   (clk/rst) and their data variables are disjoint.
3. may_disjoint_skip_merge does NOT fire when data variables overlap (even if
   structural variables are also shared).
4. partition_blocks correctly separates blocks that share only structural vars
   into distinct components.
5. The conservative fall-through applies when both sides are purely structural
   (pure rst-branch combinations still reach Z3).

Run with:
    source venv312/bin/activate
    python -m pytest testing/test_t06_coi_filter.py -v
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
from z3 import BitVec, BitVecVal, And, Or, Not, Solver, sat

from engine.feasibility_independence import (
    _is_structural_var,
    filter_structural_vars,
    may_disjoint_skip_merge,
)
from engine.dfs_iterator import partition_blocks


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _bv(name: str, w: int = 8):
    return BitVec(name, w)


def _sym_rst(n: int = 0):
    """Simulate a fresh rst symbol: v{n}_rst."""
    return f"v{n}_rst"


def _sym_clk(n: int = 1):
    return f"v{n}_clk"


def _sym_data(name: str = "data", n: int = 5):
    return f"v{n}_{name}"


# ---------------------------------------------------------------------------
# _is_structural_var
# ---------------------------------------------------------------------------

class TestIsStructuralVar:

    def test_rst_fresh_symbol(self):
        assert _is_structural_var("v0_rst") is True

    def test_clk_fresh_symbol(self):
        assert _is_structural_var("v1_clk") is True

    def test_rst_n_fresh_symbol(self):
        assert _is_structural_var("v2_rst_n") is True

    def test_reset_fresh_symbol(self):
        assert _is_structural_var("v3_reset") is True

    def test_clock_fresh_symbol(self):
        assert _is_structural_var("v4_clock") is True

    def test_arst_fresh_symbol(self):
        assert _is_structural_var("v5_arst") is True

    def test_data_not_structural(self):
        assert _is_structural_var("v6_data") is False

    def test_key_not_structural(self):
        assert _is_structural_var("v7_secret_key") is False

    def test_plain_bare_name_rst(self):
        # Bare name without v{n}_ prefix should also be detected
        assert _is_structural_var("rst") is True

    def test_plain_bare_name_data(self):
        assert _is_structural_var("data_out") is False

    def test_rst_ni(self):
        assert _is_structural_var("v10_rst_ni") is True

    def test_data_starts_with_rst_like(self):
        # "restore" does not start with "rst" (r-e-s-t-o-r-e vs r-s-t)
        assert _is_structural_var("v11_restore") is False

    def test_nrst(self):
        assert _is_structural_var("v12_nrst") is True


# ---------------------------------------------------------------------------
# filter_structural_vars
# ---------------------------------------------------------------------------

class TestFilterStructuralVars:

    def test_removes_rst_and_clk(self):
        vs = {"v0_rst", "v1_clk", "v5_data"}
        result = filter_structural_vars(vs)
        assert result == {"v5_data"}

    def test_all_structural_gives_empty(self):
        vs = {"v0_rst", "v1_clk", "v2_rst_n"}
        assert filter_structural_vars(vs) == set()

    def test_no_structural_unchanged(self):
        vs = {"v5_data", "v6_key", "v7_plain"}
        assert filter_structural_vars(vs) == vs

    def test_empty_input(self):
        assert filter_structural_vars(set()) == set()


# ---------------------------------------------------------------------------
# may_disjoint_skip_merge — COI filter behaviour
# ---------------------------------------------------------------------------

class TestMayDisjointSkipMergeCOI:
    """Verify that the COI filter enables the skip when only clk/rst overlaps."""

    def _make_pc(self, cond):
        """Wrap a Z3 expression as a single-element PC list."""
        return [cond]

    def test_skip_when_only_rst_shared_and_data_disjoint(self):
        """Two blocks share rst but have different data vars — should skip SMT."""
        rst = _bv(_sym_rst(0))
        data_a = _bv(_sym_data("data_a", 5))
        data_b = _bv(_sym_data("data_b", 6))

        pc_a = [rst == 0, data_a != 0]
        pc_b = [rst == 0, data_b > 0]

        vars_a = {_sym_rst(0), _sym_data("data_a", 5)}
        vars_b = {_sym_rst(0), _sym_data("data_b", 6)}

        assert may_disjoint_skip_merge(vars_a, vars_b, pc_a, pc_b) is True

    def test_no_skip_when_data_overlaps(self):
        """Two blocks sharing a data variable must not skip the SMT check."""
        rst = _bv(_sym_rst(0))
        shared = _bv(_sym_data("shared", 5))

        pc_a = [rst == 0, shared != 0]
        pc_b = [rst == 0, shared < 10]

        vars_a = {_sym_rst(0), _sym_data("shared", 5)}
        vars_b = {_sym_rst(0), _sym_data("shared", 5)}

        assert may_disjoint_skip_merge(vars_a, vars_b, pc_a, pc_b) is False

    def test_no_skip_purely_structural_both_sides(self):
        """Both sides pure-structural (only rst) → conservative, don't skip.
        This prevents missed UNSAT detection for rst==1 vs rst==0 conflicts."""
        rst = _bv(_sym_rst(0))

        pc_a = [rst == 1]
        pc_b = [rst == 0]

        vars_a = {_sym_rst(0)}
        vars_b = {_sym_rst(0)}

        # Conservative: both sides purely structural → do NOT skip
        assert may_disjoint_skip_merge(vars_a, vars_b, pc_a, pc_b) is False

    def test_skip_when_rst_and_clk_shared_data_disjoint(self):
        """clk AND rst shared, but data variables are disjoint — should skip."""
        rst = _bv(_sym_rst(0))
        clk = _bv(_sym_clk(1))
        a = _bv(_sym_data("a", 5))
        b = _bv(_sym_data("b", 6))

        pc_a = [rst == 0, clk == 1, a > 5]
        pc_b = [rst == 0, clk == 1, b < 3]

        vars_a = {_sym_rst(0), _sym_clk(1), _sym_data("a", 5)}
        vars_b = {_sym_rst(0), _sym_clk(1), _sym_data("b", 6)}

        assert may_disjoint_skip_merge(vars_a, vars_b, pc_a, pc_b) is True

    def test_empty_pcs_skip(self):
        """Empty path conditions are trivially independent."""
        assert may_disjoint_skip_merge(set(), set(), [], []) is True

    def test_one_side_structural_other_data(self):
        """One side has only structural, other has data — conservative on pure-structural."""
        rst = _bv(_sym_rst(0))
        data = _bv(_sym_data("d", 5))

        pc_a = [rst == 1]
        pc_b = [rst == 0, data > 0]

        vars_a = {_sym_rst(0)}
        vars_b = {_sym_rst(0), _sym_data("d", 5)}

        # p_data={} (purely structural) → COI filter not applied, fall through
        # to canonical check: {v0_rst} ∩ {v0_rst, v5_d} = {v0_rst} → not disjoint
        result = may_disjoint_skip_merge(vars_a, vars_b, pc_a, pc_b)
        assert result is False


# ---------------------------------------------------------------------------
# partition_blocks with COI filter
# ---------------------------------------------------------------------------

class TestPartitionBlocksCOI:

    def _path(self, pc_exprs: list, store: dict = None) -> dict:
        return {"pc": pc_exprs, "store": store or {}}

    def test_blocks_sharing_only_rst_split_into_separate_components(self):
        """Blocks sharing only rst → different components with COI filter."""
        rst = _bv("v0_rst")
        data_a = _bv("v5_data_a")
        data_b = _bv("v6_data_b")

        block_a = [self._path([rst == 0, data_a > 0])]
        block_b = [self._path([rst == 0, data_b < 5])]

        groups = partition_blocks([block_a, block_b])
        # With COI filter, rst is excluded → data_a ∩ data_b = ∅ → 2 components
        assert len(groups) == 2

    def test_blocks_sharing_data_var_merged_into_one_component(self):
        """Blocks sharing a data variable → same component."""
        shared = _bv("v5_shared")

        block_a = [self._path([shared > 0])]
        block_b = [self._path([shared < 10])]

        groups = partition_blocks([block_a, block_b])
        assert len(groups) == 1

    def test_three_blocks_two_share_data_one_only_rst(self):
        """Of 3 blocks: A+B share data → group1; C has only rst → group2."""
        rst = _bv("v0_rst")
        shared = _bv("v5_shared")
        data_c = _bv("v6_data_c")

        block_a = [self._path([rst == 0, shared > 0])]
        block_b = [self._path([rst == 0, shared < 10])]
        block_c = [self._path([rst == 0, data_c != 0])]

        groups = partition_blocks([block_a, block_b, block_c])
        # A+B share 'shared' → one group; C only shares rst (filtered) → separate
        assert len(groups) == 2

    def test_single_block_returns_one_group(self):
        data = _bv("v5_data")
        groups = partition_blocks([[self._path([data > 0])]])
        assert len(groups) == 1

    def test_empty_block_list(self):
        assert partition_blocks([]) == []

    def test_blocks_no_shared_vars_at_all(self):
        """Completely independent blocks → two components."""
        a = _bv("v5_a")
        b = _bv("v6_b")
        groups = partition_blocks([[self._path([a > 0])], [self._path([b < 5])]])
        assert len(groups) == 2


# ---------------------------------------------------------------------------
# Soundness: COI filter does not hide real UNSAT combinations
# ---------------------------------------------------------------------------

class TestCOISoundness:
    """Validate that the COI filter doesn't cause false-feasibility claims
    on combinations that are actually UNSAT."""

    def _sat(self, constraints: list) -> bool:
        s = Solver()
        for c in constraints:
            s.add(c)
        return s.check() == sat

    def test_conflicting_rst_still_reaches_sat_check(self):
        """rst==1 from block A and rst==0 from block B: UNSAT, should be caught."""
        rst = BitVec("v0_rst", 1)
        pc_a = [rst == 1]
        pc_b = [rst == 0]
        vars_a = {"v0_rst"}
        vars_b = {"v0_rst"}

        skip = may_disjoint_skip_merge(vars_a, vars_b, pc_a, pc_b)
        # Must NOT skip — combined PC is UNSAT
        assert skip is False
        combined = pc_a + pc_b
        assert self._sat(combined) is False

    def test_disjoint_data_blocks_actually_sat(self):
        """Skipped combination (data-disjoint) should be genuinely SAT."""
        rst = BitVec("v0_rst", 1)
        data_a = BitVec("v5_data_a", 8)
        data_b = BitVec("v6_data_b", 8)
        pc_a = [rst == 0, data_a > 0]
        pc_b = [rst == 0, data_b < 5]
        vars_a = {"v0_rst", "v5_data_a"}
        vars_b = {"v0_rst", "v6_data_b"}

        skip = may_disjoint_skip_merge(vars_a, vars_b, pc_a, pc_b)
        assert skip is True
        # Verify the combined PC is indeed SAT
        combined = pc_a + pc_b
        assert self._sat(combined) is True
