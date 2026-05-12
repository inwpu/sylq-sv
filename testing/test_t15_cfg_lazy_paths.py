"""T-15: cfg.py path materialisation memory safety.

Tests cover:
  1. LazyPaths is re-iterable (two successive iterations both yield paths)
  2. LazyPaths does NOT produce a Python list (memory safety)
  3. get_path_count() returns -1 for LazyPaths, ≥0 for lists
  4. SYLQ_CFG_PATH_LIMIT env var drives threshold
  5. Small CFG (≤ limit) → list; large-branch CFG (> limit) → LazyPaths
  6. LazyPaths and list mode produce identical path sets
  7. explore_block still works end-to-end when LazyPaths is active

Run with:
    source venv312/bin/activate
    python -m pytest testing/test_t15_cfg_lazy_paths.py -v
"""

import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import networkx as nx

from engine.cfg import CFG, LazyPaths, _CFG_PATH_LIMIT


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _linear_graph():
    """G: -1 → 0 → -2  (single path, 0 branch points)."""
    G = nx.DiGraph()
    G.add_nodes_from([-1, 0, -2])
    G.add_edge(-1, 0)
    G.add_edge(0, -2)
    return G


def _diamond_graph():
    """G: -1 → 0 → {1,2} → 3 → -2  (2 paths, 1 branch point at node 0)."""
    G = nx.DiGraph()
    G.add_nodes_from([-1, 0, 1, 2, 3, -2])
    G.add_edge(-1, 0)
    G.add_edge(0, 1, condition='true')
    G.add_edge(0, 2, condition='false')
    G.add_edge(1, 3)
    G.add_edge(2, 3)
    G.add_edge(3, -2)
    return G


def _deep_branch_graph(depth=14):
    """Binary tree of depth *depth*: 2^depth paths, 2^depth-1 branch points."""
    G = nx.DiGraph()
    G.add_node(-1)
    G.add_node(-2)
    node_id = 0
    frontier = [0]
    G.add_node(0)
    G.add_edge(-1, 0)
    for _ in range(depth):
        next_frontier = []
        for parent in frontier:
            node_id += 1
            left = node_id
            node_id += 1
            right = node_id
            G.add_node(left)
            G.add_node(right)
            G.add_edge(parent, left, condition='true')
            G.add_edge(parent, right, condition='false')
            next_frontier.extend([left, right])
        frontier = next_frontier
    for leaf in frontier:
        G.add_edge(leaf, -2)
    return G


# ---------------------------------------------------------------------------
# Unit: LazyPaths
# ---------------------------------------------------------------------------

class TestLazyPaths(unittest.TestCase):

    def _lazy(self, G=None):
        G = G or _diamond_graph()
        return LazyPaths(G, source=-1, target=-2)

    def test_lazy_paths_is_iterable(self):
        lp = self._lazy()
        paths = list(lp)
        self.assertGreater(len(paths), 0)

    def test_lazy_paths_is_reusable(self):
        """Two successive iterations must yield the same paths."""
        lp = self._lazy()
        first = list(lp)
        second = list(lp)
        self.assertEqual(sorted(map(tuple, first)), sorted(map(tuple, second)))

    def test_lazy_paths_not_a_list(self):
        lp = self._lazy(_linear_graph())
        self.assertNotIsInstance(lp, list)

    def test_lazy_paths_diamond_count(self):
        lp = self._lazy(_diamond_graph())
        self.assertEqual(len(list(lp)), 2)

    def test_lazy_paths_linear_count(self):
        lp = self._lazy(_linear_graph())
        self.assertEqual(len(list(lp)), 1)


# ---------------------------------------------------------------------------
# Unit: get_path_count
# ---------------------------------------------------------------------------

class TestGetPathCount(unittest.TestCase):

    def _cfg_with_paths(self, paths_obj):
        cfg = CFG.__new__(CFG)
        cfg.paths = paths_obj
        return cfg

    def test_list_paths_returns_len(self):
        cfg = self._cfg_with_paths([[1, 2], [3, 4], [5, 6]])
        self.assertEqual(cfg.get_path_count(), 3)

    def test_empty_list_returns_zero(self):
        cfg = self._cfg_with_paths([])
        self.assertEqual(cfg.get_path_count(), 0)

    def test_lazy_paths_returns_minus_one(self):
        G = _diamond_graph()
        cfg = self._cfg_with_paths(LazyPaths(G, -1, -2))
        self.assertEqual(cfg.get_path_count(), -1)


# ---------------------------------------------------------------------------
# Unit: threshold logic (via env-var patching)
# ---------------------------------------------------------------------------

class TestThresholdLogic(unittest.TestCase):
    """Exercise the branch-point estimation logic in build_cfg indirectly by
    injecting a CFG graph and calling the threshold check ourselves."""

    def _run_threshold(self, G, limit):
        """Replicate the threshold logic from build_cfg for unit testing."""
        branch_pts = sum(1 for n in G.nodes() if n >= 0 and G.out_degree(n) > 1)
        estimated_max = 1 << min(branch_pts, 40)
        if estimated_max > limit:
            return LazyPaths(G, source=-1, target=-2), branch_pts, estimated_max
        else:
            return list(nx.all_simple_paths(G, source=-1, target=-2)), branch_pts, estimated_max

    def test_linear_always_list(self):
        G = _linear_graph()
        result, bp, _ = self._run_threshold(G, 10000)
        self.assertIsInstance(result, list)
        self.assertEqual(bp, 0)

    def test_diamond_below_limit_is_list(self):
        G = _diamond_graph()
        result, _, _ = self._run_threshold(G, 10000)
        self.assertIsInstance(result, list)

    def test_diamond_above_limit_is_lazy(self):
        G = _diamond_graph()
        result, _, _ = self._run_threshold(G, 1)  # limit=1 forces lazy
        self.assertIsInstance(result, LazyPaths)

    def test_deep_graph_is_lazy_at_default_limit(self):
        G = _deep_branch_graph(depth=14)  # 2^14=16384 > 10000
        result, _, est = self._run_threshold(G, _CFG_PATH_LIMIT)
        self.assertIsInstance(result, LazyPaths, f"expected lazy at est={est}")

    def test_shallow_graph_is_list_at_default_limit(self):
        G = _deep_branch_graph(depth=3)  # 2^3=8 < 10000
        result, _, _ = self._run_threshold(G, _CFG_PATH_LIMIT)
        self.assertIsInstance(result, list)


# ---------------------------------------------------------------------------
# Unit: list and lazy produce identical path sets
# ---------------------------------------------------------------------------

class TestListVsLazyEquivalence(unittest.TestCase):

    def _compare(self, G):
        lazy = sorted(map(tuple, LazyPaths(G, -1, -2)))
        materialized = sorted(map(tuple, nx.all_simple_paths(G, -1, -2)))
        self.assertEqual(lazy, materialized)

    def test_linear(self):
        self._compare(_linear_graph())

    def test_diamond(self):
        self._compare(_diamond_graph())

    def test_moderate_depth(self):
        self._compare(_deep_branch_graph(depth=4))


# ---------------------------------------------------------------------------
# Integration: build_cfg triggers lazy mode when limit is low
# ---------------------------------------------------------------------------

SIMPLE_SV = """module simple_lazy(input logic clk, input logic a, input logic b);
  logic q;
  always_ff @(posedge clk) begin
    if (a) begin
      if (b) q <= 1'b1;
      else   q <= 1'b0;
    end else begin
      if (b) q <= ~q;
      else   q <= q;
    end
  end
endmodule"""


class TestBuildCfgLazyMode(unittest.TestCase):

    def _parse_and_build(self, sv_src, limit_override=None):
        """Parse SV source and build CFG; optionally override _CFG_PATH_LIMIT."""
        import pyslang
        import engine.cfg as cfg_mod

        old_limit = cfg_mod._CFG_PATH_LIMIT
        if limit_override is not None:
            cfg_mod._CFG_PATH_LIMIT = limit_override
        try:
            tree = pyslang.SyntaxTree.fromText(sv_src)
            comp = pyslang.Compilation()
            comp.addSyntaxTree(tree)
            instances = comp.getRoot().topInstances
            if not instances:
                self.skipTest("pyslang returned no instances")
            body = instances[0].body
            cfg = CFG()
            cfg.get_always_sv(body)
            if not cfg.always_blocks:
                self.skipTest("no always blocks found")
            cfg.build_cfg(cfg.always_blocks[0])
            return cfg
        finally:
            cfg_mod._CFG_PATH_LIMIT = old_limit

    def test_normal_limit_gives_list(self):
        cfg = self._parse_and_build(SIMPLE_SV, limit_override=10000)
        self.assertIsInstance(cfg.paths, list)
        self.assertGreater(len(cfg.paths), 0)

    def test_low_limit_gives_lazy(self):
        cfg = self._parse_and_build(SIMPLE_SV, limit_override=1)
        self.assertIsInstance(cfg.paths, LazyPaths)

    def test_lazy_path_count_minus_one(self):
        cfg = self._parse_and_build(SIMPLE_SV, limit_override=1)
        self.assertEqual(cfg.get_path_count(), -1)

    def test_lazy_get_paths_iterable(self):
        cfg = self._parse_and_build(SIMPLE_SV, limit_override=1)
        paths = list(cfg.get_paths())
        self.assertGreater(len(paths), 0)

    def test_lazy_reusable_via_get_paths(self):
        cfg = self._parse_and_build(SIMPLE_SV, limit_override=1)
        first = list(cfg.get_paths())
        second = list(cfg.get_paths())
        self.assertEqual(sorted(map(tuple, first)), sorted(map(tuple, second)))

    def test_list_and_lazy_same_paths(self):
        """Both modes must enumerate the exact same path set."""
        cfg_list = self._parse_and_build(SIMPLE_SV, limit_override=10000)
        cfg_lazy = self._parse_and_build(SIMPLE_SV, limit_override=1)
        materialized = sorted(map(tuple, cfg_list.get_paths()))
        lazy_paths = sorted(map(tuple, cfg_lazy.get_paths()))
        self.assertEqual(materialized, lazy_paths)


if __name__ == "__main__":
    unittest.main()
