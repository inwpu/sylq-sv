"""
T-17: Unit tests for ML-guided path prioritization.

Tests cover:
  - extract_path_features: shape, bounds, security pattern matching
  - MLPathRanker.score: heuristic and model paths
  - MLPathRanker.rank_paths: ordering, fallback, disabled state
  - MLPathRanker.record / flush_log: JSONL output format
  - MLPathRanker.label_violations: subset-matching rewrite
  - MLPathRanker.train_from_log: end-to-end with synthetic data
"""

from __future__ import annotations

import json
import os
import pickle
import sys
import tempfile
import types
from pathlib import Path
from typing import Any, List
from unittest.mock import MagicMock, patch

import pytest

# Ensure project root is on sys.path so local imports work
_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from helpers.path_features import FEATURE_NAMES, extract_path_features
from engine.ml_path_ranker import MLPathRanker, _heuristic_score


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_cfg(n_bbs: int = 3, is_comb: bool = False) -> Any:
    """Return a minimal mock CFG with n_bbs real basic blocks and a simple graph."""
    import networkx as nx

    cfg = MagicMock()
    cfg.is_combinational = is_comb

    # Build -1 → 0 → 1 → ... → (n_bbs-1) → -2 with true/false edges
    G = nx.DiGraph()
    G.add_edge(-1, 0, condition="true")
    for i in range(n_bbs - 1):
        G.add_edge(i, i + 1, condition="true")
    G.add_edge(n_bbs - 1, -2, condition=None)
    cfg.graph = G

    # Each BB contains a mock node whose str representation is empty
    cfg.basic_block_list = [[MagicMock(__str__=lambda s: "")] for _ in range(n_bbs)]
    return cfg


def _make_cfg_with_signals(signals: List[str]) -> Any:
    """CFG whose single BB text contains the given signal name strings."""
    import networkx as nx

    cfg = MagicMock()
    cfg.is_combinational = False

    G = nx.DiGraph()
    G.add_edge(-1, 0, condition=None)
    G.add_edge(0, -2, condition=None)
    cfg.graph = G

    text = " ".join(signals)
    node = MagicMock()
    node.__str__ = lambda self: text  # noqa: E731
    cfg.basic_block_list = [[node]]
    return cfg


def _make_path(n_bbs: int = 3) -> list:
    """Return [-1, 0, 1, ..., n_bbs-1, -2]."""
    return [-1] + list(range(n_bbs)) + [-2]


# ---------------------------------------------------------------------------
# Feature extraction
# ---------------------------------------------------------------------------

class TestExtractPathFeatures:
    def test_output_length(self):
        cfg = _make_cfg(3)
        path = _make_path(3)
        feats = extract_path_features(path, cfg)
        assert len(feats) == 28, f"Expected 28 features, got {len(feats)}"

    def test_feature_names_length(self):
        assert len(FEATURE_NAMES) == 28

    def test_all_floats(self):
        cfg = _make_cfg(4)
        feats = extract_path_features(_make_path(4), cfg)
        assert all(isinstance(f, float) for f in feats)

    def test_no_security_signal(self):
        cfg = _make_cfg_with_signals(["data_bus", "count"])
        feats = extract_path_features(_make_path(1), cfg)
        # b4_no_security_signal should be 1.0
        assert feats[9] == 1.0
        # b1_has_csr_signal should be 0.0
        assert feats[6] == 0.0

    def test_csr_signal_detected(self):
        cfg = _make_cfg_with_signals(["mstatus", "mepc"])
        feats = extract_path_features(_make_path(1), cfg)
        assert feats[6] == 1.0, "b1_has_csr_signal should be 1.0"
        assert feats[9] == 0.0, "b4_no_security_signal should be 0.0"

    def test_priv_signal_detected(self):
        cfg = _make_cfg_with_signals(["privilege_mode", "mpp"])
        feats = extract_path_features(_make_path(1), cfg)
        assert feats[7] == 1.0, "b2_has_priv_signal should be 1.0"

    def test_pmp_signal_detected(self):
        cfg = _make_cfg_with_signals(["pmpaddr0", "pmpcfg"])
        feats = extract_path_features(_make_path(1), cfg)
        assert feats[11] == 1.0, "b6_has_pmp_signal should be 1.0"

    def test_debug_signal_detected(self):
        cfg = _make_cfg_with_signals(["jtag_tck", "dmcontrol"])
        feats = extract_path_features(_make_path(1), cfg)
        assert feats[13] == 1.0, "b8_has_debug_iface should be 1.0"

    def test_key_signal_detected(self):
        cfg = _make_cfg_with_signals(["aes_key", "otp_seed"])
        feats = extract_path_features(_make_path(1), cfg)
        # "key" pattern matches, incrementing sec_total → b4 = 0
        assert feats[9] == 0.0

    def test_spir_hints_overlap(self):
        cfg = _make_cfg_with_signals(["secret_key", "rng_seed"])
        feats = extract_path_features(_make_path(1), cfg, spir_hints=["secret_key", "rng_seed", "missing"])
        # b5_spir_overlap_count: 2 of 3 hints found
        assert feats[10] == 2.0

    def test_combinational_flag(self):
        cfg = _make_cfg(2, is_comb=True)
        feats = extract_path_features(_make_path(2), cfg)
        assert feats[20] == 1.0, "d1_is_combinational should be 1.0"

    def test_path_bb_length(self):
        cfg = _make_cfg(5)
        feats = extract_path_features(_make_path(5), cfg)
        assert feats[2] == 5.0, "a3_path_bb_length should be 5.0"

    def test_hierarchy_depth(self):
        cfg = _make_cfg(2)
        feats = extract_path_features(_make_path(2), cfg, module_name="top.core.alu")
        # "top.core.alu" has 2 dots → depth = 2
        assert feats[19] == 2.0, "c6_hierarchy_depth should be 2.0"

    def test_historical_stats_from_manager(self):
        cfg = _make_cfg(2)
        manager = MagicMock()
        manager._ml_stats = {
            "top.core": {
                "violation_rate": 0.4,
                "avg_smt_time": 1.5,
                "cache_hit_rate": 0.6,
                "violation_count": 3.0,
            }
        }
        manager._cfg_count_for_module = {"top.core": 4}
        feats = extract_path_features(_make_path(2), cfg, module_name="top.core", manager=manager)
        assert feats[14] == pytest.approx(0.4)   # c1_module_violation_rate
        assert feats[16] == pytest.approx(1.5)   # c3_avg_smt_time
        assert feats[17] == pytest.approx(0.6)   # c4_cache_hit_rate
        assert feats[18] == pytest.approx(3.0)   # c5_module_violation_count
        assert feats[21] == pytest.approx(4.0)   # d2_piecewise_count


# ---------------------------------------------------------------------------
# Heuristic scorer
# ---------------------------------------------------------------------------

class TestHeuristicScore:
    def _zero_features(self) -> List[float]:
        return [0.0] * 28

    def test_score_range(self):
        feats = self._zero_features()
        assert 0.0 <= _heuristic_score(feats) <= 1.0

    def test_security_features_increase_score(self):
        base = self._zero_features()
        with_csr = list(base)
        with_csr[6] = 1.0   # b1_has_csr_signal
        assert _heuristic_score(with_csr) > _heuristic_score(base)

    def test_violation_history_increases_score(self):
        base = self._zero_features()
        with_hist = list(base)
        with_hist[14] = 0.8  # c1_module_violation_rate
        assert _heuristic_score(with_hist) > _heuristic_score(base)


# ---------------------------------------------------------------------------
# MLPathRanker: ranking
# ---------------------------------------------------------------------------

class TestMLPathRankerRanking:
    def _ranker_no_collect(self) -> MLPathRanker:
        return MLPathRanker(collect_data=False)

    def test_rank_returns_same_paths_fewer_than_two(self):
        ranker = self._ranker_no_collect()
        cfg = _make_cfg(2)
        paths = [_make_path(2)]
        result = ranker.rank_paths(paths, cfg)
        assert result is paths  # untouched

    def test_rank_returns_list_of_same_length(self):
        ranker = self._ranker_no_collect()
        cfg = _make_cfg(2)
        paths = [_make_path(2), _make_path(2), _make_path(2)]
        result = ranker.rank_paths(paths, cfg)
        assert len(result) == len(paths)

    def test_rank_puts_security_path_first(self):
        """A path containing 'mstatus' (CSR) should rank above a non-security path."""
        ranker = self._ranker_no_collect()

        import networkx as nx

        def _cfg_with_node_text(text: str):
            cfg = MagicMock()
            cfg.is_combinational = False
            G = nx.DiGraph()
            G.add_edge(-1, 0, condition=None)
            G.add_edge(0, -2, condition=None)
            cfg.graph = G
            node = MagicMock()
            node.__str__ = lambda self: text
            cfg.basic_block_list = [[node]]
            return cfg

        cfg_sec = _cfg_with_node_text("mstatus mtvec mepc csr_write")
        cfg_plain = _cfg_with_node_text("data_out count_reg")

        # Use the security-rich CFG for ranking context
        ranker2 = self._ranker_no_collect()
        path_sec = _make_path(1)
        path_plain = _make_path(1)

        # Manually score
        feats_sec = extract_path_features(path_sec, cfg_sec)
        feats_plain = extract_path_features(path_plain, cfg_plain)
        score_sec = ranker2.score(feats_sec)
        score_plain = ranker2.score(feats_plain)
        assert score_sec > score_plain

    def test_rank_disabled_returns_original_order(self):
        """When SYLQ_ML_PATH_RANK=0, rank_paths returns original list unchanged."""
        with patch("engine.ml_path_ranker._RANK_ENABLED", False):
            ranker = MLPathRanker(collect_data=False)
            cfg = _make_cfg(3)
            paths = [_make_path(3), _make_path(2), _make_path(1)]
            result = ranker.rank_paths(paths, cfg)
            assert result is paths


# ---------------------------------------------------------------------------
# MLPathRanker: data collection (record + flush_log)
# ---------------------------------------------------------------------------

class TestMLPathRankerCollection:
    def test_record_writes_jsonl(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("engine.ml_path_ranker._DEFAULT_LOG_DIR", Path(tmpdir)):
                ranker = MLPathRanker(log_tag="test_design", collect_data=True)
                cfg = _make_cfg(2)
                path = _make_path(2)
                ranker.record(path, cfg, module_name="top.mod",
                              pc_sig=frozenset(["x > 0", "y < 10"]),
                              smt_time=0.01, n_constraints=2)
                log_path = ranker.flush_log()
                assert log_path is not None
                assert os.path.exists(log_path)
                with open(log_path) as f:
                    lines = [l.strip() for l in f if l.strip()]
                assert len(lines) == 1
                rec = json.loads(lines[0])
                assert rec["module"] == "top.mod"
                assert len(rec["features"]) == 28
                assert set(rec["pc_sig"]) == {"x > 0", "y < 10"}

    def test_n_records_increments(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("engine.ml_path_ranker._DEFAULT_LOG_DIR", Path(tmpdir)):
                ranker = MLPathRanker(log_tag="t17_count", collect_data=True)
                cfg = _make_cfg(2)
                for _ in range(5):
                    ranker.record(_make_path(2), cfg)
                assert ranker.n_records == 5
                ranker.flush_log()

    def test_no_collect_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("engine.ml_path_ranker._DEFAULT_LOG_DIR", Path(tmpdir)):
                ranker = MLPathRanker(log_tag="nocollect", collect_data=False)
                cfg = _make_cfg(2)
                ranker.record(_make_path(2), cfg)
                log_path = ranker.flush_log()
                assert log_path is None


# ---------------------------------------------------------------------------
# MLPathRanker: label_violations
# ---------------------------------------------------------------------------

class TestLabelViolations:
    def _write_log(self, tmpdir: str, records: list) -> str:
        log_path = os.path.join(tmpdir, "test.jsonl")
        with open(log_path, "w") as f:
            for rec in records:
                f.write(json.dumps(rec) + "\n")
        return log_path

    def test_labels_subset_paths(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            viol_pc = frozenset(["a > 0", "b == 1", "c < 5"])
            records = [
                {"features": [0.0] * 28, "violated": 0,
                 "pc_sig": ["a > 0", "b == 1"]},         # subset → label
                {"features": [0.0] * 28, "violated": 0,
                 "pc_sig": ["a > 0", "x == 9"]},         # not subset → keep 0
                {"features": [0.0] * 28, "violated": 0,
                 "pc_sig": []},                           # empty sig → keep 0
            ]
            log_path = self._write_log(tmpdir, records)

            with patch("engine.ml_path_ranker._DEFAULT_LOG_DIR", Path(tmpdir)):
                ranker = MLPathRanker(collect_data=False)
                n = ranker.label_violations(viol_pc, log_path=log_path)

            assert n == 1
            with open(log_path) as f:
                updated = [json.loads(l) for l in f if l.strip()]
            assert updated[0]["violated"] == 1
            assert updated[1]["violated"] == 0
            assert updated[2]["violated"] == 0

    def test_already_labeled_not_double_counted(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            viol_pc = frozenset(["x == 1"])
            records = [
                {"features": [0.0] * 28, "violated": 1, "pc_sig": ["x == 1"]},
            ]
            log_path = self._write_log(tmpdir, records)
            with patch("engine.ml_path_ranker._DEFAULT_LOG_DIR", Path(tmpdir)):
                ranker = MLPathRanker(collect_data=False)
                n = ranker.label_violations(viol_pc, log_path=log_path)
            assert n == 0  # already violated=1, skip

    def test_missing_log_returns_zero(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("engine.ml_path_ranker._DEFAULT_LOG_DIR", Path(tmpdir)):
                ranker = MLPathRanker(collect_data=False)
                n = ranker.label_violations(frozenset(["x"]), log_path="/nonexistent/path.jsonl")
            assert n == 0


# ---------------------------------------------------------------------------
# MLPathRanker: train_from_log
# ---------------------------------------------------------------------------

class TestTrainFromLog:
    def _write_training_log(self, tmpdir: str, n_pos: int = 15, n_neg: int = 25) -> str:
        log_path = os.path.join(tmpdir, "train.jsonl")
        import random
        rng = random.Random(42)
        with open(log_path, "w") as f:
            for i in range(n_pos):
                feats = [rng.random() for _ in range(28)]
                feats[6] = 1.0   # b1_has_csr_signal
                f.write(json.dumps({"features": feats, "violated": 1}) + "\n")
            for i in range(n_neg):
                feats = [rng.random() for _ in range(28)]
                feats[6] = 0.0
                f.write(json.dumps({"features": feats, "violated": 0}) + "\n")
        return log_path

    def test_train_from_log_returns_true(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = self._write_training_log(tmpdir)
            with patch("engine.ml_path_ranker._DEFAULT_LOG_DIR", Path(tmpdir)):
                ranker = MLPathRanker(collect_data=False)
                success = ranker.train_from_log(log_path=log_path, min_samples=10)
            assert success
            assert ranker.has_model

    def test_train_from_log_insufficient_data(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = self._write_training_log(tmpdir, n_pos=2, n_neg=3)
            with patch("engine.ml_path_ranker._DEFAULT_LOG_DIR", Path(tmpdir)):
                ranker = MLPathRanker(collect_data=False)
                success = ranker.train_from_log(log_path=log_path, min_samples=50)
            assert not success
            assert not ranker.has_model

    def test_score_after_training_is_float_in_range(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = self._write_training_log(tmpdir, n_pos=20, n_neg=30)
            with patch("engine.ml_path_ranker._DEFAULT_LOG_DIR", Path(tmpdir)):
                ranker = MLPathRanker(collect_data=False)
                ranker.train_from_log(log_path=log_path, min_samples=10)
            feats = [0.0] * 28
            feats[6] = 1.0
            score = ranker.score(feats)
            assert 0.0 <= score <= 1.0

    def test_save_and_load_model(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = self._write_training_log(tmpdir, n_pos=20, n_neg=30)
            model_path = os.path.join(tmpdir, "model.pkl")
            with patch("engine.ml_path_ranker._DEFAULT_LOG_DIR", Path(tmpdir)):
                ranker = MLPathRanker(collect_data=False)
                ranker.train_from_log(log_path=log_path, min_samples=10)
                ranker.save_model(model_path)
                assert os.path.exists(model_path)
                # Load in a new ranker
                ranker2 = MLPathRanker(model_path=model_path, collect_data=False)
            assert ranker2.has_model
            feats = [0.5] * 28
            assert 0.0 <= ranker2.score(feats) <= 1.0
