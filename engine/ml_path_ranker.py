"""
T-17: ML-guided path prioritization for SylQ-SV symbolic execution.

MLPathRanker wraps an XGBoost (or sklearn GradientBoosting) classifier that
predicts P(violation) for each CFG path before execution.  Paths with higher
predicted probability are explored first, concentrating effort on
security-sensitive code regions.

Training data is collected automatically during every run and saved as JSONL
records to logs/training_data/.  After accumulating enough data the model can
be (re-)trained offline with MLPathRanker.train_from_log().

Environment variables
---------------------
SYLQ_ML_PATH_RANK   "0" to disable ranking (data collection continues)
SYLQ_ML_LOG_DIR     override default log directory (default: logs/training_data)

Usage (inference + data collection)
------------------------------------
    ranker = MLPathRanker(model_path="logs/training_data/model.pkl",
                          log_tag="hackatdac18")
    # Inside explore_block():
    ranked = ranker.rank_paths(paths, cfg, module_name, manager)
    for path in ranked:
        result = explore(path)
        pc_sig = frozenset(str(c) for c in result["pc"])
        ranker.record(path, cfg, module_name, manager,
                      pc_sig=pc_sig, design_name="hackatdac18")
    ranker.flush_log()

Training
--------
    ranker = MLPathRanker(log_tag="hackatdac18")
    ranker.train_from_log()   # reads the most-recently-opened log
    ranker.save_model("logs/training_data/model.pkl")
"""

from __future__ import annotations

import json
import os
import pickle
import time
import warnings
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional

from helpers.path_features import FEATURE_NAMES, extract_path_features
from logger import logger

_RANK_ENABLED: bool = os.environ.get("SYLQ_ML_PATH_RANK", "1") != "0"
_DEFAULT_LOG_DIR: Path = Path(os.environ.get("SYLQ_ML_LOG_DIR", "logs/training_data"))


# ---------------------------------------------------------------------------
# Classifier wrapper
# ---------------------------------------------------------------------------

def _load_classifier(path: str) -> Optional[Any]:
    """Load a pickled sklearn / xgboost classifier from disk."""
    try:
        with open(path, "rb") as fh:
            clf = pickle.load(fh)
        logger.info("[T-17] ML model loaded from %s", path)
        return clf
    except Exception as exc:
        logger.warning("[T-17] Cannot load ML model from %s: %s", path, exc)
        return None


def _save_classifier(clf: Any, path: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as fh:
        pickle.dump(clf, fh)
    logger.info("[T-17] ML model saved to %s", path)


def _train_classifier(X: List[List[float]], y: List[int]) -> Optional[Any]:
    """Train an XGBoost classifier (fallback: sklearn GradientBoosting)."""
    pos = sum(y)
    neg = len(y) - pos
    logger.info("[T-17] Training on %d samples (%d violated, %d clean)", len(X), pos, neg)

    # Prefer XGBoost for speed and performance
    try:
        import xgboost as xgb
        scale_pos = neg / max(pos, 1)
        clf = xgb.XGBClassifier(
            n_estimators=200,
            max_depth=4,
            learning_rate=0.1,
            scale_pos_weight=scale_pos,
            use_label_encoder=False,
            eval_metric="logloss",
            random_state=42,
            verbosity=0,
        )
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            clf.fit(X, y)
        logger.info("[T-17] XGBoost model trained (n_estimators=200, max_depth=4)")
        return clf
    except ImportError:
        pass

    # Fallback: sklearn GradientBoostingClassifier
    try:
        from sklearn.ensemble import GradientBoostingClassifier
        clf = GradientBoostingClassifier(
            n_estimators=200, max_depth=4, learning_rate=0.1, random_state=42
        )
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            clf.fit(X, y)
        logger.info("[T-17] GradientBoosting model trained (sklearn fallback)")
        return clf
    except ImportError:
        logger.warning("[T-17] Neither XGBoost nor scikit-learn available; cannot train.")
        return None


def _predict_proba_violation(clf: Any, features: List[float]) -> float:
    """Return predicted P(violation=1) from the classifier."""
    try:
        proba = clf.predict_proba([features])[0]
        classes = list(clf.classes_)
        idx = classes.index(1) if 1 in classes else -1
        return float(proba[idx]) if idx >= 0 else 0.5
    except Exception:
        return 0.5


# ---------------------------------------------------------------------------
# Heuristic fallback scorer (no model needed)
# ---------------------------------------------------------------------------

def _heuristic_score(features: List[float]) -> float:
    """Security-signal weighted heuristic used when no ML model is loaded.

    Higher score = more security-sensitive path = explore first.
    Feature indices follow FEATURE_NAMES ordering.
    """
    # B-class (security): indices 6-13, weights favour CSR/priv/PMP/debug/key
    b_weights = [0.25, 0.20, 0.10, -0.05, 0.05, 0.15, 0.10, 0.15]
    b_score = sum(w * features[6 + i] for i, w in enumerate(b_weights))

    # C-class: historical violation rate (index 14) is the strongest prior
    c_score = features[14] * 0.5 + features[18] * 0.1  # c1 + c5

    return min(1.0, max(0.0, b_score + c_score))


# ---------------------------------------------------------------------------
# MLPathRanker
# ---------------------------------------------------------------------------

class MLPathRanker:
    """ML-guided path priority ranker.

    Combines (optional) trained classifier with automatic training-data
    collection.  Thread-safety: NOT safe for concurrent use from multiple
    processes (use per-process instances in parallel exploration).
    """

    def __init__(
        self,
        model_path: Optional[str] = None,
        log_tag: str = "",
        spir_hints: Optional[List[str]] = None,
        collect_data: bool = True,
    ) -> None:
        """
        Parameters
        ----------
        model_path  : Path to a pickled classifier. If given and the file exists,
                      the model is loaded immediately.
        log_tag     : Human-readable label appended to the JSONL log file name
                      (e.g. the design name or benchmark).
        spir_hints  : Signal names extracted from SPIR properties (Paper 1 output).
                      Passed through to extract_path_features for b5 computation.
        collect_data: Whether to write per-path records to the JSONL log.
        """
        self._clf: Optional[Any] = None
        self._model_path = model_path
        self._spir_hints: List[str] = spir_hints or []
        self._collect_data = collect_data
        self._enabled = _RANK_ENABLED
        # Guard against forked workers writing to the same log file handle
        self._parent_pid: int = os.getpid()

        self._log_fh = None
        self._log_path: Optional[Path] = None
        self._n_records = 0

        if model_path and os.path.exists(model_path):
            self._clf = _load_classifier(model_path)

        if collect_data:
            self._open_log(log_tag)

    # ------------------------------------------------------------------
    # Model persistence
    # ------------------------------------------------------------------

    def save_model(self, path: Optional[str] = None) -> None:
        """Persist the trained classifier to disk."""
        if self._clf is None:
            logger.warning("[T-17] save_model: no model to save.")
            return
        out = path or self._model_path or str(_DEFAULT_LOG_DIR / "model.pkl")
        _save_classifier(self._clf, out)

    def train_from_log(
        self,
        log_path: Optional[str] = None,
        min_samples: int = 20,
    ) -> bool:
        """Train (or retrain) the classifier from a JSONL log file.

        Parameters
        ----------
        log_path    : Path to JSONL log.  When None, uses the log opened in
                      __init__ (most recently created by this ranker).
        min_samples : Minimum number of records required to start training.

        Returns True on success.
        """
        target = log_path or (str(self._log_path) if self._log_path else None)
        if not target or not os.path.exists(target):
            logger.warning("[T-17] train_from_log: log not found: %s", target)
            return False

        X: List[List[float]] = []
        y: List[int] = []
        with open(target) as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                    feats = rec.get("features")
                    label = rec.get("violated")
                    if feats is not None and label is not None and len(feats) == 28:
                        X.append([float(f) for f in feats])
                        y.append(int(label))
                except Exception:
                    continue

        if len(X) < min_samples:
            logger.warning(
                "[T-17] train_from_log: only %d valid records (need ≥ %d).",
                len(X), min_samples,
            )
            return False

        clf = _train_classifier(X, y)
        if clf is None:
            return False
        self._clf = clf
        return True

    # ------------------------------------------------------------------
    # Scoring / ranking
    # ------------------------------------------------------------------

    def score(self, features: List[float]) -> float:
        """Return predicted P(violation) in [0, 1] for one feature vector."""
        if self._clf is not None:
            return _predict_proba_violation(self._clf, features)
        return _heuristic_score(features)

    def rank_paths(
        self,
        paths: list,
        cfg: Any,
        module_name: str = "",
        manager: Any = None,
    ) -> list:
        """Return *paths* sorted by predicted violation probability (highest first).

        Falls back to the original order when:
        - ranking is disabled (SYLQ_ML_PATH_RANK=0)
        - fewer than 2 paths
        - feature extraction or scoring raises an unexpected exception
        """
        if not self._enabled or len(paths) <= 1:
            return paths

        try:
            scored = []
            for path in paths:
                feats = extract_path_features(
                    path, cfg, module_name, manager, self._spir_hints
                )
                s = self.score(feats)
                scored.append((s, id(path), path))  # id() breaks ties stably

            scored.sort(key=lambda t: t[0], reverse=True)
            ranked = [p for _, _, p in scored]

            top_score = scored[0][0] if scored else 0.0
            n_above_zero = sum(1 for s, _, _ in scored if s > 0)
            if n_above_zero > 0:
                logger.debug(
                    "[T-17] %s: ranked %d paths, %d scored > 0 (top=%.3f)",
                    module_name, len(paths), n_above_zero, top_score,
                )
            return ranked
        except Exception as exc:
            logger.debug("[T-17] rank_paths(%s) error — using default order: %s",
                         module_name, exc)
            return paths

    # ------------------------------------------------------------------
    # Training data collection
    # ------------------------------------------------------------------

    def record(
        self,
        path: list,
        cfg: Any,
        module_name: str = "",
        manager: Any = None,
        pc_sig: Optional[FrozenSet[str]] = None,
        violated: int = 0,
        design_name: str = "",
        cycle: int = 0,
        smt_time: float = 0.0,
        n_constraints: int = 0,
    ) -> None:
        """Record one path exploration result for training data collection.

        Parameters
        ----------
        pc_sig      : frozenset of ``str(constraint)`` values for this path's PC.
                      Used later by label_violations() to match against the
                      violation's combined path conditions.
        violated    : Preliminary label (0 by default; updated by label_violations).
        """
        if not self._collect_data or self._log_fh is None:
            return
        if os.getpid() != self._parent_pid:
            return  # Skip in forked worker processes to avoid concurrent file writes
        try:
            feats = extract_path_features(
                path, cfg, module_name, manager, self._spir_hints
            )
            real_bbs = [n for n in path if n >= 0]
            record: dict = {
                "ts": time.time(),
                "design": design_name,
                "module": module_name,
                "cycle": cycle,
                "path_bb_len": len(real_bbs),
                "n_constraints": n_constraints,
                "smt_time": round(smt_time, 6),
                "violated": violated,
                "features": [round(f, 6) for f in feats],
                "feature_names": FEATURE_NAMES,
                # pc_sig is stored as a sorted list for JSON serialisability;
                # label_violations() can re-match using set intersection.
                "pc_sig": sorted(pc_sig) if pc_sig else [],
            }
            self._log_fh.write(json.dumps(record) + "\n")
            self._log_fh.flush()
            self._n_records += 1
        except Exception as exc:
            logger.debug("[T-17] record() failed: %s", exc)

    def label_violations(
        self,
        violation_pc_sig: FrozenSet[str],
        log_path: Optional[str] = None,
    ) -> int:
        """Rewrite log records: set violated=1 for paths whose PC is a subset
        of the violating combined path condition.

        Parameters
        ----------
        violation_pc_sig : frozenset of constraint strings from the violating
                           path (all_pcs at the time of detection).
        log_path         : Path to the JSONL log to update (default: current log).

        Returns number of records updated.
        """
        target = log_path or (str(self._log_path) if self._log_path else None)
        if not target or not os.path.exists(target):
            return 0

        # Flush current writes before reading back
        if self._log_fh is not None:
            self._log_fh.flush()

        updated = 0
        tmp_path = target + ".tmp"
        try:
            with open(target) as src, open(tmp_path, "w") as dst:
                for line in src:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                        if rec.get("violated", 0) == 0:
                            path_pc = frozenset(rec.get("pc_sig", []))
                            if path_pc and path_pc <= violation_pc_sig:
                                rec["violated"] = 1
                                updated += 1
                        dst.write(json.dumps(rec) + "\n")
                    except Exception:
                        dst.write(line + "\n")
            os.replace(tmp_path, target)
        except Exception as exc:
            logger.warning("[T-17] label_violations failed: %s", exc)
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        return updated

    def _write_prebuilt_record(self, rec: dict) -> None:
        """Write a pre-built record dict (from explore_block) to the JSONL log.

        Called from the main process after parallel_explore_blocks() returns,
        so concurrent-write safety is guaranteed.
        """
        if not self._collect_data or self._log_fh is None:
            return
        try:
            rec.setdefault("feature_names", FEATURE_NAMES)
            self._log_fh.write(json.dumps(rec) + "\n")
            self._log_fh.flush()
            self._n_records += 1
        except Exception as exc:
            logger.debug("[T-17] _write_prebuilt_record() failed: %s", exc)

    def flush_log(self) -> Optional[str]:
        """Flush and close the JSONL training log.  Returns the log file path."""
        if self._log_fh is not None:
            try:
                self._log_fh.flush()
                self._log_fh.close()
            except Exception:
                pass
            self._log_fh = None
        if self._log_path:
            logger.info(
                "[T-17] Training log closed: %s (%d records)",
                self._log_path, self._n_records,
            )
        return str(self._log_path) if self._log_path else None

    @property
    def log_path(self) -> Optional[str]:
        return str(self._log_path) if self._log_path else None

    @property
    def has_model(self) -> bool:
        return self._clf is not None

    @property
    def n_records(self) -> int:
        return self._n_records

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _open_log(self, tag: str) -> None:
        try:
            _DEFAULT_LOG_DIR.mkdir(parents=True, exist_ok=True)
            ts = int(time.time())
            safe = tag.replace("/", "_").replace("\\", "_").replace(".", "_") or "run"
            self._log_path = _DEFAULT_LOG_DIR / f"t17_{safe}_{ts}.jsonl"
            self._log_fh = open(self._log_path, "w")
            logger.info("[T-17] Training log: %s", self._log_path)
        except Exception as exc:
            logger.warning("[T-17] Cannot open training log: %s", exc)
            self._log_fh = None
