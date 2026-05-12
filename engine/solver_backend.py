"""T-08: Pluggable SMT solver backend for SylQ-SV.

Provides a common interface over Z3 (default) and Yices2 (process-based
SMT-LIB2), plus a Portfolio backend that races both in parallel threads.

Environment variables:
  SYLQ_SOLVER         — override default backend: "z3" | "yices2" | "portfolio"
  SYLQ_YICES2_BIN     — path to yices-smt2 binary
                         (default: /opt/oss-cad-suite/bin/yices-smt2)
  SYLQ_SOLVER_TIMEOUT — default per-query timeout in milliseconds (default 10000)

Usage:
  from engine.solver_backend import get_backend, Z3Backend, Yices2Backend, PortfolioBackend

  backend = get_backend("portfolio")   # or "z3" / "yices2"
  is_sat = backend.check_sat(constraints)
  is_sat, model = backend.check_sat_with_model(constraints)
"""

from __future__ import annotations

import os
import subprocess
import threading
import time
from abc import ABC, abstractmethod
from typing import List, Optional, Tuple, Any

from z3 import Solver, ExprRef, sat, unsat, Not

YICES2_BIN_DEFAULT = "/opt/oss-cad-suite/bin/yices-smt2"
YICES2_BIN = os.environ.get("SYLQ_YICES2_BIN", YICES2_BIN_DEFAULT)
_DEFAULT_TIMEOUT_MS = int(os.environ.get("SYLQ_SOLVER_TIMEOUT", "10000"))

try:
    from z3 import unknown as _z3_unknown
except Exception:
    _z3_unknown = None


class SolverBackend(ABC):
    """Abstract SMT solver backend."""

    @abstractmethod
    def check_sat(self, constraints: List[ExprRef], timeout_ms: int = _DEFAULT_TIMEOUT_MS) -> bool:
        """Return True iff constraints are satisfiable.

        Conservative on timeout / error: returns False (treats as infeasible),
        consistent with the sound-but-incomplete feasibility contract of SylQ-SV.
        """

    @abstractmethod
    def check_sat_with_model(
        self,
        constraints: List[ExprRef],
        timeout_ms: int = _DEFAULT_TIMEOUT_MS,
    ) -> Tuple[bool, Optional[Any]]:
        """Return (is_sat, model).

        model is a Z3 ModelRef when is_sat=True and this backend supports
        model extraction; None otherwise.  Callers must handle None gracefully.
        """

    @property
    def name(self) -> str:
        return self.__class__.__name__


# ---------------------------------------------------------------------------
# Z3 backend (original behaviour, zero additional dependencies)
# ---------------------------------------------------------------------------

class Z3Backend(SolverBackend):
    """Wraps the existing Z3 Solver; drop-in replacement for the hardcoded calls."""

    def check_sat(self, constraints, timeout_ms=_DEFAULT_TIMEOUT_MS):
        if not constraints:
            return True
        s = Solver()
        try:
            s.set("timeout", timeout_ms)
        except Exception:
            pass
        for c in constraints:
            s.add(c)
        r = s.check()
        return r == sat

    def check_sat_with_model(self, constraints, timeout_ms=_DEFAULT_TIMEOUT_MS):
        if not constraints:
            return True, None
        s = Solver()
        try:
            s.set("timeout", timeout_ms)
        except Exception:
            pass
        for c in constraints:
            s.add(c)
        r = s.check()
        if r == sat:
            return True, s.model()
        return False, None

    @property
    def name(self):
        return "z3"


# ---------------------------------------------------------------------------
# Yices2 backend (subprocess, SMT-LIB2 via yices-smt2)
# ---------------------------------------------------------------------------

def _constraints_to_smt2(constraints: List[ExprRef]) -> str:
    """Serialise a list of Z3 ExprRef constraints to SMT-LIB2 text.

    Z3's to_smt2() produces a self-contained benchmark.  We prepend
    ``(set-logic QF_BV)`` (required by yices-smt2) and strip comment /
    set-info lines that Yices rejects.
    """
    s = Solver()
    for c in constraints:
        s.add(c)
    raw = s.to_smt2()
    out: List[str] = ["(set-logic QF_BV)"]
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(";") or stripped.startswith("(set-info"):
            continue
        out.append(line)
    return "\n".join(out)


class Yices2Backend(SolverBackend):
    """Calls yices-smt2 subprocess with SMT-LIB2 input.

    Model extraction falls back to Z3 (Yices2 model parsing via SMT-LIB2
    ``(get-value ...)`` would require extra round-trips; Z3 is sufficient for
    the infrequent counterexample extraction path).
    """

    def __init__(self, yices2_bin: str = YICES2_BIN):
        self._bin = yices2_bin
        self._available: Optional[bool] = None
        self._warned: bool = False

    def is_available(self) -> bool:
        if self._available is None:
            self._available = os.path.isfile(self._bin) and os.access(self._bin, os.X_OK)
        return self._available

    def _warn_fallback_once(self) -> None:
        if not self._warned:
            import logging
            logging.getLogger("sylq").warning(
                f"[T-08] yices-smt2 not found at '{self._bin}'. "
                "Falling back to Z3. "
                "Install Yices2 (e.g. from https://yices.csl.sri.com/ or "
                "/opt/oss-cad-suite) and set SYLQ_YICES2_BIN if needed."
            )
            self._warned = True

    def check_sat(self, constraints, timeout_ms=_DEFAULT_TIMEOUT_MS):
        if not constraints:
            return True
        if not self.is_available():
            self._warn_fallback_once()
            return Z3Backend().check_sat(constraints, timeout_ms)
        try:
            query = _constraints_to_smt2(constraints)
            return self._check_sat_smt2(query, timeout_ms)
        except Exception:
            return False

    def _check_sat_smt2(self, smt2_str: str, timeout_ms: int = _DEFAULT_TIMEOUT_MS) -> bool:
        """Run the Yices2 subprocess on a pre-serialised SMT-LIB2 string.

        Calls no Z3 API — safe to invoke from a background thread while another
        thread is using Z3.
        """
        try:
            timeout_s = timeout_ms / 1000.0 + 1.0
            proc = subprocess.run(
                [self._bin],
                input=smt2_str,
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
            out = proc.stdout.strip()
            if out == "sat":
                return True
            if out == "unsat":
                return False
            return False  # unknown / error → conservative infeasible
        except subprocess.TimeoutExpired:
            return False
        except Exception:
            return False

    def check_sat_with_model(self, constraints, timeout_ms=_DEFAULT_TIMEOUT_MS):
        is_sat = self.check_sat(constraints, timeout_ms)
        if not is_sat:
            return False, None
        # Re-run through Z3 to extract the model (model parsing from yices
        # stdout would need full SMT-LIB2 get-value round-trips; simpler to
        # let Z3 solve again — this path is only hit on assertion violations).
        s = Solver()
        try:
            s.set("timeout", timeout_ms)
        except Exception:
            pass
        for c in constraints:
            s.add(c)
        r = s.check()
        if r == sat:
            return True, s.model()
        return True, None

    @property
    def name(self):
        return "yices2"


# ---------------------------------------------------------------------------
# Portfolio backend (race Z3 and Yices2 in parallel threads)
# ---------------------------------------------------------------------------

class PortfolioBackend(SolverBackend):
    """Run Z3 and Yices2 concurrently; return the first definitive answer.

    Both threads run simultaneously.  Whichever finishes first sets the
    shared result and signals the event; the other is abandoned (as a daemon
    thread it exits when the process exits, or on the next GC cycle after the
    Yices2 subprocess terminates).

    Model extraction always delegates to Z3 (single path in check_sat_with_model).
    """

    def __init__(self, yices2_bin: str = YICES2_BIN):
        self._z3 = Z3Backend()
        self._y2 = Yices2Backend(yices2_bin)

    def check_sat(self, constraints, timeout_ms=_DEFAULT_TIMEOUT_MS):
        if not constraints:
            return True

        # If Yices2 is unavailable, just use Z3
        if not self._y2.is_available():
            return self._z3.check_sat(constraints, timeout_ms)

        # Serialise constraints ONCE in the calling (main) thread before spawning
        # workers.  Z3's global context is NOT thread-safe: if two threads call
        # Solver.add() concurrently the process segfaults.  By pre-computing the
        # SMT-LIB2 string here the Yices2 thread becomes pure subprocess I/O
        # with no Z3 calls, making the Z3 thread the sole Z3 user.
        try:
            smt2_str = _constraints_to_smt2(constraints)
        except Exception:
            return self._z3.check_sat(constraints, timeout_ms)

        result: List[Optional[bool]] = [None]
        done = threading.Event()

        def _run_z3() -> None:
            try:
                r = self._z3.check_sat(constraints, timeout_ms)
                if not done.is_set():
                    result[0] = r
                    done.set()
            except Exception:
                pass

        def _run_yices2() -> None:
            # Pure subprocess — no Z3 API calls, thread-safe alongside Z3 thread
            try:
                r = self._y2._check_sat_smt2(smt2_str, timeout_ms)
                if not done.is_set():
                    result[0] = r
                    done.set()
            except Exception:
                pass

        t1 = threading.Thread(target=_run_z3, daemon=True)
        t2 = threading.Thread(target=_run_yices2, daemon=True)
        t1.start()
        t2.start()
        # Wait slightly longer than the solver timeout so we always get an answer
        done.wait(timeout=timeout_ms / 1000.0 + 2.0)
        return bool(result[0])

    def check_sat_with_model(self, constraints, timeout_ms=_DEFAULT_TIMEOUT_MS):
        return self._z3.check_sat_with_model(constraints, timeout_ms)

    @property
    def name(self):
        return "portfolio"


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------

_BACKEND_CACHE: dict = {}


def get_backend(name: Optional[str] = None) -> SolverBackend:
    """Return a SolverBackend instance by name.

    name — "z3" | "yices2" | "portfolio" (or None → env SYLQ_SOLVER → "z3").
    Instances are cached (one per name per process).
    """
    if name is None:
        name = os.environ.get("SYLQ_SOLVER", "z3").lower()
    if name not in _BACKEND_CACHE:
        if name == "yices2":
            _BACKEND_CACHE[name] = Yices2Backend()
        elif name == "portfolio":
            _BACKEND_CACHE[name] = PortfolioBackend()
        else:
            _BACKEND_CACHE[name] = Z3Backend()
    return _BACKEND_CACHE[name]
