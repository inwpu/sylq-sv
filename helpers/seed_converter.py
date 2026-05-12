"""
T-18: SecuritySeedConverter — fuzzer seed → SylQ-SV initial path constraints.

Implements Phase 2 of the FuzzSym hybrid fuzzing framework:
converts concrete input vectors discovered by a property-directed fuzzer
into Z3 BitVecVal stores that SylQ-SV uses to seed cycle_store before
symbolic exploration begins.

Seed file format (JSON)
-----------------------
{
  "tool":        "SylQ-SV FuzzSym",
  "design":      "hackatdac18",
  "seed_cycles": 1,
  "inputs": [
    {
      "cycle": 0,
      "values": {
        "<module_name>": {"<signal>": <int_value>, ...},
        ...
      }
    }
  ]
}

Usage
-----
    from helpers.seed_converter import SecuritySeedConverter

    # Load from file
    ssc = SecuritySeedConverter()
    seed_data = ssc.load_seed_file("seed.json")

    # Convert to cycle_store patches: {cycle_idx: {module: {signal: BitVecVal}}}
    patches = ssc.to_cycle_store_patches(seed_data, signal_widths)

    # Pass to execute_sv() via --seed-file; engine applies patches in cycle loop.

RandomFuzzer (built-in simulator)
----------------------------------
When DifuzzRTL is unavailable, RandomFuzzer generates concrete input sequences
that simulate Phase 1 fuzzing output and write them as seed files.
"""

from __future__ import annotations

import json
import os
import random
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from z3 import BitVecVal

from logger import logger


# ---------------------------------------------------------------------------
# Seed data schema helpers
# ---------------------------------------------------------------------------

def _validate_seed(data: dict) -> None:
    if "seed_cycles" not in data:
        raise ValueError("Seed file missing 'seed_cycles' field")
    if "inputs" not in data or not isinstance(data["inputs"], list):
        raise ValueError("Seed file missing or invalid 'inputs' list")
    for entry in data["inputs"]:
        if "cycle" not in entry or "values" not in entry:
            raise ValueError(f"Seed entry missing 'cycle' or 'values': {entry}")


# ---------------------------------------------------------------------------
# SecuritySeedConverter
# ---------------------------------------------------------------------------

class SecuritySeedConverter:
    """Convert fuzzer-discovered concrete inputs to SylQ-SV cycle_store patches.

    Thread-safety: stateless — safe to call from multiple threads.
    """

    def load_seed_file(self, path: str) -> dict:
        """Load and validate a JSON seed file. Returns the parsed dict."""
        with open(path) as fh:
            data = json.load(fh)
        _validate_seed(data)
        logger.info(
            "[T-18] Seed loaded: design=%s seed_cycles=%d entries=%d  (%s)",
            data.get("design", "?"),
            data["seed_cycles"],
            len(data["inputs"]),
            path,
        )
        return data

    def to_cycle_store_patches(
        self,
        seed_data: dict,
        signal_widths: Optional[Dict[str, Dict[str, int]]] = None,
    ) -> Dict[int, Dict[str, Dict[str, Any]]]:
        """Convert seed data to cycle_store patches ready for engine injection.

        Returns
        -------
        patches : dict[cycle_idx → dict[module_name → dict[signal → BitVecVal]]]
            Only cycles present in seed data are included.
            BitVecVal widths are looked up from signal_widths if provided,
            defaulting to 32 bits when unknown.
        """
        signal_widths = signal_widths or {}
        patches: Dict[int, Dict[str, Dict[str, Any]]] = {}

        for entry in seed_data.get("inputs", []):
            cycle_idx = int(entry["cycle"])
            patches.setdefault(cycle_idx, {})
            for mod_name, sig_vals in entry.get("values", {}).items():
                patches[cycle_idx].setdefault(mod_name, {})
                mod_widths = signal_widths.get(mod_name, {})
                for sig, raw_val in sig_vals.items():
                    width = mod_widths.get(sig, 32)
                    patches[cycle_idx][mod_name][sig] = BitVecVal(int(raw_val), width)

        return patches

    def save_seed_file(
        self,
        path: str,
        seed_cycles: int,
        inputs_per_cycle: List[Dict[str, Dict[str, int]]],
        design: str = "",
        metadata: Optional[dict] = None,
    ) -> None:
        """Serialise a seed to a JSON file.

        Parameters
        ----------
        inputs_per_cycle : list of dicts, one per cycle.
            Each dict: {module_name: {signal: int_value}}
        """
        data = {
            "tool": "SylQ-SV FuzzSym",
            "design": design,
            "seed_cycles": seed_cycles,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "inputs": [
                {"cycle": i, "values": v}
                for i, v in enumerate(inputs_per_cycle)
            ],
        }
        if metadata:
            data["metadata"] = metadata
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as fh:
            json.dump(data, fh, indent=2)
        logger.info("[T-18] Seed file written: %s (%d cycle(s))", path, seed_cycles)


# ---------------------------------------------------------------------------
# RandomFuzzer — built-in Phase-1 simulator
# ---------------------------------------------------------------------------

class RandomFuzzer:
    """Simulate property-directed fuzzing (Phase 1 of FuzzSym).

    Generates random concrete input sequences for a given set of signals
    and writes them as seed files.  Intended for testing the pipeline and
    for benchmarks where DifuzzRTL is not available.

    When `antecedent_signals` is provided, the fuzzer biases random values
    so those signals are more likely to be 1 (simulating antecedent targeting).
    """

    def __init__(
        self,
        rng_seed: int = 42,
        antecedent_signals: Optional[List[str]] = None,
        antecedent_bias: float = 0.8,
    ) -> None:
        self._rng = random.Random(rng_seed)
        self._antecedent = set(antecedent_signals or [])
        self._bias = antecedent_bias

    def generate(
        self,
        module_signal_widths: Dict[str, Dict[str, int]],
        n_cycles: int,
        design: str = "",
    ) -> dict:
        """Generate a seed dict with `n_cycles` of random inputs.

        Returns the seed dict (not written to disk; call save_seed_file separately).
        """
        inputs = []
        for cycle in range(n_cycles):
            cycle_vals: Dict[str, Dict[str, int]] = {}
            for mod_name, sig_widths in module_signal_widths.items():
                sig_vals: Dict[str, int] = {}
                for sig, width in sig_widths.items():
                    max_val = (1 << width) - 1
                    if sig in self._antecedent and width == 1:
                        # Bias 1-bit antecedent signals toward 1
                        sig_vals[sig] = 1 if self._rng.random() < self._bias else 0
                    else:
                        sig_vals[sig] = self._rng.randint(0, max_val)
                cycle_vals[mod_name] = sig_vals
            inputs.append(cycle_vals)

        return {
            "tool": "SylQ-SV FuzzSym/RandomFuzzer",
            "design": design,
            "seed_cycles": n_cycles,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "inputs": [{"cycle": i, "values": v} for i, v in enumerate(inputs)],
        }

    def generate_and_save(
        self,
        path: str,
        module_signal_widths: Dict[str, Dict[str, int]],
        n_cycles: int,
        design: str = "",
    ) -> str:
        """Generate and save a seed file.  Returns the file path."""
        data = self.generate(module_signal_widths, n_cycles, design)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as fh:
            json.dump(data, fh, indent=2)
        logger.info(
            "[T-18] RandomFuzzer seed written: %s (%d cycle(s), %d module(s))",
            path, n_cycles, len(module_signal_widths),
        )
        return path
