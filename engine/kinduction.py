"""T-16: k-Induction formal proof via SymbiYosys (sby) + yosys-smtbmc.

Complements SylQ-SV's BMC path exploration: after SylQ-SV finds no violation
within N cycles, --k-induction invokes sby to attempt a complete inductive
proof that the property holds for *all* reachable states and all time.

Pipeline:
  1. Write a .sby config file pointing at the original SV sources.
  2. Run sby (SymbiYosys) with mode=prove; it internally runs both
     the BMC base case and the induction step via yosys-smtbmc.
  3. Parse sby's exit code and stdout to classify the result.

Result codes:
  "proved"           – temporal induction succeeded (PASS, rc=0)
  "cex"              – sby BMC base case found a counterexample (FAIL, rc=2,
                       basecase trace present)
  "bmc_pass_no_proof"– BMC clean but induction incomplete; try larger k (FAIL)
  "compile_error"    – sby Yosys frontend couldn't compile the SV (ERROR,
                       rc=16); expected for SVA concurrent assertions
  "tool_error"       – tool not found or unexpected exit code

Supported designs (Yosys subset of SV):
  - immediate assertions inside always blocks: assert (expr)
  - registered state with clock + reset
  Not supported by Yosys frontend (use SylQ-SV for those):
  - concurrent SVA: assert property (@(posedge clk) P |-> Q)
"""

import os
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import List, Optional

from logger import logger

SBY_DEFAULT   = "/opt/oss-cad-suite/bin/sby"
YOSYS_DEFAULT = "/opt/oss-cad-suite/bin/yosys"

_SBY_TEMPLATE = """\
[options]
mode prove
depth {depth}

[engines]
smtbmc

[script]
{reads}
prep{top_arg}

[files]
{files}
"""


@dataclass
class KInductionResult:
    """Result of a k-induction proof attempt."""
    status: str          # proved | cex | bmc_pass_no_proof | compile_error | tool_error
    detail: str          # human-readable explanation
    k_steps: int = 0
    sby_output: str = ""
    assert_location: str = ""   # file:line of failed assertion, if available

    @property
    def proved(self) -> bool:
        return self.status == "proved"

    @property
    def has_cex(self) -> bool:
        return self.status == "cex"


class KInductionProver:
    """Runs sby (SymbiYosys) to attempt k-induction proofs on SV designs.

    The prover is usable only for designs that Yosys can compile (immediate
    assertions in always blocks).  Designs with SVA concurrent assertions
    (assert property @(posedge clk) ...) will receive compile_error.
    """

    def __init__(self, sby_bin: Optional[str] = None):
        self.sby_bin = sby_bin or os.environ.get("SYLQ_SBY", SBY_DEFAULT)

    def available(self) -> bool:
        """True if the sby binary exists on disk."""
        return os.path.isfile(self.sby_bin)

    def run(
        self,
        sv_files: List[str],
        top_module: Optional[str] = None,
        k_steps: int = 20,
        timeout: int = 120,
    ) -> KInductionResult:
        """Run sby in prove mode and return a classified result."""
        if not self.available():
            return KInductionResult(
                status="tool_error",
                detail=f"sby not found at {self.sby_bin}. "
                       f"Set SYLQ_SBY env var or install oss-cad-suite.",
            )

        abs_files = [os.path.abspath(f) for f in sv_files]
        missing = [f for f in abs_files if not os.path.isfile(f)]
        if missing:
            return KInductionResult(
                status="tool_error",
                detail=f"Source file(s) not found: {missing}",
            )

        with tempfile.TemporaryDirectory(prefix="sylq_kinduct_") as tmpdir:
            sby_path = os.path.join(tmpdir, "prove.sby")
            self._write_sby(sby_path, abs_files, top_module, k_steps)
            return self._run_sby(sby_path, k_steps, timeout)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _write_sby(
        self,
        sby_path: str,
        abs_files: List[str],
        top_module: Optional[str],
        k_steps: int,
    ) -> None:
        reads = "\n".join(f"read -sv {f}" for f in abs_files)
        # -top NAME when known; -auto-top lets Yosys pick the only non-instantiated module
        top_arg = f" -top {top_module}" if top_module else " -auto-top"
        files_section = "\n".join(abs_files)
        content = _SBY_TEMPLATE.format(
            depth=k_steps,
            reads=reads,
            top_arg=top_arg,
            files=files_section,
        )
        with open(sby_path, "w") as fh:
            fh.write(content)

    def _run_sby(self, sby_path: str, k_steps: int, timeout: int) -> KInductionResult:
        try:
            proc = subprocess.run(
                [self.sby_bin, "-f", sby_path],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return KInductionResult(
                status="tool_error",
                detail=f"sby timed out after {timeout}s",
                k_steps=k_steps,
            )
        except Exception as exc:
            return KInductionResult(
                status="tool_error",
                detail=f"sby subprocess error: {exc}",
                k_steps=k_steps,
            )

        combined = proc.stdout + proc.stderr
        return self._parse_output(combined, proc.returncode, k_steps)

    @staticmethod
    def _parse_output(combined: str, rc: int, k_steps: int) -> KInductionResult:
        """Classify sby output into a KInductionResult.

        sby RC semantics:
          0  → PASS (k-induction proof succeeded)
          2  → FAIL (counterexample found or induction incomplete)
          16 → ERROR (Yosys compilation failed)
        """
        # Extract failed-assertion location from "Assert failed in <mod>: <file>:<range>"
        assert_loc = ""
        for line in combined.splitlines():
            if "Assert failed in" in line:
                # e.g. "Assert failed in mod: path/file.sv:24.9-24.31 (name)"
                parts = line.split("Assert failed in", 1)
                if len(parts) > 1:
                    assert_loc = parts[1].strip().split("(")[0].strip()
                break

        has_done_pass   = "DONE (PASS"  in combined
        has_done_fail   = "DONE (FAIL"  in combined
        has_done_error  = "DONE (ERROR" in combined
        has_cex_trace   = "counterexample trace [basecase]" in combined
        has_proved      = "successful proof by k-induction" in combined

        if rc == 0 or has_done_pass or has_proved:
            return KInductionResult(
                status="proved",
                detail=f"Property proved by k-induction (k={k_steps}): "
                       "holds for all reachable states and all time.",
                k_steps=k_steps,
                sby_output=combined,
            )

        if rc == 16 or (has_done_error and rc != 0):
            return KInductionResult(
                status="compile_error",
                detail=(
                    "Yosys frontend could not compile the design. "
                    "This is expected for SVA concurrent assertions "
                    "(assert property @(posedge clk) ...) — use SylQ-SV BMC instead."
                ),
                k_steps=k_steps,
                sby_output=combined,
            )

        if rc == 2 or has_done_fail:
            if has_cex_trace:
                return KInductionResult(
                    status="cex",
                    detail=(
                        f"Counterexample found by k-induction BMC phase (k={k_steps}). "
                        + (f"Failed assertion: {assert_loc}" if assert_loc else
                           "See sby trace files for details.")
                    ),
                    k_steps=k_steps,
                    sby_output=combined,
                    assert_location=assert_loc,
                )
            else:
                return KInductionResult(
                    status="bmc_pass_no_proof",
                    detail=(
                        f"BMC base case passed ({k_steps} steps) but induction "
                        "step is incomplete — property not fully proved. "
                        "Try a larger --k-steps value."
                    ),
                    k_steps=k_steps,
                    sby_output=combined,
                )

        return KInductionResult(
            status="tool_error",
            detail=f"sby exited with unexpected code {rc}.",
            k_steps=k_steps,
            sby_output=combined,
        )
