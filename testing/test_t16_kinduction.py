"""T-16: k-Induction formal proof via sby (SymbiYosys).

Tests cover:
  1. KInductionResult dataclass properties (.proved, .has_cex)
  2. _parse_output() with mock sby stdout — all status branches
  3. KInductionProver.available() with real and bogus paths
  4. Integration: run() on smoke_assert.sv → proved
  5. Integration: run() on t16_counter_violated.sv → cex
  6. Integration: run() on temporal_assert_t11.sv → compile_error (SVA concurrent)
  7. Integration: missing file → tool_error
  8. Integration: bogus sby binary → tool_error
  9. CLI: --k-induction flag invoked via subprocess

Run with:
    source venv312/bin/activate
    python -m pytest testing/test_t16_kinduction.py -v
"""

import os
import sys
import json
import subprocess
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from engine.kinduction import KInductionProver, KInductionResult

SBY_BIN = "/opt/oss-cad-suite/bin/sby"
SBY_AVAILABLE = os.path.isfile(SBY_BIN)

SMOKE_SV     = "designs/test-designs/smoke_assert.sv"
VIOLATED_SV  = "designs/test-designs/t16_counter_violated.sv"
SVA_CONC_SV  = "designs/test-designs/temporal_assert_t11.sv"

PROJECT_ROOT = os.path.dirname(os.path.dirname(__file__))


# ---------------------------------------------------------------------------
# Unit: KInductionResult dataclass
# ---------------------------------------------------------------------------

class TestKInductionResult(unittest.TestCase):

    def _mk(self, status, detail="x"):
        return KInductionResult(status=status, detail=detail)

    def test_proved_property(self):
        self.assertTrue(self._mk("proved").proved)
        self.assertFalse(self._mk("cex").proved)
        self.assertFalse(self._mk("compile_error").proved)

    def test_has_cex_property(self):
        self.assertTrue(self._mk("cex").has_cex)
        self.assertFalse(self._mk("proved").has_cex)
        self.assertFalse(self._mk("bmc_pass_no_proof").has_cex)

    def test_default_fields(self):
        r = KInductionResult(status="tool_error", detail="d")
        self.assertEqual(r.k_steps, 0)
        self.assertEqual(r.sby_output, "")
        self.assertEqual(r.assert_location, "")

    def test_k_steps_stored(self):
        r = KInductionResult(status="proved", detail="d", k_steps=42)
        self.assertEqual(r.k_steps, 42)


# ---------------------------------------------------------------------------
# Unit: _parse_output — mock sby stdout strings
# ---------------------------------------------------------------------------

MOCK_PASS = """
SBY 00:00:00 [run] engine_0.induction: ##   0:00:00  Temporal induction successful.
SBY 00:00:00 [run] engine_0.basecase:  ##   0:00:00  Status: passed
SBY 00:00:00 [run] summary: engine_0 (smtbmc) returned pass for basecase
SBY 00:00:00 [run] summary: engine_0 (smtbmc) returned pass for induction
SBY 00:00:00 [run] summary: successful proof by k-induction.
SBY 00:00:00 [run] DONE (PASS, rc=0)
"""

MOCK_CEX = """
SBY 00:00:00 [run] engine_0.basecase: ##   0:00:00  BMC failed!
SBY 00:00:00 [run] engine_0.basecase: ##   0:00:00  Assert failed in mymod: design.sv:24.9-24.31 (check_0)
SBY 00:00:00 [run] summary: engine_0 (smtbmc) returned FAIL for basecase
SBY 00:00:00 [run] summary: counterexample trace [basecase]: engine_0/trace.vcd
SBY 00:00:00 [run] DONE (FAIL, rc=2)
"""

MOCK_ERROR = """
SBY 00:00:00 [run] base: design.sv:33: ERROR: syntax error, unexpected '@'
SBY 00:00:00 [run] base: task failed. ERROR.
SBY 00:00:00 [run] DONE (ERROR, rc=16)
"""

MOCK_FAIL_NO_CEX = """
SBY 00:00:00 [run] engine_0.induction: ##   0:00:00  Temporal induction failed!
SBY 00:00:00 [run] summary: engine_0 (smtbmc) returned pass for basecase
SBY 00:00:00 [run] summary: engine_0 (smtbmc) returned FAIL for induction
SBY 00:00:00 [run] DONE (FAIL, rc=2)
"""


class TestParseOutput(unittest.TestCase):

    def _parse(self, text, rc, k=20):
        return KInductionProver._parse_output(text, rc, k)

    def test_pass_gives_proved(self):
        r = self._parse(MOCK_PASS, rc=0)
        self.assertEqual(r.status, "proved")
        self.assertTrue(r.proved)

    def test_pass_k_steps_stored(self):
        r = self._parse(MOCK_PASS, rc=0, k=15)
        self.assertEqual(r.k_steps, 15)

    def test_cex_gives_cex(self):
        r = self._parse(MOCK_CEX, rc=2)
        self.assertEqual(r.status, "cex")
        self.assertTrue(r.has_cex)

    def test_cex_extracts_assert_location(self):
        r = self._parse(MOCK_CEX, rc=2)
        self.assertIn("design.sv:24", r.assert_location)

    def test_error_gives_compile_error(self):
        r = self._parse(MOCK_ERROR, rc=16)
        self.assertEqual(r.status, "compile_error")

    def test_fail_no_cex_gives_bmc_pass_no_proof(self):
        r = self._parse(MOCK_FAIL_NO_CEX, rc=2)
        self.assertEqual(r.status, "bmc_pass_no_proof")

    def test_unexpected_rc_gives_tool_error(self):
        r = self._parse("some output", rc=99)
        self.assertEqual(r.status, "tool_error")

    def test_proved_detail_mentions_k(self):
        r = self._parse(MOCK_PASS, rc=0, k=25)
        self.assertIn("25", r.detail)

    def test_cex_detail_mentions_k(self):
        r = self._parse(MOCK_CEX, rc=2, k=10)
        self.assertIn("10", r.detail)


# ---------------------------------------------------------------------------
# Unit: KInductionProver.available()
# ---------------------------------------------------------------------------

class TestProverAvailable(unittest.TestCase):

    def test_real_path_available(self):
        prover = KInductionProver(SBY_BIN)
        self.assertEqual(prover.available(), SBY_AVAILABLE)

    def test_bogus_path_not_available(self):
        prover = KInductionProver("/nonexistent/path/sby")
        self.assertFalse(prover.available())

    def test_default_sby_path_set(self):
        prover = KInductionProver()
        self.assertIn("sby", prover.sby_bin)


# ---------------------------------------------------------------------------
# Integration: run() — requires sby installed
# ---------------------------------------------------------------------------

@unittest.skipUnless(SBY_AVAILABLE, "sby not found at " + SBY_BIN)
class TestKInductionIntegration(unittest.TestCase):

    def _prover(self):
        return KInductionProver(SBY_BIN)

    def _abs(self, rel):
        return os.path.join(PROJECT_ROOT, rel)

    def test_smoke_assert_proved(self):
        """Tautological assertions (2-bit <= 3) must be proved by induction."""
        r = self._prover().run([self._abs(SMOKE_SV)], top_module="smoke_assert", k_steps=10)
        self.assertEqual(r.status, "proved", msg=r.detail)
        self.assertTrue(r.proved)

    def test_smoke_assert_proved_k_stored(self):
        r = self._prover().run([self._abs(SMOKE_SV)], top_module="smoke_assert", k_steps=8)
        self.assertEqual(r.k_steps, 8)

    def test_violated_counter_cex(self):
        """Counter that wraps (count < 3) fails → cex."""
        r = self._prover().run([self._abs(VIOLATED_SV)],
                               top_module="t16_counter_violated", k_steps=10)
        self.assertEqual(r.status, "cex", msg=r.detail)
        self.assertTrue(r.has_cex)

    def test_violated_counter_sby_output_populated(self):
        r = self._prover().run([self._abs(VIOLATED_SV)],
                               top_module="t16_counter_violated", k_steps=5)
        self.assertIn("FAIL", r.sby_output)

    def test_sva_concurrent_compile_error(self):
        """SVA concurrent assertions (assert property @(posedge clk) ...)
        are not supported by Yosys frontend → compile_error."""
        r = self._prover().run([self._abs(SVA_CONC_SV)],
                               top_module="temporal_assert_t11", k_steps=5)
        self.assertEqual(r.status, "compile_error", msg=r.detail)

    def test_missing_file_tool_error(self):
        r = self._prover().run(["/no/such/file.sv"], k_steps=5)
        self.assertEqual(r.status, "tool_error")
        self.assertIn("not found", r.detail)

    def test_bogus_sby_tool_error(self):
        prover = KInductionProver("/nonexistent/sby")
        r = prover.run([self._abs(SMOKE_SV)], k_steps=5)
        self.assertEqual(r.status, "tool_error")
        self.assertFalse(r.proved)

    def test_smoke_sby_output_nonempty(self):
        r = self._prover().run([self._abs(SMOKE_SV)], top_module="smoke_assert", k_steps=5)
        self.assertTrue(len(r.sby_output) > 0)


# ---------------------------------------------------------------------------
# Integration: --k-induction CLI flag via subprocess
# ---------------------------------------------------------------------------

@unittest.skipUnless(SBY_AVAILABLE, "sby not found — skipping CLI tests")
class TestKInductionCLI(unittest.TestCase):
    """Smoke-tests that --k-induction integrates correctly in main.py."""

    def _run_main(self, sv_path, extra=None):
        cmd = [sys.executable, "-m", "main", "--sv", "1", sv_path,
               "--k-induction", "--k-steps", "8"]
        if extra:
            cmd.extend(extra)
        return subprocess.run(cmd, capture_output=True, text=True,
                              cwd=PROJECT_ROOT, timeout=60)

    def test_smoke_cli_proved_in_output(self):
        r = self._run_main(os.path.join(PROJECT_ROOT, SMOKE_SV))
        combined = r.stdout + r.stderr
        self.assertIn("PROVED", combined,
                      msg="Expected 'PROVED' in k-induction output")

    def test_violated_cli_no_kinduction(self):
        """When SylQ-SV finds a violation first, k-induction is NOT triggered."""
        # t16_counter_violated has no concurrent assertions so SylQ-SV may or may
        # not find a violation; but if it does, T-16 block is skipped.
        # We just verify main.py exits cleanly (no crash).
        r = self._run_main(os.path.join(PROJECT_ROOT, VIOLATED_SV))
        self.assertIn(r.returncode, [0, 1])

    def test_sva_concurrent_cli_compile_error_logged(self):
        """SVA concurrent design: SylQ-SV finds violation → k-induction skipped."""
        r = self._run_main(os.path.join(PROJECT_ROOT, SVA_CONC_SV))
        # SylQ-SV should find violation; k-induction block is NOT entered
        combined = r.stdout + r.stderr
        self.assertNotIn("T-16: K-INDUCTION PROOF", combined,
                         msg="k-induction should be skipped when SylQ-SV finds violation")


if __name__ == "__main__":
    unittest.main()
