"""
T-18: Unit tests for FuzzSym hybrid fuzzing seed infrastructure.

Tests SecuritySeedConverter (seed loading / patch generation) and
RandomFuzzer (Phase-1 simulator) from helpers/seed_converter.py.
"""

import json
import os
import tempfile
import unittest

from z3 import BitVecVal, is_bv

from helpers.seed_converter import RandomFuzzer, SecuritySeedConverter


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

MINIMAL_SEED = {
    "tool": "SylQ-SV FuzzSym",
    "design": "test_design",
    "seed_cycles": 1,
    "inputs": [
        {
            "cycle": 0,
            "values": {
                "mod_a": {"sig_x": 3, "sig_y": 255},
                "mod_b": {"enable": 1},
            },
        }
    ],
}

MULTI_CYCLE_SEED = {
    "tool": "SylQ-SV FuzzSym",
    "design": "test_design",
    "seed_cycles": 2,
    "inputs": [
        {"cycle": 0, "values": {"mod_a": {"sig_x": 0}}},
        {"cycle": 1, "values": {"mod_a": {"sig_x": 7}, "mod_b": {"en": 1}}},
    ],
}


def _write_seed_file(data: dict) -> str:
    """Write seed dict to a temp file; caller must unlink."""
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh)
    return path


# ---------------------------------------------------------------------------
# SecuritySeedConverter — validation
# ---------------------------------------------------------------------------

class TestSeedValidation(unittest.TestCase):
    def setUp(self):
        self.ssc = SecuritySeedConverter()

    def test_missing_seed_cycles_raises(self):
        bad = {"inputs": []}
        with self.assertRaises(ValueError):
            from helpers.seed_converter import _validate_seed
            _validate_seed(bad)

    def test_missing_inputs_raises(self):
        bad = {"seed_cycles": 1}
        with self.assertRaises(ValueError):
            from helpers.seed_converter import _validate_seed
            _validate_seed(bad)

    def test_invalid_inputs_type_raises(self):
        bad = {"seed_cycles": 1, "inputs": "not-a-list"}
        with self.assertRaises(ValueError):
            from helpers.seed_converter import _validate_seed
            _validate_seed(bad)

    def test_entry_missing_cycle_raises(self):
        bad = {"seed_cycles": 1, "inputs": [{"values": {}}]}
        with self.assertRaises(ValueError):
            from helpers.seed_converter import _validate_seed
            _validate_seed(bad)

    def test_entry_missing_values_raises(self):
        bad = {"seed_cycles": 1, "inputs": [{"cycle": 0}]}
        with self.assertRaises(ValueError):
            from helpers.seed_converter import _validate_seed
            _validate_seed(bad)

    def test_valid_seed_passes(self):
        from helpers.seed_converter import _validate_seed
        _validate_seed(MINIMAL_SEED)  # Should not raise


# ---------------------------------------------------------------------------
# SecuritySeedConverter — load_seed_file
# ---------------------------------------------------------------------------

class TestLoadSeedFile(unittest.TestCase):
    def setUp(self):
        self.ssc = SecuritySeedConverter()

    def test_load_returns_dict(self):
        path = _write_seed_file(MINIMAL_SEED)
        try:
            data = self.ssc.load_seed_file(path)
        finally:
            os.unlink(path)
        self.assertIsInstance(data, dict)

    def test_load_preserves_fields(self):
        path = _write_seed_file(MINIMAL_SEED)
        try:
            data = self.ssc.load_seed_file(path)
        finally:
            os.unlink(path)
        self.assertEqual(data["seed_cycles"], 1)
        self.assertEqual(data["design"], "test_design")

    def test_load_missing_file_raises(self):
        with self.assertRaises(Exception):
            self.ssc.load_seed_file("/nonexistent_path_xyz.json")

    def test_load_invalid_json_raises(self):
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as fh:
            fh.write("{bad json")
        try:
            with self.assertRaises(Exception):
                self.ssc.load_seed_file(path)
        finally:
            os.unlink(path)


# ---------------------------------------------------------------------------
# SecuritySeedConverter — to_cycle_store_patches
# ---------------------------------------------------------------------------

class TestToCycleStorePatches(unittest.TestCase):
    def setUp(self):
        self.ssc = SecuritySeedConverter()

    def test_patches_keyed_by_cycle(self):
        patches = self.ssc.to_cycle_store_patches(MULTI_CYCLE_SEED)
        self.assertIn(0, patches)
        self.assertIn(1, patches)

    def test_patches_have_correct_module(self):
        patches = self.ssc.to_cycle_store_patches(MINIMAL_SEED)
        self.assertIn("mod_a", patches[0])
        self.assertIn("mod_b", patches[0])

    def test_patches_are_bitvecval(self):
        patches = self.ssc.to_cycle_store_patches(MINIMAL_SEED)
        val = patches[0]["mod_a"]["sig_x"]
        self.assertTrue(is_bv(val))

    def test_bitvecval_correct_value(self):
        patches = self.ssc.to_cycle_store_patches(MINIMAL_SEED)
        val = patches[0]["mod_a"]["sig_x"]
        from z3 import simplify
        self.assertEqual(int(simplify(val).as_long()), 3)

    def test_default_width_is_32(self):
        patches = self.ssc.to_cycle_store_patches(MINIMAL_SEED)
        val = patches[0]["mod_a"]["sig_y"]
        self.assertEqual(val.size(), 32)

    def test_custom_width_applied(self):
        widths = {"mod_b": {"enable": 1}}
        patches = self.ssc.to_cycle_store_patches(MINIMAL_SEED, widths)
        val = patches[0]["mod_b"]["enable"]
        self.assertEqual(val.size(), 1)

    def test_empty_inputs_returns_empty(self):
        data = {"seed_cycles": 0, "inputs": []}
        patches = self.ssc.to_cycle_store_patches(data)
        self.assertEqual(patches, {})

    def test_multi_cycle_both_cycles_present(self):
        patches = self.ssc.to_cycle_store_patches(MULTI_CYCLE_SEED)
        self.assertEqual(len(patches), 2)
        self.assertIn("mod_a", patches[1])
        self.assertIn("mod_b", patches[1])


# ---------------------------------------------------------------------------
# SecuritySeedConverter — save_seed_file
# ---------------------------------------------------------------------------

class TestSaveSeedFile(unittest.TestCase):
    def setUp(self):
        self.ssc = SecuritySeedConverter()

    def test_save_creates_file(self):
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        os.unlink(path)  # let save_seed_file create it
        try:
            self.ssc.save_seed_file(
                path,
                seed_cycles=1,
                inputs_per_cycle=[{"mod": {"sig": 42}}],
                design="unit_test",
            )
            self.assertTrue(os.path.exists(path))
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def test_saved_file_is_valid_json(self):
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        os.unlink(path)
        try:
            self.ssc.save_seed_file(
                path, 1, [{"mod": {"x": 1}}], design="d"
            )
            with open(path) as fh:
                data = json.load(fh)
            self.assertEqual(data["seed_cycles"], 1)
            self.assertEqual(data["design"], "d")
            self.assertEqual(len(data["inputs"]), 1)
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def test_save_roundtrip(self):
        """Save then load should produce identical inputs."""
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        os.unlink(path)
        orig = [{"mod_a": {"x": 7, "y": 0}}, {"mod_a": {"x": 3, "y": 1}}]
        try:
            self.ssc.save_seed_file(path, 2, orig)
            data = self.ssc.load_seed_file(path)
            for i, entry in enumerate(data["inputs"]):
                self.assertEqual(entry["values"], orig[i])
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def test_save_with_metadata(self):
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        os.unlink(path)
        try:
            self.ssc.save_seed_file(
                path, 1, [{}], metadata={"run_id": "abc"}
            )
            with open(path) as fh:
                data = json.load(fh)
            self.assertEqual(data["metadata"]["run_id"], "abc")
        finally:
            if os.path.exists(path):
                os.unlink(path)


# ---------------------------------------------------------------------------
# RandomFuzzer — generate
# ---------------------------------------------------------------------------

class TestRandomFuzzerGenerate(unittest.TestCase):
    def setUp(self):
        self.rf = RandomFuzzer(rng_seed=0)

    def test_generate_returns_dict(self):
        result = self.rf.generate({"m": {"x": 8}}, n_cycles=1)
        self.assertIsInstance(result, dict)

    def test_generate_correct_cycle_count(self):
        result = self.rf.generate({"m": {"x": 8}}, n_cycles=3)
        self.assertEqual(result["seed_cycles"], 3)
        self.assertEqual(len(result["inputs"]), 3)

    def test_generate_cycle_indices_correct(self):
        result = self.rf.generate({"m": {"a": 4}}, n_cycles=2)
        self.assertEqual(result["inputs"][0]["cycle"], 0)
        self.assertEqual(result["inputs"][1]["cycle"], 1)

    def test_generate_values_in_range(self):
        rf = RandomFuzzer(rng_seed=1)
        result = rf.generate({"m": {"x": 4}}, n_cycles=100)
        for entry in result["inputs"]:
            val = entry["values"]["m"]["x"]
            self.assertGreaterEqual(val, 0)
            self.assertLessEqual(val, 15)

    def test_generate_deterministic(self):
        r1 = RandomFuzzer(rng_seed=42).generate({"m": {"x": 8}}, n_cycles=5)
        r2 = RandomFuzzer(rng_seed=42).generate({"m": {"x": 8}}, n_cycles=5)
        self.assertEqual(r1["inputs"], r2["inputs"])

    def test_generate_multiple_modules(self):
        result = self.rf.generate({"ma": {"a": 8}, "mb": {"b": 1}}, n_cycles=1)
        vals = result["inputs"][0]["values"]
        self.assertIn("ma", vals)
        self.assertIn("mb", vals)

    def test_generate_design_field(self):
        result = self.rf.generate({"m": {"x": 8}}, n_cycles=1, design="hackatdac18")
        self.assertEqual(result["design"], "hackatdac18")


# ---------------------------------------------------------------------------
# RandomFuzzer — antecedent bias
# ---------------------------------------------------------------------------

class TestRandomFuzzerAntecedentBias(unittest.TestCase):
    def test_bias_one_bit_signal_skewed(self):
        rf = RandomFuzzer(rng_seed=42, antecedent_signals=["en"], antecedent_bias=0.9)
        result = rf.generate({"m": {"en": 1}}, n_cycles=1000)
        ones = sum(
            entry["values"]["m"]["en"]
            for entry in result["inputs"]
        )
        self.assertGreater(ones, 700)  # bias 0.9 → expect ~900 ones

    def test_bias_does_not_affect_wider_signals(self):
        rf = RandomFuzzer(rng_seed=7, antecedent_signals=["wide"], antecedent_bias=1.0)
        result = rf.generate({"m": {"wide": 8}}, n_cycles=100)
        vals = [entry["values"]["m"]["wide"] for entry in result["inputs"]]
        self.assertGreater(max(vals), 1)  # should not all be 1

    def test_no_antecedent_unbiased(self):
        rf = RandomFuzzer(rng_seed=99)
        result = rf.generate({"m": {"en": 1}}, n_cycles=1000)
        ones = sum(entry["values"]["m"]["en"] for entry in result["inputs"])
        # Uniform dist → ~500 ones; allow wide margin [300, 700]
        self.assertGreater(ones, 300)
        self.assertLess(ones, 700)


# ---------------------------------------------------------------------------
# RandomFuzzer — generate_and_save
# ---------------------------------------------------------------------------

class TestRandomFuzzerGenerateAndSave(unittest.TestCase):
    def test_generate_and_save_creates_file(self):
        rf = RandomFuzzer(rng_seed=0)
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        os.unlink(path)
        try:
            returned = rf.generate_and_save(
                path, {"m": {"x": 8}}, n_cycles=2
            )
            self.assertTrue(os.path.exists(path))
            self.assertEqual(returned, path)
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def test_generate_and_save_produces_valid_seed(self):
        rf = RandomFuzzer(rng_seed=5)
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        os.unlink(path)
        try:
            rf.generate_and_save(path, {"m": {"x": 4}}, n_cycles=3)
            ssc = SecuritySeedConverter()
            data = ssc.load_seed_file(path)  # validates schema
            self.assertEqual(data["seed_cycles"], 3)
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def test_generate_and_save_patches_convertible(self):
        """End-to-end: RandomFuzzer → file → patches with BitVecVal."""
        rf = RandomFuzzer(rng_seed=1)
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        os.unlink(path)
        try:
            rf.generate_and_save(path, {"mod": {"data": 32}}, n_cycles=1)
            ssc = SecuritySeedConverter()
            data = ssc.load_seed_file(path)
            patches = ssc.to_cycle_store_patches(data, {"mod": {"data": 32}})
            self.assertIn(0, patches)
            val = patches[0]["mod"]["data"]
            self.assertTrue(is_bv(val))
            self.assertEqual(val.size(), 32)
        finally:
            if os.path.exists(path):
                os.unlink(path)


if __name__ == "__main__":
    unittest.main()
