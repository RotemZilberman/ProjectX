import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.px_training import fixture


class TrainingFixtureTests(unittest.TestCase):
    def test_replay_reproduces_the_two_historical_results(self):
        result = fixture.replay(fixture.load_context())

        self.assertEqual(json.loads(json.dumps(result, allow_nan=False)), result)
        self.assertEqual(result["context_sha256"], fixture.CONTEXT_SHA256)
        self.assertTrue(result["readiness"]["passed"])
        self.assertTrue(result["fidelity"]["passed"])
        self.assertEqual(result["baseline"]["build"], "toy-a")
        self.assertEqual(result["current"]["build"], "toy-b")
        baseline = result["baseline"]["historical"]
        current = result["current"]["historical"]
        self.assertEqual((baseline["case_id"], baseline["recorded_id"]), ("CASE-7", "RUN-1"))
        self.assertEqual((current["case_id"], current["recorded_id"]), ("CASE-7", "RUN-2"))
        self.assertEqual(baseline["outcome"], "failed")
        self.assertEqual(baseline["actual"], ["amber", "blue"])
        self.assertFalse(baseline["checks"]["preserves_occurrences"])
        self.assertEqual(current["outcome"], "passed")
        self.assertEqual(current["actual"], ["amber", "blue", "blue"])
        self.assertTrue(current["checks"]["preserves_occurrences"])
        self.assertEqual([entry["event"] for entry in result["debug_trace"]], [
            "case_input", "sort_output", "contract_check",
            "case_input", "sort_output", "contract_check",
        ])

    def test_controls_suite_and_reset_execute(self):
        result = fixture.replay(fixture.load_context())

        self.assertEqual(result["controls"]["positive"]["evidence"]["outcome"], "passed")
        self.assertEqual(result["controls"]["negative"]["evidence"]["outcome"], "failed")
        self.assertTrue(all(control["passed"] for control in result["controls"].values()))
        baseline = result["baseline"]["suite"]
        current = result["current"]["suite"]
        self.assertEqual((baseline["passed"], baseline["failed"], baseline["total"]), (16, 24, 40))
        self.assertEqual((current["passed"], current["failed"], current["total"]), (40, 0, 40))
        self.assertEqual(len({case["case_id"] for case in current["cases"]}), 40)
        self.assertEqual(current["cases"][0]["input"], [])
        self.assertTrue(all(case["checks"]["ascending"] for case in baseline["cases"]))

        snapshot = result["snapshot_reset"]
        self.assertTrue(snapshot["passed"])
        self.assertEqual(snapshot["before"], snapshot["restored"])
        self.assertEqual(snapshot["after_first_run"], snapshot["after_repeat"])
        self.assertEqual(snapshot["before"], {"case_runs": 0})
        self.assertEqual(snapshot["after_first_run"], {"case_runs": 84})
        self.assertEqual(result["resources"]["case_runs"], 84)
        self.assertGreaterEqual(result["resources"]["elapsed_ns"], 0)
        self.assertGreaterEqual(result["resources"]["process_cpu_ns"], 0)

    def test_replay_rejects_changed_context(self):
        context = fixture.load_context()
        context["records"][1]["input"][0] = "red"
        with self.assertRaises(fixture.FixtureError):
            fixture.replay(context)

    def test_file_checksum_rejects_changed_bytes_even_if_json_is_valid(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bundle = root / "docs" / "examples" / "test-evidence"
            bundle.mkdir(parents=True)
            original = (
                Path(__file__).resolve().parents[1] / "docs/examples/test-evidence/context.json"
            ).read_bytes()
            altered = original.replace(b'"blue"', b'"plum"', 1)
            self.assertEqual(len(original), len(altered))
            (bundle / "context.json").write_bytes(altered)
            with patch.object(fixture, "_ROOT", root):
                with self.assertRaisesRegex(fixture.FixtureError, "SHA-256"):
                    fixture.load_context()

    def test_file_and_directory_symlinks_are_rejected(self):
        original = Path(__file__).resolve().parents[1] / "docs/examples/test-evidence/context.json"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bundle = root / "docs" / "examples" / "test-evidence"
            bundle.mkdir(parents=True)
            (bundle / "context.json").symlink_to(original)
            with patch.object(fixture, "_ROOT", root):
                with self.assertRaisesRegex(fixture.FixtureError, "safe read"):
                    fixture.load_context()

            bundle.rename(root / "bundle")
            bundle.symlink_to(original.parent, target_is_directory=True)
            with patch.object(fixture, "_ROOT", root):
                with self.assertRaisesRegex(fixture.FixtureError, "safe read"):
                    fixture.load_context()
