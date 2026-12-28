"""Interactive and automated inspection of the fixed teaching CPU."""
from contextlib import nullcontext, redirect_stdout
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools.px_training import cli, debugger, isolation, store, teaching_cpu


def simulated_guest():
    return nullcontext((teaching_cpu.CPU().command, {"image_id": "test"}))


class DebuggerTests(unittest.TestCase):
    def test_static_does_not_execute_or_start_docker(self):
        with patch.object(isolation, "teaching_session", side_effect=AssertionError), \
             patch.object(teaching_cpu, "CPU", side_effect=AssertionError), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["debug", "--static"]), 0)
        self.assertIn("accumulate", out.getvalue())
        self.assertIn("total += item", out.getvalue())

    def test_interactive_symbols_inspection_and_invalid_command(self):
        lines = ["load file", "break accumulate", "continue", "list", "step", "memory", "quit"]
        with patch.object(isolation, "teaching_session", simulated_guest), \
             patch("builtins.input", side_effect=lines), redirect_stdout(io.StringIO()) as out:
            trace = debugger.capture(interactive=True)
        self.assertEqual(trace["commands"], ["status", "break 3", "continue", "step", "memory"])
        self.assertIn("->  3", out.getvalue())
        self.assertFalse(trace["events"][-1]["halted"])
        self.assertEqual(trace["events"][-1]["registers"]["total"], 2)

    def test_trace_persists_and_detects_edits(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(store, "WORK", Path(tmp) / "lab"), \
             patch.object(isolation, "teaching_session", simulated_guest):
            with store.database(store.WORK) as db:
                summary = debugger.save(db, debugger.capture())
            self.assertEqual(summary["stops"], [0, 2, 5, 10])
            self.assertEqual(summary["after_steps"], [2, 5, 10, 17])
            with store.database(store.WORK) as db:
                self.assertEqual(debugger.verify(db, summary["session"]), summary)
                Path(summary["path"]).write_text("{}")
                with self.assertRaisesRegex(ValueError, "digest mismatch"):
                    debugger.verify(db, summary["session"])

    def test_inconsistent_live_state_is_rejected(self):
        def wrong(command):
            state = teaching_cpu.CPU().command(command)
            state["instruction"]["line"] = 8
            return state
        with patch.object(isolation, "teaching_session", return_value=nullcontext((wrong, {}))), \
             self.assertRaisesRegex(ValueError, "disagrees"):
            debugger.capture()

    def test_rejects_wrong_sum_even_with_identical_guest_and_host(self):
        with patch.object(isolation, "teaching_session", simulated_guest):
            trace = debugger.capture()
        for index in (-3, -1):
            trace["events"][index]["memory"][4] = 18
        with self.assertRaisesRegex(ValueError, "result failed"):
            debugger._check_script(trace["listing"], trace["events"])

    @unittest.skipUnless(os.getenv("PROJECTX_TEST_DOCKER") == "1", "Needs local Docker")
    def test_live_isolated_session_and_reset(self):
        trace = debugger.capture()
        self.assertEqual(trace["docker"]["network"], "none")
        self.assertEqual(trace["events"][-1]["steps"], 20)
        self.assertEqual(trace["events"][-1]["memory"], [2, 3, 5, 7, 17])
