"""The teaching ROM executes entirely in memory with no external inputs."""
import hashlib
import json
import unittest
from unittest.mock import patch

from tools.px_training import teaching_cpu as cpu


class TeachingCPUTests(unittest.TestCase):
    def test_static_listing_is_complete_and_detached(self):
        with patch.object(cpu.CPU, "_step", side_effect=AssertionError):
            listing = cpu.disassemble()
        self.assertEqual(listing, json.loads(json.dumps(listing)))
        digest = listing.pop("sha256")
        payload = json.dumps(listing, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(digest, hashlib.sha256(payload).hexdigest())
        self.assertEqual(len(bytes.fromhex(listing["rom_hex"])), len(listing["instructions"]))
        for pc, row in enumerate(listing["instructions"]):
            self.assertEqual(row["pc"], pc)
            self.assertEqual(row["source"], listing["source"][row["line"] - 1])
            if row["symbol"]:
                self.assertEqual(listing["symbols"][row["symbol"]], pc)
        listing["initial_memory"][0] = 50
        listing["instructions"][3].clear()
        listing["symbols"].clear()
        self.assertEqual(cpu.disassemble()["sha256"], digest)

    def test_all_live_addresses_match_disassembly(self):
        state = cpu.CPU()
        rows = cpu.disassemble()["instructions"]
        expected = [0, 1] + [2, 3, 4, 5] * 4 + [6, 7]
        for steps, pc in enumerate(expected):
            current = state.command("status")
            self.assertEqual(current["steps"], steps)
            self.assertEqual(current["instruction"], rows[pc])
            self.assertFalse(current["halted"])
            result = state.command("step")
            self.assertEqual(result["reason"], "halted" if pc == 7 else "stepped")
        self.assertEqual(result["steps"], 20)
        self.assertEqual(result["registers"], {"index": 4, "item": 7, "total": 17})
        self.assertEqual(result["memory"], [2, 3, 5, 7, 17])
        self.assertEqual(result, state.command("step"))
        self.assertEqual(result, state.command("continue"))
        self.assertEqual(result, cpu.CPU().command("continue"))

    def test_live_loop_breakpoint_rearms_after_inspection(self):
        state = cpu.CPU()
        self.assertEqual(state.command("break 3")["reason"], "breakpoint_set")
        for n, value in enumerate([2, 3, 5, 7]):
            stop = state.command("continue")
            self.assertEqual(stop["reason"], "breakpoint")
            self.assertEqual(stop["pc"], 3)
            self.assertEqual(stop["steps"], 3 + 4 * n)
            self.assertEqual(stop["instruction"]["asm"], "ADD total, item")
            self.assertEqual(stop["registers"]["total"], sum([2, 3, 5, 7][:n]))
            self.assertEqual(state.command("registers")["registers"]["item"], value)
            self.assertEqual(state.command("memory")["memory"][4], 0)
        self.assertTrue(state.command("continue")["halted"])

    def test_entry_and_halt_breakpoints_and_reset(self):
        state = cpu.CPU()
        state.command("break 7")
        state.command("break 0")
        self.assertEqual(state.command("continue")["steps"], 0)
        stop = state.command("continue")
        self.assertEqual(stop["pc"], 7)
        self.assertFalse(stop["halted"])
        self.assertEqual(stop["memory"][4], 17)
        self.assertEqual(state.command("step")["reason"], "halted")
        self.assertEqual(state.command("reset")["reason"], "ready")
        self.assertEqual(state.command("status"), cpu.CPU().command("status"))

    def test_inspection_cannot_mutate_live_machine(self):
        state = cpu.CPU()
        state.command("break 3")
        stop = state.command("continue")
        self.assertEqual(stop, json.loads(json.dumps(stop)))
        stop["memory"][0] = 10
        stop["registers"]["total"] = 100
        stop["breakpoints"].clear()
        stop["instruction"].clear()
        after = state.command("step")
        self.assertEqual(after["pc"], 4)
        self.assertEqual(after["registers"]["total"], 2)
        self.assertEqual(after["memory"][0], 2)
        self.assertEqual(after["breakpoints"], [3])
        self.assertEqual(state.command("clear 3")["reason"], "breakpoint_cleared")
        self.assertEqual(state.command("continue")["memory"][4], 17)

    def test_reject_other_inputs_and_bound_execution(self):
        state = cpu.CPU()
        original = state.command("status")
        for invalid in (None, 3, "", "break", "break -1", "break 8", "step\ncontinue",
                        "break 3\n", "write 0 3", "load file", "continue " * 10):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                state.command(invalid)
            self.assertEqual(state.command("status"), original)
        with patch.object(cpu, "_MAX_STEPS", 4), self.assertRaisesRegex(ValueError, "limit"):
            state.command("continue")
        self.assertEqual(state.command("status")["steps"], 4)
