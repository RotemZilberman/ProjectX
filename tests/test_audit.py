"""Exercise the audit, disclosure and calibration logic. A stub replaces the agents, so no model is involved."""
from datetime import date
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

from tools.px_training import audit, auditor, calibrate, cvss, disclosure, elf, schema, sinks, store, toolbox

FLAWED = """#include <string.h>
/* memcpy( in a comment is not a call */
void copy_field(const char *data, size_t len) {
    char field[64];
    memcpy(field, data, len);
}
void harmless(void) {
    int x = 1;
}
"""
STUB = r'''#!%s
import json, os, sys
if sys.argv[1] == "--version":
    print("stub 1.0"); raise SystemExit
args = sys.argv[1:]
role, model = args[args.index("--agent") + 1], args[args.index("--model") + 1]
with open(os.environ["PX_STUB"] + "/calls", "a") as f:
    f.write(json.dumps([role, model, args[-1]]) + "\n")
answers = json.load(open(os.environ["PX_STUB"] + "/answers.json"))
answer = answers[role]
if answer == "quota":
    print(json.dumps({"error": {"type": "provider.quota"}})); raise SystemExit(1)
print(json.dumps({"type": "text", "part": {"text": answer if isinstance(answer, str) else json.dumps(answer)}}))
print(json.dumps({"type": "step_finish", "part": {"cost": 0, "tokens": {"input": 5, "output": 5}}}))
''' % sys.executable
CITE = [{"path": "src/field.c", "line": 5, "quote": "memcpy(field, data, len);"}]
CANDIDATE = {"title": "Length is not limited in copy_field", "cwe": "CWE-787", "invariant": "len must not exceed the field size",
             "root_function": "copy_field", "source": "network packet length", "sink": "memcpy", "exposure": "preauth-remote",
             "default_config": "yes", "path": ["copy_field receives len", "memcpy uses len"], "guards": [], "evidence": CITE}
VECTOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"


def one(kind, data, unknowns=()):
    return {"records": [{"kind": kind, "data": data}], "unknowns": list(unknowns)}


def answers(**change):
    base = {"px-sink-triage": {"records": [{"kind": "triage", "data": {"verdict": "suspect", "reason": "No limit", "evidence": CITE}},
                                           {"kind": "candidate", "data": CANDIDATE}], "unknowns": ["Caller of copy_field"]},
            "px-lead-check": one("check", {"verdict": "supported", "reason": "No guard", "path_complete": True, "guards": [], "evidence": CITE}),
            "px-skeptic": one("challenge", {"verdict": "not_refuted", "reason": "No limit found", "evidence": []})}
    return {**base, **change}


class AuditTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve() / "repo"
        for name in ("tools", "templates", "docs/examples", ".opencode"):
            shutil.copytree(store.ROOT / name, self.root / name, ignore=shutil.ignore_patterns("__pycache__", "node_modules"))
        self.stub = self.root.parent / "stub"
        self.stub.mkdir()
        (self.stub / "opencode").write_text(STUB)
        (self.stub / "opencode").chmod(0o755)
        self.env = {**os.environ, "PATH": f"{self.stub}:{os.environ['PATH']}", "PX_STUB": str(self.stub), "PX_UNCONFINED": "1"}
        self.target = self.root / "targets/sample"
        self.px("new", "sample")
        self.scope(hosted="yes")
        (self.target / "src/field.c").write_text(FLAWED)
        self.answer(answers())

    def scope(self, hosted):
        text = (self.root / "templates/SCOPE.md").read_text().replace("[ ] open-source", "[x] open-source")
        text = re.sub(r"(?m)^(- \*\*Target:\*\*).*", r"\1 Toy service, version 1", text)
        (self.target / "SCOPE.md").write_text(text.replace("files:** [ ] " + hosted, "files:** [x] " + hosted) if hosted else text)

    def answer(self, data):
        (self.stub / "answers.json").write_text(json.dumps(data))

    def px(self, *args, code=0):
        done = subprocess.run(["bash", str(self.root / "tools/px-run.sh"), *map(str, args)], env=self.env, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, code, done.stdout + done.stderr)
        start = re.search(r"(?m)^[\[{]", done.stdout)
        return json.loads(done.stdout[start.start():]) if start else done.stderr

    def calls(self):
        path = self.stub / "calls"
        return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []

    def ready(self):
        self.px("audit", "sample", "run")

    def accept(self):
        self.ready()
        self.waive()
        return self.px("audit", "sample", "decide", "L-1", "accept", "--reason", "Read the code", "--by", "alice")

    def waive(self):
        self.px("audit", "sample", "decide", "L-1", "waive_lab", "--reason", "No emulator for this toy", "--by", "alice")

    def imported(self, code=0, **change):
        logs = self.target / "work/logs"
        (logs / "check.log").write_text("boot token-1\nhit\n")
        data = {"level": "R4", "outcome": "confirmed", "build": "toy-1", "boot": "token-1", "artefact": "sanitizer-report",
                "log": "work/logs/check.log", "negative_control": "clean", **change}
        (self.target / "work/result.json").write_text(json.dumps(data))
        return self.px("audit", "sample", "import-result", "L-1", "work/result.json", code=code)

    def lead(self):
        return self.px("audit", "sample", "leads")["leads"][0]

    def test_chain_ends_with_a_person(self):
        result = self.px("audit", "sample", "run")
        self.assertEqual((result["units"], result["reviewed"], result["not_reviewed"]), (1, 1, 0))
        self.assertEqual([c[0] for c in self.calls()], ["px-sink-triage", "px-lead-check", "px-skeptic"])
        self.assertNotEqual(self.calls()[0][1], self.calls()[2][1])
        self.assertNotIn("No guard", self.calls()[2][2])  # The skeptic does not see the checker's reasoning.
        self.assertIn("Is the check enough?", self.calls()[0][2])
        self.assertEqual(self.lead()["state"], "ready")
        self.assertIsNone(self.lead()["priority"])
        self.px("audit", "sample", "run")
        self.assertEqual(len(self.calls()), 3)  # Finished tasks are reused.
        self.assertEqual(self.accept()["state"], "finding")
        self.assertEqual(self.lead()["priority"], "P2")  # Nothing about it was measured.
        self.imported()  # Only the lab runner can verify. Tests for that are in test_lab.py.
        self.assertEqual((self.lead()["state"], self.lead()["level"], self.lead()["lab"]), ("finding", "R0", "none"))

    def test_no_model_sees_code_without_permission(self):
        for choice in ("no", None):
            self.scope(hosted=choice)
            self.assertIn("Hosted models", self.px("audit", "sample", "run", code=2))
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.px("audit", "sample", "units")["total"], 1)

    def test_unshipped_and_repeated_code_costs_no_review(self):
        root = self.target / "work/rootfs/usr/bin"
        root.mkdir(parents=True)
        (root / "boot").write_text("#!/bin/sh\neval $1\n")
        result = self.px("audit", "sample", "run", "--shipped", "work/rootfs")
        self.assertEqual((result["parked"], result["reviewed"]), (0, 1))
        self.assertEqual(self.lead()["reach"], "unresolved")  # Source without a matching binary is a gap, not dead code.
        self.assertIn("unresolved", self.calls()[1][2])
        self.assertNotIn("unresolved\",\"step", self.calls()[2][2])
        twice = answers()["px-sink-triage"]
        twice["records"].append(twice["records"][1])
        self.answer(answers(**{"px-sink-triage": twice}))
        (self.target / "src/field.c").write_text(FLAWED + "\n")
        before = len(self.calls())
        self.assertEqual(self.px("audit", "sample", "run")["same_site"], 1)
        self.assertEqual(len(self.calls()) - before, 3)

    def test_wrong_answers_are_not_saved(self):
        moved = json.loads(json.dumps(answers()["px-sink-triage"]))
        moved["records"][0]["data"]["evidence"][0]["quote"] = "memcpy(field, data, sizeof field);"
        other = json.loads(json.dumps(moved).replace("src/field.c", "src/other.c"))
        for number, bad in enumerate(("not json", moved, other, one("check", {}), {"records": [], "unknowns": [], "status": "verified"},
                                      one("triage", {"verdict": "safe", "reason": "ok", "evidence": CITE, "state": "finding"}))):
            (self.target / "src/field.c").write_text(FLAWED + "\n" * number)  # A new version, because one unit is given up after three bad answers.
            self.answer(answers(**{"px-sink-triage": bad}))
            self.assertEqual(self.px("audit", "sample", "run", code=1)["invalid"], 1)
        self.assertEqual(self.px("audit", "sample", "leads")["leads"], [])

    def test_a_wrong_line_number_is_corrected_from_the_quote(self):
        files = audit.pack(self.target, ["src/field.c"])
        self.assertEqual(audit.bind([{**CITE[0], "line": 2}], files)[0]["line"], 5)

    def test_a_skeptic_disputes_but_never_deletes(self):
        self.answer(answers(**{"px-skeptic": one("challenge", {"verdict": "refuted", "reason": "Bounded", "evidence": CITE})}))
        self.ready()
        self.assertEqual(self.lead()["state"], "disputed")
        self.waive()
        self.px("audit", "sample", "decide", "L-1", "accept", "--reason", "The limit is elsewhere", "--by", "alice")
        self.assertEqual(self.lead()["state"], "finding")

    def test_unchecked_leads_cannot_be_accepted(self):
        self.answer(answers(**{"px-lead-check": one("check", {"verdict": "insufficient", "reason": "Caller missing",
                                                              "path_complete": False, "guards": [], "evidence": CITE})}))
        self.ready()
        self.assertEqual(self.lead()["state"], "needs_evidence")
        self.px("audit", "sample", "decide", "L-1", "accept", "--reason", "Sure", "--by", "alice", code=2)

    def test_quota_stops_and_a_later_run_continues(self):
        self.answer(answers(**{"px-lead-check": "quota"}))
        self.assertEqual(self.px("audit", "sample", "run", code=1)["stopped"], "quota")
        self.assertEqual(self.lead()["state"], "candidate")
        self.answer(answers())
        self.ready()
        self.assertEqual([c[0] for c in self.calls()].count("px-sink-triage"), 1)
        self.assertEqual(self.lead()["state"], "ready")

    def test_same_family_skeptic_is_refused(self):
        self.px("audit", "sample", "run", "--skeptic", "opencode/deepseek-v4.1-flash-free", code=2)

    def test_changed_code_needs_a_new_lead(self):
        self.ready()
        (self.target / "src/field.c").write_text(FLAWED + "\n")
        self.assertIn("changed", self.px("audit", "sample", "task", "px-skeptic", "--lead", "L-1", "--model",
                                         "opencode/mimo-v2.6-flash-free", code=2))

    def test_lab_results_need_a_control_and_a_matching_log(self):
        self.accept()
        self.imported(code=2, negative_control="not_run")
        self.imported(code=2, boot="other-boot")
        self.imported(code=2, log="../../SCOPE.md")
        self.imported(code=2, artefact="shell")
        self.imported(outcome="not_reproduced", negative_control="not_run")
        self.assertEqual((self.lead()["state"], self.lead()["level"]), ("finding", "R0"))

    def test_merges_and_scores_can_be_undone(self):
        second = json.loads(json.dumps(answers()["px-sink-triage"]))
        second["records"].append({"kind": "candidate", "data": {**CANDIDATE, "title": "Second route"}})
        self.answer(answers(**{"px-sink-triage": second}))
        self.ready()
        self.assertEqual(self.px("audit", "sample", "leads")["possible_shared_causes"][0]["members"], ["L-1", "L-2"])
        self.px("audit", "sample", "decide", "L-2", "merge", "L-1", "--reason", "One fix", "--by", "alice")
        self.assertEqual(self.px("audit", "sample", "show", "L-2")["merged_into"], "L-1")
        self.px("audit", "sample", "decide", "L-1", "merge", "L-2", "--reason", "Loop", "--by", "alice", code=2)
        self.px("audit", "sample", "decide", "L-2", "split", "--reason", "Two fixes", "--by", "alice")
        self.assertIsNone(self.px("audit", "sample", "show", "L-2")["merged_into"])
        self.px("audit", "sample", "decide", "L-1", "score", "CVSS:4.0/AV:N", "--reason", "x", "--by", "alice", code=2)
        scored = self.px("audit", "sample", "decide", "L-1", "score", VECTOR, "--reason", "Remote copy", "--by", "alice")
        self.assertEqual(scored["cvss"]["score"], 9.3)

    def test_exports(self):
        self.ready()
        self.px("audit", "sample", "export", "--author", "Team")
        folder = self.target / "audit"
        row = json.loads((folder / "report.sarif.json").read_text())["runs"][0]["results"][0]
        self.assertEqual(row["kind"], "review")
        self.assertNotIn("level", row)
        self.assertFalse((folder / "openvex.json").exists())
        self.accept()
        self.px("audit", "sample", "vex", "CVE-2026-1234", "pkg:generic/toy@1", "not_affected", "--reason", "Absent", "--by", "alice",
                "--justification", "component_not_present", code=2)  # No evidence.
        self.px("audit", "sample", "vex", "CVE-2026-1234", "pkg:generic/toy@1", "not_affected", "--reason", "Absent", "--by", "alice",
                "--justification", "component_not_present", "--evidence", "src/field.c")
        self.px("audit", "sample", "export", "--author", "Team")
        row = json.loads((folder / "report.sarif.json").read_text())["runs"][0]["results"][0]
        self.assertEqual((row["kind"], row["level"]), ("fail", "warning"))
        statement = json.loads((folder / "openvex.json").read_text())["statements"][0]
        self.assertEqual(statement["justification"], "component_not_present")
        text = (folder / "AUDIT-REPORT.md").read_text()
        self.assertIn("Static only", text)
        self.assertIn("Caller of copy\\_field", text)

    def test_disclosure_needs_an_accepted_lead_and_a_proof(self):
        self.ready()
        opening = ("disclosure", "sample", "open", "Vendor", "Toy 1", "L-1", "--policy", "https://example.com saved 2026-12-29", "--by", "alice")
        self.px(*opening, code=2)
        self.accept()
        self.px(*opening)
        step = ("disclosure", "sample", "record", "D-1")
        self.assertIn("not ready", self.px(*step, "report_approved", "Go", "--by", "alice", code=2))
        self.px(*step, "report_sent", "Sent", "--by", "alice", code=2)
        self.assertTrue(any("No confirmed lab run" in x for x in self.px("disclosure", "sample", "ready", "D-1", code=1)["missing"]))
        self.assertIn("Nothing yet", Path(self.px("disclosure", "sample", "draft", "D-1")["draft"]).read_text())
        self.px("disclosure", "sample", "draft", "D-1", code=2)  # A draft with edits is not overwritten.

    def test_calibration_run_scores_the_seeded_pairs(self):
        shutil.copytree(store.ROOT / "tests/samples/calibration", self.target / "src/calibration")
        quiet = {"records": [], "unknowns": ["Cannot tell"]}
        self.answer({"px-sink-triage": quiet})
        result = self.px("calibrate", "sample", "src/calibration/cases.json", "--trials", "1")["all"]
        self.assertEqual((result["recall"]["hits"], result["coverage"]["hits"], result["usable_as_filter"]), (0, 0, False))
        self.assertFalse(any(re.search("no_flaw|seeded", c[2]) for c in self.calls()))


class LogicTests(unittest.TestCase):
    def test_official_cvss_scores(self):
        # FIRST examples and user guide, plus one entry of FIRST's base-threat-scores.
        for expected, tail in (
                (10.0, "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"), (9.3, "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:L"),
                (8.7, "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"), (7.3, "AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
                (5.2, "AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U"),
                (8.1, "AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N/CR:H/IR:L/AR:L/MAV:N/MAC:H/MVC:H/MVI:L/MVA:L"),
                (9.7, "AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N/MSI:S/S:P"),
                (2.4, "AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:N/SC:H/SI:L/SA:H/E:U/MAV:A/R:U/V:C"),
                (0.0, "AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A/MVC:N/MVI:N/MVA:N"),
                (5.9, "AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:P")):
            self.assertEqual(cvss.score("CVSS:4.0/" + tail)["score"], expected, tail)
        for bad in (VECTOR.replace("4.0", "3.1"), VECTOR + "/AV:N", VECTOR.replace("AV:N/AC:L", "AC:L/AV:N"), VECTOR.replace("/SA:N", "")):
            with self.assertRaises(ValueError):
                cvss.score(bad)

    def test_schemas_use_supported_keywords(self):
        for path in schema.FOLDER.glob("*.json"):
            schema.problems({}, schema.load(path.name.split(".")[0]))
        with self.assertRaises(ValueError):
            schema.problems({}, {"anyOf": []})

    def test_every_role_has_an_agent_without_tools(self):
        for role in audit.ROLES:
            text = (auditor.AGENTS / (role + ".md")).read_text()
            self.assertIn('permissions:\n  - { action: "*", resource: "*", effect: deny }\n---', text)
            auditor._method(role)

    def test_scanner_ignores_comments_and_finds_scripts(self):
        units = list(sinks._source("a.c", FLAWED))
        self.assertEqual([(u["function"], u["lines"]) for u in units], [("copy_field", [3, 6])])
        self.assertEqual(len(list(sinks._script("a.sh", 'x=1\neval "$QUERY_STRING"\n'))), 1)
        index = {"functions": [{"name": "f", "calls": ["system"], "file": "fn/1.c"}, {"name": "g", "calls": ["puts"], "file": "fn/2.c"}]}
        self.assertEqual([u["file"] for u in sinks._ghidra("work/x/ghidra-index.json", json.dumps(index))], ["work/x/fn/1.c"])

    def test_an_export_is_listed_once(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder).resolve()
            (target / "x/fn").mkdir(parents=True)
            (target / "x/fn/1.c").write_text(FLAWED)
            (target / "x/ghidra-index.json").write_text(json.dumps({"functions": [{"name": "f", "calls": ["memcpy"], "file": "fn/1.c"}]}))
            self.assertEqual([u["function"] for u in sinks.scan(target, ["x"])["units"]], ["f"])

    def test_secrets_are_masked_before_a_model_sees_them(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder).resolve()
            key = "AKIA" + "A" * 16
            (target / "a.conf").write_text(f"id = {key}\n")
            text = audit.render(audit.pack(target, ["a.conf"]))
            self.assertNotIn(key, text)
            (target / "b.bin").write_bytes(b"\x7fELF\0\0")
            for bad in ("b.bin", "../a.conf", "a.conf:5-9"):
                with self.assertRaises(ValueError):
                    audit.pack(target, [bad])

    def test_calibration_needs_pairs_and_reports_uncertainty(self):
        cases = calibrate.load(json.loads((store.ROOT / "tests/samples/calibration/cases.json").read_text()))
        always = [{"case": n, "trial": t, "answer": "flaw"} for n in cases for t in (1, 2, 3)]
        result = calibrate.score(cases, always)
        self.assertEqual((result["recall"]["rate"], result["precision"]["rate"], result["pairs_correct"]["rate"]), (1.0, 0.5, 0.0))
        self.assertFalse(result["usable_as_filter"])
        self.assertEqual(calibrate.wilson(27, 30), [0.7438, 0.9654])
        with self.assertRaises(ValueError):
            calibrate.load({"schema_version": 1, "cases": list(cases.values())[:1]})

    def test_working_days_skip_the_weekend(self):
        self.assertEqual(disclosure.business_days(date(2026, 12, 29), 5), date(2027, 1, 5))

    def test_elf_reader_refuses_broken_files(self):
        with self.assertRaises(ValueError):
            elf.inspect(b"\x7fELF\x02\x01" + b"\0" * 10)
        with self.assertRaises(ValueError):
            elf.inspect(b"\x7fELF\x02\x01\x01" + b"\0" * 9 + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 9999, 0, 0, 64, 56, 1, 0, 0, 0))

    def test_toolbox_runs_are_offline_and_links_cannot_escape(self):
        args = toolbox.command("image", Path("/x/in"), Path("/x/out"), ["true"])
        for flag in (["--network", "none"], ["--cap-drop", "ALL"], ["--security-opt", "no-new-privileges"]):
            self.assertEqual(args[args.index(flag[0]):][:2], flag)
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "good").symlink_to("other")
            (Path(folder) / "bad").symlink_to("../../etc/passwd")
            self.assertEqual(toolbox._escapes(Path(folder)), ["bad"])


if __name__ == "__main__":
    unittest.main()
