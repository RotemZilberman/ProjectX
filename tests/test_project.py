"""Temporary, synthetic workspaces for the shared ProjectX supervisor."""
from contextlib import ExitStack
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from tools.px_training import evidence, models, pipeline, project, provenance, scope, store


RECON = """# RECON — sample
## Identity
| Field | Value | Source |
|---|---|---|
| Product / repo | toy | https://example.org/toy |
## Image triage (offline)
- Format / filesystems / entropy: source only
## Security history
none, see https://example.org/toy
## Prior emulation & research
none found
## Open questions
none
## Emulation recommendation
- Strategy: container
"""
EMULATION = """STATUS: RUNNING_VERIFIED

# EMULATION — sample
## How to run (one command)
```
targets/sample/run/run.sh
```
## Setup
- Strategy / level: container
## Fixes applied (each one also in run/patches/)
none were needed
## Fidelity table (vs the real device; derived from the firmware)
| Area | Item | Device evidence (file:line) | Lab state | Reason if missing |
|---|---|---|---|---|
| Service | toyd | src/toy.c:1 | running | n/a |
## Verification
- Service response from inside the lab: 200, work/logs/check.log:1
- Stability (5 min): no restarts, work/logs/check.log:2
"""
ATTEMPTS = """# ATTEMPTS — sample
## #1 — 2026-12-02 21:56 — level C
- Hypothesis: it runs in a container
- Evidence:
  the build log
- Change: none
- Result: works
"""
DEBUG = """# DEBUG — sample
## 1. Start from scratch
run/run.sh
## 2. Attach to the live process
gdb -p 1
## 3. Verified breakpoint (fires on a normal request)
- Location: main — how to trigger: any request
## 4. Tracing
- strace: strace -f -p 1
## 5. Process model
single process
## 6. Source correlation
| Firmware function/addr | Source function | file:line | Confidence |
|---|---|---|---|
| main | main | src/toy.c:1 | high |
## 7. Crashes
- core dumps: disabled
## 8. Known limitations
none
"""


def fill(target):
    """Write a synthetic record set that satisfies every documentation check."""
    (target / "work/logs/check.log").write_text("200\nrestarts=0\n")
    (target / "src/toy.c").write_text("int main(void) { return 0; }\n")
    (target / "run/run.sh").write_text("true\n")
    for name, text in (("RECON", RECON), ("EMULATION", EMULATION), ("ATTEMPTS", ATTEMPTS), ("DEBUG", DEBUG)):
        (target / (name + ".md")).write_text(text)


class ProjectTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        shutil.copytree(store.ROOT / "templates", root / "templates")
        stack.enter_context(patch.object(store, "ROOT", root))
        stack.enter_context(patch.object(store, "WORK", root / "state"))
        stack.enter_context(patch.object(models, "_invoke", side_effect=AssertionError))
        self.db = stack.enter_context(store.database(store.WORK))
        self.target = root / "targets" / "sample"
        project.initialize("sample")
        self.scope = self.target / "SCOPE.md"
        self.reports = self.target / "work/reports"
        self.scope.write_text(self.scope.read_text().replace("[ ] open-source", "[x] open-source"))

    def origin(self, name, build="b1", version="1.0"):
        return provenance.record(self.reports, name, build=build, tool="toy-tool", tool_version=version,
                                 collected_at="2026-12-02T10:00:00Z")

    def review(self, required=()):
        run = self.start(required)
        self.execute(run)
        return store.results(self.db, run)["review"]

    def start(self, required=()):
        return pipeline.create(self.db, project.configuration("sample", "Release check", "off", required))

    def execute(self, run, stop=None):
        return pipeline.execute(self.db, store.WORK, run, stop)

    def test_preserves_workspace_and_stops_without_scope(self):
        project.initialize("sample")
        self.assertTrue(scope.authorized(self.scope.read_text()))
        self.scope.unlink()
        with self.assertRaisesRegex(ValueError, "no scope"):
            self.start()
        self.assertTrue((self.target / "EMULATION.md").read_text().startswith(scope.BLOCKED))
        with self.assertRaisesRegex(ValueError, "Invalid target"):
            project.initialize("../other")

    def test_blank_or_status_only_evidence_cannot_be_accepted(self):
        (self.target / "EMULATION.md").write_text("STATUS: RUNNING_VERIFIED\n")
        run = self.start(["emulation", "ida"])
        self.execute(run)
        review = store.results(self.db, run)["review"]
        self.assertFalse(review["supplied"])
        self.assertEqual(review["state"], "needs_review")
        digest = evidence.verify(self.db, store.WORK, run)["digest"]
        with self.assertRaisesRegex(ValueError, "unresolved"):
            evidence.decide(self.db, store.WORK, run, digest, "accept", "tester")

    def test_import_resume_seal_review_and_scope_change(self):
        (self.target / "RECON.md").write_text(RECON.replace("none found", "private-note"))
        (self.reports / "sample.ida.xml").write_text('<PROGRAM><FUNCTIONS><FUNCTION NAME="private-symbol"/></FUNCTIONS></PROGRAM>')
        (self.reports / "sample.ida.lst").write_text("private-listing\n")
        (self.reports / "sample.junit.xml").write_text('<testsuite><testcase name="private-case"/></testsuite>')
        (self.reports / "sample.pytest.json").write_text('{"tests":[{"outcome":"passed"}]}')
        (self.reports / "sample.coverage.json").write_text('{"totals":{"covered_lines":4,"num_statements":5}}')
        for file in list(self.reports.iterdir()):
            self.origin(file.name)
        run = self.start(["ida", "tests", "coverage", "research"])
        self.assertIsNone(self.execute(run, "exports"))
        report = self.execute(run)
        self.assertIn("functions 1", report.read_text())
        for file in report.parent.iterdir():
            self.assertNotIn("private-", file.read_text())
        self.assertEqual(self.db.execute("SELECT max(attempts) FROM steps").fetchone()[0], 1)
        checked = evidence.verify(self.db, store.WORK, run)
        evidence.decide(self.db, store.WORK, run, checked["digest"], "accept", "tester")
        self.execute(run)
        self.assertEqual(evidence.verify(self.db, store.WORK, run)["review"]["disposition"], "accept")
        self.scope.write_text(self.scope.read_text() + "\nChanged policy\n")
        with self.assertRaisesRegex(ValueError, "scope changed"):
            evidence.verify(self.db, store.WORK, run)

    def test_changed_inputs_and_history(self):
        filename = self.reports / "sample.junit.xml"
        filename.write_text("<testsuite><testcase/></testsuite>")
        first = self.start()
        self.execute(first)
        paused = self.start()
        self.execute(paused, "intake")
        filename.write_text("<testsuite><testcase><failure/></testcase></testsuite>")
        with self.assertRaisesRegex(ValueError, "records changed"):
            self.execute(paused)
        new = self.start()
        self.execute(new)
        result = store.results(self.db, new)
        self.assertEqual(result["history"]["previous"], first)
        self.assertEqual(result["history"]["changed"], ["work/reports/sample.junit.xml"])
        self.assertEqual(result["review"]["state"], "needs_review")

    def test_conflicting_test_summaries(self):
        (self.reports / "a.junit.xml").write_text("<testsuite><testcase/></testsuite>")
        (self.reports / "a.pytest.json").write_text(json.dumps({"tests": [{"outcome": "passed"}] * 2}))
        run = self.start()
        self.assertIn("summaries disagree", self.execute(run).read_text())

    def test_invalid_nested_counts_are_rejected(self):
        for name, content in (
            ("r.junit.xml", '<testsuites><testsuite failures="1"><testcase/></testsuite></testsuites>'),
            ("r.pytest.json", '{"summary":{"failed":1},"tests":[{"outcome":"passed"}]}')
        ):
            file = self.reports / name
            file.write_text(content)
            with self.assertRaisesRegex(ValueError, "Invalid"):
                self.execute(self.start())
            file.unlink()

    def test_history_is_scoped_to_project_and_authorization(self):
        self.execute(self.start())
        self.scope.write_text(self.scope.read_text() + "\nNew scope\n")
        run = self.start()
        self.execute(run)
        self.assertIsNone(store.results(self.db, run)["history"]["previous"])

    def test_rejects_links_entities_and_unknown_formats(self):
        path = self.reports / "a.ida.xml"
        path.symlink_to(self.scope)
        with self.assertRaises(ValueError):
            self.execute(self.start())
        path.unlink()
        path.write_text('<!DOCTYPE x><PROGRAM><FUNCTIONS/></PROGRAM>')
        with self.assertRaises(ValueError):
            self.execute(self.start())
        path.rename(self.reports / "other.bin")
        with self.assertRaisesRegex(ValueError, "Unsupported"):
            self.execute(self.start())

    def test_optional_lab_receives_no_project_arguments(self):
        result = {"run": "demo", "bundle": {"digest": "abc"}, "review": {"state": "draft"},
                  "opencode": {"model_inference": True}, "teaching_cpu": {}, "benchmark_scores": []}
        with patch("tools.px_training.validate.run", return_value=result) as check:
            run = pipeline.create(self.db, project.configuration("sample", "private task", "free"))
            self.execute(run)
        check.assert_called_once_with(self.db, no_inference=False)
        self.assertEqual(store.results(self.db, run)["lab"]["run"], "demo")
        self.assertEqual(store.get_run(self.db, run)["state"], "needs_review")
