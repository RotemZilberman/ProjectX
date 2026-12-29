"""Documentation, provenance, history, reviewer identity and recovery checks on temporary workspaces."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import unittest

from tests import test_project
from tools.px_training import backup, debugger, documents, evidence, history, identity, pipeline, project, provenance, reports, scope, screen, store

SAMPLES = Path(__file__).parent / "samples"


class Workspace(test_project.ProjectTests):
    """Reuse the fixture without repeating the inherited tests."""


for _name in [n for n in dir(Workspace) if n.startswith("test_")]:
    setattr(Workspace, _name, None)


class DocumentTests(Workspace):
    def edit(self, name, old, new):
        path = self.target / name
        text = path.read_text()
        self.assertIn(old, text)
        path.write_text(text.replace(old, new))

    def assertIssue(self, pattern, required=()):
        self.assertRegex("\n".join(self.review(required)["issues"]), pattern)

    def test_complete_records_are_accepted(self):
        test_project.fill(self.target)
        result = self.review(list(project.DOCUMENT_TYPES))
        self.assertEqual((result["state"], result["issues"]), ("draft", []))

    def test_partial_template_is_not_complete(self):
        test_project.fill(self.target)
        self.edit("RECON.md", "none found", "")
        row = documents.review(self.target)["RECON.md"]
        self.assertEqual((row["state"], row["unfilled"]), ("partial", ["Prior emulation & research"]))
        self.assertIssue("RECON.md is partial. Complete Prior emulation", ["research"])

    def test_untouched_labels_and_rows_are_unfilled(self):
        test_project.fill(self.target)
        self.edit("DEBUG.md", "- strace: strace -f -p 1", "- strace:\n- logs: x")
        self.edit("DEBUG.md", "gdb -p 1", "```\n```")
        self.edit("RECON.md", "| Product / repo | toy |", "| SoC / arch / endianness | | |\n| Product / repo | toy |")
        rows = documents.review(self.target)
        self.assertEqual(rows["DEBUG.md"]["unfilled"], ["Attach to the live process", "Tracing"])
        self.assertEqual(rows["RECON.md"]["unfilled"], ["Identity"])

    def test_every_blank_template_section_is_reported(self):
        for name in ("RECON", "EMULATION", "DEBUG"):
            text = documents.template(name, "sample")
            sections = [line for line in text.splitlines() if line.startswith("## ")]
            (self.target / (name + ".md")).write_text(text + "\nOne edit under the last heading\n")
            row = documents.review(self.target)[name + ".md"]
            self.assertEqual(row["state"], "partial")
            self.assertGreaterEqual(len(row["unfilled"]), len(sections) - 1, name)

    def test_attempt_needs_all_fields(self):
        test_project.fill(self.target)
        self.edit("ATTEMPTS.md", "- Result: works", "- Result:")
        self.assertEqual(documents.review(self.target)["ATTEMPTS.md"]["unfilled"], ["Result"])

    def test_missing_short_and_linked_sources(self):
        test_project.fill(self.target)
        self.edit("EMULATION.md", "check.log:2", "check.log:9")
        self.assertIssue("cites work/logs/check.log, which is absent")
        test_project.fill(self.target)
        (self.target / "work/logs/check.log").unlink()
        self.assertIssue("cites work/logs/check.log, which is absent")
        (self.target / "work/logs/check.log").symlink_to(self.scope)
        self.assertIssue("RUNNING_VERIFIED needs a cited local record")

    def test_shorthand_and_older_attempts_are_not_missing_sources(self):
        test_project.fill(self.target)
        self.edit("RECON.md", "none found", "see work/logs/run*.log, work/logs/a_{b,c}.log, orig/.../x.bin")
        self.edit("ATTEMPTS.md", "the build log", "work/logs/removed.log")
        self.assertIssue("ATTEMPTS.md cites work/logs/removed.log")
        with (self.target / "ATTEMPTS.md").open("a") as stream:
            stream.write(test_project.ATTEMPTS.partition("\n")[2].replace("#1", "#2"))
        self.assertEqual(self.review()["issues"], [])

    def test_status_needs_evidence_for_each_item(self):
        test_project.fill(self.target)
        self.edit("EMULATION.md", ", work/logs/check.log:2", "")
        self.assertIssue("needs a cited local record for every item")

    def test_contradictory_summaries(self):
        test_project.fill(self.target)
        self.edit("EMULATION.md", "# EMULATION", "STATUS: IN_PROGRESS\n# EMULATION")
        self.assertIssue("more than one status")
        test_project.fill(self.target)
        (self.target / "ATTEMPTS.md").unlink()
        (self.target / "DEBUG.md").unlink()
        self.assertIssue("ATTEMPTS.md has no entries")
        self.assertIssue("DEBUG.md is not complete")
        test_project.fill(self.target)
        self.edit("EMULATION.md", "STATUS: RUNNING_VERIFIED", "STATUS: BLOCKED_NEEDS_HUMAN: hardware")
        self.assertIssue("status is BLOCKED_NEEDS_HUMAN, not RUNNING_VERIFIED", ["emulation"])

    def test_stale_record_stays_flagged_until_the_note_changes(self):
        test_project.fill(self.target)
        self.assertEqual(self.review()["state"], "draft")
        log = self.target / "work/logs/check.log"
        log.write_text("500\nrestarts=7\n")
        for _ in range(2):  # A second review must not launder the change.
            self.assertIssue("EMULATION.md predates a change to work/logs/check.log")
        self.edit("EMULATION.md", "no restarts", "seven restarts")
        self.assertEqual(self.review()["state"], "draft")


class ProvenanceTests(Workspace):
    def copy(self, *names):
        for name in names:
            shutil.copy(SAMPLES / name, self.reports / name)

    def test_reads_exports_from_installed_tools(self):
        # pytest 9.0.2, pytest-json-report 1.5.0, coverage 7.18.1 and IDA 9.4 on a toy program.
        self.copy(*(p.name for p in SAMPLES.iterdir() if p.is_file()))
        found = {row["format"]: row for row in reports.collect(self.reports)}
        self.assertEqual(found["junit.xml"]["counts"], {"passed": 2, "skipped": 2, "error": 1})
        self.assertEqual(reports.comparable(found["junit.xml"]["counts"]),
                         reports.comparable(found["pytest.json"]["counts"]))
        self.assertEqual(found["coverage.json"]["embedded_version"], "7.18.1")
        self.assertGreater(found["ida.lst"]["counts"]["lines"], 100)
        # IDA's own API counted two functions and three segments in the same database.
        self.assertEqual(found["ida.xml"]["counts"], {"sections": 13, "functions": 2, "segments": 3})
        self.assertNotIn("disagree", " ".join(self.review()["issues"]))

    def test_missing_stale_and_conflicting_provenance(self):
        self.copy("toy.coverage.json")
        self.assertIn("No provenance is recorded for toy.coverage.json.", self.review()["issues"])
        self.origin("toy.coverage.json", version="1.0")
        self.assertIn("tool version differs", self.review()["issues"][0])
        self.origin("toy.coverage.json", version="7.18.1")
        self.assertEqual(self.review(["coverage"])["state"], "draft")
        with (self.reports / "toy.coverage.json").open("a") as stream:
            stream.write("\n")
        self.assertIn("changed after provenance", self.review()["issues"][0])

    def test_different_builds_are_not_one_suite(self):
        (self.reports / "a.junit.xml").write_text("<testsuite><testcase/></testsuite>")
        (self.reports / "a.pytest.json").write_text('{"tests":[{"outcome":"passed"},{"outcome":"passed"}]}')
        self.origin("a.junit.xml", "b1")
        self.origin("a.pytest.json", "b2")
        result = self.review()
        self.assertEqual((result["state"], len(result["notes"])), ("draft", 1))
        self.origin("a.pytest.json", "b1")
        self.assertIn("Test summaries disagree for a.", self.review()["issues"])
        (self.reports / "a.pytest.json").unlink()
        self.copy("toy.coverage.json")
        self.origin("toy.coverage.json", "b2", "7.18.1")
        self.assertIn("The required tool reports do not share one recorded build.",
                      self.review(["tests", "coverage"])["issues"])

    def test_rejects_bad_metadata(self):
        self.copy("toy.ida.lst")
        good = {"build": "b", "tool": "ida", "tool_version": "9.4", "collected_at": "2026-12-02T10:00:00Z"}
        for change in ({"build": "a b"}, {"collected_at": "2026-12-02"}, {"collected_at": "2999-01-01T00:00:00Z"}):
            with self.assertRaises(ValueError):
                provenance.record(self.reports, "toy.ida.lst", **{**good, **change})
        with self.assertRaises(ValueError):
            provenance.record(self.reports, "absent.ida.lst", **good)

    def test_provenance_change_invalidates_a_checkpoint(self):
        self.copy("toy.ida.lst")
        run = self.start()
        self.execute(run, "exports")
        self.origin("toy.ida.lst")
        with self.assertRaisesRegex(ValueError, "records changed"):
            self.execute(run)


class HistoryTests(Workspace):
    def setUp(self):
        super().setUp()
        project.initialize("other")
        shutil.copy(self.scope, self.target.parent / "other" / "SCOPE.md")  # Same text, so the same digest.
        self.run_id = self.start()
        self.execute(self.run_id)

    def propose(self, text="The status was a typo"):
        return history.propose(self.db, "sample", self.run_id, "RECON.md", text, "ann")["correction"]

    def test_search_is_bound_to_project_and_scope(self):
        self.propose()
        self.assertEqual([r["run"] for r in history.search(self.db, "sample", "release TYPO")], [self.run_id])
        self.assertEqual(history.search(self.db, "sample", "absent-word"), [])
        self.assertEqual(history.search(self.db, "other"), [])
        self.scope.write_text(self.scope.read_text() + "\nNew scope\n")
        self.assertEqual(history.search(self.db, "sample"), [])

    def test_cutoff_hides_later_reviews_and_decisions(self):
        ident = self.propose()
        cutoff = store.now()
        history.decide(self.db, "sample", ident, "accept", "bob")
        self.execute(self.start())
        self.assertEqual(len(history.search(self.db, "sample")), 2)
        past = history.search(self.db, "sample", as_of=cutoff)
        self.assertEqual([r["run"] for r in past], [self.run_id])
        self.assertIsNone(past[0]["corrections"][0]["disposition"])
        self.assertEqual(history.search(self.db, "sample", as_of="2020-01-01T00:00:00Z"), [])
        with self.assertRaises(ValueError):
            history.search(self.db, "sample", as_of="2026-01-01")

    def test_second_project_cannot_use_corrections(self):
        ident = self.propose()
        with self.assertRaisesRegex(ValueError, "Unknown correction"):
            history.decide(self.db, "other", ident, "accept", "bob")
        with self.assertRaisesRegex(ValueError, "completed run of this project"):
            history.propose(self.db, "other", self.run_id, "RECON.md", "x", "ann")
        history.decide(self.db, "sample", ident, "accept", "bob")
        run = pipeline.create(self.db, project.configuration("other", "Check", "off"))
        self.execute(run)
        self.assertEqual(store.results(self.db, run)["history"]["corrections"], [])

    def test_only_accepted_corrections_reach_later_runs(self):
        first, second = self.propose(), self.propose("Not true")
        early = self.start()
        history.decide(self.db, "sample", first, "accept", "bob")
        history.decide(self.db, "sample", second, "reject", "bob")
        with self.assertRaisesRegex(ValueError, "already"):
            history.decide(self.db, "sample", first, "reject", "bob")
        self.assertNotIn("typo", self.execute(early).read_text())
        text = self.execute(self.start()).read_text()
        self.assertIn("The status was a typo", text)
        self.assertNotIn("Not true", text)
        self.scope.write_text(self.scope.read_text() + "\nNew scope\n")
        self.assertNotIn("typo", self.execute(self.start()).read_text())


@unittest.skipUnless(shutil.which("ssh-keygen"), "Needs ssh-keygen")
class IdentityTests(Workspace):
    def setUp(self):
        super().setUp()
        self.keys = store.ROOT / "keys"
        self.keys.mkdir()
        lines = []
        for name in ("ann", "eve"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.keys / name], check=True)
            if name == "ann":
                public = (self.keys / "ann.pub").read_text().split()
                lines.append(f'ann namespaces="{identity.NAMESPACE}" {public[0]} {public[1]}\n')
        self.signers = store.ROOT / identity.FILE
        self.signers.write_text("".join(lines))
        self.run_id = self.start()
        self.execute(self.run_id)
        self.digest = evidence.verify(self.db, store.WORK, self.run_id)["digest"]

    def decide(self, reviewer, key):
        return evidence.decide(self.db, store.WORK, self.run_id, self.digest, "reject", reviewer, key)

    def test_enrolled_reviewer_signs_and_others_cannot(self):
        for reviewer, key in (("ann", None), ("ann", self.keys / "eve"), ("eve", self.keys / "eve"),
                              ("mallory", self.keys / "ann")):
            with self.assertRaises(ValueError):
                self.decide(reviewer, key)
        self.assertTrue(self.decide("ann", self.keys / "ann")["review"]["authenticated"])

    def test_altered_signed_decision_fails(self):
        self.decide("ann", self.keys / "ann")
        self.db.execute("UPDATE signoffs SET disposition='accept'")
        with self.assertRaisesRegex(ValueError, "signature"):
            evidence.verify(self.db, store.WORK, self.run_id)

    def test_alias_without_enrolment_is_labelled(self):
        self.signers.unlink()
        self.assertFalse(self.decide("ann", None)["review"]["authenticated"])

    def test_signed_correction(self):
        ident = history.propose(self.db, "sample", self.run_id, "RECON.md", "Fix", "eve")["correction"]
        with self.assertRaises(ValueError):
            history.decide(self.db, "sample", ident, "accept", "eve", self.keys / "eve")
        self.assertTrue(history.decide(self.db, "sample", ident, "accept", "ann", self.keys / "ann")["authenticated"])


class RecoveryTests(Workspace):
    def setUp(self):
        super().setUp()
        self.run_id = self.start()
        self.execute(self.run_id)
        self.archive = store.ROOT / "copy.tar.gz"

    def test_round_trip_and_scope_independence(self):
        before = evidence.verify(self.db, store.WORK, self.run_id)
        result = backup.create(self.db, store.WORK, self.archive)
        self.assertEqual((result["checked"], result["damaged"]), (1, []))
        self.scope.write_text(self.scope.read_text() + "\nLater scope\n")
        target = store.ROOT / "again"
        self.assertEqual(backup.restore(self.archive, target)["damaged"], [])
        with store.database(target) as db:
            self.assertEqual(evidence.verify_files(db, self.run_id, target), before)
        self.assertFalse(list(store.ROOT.glob(".px-*")))

    def test_refuses_to_overwrite(self):
        backup.create(self.db, store.WORK, self.archive)
        with self.assertRaises(ValueError):
            backup.create(self.db, store.WORK, self.archive)
        with self.assertRaisesRegex(ValueError, "new or empty"):
            backup.restore(self.archive, store.WORK)
        with self.assertRaisesRegex(ValueError, "outside"):
            backup.create(self.db, store.WORK, store.WORK / "inside.tar.gz")

    def test_existing_damage_is_reported(self):
        (store.WORK / self.run_id / "REPORT.md").write_text("altered")
        self.assertEqual(backup.create(self.db, store.WORK, self.archive)["damaged"], [self.run_id])

    def test_altered_archives_are_rejected(self):
        backup.create(self.db, store.WORK, self.archive)
        with tarfile.open(self.archive) as tar:
            members = {m.name: tar.extractfile(m).read() for m in tar}
        report = self.run_id + "/REPORT.md"
        for change in ({report: b"altered"}, {"../escape.json": b"{}"}, {"extra": b""}):
            bad = store.ROOT / "bad.tar.gz"
            with tarfile.open(bad, "w:gz") as tar:
                for name, raw in {**members, **change}.items():
                    backup._add(tar, name, raw)
            with self.assertRaises(ValueError):
                backup.restore(bad, store.ROOT / "bad")
            self.assertFalse((store.ROOT / "bad").exists())
        bad.write_bytes(self.archive.read_bytes()[:200])
        with self.assertRaisesRegex(ValueError, "Unreadable"):
            backup.restore(bad, store.ROOT / "bad")

    def test_old_journal_gains_the_signature_column(self):
        self.db.execute("ALTER TABLE signoffs DROP COLUMN signature")
        self.db.execute("INSERT INTO signoffs VALUES(?,?,?,?,?)", (self.run_id, evidence.verify_files(
            self.db, self.run_id, store.WORK)["digest"], "ann", "reject", store.now()))
        evidence.init(self.db)
        self.assertFalse(evidence.verify(self.db, store.WORK, self.run_id)["review"]["authenticated"])


class RunRecordTests(Workspace):
    def write(self, ident, build, **changes):
        cases = changes.pop("cases", {"keeps-duplicates": "passed", "sorts": "passed"})
        data = {"schema_version": 1, "id": ident, "method": "regression", "suite": "sorter", "suite_revision": "s1",
                "harness_revision": "h1", "contract_revision": "c1", "environment": "e1", "build": build,
                "planned_seconds": 5, "actual_seconds": 5, "termination": "completed", "cases": cases,
                "outcomes": {v: list(cases.values()).count(v) for v in cases.values()},
                "replays": {"attempted": 2, "matched": 2}, **changes}
        name = ident + ".run.json"
        (self.reports / name).write_text(json.dumps(data))
        self.origin(name, build)

    def test_matched_builds_show_fixed_and_unaffected_cases(self):
        self.write("before", "b1", cases={"keeps-duplicates": "passed", "sorts": "passed"})
        self.write("after", "b2", baseline="before")
        result = self.review(["runs"])
        self.assertEqual((result["state"], result["issues"]), ("draft", []))
        self.write("before", "b1", cases={"keeps-duplicates": "failed", "sorts": "passed"})
        self.assertEqual(self.review()["comparisons"], [{
            "baseline": "before", "current": "after", "comparable": True, "reason": None, "newly_failing": [],
            "newly_passing": ["keeps-duplicates"], "unchanged": 1, "unmatched_cases": 0}])

    def test_new_failure_blocks_and_mismatch_is_not_compared(self):
        self.write("before", "b1")
        self.write("after", "b2", baseline="before", cases={"keeps-duplicates": "failed", "sorts": "passed"})
        self.assertIn("1 cases fail in after but passed in before.", self.review()["issues"])
        for change in ({"environment": "e2"}, {"harness_revision": None}, {"termination": "interrupted"}, {"baseline": "gone"}):
            self.write("after", "b2", **{"baseline": "before", **change})
            result = self.review()
            self.assertFalse(result["comparisons"][0]["comparable"], change)
            self.assertIn("was not compared", " ".join(result["notes"]))

    def test_gaps_and_inactive_checks_are_stated(self):
        self.write("a", "b1", method="runtime-check", details={"detector": "asan", "detector_active": False},
                   measurements={"branches": {"covered": 4}}, replays={"attempted": 2, "matched": 1})
        result = self.review()
        for text in ("detector was inactive", "did not repeat"):
            self.assertIn(text, " ".join(result["issues"]))
        self.assertIn("no denominator for branches", " ".join(result["notes"]))
        self.write("a", "b1", method="fuzzing", details={"executions": 10})
        self.assertIn("does not record corpus revision, feedback", " ".join(self.review()["notes"]))

    def test_rejects_inconsistent_records(self):
        for change in ({"outcomes": {"passed": 9}}, {"method": "magic"}, {"details": {"x": 1}}, {"extra": 1},
                       {"measurements": {"lines": {"covered": 3, "total": 2}}}):
            with self.assertRaises(ValueError):
                self.write("a", "b1", **change)

    def test_sarif_needs_proof_that_rules_ran(self):
        path = self.reports / "scan.sarif.json"
        run = {"tool": {"driver": {"name": "t", "rules": [{"id": "R1"}]}}, "results": [
            {"ruleId": "R1", "ruleIndex": 0, "message": {"text": "x"}, "partialFingerprints": {"a": "b"}}]}
        path.write_text(json.dumps({"version": "2.1.0", "runs": [run]}))
        self.origin(path.name)
        self.assertIn("does not show that its rules ran", " ".join(self.review(["static"])["issues"]))
        run["invocations"] = [{"executionSuccessful": True}]
        path.write_text(json.dumps({"version": "2.1.0", "runs": [run]}))
        self.origin(path.name)
        result = self.review(["static"])
        self.assertEqual(result["state"], "draft")
        self.assertIn("not confirmed defects", result["notes"][0])


class IntakeTests(Workspace):
    def test_originals_need_a_matching_record(self):
        image = self.target / "orig/toy.bin"
        image.write_bytes(b"toy")
        self.assertIn("orig/toy.bin does not match", " ".join(self.review(["originals"])["issues"]))
        digest = hashlib.sha256(b"toy").hexdigest()
        (self.target / "orig/PROVENANCE.txt").write_text(f"source: made for this test, 2026-12-02\nsha256: {digest}\n")
        (self.target / "RECON.md").write_text(test_project.RECON)
        self.assertEqual(self.review(["originals"])["state"], "draft")
        image.write_bytes(b"changed")
        self.assertIn("Missing required evidence for originals.", self.review(["originals"])["issues"])

    def test_expired_scope_blocks_new_work_but_not_verification(self):
        run = self.start()
        self.execute(run)
        with self.assertRaises(ValueError):
            self.scope.write_text(self.scope.read_text().replace("<YYYY-MM-DD or none>", "soon"))
            scope.active(self.target)
        self.scope.write_text(self.scope.read_text().replace("Expires:** soon", "Expires:** 2020-01-01"))
        with self.assertRaisesRegex(ValueError, "expired"):
            self.start()

    def test_secrets_are_reported_by_hash_only(self):
        token = "gh" + "p_" + "a1B2" * 10
        (self.target / "RECON.md").write_text(test_project.RECON.replace("none found", token))
        run = self.start()
        report = self.execute(run)
        self.assertRegex(report.read_text(), r"RECON.md:\d+ may contain a secret \(github-token")
        for file in report.parent.iterdir():
            self.assertNotIn(token, file.read_text())
        with self.assertRaisesRegex(ValueError, "secret"):
            project.configuration("sample", token, "off")

    def test_commit_hook_blocks_a_synthetic_secret(self):
        root = store.ROOT
        source = Path(__file__).resolve().parents[1]
        for name in ("tools", ".githooks"):
            shutil.copytree(source / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))

        def git(*args):
            return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.org", *args],
                                  cwd=root, capture_output=True, text=True, timeout=60)
        git("init", "-q")
        git("config", "core.hooksPath", ".githooks")
        note = root / "note.txt"
        secret = "-----BEGIN " + "PRIVATE KEY-----"
        note.write_text(secret + "\n")
        git("add", "note.txt")
        blocked = git("commit", "-m", "x")
        self.assertNotEqual(blocked.returncode, 0)
        self.assertIn("private-key", blocked.stdout + blocked.stderr)
        self.assertNotIn(secret, blocked.stdout + blocked.stderr)
        note.write_text("clean\n")
        git("add", "note.txt")
        allowed = git("commit", "-m", "x")
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
