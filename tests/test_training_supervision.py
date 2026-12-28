"""Integrated supervision checks using temporary local databases and synthetic results."""
from contextlib import ExitStack, nullcontext
from graphlib import CycleError
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools.px_training import benchmark, evidence, fixture, memory, models, pipeline, scheduler, store, teaching_cpu, validate

SAMPLES = store.ROOT / "docs/examples/test-evidence/imports"


class SupervisionTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.work = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve() / "lab"
        stack.enter_context(patch.object(store, "WORK", self.work))
        self.db = stack.enter_context(store.database(self.work))

    def run_case(self, ids=()):
        run = pipeline.create(self.db, pipeline.configuration(attachments=ids))
        pipeline.execute(self.db, self.work, run)
        return run, evidence.verify(self.db, self.work, run)

    def test_import_attach_deduplicate_and_decide(self):
        paths = {"junit": "toy-a.junit.xml", "pytest": "toy-b.pytest.json", "coverage": "toy-b.coverage.json"}
        ids = [evidence.ingest(self.db, kind, SAMPLES / name)["sha256"] for kind, name in paths.items()]
        run, check = self.run_case(ids + ids)
        self.assertEqual(check["verified_files"], 12)
        result = store.results(self.db, run)
        self.assertTrue(result["attachments"]["passed"])
        self.assertEqual(len(result["attachments"]["reports"]), 3)
        self.assertIsNone(check["review"])
        with self.assertRaisesRegex(ValueError, "exact"):
            evidence.decide(self.db, self.work, run, "0"*64, "accept", "test-reviewer")
        decision = evidence.decide(self.db, self.work, run, check["digest"], "accept", "test-reviewer")
        self.assertEqual(decision["review"]["disposition"], "accept")
        with self.assertRaisesRegex(ValueError, "already"):
            evidence.decide(self.db, self.work, run, check["digest"], "reject", "another")
        pipeline.execute(self.db, self.work, run)
        self.assertEqual(evidence.verify(self.db, self.work, run), decision)

    def test_conflict_blocks_acceptance(self):
        src = self.work/"inbox"/"conflict.xml"
        src.write_text('<testsuite name="toy-b"><testcase name="CASE-7"><failure>private</failure></testcase></testsuite>')
        report = evidence.ingest(self.db, "junit", src)
        self.assertNotIn("private", str(report))
        run, check = self.run_case([report["sha256"]])
        self.assertEqual(store.get_run(self.db, run)["state"], "needs_review")
        with self.assertRaisesRegex(ValueError, "unresolved"):
            evidence.decide(self.db, self.work, run, check["digest"], "accept", "test")
        evidence.decide(self.db, self.work, run, check["digest"], "reject", "test")

    def test_altered_manifest_and_report_block_review(self):
        run, check = self.run_case()
        for name in ["manifest.json", "draft.json", "REPORT.md"]:
            file = self.work / run / name
            file.write_text("{}")
            with self.assertRaises(ValueError):
                evidence.decide(self.db, self.work, run, check["digest"], "accept", "test")
            pipeline.execute(self.db, self.work, run)
            self.assertEqual(evidence.verify(self.db, self.work, run), check)

    def test_limits_on_report_files_and_db_integrity(self):
        src = SAMPLES / "toy-a.junit.xml"
        other = self.work.parent / "other.xml"
        other.write_bytes(src.read_bytes())
        link = self.work / "inbox" / "ref.xml"
        link.symlink_to(other)
        for file in (other, link):
            with self.assertRaises(ValueError):
                evidence.ingest(self.db, "junit", file)
        ident = evidence.ingest(self.db, "junit", src)["sha256"]
        self.db.execute("UPDATE attachments SET normalized='{}'")
        with self.assertRaisesRegex(ValueError, "integrity"):
            evidence.fetch(self.db, ident)

    def test_accepted_lessons_are_frozen_at_creation(self):
        run, _ = self.run_case()
        entry = memory.catalogue()[0]
        suggestion = memory.propose(self.db, run, entry["topic"], entry["lesson_id"])
        old = pipeline.create(self.db, pipeline.configuration())
        memory.decide_lesson(self.db, suggestion["suggestion_id"], "accept")
        pipeline.execute(self.db, self.work, old)
        new, _ = self.run_case()
        self.assertEqual(store.results(self.db, old)["intake"]["reviewed_lessons"], [])
        self.assertEqual(store.results(self.db, new)["intake"]["reviewed_lessons"][0]["text"], entry["text"])

    def test_retry_after_partial_publication(self):
        run = pipeline.create(self.db, pipeline.configuration())
        with patch.object(store, "publish", side_effect=OSError("full")), self.assertRaises(OSError):
            pipeline.execute(self.db, self.work, run)
        self.assertIsNone(self.db.execute("SELECT * FROM bundles").fetchone())
        pipeline.execute(self.db, self.work, run)
        self.assertEqual(evidence.verify(self.db, self.work, run)["verified_files"], 12)

    def test_dag_cycle_missing_and_damaged_cache(self):
        run = pipeline.create(self.db, pipeline.configuration())
        for dependency, error in (("a", CycleError), ("z", ValueError)):
            with self.assertRaises(error):
                scheduler.schedule(self.db, run, {"a": scheduler.Job((dependency,), lambda: None)}, {})
        pipeline.execute(self.db, self.work, run, "draft")
        self.db.execute("UPDATE steps SET state='queued' WHERE role='history'")
        with self.assertRaisesRegex(ValueError, "dependency"):
            pipeline.execute(self.db, self.work, run)

    def test_worker_failure_preserves_independent_output(self):
        run = pipeline.create(self.db, pipeline.configuration())
        with patch.object(fixture, "replay", side_effect=ValueError("bad replay")), self.assertRaises(ValueError):
            pipeline.execute(self.db, self.work, run)
        self.assertIn("evaluation", store.results(self.db, run))
        pipeline.execute(self.db, self.work, run)
        attempts = dict(self.db.execute("SELECT role,attempts FROM steps"))
        self.assertEqual((attempts["replay"], attempts["evaluation"]), (2, 1))

    def test_offline_model_fit(self):
        result = benchmark.save(self.db, None)
        self.assertEqual(result["train"], 80)
        self.assertEqual(result["held_out"], 162)
        self.assertGreater(result["baseline"]["correct"], 80)
        self.assertEqual(result["alternative"]["false_pass"], 0)

    def test_grader_evaluates_and_checks_response_length(self):
        def reply(judgments):
            return json.dumps({"type": "text", "part": {"text": json.dumps({"judgments": judgments})}}) + "\n" + json.dumps(
                {"type": "step_finish", "part": {"tokens": {"input": 75, "output": 5}, "cost": 0}})
        with patch.object(models, "_invoke", return_value=reply(["supported"]*8)):
            score = benchmark.language(list(models.DEFAULT_FREE_MODELS))
            self.assertEqual(score["baseline"]["correct"], 4)
            self.assertEqual(score["alternatives"][0]["false_accepts"], 4)
        with patch.object(models, "_invoke", return_value=reply(["supported"])):
            with self.assertRaises(ValueError):
                benchmark.language([models.DEFAULT_FREE_MODELS[0]])

    def test_session_evaluation_is_separate_from_opencode(self):
        record = json.loads((SAMPLES.parent / "session-evaluation.json").read_text())
        self.assertFalse(record["opencode_inference"])
        expected = ["supported" if truthful else "disputed" for _, truthful in benchmark.QUESTIONS]
        for tier in ("baseline", "alternative"):
            self.assertEqual(record[tier]["judgments"], expected)
        self.assertEqual(record["separate_review"]["verdict"], "supported")
        self.assertEqual(record["separate_review"]["separate"], "disputed")

    def test_missing_model_does_not_count_as_approval(self):
        run, _ = self.run_case()
        self.assertNotIn("model_agreement", store.results(self.db, run)["review"]["checks"])

    def test_validation_does_not_fall_back_on_quota(self):
        with patch.object(validate.opencode_check, "check", return_value={}), \
             patch.object(models, "_invoke", side_effect=ValueError("quota")) as call:
            with self.assertRaisesRegex(ValueError, "quota"):
                validate.run(self.db)
        self.assertEqual(call.call_args.args[:2], ("grader", models.DEFAULT_FREE_MODELS[0]))
        self.assertEqual(call.call_count, 1)
        self.assertFalse(list(self.work.glob("validation-*.json")))

    def training_replay(self):
        replay = fixture.replay(fixture.load_context())
        replay["isolation"] = {"backend": "docker", "isolated": True,
                               "image_id": "test-image", "matches_memory": True}
        return replay

    def test_validation_without_inference_checks_recovery(self):
        with patch.object(validate.opencode_check, "check", return_value={}), \
             patch.object(pipeline.isolation, "teaching_session", return_value=nullcontext((teaching_cpu.CPU().command, {}))), \
             patch.object(pipeline.isolation, "replay", return_value=self.training_replay()) as run_replay, \
             patch.object(models, "_invoke", side_effect=AssertionError):
            result = validate.run(self.db, no_inference=True)
        run_replay.assert_called_once_with(fixture.load_context(), "docker")
        self.assertFalse(result["opencode"]["model_inference"])
        self.assertTrue(result["recovered"])
        self.assertEqual(result["bundle"]["verified_files"], 12)
        self.assertEqual(result["teaching_cpu"]["after_steps"], [2, 5, 10, 17])
        with self.assertRaises(ValueError):
            validate.run(self.db, models.DEFAULT_FREE_MODELS, no_inference=True)

    def test_validation_rejects_in_process_substitution(self):
        replay = pipeline.isolation.replay(fixture.load_context())
        with patch.object(validate.opencode_check, "check", return_value={}), \
             patch.object(pipeline.isolation, "replay", return_value=replay), \
             self.assertRaisesRegex(ValueError, "isolated Docker"):
            validate.run(self.db, no_inference=True)

    def test_validation_simulated_free_model_sessions(self):
        def reply(role, tag, message):
            answers = {"grader": {"judgments": ["supported"] * 8}, "editor": {"index": 0},
                       "skeptic": {"verdict": "supported", "separate": "disputed"}}
            return "\n".join([json.dumps({"type": "text", "part": {"text": json.dumps(answers[role])}}),
                              json.dumps({"type": "step_finish", "part": {"cost": 0, "tokens": {"output": 20}}})])
        with patch.object(validate.opencode_check, "check", return_value={}), \
             patch.object(pipeline.isolation, "teaching_session", return_value=nullcontext((teaching_cpu.CPU().command, {}))), \
             patch.object(pipeline.isolation, "replay", return_value=self.training_replay()), \
             patch.object(models, "_invoke", side_effect=reply) as call:
            result = validate.run(self.db)
        first, last = models.DEFAULT_FREE_MODELS
        self.assertEqual([c.args[:2] for c in call.call_args_list],
                         [("grader", first), ("grader", last), ("editor", first), ("skeptic", last)])
        self.assertTrue(result["opencode"]["model_inference"])
        self.assertEqual(result["benchmark_scores"][0]["correct"], 4)
        self.assertTrue(result["review"]["checks"]["model_negative_control"])

    def test_real_cli_registration(self):
        import os
        if os.getenv("PROJECTX_TEST_OPENCODE") != "1":
            self.skipTest("Set PROJECTX_TEST_OPENCODE=1 for the local OpenCode integration")
        from tools.px_training import opencode_check
        result = opencode_check.check()
        self.assertEqual(result["mcp"], "connected")
        self.assertEqual(result["tools"], "denied")
        self.assertEqual(len(result["agents"]), 3)
