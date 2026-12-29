"""End-to-end supervisor tests. No service, real model or device is contacted."""
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools.px_training import fixture, models, pipeline, review, scope, store


class ScopeTests(unittest.TestCase):
    def test_only_basis_counts(self):
        template = (store.ROOT / "templates/SCOPE.md").read_text()
        self.assertFalse(scope.authorized(template.replace("[ ] no", "[x] no")))
        self.assertFalse(scope.authorized(template.replace("[ ] written", "[x] written")))
        self.assertTrue(scope.authorized(template.replace("[ ] I own", "[x] I own")))
        self.assertFalse(scope.authorized(template + "\n[x] random extra line"))

    def test_no_scope_preserves_notes(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            status = target / "EMULATION.md"
            status.write_text("STATUS: NOT_STARTED\nexisting notes\n")
            self.assertFalse(scope.check(target))
            self.assertEqual(status.read_text(), scope.BLOCKED + "\nexisting notes\n")
            self.assertFalse(scope.check(target))
            self.assertEqual(status.read_text().count(scope.BLOCKED), 1)

    def test_legacy_runner_rejects_traversal_before_target_access(self):
        result = subprocess.run([store.ROOT / "tools/px-run.sh", "recon", "../escape"],
                                capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"Invalid target directory", result.stderr)


def stream(response, tokens=30):
    return "\n".join([
        json.dumps({"type": "text", "part": {"text": json.dumps(response)}}),
        json.dumps({"type": "step_finish", "part": {"tokens": {"input": tokens, "output": 10},
                                                   "cost": 0}}),
    ])


class ProviderErrorTests(unittest.TestCase):
    def test_finds_error_in_document_or_event_stream(self):
        error = {"type": "error", "error": {"type": "provider.quota"}}
        for text in (json.dumps(error, indent=1), json.dumps({"type": "step_start"}) + "\n" + json.dumps(error)):
            self.assertEqual(models.error_kind(text), "provider.quota")
        self.assertIsNone(models.error_kind("not json"))


class SupervisorTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.work = Path(stack.enter_context(tempfile.TemporaryDirectory())) / "private"
        self.db = stack.enter_context(store.database(self.work))

    def start(self, *args):
        self.run_id = pipeline.create(self.db, pipeline.configuration(*args))

    def execute(self, stop=None):
        return pipeline.execute(self.db, self.work, self.run_id, stop)

    def state(self):
        return store.get_run(self.db, self.run_id)["state"]

    def test_end_to_end_default_no_external_calls(self):
        self.start()
        with patch("subprocess.Popen", side_effect=AssertionError), patch("socket.socket", side_effect=AssertionError):
            report = self.execute()
        self.assertEqual(self.state(), "draft")
        self.assertIn("16 / 40", report.read_text())
        self.assertIn("40 / 40", report.read_text())
        self.assertEqual(self.work.stat().st_mode & 0o077, 0)
        ledger = json.loads((report.parent / "ledger.json").read_text())
        self.assertEqual(ledger["usage"], [])
        self.assertEqual(len(ledger["checkpoints"]), len(pipeline.STAGES))
        content = report.read_bytes()
        report.write_text("stale")
        self.assertEqual(self.execute().read_bytes(), content)
        self.assertEqual(self.db.execute("SELECT max(attempts) FROM steps").fetchone()[0], 1)

    def test_pause_and_resume_use_saved_replay(self):
        self.start()
        self.assertIsNone(self.execute("evaluation"))
        self.assertEqual(self.state(), "paused")
        with patch.object(fixture, "replay", side_effect=AssertionError):
            self.assertTrue(self.execute().exists())
        self.assertEqual(self.state(), "draft")

    def test_interrupted_review_keeps_valid_steps(self):
        self.start()
        self.execute("evaluation")
        with patch.object(review, "draft", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.execute()
        self.assertEqual(self.state(), "failed")
        self.assertTrue(self.execute().exists())
        attempts = dict(self.db.execute("SELECT role,attempts FROM steps"))
        self.assertEqual(attempts["replay"], 1)
        self.assertEqual(attempts["draft"], 2)

    def test_transient_failure_retries_once(self):
        self.start()
        self.execute("evaluation")
        expected = review.draft(fixture.load_context())
        with patch.object(review, "draft", side_effect=[TimeoutError, expected]) as author:
            self.execute()
        self.assertEqual(author.call_count, 2)

    def test_changed_code_or_checkpoint_rejected(self):
        self.start()
        self.execute("history")
        with patch.object(store, "code_hash", return_value="changed"), self.assertRaisesRegex(ValueError, "changed"):
            self.execute()
        with self.db:
            self.db.execute("UPDATE steps SET result='{}' WHERE role='history'")
        with self.assertRaisesRegex(ValueError, "integrity"):
            self.execute()

    def test_single_writer_and_no_linked_workdir(self):
        with self.assertRaisesRegex(ValueError, "busy"), store.database(self.work):
            self.fail()
        link = self.work.parent / "link"
        link.symlink_to(self.work)
        with self.assertRaisesRegex(ValueError, "symlink"), store.database(link):
            self.fail()

    def test_failed_fidelity_gate_is_visible(self):
        self.start()
        data = fixture.replay(fixture.load_context())
        data["fidelity"]["passed"] = False
        with patch.object(fixture, "replay", return_value=data):
            report = self.execute()
        self.assertEqual(self.state(), "needs_review")
        self.assertIn("Fidelity — review required", report.read_text())

    def test_model_votes_are_scoped_metered_and_reusable(self):
        self.start(*models.DEFAULT_FREE_MODELS)
        votes = [stream({"index": 2}), stream({"verdict": "supported", "separate": "disputed"})]
        with patch.object(models, "_invoke", side_effect=votes) as call:
            report = self.execute("review")
            self.assertIsNone(report)
            report = self.execute()
        self.assertEqual(self.state(), "draft")
        self.assertEqual([c.args[:2] for c in call.call_args_list],
                         [("editor", models.DEFAULT_FREE_MODELS[0]),
                          ("skeptic", models.DEFAULT_FREE_MODELS[1])])
        self.assertNotIn("targets/", call.call_args.args[2])
        self.assertEqual(self.db.execute("SELECT sum(actual) FROM usage").fetchone()[0], 80)
        self.assertIn("Model negative control — pass", report.read_text())

    def test_false_model_claim_requires_review(self):
        self.start(*models.DEFAULT_FREE_MODELS)
        votes = [stream({"index": 0}), stream({"verdict": "supported", "separate": "supported"})]
        with patch.object(models, "_invoke", side_effect=votes):
            self.execute()
        self.assertEqual(self.state(), "needs_review")

    def test_failed_calls_consume_reservations(self):
        self.start(*models.DEFAULT_FREE_MODELS)
        with patch.object(models, "_invoke", return_value="") as call:
            for _ in range(2):
                with self.assertRaisesRegex(ValueError, "accounting"):
                    self.execute()
            with self.assertRaisesRegex(ValueError, "budget"):
                self.execute()
        self.assertEqual(call.call_count, 2)
        self.assertEqual(self.db.execute("SELECT sum(reserved) FROM usage").fetchone()[0], 32768)

    def test_model_and_output_bounds(self):
        for args in (("small", None), ("x", "y", 2), ("provider/cloud", "tag"), ("astra", "other")):
            with self.assertRaises(ValueError):
                pipeline.configuration(*args)
        for payload in (stream({"index": 5}), stream({"index": 1}, 50000), stream({"index": True}),
                        '{"type":"tool_use"}', stream({"index": 1, "extra": "x"})):
            with self.assertRaises(ValueError):
                models.parse_events(payload, "editor", 4)

    def test_cost_must_be_explicitly_zero(self):
        text, finish = stream({"index": 1}).splitlines()
        event = json.loads(finish)
        del event["part"]["cost"]
        for field in ({}, {"cost": False}, {"cost": 0.01}):
            event["part"].update(field)
            with self.assertRaisesRegex(ValueError, "zero provider cost"):
                models.parse_events(text + "\n" + json.dumps(event), "editor", 4)

    def test_pool_routes_distinct_first_and_last_free_models(self):
        self.assertEqual(models.select_roles([models.FREE_MODELS[0], models.FREE_MODELS[1]]),
                         (models.FREE_MODELS[0], models.FREE_MODELS[1]))
        for pool in ([models.FREE_MODELS[0]], [models.FREE_MODELS[0]] * 2,
                     [*models.DEFAULT_FREE_MODELS, models.DEFAULT_FREE_MODELS[0]],
                     ["ollama/qwen3:1b", "ollama/qwen3:8b"]):
            with self.assertRaises(ValueError):
                models.select_roles(pool)

    def test_malformed_claims_and_mislabeled_coverage_rejected(self):
        context = fixture.load_context()
        for key, value in (("kind", []), ("evidence", [{}]), ("text", 123)):
            proposal = review.draft(context)
            proposal["claims"][0][key] = value
            self.assertFalse(review.check(context, proposal)["accepted"])
        proposal = review.draft(context)
        context["records"][-1]["run"] = "RUN-1"
        self.assertFalse(review.check(context, proposal)["accepted"])

    def test_unrelated_scope_cannot_review_itself(self):
        context = fixture.load_context()
        context["scope"] = "unrelated"
        self.assertFalse(review.check(context, review.draft(context))["accepted"])

    def test_cli_model_adapter_uses_private_workspace_and_deny_policy(self):
        observed = {}
        class SimulatedProcess:
            def __init__(self, args, **kwargs):
                observed.update(kwargs)
                observed["args"] = args
                home = Path(kwargs["cwd"])
                observed["configuration"] = json.loads((home / "opencode.json").read_text())
                observed["definition"] = (home / ".opencode/agents/px-sort-editor.md").read_text()
                kwargs["stdout"].write(stream({"index": 2}).encode())

            def wait(self, timeout):
                return 0

        with patch("shutil.which", return_value="/usr/bin/opencode"), patch("subprocess.Popen", SimulatedProcess):
            response = models._invoke("editor", models.FREE_MODELS[0], "synthetic data")
        self.assertEqual(models.parse_events(response, "editor", 4), ({"index": 2}, 40))
        self.assertNotIn("--auto", observed["args"])
        self.assertIn(models.FREE_MODELS[0], observed["args"])
        self.assertNotIn("OPENAI_API_KEY", observed["env"])
        self.assertIn("effect: deny", observed["definition"])
        self.assertEqual(observed["configuration"]["permissions"][0]["effect"], "deny")
        self.assertFalse(Path(observed["cwd"]).exists())
