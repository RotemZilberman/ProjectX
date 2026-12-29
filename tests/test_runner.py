"""Run the shell pipeline in a copied checkout with a stub in place of the OpenCode agents."""
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
import unittest

from tests import test_project
from tools.px_training import store

STUB = r"""#!/bin/bash
if [[ $1 == --version ]]; then echo "stub 1.0"; exit; fi
while (( $# )); do
  case $1 in --agent) agent=$2 ;; --model) model=$2 ;; esac
  shift
done
echo "$agent $model" >> "$PX_STUB/calls"
step() { echo "{\"type\":\"step_finish\",\"part\":{\"cost\":$1,\"tokens\":{\"input\":70,\"output\":5}}}"; }
case ${PX_STUB_MODE:-} in
  hang) /bin/sh -c 'echo $$ > "$PX_STUB/pid"; exec sleep 60' ;;
  quota) printf '{\n"error": {"type": "provider.quota"}}\n'; exit 1 ;;
  paid) step 0.01; sleep 60 ;;
  fail) cp "$PX_STUB/RECON.md" targets/sample/RECON.md; step 0; exit 3 ;;
  scope) echo "changed" >> targets/sample/SCOPE.md; step 0; exit ;;
esac
[[ $agent == px-recon ]] && cp "$PX_STUB/RECON.md" targets/sample/RECON.md
if [[ $agent == px-emulate ]] && (( $(grep -c emulate "$PX_STUB/calls") >= 2 )); then
  cp "$PX_STUB"/{EMULATION,ATTEMPTS,DEBUG}.md targets/sample/
fi
echo '{"type":"text","part":{"text":"stub finished"}}'
step 0
"""


class RunnerTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve() / "repo"
        for name in ("tools", "templates", "docs/examples"):
            shutil.copytree(store.ROOT / name, self.root / name, ignore=shutil.ignore_patterns("__pycache__"))
        self.stub = self.root.parent / "stub"
        self.stub.mkdir()
        (self.stub / "opencode").write_text(STUB)
        (self.stub / "opencode").chmod(0o755)
        self.env = {**os.environ, "PATH": f"{self.stub}:{os.environ['PATH']}", "PX_STUB": str(self.stub), "PX_AUTO": "0", "PX_UNCONFINED": "1"}
        self.target = self.root / "targets/sample"
        self.assertEqual(self.px("new", "sample").returncode, 0)

    def px(self, *args, **env):
        return subprocess.run(["bash", str(self.root / "tools/px-run.sh"), *args], env={**self.env, **env},
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=50)

    def authorize(self):
        scope = self.target / "SCOPE.md"
        text = scope.read_text().replace("[ ] open-source", "[x] open-source")
        scope.write_text(re.sub(r"(?m)^(- \*\*Target:\*\*).*", r"\1 Toy sorter, version 1", text))

    def stages(self):
        with sqlite3.connect(self.root / ".px-training/state.db") as db:
            return db.execute("SELECT stage, outcome, exit_code, changed, tokens, cost_usd FROM agent_stages ORDER BY id").fetchall()

    def prepare(self):
        """Give the stub complete notes, and the target the files they cite."""
        test_project.fill(self.target)
        for name in ("RECON", "EMULATION", "ATTEMPTS", "DEBUG"):
            shutil.move(self.target / (name + ".md"), self.stub)
        self.assertEqual(self.px("new", "sample").returncode, 0)

    def calls(self):
        path = self.stub / "calls"
        return path.read_text().splitlines() if path.exists() else []

    def test_no_agent_runs_without_scope(self):
        result = self.px("pipeline", "sample", "Toy")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(self.calls(), [])

    def test_pipeline_joins_all_three_stages(self):
        self.authorize()
        self.prepare()
        result = self.px("pipeline", "sample", "Toy", "5")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(self.calls()), 3)  # One recon and two emulation iterations.
        self.assertIn('"state": "draft"', result.stdout)
        self.assertIn("stub finished", result.stdout)
        self.assertEqual(self.stages(), [("recon", "fresh", 0, 1, 75, 0), ("emulate", "unchanged", 0, 0, 75, 0),
                                         ("emulate", "fresh", 0, 1, 75, 0)])
        report = max(self.root.glob(".px-training/*/REPORT.md")).read_text()
        self.assertIn("| emulate | 2 | fresh | opencode/", report)
        again = self.px("pipeline", "sample", "Toy", "5")
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        self.assertEqual(len(self.calls()), 3)  # Finished stages are kept.
        self.assertEqual([row[1] for row in self.stages()[3:]], ["reused", "reused"])
        self.assertIn("The emulate records predate this pipeline session.", again.stdout)

    def test_failed_research_skips_emulation_and_is_reviewed(self):
        self.authorize()
        (self.stub / "RECON.md").write_bytes((self.target / "RECON.md").read_bytes())
        result = self.px("pipeline", "sample", "Toy", "2")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(len(self.calls()), 1)
        self.assertIn("Missing required evidence for research", result.stdout)

    def test_time_box_stops_the_agent_itself(self):
        self.authorize()
        started = time.monotonic()
        self.px("recon", "sample", "Toy", PX_STUB_MODE="hang", PX_RECON_SECONDS="2")
        self.assertLess(time.monotonic() - started, 30)
        pid = int((self.stub / "pid").read_text())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)
        self.assertEqual(self.stages()[0][1], "timed_out")

    def test_quota_stops_all_further_agents(self):
        self.authorize()
        self.prepare()
        shutil.copy(self.stub / "RECON.md", self.target)
        result = self.px("pipeline", "sample", "Toy", "5", PX_STUB_MODE="quota")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(len(self.calls()), 1)
        self.assertIn("The last emulate stage ended as quota.", result.stdout)

    def test_paid_or_unknown_models_are_refused(self):
        self.authorize()
        for model in ("opencode/gpt-paid", "anthropic/claude"):
            self.assertEqual(self.px("pipeline", "sample", "Toy", "1", model).returncode, 2)
        self.assertEqual(self.calls(), [])
        started = time.monotonic()
        result = self.px("pipeline", "sample", "Toy", "3", PX_STUB_MODE="paid")
        self.assertLess(time.monotonic() - started, 30)
        self.assertIn("nonzero or unknown cost", result.stdout)
        self.assertEqual(len(self.calls()), 1)

    def test_failed_agent_that_wrote_notes_needs_review(self):
        self.authorize()
        self.prepare()
        self.px("recon", "sample", PX_STUB_MODE="fail")
        self.assertEqual(self.stages(), [("recon", "failed", 3, 1, 75, 0)])

    def test_scope_change_during_a_stage_stops_the_pipeline(self):
        self.authorize()
        result = self.px("pipeline", "sample", "Toy", PX_STUB_MODE="scope")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("SCOPE.md changed", result.stderr)
        self.assertEqual(len(self.calls()), 1)

    def test_product_and_expiry_are_bound_to_scope(self):
        self.authorize()
        self.assertIn("product differs", self.px("pipeline", "sample", "Other camera").stderr)
        scope = self.target / "SCOPE.md"
        scope.write_text(scope.read_text().replace("<YYYY-MM-DD or none>", "2020-01-01"))
        self.assertIn("expired", self.px("pipeline", "sample", "Toy").stderr)
        self.assertIn("expired", self.px("run", "sample").stderr)
        self.assertEqual(self.calls(), [])
