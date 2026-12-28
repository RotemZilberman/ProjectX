"""Run the shell pipeline in a copied checkout with a stub in place of the OpenCode agents."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest

from tests import test_project
from tools.px_training import store

STUB = r'''
opencode() {
  echo "$3" >> "$PX_STUB/calls"
  if [[ -n "${PX_STUB_HANG:-}" ]]; then /bin/sh -c 'echo $$ > "$PX_STUB/pid"; exec sleep 60'; return; fi
  [[ $3 == px-recon ]] && cp "$PX_STUB/RECON.md" targets/sample/RECON.md
  if [[ $3 == px-emulate ]] && (( $(grep -c emulate "$PX_STUB/calls") >= 2 )); then
    cp "$PX_STUB"/{EMULATION,ATTEMPTS,DEBUG}.md targets/sample/
  fi
  return 0
}
'''


@unittest.skipUnless(shutil.which("zsh") and shutil.which("pgrep"), "The runner calls agents through zsh")
class RunnerTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve() / "repo"
        for name in ("tools", "templates", "docs/examples"):
            shutil.copytree(store.ROOT / name, self.root / name, ignore=shutil.ignore_patterns("__pycache__"))
        self.stub = self.root.parent / "stub"
        self.stub.mkdir()
        (self.stub / ".zshrc").write_text(STUB)
        self.env = {**os.environ, "ZDOTDIR": str(self.stub), "PX_STUB": str(self.stub), "PX_AUTO": "0"}
        self.target = self.root / "targets/sample"
        self.assertEqual(self.px("new", "sample").returncode, 0)

    def px(self, *args, **env):
        return subprocess.run(["bash", str(self.root / "tools/px-run.sh"), *args], env={**self.env, **env},
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=50)

    def authorize(self):
        scope = self.target / "SCOPE.md"
        scope.write_text(scope.read_text().replace("[ ] open-source", "[x] open-source"))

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
        again = self.px("pipeline", "sample", "Toy", "5")
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        self.assertEqual(len(self.calls()), 3)  # Finished stages are kept.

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
        self.px("recon", "sample", "Toy", PX_STUB_HANG="1", PX_RECON_SECONDS="2")
        self.assertLess(time.monotonic() - started, 30)
        pid = int((self.stub / "pid").read_text())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)
