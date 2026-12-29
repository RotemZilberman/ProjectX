"""Run the two OpenCode agents on free models and keep a ledger of how every stage ended."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import threading
import time

from . import confine, documents, models, project, scope, store

NOTES = {"recon": ("RECON.md",), "map": ("SURFACE.json",), "emulate": ("EMULATION.md", "ATTEMPTS.md", "DEBUG.md")}
STOPPED = ("quota", "paid", "scope_changed")
FIELDS = ("session", "stage", "iteration", "outcome", "exit_code", "changed", "product", "model", "tokens",
          "cost_usd", "started", "ended", "log", "log_sha256", "executable_sha256", "version", "revision",
          "workflow_sha256")


def init(db):
    db.execute("""
        CREATE TABLE IF NOT EXISTS agent_stages(
            id INTEGER PRIMARY KEY, project TEXT NOT NULL, scope_digest TEXT NOT NULL, session TEXT NOT NULL,
            stage TEXT NOT NULL, iteration INTEGER, outcome TEXT NOT NULL, exit_code INTEGER, changed INTEGER,
            product TEXT, model TEXT, tokens INTEGER, cost_usd REAL, started TEXT NOT NULL, ended TEXT,
            log TEXT, log_sha256 TEXT, executable_sha256 TEXT, version TEXT, revision TEXT, workflow_sha256 TEXT)
    """)


def _sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _revision():
    def git(*args):
        done = subprocess.run(["git", "-C", str(store.ROOT), *args], capture_output=True, text=True, timeout=30)
        return done.stdout.strip() if done.returncode == 0 else None
    head = git("rev-parse", "HEAD")
    return head and head + ("+changes" if git("status", "--porcelain") else "")


def _workflow():
    """Hash the instructions that shape an agent run."""
    paths = [store.ROOT / name for name in ("AGENTS.md", "METHODOLOGY.md", "opencode.json", "tools/px-run.sh")]
    for folder in ("templates", ".opencode/agents", ".opencode/skills"):
        paths += sorted((store.ROOT / folder).rglob("*.md"))
    return store.digest({str(p.relative_to(store.ROOT)): _sha(p) for p in paths if p.is_file()})


def _descendants(pid):
    table = subprocess.run(["ps", "-axo", "pid=,ppid="], capture_output=True, text=True, timeout=30).stdout
    children = {}
    for line in table.splitlines():
        child, parent = map(int, line.split())
        children.setdefault(parent, []).append(child)
    found, queue = [], [pid]
    while queue:
        current = queue.pop()
        found.append(current)
        queue += children.get(current, [])
    return found


def _stop(proc):
    """Stop the agent and everything it started, including children in other process groups."""
    if proc.poll() is not None:
        return
    family = _descendants(proc.pid)
    for number in (signal.SIGTERM, signal.SIGKILL):
        for pid in family:
            try:
                os.kill(pid, number)
            except ProcessLookupError:
                pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


class Meter:
    """Read OpenCode events as they arrive. Any cost other than an explicit zero ends the run."""

    def __init__(self):
        self.tokens, self.steps, self.problem, self.texts = 0, 0, None, []

    def line(self, text):
        try:
            data = json.loads(text)
        except ValueError:
            return None
        if not isinstance(data, dict):
            return None
        part = data.get("part") if isinstance(data.get("part"), dict) else {}
        error = data.get("error")
        if data.get("type") == "error" or error:
            kind = error.get("type") if isinstance(error, dict) else None
            self.problem = "quota" if kind == "provider.quota" else self.problem or "failed"
        if data.get("type") == "step_finish":
            cost, tokens = part.get("cost"), part.get("tokens")
            if type(cost) not in (int, float) or cost != 0:
                self.problem = "paid"
            else:
                self.steps += 1
                if isinstance(tokens, dict):
                    self.tokens += sum(tokens[k] for k in ("input", "output", "reasoning")
                                       if type(tokens.get(k)) is int)
        text = part.get("text") if data.get("type") == "text" else None
        if isinstance(text, str) and sum(map(len, self.texts)) + len(text) <= 1024 * 1024:
            self.texts.append(text)
        return text


class Session:
    def __init__(self, name, product=None, model=None):
        self.model = models.model_id(model or models.DEFAULT_FREE_MODELS[0])
        self.name = name
        self.target = scope.workspace(store.ROOT, name)
        self.digest = scope.require(store.ROOT, name)
        scope.active(self.target)
        self.product = scope.product(self.target, product)
        self.ident = secrets.token_hex(8)
        binary = shutil.which("opencode")
        if not binary:
            raise ValueError("Install the OpenCode CLI to run the agents")
        # Resolve the program itself. A shell alias could select another provider unnoticed.
        self.binary = Path(binary).resolve()
        version = subprocess.run([str(self.binary), "--version"], capture_output=True, text=True,
                                 stdin=subprocess.DEVNULL, timeout=60).stdout.strip()
        self.facts = {"session": self.ident, "product": self.product, "revision": _revision(),
                      "workflow_sha256": _workflow(), "executable_sha256": _sha(self.binary),
                      "version": version if re.fullmatch(r"[\w .+-]{1,60}", version) else None}

    def _save(self, ident=None, **row):
        # Hold the journal only while writing, so other commands work during a long agent run.
        for _ in range(120):
            try:
                return self._write(ident, row)
            except ValueError as exc:
                if "busy" not in str(exc):
                    raise
                time.sleep(0.5)
        raise ValueError("The journal stayed busy, so a stage outcome was not saved")

    def _write(self, ident, row):
        with store.database(store.WORK) as db, db:
            if ident is None:
                row = {"project": self.name, "scope_digest": self.digest, **self.facts, "started": store.now(), **row}
                return db.execute(f"INSERT INTO agent_stages({','.join(row)}) VALUES({','.join('?' * len(row))})",
                                  tuple(row.values())).lastrowid
            db.execute(f"UPDATE agent_stages SET {','.join(k + '=?' for k in row)} WHERE id=?", (*row.values(), ident))

    def note(self, stage, outcome):
        self._save(stage=stage, outcome=outcome, ended=store.now())
        print(f"== {stage}: {outcome}", flush=True)

    def _state(self, stage):
        return {n: _sha(self.target / n) if (self.target / n).is_file() else None for n in NOTES.get(stage, ())}

    def ask(self, role, model, message, seconds, number):
        """Run one audit role that has no tools. Return the outcome and the text it wrote."""
        return self.run(role.removeprefix("px-"), message, seconds, number, models.model_id(model))

    def run(self, stage, message, seconds, iteration=1, model=None):
        scope.require(store.ROOT, self.name, self.digest)
        scope.active(self.target)
        logs = self.target / "work/logs"
        if logs.resolve() != logs:
            raise ValueError("Linked log directory")
        logs.mkdir(mode=0o700, parents=True, exist_ok=True)
        log = logs / f"{stage}-{self.ident}-{iteration}.jsonl"
        before = self._state(stage)
        notes, model = stage in NOTES, model or self.model
        ident = self._save(stage=stage, iteration=iteration, outcome="running", model=model,
                           log=str(log.relative_to(self.target)))
        box = None if confine.waived() else confine.Box(self.target, stage)
        args = [str(self.binary), "run", "--standalone", "--format", "json", "--agent", "px-" + stage,
                "--model", model, "--title", f"px-{stage} {self.name} #{iteration}"]
        if notes and (box or os.environ.get("PX_AUTO") == "1"):  # Inside the sandbox, the walls decide and nobody is there to ask.
            args.append("--auto")
        meter, outcome, code = Meter(), "interrupted", None
        try:
            with log.open("x", encoding="utf-8") as sink, box or contextlib.nullcontext():
                proc = subprocess.Popen(box.command([*args, message]) if box else [*args, message], cwd=store.ROOT, stdin=subprocess.DEVNULL,
                                        env=box.env if box else {**os.environ, "PX_TARGET": self.name},
                                        stdout=subprocess.PIPE, text=True, errors="replace", start_new_session=True)

                def read():
                    for line in proc.stdout:
                        sink.write(line)
                        if (text := meter.line(line)) and notes:
                            print(text, flush=True)
                reader = threading.Thread(target=read, daemon=True)
                reader.start()
                try:
                    deadline = time.monotonic() + seconds
                    while proc.poll() is None and time.monotonic() < deadline and meter.problem not in ("paid", "quota"):
                        time.sleep(0.1)
                    timed_out = proc.poll() is None and meter.problem not in ("paid", "quota")
                finally:
                    _stop(proc)
                    reader.join(timeout=10)
                code = proc.returncode
                if box:
                    sink.write(json.dumps({"type": "projectx_access", **box.notes()}) + "\n")
            if code and not meter.problem and not meter.steps and log.stat().st_size <= 262144:
                # Startup errors can arrive as one document instead of an event stream.
                meter.line(log.read_text(encoding="utf-8"))
            changed = self._state(stage) != before
            try:
                scope.require(store.ROOT, self.name, self.digest)
                same_scope = True
            except ValueError:
                same_scope = False
            if not same_scope:
                outcome = "scope_changed"
            elif meter.problem in ("paid", "quota"):
                outcome = meter.problem
            elif timed_out:
                outcome = "timed_out"
            elif code or meter.problem:
                outcome = "failed"
            else:
                outcome = "fresh" if changed or (not notes and meter.texts) else "unchanged"
        finally:
            self._save(ident, outcome=outcome, exit_code=code, changed=self._state(stage) != before,
                       tokens=meter.tokens if meter.steps else None, cost_usd=0 if meter.steps and
                       meter.problem != "paid" else None, ended=store.now(),
                       log_sha256=_sha(log) if log.is_file() else None)
            print(f"== {stage} #{iteration}: {outcome}", flush=True)
        return outcome if notes else (outcome, "".join(meter.texts))

    def rows(self):
        with store.database(store.WORK) as db:
            return [{key: row[key] for key in FIELDS} for row in db.execute(
                "SELECT * FROM agent_stages WHERE session=? ORDER BY id", (self.ident,))]


def _seconds(name, default):
    value = os.environ.get(name, str(default))
    if not re.fullmatch(r"[1-9]\d{0,5}", value):
        raise ValueError(f"{name} must be a number of seconds")
    return int(value)


def _status(target):
    path = target / "EMULATION.md"
    match = documents.STATUS.match(path.read_text(encoding="utf-8")) if path.is_file() else None
    return match[1] if match else "NOT_STARTED"


def _has_research(name):
    return project.records(name)["records"]["RECON.md"]["state"] in ("partial", "complete")


def map_once(session, number, extra):
    return session.run("map", f"Target id: {session.name}. Write targets/{session.name}/SURFACE.json." + extra, _seconds("PX_MAP_SECONDS", 1200), number)


def recon(session, iteration=1, extra=""):
    seconds, folder = _seconds("PX_RECON_SECONDS", 300), f"targets/{session.name}"
    return session.run("recon", f"Target id: {session.name}. Product/project: {session.product}. Follow your "
                       f"instructions and write {folder}/RECON.md. Time box: {seconds} seconds." + extra, seconds, iteration)


def emulate_once(session, number, limit, extra=""):
    seconds, folder = _seconds("PX_ITER_SECONDS", 1800), f"targets/{session.name}"
    return session.run("emulate", f"Target id: {session.name}. Iteration {number} of {limit}. Read "
                       f"{folder}/RECON.md, {folder}/EMULATION.md and the tail of {folder}/ATTEMPTS.md, then "
                       "continue the emulation loop. Update EMULATION.md (first line STATUS), ATTEMPTS.md and "
                       "DEBUG.md before you finish." + extra, seconds, number)


def emulate(session, limit):
    if not 1 <= limit <= 999:
        raise ValueError("Use 1 to 999 iterations")
    for number in range(1, limit + 1):
        status = _status(session.target)
        print(f"== iteration {number}/{limit} [{status}]", flush=True)
        if status in ("RUNNING_VERIFIED", "BLOCKED_NEEDS_HUMAN"):
            if number == 1:
                session.note("emulate", "reused")
            return
        if emulate_once(session, number, limit) in STOPPED:
            return


def pipeline(session, limit):
    if _has_research(session.name):
        session.note("recon", "reused")
    elif recon(session) in STOPPED or not _has_research(session.name):
        session.note("emulate", "skipped")
        return
    emulate(session, limit)


def findings(rows):
    """Judge the latest entry of each stage. Earlier iterations remain visible in the report."""
    issues, notes = [], []
    for stage, row in {row["stage"]: row for row in rows}.items():
        outcome = row["outcome"]
        if outcome == "reused":
            notes.append(f"The {stage} records predate this pipeline session.")
        elif outcome != "fresh":
            issues.append(f"The last {stage} stage ended as {outcome.replace('_', ' ')}.")
    if any(row["outcome"] == "paid" for row in rows):
        issues.append("An agent reported a nonzero or unknown cost and was stopped.")
    if any(row["outcome"] == "fresh" and row["cost_usd"] is None for row in rows):
        issues.append("An agent run finished without reporting its cost.")
    return issues, notes
