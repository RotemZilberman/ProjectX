"""Single-writer SQLite journal and atomic local publication for ProjectX."""
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile

from . import memory, evidence, history

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / ".px-training"


def now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def encode(value):
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":"))


def digest(value):
    return hashlib.sha256(encode(value).encode()).hexdigest()


def code_hash():
    base = Path(__file__).parent
    return digest({str(p.relative_to(base)): hashlib.sha256(p.read_bytes()).hexdigest()
                   for p in sorted(base.rglob("*")) if p.suffix in (".py", ".json", ".md")})


def folder(path):
    if path.is_symlink():
        raise ValueError("Training workspace cannot be a symlink")
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.stat()
    if not path.is_dir() or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("Training workspace must be a private directory owned by you")


def run_path(work, run_id):
    if not re.fullmatch(r"[0-9a-f]{16}", run_id):
        raise ValueError("Bad run ID")
    path = work / run_id
    folder(path)
    return path


def publish(path, text):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, encoding="utf-8", delete=False) as tmp:
        tmp.write(text)
        tmp.flush()
        os.fsync(tmp.fileno())
    os.replace(tmp.name, path)


@contextmanager
def database(work):
    folder(work)
    folder(work / "inbox")
    for name in ("state.db", "state.db-shm", "state.db-wal", "state.db-journal", "writer.lock"):
        file = work / name
        if file.is_symlink() or (file.exists() and (not file.is_file() or file.stat().st_nlink != 1)):
            raise ValueError("Unsafe journal path")
    with (work / "writer.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError("Training workspace is busy") from exc
        db = sqlite3.connect(work / "state.db")
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS runs(
                    id TEXT PRIMARY KEY, started TEXT, state TEXT, config TEXT,
                    fingerprint TEXT, error TEXT);
                CREATE TABLE IF NOT EXISTS steps(
                    run TEXT REFERENCES runs(id), role TEXT, state TEXT,
                    attempts INTEGER DEFAULT 0, result TEXT, sha256 TEXT,
                    PRIMARY KEY(run,role));
                CREATE TABLE IF NOT EXISTS journal(
                    id INTEGER PRIMARY KEY, run TEXT REFERENCES runs(id), time TEXT,
                    role TEXT, event TEXT, detail TEXT);
                CREATE TABLE IF NOT EXISTS usage(
                    id INTEGER PRIMARY KEY, run TEXT REFERENCES runs(id), role TEXT,
                    model TEXT, reserved INTEGER, actual INTEGER, state TEXT);
                CREATE TABLE IF NOT EXISTS debug_sessions(
                    id TEXT PRIMARY KEY, recorded_at TEXT NOT NULL, digest TEXT NOT NULL);
            """)
            evidence.init(db)
            history.init(db)
            from . import audit, disclosure, lab, stages
            stages.init(db)
            audit.init(db)
            disclosure.init(db)
            lab.init(db)
            memory.init(db)
            db.commit()
            yield db
        finally:
            db.close()


def event(db, run, role, status, detail=""):
    db.execute("INSERT INTO journal(run,time,role,event,detail) VALUES(?,?,?,?,?)",
               (run, now(), role, status, detail))


def get_run(db, run):
    row = db.execute("SELECT * FROM runs WHERE id=?", (run,)).fetchone()
    if row is None:
        raise ValueError("Unknown ProjectX run")
    return row


def results(db, run):
    data = {}
    for row in db.execute("SELECT * FROM steps WHERE run=? AND state='done'", (run,)):
        value = json.loads(row["result"])
        if digest(value) != row["sha256"]:
            raise ValueError("Checkpoint failed integrity check for " + row["role"])
        data[row["role"]] = value
    return data
