"""Report attachments, sealed project bundles and local human review records."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from . import identity, importers, scope, store


def init(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS attachments(
            id TEXT PRIMARY KEY, format TEXT NOT NULL, normalized TEXT NOT NULL,
            digest TEXT NOT NULL, recorded_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS bundles(
            run TEXT PRIMARY KEY REFERENCES runs(id), manifest TEXT NOT NULL,
            digest TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS signoffs(
            run TEXT PRIMARY KEY REFERENCES runs(id), bundle TEXT NOT NULL,
            reviewer TEXT NOT NULL, disposition TEXT NOT NULL, decided_at TEXT NOT NULL,
            signature TEXT);
    """)
    if "signature" not in {row[1] for row in db.execute("PRAGMA table_info(signoffs)")}:
        db.execute("ALTER TABLE signoffs ADD COLUMN signature TEXT")


def read_report(path):
    # Standalone normalizer only. No raw report leaves this process or enters model context.
    path = path.absolute()
    allowed = (store.ROOT / "docs/examples/test-evidence/imports", store.WORK / "inbox")
    if path.parent not in allowed or path.parent.resolve() != path.parent:
        raise ValueError("Use a sample report or a file in .px-training/inbox")
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular test report")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode) or os.fstat(fd).st_nlink != 1:
            raise ValueError("Expected a regular report")
        return f.read(importers.MAX_REPORT_BYTES + 1)


def ingest(db, kind, path):
    entry = importers.parse_report(kind, read_report(Path(path)))
    with db:
        db.execute("INSERT OR IGNORE INTO attachments VALUES(?,?,?,?,?)",
                   (entry["sha256"], kind, store.encode(entry), store.digest(entry), store.now()))
    return fetch(db, entry["sha256"])


def fetch(db, ident):
    row = db.execute("SELECT * FROM attachments WHERE id=?", (ident,)).fetchone()
    if not row:
        raise ValueError("Unknown attachment digest")
    entry = json.loads(row["normalized"])
    if (store.digest(entry) != row["digest"] or entry["sha256"] != ident
            or entry["kind"] != row["format"]):
        raise ValueError("Attachment failed integrity check")
    return entry


def compare(db, ids, replay):
    reports, conflicts = [], []
    for ident in ids:
        report = fetch(db, ident)
        build = next(replay[key] for key in ("baseline", "current")
                     if replay[key]["build"] == report["build"])
        outcomes = {item["case_id"]: item["outcome"] for item in
                    [build["historical"], *build["suite"]["cases"]]}
        for item in report.get("cases", []):
            if item["outcome"] != outcomes.get(item["case_id"]):
                conflicts.append({"sha256": ident, "case": item["case_id"]})
        reports.append(report)
    return {"reports": reports, "conflicts": conflicts, "passed": not conflicts,
            "coverage_policy": "Independent historical summaries only. No trend inferred."}


def _recorded_scope(db, run):
    config = json.loads(store.get_run(db, run)["config"])
    if "project" not in config:
        return "training-sort"
    return {"project": config["project"], "sha256": config["scope_digest"]}


def _scope(db, run):
    recorded = _recorded_scope(db, run)
    if isinstance(recorded, dict):
        scope.require(store.ROOT, recorded["project"], recorded["sha256"])
    return recorded


def seal(db, path, run, files):
    manifest = {"schema_version": 1, "run": run, "scope": _scope(db, run),
                "files": {k: hashlib.sha256(text.encode("utf-8")).hexdigest() for k, text in files.items()}}
    sha = store.digest(manifest)
    with db:
        db.execute("INSERT OR IGNORE INTO bundles VALUES(?,?,?)", (run, store.encode(manifest), sha))
        old = db.execute("SELECT digest FROM bundles WHERE run=?", (run,)).fetchone()[0]
        if old != sha:
            raise ValueError("Regenerated bundle differs from the sealed report")
        for name, content in files.items():
            store.publish(path / name, content)
        store.publish(path / "manifest.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n")


def verify_files(db, run, work):
    """Check saved files and links without requiring the scope to be current."""
    row = db.execute("SELECT * FROM bundles WHERE run=?", (run,)).fetchone()
    if not row:
        raise ValueError("No completed bundle for this run")
    path = store.run_path(work, run)
    manifest = json.loads(row["manifest"])
    if (store.digest(manifest) != row["digest"] or manifest["run"] != run
            or manifest["scope"] != _recorded_scope(db, run)):
        raise ValueError("Invalid stored manifest")
    for name, sha in manifest["files"].items():
        if not re.fullmatch(r"(?:[a-z_]+\.json|REPORT\.md)", name):
            raise ValueError("Invalid artifact name")
        file = path / name
        if (file.is_symlink() or not file.is_file() or file.stat().st_size > 2**20
                or hashlib.sha256(file.read_bytes()).hexdigest() != sha):
            raise ValueError("Artifact failed verification: " + name)
    source = path / "manifest.json"
    if (source.is_symlink() or not source.is_file() or source.stat().st_size > 65536
            or json.loads(source.read_bytes()) != manifest):
        raise ValueError("Manifest file mismatch")
    if isinstance(manifest["scope"], dict):
        lab = json.loads((path / "lab.json").read_bytes())
        if lab["mode"] != "off":
            from . import debugger
            if _recorded_scope(db, lab["run"]) != "training-sort":
                raise ValueError("Unexpected linked exercise")
            if verify_files(db, lab["run"], work)["digest"] != lab["bundle"]:
                raise ValueError("Linked exercise digest mismatch")
            trace = debugger.verify(db, lab["teaching_cpu"]["session"], work)
            if trace["sha256"] != lab["teaching_cpu"]["sha256"]:
                raise ValueError("Linked debugger trace mismatch")
    decision = db.execute("SELECT * FROM signoffs WHERE run=?", (run,)).fetchone()
    if decision and decision["bundle"] != row["digest"]:
        raise ValueError("Decision bound to a different report")
    review = None
    if decision:
        review = {key: decision[key] for key in ("run", "bundle", "reviewer", "disposition", "decided_at")}
        review["authenticated"] = identity.verify(decision["reviewer"], decision["decided_at"],
                                                  _decision(**review), decision["signature"])
    return {"run": run, "digest": row["digest"], "verified_files": len(manifest["files"]), "review": review}


def verify(db, work, run):
    """Check saved files and require that the project's authorization still matches."""
    _scope(db, run)
    return verify_files(db, run, work)


def _decision(run, bundle, reviewer, disposition, decided_at):
    return {"kind": "report", "run": run, "bundle": bundle, "reviewer": reviewer,
            "disposition": disposition, "decided_at": decided_at}


def decide(db, work, run, expected, disposition, reviewer, key=None):
    if disposition not in ("accept", "reject") or not re.fullmatch(r"[a-zA-Z0-9_-]{1,40}", reviewer):
        raise ValueError("Invalid reviewer alias or decision")
    result = verify(db, work, run)
    if result["digest"] != expected:
        raise ValueError("Review must name the exact verified report digest")
    if result["review"]:
        raise ValueError("Report already has a final decision")
    if disposition == "accept" and store.get_run(db, run)["state"] != "draft":
        raise ValueError("An unresolved gate prevents acceptance")
    when = store.now()
    signature = identity.sign(reviewer, when, _decision(run, expected, reviewer, disposition, when), key)
    with db:
        db.execute("INSERT INTO signoffs(run,bundle,reviewer,disposition,decided_at,signature) VALUES(?,?,?,?,?,?)",
                   (run, expected, reviewer, disposition, when, signature))
    return verify(db, work, run)
