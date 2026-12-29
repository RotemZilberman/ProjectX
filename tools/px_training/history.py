"""Project history. Every query is bound to one project and its current scope digest."""
from datetime import datetime, timezone
import json
import re

from . import identity, scope, store


def init(db):
    db.execute("""
        CREATE TABLE IF NOT EXISTS project_corrections(
            id INTEGER PRIMARY KEY, project TEXT NOT NULL, scope_digest TEXT NOT NULL,
            run TEXT NOT NULL REFERENCES runs(id), subject TEXT NOT NULL, text TEXT NOT NULL,
            proposed_by TEXT NOT NULL, proposed_at TEXT NOT NULL,
            disposition TEXT, reviewer TEXT, decided_at TEXT, signature TEXT)
    """)


def runs(db, project, digest, before=None):
    """Completed runs, oldest first, for exactly this project and scope."""
    return [row["id"] for row in db.execute("""
        SELECT id FROM runs WHERE state IN ('draft','needs_review')
        AND json_extract(config,'$.project')=? AND json_extract(config,'$.scope_digest')=?
        AND (? IS NULL OR rowid < (SELECT rowid FROM runs WHERE id=?)) ORDER BY rowid
    """, (project, digest, before, before))]


def _payload(row, disposition, reviewer, when):
    fields = ("id", "project", "scope_digest", "run", "subject", "text", "proposed_by", "proposed_at")
    return {"kind": "correction", **{name: row[name] for name in fields},
            "disposition": disposition, "reviewer": reviewer, "decided_at": when}


def _public(row):
    result = {key: row[key] for key in ("id", "run", "subject", "text", "proposed_by", "disposition", "reviewer")}
    result["authenticated"] = bool(row["disposition"]) and identity.verify(
        row["reviewer"], row["decided_at"],
        _payload(row, row["disposition"], row["reviewer"], row["decided_at"]), row["signature"])
    return result


def corrections(db, project, digest, accepted=True):
    rows = db.execute("""SELECT * FROM project_corrections WHERE project=? AND scope_digest=?
                         AND (NOT ? OR disposition='accept') ORDER BY id""", (project, digest, accepted))
    return [_public(row) for row in rows]


def propose(db, project, run, subject, text, alias):
    digest = scope.require(store.ROOT, project)
    identity.check_alias(alias)
    if run not in runs(db, project, digest):
        raise ValueError("Name a completed run of this project under its current scope")
    if subject not in store.results(db, run)["intake"]["inputs"]:
        raise ValueError("Name one input listed in that run's intake.json")
    if not text.strip() or len(text) > 300 or not text.isprintable():
        raise ValueError("Use a single line of 1–300 characters for the correction")
    with db:
        ident = db.execute("""INSERT INTO project_corrections(project,scope_digest,run,subject,text,
                              proposed_by,proposed_at) VALUES(?,?,?,?,?,?,?)""",
                           (project, digest, run, subject, text, alias, store.now())).lastrowid
    return {"correction": ident, "state": "proposed"}


def decide(db, project, ident, disposition, reviewer, key=None):
    digest = scope.require(store.ROOT, project)
    row = db.execute("SELECT * FROM project_corrections WHERE id=? AND project=? AND scope_digest=?",
                     (ident, project, digest)).fetchone()
    if row is None:
        raise ValueError("Unknown correction for this project and scope")
    if row["disposition"]:
        raise ValueError("Correction already has a final decision")
    when = store.now()
    signature = identity.sign(reviewer, when, _payload(row, disposition, reviewer, when), key)
    with db:
        db.execute("UPDATE project_corrections SET disposition=?,reviewer=?,decided_at=?,signature=? WHERE id=?",
                   (disposition, reviewer, when, signature, ident))
    return _public(db.execute("SELECT * FROM project_corrections WHERE id=?", (ident,)).fetchone())


def _cutoff(value):
    try:
        moment = datetime.fromisoformat(re.sub(r"[zZ]$", "+00:00", value))
    except ValueError as exc:
        raise ValueError("Use an RFC 3339 cutoff") from exc
    if moment.tzinfo is None:
        raise ValueError("The cutoff needs a UTC offset")
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _at(row, cutoff):
    """Show a correction as it stood at the cutoff."""
    if row["decided_at"] and row["decided_at"] > cutoff:
        return {**row, "disposition": None, "reviewer": None, "decided_at": None, "signature": None}
    return row


def search(db, project, query="", limit=20, as_of=None):
    """Return completed runs in which every query word appears. Newest first."""
    cutoff = _cutoff(as_of) if as_of else store.now()
    digest = scope.require(store.ROOT, project)
    words = query.casefold().split()
    known = [_public(_at(dict(row), cutoff)) for row in db.execute(
        "SELECT * FROM project_corrections WHERE project=? AND scope_digest=? AND proposed_at<=? ORDER BY id",
        (project, digest, cutoff))]
    found = []
    for run in reversed(runs(db, project, digest)):
        finished = db.execute("SELECT min(time) FROM journal WHERE run=? AND role='supervisor' "
                              "AND event IN ('draft','needs_review')", (run,)).fetchone()[0]
        if finished > cutoff:
            continue
        data = store.results(db, run)
        row = {"run": run, "finished": finished, "task": data["intake"]["task"],
               "state": data["review"]["state"], "issues": data["review"]["issues"],
               "inputs": sorted(data["intake"]["inputs"]),
               "declared_status": data["documents"]["EMULATION.md"].get("reported_status", "unknown"),
               "attempts": data["documents"]["ATTEMPTS.md"].get("attempt_ids", []),
               "corrections": [c for c in known if c["run"] == run]}
        text = json.dumps(row, ensure_ascii=False).casefold()
        if all(word in text for word in words):
            found.append(row)
        if len(found) == limit:
            break
    return found


def stale_sources(db, before, project, digest, inputs, documents):
    """Find cited files that changed after a note was first reviewed in its present form."""
    pending = {(name, source) for name, row in documents.items() for source in row.get("sources", {})}
    stale = []
    for run in runs(db, project, digest, before):
        old = store.results(db, run)["intake"]["inputs"]
        for name, source in sorted(pending):
            if old.get(name) == inputs[name] and source in old:
                pending.discard((name, source))
                if old[source] != inputs[source]:
                    stale.append({"document": name, "source": source, "since": run})
    return stale
