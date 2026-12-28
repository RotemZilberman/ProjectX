"""Local history for the bundled synthetic sorting exercise."""

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3


_SCOPE = "training-sort"
_EXAMPLE = "docs/examples/test-evidence/context.json"
_ROOT = Path(__file__).resolve().parents[2]
_METHODS = "tools/px_training/methods.json"
_PINNED_SOURCES = {
    _EXAMPLE: "5af69e5a9337c46ed38879d78f8dccedec57712ac83410eaa3a600a93c8c911c",
    _METHODS: "4a0ddc9750685d905361aee316454d1b8027a0d205e5494166fd35da5ed1923f",
}
_METHOD_DOC = "docs/TEST-METHODS-AND-AGENT-MEMORY.md"
_LESSON_CATALOGUE = (
    ("LESSON-COMPARE-1", "comparison",
     "Match the case, suite, harness and environment before comparing the toy runs.",
     "#42-give-the-model-reusable-instructions"),
    ("LESSON-COVERAGE-1", "coverage",
     "Report the toy branch-outcome count with its denominator and mark the baseline coverage delta unknown.",
     "#7-a-complete-worked-example"),
    ("LESSON-CONTRACT-1", "contract",
     "Check both ascending order and preservation of duplicate labels when reviewing the toy sorter.",
     "#2-which-methods-the-agent-should-understand"),
    ("LESSON-REPLAY-1", "replay",
     "Use the recorded comparison for the observed case and seek an independent replay and review before attributing the change.",
     "#7-a-complete-worked-example"),
    ("LESSON-HISTORY-1", "history",
     "Check the evidence cutoff and follow a correction back to the record it supersedes.",
     "#62-rules-for-stale-or-conflicting-evidence"),
)
_LESSON_ROWS = """
    SELECT s.*, d.decision, d.decided_at
    FROM mem_lesson_suggestions AS s
    LEFT JOIN mem_lesson_decisions AS d ON d.suggestion_id = s.id
"""
_HEADER = {
    "schema_version", "purpose", "scope", "subject", "current_build",
    "baseline_build", "task", "allowed_response", "known_gaps", "as_of",
}
_RECORD_FIELDS = {
    "contract": {"revision", "text"},
    "historical_test": {"reference", "input", "expected"},
    "test_result": {"build", "environment", "suite", "harness", "case", "actual", "outcome", "recorded_at"},
    "review": {"build", "claim", "evidence", "recorded_at"},
    "coverage": {"build", "run", "unit", "covered", "total", "instrumentation"},
    "correction": {"supersedes", "recorded_at"},
}
_RECORD_ORDER = {kind: index for index, kind in enumerate(_RECORD_FIELDS)}


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _hash(data):
    return hashlib.sha256(data).hexdigest()


def _source(path):
    source = _ROOT / path
    if not source.is_file() or source.is_symlink():
        raise ValueError(f"expected a regular bundled file at {path}")
    data = source.read_bytes()
    if _hash(data) != _PINNED_SOURCES[path]:
        raise ValueError(f"bundled source digest changed for {path}")
    return data


def _time(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)", value
    ):
        raise ValueError("expected an RFC 3339 timestamp with an explicit UTC offset")
    try:
        utc = datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    except (OverflowError, ValueError) as error:
        raise ValueError("invalid timestamp") from error
    return utc.isoformat(timespec="microseconds")


def _display_time(value):
    return value.removesuffix("+00:00").removesuffix(".000000") + "Z"


@contextmanager
def _transaction(db):
    db.execute("SAVEPOINT mem_write")
    try:
        yield
    except BaseException:
        db.execute("ROLLBACK TO mem_write")
        raise
    finally:
        db.execute("RELEASE mem_write")


def init(db: sqlite3.Connection):
    """Create the memory tables and record the bundled method revisions."""
    source = _source(_METHODS)
    with _transaction(db):
        db.execute("""
            CREATE TABLE IF NOT EXISTS mem_records (
                id TEXT PRIMARY KEY, kind TEXT NOT NULL, available_at TEXT NOT NULL,
                sha256 TEXT NOT NULL, payload TEXT NOT NULL, source TEXT NOT NULL,
                provenance_sha256 TEXT NOT NULL
            )
        """)
        db.execute("CREATE INDEX IF NOT EXISTS mem_cutoff ON mem_records(available_at)")
        db.execute("CREATE INDEX IF NOT EXISTS mem_digest ON mem_records(sha256)")
        db.execute("""
            CREATE TABLE IF NOT EXISTS mem_links (
                source_id TEXT NOT NULL REFERENCES mem_records(id),
                relation TEXT NOT NULL,
                destination_id TEXT NOT NULL REFERENCES mem_records(id),
                PRIMARY KEY (source_id, relation, destination_id)
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS mem_snapshots (
                as_of TEXT PRIMARY KEY, header TEXT NOT NULL, sha256 TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS mem_lesson_suggestions (
                id INTEGER PRIMARY KEY, run_id TEXT NOT NULL, lesson_id TEXT NOT NULL,
                topic TEXT NOT NULL, lesson_sha256 TEXT NOT NULL, proposed_at TEXT NOT NULL,
                UNIQUE(run_id, lesson_id)
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS mem_lesson_decisions (
                suggestion_id INTEGER PRIMARY KEY REFERENCES mem_lesson_suggestions(id),
                decision TEXT NOT NULL CHECK(decision IN ('accept', 'reject')),
                decided_at TEXT NOT NULL
            )
        """)
        if not _has_fts(db):
            try:
                db.execute("CREATE VIRTUAL TABLE mem_fts USING fts5(id UNINDEXED, payload)")
            except sqlite3.OperationalError as error:
                if "no such module: fts5" not in str(error).lower():
                    raise
            else:
                db.execute("INSERT INTO mem_fts SELECT id, payload FROM mem_records")

        for index, method in enumerate(json.loads(source)):
            method = {**method, "kind": "method"}
            available_at = _time(method["recorded_at"])
            links = _links(method)
            for destination in links.values():
                row = db.execute("SELECT available_at FROM mem_records WHERE id = ?", (destination,)).fetchone()
                if row is None or row["available_at"] > available_at:
                    raise ValueError("method revision links to an unavailable revision")
            origin = {"path": _METHODS, "pointer": f"/{index}", "sha256": _hash(source)}
            if _insert(db, method, available_at, origin):
                _insert_links(db, method, links)


def _has_fts(db):
    return db.execute("SELECT 1 FROM sqlite_schema WHERE name = 'mem_fts'").fetchone() is not None


def _insert(db, record, available_at, origin):
    payload = _json(record)
    digest = _hash(payload.encode())
    existing = db.execute("SELECT * FROM mem_records WHERE id = ?", (record["id"],)).fetchone()
    if existing is not None:
        _check_digest(existing)
        if existing["sha256"] != digest:
            raise ValueError(f"record {record['id']} changed, use a new correction ID")
        return False

    source = _json(origin)
    provenance = _provenance_digest(record["id"], record["kind"], available_at, digest, source)
    db.execute(
        "INSERT INTO mem_records VALUES (?, ?, ?, ?, ?, ?, ?)",
        (record["id"], record["kind"], available_at, digest, payload, source, provenance),
    )
    if _has_fts(db):
        db.execute("INSERT INTO mem_fts VALUES (?, ?)", (record["id"], payload))
    return True


def _links(record):
    links = {name: record[name] for name in ("reference", "case", "run", "supersedes") if name in record}
    links.update({f"evidence/{index}": record_id for index, record_id in enumerate(record.get("evidence", []))})
    return links


def _insert_links(db, record, links):
    db.executemany(
        "INSERT INTO mem_links VALUES (?, ?, ?)",
        [(record["id"], relation, destination) for relation, destination in links.items()],
    )


def _valid_id(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Z][A-Z0-9-]{0,63}", value) is not None


def _validate_record(record):
    if not isinstance(record, dict) or not _valid_id(record.get("id")):
        raise ValueError("invalid synthetic record ID")
    kind = record.get("kind")
    if not isinstance(kind, str) or kind not in _RECORD_FIELDS:
        raise ValueError("unsupported synthetic record kind")
    required = _RECORD_FIELDS[kind] | {"id", "kind"}
    allowed = required | {"recorded_at", "available_at"}
    if kind == "correction":
        allowed |= {"build", "claim", "evidence", "text"}
        if not (record.get("claim") or record.get("text")):
            raise ValueError("a correction requires a claim or text")
    if not required <= record.keys() <= allowed:
        raise ValueError(f"invalid fields for {kind}")
    for name, value in record.items():
        if name in {"covered", "total"}:
            if type(value) is not int or value < 0:
                raise ValueError("invalid coverage count")
        elif name in {"input", "expected", "actual", "evidence"}:
            if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
                raise ValueError(f"invalid {name} list")
        elif not isinstance(value, str) or not value:
            raise ValueError(f"invalid {name}")
    if any(not _valid_id(item) for item in _links(record).values()):
        raise ValueError("invalid evidence link")
    if kind == "coverage" and record["covered"] > record["total"]:
        raise ValueError("covered exceeds total")


def _check_context(context, example):
    if not isinstance(context, dict) or context.keys() != _HEADER | {"records"}:
        raise ValueError("invalid synthetic context fields")
    for field in _HEADER - {"as_of", "known_gaps"}:
        if type(context[field]) is not type(example[field]) or context[field] != example[field]:
            raise ValueError(f"unexpected {field} for {_SCOPE}")
    if not isinstance(context["known_gaps"], list) or any(not isinstance(gap, str) for gap in context["known_gaps"]):
        raise ValueError("invalid known_gaps list")
    if not isinstance(context["records"], list):
        raise ValueError("invalid synthetic records list")


def ingest(db: sqlite3.Connection, context: dict) -> int:
    """Append evidence atomically and return the number of new records."""
    example_bytes = _source(_EXAMPLE)
    _source(_METHODS)
    example = json.loads(example_bytes)
    _check_context(context, example)
    cutoff = _time(context["as_of"])
    source_hash = _hash(_json(context).encode())
    example_hash = _hash(example_bytes)
    bundled = {record["id"]: (index, record) for index, record in enumerate(example["records"])}
    first_run = min(_time(record["recorded_at"]) for record in example["records"] if record["kind"] == "test_result")
    pending = {}
    for index, record in enumerate(context["records"]):
        _validate_record(record)
        record_id = record["id"]
        if record_id in pending and pending[record_id][1] != record:
            raise ValueError(f"conflicting input for {record_id}")
        pending.setdefault(record_id, (index, record))

    with _transaction(db):
        existing = {
            row["id"]: row["available_at"]
            for row in db.execute("SELECT id, available_at FROM mem_records WHERE kind != 'method'")
        }
        adding = set()

        def append(record_id):
            if record_id in adding:
                raise ValueError("cyclic evidence links")
            if record_id not in pending:
                if record_id not in existing:
                    raise ValueError(f"missing linked record {record_id}")
                return existing[record_id], 0

            adding.add(record_id)
            index, record = pending[record_id]
            links = _links(record)
            recorded_at = _time(record["recorded_at"]) if "recorded_at" in record else None
            published_at = _time(record["available_at"]) if "available_at" in record else None
            if recorded_at and published_at and published_at < recorded_at:
                raise ValueError(f"availability precedes observation for {record_id}")
            times = [value for value in (recorded_at, published_at) if value is not None]
            count = 0
            for destination in links.values():
                linked_time, added = append(destination)
                times.append(linked_time)
                count += added

            if record_id in bundled and bundled[record_id][1] == record:
                original_index = bundled[record_id][0]
                origin = {"path": _EXAMPLE, "pointer": f"/records/{original_index}", "sha256": example_hash}
                if record["kind"] in {"contract", "historical_test"}:
                    times.append(first_run)
            else:
                origin = {"path": "submitted synthetic context", "pointer": f"/records/{index}", "sha256": source_hash}
                if recorded_at is None and published_at is None:
                    times.append(cutoff)

            available_at = existing.get(record_id, max(times, default=cutoff))
            if available_at > cutoff:
                raise ValueError(f"record {record_id} is later than the context cutoff")
            added = _insert(db, record, available_at, origin)
            if added:
                _insert_links(db, record, links)
            existing[record_id] = available_at
            del pending[record_id]
            adding.remove(record_id)
            return available_at, count + added

        count = sum(append(record_id)[1] for record_id in tuple(pending))
        header = _json({name: context[name] for name in _HEADER if name != "as_of"})
        prior = db.execute("SELECT * FROM mem_snapshots WHERE as_of = ?", (cutoff,)).fetchone()
        if prior is not None:
            _check_header(prior)
            if prior["header"] != header:
                raise ValueError("conflicting context headers at the same cutoff")
        header_digest = _hash(_json([cutoff, header]).encode())
        db.execute("INSERT OR IGNORE INTO mem_snapshots VALUES (?, ?, ?)", (cutoff, header, header_digest))
    return count


def _provenance_digest(record_id, kind, available_at, digest, source):
    return _hash(_json([record_id, kind, available_at, digest, source]).encode())


def _check_digest(row):
    digest = _hash(row["payload"].encode())
    provenance = _provenance_digest(row["id"], row["kind"], row["available_at"], digest, row["source"])
    if digest != row["sha256"] or provenance != row["provenance_sha256"]:
        raise ValueError(f"memory integrity check failed for {row['id']}")


def _check_header(row):
    if _hash(_json([row["as_of"], row["header"]]).encode()) != row["sha256"]:
        raise ValueError("memory context header integrity check failed")


def _record(row):
    _check_digest(row)
    return {
        **json.loads(row["payload"]),
        "available_at": _display_time(row["available_at"]),
        "sha256": row["sha256"],
        "source": json.loads(row["source"]),
    }


def lookup(db: sqlite3.Connection, record_id: str, as_of: str) -> dict | None:
    """Return the immutable record or method revision available at the cutoff."""
    cutoff = _time(as_of)
    row = db.execute("SELECT * FROM mem_records WHERE id = ? AND available_at <= ?", (record_id, cutoff)).fetchone()
    return _record(row) if row is not None else None


def search(db: sqlite3.Connection, query: str, as_of: str, limit: int = 8) -> list[dict]:
    """Resolve exact IDs and digests first, then search reviewed record text."""
    cutoff = _time(as_of)
    if not isinstance(query, str) or len(query) > 512 or type(limit) is not int or not 0 <= limit <= 100:
        raise ValueError("invalid search query or limit")
    query = query.strip()
    if not query or not limit:
        return []
    exact = db.execute(
        "SELECT * FROM mem_records WHERE available_at <= ? AND (id = ? OR sha256 = ?) ORDER BY id LIMIT ?",
        (cutoff, query.upper(), query.lower(), limit),
    ).fetchall()
    if exact:
        return [_record(row) for row in exact]
    words = re.findall(r"[^\W_]+", query.casefold())
    if not words:
        return []
    if _has_fts(db):
        # Ordering uses only eligible records, so later imports cannot alter historic rankings.
        matches = db.execute("""
            SELECT r.* FROM mem_fts JOIN mem_records AS r ON r.id = mem_fts.id
            WHERE mem_fts MATCH ? AND r.available_at <= ?
            ORDER BY r.available_at DESC, r.id LIMIT ?
        """, (" AND ".join(f'"{word}"' for word in words), cutoff, limit))
        return [_record(row) for row in matches]

    rows = db.execute("SELECT * FROM mem_records WHERE available_at <= ? ORDER BY available_at DESC, id", (cutoff,))
    matches = []
    for row in rows:
        payload = set(re.findall(r"[^\W_]+", row["payload"].casefold()))
        if all(word in payload for word in words):
            matches.append(_record(row))
            if len(matches) == limit:
                break
    return matches


def pack(db: sqlite3.Connection, as_of: str, max_bytes: int = 16000) -> dict:
    """Package all eligible evidence and fit optional method notes into the budget."""
    cutoff = _time(as_of)
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    snapshot = db.execute("SELECT * FROM mem_snapshots WHERE as_of <= ? ORDER BY as_of DESC LIMIT 1", (cutoff,)).fetchone()
    if snapshot is None:
        # Task metadata comes from the fixed fixture. Gap claims belong to their dated snapshot.
        example = json.loads(_source(_EXAMPLE))
        header = {key: example[key] for key in _HEADER - {"as_of", "known_gaps"}}
        header["known_gaps"] = []
    else:
        _check_header(snapshot)
        header = json.loads(snapshot["header"])

    rows = db.execute("SELECT * FROM mem_records WHERE available_at <= ? ORDER BY available_at, id", (cutoff,))
    records = []
    methods = {}
    for row in rows:
        record = _record(row)
        if row["kind"] == "method":
            methods[record["method"]] = record
        else:
            records.append(record)
    records.sort(key=lambda record: _RECORD_ORDER[record["kind"]])
    result = {
        **header,
        "as_of": _display_time(cutoff),
        "records": records,
        "manifest": [{"id": record["id"], "sha256": record["sha256"]} for record in records],
        "methods": [],
        "omitted": {"records": 0, "methods": len(methods)},
        "incomplete": bool(methods),
    }
    if len(_json(result).encode()) > max_bytes:
        raise ValueError("mandatory evidence exceeds the context byte budget")
    for method in sorted(methods.values(), key=lambda method: method["id"]):
        result["methods"].append(method)
        result["omitted"]["methods"] -= 1
        result["incomplete"] = bool(result["omitted"]["methods"])
        if len(_json(result).encode()) > max_bytes:
            result["methods"].pop()
            result["omitted"]["methods"] += 1
            result["incomplete"] = True
    return result


def catalogue() -> list[dict]:
    """Return the versioned lesson wording available for human review."""
    return [
        {"lesson_id": lesson_id, "topic": topic, "text": text, "source_links": [_METHOD_DOC + anchor]}
        for lesson_id, topic, text, anchor in _LESSON_CATALOGUE
    ]


def _catalogue_entry(lesson_id, topic):
    for entry in catalogue():
        if entry["lesson_id"] == lesson_id and entry["topic"] == topic:
            return entry
    raise ValueError("unknown lesson ID for the selected topic")


def _lesson(row):
    entry = _catalogue_entry(row["lesson_id"], row["topic"])
    if _hash(_json(entry).encode()) != row["lesson_sha256"]:
        raise ValueError("lesson catalogue entry failed integrity check")
    status = {None: "pending", "accept": "accepted", "reject": "rejected"}[row["decision"]]
    return {
        **entry,
        "suggestion_id": row["id"],
        "run_id": row["run_id"],
        "status": status,
        "proposed_at": _display_time(row["proposed_at"]),
        "decided_at": _display_time(row["decided_at"]) if row["decided_at"] else None,
    }


def _utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def propose(db: sqlite3.Connection, run_id: str, topic: str, lesson_id: str) -> dict:
    """Record a catalogue suggestion for review in the trusted synthetic CLI."""
    if not isinstance(run_id, str) or not re.fullmatch(r"[0-9a-f]{16}", run_id):
        raise ValueError("invalid training run ID")
    entry = _catalogue_entry(lesson_id, topic)
    digest = _hash(_json(entry).encode())
    with _transaction(db):
        db.execute("""
            INSERT INTO mem_lesson_suggestions(run_id, topic, lesson_id, lesson_sha256, proposed_at)
            VALUES (?, ?, ?, ?, ?) ON CONFLICT(run_id, lesson_id) DO NOTHING
        """, (run_id, topic, lesson_id, digest, _utc_now()))
        row = db.execute(_LESSON_ROWS + "WHERE s.run_id = ? AND s.lesson_id = ?", (run_id, lesson_id)).fetchone()
        return _lesson(row)


def decide_lesson(db: sqlite3.Connection, suggestion_id: int, decision: str) -> dict:
    """Record a decision from the human review command once."""
    if type(suggestion_id) is not int or not 0 < suggestion_id <= 2**63 - 1:
        raise ValueError("invalid lesson suggestion ID")
    if decision not in ("accept", "reject"):
        raise ValueError("lesson decision must be accept or reject")
    query = _LESSON_ROWS + "WHERE s.id = ?"
    with _transaction(db):
        row = db.execute(query, (suggestion_id,)).fetchone()
        if row is None:
            raise ValueError("unknown lesson suggestion ID")
        _lesson(row)
        if row["decision"] is None:
            db.execute("INSERT INTO mem_lesson_decisions VALUES (?, ?, ?)", (suggestion_id, decision, _utc_now()))
            row = db.execute(query, (suggestion_id,)).fetchone()
        elif row["decision"] != decision:
            raise ValueError("lesson suggestion already has a decision")
        return _lesson(row)


def lessons(db: sqlite3.Connection) -> list[dict]:
    """Return each accepted catalogue lesson once, with its review provenance."""
    rows = db.execute(_LESSON_ROWS + "WHERE d.decision = 'accept' ORDER BY d.decided_at, s.id")
    accepted = {}
    for row in rows:
        lesson = _lesson(row)
        accepted.setdefault(lesson["lesson_id"], lesson)
    return list(accepted.values())


def evaluate_retrieval(db: sqlite3.Connection, as_of: str) -> dict:
    """Measure fixed retrieval questions and temporal checks for the sorting fixture."""
    cutoff = _display_time(_time(as_of))
    questions = (
        ("case-lookup", "CASE-7", "CASE-7", "2026-12-26T09:00:00Z"),
        ("contract-search", "preserve every occurrence", "SPEC-1", "2026-12-26T09:00:00Z"),
        ("prior-review-search", "cause was not established", "NOTE-1", "2026-12-26T09:10:00Z"),
        ("coverage-search", "toy-counter-v1", "COV-2", "2026-12-27T09:00:00Z"),
        ("method-search", "check parameter combinations", "METHOD-COMBINATORIAL@1", "2026-12-27T09:45:00Z"),
    )
    cases = []
    hits = 0
    eligible = 0
    for name, query, expected_id, recorded_at in questions:
        expected = _time(cutoff) >= _time(recorded_at)
        matches = search(db, query, cutoff, limit=3)
        contains_expected = any(match["id"] == expected_id for match in matches)
        eligible += expected
        hits += expected and contains_expected
        cases.append({"id": name, "passed": contains_expected if expected else not matches})

    historical_cutoff = _display_time(min(_time(cutoff), _time("2026-12-26T10:00:00Z")))
    before_coverage = _display_time(min(_time(cutoff), _time("2026-12-27T08:59:59.999999Z")))
    history = pack(db, historical_cutoff)
    history_ids = {record["id"] for record in history["records"]}
    old_methods = {method["id"] for method in history["methods"]}
    expect_old_revision = _time(historical_cutoff) >= _time("2026-12-25T00:00:00Z")
    temporal = (
        ("historical-run-lookup", lookup(db, "RUN-2", historical_cutoff) is None),
        ("coverage-inherits-run-cutoff", lookup(db, "COV-2", before_coverage) is None),
        ("historical-coverage-search", not search(db, "toy-counter-v1", historical_cutoff)),
        ("historical-pack-evidence", not ({"RUN-2", "COV-2"} & history_ids)),
        ("historical-method-revision", ("METHOD-COMPARE@1" in old_methods) == expect_old_revision
         and "METHOD-COMPARE@2" not in old_methods),
    )
    passed_questions = sum(case["passed"] for case in cases)
    temporal_failures = sum(not passed for _, passed in temporal)
    cases.extend({"id": name, "passed": passed} for name, passed in temporal)
    return {
        "passed": passed_questions == len(questions) and temporal_failures == 0,
        "as_of": cutoff,
        "metrics": {
            "questions": len(questions),
            "passed": passed_questions,
            "recall_at_3": hits / eligible if eligible else None,
            "temporal_checks": len(temporal),
            "temporal_failures": temporal_failures,
        },
        "cases": cases,
    }
