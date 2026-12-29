"""Audit records. Agents and people add evidence, and this module alone derives what state a lead is in."""
import hashlib
import json
import re

from . import cvss, identity, schema, scope, screen, store

ROLES = {
    "px-inventory": ("inventory",), "px-surface": ("surface",), "px-func-summary": ("summary",),
    "px-decomp-triage": ("triage", "candidate"), "px-sink-triage": ("triage", "candidate"),
    "px-config-audit": ("triage", "candidate"), "px-sbom-cve": ("component",), "px-log-parse": ("log_event",),
    "px-lead-check": ("check",), "px-skeptic": ("challenge",), "px-verify-dyn": ("plan",), "px-debug": ("experiment", "plan"),
    "px-patch-check": ("patch_review",), "px-audit-lead": ("task",), "px-report": ("section",),
}
ATTACHED = {"check", "challenge", "plan", "experiment", "patch_review", "verification", "reach"}  # These describe one existing candidate.
PREFIX = {"candidate": "L", "check": "K", "challenge": "X", "verification": "V", "plan": "P", "experiment": "E", "reach": "F"}
DECISIONS = ("accept", "reject", "hardening", "merge", "split", "score", "waive_lab")
BACK = ("no_known_path", "not_started", "not_shipped")  # Reviewed last, and sampled so that a wrong answer is noticed.
LEVELS = ("R0", "R1", "R2", "R3", "R4", "R5")
STATES = ("candidate", "needs_evidence", "dropped", "lead", "disputed", "ready", "finding", "verified", "fixed",
          "regressed", "hardening", "rejected")
CODE_LIMIT = 100_000
HOSTED = re.compile(r"^-\s+\*\*Hosted models may read target files:\*\*\s*(.*)$", re.I | re.M)


def init(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS audit_records(
            id INTEGER PRIMARY KEY, project TEXT NOT NULL, scope_digest TEXT NOT NULL, ident TEXT NOT NULL,
            kind TEXT NOT NULL, parent TEXT, body TEXT NOT NULL, sha256 TEXT NOT NULL, producer TEXT NOT NULL,
            model TEXT, task TEXT, created TEXT NOT NULL, UNIQUE(project, ident));
        CREATE TABLE IF NOT EXISTS audit_tasks(
            id INTEGER PRIMARY KEY, project TEXT NOT NULL, key TEXT NOT NULL, role TEXT NOT NULL, model TEXT NOT NULL,
            subject TEXT, pack_sha256 TEXT NOT NULL, outcome TEXT NOT NULL, detail TEXT, unknowns TEXT, created TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS audit_decisions(
            id INTEGER PRIMARY KEY, project TEXT NOT NULL, scope_digest TEXT NOT NULL, ident TEXT NOT NULL,
            decision TEXT NOT NULL, detail TEXT, reason TEXT NOT NULL, evidence_sha256 TEXT NOT NULL,
            reviewer TEXT NOT NULL, decided_at TEXT NOT NULL, signature TEXT);
    """)


def hosted_allowed(target):
    """Vendor terms may forbid sending code to a model provider, so a person must allow it for each target."""
    fields = HOSTED.findall((target / "SCOPE.md").read_text(encoding="utf-8"))
    if len(fields) != 1:
        return False
    chosen = [word.casefold() for word in re.findall(r"\[[xX]\]\s*(\w+)", fields[0])]
    return chosen == ["yes"]


# Packs -------------------------------------------------------------------------------------------------------------

def pack(target, specs, limit=CODE_LIMIT):
    """Collect numbered text from 'path' or 'path:first-last'. Likely secrets are masked before a model sees them."""
    files = {}
    for spec in specs:
        match = re.fullmatch(r"(.+?)(?::(\d+)-(\d+))?", spec)
        name = match[1]
        path = target / name
        if path.resolve() != path or not path.is_relative_to(target) or not path.is_file():
            raise ValueError(f"No such file in the target: {name}")
        if path.stat().st_size > 64 * 1024 * 1024:
            raise ValueError(f"{name} is too large. Name a smaller export")
        raw = path.read_bytes()
        if b"\0" in raw[:65536]:
            raise ValueError(f"{name} is binary. Export it with Ghidra or IDA first")
        text = raw.decode("utf-8", errors="replace").splitlines()
        first, last = (int(match[2]), min(int(match[3]), len(text))) if match[2] else (1, len(text))
        if not 1 <= first <= last:
            raise ValueError(f"{name} has no lines in that range")
        entry = files.setdefault(name, {"sha256": hashlib.sha256(raw).hexdigest(), "lines": {}, "total": len(text)})
        for number in range(first, last + 1):
            line = text[number - 1]
            for rule, pattern in screen.RULES.items():
                line = pattern.sub(f"[masked {rule}]", line)
            entry["lines"][number] = line
    size = sum(len(line.encode()) + 8 for entry in files.values() for line in entry["lines"].values())
    if size > limit:
        raise ValueError(f"The selected code needs {size} bytes, above the {limit} byte limit. Choose fewer lines")
    if not files:
        raise ValueError("Name at least one file")
    return files


def render(files):
    parts = []
    for name, entry in files.items():
        shown = sorted(entry["lines"])
        parts.append(f"FILE {name} ({len(shown)} of {entry['total']} lines shown)")
        previous = None
        for number in shown:
            if previous is not None and number != previous + 1:
                parts.append("     … lines omitted …")
            parts.append(f"{number:>6}| {entry['lines'][number]}")
            previous = number
    return "\n".join(parts)


def _flat(text):
    return " ".join(text.split())


def bind(evidence, files):
    """Tie each citation to a file hash. A quote that is not on the cited line is moved or refused."""
    for item in evidence:
        entry = files.get(item["path"])
        if entry is None:
            raise ValueError(f"The answer cites {item['path'][:80]}, which it was not given")
        quote = _flat(item["quote"])
        if len(quote) < 4:
            raise ValueError("A quote is too short to check")
        if quote not in _flat(entry["lines"].get(item["line"], "")):
            places = [n for n, line in entry["lines"].items() if quote in _flat(line)]
            if len(places) != 1:
                raise ValueError(f"The quoted text is not at {item['path'][:80]}:{item['line']}")
            item["line"] = places[0]
        item["sha256"] = entry["sha256"]
    return evidence


def answer(text, role):
    """Read the one JSON object that a role returns."""
    text = re.sub(r"\A\s*```(?:json)?\s*|\s*```\s*\Z", "", text)
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise ValueError("The agent did not return a single JSON object") from exc
    if not isinstance(data, dict) or set(data) != {"records", "unknowns"} or not isinstance(data["records"], list) \
            or not isinstance(data["unknowns"], list) or len(data["records"]) > 50 \
            or any(not isinstance(x, str) or len(x) > 500 for x in data["unknowns"][:50]):
        raise ValueError("The answer needs a records list and an unknowns list")
    for row in data["records"]:
        if not isinstance(row, dict) or set(row) != {"kind", "data"} or row["kind"] not in ROLES[role]:
            raise ValueError(f"{role} may only return " + " or ".join(ROLES[role]))
        schema.check(row["data"], row["kind"])
        if screen.text("answer", json.dumps(row["data"])):
            raise ValueError("The answer contains a likely secret and was not saved")
    if ROLES[role][0] in ATTACHED and len(data["records"]) != 1:
        raise ValueError(f"{role} must return exactly one record")
    return data


# Records -----------------------------------------------------------------------------------------------------------

def add(db, project, digest, kind, body, producer, model=None, task=None, parent=None):
    prefix = PREFIX.get(kind, "N")
    number = db.execute("SELECT count(*) FROM audit_records WHERE project=? AND ident LIKE ?",
                        (project, prefix + "-%")).fetchone()[0] + 1
    ident = f"{prefix}-{number}"
    text = store.encode(body)
    db.execute("""INSERT INTO audit_records(project,scope_digest,ident,kind,parent,body,sha256,producer,model,task,created)
                  VALUES(?,?,?,?,?,?,?,?,?,?,?)""", (project, digest, ident, kind, parent, text,
               hashlib.sha256(text.encode()).hexdigest(), producer, model, task, store.now()))
    return ident


def records(db, project):
    rows = []
    for row in db.execute("SELECT * FROM audit_records WHERE project=? ORDER BY id", (project,)):
        if hashlib.sha256(row["body"].encode()).hexdigest() != row["sha256"]:
            raise ValueError(f"Record {row['ident']} failed its integrity check")
        rows.append({**{k: row[k] for k in ("ident", "kind", "parent", "producer", "model", "task", "created", "sha256",
                                            "scope_digest")}, "body": json.loads(row["body"])})
    return rows


def _decision_payload(row):
    return {"kind": "audit", **{k: row[k] for k in ("project", "scope_digest", "ident", "decision", "detail", "reason",
                                                     "evidence_sha256", "reviewer", "decided_at")}}


def all_decisions(db, project):
    rows = []
    for row in db.execute("SELECT * FROM audit_decisions WHERE project=? ORDER BY id", (project,)):
        row = dict(row)
        row["authenticated"] = identity.verify(row["reviewer"], row["decided_at"], _decision_payload(row), row["signature"])
        rows.append(row)
    return rows


def family(model):
    """Two versions from one maker tend to share mistakes, so they do not count as different."""
    return re.match(r"(?:.*/)?([a-z]+)", model or "")[1] if model else None


def _lab(attached):
    return [r["body"] for r in attached if r["kind"] == "verification" and r["producer"] == "px-lab"]


def _proven(attached):
    """The highest level that our own runner confirmed on the shipped files. Results that a person typed in do not count."""
    return max((r["level"] for r in _lab(attached) if r["outcome"] == "confirmed" and r["environment"] == "shipped"),
               default="R0", key=LEVELS.index)


def _lab_status(attached):
    outcomes = {r["outcome"] for r in _lab(attached) if r["environment"] != "patched"}
    reach = [r["body"]["outcome"] for r in attached if r["kind"] == "reach"]
    if "confirmed" in outcomes:
        level = LEVELS.index(_proven(attached))  # Only an effect shown end to end counts as proven.
        return "conflicting" if "not_reproduced" in outcomes else "proven" if level == 5 else "partial" if level >= 3 else "reached"
    if "not_reproduced" in outcomes:
        return "not_reproduced"
    return "reached" if "exercised" in reach else "blocked" if "lab_blocked" in reach[-1:] else "none"


def _measured(attached):
    """Exposure and default setting as measured, or None. The finder's own claim is not a measurement."""
    exposure = [r["exposure"] for r in _lab(attached) if r["outcome"] == "confirmed" and r["environment"] == "shipped"]
    static = [r["body"]["outcome"] for r in attached if r["kind"] == "reach" and r["body"]["step"] in ("F0", "F1", "F2")]
    return exposure[-1] if exposure else None, {"live": "yes", "opt_in": "no"}.get(static[-1]) if static else None


def _state(attached, disposition):
    if disposition in ("reject", "hardening"):
        return {"reject": "rejected"}.get(disposition, disposition)
    checks = [r for r in attached if r["kind"] == "check"]
    challenges = [r for r in attached if r["kind"] == "challenge"]
    if disposition == "accept":
        state = "finding"
        for row in _lab(attached):
            # Only the violation itself, seen by our own runner on the shipped files, verifies a finding.
            if row["environment"] == "patched":
                if row["outcome"] == "not_reproduced" and state == "verified":
                    state = "fixed"
                elif row["outcome"] == "confirmed" and state == "fixed":
                    state = "regressed"
            elif (row["outcome"], row["level"], row["environment"], state) == ("confirmed", "R5", "shipped", "finding"):
                state = "verified"
        return state
    if not checks:
        return "candidate"
    verdict = checks[-1]["body"]["verdict"]
    if verdict != "supported" or not checks[-1]["body"]["path_complete"]:
        return "dropped" if verdict == "unsupported" else "needs_evidence"
    if not challenges:
        return "lead"
    verdicts = {r["body"]["verdict"] for r in challenges}
    return "disputed" if "refuted" in verdicts else "ready" if "not_refuted" in verdicts else "needs_evidence"


def _priority(item):
    level, (measured, default) = LEVELS.index(item["level"]), _measured(item["attached"])
    exposure = measured or item["exposure"]
    if item["state"] == "hardening":
        return "P3"
    if item["state"] not in ("finding", "verified", "fixed", "regressed"):
        return None
    if measured == "preauth-remote" and level >= 3 and default == "yes":
        return "P0"
    if default == "no":
        return "P2"
    if (exposure == "preauth-remote" and level >= 2) or (exposure == "postauth-remote" and level >= 3):
        return "P1"
    return "P2"


def _fingerprint(body):
    """One flaw site: file content, line and weakness. The same site reached by two routes is one site."""
    first = body["evidence"][0]
    return store.digest([first["sha256"], first["line"], body["cwe"]])


def leads(db, project):
    """Derive every lead from its records. Nothing is deleted, and a dropped lead keeps its reason."""
    rows, decisions, items = records(db, project), all_decisions(db, project), {}
    for row in rows:
        if row["kind"] == "candidate":
            items[row["ident"]] = {"ident": row["ident"], "record": row, "attached": [], "decisions": []}
    for row in rows:
        if row["parent"] in items:
            items[row["parent"]]["attached"].append(row)
    for row in decisions:
        if row["ident"] in items:
            items[row["ident"]]["decisions"].append(row)
    result = []
    for item in items.values():
        body, attached, made = item["record"]["body"], item["attached"], item["decisions"]
        verdicts = [d["decision"] for d in made if d["decision"] in ("accept", "reject", "hardening")]
        links = [d for d in made if d["decision"] in ("merge", "split")]
        scores = [d for d in made if d["decision"] == "score"]
        reach = [r["body"] for r in attached if r["kind"] == "reach"]
        row = {"ident": item["ident"], "title": body["title"], "cwe": body["cwe"], "exposure": body["exposure"],
               "default_config": body.get("default_config", "unknown"), "state": _state(attached, verdicts[-1] if verdicts else None),
               "level": _proven(attached), "lab": _lab_status(attached), "reach": reach[-1]["outcome"] if reach else None,
               "waived": any(d["decision"] == "waive_lab" for d in made), "root_function": body["root_function"],
               "fingerprint": _fingerprint(body), "body": body, "producer": item["record"]["producer"],
               "model": item["record"]["model"], "attached": attached, "decisions": made,
               "merged_into": links[-1]["detail"] if links and links[-1]["decision"] == "merge" else None,
               "cvss": cvss.score(scores[-1]["detail"]) if scores else None}
        row["priority"] = _priority(row)
        # Skeptics wrongly dismiss real flaws, so a fixed tenth of what they stop goes to a person.
        row["review_sample"] = (row["state"] in ("dropped", "disputed") or row["reach"] in BACK) and int(row["fingerprint"][:8], 16) % 10 == 0
        result.append(row)
    return result


def groups(items):
    """Propose shared root causes. A proposal changes nothing until a person records a merge, and a split undoes it."""
    found = {}
    for item in items:
        if item["merged_into"] is None and item["state"] not in ("rejected", "dropped"):
            key = item["body"]["evidence"][0]["path"], item["root_function"].casefold(), item["cwe"]
            found.setdefault(key, []).append(item)
    return [{"root_function": rows[0]["root_function"], "file": key[0], "cwe": key[2], "members": [r["ident"] for r in rows],
             "same_site": len({r["fingerprint"] for r in rows}) < len(rows)}
            for key, rows in sorted(found.items()) if len(rows) > 1]


def evidence_hash(item):
    """What a reviewer decided on. New records after the decision change this value."""
    return store.digest([item["ident"], item["body"], [r["sha256"] for r in item["attached"]]])


def _line(reason):
    if not reason.strip() or len(reason) > 500 or not reason.isprintable() or screen.text("reason", reason):
        raise ValueError("Give a single-line reason of 1–500 characters without secrets")


def _save_decision(db, project, digest, ident, decision, detail, reason, evidence, reviewer, key):
    row = {"project": project, "scope_digest": digest, "ident": ident, "decision": decision, "detail": detail,
           "reason": reason, "evidence_sha256": evidence, "reviewer": reviewer, "decided_at": store.now()}
    row["signature"] = identity.sign(reviewer, row["decided_at"], _decision_payload(row), key)
    with db:
        db.execute(f"INSERT INTO audit_decisions({','.join(row)}) VALUES({','.join('?' * len(row))})", tuple(row.values()))


JUSTIFICATIONS = ("component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
                  "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist")


def state_vex(db, project, name, product, status, reviewer, reason, justification=None, evidence=(), key=None):
    """Record a person's statement about one known vulnerability in one product."""
    digest, target = scope.require(store.ROOT, project), scope.workspace(store.ROOT, project)
    if not re.fullmatch(r"(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3}|PX-\d{4}-\d+)", name):
        raise ValueError("Name a CVE, GHSA or PX identifier")
    if not re.fullmatch(r"pkg:[a-z0-9.+-]+/[^\s]{1,300}", product):
        raise ValueError("Name the product as a package URL, such as pkg:generic/router-fw@1.2.3")
    if status not in ("not_affected", "affected", "fixed", "under_investigation"):
        raise ValueError("Unknown VEX status")
    if (justification in JUSTIFICATIONS) != (status == "not_affected") or (justification and status != "not_affected"):
        raise ValueError("A not_affected statement needs one justification: " + ", ".join(JUSTIFICATIONS))
    if status in ("not_affected", "fixed") and not evidence:
        raise ValueError("Link at least one evidence file. A failed reproduction alone is under_investigation")
    if status == "not_affected" and any(x.startswith("work/lab/") for x in evidence):
        raise ValueError("A lab run without an effect does not show safety. Cite code or build evidence")
    _line(reason)
    files = {}
    for item in evidence:
        path = target / item
        if path.resolve() != path or not path.is_relative_to(target) or not path.is_file():
            raise ValueError(f"No such evidence file in the target: {item}")
        files[item] = hashlib.sha256(path.read_bytes()).hexdigest()
    detail = store.encode({"product": product, "status": status, "justification": justification, "evidence": files})
    _save_decision(db, project, digest, name, "vex", detail, reason, store.digest(files), reviewer, key)
    return {"vulnerability": name, "product": product, "status": status}


def vex_statements(db, project):
    """The latest statement for each vulnerability and product."""
    current = {}
    for row in all_decisions(db, project):
        if row["decision"] == "vex":
            detail = json.loads(row["detail"])
            current[row["ident"], detail["product"]] = {"name": row["ident"], **detail, "reason": row["reason"],
                                                         "reviewer": row["reviewer"], "at": row["decided_at"]}
    return list(current.values())


def decide(db, project, ident, decision, reviewer, reason, detail=None, key=None):
    digest = scope.require(store.ROOT, project)
    items = {item["ident"]: item for item in leads(db, project)}
    if ident not in items:
        raise ValueError("Name one lead of this project, such as L-1")
    item = items[ident]
    if decision not in DECISIONS:
        raise ValueError("Unknown decision")
    _line(reason)
    if decision == "accept" and item["lab"] not in ("proven", "partial", "conflicting"):
        # A lab proof outweighs the reviewers' opinions. Without one, both reviews and a signed exception are needed.
        if item["state"] not in ("ready", "disputed"):
            raise ValueError(f"{ident} is {item['state'].replace('_', ' ')}. It needs a lab proof, or a supported check and a skeptic review")
        if not item["waived"]:
            raise ValueError(f"{ident} has no lab proof. Run lab prove, or record waive_lab with the reason why the lab cannot show it")
    if decision == "score":
        cvss.parse(detail)
    elif decision == "merge":
        if detail not in items or detail == ident or items[detail]["merged_into"] or any(
                x["merged_into"] == ident for x in items.values()):
            raise ValueError("Merge into another lead that is not merged itself")
    elif detail is not None:
        raise ValueError("Only a merge or a score takes a value")
    _save_decision(db, project, digest, ident, decision, detail, reason, evidence_hash(item), reviewer, key)
    return next(public(x) for x in leads(db, project) if x["ident"] == ident)


def public(item):
    keys = ("ident", "title", "cwe", "state", "exposure", "level", "lab", "reach", "waived", "priority", "cvss", "merged_into", "review_sample")
    return {**{k: item[k] for k in keys}, "evidence_sha256": evidence_hash(item)}


def add_verification(db, project, ident, data):
    """Import a result that a person measured. It informs reviewers but never verifies a lead. Only lab prove does."""
    digest = scope.require(store.ROOT, project)
    target = scope.workspace(store.ROOT, project)
    schema.check(data, "verification")
    if ident not in {item["ident"] for item in leads(db, project)}:
        raise ValueError("Name one lead of this project, such as L-1")
    log = target / data["log"]
    if log.resolve() != log or not log.is_relative_to(target / "work") or not log.is_file() or log.stat().st_size > 64 * 1024 * 1024:
        raise ValueError("The log must be a file under work/ in this target")
    raw = log.read_bytes()
    if data["boot"].encode() not in raw:
        raise ValueError("The log does not mention that boot or container ID, so it may belong to an earlier run")
    if data["outcome"] == "confirmed" and data["negative_control"] != "clean":
        raise ValueError("A confirmed result needs a clean negative control")
    if data.get("patched_build") in ("clean", "also_triggered") and data["outcome"] != "confirmed":
        raise ValueError("Test a patched build only with a check that the original build still triggers")
    with db:
        return add(db, project, digest, "verification", {**data, "log_sha256": hashlib.sha256(raw).hexdigest()},
                   "operator", parent=ident)
