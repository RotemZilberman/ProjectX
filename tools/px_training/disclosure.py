"""Keep a disclosure case log, compute its dates and list what is missing.

This module contacts nobody and decides nothing. Every event names the person who made it. It is not legal advice.
"""
from datetime import date, timedelta
import json
import re

from . import audit, identity, proof, scope, screen, store

# event: (states it may follow, state it leads to). None keeps the state.
EVENTS = {
    "open": ((None,), "validated"),
    "report_approved": (("validated",), "approved"),
    "contact_attempt": (("validated", "approved", "reported", "no_contact"), None),
    "report_sent": (("approved",), "reported"),
    "acknowledged": (("reported", "no_contact"), "acknowledged"),
    "vendor_confirmed": (("reported", "acknowledged", "disputed", "no_contact"), "remediating"),
    "vendor_disputed": (("reported", "acknowledged", "remediating"), "disputed"),
    "no_contact": (("reported",), "no_contact"),
    "coordinator_engaged": (("reported", "acknowledged", "remediating", "disputed", "no_contact"), None),
    "deadline_changed": (("reported", "acknowledged", "remediating", "disputed", "no_contact"), None),
    "exploitation_reported": (("validated", "approved", "reported", "acknowledged", "remediating", "disputed", "no_contact",
                              "publication_approved"), None),
    "cve_requested": (("reported", "acknowledged", "remediating", "disputed", "no_contact", "publication_approved", "published"), None),
    "cve_assigned": (("reported", "acknowledged", "remediating", "disputed", "no_contact", "publication_approved", "published"), None),
    "fix_verified": (("remediating", "publication_approved", "published"), None),
    "publication_approved": (("acknowledged", "remediating", "disputed", "no_contact"), "publication_approved"),
    "published": (("publication_approved",), "published"),
    "legal_hold": ("any", None),
    "hold_cleared": ("any", None),
    "note": ("any", None),
    "closed": (("published", "disputed", "validated"), "closed"),
    "reopened": (("closed",), "remediating"),
}
STEPS = tuple(name for name in EVENTS if name != "open")
DEFAULT_DAYS, EXPLOITED_DAYS = 90, 7
LEGAL_ROW = re.compile(r"^\|\s*([A-Z]\d+)\s*\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|\s*$", re.M)


def init(db):
    db.execute("""
        CREATE TABLE IF NOT EXISTS disclosure_events(
            id INTEGER PRIMARY KEY, project TEXT NOT NULL, case_id TEXT NOT NULL, event TEXT NOT NULL, detail TEXT NOT NULL,
            person TEXT NOT NULL, happened TEXT NOT NULL, recorded_at TEXT NOT NULL, signature TEXT)
    """)


def _payload(row):
    return {"kind": "disclosure", **{k: row[k] for k in ("project", "case_id", "event", "detail", "person", "happened", "recorded_at")}}


def _events(db, project, case):
    rows = [dict(r) for r in db.execute("SELECT * FROM disclosure_events WHERE project=? AND case_id=? ORDER BY id", (project, case))]
    for row in rows:
        row["authenticated"] = identity.verify(row["person"], row["recorded_at"], _payload(row), row["signature"])
        row["data"] = json.loads(row["detail"])
    return rows


def business_days(start, count):
    """Add working days, Monday to Friday. Public holidays are not known here."""
    while count:
        start += timedelta(days=1)
        count -= start.weekday() < 5
    return start


def legal_gaps(target):
    """List unanswered questions in LEGAL.md. An answer needs text, a person and a date."""
    path = target / "LEGAL.md"
    if path.is_symlink() or not path.is_file():
        return ["LEGAL.md is missing. Create it from templates/LEGAL.md"]
    rows = LEGAL_ROW.findall(path.read_text(encoding="utf-8"))
    wanted = LEGAL_ROW.findall((store.ROOT / "templates/LEGAL.md").read_text(encoding="utf-8"))
    known, gaps = {r[0]: r for r in rows}, []
    for ident, question, *_ in wanted:
        answer, person, when = (x.strip() for x in known.get(ident, ("", "", "", "", ""))[2:])
        if len(answer) < 3 or re.search(r"<[^>]*>", answer + person) or not person or not re.fullmatch(r"\d{4}-\d\d-\d\d", when):
            gaps.append(f"{ident} {question.strip()}")
    return gaps


def _fold(rows):
    """Derive the case from its events."""
    first = rows[0]["data"]
    case = {"state": "validated", "hold": False, "exploited": None, "reported": None, "deadline": None, "attempts": [], **first,
            "cve": None, "fix_verified": False}
    for row in rows[1:]:
        event, day, data = row["event"], date.fromisoformat(row["happened"]), row["data"]
        case["state"] = EVENTS[event][1] or case["state"]
        if event == "report_sent":
            case["reported"], case["deadline"] = day, day + timedelta(days=first["days"])
            case["attempts"].append(day)
        elif event == "contact_attempt":
            case["attempts"].append(day)
        elif event == "deadline_changed":
            case["deadline"] = date.fromisoformat(data["value"])
        elif event == "exploitation_reported":
            case["exploited"] = case["exploited"] or day
        elif event in ("legal_hold", "hold_cleared"):
            case["hold"] = event == "legal_hold"
        elif event == "cve_assigned":
            case["cve"] = data["value"]
        elif event == "fix_verified":
            case["fix_verified"] = True
    if case["exploited"]:
        early = case["exploited"] + timedelta(days=EXPLOITED_DAYS)
        case["deadline"] = min(case["deadline"], early) if case["deadline"] else early
    return case


def show(db, project, case, today=None):
    rows = _events(db, project, case)
    if not rows:
        raise ValueError("Unknown case")
    data, today = _fold(rows), today or date.today()
    due = []
    if data["hold"]:
        due.append("Legal hold. Stop testing and publication, keep every record and reply only through a lawyer.")
    if data["exploited"] and data["state"] not in ("published", "closed"):
        due.append(f"Exploitation was reported on {data['exploited']}. A person must choose the emergency path the same day.")
    if data["state"] in ("reported", "no_contact"):
        tries = data["attempts"]
        following = business_days(tries[-1], 5)
        action = "Send a second request through another channel" if len(tries) == 1 else "Consider a coordinator, such as a national CERT or CERT/CC"
        due.append(f"{action} by {following}." + (" Overdue." if following < today else ""))
    if data["deadline"] and data["state"] not in ("published", "closed"):
        left = (data["deadline"] - today).days
        due.append(f"Planned publication {data['deadline']}, " + (f"{left} days left." if left >= 0 else f"{-left} days ago. A person must decide."))
    if data["state"] == "published" and not data["cve"]:
        due.append("No CVE identifier is recorded.")
    if data["state"] == "published" and not data["fix_verified"]:
        due.append("No lab retest of the fix is recorded.")
    keys = ("vendor", "product", "leads", "state", "hold", "cve", "policy", "days")
    return {"case": case, **{k: data[k] for k in keys}, "reported": str(data["reported"] or "") or None,
            "deadline": str(data["deadline"] or "") or None, "due": due,
            "events": [{"event": r["event"], "on": r["happened"], "by": r["person"], "signed": r["authenticated"],
                        **{k: v for k, v in r["data"].items() if r["event"] != "open"}} for r in rows]}


def cases(db, project):
    names = [r[0] for r in db.execute("SELECT DISTINCT case_id FROM disclosure_events WHERE project=? ORDER BY case_id", (project,))]
    return [{k: v for k, v in show(db, project, name).items() if k != "events"} for name in names]


def _save(db, project, case, event, detail, person, happened, key):
    row = {"project": project, "case_id": case, "event": event, "detail": store.encode(detail), "person": identity.check_alias(person),
           "happened": happened, "recorded_at": store.now()}
    row["signature"] = identity.sign(person, row["recorded_at"], _payload(row), key)
    with db:
        db.execute(f"INSERT INTO disclosure_events({','.join(row)}) VALUES({','.join('?' * len(row))})", tuple(row.values()))


def _plain(text, name, limit=500):
    if not text or not text.strip() or len(text) > limit or not text.isprintable() or screen.text(name, text):
        raise ValueError(f"Give a single-line {name} of 1–{limit} characters without secrets")
    return text


def open_case(db, project, vendor, product, leads, policy, person, days=DEFAULT_DAYS, key=None):
    scope.require(store.ROOT, project)
    known = {x["ident"]: x for x in audit.leads(db, project)}
    if not leads or any(x not in known or known[x]["state"] not in ("finding", "verified", "regressed", "fixed") for x in leads):
        raise ValueError("Open a case only for leads that a person has accepted")
    if not 1 <= days <= 365:
        raise ValueError("Use a period of 1 to 365 days")
    number = db.execute("SELECT count(DISTINCT case_id) FROM disclosure_events WHERE project=?", (project,)).fetchone()[0] + 1
    case = f"D-{number}"
    _save(db, project, case, "open", {"vendor": _plain(vendor, "vendor", 120), "product": _plain(product, "product", 200),
          "leads": sorted(set(leads)), "policy": _plain(policy, "policy"), "days": days}, person, str(date.today()), key)
    return show(db, project, case)


def readiness(db, project, case):
    """List what still blocks a report. A person approves it after this list is empty."""
    target, view = scope.workspace(store.ROOT, project), show(db, project, case)
    known = {x["ident"]: x for x in audit.leads(db, project)}
    missing = ["Legal question open: " + x for x in legal_gaps(target)]
    for ident in view["leads"]:
        item = known[ident]
        if item["cvss"] is None:
            missing.append(f"{ident} has no severity estimate.")
        missing += [f"{ident} proof: {x}." for x in proof.check(project, ident, db)]
        for e in item["body"]["evidence"]:
            path = target / e["path"]
            if not path.is_file() or audit.hashlib.sha256(path.read_bytes()).hexdigest() != e["sha256"]:
                missing.append(f"{ident} cites {e['path']}, which changed or is gone.")
    return missing


def record(db, project, case, event, person, text, happened=None, value=None, key=None):
    scope.require(store.ROOT, project)
    view = show(db, project, case)
    allowed = EVENTS[event][0]
    if allowed != "any" and view["state"] not in allowed:
        raise ValueError(f"{event.replace('_', ' ')} does not follow {view['state'].replace('_', ' ')}")
    if view["hold"] and event not in ("hold_cleared", "note", "legal_hold"):
        raise ValueError("This case is under legal hold. Record hold_cleared after a lawyer clears it")
    if event == "hold_cleared" and not view["hold"]:
        raise ValueError("This case is not under legal hold")
    happened = happened or str(date.today())
    try:
        moment = date.fromisoformat(happened)
    except ValueError as exc:
        raise ValueError("Write the date as YYYY-MM-DD") from exc
    if moment > date.today() or happened < view["events"][-1]["on"]:
        raise ValueError("The date is in the future or before the previous event")
    if event == "deadline_changed":
        if value is None or date.fromisoformat(value) <= moment:
            raise ValueError("Give the new publication date with --value YYYY-MM-DD")
    elif event == "cve_assigned":
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", value or ""):
            raise ValueError("Give the identifier with --value CVE-YYYY-NNNN")
    elif value is not None:
        raise ValueError("This event takes no value")
    if event == "report_approved" and (missing := readiness(db, project, case)):
        raise ValueError("The report is not ready. " + " ".join(missing[:8]))
    if event == "fix_verified" and any(x["state"] != "fixed" for x in audit.leads(db, project) if x["ident"] in view["leads"]):
        raise ValueError("Record a lab check of the patched build for every lead first")
    detail = {"text": _plain(text, "description")} | ({"value": value} if value else {})
    _save(db, project, case, event, detail, person, happened, key)
    return show(db, project, case)


def draft(db, project, case):
    """Prepare report text from the records. Unknown facts stay marked, and nothing is sent."""
    view, lines = show(db, project, case), []
    known = {x["ident"]: x for x in audit.leads(db, project)}
    lines += [f"# Security report for {view['product']}", "", "> Draft. A person must complete, check and send it.", "",
              f"Planned publication: {view['days']} days after the first report, or sooner by agreement.", "",
              "Please confirm receipt. This report contains no exploit code. No payment is requested.", ""]
    for ident in view["leads"]:
        item, body = known[ident], known[ident]["body"]
        runs = [r["body"] for r in item["attached"] if r["kind"] == "verification" and r["producer"] == "px-lab" and r["body"]["outcome"] == "confirmed"]
        lines += [f"## {body['title']}", "", f"Weakness: {item['cwe']}. Exposure: {item['exposure']}. "
                  + (f"Severity estimate: {item['cvss']['score']} ({item['cvss']['nomenclature']}) `{item['cvss']['vector']}`." if item["cvss"] else "Severity: not scored."),
                  "", "**Root cause.** " + body["invariant"], "", "**Path**", ""]
        lines += [f"{n}. {step}" for n, step in enumerate(body["path"], 1)] + ["", "**Locations**", ""]
        lines += [f"- `{e['path']}:{e['line']}` (SHA-256 `{e['sha256']}`)" for e in body["evidence"]]
        lines += ["", "**Shown in our lab**", ""]
        lines += [f"- {r['level']}, {r['artefact'].replace('-', ' ')}, build `{r['build']}`. Negative control {r['negative_control'].replace('_', ' ')}. "
                  f"Log SHA-256 `{r['log_sha256']}`." for r in runs] or ["- Nothing yet. Do not send this section."]
        lines += ["", "**Not shown.** <State the effects that are possible but were not demonstrated.>", "",
                  "**Reproduction.** <Numbered steps from a clean state, expected result, actual result, success rate.>", "",
                  "**Suggested fix.** <The check to add and where. Say whether it was tested.>", ""]
    lines += ["## About this report", "", "- Versions tested: <list>. Versions only inferred: <list>.", "- Tools and any AI assistance used: <list>.",
              "- Contact and credit preference: <name>.", ""]
    return "\n".join(lines)
