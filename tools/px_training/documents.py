"""Structural review of workspace notes. Findings use fixed wording, template headings and cited paths."""
import hashlib
import re

from . import reports, screen, store

NOTES = ("RECON", "EMULATION", "ATTEMPTS", "DEBUG")
STATUS = re.compile(r"STATUS: (NOT_STARTED|IN_PROGRESS|RUNNING_UNVERIFIED|RUNNING_VERIFIED|BLOCKED_NEEDS_HUMAN)(?=:|\s|$)")
ENTRY_FIELDS = ("Hypothesis", "Evidence", "Change", "Result")
MAX_SOURCES = 512
MAX_HASHED = 256 * 1024 * 1024
_LINK = re.compile(r"https?://[^\s)>|]+")


def template(name, project):
    text = (store.ROOT / "templates" / (name + ".md")).read_text(encoding="utf-8")
    return text.replace("<target id>", project)


def _plain(text):
    return re.sub(r"<!--.*?-->", "", text, flags=re.S)


def _squash(line):
    return re.sub(r"\s+", " ", line).strip()


def _key(heading):
    heading = re.sub(r"^\d+\.\s*", "", heading).partition("(")[0].partition(":")[0]
    return _squash(heading).casefold()


def _sections(text):
    """Level-two sections, ignoring headings inside code fences."""
    found, lines, fenced = [], [], False
    for line in _plain(text).splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
        if not fenced and line.startswith("## "):
            lines = []
            found.append((line[3:].strip(), lines))
        else:
            lines.append(line)
    return found


def _cells(line):
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def _is_table(line):
    return line.lstrip().startswith("|")


def _slot(line):
    """A template line that asks the author for a value."""
    if _is_table(line):
        return "" in _cells(line)
    return bool(re.search(r"<[^>]+>", line)) or line.rstrip().endswith(":") or (
        line.startswith("- ") and " | " in line)


def _unfilled(expected, actual):
    body = [_squash(line) for line in actual if line.strip()]
    original = [_squash(line) for line in expected if line.strip()]
    if not body or body == original:
        return True
    slots = {_squash(line) for line in expected if line.strip() and _slot(line)}
    added = [line for line in body if _is_table(line) and line not in original and any(_cells(line))]
    for index, line in enumerate(actual):
        if not line.strip():
            continue
        if _is_table(line):
            blank_row = not any(_cells(line))
            if (blank_row and not added) or (not blank_row and _squash(line) in slots):
                return True
            continue
        if _squash(line) in slots or (line.startswith("- ") and line.rstrip().endswith(":")):
            follow = next((x for x in actual[index + 1:] if x.strip()), "")
            # A label may introduce an indented list, a fenced block or a table.
            if not line.rstrip().endswith(":") or not re.match(r"\s+\S|```|\|", follow):
                return True
    fences = [i for i, line in enumerate(actual) if line.lstrip().startswith("```")]
    return any(not "".join(actual[a + 1:b]).strip() for a, b in zip(fences[::2], fences[1::2]))


def _gaps(note, text, project):
    actual = [(_key(title), lines) for title, lines in _sections(text)]
    gaps = []
    for title, expected in _sections(template(note, project)):
        matches = [lines for key, lines in actual if key.startswith(_key(title))]
        if not matches or all(_unfilled(expected, lines) for lines in matches):
            gaps.append(re.sub(r"^\d+\.\s*", "", title).partition("(")[0].partition(":")[0].strip())
    return gaps


def _entries(text):
    return ["\n".join(lines) for title, lines in _sections(text) if title.startswith("#")]


def _attempts(text):
    entries = _entries(text)
    gaps = []
    if not entries:
        gaps.append("Attempt entries")
    else:
        latest = entries[-1]
        gaps = [name for name in ENTRY_FIELDS
                if not re.search(rf"^\s*-\s*\**{name}\b[^:\n]*:\**[ \t]*\S", latest, re.M)
                and not re.search(rf"^\s*-\s*\**{name}\b[^:\n]*:\**[ \t]*\n[ \t]+\S", latest, re.M)]
    return len(entries), gaps


def _citations(text, project):
    pattern = re.compile(r"(?<![\w/.-])(?:targets/" + re.escape(project)
                         + r"/)?((?:orig|work|src|run)/[\w./+@-]*\w)(?::(\d+))?")
    # Shorthand such as run*.log, {a,b} or an ellipsis names no single file.
    return [(match[1], int(match[2]) if match[2] else None) for match in pattern.finditer(text)
            if "..." not in match[1] and not re.match(r"[./-]*[*{<\[$…]", text[match.end():])]


def _source(target, relative, lines):
    path = target / relative
    if ".." in path.parts or path.resolve() != path or not path.is_file():
        return {"state": "missing"}
    size = path.stat().st_size
    if size > MAX_HASHED:
        return {"state": "missing" if lines else "unhashed", "bytes": size}
    digest, count, last = hashlib.sha256(), 0, b"\n"
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
            count += chunk.count(b"\n")
            last = chunk[-1:]
    count += last != b"\n"
    state = "missing" if any(not 1 <= n <= count for n in lines) else "found"
    return {"state": state, "sha256": digest.hexdigest()}


def _own_text(note, text, project):
    """Text the author added, so that paths in template prose are not citations."""
    given = {_squash(line) for line in template(note, project).splitlines()}
    return "\n".join(line for line in _plain(text).splitlines() if _squash(line) not in given)


def _sources(target, text):
    wanted = {}
    for relative, line in _citations(text, target.name):
        if not (target / relative).is_dir():
            wanted.setdefault(relative, set()).update([line] if line else [])
    if len(wanted) > MAX_SOURCES:
        raise ValueError("Too many cited files in one project record")
    return {name: _source(target, name, lines) for name, lines in sorted(wanted.items())}


def _bullets(lines):
    groups = []
    for line in lines:
        if line.startswith("- "):
            groups.append([line])
        elif groups:
            groups[-1].append(line)
    return ["\n".join(group) for group in groups]


def _status_findings(text, project, row):
    values = {match[1] for line in _plain(text).splitlines() if (match := STATUS.match(line))}
    found = {name for name, source in row["sources"].items() if source["state"] != "missing"}
    findings = []
    if len(values) > 1:
        findings.append("EMULATION.md declares more than one status.")
    status = row["reported_status"]
    if status == "RUNNING_VERIFIED":
        bullets = [b for title, lines in _sections(text) if _key(title).startswith("verification")
                   for b in _bullets(lines)]
        uncited = sum(not any(name in found for name, _ in _citations(b, project)) for b in bullets)
        if not bullets or uncited:
            findings.append("RUNNING_VERIFIED needs a cited local record for every item under Verification.")
    elif status in ("RUNNING_UNVERIFIED", "BLOCKED_NEEDS_HUMAN") and not found:
        findings.append(f"{status} is declared without a cited local record.")
    return findings


def _uncited_facts(text):
    """Count filled Identity rows whose Source cell is blank."""
    rows = [_cells(line) for title, lines in _sections(text) if _key(title) == "identity"
            for line in lines if _is_table(line)]
    return sum(len(row) == 3 and bool(row[1]) and not row[2] for row in rows)


def review(target):
    rows = {}
    for note in NOTES:
        path = target / (note + ".md")
        if not path.exists() and not path.is_symlink():
            rows[path.name] = {"state": "missing"}
            continue
        raw = reports.read(path)
        text = raw.decode("utf-8")
        original, body = template(note, target.name), text
        if note == "EMULATION":
            # A status line alone cannot establish an environment record.
            original, body = original.partition("\n")[2], text.partition("\n")[2]
        row = {"sha256": hashlib.sha256(raw).hexdigest(), "findings": []}
        own = _own_text(note, text, target.name)
        if note == "ATTEMPTS":
            # Older entries cannot be edited when a log they cite is later removed.
            own = _own_text(note, "\n".join(_entries(text)[-1:]), target.name)
        row["sources"] = _sources(target, own)
        row["web_links"] = len(set(_LINK.findall(own)))
        row["findings"] += [f"{s['path']}:{s['line']} may contain a secret ({s['rule']}, SHA-256 {s['sha256'][:12]})."
                            for s in screen.text(path.name, text)]
        if note == "ATTEMPTS":
            row["attempt_ids"] = re.findall(r"^## (#[\w.-]{1,20})", _plain(text), re.M)
            row["entries"], gaps = _attempts(text)
        else:
            gaps = _gaps(note, text, target.name)
        if not body.strip():
            row["state"] = "empty"
        elif body.strip() == original.strip():
            row["state"] = "template"
        else:
            row["state"] = "partial" if gaps else "complete"
        row["unfilled"] = gaps if row["state"] == "partial" else []
        row["findings"] += [f"{path.name} cites {name}, which is absent, linked or shorter than the cited line."
                            for name, source in row["sources"].items() if source["state"] == "missing"]
        if note == "RECON" and row["state"] in ("partial", "complete"):
            if not row["sources"] and not row["web_links"]:
                row["findings"].append("RECON.md has no citations.")
            if _uncited_facts(text):
                row["findings"].append(f"RECON.md has {_uncited_facts(text)} Identity facts without a source.")
        if note == "RECON":
            row["blocked"] = text.lstrip().startswith("BLOCKED_NEEDS_HUMAN")
        if note == "EMULATION":
            match = STATUS.match(text)
            row["reported_status"] = match[1] if match else "unknown"
            row["findings"] += _status_findings(text, target.name, row)
        rows[path.name] = row
    return rows


def contradictions(rows):
    status = rows["EMULATION.md"].get("reported_status", "unknown")
    running = status in ("RUNNING_VERIFIED", "RUNNING_UNVERIFIED")
    entries = rows["ATTEMPTS.md"].get("entries", 0)
    found = []
    if running and not entries:
        found.append(f"{status} is declared but ATTEMPTS.md has no entries.")
    if status == "NOT_STARTED" and entries:
        found.append("NOT_STARTED is declared but ATTEMPTS.md has entries.")
    if status == "RUNNING_VERIFIED" and rows["DEBUG.md"]["state"] != "complete":
        found.append("RUNNING_VERIFIED is declared but DEBUG.md is not complete.")
    if running and rows["RECON.md"].get("blocked"):
        found.append(f"{status} is declared but RECON.md is blocked.")
    return found
