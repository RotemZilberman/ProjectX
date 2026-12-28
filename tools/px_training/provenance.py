"""Bind each exported report to a build, tool version and collection date."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re

from . import importers, reports, store

FILE = "provenance.json"
FIELDS = ("build", "tool", "tool_version", "collected_at")
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,79}")


def _time(value):
    try:
        moment = datetime.fromisoformat(re.sub(r"[zZ]$", "+00:00", value))
    except (TypeError, ValueError) as exc:
        raise ValueError("Use an RFC 3339 collection time") from exc
    if moment.tzinfo is None:
        raise ValueError("The collection time needs a UTC offset")
    if moment > datetime.now(timezone.utc) + timedelta(minutes=5):
        raise ValueError("The collection time is in the future")
    return moment.astimezone(timezone.utc).isoformat()


def _entry(value):
    if not isinstance(value, dict) or set(value) != {"sha256", *FIELDS}:
        raise ValueError("Invalid provenance entry")
    if not isinstance(value["sha256"], str) or not re.fullmatch("[0-9a-f]{64}", value["sha256"]):
        raise ValueError("Invalid provenance digest")
    for name in FIELDS[:3]:
        if not isinstance(value[name], str) or not _LABEL.fullmatch(value[name]):
            raise ValueError(f"Use letters, digits, dots, plus signs, underscores or hyphens for {name}")
    return {**value, "collected_at": _time(value["collected_at"])}


def load(folder):
    path = folder / FILE
    if not path.exists() and not path.is_symlink():
        return {}, None
    raw = reports.read(path, 256 * 1024)
    data = importers.json_object(raw)
    if set(data) != {"schema_version", "exports"} or data["schema_version"] != 1 or not isinstance(data["exports"], dict):
        raise ValueError("Unsupported provenance record")
    return {name: _entry(value) for name, value in data["exports"].items()}, hashlib.sha256(raw).hexdigest()


def record(folder, name, **fields):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}", name) or name == FILE:
        raise ValueError("Name one export in work/reports")
    known = {item["file"]: item for item in reports.collect(folder)}
    if name not in known:
        raise ValueError("Name one export in work/reports")
    entries, _ = load(folder)
    entries[name] = _entry({"sha256": known[name]["sha256"], **fields})
    entries = {key: value for key, value in entries.items() if key in known}
    store.publish(folder / FILE, json.dumps({"schema_version": 1, "exports": entries},
                                            indent=2, sort_keys=True) + "\n")
    return {"file": name, **entries[name]}


def attach(items, entries):
    """Label every export as recorded, missing, stale or in conflict with its own metadata."""
    rows = []
    for item in items:
        entry = entries.get(item["file"])
        if entry is None:
            row = {"state": "missing"}
        elif entry["sha256"] != item["sha256"]:
            row = {"state": "stale"}
        else:
            embedded = item.get("embedded_version")
            state = "conflict" if embedded and embedded != entry["tool_version"] else "recorded"
            row = {"state": state, **{name: entry[name] for name in FIELDS}}
        rows.append({**item, "provenance": row})
    return rows
