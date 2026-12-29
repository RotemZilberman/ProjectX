"""Read finished test-run records and compare only runs that differ in build alone."""
import re

from . import importers

_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+:-]{0,79}")
TERMINATIONS = ("completed", "interrupted", "harness_error", "environment_error", "unknown")
OUTCOMES = ("passed", "failed", "error", "skipped", "inconclusive")
MATCH = ("method", "suite", "suite_revision", "harness_revision", "contract_revision", "environment")
# Method-specific context. Text names a revision or identity; a count must be measured.
METHODS = {
    "regression": {},
    "property": {"property_revision": str, "examples": int},
    "stateful": {"model_revision": str, "sequences": int},
    "differential": {"reference_build": str, "normalization": str},
    "metamorphic": {"relation": str, "pairs": int},
    "combinatorial": {"parameter_model": str, "strength": int, "omitted": int},
    "fuzzing": {"corpus_revision": str, "feedback": str, "executions": int},
    "runtime-check": {"detector": str, "detector_active": bool},
    "coverage": {"instrumentation": str, "exclusions": str},
    "mutation": {"detected": int, "surviving": int, "uncovered": int, "timed_out": int, "equivalent": int},
    "static-analysis": {"rules_revision": str, "rules_run": int},
    "dependency": {"inventory_revision": str, "advisory_revision": str, "unresolved": int},
}
_KEYS = {"schema_version", "id", "build", *MATCH, "planned_seconds", "actual_seconds", "termination", "outcomes",
         "cases", "measurements", "replays", "baseline", "details"}
_REQUIRED = {"schema_version", "id", "method", "suite", "build", "termination"}


def _label(value, name):
    if not isinstance(value, str) or not _LABEL.fullmatch(value):
        raise ValueError(f"Invalid {name}")
    return value


def _count(value, name):
    if type(value) is not int or value < 0:
        raise ValueError(f"Invalid {name}")
    return value


def _table(value, name):
    if not isinstance(value, dict) or len(value) > 10000:
        raise ValueError(f"Invalid {name}")
    return value


def read(raw):
    data = importers.json_object(raw)
    if set(data) - _KEYS or _REQUIRED - set(data) or data["schema_version"] != 1:
        raise ValueError("Unsupported run record fields")
    if data["method"] not in METHODS or data["termination"] not in TERMINATIONS:
        raise ValueError("Unknown method or termination")
    record = {name: _label(data[name], name) if data.get(name) is not None else None
              for name in ("id", "build", "baseline", *MATCH)}
    record["termination"] = data["termination"]
    for name in ("planned_seconds", "actual_seconds"):
        record[name] = None if data.get(name) is None else _count(data[name], name)
    record["outcomes"] = {k: _count(v, "outcome count") for k, v in _table(data.get("outcomes", {}), "outcomes").items()}
    record["cases"] = {_label(k, "case"): v for k, v in _table(data.get("cases", {}), "cases").items()}
    if set(record["outcomes"]) - set(OUTCOMES) or any(v not in OUTCOMES for v in record["cases"].values()):
        raise ValueError("Unknown outcome")
    if record["cases"] and record["outcomes"] != {
            k: n for k in OUTCOMES if (n := sum(v == k for v in record["cases"].values())) or k in record["outcomes"]}:
        raise ValueError("Outcome counts differ from the listed cases")
    record["measurements"] = {}
    for unit, pair in _table(data.get("measurements", {}), "measurements").items():
        if not isinstance(pair, dict) or set(pair) - {"covered", "total"} or "covered" not in pair:
            raise ValueError("Invalid measurement")
        covered = _count(pair["covered"], "measurement")
        total = None if pair.get("total") is None else _count(pair["total"], "measurement")
        if total is not None and covered > total:
            raise ValueError("Invalid measurement")
        record["measurements"][_label(unit, "unit")] = {"covered": covered, "total": total}
    replays = data.get("replays")
    if replays is not None:
        if not isinstance(replays, dict) or set(replays) != {"attempted", "matched"}:
            raise ValueError("Invalid replays")
        if _count(replays["matched"], "replays") > _count(replays["attempted"], "replays"):
            raise ValueError("Invalid replays")
    record["replays"] = replays
    expected, details = METHODS[data["method"]], _table(data.get("details", {}), "details")
    if set(details) - set(expected):
        raise ValueError("Unknown details for this method")
    for name, value in details.items():
        if expected[name] is str:
            _label(value, name)
        elif expected[name] is int:
            _count(value, name)
        elif type(value) is not bool:
            raise ValueError(f"Invalid {name}")
    record["details"] = details
    record["unrecorded"] = sorted([name for name in (*MATCH, "planned_seconds", "actual_seconds", "replays")
                                   if record[name] is None] + [name for name in expected if name not in details])
    return record


def _compare(old, new):
    differ = [name for name in MATCH if old[name] is None or old[name] != new[name]]
    if differ:
        return {"comparable": False, "reason": "unmatched or unrecorded " + ", ".join(differ).replace("_", " ")}
    if old["build"] == new["build"]:
        return {"comparable": False, "reason": "both records cover one build"}
    if (old["termination"], new["termination"]) != ("completed", "completed"):
        return {"comparable": False, "reason": "a run did not complete"}
    result = {"comparable": True, "reason": None}
    shared = sorted(old["cases"].keys() & new["cases"].keys())
    pairs = [(c, old["cases"][c], new["cases"][c]) for c in shared]
    result["newly_failing"] = [c for c, a, b in pairs if a == "passed" and b in ("failed", "error")]
    result["newly_passing"] = [c for c, a, b in pairs if a in ("failed", "error") and b == "passed"]
    result["unchanged"] = sum(a == b for _, a, b in pairs)
    result["unmatched_cases"] = len(old["cases"].keys() ^ new["cases"].keys())
    return result


def review(items):
    """Return findings, notes and before-and-after comparisons for all supplied records."""
    issues, notes, comparisons, known = [], [], [], {}
    for item in items:
        record = item["record"]
        if record["id"] in known:
            issues.append(f"Run record {record['id']} appears more than once.")
        known[record["id"]] = record
    for item in items:
        record, name = item["record"], item["file"]
        if record["termination"] != "completed":
            issues.append(f"{name} ended as {record['termination'].replace('_', ' ')}. Its results are partial.")
        if record["unrecorded"]:
            notes.append(f"{name} does not record " + ", ".join(record["unrecorded"]).replace("_", " ") + ".")
        if not record["outcomes"] and not record["measurements"]:
            issues.append(f"{name} has no outcomes or measurements.")
        if record["outcomes"].get("failed") or record["outcomes"].get("error"):
            issues.append(f"Check failed or erroneous outcomes in {name}.")
        if record["details"].get("detector_active") is False:
            issues.append(f"The detector was inactive in {name}, so it shows nothing about errors.")
        if record["details"].get("rules_run") == 0:
            issues.append(f"No rules ran in {name}.")
        if record["replays"] and record["replays"]["matched"] < record["replays"]["attempted"]:
            issues.append(f"Some replays in {name} did not repeat the result.")
        for unit, pair in record["measurements"].items():
            if not pair["total"]:
                notes.append(f"{name} has no denominator for {unit}, so no rate is available.")
        if item["provenance"].get("build", record["build"]) != record["build"]:
            issues.append(f"{name} names a different build than its provenance.")
        if record["baseline"]:
            old = known.get(record["baseline"])
            result = _compare(old, record) if old else {"comparable": False, "reason": "the baseline is not supplied"}
            comparisons.append({"baseline": record["baseline"], "current": record["id"], **result})
            if not result["comparable"]:
                notes.append(f"{record['id']} was not compared with {record['baseline']}, because {result['reason']}.")
            elif result["newly_failing"]:
                issues.append(f"{len(result['newly_failing'])} cases fail in {record['id']} but passed in {record['baseline']}.")
    return issues, notes, comparisons
