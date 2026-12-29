"""Read local report summaries. Never retain arbitrary strings from a tool export."""
from collections import Counter
import hashlib
import os
import re
import stat

from . import importers, runrecords, screen


def read(path, limit=4 * 1024 * 1024):
    if path.parent.resolve() != path.parent or path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular project record")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            raise ValueError("Linked or oversized project record")
        raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise ValueError("Oversized project record")
        return raw


def _junit(raw):
    root = importers.xml_root(raw)
    if root.tag not in ("testsuite", "testsuites"):
        raise ValueError("Expected JUnit testsuite or testsuites")
    return dict(_suite(root))


def _suite(root, depth=0):
    if depth > 16:
        raise ValueError("Too many nested suites")
    counts = Counter()
    outcomes = {"failure": "failed", "error": "error", "skipped": "skipped"}
    for case in root:
        if case.tag == "testsuite":
            counts.update(_suite(case, depth + 1))
            continue
        if case.tag in ("properties", "system-out", "system-err"):
            continue
        if case.tag != "testcase" or case.get("status", "run") not in ("run", "passed"):
            raise ValueError("Unsupported JUnit element or status")
        states = {outcomes[node.tag] for node in case if node.tag in outcomes}
        if len(states) > 1 or any(node.tag not in (*outcomes, "properties", "system-out", "system-err")
                                  for node in case):
            raise ValueError("Ambiguous JUnit outcome")
        counts[next(iter(states), "passed")] += 1
    if not counts:
        raise ValueError("No JUnit cases")
    total = sum(counts.values())
    # pytest counts a teardown error as an additional test without adding a testcase element.
    allowed = {"tests": range(total, total + counts["error"] + 1), "failures": (counts["failed"],),
               "errors": (counts["error"],), "skipped": (counts["skipped"],)}
    for name, values in allowed.items():
        if name in root.attrib and root.get(name) not in map(str, values):
            raise ValueError("Inconsistent JUnit totals")
    return counts


def _pytest(raw):
    obj = importers.json_object(raw)
    cases = obj.get("tests")
    if not isinstance(cases, list) or not cases:
        raise ValueError("Expected pytest cases")
    counts = Counter()
    for case in cases:
        if not isinstance(case, dict) or case.get("outcome") not in (
                "passed", "failed", "error", "skipped", "xfailed", "xpassed"):
            raise ValueError("Unknown pytest outcome")
        counts[case["outcome"]] += 1
    summary = obj.get("summary", {})
    if not isinstance(summary, dict):
        raise ValueError("Invalid pytest summary")
    for key in ("total", "passed", "failed", "error", "skipped", "xfailed", "xpassed"):
        actual = len(cases) if key == "total" else counts[key]
        if key in summary and (type(summary[key]) is not int or summary[key] != actual):
            raise ValueError("Inconsistent pytest totals")
    if "exitcode" in obj and (type(obj["exitcode"]) is not int or obj["exitcode"] != 0):
        counts["unsuccessful_exit"] = 1
    return dict(counts)


def _coverage(raw):
    totals = importers.json_object(raw).get("totals")
    if not isinstance(totals, dict):
        raise ValueError("Expected coverage totals")
    counts = {}
    for name, denominator in (("lines", "num_statements"), ("branches", "num_branches")):
        numerator = "covered_" + name
        if numerator not in totals and denominator not in totals:
            continue
        done, total = totals.get(numerator), totals.get(denominator)
        if type(done) is not int or type(total) is not int or not 0 <= done <= total:
            raise ValueError("Invalid coverage counts")
        counts.update({numerator: done, denominator: total})
    if not counts:
        raise ValueError("No supported coverage measurements")
    return counts


def comparable(counts):
    """Map pytest outcomes to JUnit's vocabulary, which has no expected failures."""
    return {"passed": counts.get("passed", 0) + counts.get("xpassed", 0), "failed": counts.get("failed", 0),
            "error": counts.get("error", 0), "skipped": counts.get("skipped", 0) + counts.get("xfailed", 0)}


def _coverage_version(raw):
    meta = importers.json_object(raw).get("meta")
    version = meta.get("version") if isinstance(meta, dict) else None
    return version if isinstance(version, str) and re.fullmatch(r"\d[0-9A-Za-z.+-]{0,39}", version) else None


def _ida_xml(raw):
    root = importers.xml_root(raw)
    if root.tag != "PROGRAM" or not len(root):
        raise ValueError("Expected a PROGRAM XML export with sections")
    return {"sections": len(root), "functions": sum(1 for _ in root.iter("FUNCTION")),
            "segments": sum(1 for _ in root.iter("MEMORY_SECTION"))}


def _ida_listing(raw):
    if not raw.strip() or b"\x00" in raw:
        raise ValueError("Expected a nonempty IDA text listing")
    return {"lines": len(raw.splitlines())}


def _sarif(raw):
    obj = importers.json_object(raw)
    runs = obj.get("runs")
    if obj.get("version") != "2.1.0" or not isinstance(runs, list) or not runs:
        raise ValueError("Expected SARIF 2.1.0 with runs")
    counts = Counter(runs=len(runs), rules=0, results=0, fingerprinted=0, unsuccessful_runs=0)
    try:
        for run in runs:
            rules = run["tool"]["driver"].get("rules", [])
            defaults = [r.get("defaultConfiguration", {}).get("level", "warning") for r in rules]
            counts["rules"] += len(rules)
            # A failed or missing invocation record means that silence proves nothing.
            invocations = run.get("invocations", [])
            if not invocations or any(i.get("executionSuccessful") is not True for i in invocations):
                counts["unsuccessful_runs"] += 1
            for result in run["results"]:
                index = result.get("ruleIndex", -1)
                level = result.get("level") or (defaults[index] if 0 <= index < len(defaults) else "warning")
                if level not in ("none", "note", "warning", "error"):
                    raise ValueError("Unknown SARIF level")
                counts["results"] += 1
                counts["level_" + level] += 1
                counts["fingerprinted"] += bool(result.get("fingerprints") or result.get("partialFingerprints"))
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("Incomplete SARIF run") from exc
    return dict(counts)


def _record(raw):
    record = runrecords.read(raw)
    return {**{k: record[k] for k in ("planned_seconds", "actual_seconds") if record[k] is not None},
            **record["outcomes"]}


READERS = {"run.json": _record, "sarif.json": _sarif, "junit.xml": _junit, "pytest.json": _pytest, "coverage.json": _coverage,
           "ida.xml": _ida_xml, "ida.lst": _ida_listing}


def collect(folder):
    if folder.resolve() != folder:
        raise ValueError("Linked report directory")
    if not folder.exists():
        return []
    items = []
    for path in folder.iterdir():
        if path.name in (".DS_Store", "provenance.json"):
            continue
        if len(items) >= 32 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}", path.name):
            raise ValueError("Use up to 32 reports with simple filenames")
        kind = next((k for k in READERS if path.name.endswith("." + k)), None)
        if not kind:
            raise ValueError("Unsupported report extension. Expected " + ", ".join(READERS))
        raw = read(path)
        try:
            counts = READERS[kind](raw)
        except ValueError as exc:
            raise ValueError(f"Invalid {kind} report {path.name}") from exc
        item = {"file": path.name, "format": kind, "counts": counts,
                "sha256": hashlib.sha256(raw).hexdigest()}
        if kind == "coverage.json" and (version := _coverage_version(raw)):
            item["embedded_version"] = version
        if kind == "run.json":
            item["record"] = runrecords.read(raw)
        item["secrets"] = screen.raw("work/reports/" + path.name, raw)
        items.append(item)
    return sorted(items, key=lambda item: item["file"])
