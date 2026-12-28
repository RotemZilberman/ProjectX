"""Strict readers for three synthetic report formats used by training-sort."""

from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET


MAX_REPORT_BYTES = 256 * 1024
BUILDS = {"toy-a", "toy-b"}


class ImportError(ValueError):
    """A report is malformed, outside the toy allowlist, or too large."""


def _fail(message):
    raise ImportError(message)


def _bytes(raw):
    if not isinstance(raw, bytes):
        _fail("raw report must be bytes")
    if len(raw) > MAX_REPORT_BYTES:
        _fail("report exceeds size limit")
    return raw


def _build(value):
    if not isinstance(value, str) or value not in BUILDS:
        _fail("report must identify exactly toy-a or toy-b")
    return value


def _case_id(value):
    if not isinstance(value, str):
        _fail("case identifier must be text")
    if value == "CASE-7":
        return value
    match = re.fullmatch(r"GRID-(0|1|2|3)-(0|[1-9][0-9]*)", value or "")
    if not match:
        _fail("case identifier is not allowlisted")
    length, index = map(int, match.groups())
    if index >= 3 ** length:
        _fail("generated case identifier is outside fixture bounds")
    return value


def _outcome(value):
    if value not in ("passed", "failed"):
        _fail("outcome must be passed or failed")
    return value


def _summary(cases):
    passed = sum(item["outcome"] == "passed" for item in cases)
    failed = sum(item["outcome"] == "failed" for item in cases)
    return {"passed": passed, "failed": failed, "total": len(cases)}


def json_object(raw):
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                _fail("duplicate JSON key")
            result[key] = value
        return result
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ImportError("report is not valid UTF-8 JSON") from error
    if not isinstance(value, dict):
        _fail("JSON report root must be an object")
    return value


def xml_root(raw):
    # ElementTree does not resolve external entities. Reject declarations explicitly
    # so reports cannot use DTD/entity constructs at all.
    upper = raw.upper()
    if b"\x00" in raw or b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        _fail("DTD and entity declarations are not allowed")
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ImportError("XML must be UTF-8") from error
    try:
        root = ET.fromstring(raw)
    except (ET.ParseError, LookupError, ValueError) as error:
        raise ImportError("invalid XML") from error
    return root


def _junit(raw):
    root = xml_root(raw)
    if root.tag not in ("testsuite", "testsuites"):
        _fail("JUnit root must be testsuite or testsuites")
    suites = [root] if root.tag == "testsuite" else list(root)
    if not suites or any(suite.tag != "testsuite" for suite in suites):
        _fail("JUnit report must contain only testsuite elements")
    builds = set()
    cases = []
    for suite in suites:
        build_props = [
            prop.get("value")
            for prop in suite.findall("./properties/property")
            if prop.get("name") == "build"
        ]
        markers = build_props + [
            value for value in (suite.get("name"), suite.get("build"))
            if value is not None
        ]
        if not markers or len(build_props) > 1 or len(set(markers)) != 1:
            _fail("JUnit build markers are missing or conflicting")
        marker = markers[0]
        builds.add(_build(marker))
        for node in suite.findall("./testcase"):
            case_id = _case_id(node.get("name"))
            if node.get("classname") not in (None, "training-sort"):
                _fail("JUnit classname is not allowlisted")
            if (node.find("./skipped") is not None or
                    any(child.tag not in {"error", "failure", "system-out", "system-err", "properties"}
                        for child in node)):
                _fail("skipped or unrecognized test case")
            if node.find("./error") is not None or node.find("./failure") is not None:
                outcome = "failed"
            else:
                outcome = "passed"
            normalized = {"case_id": case_id, "outcome": outcome}
            cases.append(normalized)
    if len(builds) != 1 or not cases:
        _fail("JUnit report needs one build and at least one test case")
    if len({case["case_id"] for case in cases}) != len(cases):
        _fail("duplicate test case")
    for suite in suites:
        nodes = suite.findall("./testcase")
        expected_counts = {
            "tests": len(nodes),
            "failures": sum(node.find("./failure") is not None for node in nodes),
            "errors": sum(node.find("./error") is not None for node in nodes),
            "skipped": sum(node.find("./skipped") is not None for node in nodes),
        }
        for attr, expected in expected_counts.items():
            if attr in suite.attrib:
                try:
                    reported = int(suite.attrib[attr])
                except ValueError as error:
                    raise ImportError("invalid JUnit reported count") from error
                if reported != expected:
                    _fail("JUnit reported totals do not match testcase records")
    return next(iter(builds)), cases


def _pytest(raw):
    data = json_object(raw)
    build = _build(data.get("build"))
    tests = data.get("tests")
    if not isinstance(tests, list) or not tests:
        _fail("pytest JSON needs a nonempty tests array")
    cases = []
    for row in tests:
        if not isinstance(row, dict) or not {"nodeid", "outcome"}.issubset(row):
            _fail("pytest test entries need nodeid and outcome")
        case_id = _case_id(row["nodeid"])
        cases.append({"case_id": case_id, "outcome": _outcome(row["outcome"])})
    if len({case["case_id"] for case in cases}) != len(cases):
        _fail("duplicate test case")
    summary = _summary(cases)
    reported_summary = data.get("summary")
    if reported_summary is not None:
        if not isinstance(reported_summary, dict):
            _fail("pytest summary must be an object")
        for key in ("passed", "failed", "total"):
            value = reported_summary.get(key)
            if not isinstance(value, int) or isinstance(value, bool) or value != summary[key]:
                _fail("pytest reported totals do not match test records")
    return build, cases


def _coverage(raw):
    data = json_object(raw)
    build = _build(data.get("build"))
    totals = data.get("totals")
    if not isinstance(totals, dict):
        _fail("coverage JSON needs totals")
    covered = totals.get("covered_branches")
    total = totals.get("num_branches")
    if "unit" in totals and totals["unit"] != "branch_outcome":
        _fail("coverage unit must be branch_outcome")
    if (
        not isinstance(covered, int) or isinstance(covered, bool)
        or not isinstance(total, int) or isinstance(total, bool)
        or not 0 <= covered <= total
    ):
        _fail("invalid branch coverage totals")
    return build, {"covered": covered, "total": total, "unit": "branch_outcome"}


def parse_report(kind, raw: bytes):
    """Normalize one approved report; discard all free text and raw output."""
    raw = _bytes(raw)
    if kind == "junit":
        build, cases = _junit(raw)
        result = {"kind": kind, "sha256": hashlib.sha256(raw).hexdigest(),
                  "build": build, "summary": _summary(cases), "cases": cases}
    elif kind == "pytest":
        build, cases = _pytest(raw)
        result = {"kind": kind, "sha256": hashlib.sha256(raw).hexdigest(),
                  "build": build, "summary": _summary(cases), "cases": cases}
    elif kind == "coverage":
        build, summary = _coverage(raw)
        result = {"kind": kind, "sha256": hashlib.sha256(raw).hexdigest(),
                  "build": build, "summary": summary}
    else:
        _fail("kind must be junit, pytest, or coverage")
    return result
