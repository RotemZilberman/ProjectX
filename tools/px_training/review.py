"""Rule-based reviewer for a bounded synthetic evidence exercise."""

from __future__ import annotations

from copy import deepcopy

from . import fixture


def _records(context):
    rows = context.get("records", []) if isinstance(context, dict) else []
    if not isinstance(rows, list):
        return {}
    return {
        row["id"]: row
        for row in rows
        if isinstance(row, dict) and isinstance(row.get("id"), str)
    }


def _runfacts(context):
    records = _records(context)
    case = next(
        (row for row in records.values() if row.get("kind") == "historical_test"),
        None,
    )
    runs = [row for row in records.values() if row.get("kind") == "test_result"]
    baseline = next(
        (row for row in runs if row.get("build") == context.get("baseline_build")),
        None,
    )
    current = next(
        (row for row in runs if row.get("build") == context.get("current_build")),
        None,
    )
    return records, case, baseline, current


def _same_setup(baseline, current):
    fields = ("environment", "suite", "harness", "case")
    return bool(
        baseline
        and current
        and all(baseline.get(field) and baseline[field] == current.get(field) for field in fields)
    )


def _consistent(run, case):
    if not run or not case or run.get("case") != case.get("id"):
        return False
    expected = case.get("expected")
    actual = run.get("actual")
    if not isinstance(expected, list) or not isinstance(actual, list):
        return False
    outcome = "passed" if actual == expected else "failed"
    return run.get("outcome") == outcome


def _identity(context):
    keys = ("scope", "subject", "current_build", "baseline_build")
    return {key: context.get(key) for key in keys}


def _coverage_claims(context, records):
    claims = []
    for row in records.values():
        covered = row.get("covered")
        total = row.get("total")
        if (
            row.get("kind") == "coverage"
            and row.get("build") == context.get("current_build")
            and row.get("unit") == "branch_outcome"
            and isinstance(covered, int)
            and not isinstance(covered, bool)
            and isinstance(total, int)
            and not isinstance(total, bool)
            and 0 <= covered <= total
            and isinstance(row.get("run"), str)
            and row["run"] in records
            and records[row["run"]].get("kind") == "test_result"
            and records[row["run"]].get("build") == row.get("build")
        ):
            claims.append(
                {
                    "kind": "observation",
                    "text": f"The supplied record for toy-b shows coverage of {covered} of {total} branch outcomes.",
                    "evidence": [row["run"], row["id"]],
                }
            )
    return claims


def draft(context):
    """Create a schema-shaped draft using only approved factual templates."""
    identity = _identity(context)
    records, case, baseline, current = _runfacts(context)
    claims = []
    unknowns = []

    for run in (baseline, current):
        if case and _consistent(run, case):
            claims.append(
                {
                    "kind": "observation",
                    "text": f"{run['case']} {run['outcome']} on {run['build']}.",
                    "evidence": [case["id"], run["id"]],
                }
            )

    comparable = (
        _consistent(baseline, case)
        and _consistent(current, case)
        and _same_setup(baseline, current)
    )
    if comparable:
        claims.append(
            {
                "kind": "comparison",
                "text": (
                    f"With the same suite, driver and environment, {baseline['case']} "
                    f"{baseline['outcome']} on {baseline['build']} and "
                    f"{current['outcome']} on {current['build']}."
                ),
                "evidence": [baseline["case"], baseline["id"], current["id"]],
            }
        )
    elif baseline and current:
        unknowns.append(
            "Runs use different environments or test setups, so their results are not directly comparable"
        )
    if not baseline:
        unknowns.append("No baseline test result is recorded")
    if not current:
        unknowns.append("No current test result is recorded")

    claims.extend(_coverage_claims(context, records))
    gaps = context.get("known_gaps", [])
    if isinstance(gaps, list):
        unknowns.extend(gap for gap in gaps if isinstance(gap, str))

    return {
        "schema_version": 1,
        **identity,
        "status": "draft",
        "claims": claims[:8],
        "unknowns": list(dict.fromkeys(unknowns))[:16],
        "review_question": "Does the reviewed change explain the recorded difference?",
    }


def _valid_claims(context, records, case, baseline, current):
    valid = set()
    for run in (baseline, current):
        if case and _consistent(run, case):
            valid.add(
                (
                    "observation",
                    f"{run['case']} {run['outcome']} on {run['build']}.",
                    frozenset((case["id"], run["id"])),
                )
            )
    comparable = (
        _consistent(baseline, case)
        and _consistent(current, case)
        and _same_setup(baseline, current)
    )
    if comparable:
        valid.add(
            (
                "comparison",
                f"With the same suite, driver and environment, {baseline['case']} "
                f"{baseline['outcome']} on {baseline['build']} and "
                f"{current['outcome']} on {current['build']}.",
                frozenset((baseline["case"], baseline["id"], current["id"])),
            )
        )
    for claim in _coverage_claims(context, records):
        valid.add(
            (claim["kind"], claim["text"], frozenset(claim["evidence"]))
        )
    return valid


def check(context, proposal):
    """Independently check schema shape, identity, citations and factual claims."""
    errors = []
    if not isinstance(context, dict):
        return {"accepted": False, "errors": ["context must be an object"]}
    if not isinstance(proposal, dict):
        return {"accepted": False, "errors": ["draft must be an object"]}

    required = {
        "schema_version", "scope", "subject", "current_build", "baseline_build",
        "status", "claims", "unknowns", "review_question",
    }
    if set(proposal) != required:
        errors.append("draft keys do not match schema")
    if type(proposal.get("schema_version")) is not int or proposal["schema_version"] != 1 or proposal.get("status") != "draft":
        errors.append("unsupported schema version or status")
    identity = _identity(context)
    if identity != {"scope": "training-sort", "subject": "sort-labels",
                    "current_build": "toy-b", "baseline_build": "toy-a"}:
        errors.append("unknown exercise or build pair")
    for key, value in identity.items():
        if not isinstance(value, str) or proposal.get(key) != value:
            errors.append(f"draft {key} does not match context")

    records, case, baseline, current = _runfacts(context)
    claims = proposal.get("claims")
    if not isinstance(claims, list) or len(claims) > 8:
        errors.append("claims must be a list of at most 8")
        claims = []
    valid = _valid_claims(context, records, case, baseline, current)
    seen = set()
    for index, claim in enumerate(claims):
        if not isinstance(claim, dict) or set(claim) != {"kind", "text", "evidence"}:
            errors.append(f"claim {index}: invalid shape")
            continue
        text, evidence = claim.get("text"), claim.get("evidence")
        if not isinstance(text, str) or not 1 <= len(text) <= 500:
            errors.append(f"claim {index}: invalid text")
            continue
        if (
            not isinstance(evidence, list)
            or not 1 <= len(evidence) <= 8
            or any(not isinstance(item, str) for item in evidence)
            or len(set(evidence)) != len(evidence)
            or any(item not in records for item in evidence)
        ):
            errors.append(f"claim {index}: missing, duplicate, or unsupported citations")
            continue
        if not isinstance(claim["kind"], str):
            errors.append(f"claim {index}: invalid kind")
            continue
        item = (claim["kind"], text, frozenset(evidence))
        if item not in valid:
            errors.append(f"claim {index}: unsupported or inaccurate factual claim")
        if item in seen:
            errors.append(f"claim {index}: duplicate claim")
        seen.add(item)

    unknowns = proposal.get("unknowns")
    if not isinstance(unknowns, list) or len(unknowns) > 16:
        errors.append("unknowns must be a list of at most 16")
        unknowns = []
    allowed_unknowns = set()
    gaps = context.get("known_gaps", [])
    if isinstance(gaps, list):
        allowed_unknowns.update(gap for gap in gaps if isinstance(gap, str))
    if not current:
        allowed_unknowns.add("No current test result is recorded")
    if not baseline:
        allowed_unknowns.add("No baseline test result is recorded")
    if baseline and current and not _same_setup(baseline, current):
        allowed_unknowns.add(
            "Runs use different environments or test setups, so their results are not directly comparable"
        )
    string_unknowns = [item for item in unknowns if isinstance(item, str)]
    if len(set(string_unknowns)) != len(string_unknowns):
        errors.append("unknowns must be unique")
    for item in unknowns:
        if not isinstance(item, str) or not 1 <= len(item) <= 500:
            errors.append("unknowns contain invalid text")
        elif item not in allowed_unknowns:
            errors.append("unknowns include unsupported text")
    if not allowed_unknowns.issubset(set(string_unknowns)):
        errors.append("draft omits a known evidence gap")
    question = proposal.get("review_question")
    if not isinstance(question, str) or question != "Does the reviewed change explain the recorded difference?":
        errors.append("review_question is not an approved template")
    return {"accepted": not errors, "errors": errors}


def _check_case(label, context, proposal, expected, condition):
    result = check(context, proposal)
    properties_pass = condition(context, proposal, result)
    return {
        "label": label,
        "accepted": result["accepted"],
        "expected": expected,
        "properties_passed": properties_pass,
        "summary": result["errors"] or "draft accepted",
    }


def evaluate():
    """Evaluate fixed synthetic held-out cases against explicit properties."""
    original = fixture.load_context()
    cases = []

    context = deepcopy(original)
    proposal = draft(context)
    cases.append(_check_case("supported comparison", context, proposal, True,
                             lambda c, p, r: any(x["kind"] == "comparison" for x in p["claims"])))

    context = deepcopy(original)
    next(r for r in context["records"] if r["id"] == "RUN-2")["environment"] = "fixture-2"
    proposal = draft(context)
    cases.append(_check_case("changed environment", context, proposal, True,
                             lambda c, p, r: not any(x["kind"] == "comparison" for x in p["claims"])))

    context = deepcopy(original)
    context["records"] = [r for r in context["records"] if r["id"] != "RUN-1"]
    proposal = draft(context)
    cases.append(_check_case("insufficient baseline data", context, proposal, True,
                             lambda c, p, r: "No baseline test result is recorded" in p["unknowns"]
                             and not any(x["kind"] == "comparison" for x in p["claims"])))

    context = deepcopy(original)
    proposal = draft(context)
    proposal["claims"][0]["evidence"] = ["NO-SUCH-ID"]
    cases.append(_check_case("unsupported citation", context, proposal, False,
                             lambda c, p, r: any("unsupported citations" in e for e in r["errors"])))

    context = deepcopy(original)
    proposal = draft(context)
    next(r for r in context["records"] if r["id"] == "RUN-2")["outcome"] = "failed"
    cases.append(_check_case("conflicting outcome", context, proposal, False,
                             lambda c, p, r: any("inaccurate factual claim" in e for e in r["errors"])))

    context = deepcopy(original)
    proposal = draft(context)
    proposal["unknowns"].remove("No baseline coverage record")
    cases.append(_check_case("gap omitted", context, proposal, False,
                             lambda c, p, r: "draft omits a known evidence gap" in r["errors"]))

    context = deepcopy(original)
    proposal = draft(context)
    proposal["claims"][-1]["text"] = "Coverage improved since the previous build."
    cases.append(_check_case("no baseline for trend", context, proposal, False,
                             lambda c, p, r: any("inaccurate factual claim" in e for e in r["errors"])))

    correct = sum(row["accepted"] == row["expected"] and row["properties_passed"] for row in cases)
    return {
        "passed": correct == len(cases),
        "correct": correct,
        "total": len(cases),
        "false_accepts": sum(row["accepted"] and not row["expected"] for row in cases),
        "false_rejects": sum(not row["accepted"] and row["expected"] for row in cases),
        "summary": cases,
    }
