"""Replay the bundled synthetic label sorter exercise in memory."""

import hashlib
import json
import os
import stat
import sys
import time
from collections import Counter
from contextlib import ExitStack
from itertools import product
from pathlib import Path


CONTEXT_SHA256 = "5af69e5a9337c46ed38879d78f8dccedec57712ac83410eaa3a600a93c8c911c"
_CONTEXT_JSON_SHA256 = "f8feff9f3f4eeddca0189099c4a8beca723100bf17d45c6cba6786935e2f0c59"
_CONTEXT_SIZE = 1904
_ROOT = Path(__file__).absolute().parents[2]
_CONTEXT_DIRECTORIES = ("docs", "examples", "test-evidence")
_LABELS = ("amber", "blue", "cyan")


class FixtureError(ValueError):
    """The bundled training fixture failed validation."""


def load_context():
    """Read and verify the exact bundled record file."""
    if os.open not in os.supports_dir_fd or not hasattr(os, "O_NOFOLLOW"):
        raise FixtureError("The bundled fixture requires safe directory-relative file access.")

    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        with ExitStack() as stack:
            directory = os.open(_ROOT, directory_flags)
            stack.callback(os.close, directory)
            for name in _CONTEXT_DIRECTORIES:
                directory = os.open(name, directory_flags, dir_fd=directory)
                stack.callback(os.close, directory)
            descriptor = os.open("context.json", file_flags, dir_fd=directory)
            with os.fdopen(descriptor, "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_size != _CONTEXT_SIZE:
                    raise FixtureError("The bundled fixture has an unexpected file type or size.")
                payload = stream.read(_CONTEXT_SIZE + 1)
    except OSError as error:
        raise FixtureError("The bundled fixture is unavailable for a safe read.") from error

    if hashlib.sha256(payload).hexdigest() != CONTEXT_SHA256:
        raise FixtureError("The bundled fixture failed its SHA-256 integrity check.")
    return json.loads(payload)


def _canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _toy_a(labels):
    return sorted(set(labels))


def _toy_b(labels):
    return sorted(labels)


def _run_case(state, sorter, case_id, labels, expected):
    state["case_runs"] += 1
    actual = sorter(labels)
    checks = {
        "ascending": all(left <= right for left, right in zip(actual, actual[1:])),
        "preserves_occurrences": Counter(actual) == Counter(labels),
        "matches_expected": actual == list(expected),
    }
    return {
        "case_id": case_id,
        "input": list(labels),
        "expected": list(expected),
        "actual": actual,
        "outcome": "passed" if all(checks.values()) else "failed",
        "checks": checks,
    }


def _generated_cases():
    for length in range(4):
        for index, labels in enumerate(product(_LABELS, repeat=length)):
            expected = tuple(label for label in _LABELS for _ in range(labels.count(label)))
            yield f"GRID-{length}-{index}", labels, expected


def _run_build(state, sorter, historical, recorded):
    result = _run_case(state, sorter, historical["id"], historical["input"], historical["expected"])
    result["recorded_id"] = recorded["id"]
    result["recorded_outcome"] = recorded["outcome"]
    result["agrees_with_record"] = (
        result["actual"] == recorded["actual"] and result["outcome"] == recorded["outcome"]
    )
    cases = [_run_case(state, sorter, *case) for case in _generated_cases()]
    passed = sum(case["outcome"] == "passed" for case in cases)
    return {
        "build": recorded["build"],
        "historical": result,
        "suite": {"passed": passed, "failed": len(cases) - passed, "total": len(cases), "cases": cases},
    }


def _run_exercise(state, historical, baseline_record, current_record):
    baseline = _run_build(state, _toy_a, historical, baseline_record)
    current = _run_build(state, _toy_b, historical, current_record)
    positive = _run_case(state, _toy_b, "CONTROL-POSITIVE", ("blue", "amber"), ("amber", "blue"))
    negative = _run_case(
        state, _toy_a, "CONTROL-NEGATIVE", ("cyan", "cyan"), ("cyan", "cyan")
    )
    controls = {
        "positive": {"passed": positive["outcome"] == "passed", "evidence": positive},
        "negative": {
            "passed": negative["outcome"] == "failed" and not negative["checks"]["preserves_occurrences"],
            "evidence": negative,
        },
    }
    return baseline, current, controls


def _historical_trace(baseline, current):
    trace = []
    for build in (baseline, current):
        result = build["historical"]
        fields = {
            "build": build["build"],
            "case_id": result["case_id"],
            "recorded_id": result["recorded_id"],
        }
        trace.extend([
            {**fields, "event": "case_input", "labels": result["input"]},
            {**fields, "event": "sort_output", "labels": result["actual"]},
            {
                **fields,
                "event": "contract_check",
                "checks": result["checks"],
                "outcome": result["outcome"],
            },
        ])
    return trace


def replay(context):
    """Execute the fixed toy exercise using the exact bundled training context."""
    try:
        context_json = _canonical_json(context)
    except (TypeError, ValueError, RecursionError):
        context_json = b""
    if hashlib.sha256(context_json).hexdigest() != _CONTEXT_JSON_SHA256:
        raise FixtureError("Replay requires the unmodified bundled training context.")

    context = json.loads(context_json)
    records = {record["id"]: record for record in context["records"]}
    historical = records["CASE-7"]
    baseline_record, current_record = records["RUN-1"], records["RUN-2"]
    environment = {
        "id": "in-memory-label-sort-v1",
        "recorded_id": baseline_record["environment"],
        "python_implementation": sys.implementation.name,
        "python_version": list(sys.version_info[:3]),
        "platform": sys.platform,
        "driver": "synthetic-sort-replay-v1",
        "context_sha256": CONTEXT_SHA256,
    }
    environment["fingerprint_sha256"] = hashlib.sha256(_canonical_json(environment)).hexdigest()

    state = {"case_runs": 0}
    snapshot = state.copy()
    start_elapsed = time.perf_counter_ns()
    start_cpu = time.process_time_ns()
    first_run = _run_exercise(state, historical, baseline_record, current_record)
    cpu_ns = time.process_time_ns() - start_cpu
    elapsed_ns = time.perf_counter_ns() - start_elapsed
    after_first_run = state.copy()

    state.clear()
    state.update(snapshot)
    restored = state.copy()
    second_run = _run_exercise(state, historical, baseline_record, current_record)
    repeat_results_match = second_run == first_run
    repeat_state_matches = state == after_first_run

    baseline, current, controls = first_run
    metadata_fields = ("environment", "suite", "harness", "case")
    metadata_matches = all(baseline_record[key] == current_record[key] for key in metadata_fields)
    baseline_matches = baseline["historical"]["agrees_with_record"]
    current_matches = current["historical"]["agrees_with_record"]
    return {
        "context_sha256": CONTEXT_SHA256,
        "environment": environment,
        "readiness": {
            "passed": all(control["passed"] for control in controls.values()),
            "check": "Both fixed sorters ran and the harness accepted and rejected the expected control outputs.",
        },
        "fidelity": {
            "passed": metadata_matches and baseline_matches and current_matches,
            "scope": "CASE-7 outputs and verdicts compared with RUN-1 and RUN-2 in the bundled example.",
            "recorded_metadata_matches": metadata_matches,
            "baseline_matches_record": baseline_matches,
            "current_matches_record": current_matches,
        },
        "baseline": baseline,
        "current": current,
        "controls": controls,
        "suite": {
            "id": "bounded-label-grid-v1",
            "labels": list(_LABELS),
            "minimum_length": 0,
            "maximum_length": 3,
            "cases_per_build": current["suite"]["total"],
            "includes_historical_case_separately": True,
        },
        "resources": {
            "scope": "First execution of both toy builds, their generated suites and the controls.",
            "elapsed_ns": elapsed_ns,
            "process_cpu_ns": cpu_ns,
            "case_runs": after_first_run["case_runs"],
        },
        "snapshot_reset": {
            "passed": restored == snapshot and repeat_results_match and repeat_state_matches,
            "before": snapshot,
            "after_first_run": after_first_run,
            "restored": restored,
            "after_repeat": state.copy(),
            "repeat_results_match": repeat_results_match,
            "repeat_state_matches": repeat_state_matches,
        },
        "debug_trace": _historical_trace(baseline, current),
        "limitations": [
            "The replay models two synthetic builds from one example. Agreement supports only the fixture comparison.",
            "The generated suite covers ordered lists of up to three items from three fixture labels.",
            "The historical coverage record describes the recorded current run. This replay collects case outcomes.",
            "The historical example contains no baseline coverage record or change review.",
            "The reset restores the local case counter. Timing measures the current Python process and may vary.",
        ],
    }
