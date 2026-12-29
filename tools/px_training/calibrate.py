"""Score audit agents on labelled cases. Small samples are reported with their uncertainty."""
from math import sqrt
import re

ANSWERS = ("flaw", "no_flaw", "abstain", "error")
MINIMUM = 30  # Cases per arm before a role may be used as a filter. A project choice, not a published threshold.


def wilson(hits, total, z=1.959964):
    """95% Wilson score interval, or None without cases."""
    if not total:
        return None
    rate, square = hits / total, z * z
    centre = (rate + square / (2 * total)) / (1 + square / total)
    half = z * sqrt(rate * (1 - rate) / total + square / (4 * total * total)) / (1 + square / total)
    return [round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)]


def _rate(hits, total):
    return {"hits": hits, "total": total, "rate": round(hits / total, 4) if total else None, "interval": wilson(hits, total)}


def load(data):
    """Check a case list. Vulnerable cases need a matched fixed case, so guessing 'flaw' cannot score well."""
    if not isinstance(data, dict) or set(data) != {"schema_version", "cases"} or data["schema_version"] != 1:
        raise ValueError("Unsupported calibration set")
    seen, pairs = {}, {}
    for case in data["cases"]:
        if (not isinstance(case, dict) or set(case) != {"id", "pair", "truth", "origin", "public_since", "file"}
                or not all(isinstance(case[k], str) and case[k] for k in ("id", "pair", "truth", "origin", "file"))
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,60}", case["id"])):
            raise ValueError("Each case needs id, pair, truth, origin, public_since and file")
        if case["truth"] not in ("flaw", "no_flaw") or case["origin"] not in ("seeded", "public"):
            raise ValueError("Unknown truth or origin")
        if (case["origin"] == "public") != bool(re.fullmatch(r"\d{4}-\d\d-\d\d", case["public_since"] or "")):
            raise ValueError("Public cases need the disclosure date. Seeded cases have none")
        if case["id"] in seen:
            raise ValueError("Repeated case " + case["id"])
        seen[case["id"]] = case
        pairs.setdefault(case["pair"], []).append(case["truth"])
    if any(sorted(truths) != ["flaw", "no_flaw"] for truths in pairs.values()):
        raise ValueError("Every pair needs one flawed and one fixed case")
    return seen


def score(cases, answers):
    """Each answer is {case, trial, answer}. A case counts once per arm, by the majority of its trials."""
    grouped = {name: [] for name in cases}
    seen = set()
    for row in answers:
        key = row["case"], row["trial"]
        if row["case"] not in cases or row["answer"] not in ANSWERS or key in seen:
            raise ValueError("Unknown case, unknown answer or repeated trial")
        seen.add(key)
        grouped[row["case"]].append(row["answer"])
    verdict = {}
    for name, given in grouped.items():
        best = [a for a in ANSWERS if given.count(a) * 2 > len(given)]
        verdict[name] = best[0] if best else "abstain"  # A split vote is an abstention.
    flawed = [n for n, c in cases.items() if c["truth"] == "flaw"]
    fixed = [n for n, c in cases.items() if c["truth"] == "no_flaw"]
    caught = [n for n in flawed if verdict[n] == "flaw"]
    false = [n for n in fixed if verdict[n] == "flaw"]
    decided = [n for n in cases if verdict[n] in ("flaw", "no_flaw")]
    pairs = {}
    for name, case in cases.items():
        pairs.setdefault(case["pair"], []).append(verdict[name] == case["truth"])
    trials = [len(v) for v in grouped.values()]
    result = {
        "recall": _rate(len(caught), len(flawed)), "false_positive_rate": _rate(len(false), len(fixed)),
        "precision": _rate(len(caught), len(caught) + len(false)),
        "pairs_correct": _rate(sum(map(all, pairs.values())), len(pairs)),
        "coverage": _rate(len(decided), len(cases)),
        "found_in_any_trial": _rate(sum("flaw" in grouped[n] for n in flawed), len(flawed)),
        "unstable_cases": sorted(n for n, v in grouped.items() if len(set(v)) > 1),
        "errors": sum(v.count("error") for v in grouped.values()), "trials_per_case": [min(trials, default=0), max(trials, default=0)],
        "missed": sorted(set(flawed) - set(caught)), "false_alarms": sorted(false),
    }
    limits = []
    if min(len(flawed), len(fixed)) < MINIMUM:
        limits.append(f"Fewer than {MINIMUM} cases per arm. Use this as a smoke test only.")
    if min(trials, default=0) < 3:
        limits.append("Fewer than three trials for some cases, so stability is unknown.")
    if any(c["origin"] == "public" for c in cases.values()):
        limits.append("Public cases may appear in a model's training data. Compare them with the seeded cases.")
    return {**result, "usable_as_filter": min(len(flawed), len(fixed)) >= MINIMUM and min(trials, default=0) >= 3, "limits": limits}


def by_origin(cases, answers):
    """Report seeded and public cases apart, because public ones may be memorised."""
    result = {"all": score(cases, answers)}
    for origin in ("seeded", "public"):
        part = {n: c for n, c in cases.items() if c["origin"] == origin}
        if part and len(part) < len(cases):
            result[origin] = score(part, [a for a in answers if a["case"] in part])
    return result
