"""CVSS v4.0 scoring. cvss4-data.json holds FIRST's tables with their licence and source commit."""
from fractions import Fraction
from functools import lru_cache
import json
from pathlib import Path

BASE = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
DEFAULTS = {"E": "A", "CR": "H", "IR": "H", "AR": "H"}
RATINGS = ((Fraction(9), "critical"), (Fraction(7), "high"), (Fraction(4), "medium"), (Fraction(1, 10), "low"))
# A starting point for the reviewer, taken from the recorded exposure. The impact metrics are never guessed.
EXPOSURE = {"preauth-remote": "AV:N/PR:N", "adjacent": "AV:A/PR:N", "postauth-remote": "AV:N/PR:L",
            "local-ipc": "AV:L/PR:L", "physical": "AV:P/PR:N"}


@lru_cache(maxsize=1)
def _data():
    return json.loads((Path(__file__).parent / "cvss4-data.json").read_text(encoding="utf-8"))


def parse(vector):
    """Read a vector strictly. Metrics must be known, unique and in the specified order."""
    known = {m["metric"]: m["values"] for m in _data()["metrics_in_mandatory_order"]}
    order, prefix, metrics, last = list(known), "CVSS:4.0/", {}, -1
    if not isinstance(vector, str) or not vector.startswith(prefix):
        raise ValueError("A CVSS v4.0 vector starts with CVSS:4.0/")
    for part in vector[len(prefix):].split("/"):
        name, _, value = part.partition(":")
        if name not in known or value not in known[name]:
            raise ValueError(f"Unknown CVSS metric {part[:20]}")
        if order.index(name) <= last:
            raise ValueError(f"CVSS metric {name} is repeated or out of order")
        last = order.index(name)
        metrics[name] = value
    missing = [name for name in BASE if name not in metrics]
    if missing:
        raise ValueError("The CVSS vector lacks " + ", ".join(missing))
    return metrics


def _effective(metrics):
    result = {}
    for name in _data()["severity_levels_order"]:
        value = metrics.get("M" + name, "X")
        value = metrics.get(name, "X") if value == "X" else value
        result[name] = DEFAULTS[name] if value == "X" else value
    return result


def _macro(m):
    easy = [m["AV"] == "N", m["PR"] == "N", m["UI"] == "N"]
    eq1 = 0 if all(easy) else 1 if any(easy) and m["AV"] != "P" else 2
    eq2 = 0 if (m["AC"], m["AT"]) == ("L", "N") else 1
    eq3 = 0 if (m["VC"], m["VI"]) == ("H", "H") else 1 if "H" in (m["VC"], m["VI"], m["VA"]) else 2
    eq4 = 0 if "S" in (m["SI"], m["SA"]) else 1 if "H" in (m["SC"], m["SI"], m["SA"]) else 2
    needs = (("CR", "VC"), ("IR", "VI"), ("AR", "VA"))
    eq6 = 0 if any(m[a] == m[b] == "H" for a, b in needs) else 1
    return [eq1, eq2, eq3, eq4, "APU".index(m["E"]), eq6]


def _distance(m, group, level):
    """Count severity steps from the matching highest vector of this level."""
    levels = _data()["severity_levels_order"]
    for text in _data()["max_composed"][group][level]:
        highest = dict(part.split(":") for part in text.split("/"))
        steps = [levels[name].index(m[name]) - levels[name].index(value) for name, value in highest.items()]
        if min(steps) >= 0:
            return sum(steps)
    raise ValueError("CVSS data has no highest vector for this combination")


def score(vector):
    metrics = parse(vector)
    m, table = _effective(metrics), _data()["lookup"]
    if all(m[name] == "N" for name in BASE[5:]):
        value, macro = Fraction(0), None
    else:
        eq = _macro(m)
        macro = "".join(map(str, eq))

        def lower(*positions):
            key = "".join(str(v + (i in positions)) for i, v in enumerate(eq))
            return Fraction(str(table[key])) if key in table else None

        if eq[2] == eq[5] == 0:
            joint = max(lower(5), lower(2))
        else:
            joint = lower(5) if eq[5] == 0 else lower(2)
        value = Fraction(str(table[macro]))
        # EQ5 has one step only, so its distance is always zero, but it still counts in the mean.
        groups = [("eq1", str(eq[0]), lower(0)), ("eq2", str(eq[1]), lower(1)), ("eq3eq6", f"{eq[2]}{eq[5]}", joint),
                  ("eq4", str(eq[3]), lower(3)), ("eq5", str(eq[4]), lower(4))]
        drops = [0 if group == "eq5" else (value - below) * _distance(m, group, level) / _data()["max_severity"][group][level]
                 for group, level, below in groups if below is not None]
        if drops:
            value -= Fraction(sum(drops)) / len(drops)
        value = min(max(value, Fraction(0)), Fraction(10))
    tenths = int(value * 10 + Fraction(1, 2))  # Exact half-up rounding, unlike binary floating point.
    rounded = Fraction(tenths, 10)
    threat, environment = metrics.get("E", "X") != "X", any(
        metrics.get(n["metric"], "X") != "X" for n in _data()["metrics_in_mandatory_order"] if n["group"] == "environmental")
    return {"vector": vector, "score": tenths / 10, "macrovector": macro,
            "severity": next((name for limit, name in RATINGS if rounded >= limit), "none"),
            "nomenclature": "CVSS-B" + "T" * threat + "E" * environment}
