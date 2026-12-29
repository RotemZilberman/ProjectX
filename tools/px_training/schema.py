"""Validate records against the small part of JSON Schema 2020-12 that ProjectX uses."""
import json
from pathlib import Path
import re

FOLDER = Path(__file__).parent / "schemas"
_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "integer": int, "number": (int, float)}
_KNOWN = {"$schema", "$id", "title", "description", "type", "enum", "pattern", "minLength", "maxLength", "minimum",
          "maximum", "minItems", "maxItems", "items", "required", "properties", "additionalProperties"}


def load(kind):
    if not re.fullmatch(r"[a-z_]{1,40}", kind) or not (FOLDER / (kind + ".schema.json")).is_file():
        raise ValueError(f"Unknown record kind {kind}")
    return json.loads((FOLDER / (kind + ".schema.json")).read_text(encoding="utf-8"))


def problems(value, rule, where="record"):
    """List every violation. An unsupported keyword raises instead of being ignored."""
    if set(rule) - _KNOWN:
        raise ValueError("Unsupported schema keyword " + ", ".join(sorted(set(rule) - _KNOWN)))
    kind = rule.get("type")
    if kind and (not isinstance(value, _TYPES[kind]) or (isinstance(value, bool) and kind != "boolean")):
        return [f"{where} must be {kind}"]
    found = []
    if "enum" in rule and value not in rule["enum"]:
        found.append(f"{where} must be one of " + ", ".join(map(str, rule["enum"])))
    if isinstance(value, str):
        if not rule.get("minLength", 0) <= len(value.strip()) or len(value) > rule.get("maxLength", len(value)):
            found.append(f"{where} has an invalid length")
        if "pattern" in rule and not re.search(rule["pattern"], value):
            found.append(f"{where} has an invalid format")
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        if not rule.get("minimum", value) <= value <= rule.get("maximum", value):
            found.append(f"{where} is out of range")
    elif isinstance(value, list):
        if not rule.get("minItems", 0) <= len(value) <= rule.get("maxItems", len(value)):
            found.append(f"{where} has an invalid number of items")
        for number, item in enumerate(value):
            found += problems(item, rule.get("items", {}), f"{where}[{number}]")
    elif isinstance(value, dict):
        fields = rule.get("properties", {})
        found += [f"{where} needs {name}" for name in rule.get("required", []) if name not in value]
        for name, item in value.items():
            if name in fields:
                found += problems(item, fields[name], f"{where}.{name}")
            elif rule.get("additionalProperties") is False:
                found.append(f"{where} has the unknown field {str(name)[:40]}")
    return found


def check(value, kind):
    found = problems(value, load(kind), kind)
    if found:
        raise ValueError("Invalid record. " + ". ".join(found[:5]))
    return value
