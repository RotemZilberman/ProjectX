"""Settle one lead on the running emulator: look, correct the input, look again, and then prove it.

The agent proposes one typed step at a time. The supervisor runs it in the lab and returns what really happened.
"""
import json
import re

from . import audit, auditor, elf, lab, sinks, stages, store

ROUNDS, SHOWN = 16, 5
OPEN = ("partial", "reached", "not_reached", "unsettled")  # Results that a second model looks at once more.
TESTABLE = ("ready", "lead", "disputed", "needs_evidence")
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _places(target, settings, item, indexes):
    """Addresses that the static export already knows. The live run corrects or replaces them."""
    wanted, root, found = item["body"]["root_function"].rpartition("::")[2], target / settings["shipped_root"], []
    names = {r["body"]["file"] for r in item["attached"] if r["kind"] == "reach" and "file" in r["body"]} | set(settings["service_files"])
    for name in sorted(names):
        path = root / name
        index = indexes.get(stages._sha(path)) if path.is_file() else None
        if index is None:
            continue
        shift = elf.load_address(path.read_bytes()) - int(index["meta"]["image_base"], 16)
        for row in index["functions"]:
            if row["name"].rpartition("::")[2] == wanted:
                found.append(f"{name}+{int(row['entry'], 16) + shift:#x} is the start of {wanted}")
                found += [f"{name}+{int(call['at'], 16) + shift:#x} calls {imported['name']}" for imported in index["imports"]
                          for call in imported["calls"] if call["caller"] == row["entry"]]
    return found[:40]


def _first(item, settings):
    """Before any model is asked: do normal requests reach the function and its risky call, and from where?"""
    points = [{"name": "function", "at": "fn:" + item["body"]["root_function"].rpartition("::")[2]}]
    points += [{"name": f"sink-{n}", "at": "sym:" + word} for n, word in enumerate(
        [w for w in dict.fromkeys(_WORD.findall(item["body"]["sink"])) if w in sinks.NAMES][:2])]
    return {"question": "Do normal requests reach the function and its risky call?", "state": settings["states"][0],
            "requests": settings["baseline"], "breakpoints": points}


def _load(path, digest):
    if path.is_file():
        state = json.loads(path.read_text(encoding="utf-8"))
        if state["adapter"] == digest:
            return state
    return {"adapter": digest, "turns": 0, "history": [], "best": None, "result": None, "tries": 1, "line": None}


def details(target, ident):
    """The saved state of one lead: its result, the watched line and what stopped the input."""
    path = target / "work/debug" / f"{ident}.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def _diagnose(history):
    """Why is a lead not proven? Nothing here says that the code is safe."""
    looked, hits, ours, split = False, False, False, None
    for row in history:
        seen = row.get("observed")
        if seen:
            events = [e for e in seen.get("requests", {}).get("events", []) if e["kind"] == "hit"]
            # The first look sends only normal requests, so it says nothing about the attack.
            looked = looked or row["step"] > 1
            hits, ours = hits or bool(events), ours or any(e.get("has_our_input") for e in events)
            split = seen["first_difference"] if isinstance(seen.get("first_difference"), dict) else split
        line = row.get("proof", {}).get("line")
        if line:
            looked, hits, ours = True, hits or line["attack"]["reached"], ours or line["attack"]["our_input"]
    if not looked:
        return "unsettled", "The line was never watched during an attack, so nothing is known", split
    if ours or hits:
        return "reached", "The code ran" + (" with our input" if ours else ", but our input was not seen in it") + ". The effect did not follow", split
    return "not_reached", "No attack reached the code. Another route, setting or login may be needed", split


def finished(target, ident):
    path = target / "work/debug" / f"{ident}.json"
    try:
        return _load(path, lab.adapter(target)["digest"])["result"]
    except ValueError:
        return None


def settle(session, ident, model, rounds=ROUNDS, stop=None, again=False):
    """Return proven, partial, reached, not_reached, unsettled, lab_error, or the reason why the loop paused. A paused loop continues where it was."""
    target, settings = session.target, lab.adapter(session.target)
    with store.database(store.WORK) as db:
        item = lab._lead(db, session.name, ident)
    if item["state"] not in TESTABLE:
        raise ValueError(f"{ident} is {item['state'].replace('_', ' ')}. Test a lead after its check")
    body = item["body"]
    if any(stages._sha(target / e["path"]) != e["sha256"] for e in body["evidence"]):
        raise ValueError(f"A file cited by {ident} changed. Record the lead again from the current code")
    folder = target / "work/debug"
    if folder.resolve() != folder:
        raise ValueError("Linked debug directory")
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = folder / f"{ident}.json"
    state = _load(path, settings["digest"])

    def save(**change):
        state.update(change)
        store.publish(path, json.dumps(state, indent=1) + "\n")

    def tell(step, **row):
        state["history"].append({"step": len(state["history"]) + 1, "you_asked": step, **row})
        print(f"   {ident} step {len(state['history'])}: " + str(row.get("refused") or row.get("proof", {}).get("outcome") or row.get("problem") or "observed")[:160], flush=True)

    def look(step):
        try:
            tell(step, observed=_short(lab.observe(session.name, ident, step)))
        except ValueError as error:
            tell(step, **{"lab_problem" if str(error).startswith("Run ") else "refused": str(error)[:400]})

    if again and state["result"] in OPEN:  # A fresh start for another model. It still sees the last observations.
        save(turns=0, result=None, tries=state["tries"] + 1)
    if state["result"]:
        return state["result"]
    indexes = lab.exports(target)
    claim = {k: body[k] for k in ("title", "cwe", "invariant", "root_function", "source", "sink", "path", "guards")}
    facts = {"lab": lab.describe(target), "known_places": _places(target, settings, item, indexes), "goal": lab.goal(body["cwe"])}
    if not state["history"]:
        look(_first(item, settings))
        save()
    while state["turns"] < rounds:
        if stop and stop():
            return "deadline"
        if [("lab_problem" in h) for h in state["history"][-3:]] == [True] * 3:
            return "lab_error"  # The lab is broken, which says nothing about the lead. It is tried again after a repair.
        answer = auditor.task(session, "px-debug", model, auditor._specs(target, body["evidence"]), claim,
                              {**facts, "steps_left": rounds - state["turns"], "proven_so_far": state["best"]}, parent=ident,
                              trial=state["turns"] + 1000 * (state["tries"] - 1), observed=state["history"][-SHOWN:])
        if answer["outcome"] in (*stages.STOPPED, "failed", "timed_out", "interrupted"):
            return answer["outcome"] if answer["outcome"] in stages.STOPPED else "failed"
        if answer["outcome"] not in ("saved", "reused"):
            tell(None, problem="Your last answer was not usable: " + str(answer["detail"]))
        else:
            with store.database(store.WORK) as db:
                row = next(r for r in audit.records(db, session.name) if r["ident"] == answer["records"][0])
            if row["kind"] == "experiment":
                look(row["body"])
            else:
                try:
                    done = lab.prove(session.name, ident, row["ident"])
                    tell(row["body"], proof={k: done[k] for k in ("outcome", "reason", "level", "hits", "attempts", "negative_control", "positive_control", "line")})
                    if done["outcome"] == "confirmed" and done["environment"] == "shipped":
                        if done["level"] >= (state["best"] or "R0"):
                            state["line"] = done["line"]
                        state["best"] = max(state["best"] or "R0", done["level"])
                except ValueError as error:
                    tell(row["body"], **{"lab_problem" if str(error).startswith("Run ") else "refused": str(error)[:400]})
        save(turns=state["turns"] + 1)
        if state["best"] == "R5":
            break
    result, why, split = _diagnose(state["history"])
    if state["best"] == "R5":
        result, why = "proven", lab.goal(body["cwe"])["success"]
    elif state["best"] == "R4":
        result, why = "partial", "The fault was seen, but not its full effect: " + lab.goal(body["cwe"])["success"]
    save(result=result, why=why, stopped_at=split)
    return result


def _short(found):
    """Keep an observation small enough for a small model, and say what was left out."""
    for part in ("compare", "requests"):
        for event in found.get(part, {}).get("events", []):
            if len(event.get("trace", [])) > 120:
                cut = len(event["trace"]) - 120
                event["trace"] = [*event["trace"][:60], f"… {cut} lines left out …", *event["trace"][-60:]]
            for row in event.get("arguments", []):
                row["value"] = hex(row["value"])
    text = json.dumps(found)
    if len(text) > 24_000:
        for part in ("compare", "requests"):
            for event in found.get(part, {}).get("events", []):
                if event.pop("trace", None):
                    event["trace_left_out"] = "Too long. Trace fewer steps, or rely on first_difference"
    return found
