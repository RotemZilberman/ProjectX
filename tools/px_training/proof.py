"""Collect what a vendor needs to reproduce one proven lead, and check that nothing is missing."""
import json
import re

from . import lab, scope, screen, stages, store


def _folder(target, lead):
    folder = target / "proof" / lead
    if folder.parent.resolve() != folder.parent or folder.resolve() != folder:
        raise ValueError("Linked proof directory")
    return folder


def _proof(item):
    rows = [r["body"] for r in item["attached"] if r["kind"] == "verification" and r["producer"] == "px-lab"]
    good = [r for r in rows if r["outcome"] == "confirmed" and r["environment"] == "shipped"]
    return (max(good, key=lambda r: r["level"]) if good else None), [r for r in rows if r["environment"] == "patched"]


def _deviations(target):
    """List lab patches. Each one must be explained in a note next to it or in the target's own records."""
    folder, rows = target / "run/patches", []
    notes = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in
                      [target / "EMULATION.md", target / "ATTEMPTS.md", *sorted(folder.glob("*.md"))] if p.is_file())
    for path in sorted(folder.rglob("*")):
        if path.is_file() and not path.is_symlink() and path.suffix != ".md":
            rows.append((str(path.relative_to(target)), stages._sha(path), path.name in notes))
    return rows


def _line(best):
    """What the debugger saw at the flawed line during the attack."""
    line = best.get("line")
    if not line:
        return []
    rows = ["", "## The flawed line, seen live", "", f"The debugger stopped at `{line['at']}` while the attack ran.", ""]
    for title, part in (("Normal request", line["normal"]), ("Attack", line["attack"])):
        rows.append(f"- **{title}:** " + ("reached" if part["reached"] else "not reached") + (", with our input" if part["our_input"] else ""))
        rows += [f"  - `{a['register']}` = {a['value']}" + (" `" + re.sub(r"[^ -_a-~]", ".", a["text"]) + "`" if "text" in a else "") for a in part.get("arguments", [])]
        rows += [f"  - Called from `{x}`" for x in part.get("called_from", [])]
        rows += [f"  - Then {s['signal']} at {s['at']}" for s in part.get("signals", [])]
    return rows


def _report(item, best, patched):
    body = item["body"]
    level = {"R3": "Our input was seen at the sink. The violation itself was not observed.",
             "R4": "The fault was observed on the shipped build. Its full effect was not shown.",
             "R5": "The effect was shown end to end on the shipped build. " + lab.goal(item["cwe"])["success"] + "."}.get(best["level"], "The code was reached.")
    lines = [f"# {body['title']}", "", "> Draft built from records. Replace every <…>, then have someone else reproduce it from this text alone.", "",
             "- **Product and version:** <product, exact version, download page>", f"- **Weakness:** {item['cwe']}",
             "- **Severity estimate:** " + (f"`{item['cvss']['vector']}` ({item['cvss']['score']})" if item["cvss"] else "<score it first>"),
             f"- **Attacker position:** {best['exposure']}", "- **What the attacker gains:** <the effect that they could not have before>",
             "- **Known-issue search:** <where you looked, when, and what you found>", "", "## Cause", "", body["invariant"], ""]
    lines += [f"{n}. {step}" for n, step in enumerate(body["path"], 1)] + [""]
    lines += [f"- `{e['path']}:{e['line']}` in a file with SHA-256 `{e['sha256']}`" for e in body["evidence"]]
    lines += _line(best) + ["", "## Reproduce", "", "Use only a device or emulator that you own.", "",
              "1. Start the affected build in its default configuration.", "2. Send the control and note the normal result: `python3 replay.py recipe.json --part control --host <address>`",
              "3. Send the trigger: `python3 replay.py recipe.json --host <address>`", f"4. Expected effect: {best['oracle'].replace('-', ' ')}. <Describe what to look at.>", "",
              "## Observed in our lab", "", f"- {level}", f"- {best['hits']} of {best['attempts']} runs from a clean start. The control stayed {best['negative_control']}.",
              f"- Measured {'without' if best['debugger_free'] else 'with'} a debugger, in an emulated copy of the shipped files.",
              "- " + (f"Patched build: {patched[-1]['outcome'].replace('_', ' ')}." if patched else "No patched build was available to compare."),
              "- Stand-ins that ran beside the shipped code: " + (", ".join(best.get("stand_ins", [])) or "none") + ".",
              "- Changes made for the lab are listed in DEVIATIONS.md.", "", "## Not shown", "", "<Effects that seem possible but were not demonstrated.>", "",
              "## Suggested fix", "", "<The missing check, and where it belongs.>", "", "## Method", "", "<Tools, versions and any AI assistance.>", ""]
    return "\n".join(lines)


def build(project, lead):
    scope.require(store.ROOT, project)
    target = scope.workspace(store.ROOT, project)
    with store.database(store.WORK) as db:
        item = lab._lead(db, project, lead)
    best, patched = _proof(item)
    if best is None:
        raise ValueError(f"{lead} has no confirmed lab run on the shipped build")
    plan = next(r["body"] for r in item["attached"] if r["ident"] == best["plan"])
    settings, folder = lab.adapter(target), _folder(target, lead)
    (folder / "runs").mkdir(mode=0o700, parents=True, exist_ok=True)
    texts = {"recipe.json": json.dumps({"plan": plan, "ports": {k: v["port"] for k, v in settings["endpoints"].items()},
                                       "protocols": {k: v["protocol"] for k, v in settings["endpoints"].items()}}, indent=1) + "\n",
             "replay.py": lab.SENDER.read_text(encoding="utf-8")}
    for row in [best, *patched[-1:]]:
        source = target / row["log"]
        if stages._sha(source) != row["log_sha256"]:
            raise ValueError(f"The saved log of run {row['run']} changed")
        texts[f"runs/{row['run']}.json"] = source.read_text(encoding="utf-8")
    texts["DEVIATIONS.md"] = "# Lab changes\n\n" + ("".join(
        f"- `{name}` (SHA-256 `{digest}`): {'explained in the target records' if known else 'NOT EXPLAINED'}. Touches this path: <yes or no, and why>\n"
        for name, digest, known in _deviations(target)) or "None recorded.\n")
    kept = []
    for name in ("REPORT.md", "DEVIATIONS.md"):  # A person edits these two.
        if (folder / name).exists():
            texts.pop(name, None)
            kept.append(name)
    if "REPORT.md" not in kept:
        texts["REPORT.md"] = _report(item, best, patched)
    for name, text in texts.items():
        store.publish(folder / name, text)
    files = {str(p.relative_to(folder)): stages._sha(p) for p in sorted(folder.rglob("*")) if p.is_file() and p.name not in ("manifest.json", "REPORT.md", "DEVIATIONS.md")}
    store.publish(folder / "manifest.json", json.dumps({
        "lead": lead, "level": best["level"], "run": best["run"], "boot": best["boot"], "build_sha256": best["build"], "covers_sha256": best["covers_sha256"],
        "adapter_sha256": settings["digest"], "files": files, "built": store.now()}, indent=1) + "\n")
    return {"folder": str(folder.relative_to(target)), "kept": kept, "missing": check(project, lead)}


def check(project, lead, db=None):
    """List what is missing. An empty list means complete, not correct. Pass db if the journal is already open."""
    if db is None:
        with store.database(store.WORK) as opened:
            return check(project, lead, opened)
    target = scope.workspace(store.ROOT, project)
    folder = _folder(target, lead)
    best, _ = _proof(item := lab._lead(db, project, lead))
    if best is None:
        return ["No confirmed lab run on the shipped build"]
    if not (folder / "manifest.json").is_file():
        return ["The package is not built"]
    missing, manifest = [], json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    if best["level"] != "R5":
        missing.append(f"Proof stops at {best['level']}. Still to show: {lab.goal(item['cwe'])['success']}")
    if manifest["run"] != best["run"]:
        missing.append("A better run exists. Build the package again")
    for name, digest in manifest["files"].items():
        path = folder / name
        if path.is_symlink() or not path.is_file() or stages._sha(path) != digest:
            missing.append(f"{name} is missing or changed")
    if lab.adapter(target)["digest"] != manifest["adapter_sha256"]:
        missing.append("The lab adapter changed after this proof")
    for name in ("REPORT.md", "DEVIATIONS.md"):
        text = (folder / name).read_text(encoding="utf-8") if (folder / name).is_file() else "<missing>"
        gaps = re.findall(r"<[a-zA-Z][^>\n]*>", text)
        missing += [f"{name} still has {gap[:60]}" for gap in gaps]
        if "NOT EXPLAINED" in text:
            missing.append("A lab change is not explained")
    if item["cvss"] is None:
        missing.append("No severity estimate is recorded")
    for path in sorted(folder.rglob("*")):
        if path.is_symlink():
            missing.append(f"{path.name} is a link")
        elif path.is_file() and screen.text(path.name, path.read_text(encoding="utf-8", errors="replace")):
            missing.append(f"{path.relative_to(folder)} contains a likely secret")
    return missing
