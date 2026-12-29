"""Local project evidence workflow. Task descriptions and reports are data only."""
from . import documents, history, originals, provenance, reports, runrecords, scope, screen, store
from .scheduler import Job


NOTES = documents.NOTES
STAGES = ("intake", "history", "documents", "exports", "lab", "review")
STOPS = ("intake", "exports", "lab", "review")
DOCUMENT_TYPES = {"research": "RECON", "emulation": "EMULATION", "attempts": "ATTEMPTS", "debug": "DEBUG"}
REQUIREMENTS = (*DOCUMENT_TYPES, "originals", "ida", "tests", "coverage", "runs", "static")


def initialize(name):
    target = scope.workspace(store.ROOT, name)
    for relative in ("orig", "work/logs", "work/reports", "src", "run/patches"):
        folder = target / relative
        if folder.resolve() != folder:
            raise ValueError("Linked workspace directory")
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    for note in ("SCOPE", *NOTES):
        path = target / (note + ".md")
        if not path.exists() and not path.is_symlink():
            with path.open("x", encoding="utf-8") as stream:
                stream.write(documents.template(note, name))
    return {"project": name, "scope": str(target / "SCOPE.md"),
            "reports": str(target / "work/reports"), "next": f"Complete SCOPE.md, then tools/px-run.sh run {name}"}


def configuration(name, task, lab, required=(), stages=()):
    digest = scope.require(store.ROOT, name)
    scope.active(scope.workspace(store.ROOT, name))
    if screen.text("task", task):
        raise ValueError("The task looks like it contains a secret")
    if not task.strip() or len(task) > 300 or not task.isprintable():
        raise ValueError("Use a single line of 1–300 characters for the task")
    if lab not in ("off", "local", "free"):
        raise ValueError("Unknown lab check mode")
    if set(required) - set(REQUIREMENTS):
        raise ValueError("Unknown evidence requirement")
    return {"project": name, "scope_digest": digest, "task": task, "lab": lab,
            "required": sorted(set(required)), "stages": list(stages)}


def _snapshot(config):
    name = config["project"]
    scope.require(store.ROOT, name, config["scope_digest"])
    target = scope.workspace(store.ROOT, name)
    folder = target / "work/reports"
    exports = reports.collect(folder)
    entries, digest = provenance.load(folder)
    return {"documents": documents.review(target), "exports": provenance.attach(exports, entries),
            "provenance_sha256": digest, "originals": originals.review(target)}


def _hashes(snapshot):
    inputs = {name: doc.get("sha256") for name, doc in snapshot["documents"].items()}
    for doc in snapshot["documents"].values():
        inputs.update({name: source.get("sha256") for name, source in doc.get("sources", {}).items()})
    inputs.update({"work/reports/" + row["file"]: row["sha256"] for row in snapshot["exports"]})
    inputs.update(snapshot["originals"]["files"])
    if snapshot["provenance_sha256"]:
        inputs["work/reports/" + provenance.FILE] = snapshot["provenance_sha256"]
    return inputs


def _history(db, run, config, current, notes):
    key = config["project"], config["scope_digest"]
    earlier = history.runs(db, *key, before=run)
    result = {"previous": None, "changed": [], "completed_runs": len(earlier),
              "corrections": config["corrections"],
              "stale": history.stale_sources(db, run, *key, current, notes)}
    if earlier:
        last = store.results(db, earlier[-1])["intake"]["inputs"]
        result["previous"] = earlier[-1]
        result["changed"] = [k for k in sorted(last.keys() | current.keys()) if last.get(k) != current.get(k)]
    return result


def records(name):
    """Report the state of each note without creating a run."""
    scope.require(store.ROOT, name)
    rows = documents.review(scope.workspace(store.ROOT, name))
    return {"records": {file: {k: row[k] for k in ("state", "unfilled", "reported_status") if k in row}
                        for file, row in rows.items()},
            "findings": [x for row in rows.values() for x in row.get("findings", [])] + documents.contradictions(rows)}


def _lab(db, mode):
    if mode == "off":
        return {"mode": mode}
    from . import validate
    result = validate.run(db, no_inference=mode == "local")
    return {"mode": mode, "run": result["run"], "bundle": result["bundle"]["digest"],
            "state": result["review"]["state"], "opencode": result["opencode"],
            "teaching_cpu": result["teaching_cpu"], "scores": result["benchmark_scores"]}


def _review_documents(data, required):
    rows, issues = data["documents"], []
    for row in rows.values():
        issues += row.get("findings", [])
    issues += documents.contradictions(rows)
    issues += [f"{item['document']} predates a change to {item['source']}, first reviewed in run {item['since']}."
               for item in data["history"]["stale"]]
    status = rows["EMULATION.md"].get("reported_status", "unknown")
    if "emulation" in required and status != "RUNNING_VERIFIED":
        issues.append(f"The declared emulation status is {status}, not RUNNING_VERIFIED.")
    supplied = {key for key, note in DOCUMENT_TYPES.items() if rows[note + ".md"]["state"] == "complete"}
    for key in required:
        row = rows[DOCUMENT_TYPES[key] + ".md"] if key in DOCUMENT_TYPES else {}
        if row.get("state") == "partial":
            issues.append(f"{DOCUMENT_TYPES[key]}.md is partial. Complete " + ", ".join(row["unfilled"]) + ".")
    return issues, supplied


def _review_exports(exports, required):
    """Judge summaries and list the evidence categories they supply."""
    issues, notes, supplied, suites, builds = [], [], set(), {}, {}
    for item in exports:
        counts, origin = item["counts"], item["provenance"]
        if origin["state"] != "recorded":
            reason = {"missing": "No provenance is recorded", "stale": "The file changed after provenance was recorded",
                      "conflict": "The recorded tool version differs from the export"}[origin["state"]]
            issues.append(f"{reason} for {item['file']}.")
        build = origin.get("build")
        if item["format"] in ("junit.xml", "pytest.json"):
            category = "tests"
            if not counts.get("passed") or any(counts.get(k) for k in
                    ("error", "failed", "xpassed", "unsuccessful_exit")):
                issues.append(f"Check test results in {item['file']}.")
            stem = item["file"].removesuffix("." + item["format"])
            found = reports.comparable(counts)
            if suites.setdefault(stem, {}).setdefault(build, found) != found:
                issues.append(f"Test summaries disagree for {stem}.")
        elif item["format"] == "run.json":
            category = "runs"
            build = item["record"]["build"]
        elif item["format"] == "sarif.json":
            category = "static"
            if counts["unsuccessful_runs"] or not counts["rules"]:
                issues.append(f"{item['file']} does not show that its rules ran successfully.")
            if counts["results"]:
                notes.append(f"{item['file']} lists {counts['results']} unreviewed tool results. They are not confirmed defects.")
        else:
            category = "ida" if item["format"].startswith("ida.") else "coverage"
        issues += [f"{s['path']}:{s['line']} may contain a secret ({s['rule']}, SHA-256 {s['sha256'][:12]})."
                   for s in item["secrets"]]
        supplied.add(category)
        builds.setdefault(category, set()).add(build)
    for stem, found in suites.items():
        if len(found) > 1:
            notes.append(f"Reports named {stem} cover different or unrecorded builds and were not compared.")
    wanted = [builds[key] for key in required if key in builds]
    if len(wanted) > 1 and not set.intersection(*wanted) - {None}:
        issues.append("The required tool reports do not share one recorded build.")
    return issues, notes, supplied


def _review(data):
    from . import stages
    required = data["intake"]["required"]
    document_issues, documented = _review_documents(data, required)
    export_issues, notes, exported = _review_exports(data["exports"], required)
    run_issues, run_notes, comparisons = runrecords.review([x for x in data["exports"] if "record" in x])
    stage_issues, stage_notes = stages.findings(data["intake"]["stages"])
    files = data["intake"]["originals"]
    supplied = documented | exported | ({"originals"} if files["files"] and not files["findings"] else set())
    issues = document_issues + files["findings"] + export_issues + run_issues + stage_issues
    notes += run_notes + stage_notes
    if not data["exports"] and not any(row["state"] in ("partial", "complete") for row in data["documents"].values()):
        issues.insert(0, "Only blank or unedited records are available.")
    issues += [f"Missing required evidence for {name}." for name in required if name not in supplied]
    if data["lab"].get("state", "draft") != "draft":
        issues.append("The requested synthetic lab check needs review.")
    return {"state": "needs_review" if issues else "draft", "issues": issues, "notes": notes, "comparisons": comparisons,
            "supplied": sorted(supplied)}


def jobs(db, run, config, data):
    snapshot = _snapshot(config)
    hashes = _hashes(snapshot)
    intake = {"project": config["project"], "scope_digest": config["scope_digest"],
              "task": config["task"], "required": config["required"], "inputs": hashes,
              "stages": config["stages"], "originals": snapshot["originals"]}
    if data.get("intake", intake) != intake:
        raise ValueError("Project records changed since checkpoint. Start a new run.")

    def review():
        if _snapshot(config) != snapshot:
            raise ValueError("Project records changed during review. Start a new run.")
        return _review(data)

    return {
        "intake": Job((), lambda: intake),
        "history": Job(("intake",), lambda: _history(db, run, config, hashes, snapshot["documents"])),
        "documents": Job(("intake",), lambda: snapshot["documents"]),
        "exports": Job(("intake",), lambda: snapshot["exports"]),
        "lab": Job(("documents", "exports"), lambda: _lab(db, config["lab"])),
        "review": Job(("lab", "history"), review),
    }


def report(run, data):
    intake, past, review = data["intake"], data["history"], data["review"]
    lines = [f"# ProjectX evidence review for {intake['project']}", "",
             f"Run `{run}` · **{review['state']}**", "", "Task recorded by the operator", "",
             "    " + intake["task"], "",
             "This review summarizes supplied records. It does not certify a build or verify a live system.",
             "", "Required evidence — " + (", ".join(intake["required"]) or "no specific categories"),
             "", "Supplied evidence — " + (", ".join(review["supplied"]) or "none"),
             "", "## Review findings", ""]
    lines += ["- " + x for x in review["issues"]] or ["No blocking issues in the imported summaries."]
    lines += ["- Note — " + x for x in review["notes"]]
    if intake["stages"]:
        lines += ["", "## Agent stages", "", "| Stage | Pass | Outcome | Model | Tokens | Reported cost |", "|---|---|---|---|---|---|"]
        for row in intake["stages"]:
            cost = "—" if row["cost_usd"] is None else f"${row['cost_usd']:g}"
            lines.append(f"| {row['stage']} | {row['iteration'] or '—'} | {row['outcome'].replace('_', ' ')} "
                         f"| {row['model'] or '—'} | {row['tokens'] or '—'} | {cost} |")
        lines += ["", f"Session `{intake['stages'][0]['session']}`. Program, revision and log hashes are in intake.json."]
    lines += ["", "## Originals", "", f"{len(intake['originals']['files'])} files in orig were hashed."]
    lines += ["", "## Project records", "", "| Document | Record | Unfilled sections | Cited files | Declared status |",
              "|---|---|---|---|---|"]
    for name, doc in sorted(data["documents"].items()):
        lines.append(f"| {name} | {doc['state']} | {', '.join(doc.get('unfilled', [])) or '—'} "
                     f"| {len(doc.get('sources', {}))} | {doc.get('reported_status', '—')} |")
    lines += ["", "## Tool exports", ""]
    for row in data["exports"]:
        counts = ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in sorted(row["counts"].items()))
        origin = row["provenance"]
        detail = (f"build {origin['build']} · {origin['tool']} {origin['tool_version']} · {origin['collected_at']}"
                  if "build" in origin else f"provenance {origin['state']}")
        lines.append(f"- `{row['file']}` · {counts} · {detail}")
    if not data["exports"]:
        lines.append("No tool reports supplied.")
    for item in review["comparisons"]:
        if item["comparable"]:
            lines += ["", f"`{item['baseline']}` → `{item['current']}` · newly failing {len(item['newly_failing'])}"
                      f" · newly passing {len(item['newly_passing'])} · unchanged {item['unchanged']}"
                      f" · in one run only {item['unmatched_cases']}"]
    lines += ["", "## History", ""]
    if past["previous"]:
        lines.append(f"Previous run with the same scope `{past['previous']}`. Completed runs — {past['completed_runs']}.")
        lines += ["- Input change in `" + k + "`" for k in past["changed"]] or ["No input changes."]
    else:
        lines.append("First completed review under this scope.")
    if past["corrections"]:
        lines += ["", "### Accepted corrections", ""]
        for item in past["corrections"]:
            lines += [f"Run `{item['run']}` · `{item['subject']}` · reviewer {item['reviewer']} "
                      f"({'signed' if item['authenticated'] else 'local alias'})", "", "    " + item["text"], ""]
    if data["lab"]["mode"] != "off":
        lab = data["lab"]
        lines += ["", "## Synthetic checks", "", f"Run `{lab['run']}` · {lab['state']}. "
                  f"Hosted model inference was {'enabled' if lab['opencode']['model_inference'] else 'disabled'}. "
                  "These results cover only the bundled fixtures."]
    lines += ["", "[Input hashes](intake.json) · [Tool summaries](exports.json) · [Execution ledger](ledger.json)", ""]
    return "\n".join(lines)
