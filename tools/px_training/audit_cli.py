"""Command-line options for audit, disclosure, toolbox and calibration."""
import json
from pathlib import Path

from . import audit, auditor, calibrate, campaign, debugloop, disclosure, importers, lab, liveness, models, outputs, proof, schema, scope, sinks, stages, store, toolbox

ACTIONS = ("campaign", "audit", "lab", "proof", "disclosure", "toolbox-build", "toolbox", "ghidra", "calibrate")


def _person(item):
    item.add_argument("--by", required=True, help="Your local alias")
    item.add_argument("--key", help="SSH private key. Required once reviewers are enrolled")


def add(commands):
    root = commands.add_parser("campaign", help="Run the stages for days, wait out quota limits, and collect proven leads")
    root.add_argument("project")
    root.add_argument("product", nargs="?", help="Defaults to the Target line in SCOPE.md")
    root.add_argument("--stage", default="all", help="all, or a comma-separated part of: " + ", ".join(campaign.STAGES))
    root.add_argument("--surface", help="What to research, such as sip. Every component that takes part in it is found and emulated together")
    root.add_argument("--days", type=float, help="Time limit from now. Without it, an unfinished campaign keeps its limit and a new one gets one day")
    root.add_argument("--status", action="store_true", help="Show progress and start nothing")
    root.add_argument("--model", default=models.DEFAULT_FREE_MODELS[0])
    root.add_argument("--skeptic", default=models.DEFAULT_FREE_MODELS[1], help="Must be from another model family")
    root.add_argument("--iterations", type=int, default=40, help="Most emulation attempts")
    root.add_argument("--programs", type=int, default=25, help="Most programs to decompile")
    root.add_argument("--batch", type=int, default=25, help="New functions to review between two rounds of proofs")

    root = commands.add_parser("audit", help="Review code, record decisions and write SARIF, VEX and a report")
    root.add_argument("project")
    verbs = root.add_subparsers(dest="verb", required=True)
    units = verbs.add_parser("units", help="List the functions that would be reviewed. Uses no model")
    run = verbs.add_parser("run", help="Triage, check and challenge the listed functions")
    for item in (units, run):
        item.add_argument("--root", nargs="+", default=["src"], help="Folders in the target")
        item.add_argument("--limit", type=int, default=20, help="For run: new functions only. Repeat the command to go on")
        item.add_argument("--shipped", metavar="FOLDER", help="Extracted firmware root. Code that it starts by default comes first")
    run.add_argument("--model", default=models.DEFAULT_FREE_MODELS[0])
    run.add_argument("--skeptic", default=models.DEFAULT_FREE_MODELS[1], help="Must be from another model family")
    one = verbs.add_parser("task", help="Run one audit role on chosen files or on one lead")
    one.add_argument("role", choices=tuple(audit.ROLES))
    one.add_argument("--files", nargs="+", default=[], metavar="PATH[:FIRST-LAST]")
    one.add_argument("--lead")
    one.add_argument("--model", default=models.DEFAULT_FREE_MODELS[0])
    verbs.add_parser("leads", help="Show every lead with its state").add_argument("--state", choices=audit.STATES)
    verbs.add_parser("show", help="Show one lead with all its records").add_argument("lead")
    verbs.add_parser("records", help="Show the other saved records").add_argument("kind", nargs="?")
    decision = verbs.add_parser("decide", help="Accept, reject, score, merge or split one lead")
    decision.add_argument("lead")
    decision.add_argument("decision", choices=audit.DECISIONS)
    decision.add_argument("value", nargs="?", help="CVSS vector for score, or the main lead for merge")
    decision.add_argument("--reason", required=True)
    _person(decision)
    result = verbs.add_parser("import-result", help="Attach a result that you measured yourself. It cannot verify the lead")
    result.add_argument("lead")
    result.add_argument("file", help="JSON file with the verification fields")
    vex = verbs.add_parser("vex", help="State whether a known vulnerability affects a product")
    vex.add_argument("vulnerability")
    vex.add_argument("product", help="Package URL")
    vex.add_argument("status", choices=("not_affected", "affected", "fixed", "under_investigation"))
    vex.add_argument("--justification", choices=audit.JUSTIFICATIONS)
    vex.add_argument("--evidence", nargs="+", default=[])
    vex.add_argument("--reason", required=True)
    _person(vex)
    out = verbs.add_parser("export", help="Write the report, SARIF and OpenVEX to targets/<id>/audit")
    out.add_argument("--author", required=True, help="Name to print in the VEX document")
    out.add_argument("--elf", nargs="+", default=[], metavar="FOLDER", help="Also list hardening of the ELF files here")

    root = commands.add_parser("lab", help="Prove or refute a lead on the isolated lab copy")
    root.add_argument("project")
    verbs = root.add_subparsers(dest="verb", required=True)
    verbs.add_parser("check", help="Check run/lab.json and show recent runs. Starts nothing")
    verbs.add_parser("baseline", help="Boot once and measure which leads normal requests reach")
    item = verbs.add_parser("plan", help="Attach a typed proof plan to one lead")
    item.add_argument("lead")
    item.add_argument("file", help="JSON plan in the target")
    item = verbs.add_parser("show", help="Show exactly what an approval covers")
    item.add_argument("lead")
    item.add_argument("plan", nargs="?")
    item = verbs.add_parser("approve", help="Approve the lab adapter, or one plan of one lead")
    item.add_argument("lead", nargs="?")
    item.add_argument("plan", nargs="?")
    item.add_argument("--standing", action="store_true", help="Allow the adapter and every plan within the fixed limits, until SCOPE.md changes")
    item.add_argument("--checks", nargs="+", choices=tuple(lab.LEVEL), default=[], help="Limit a standing approval to these checks")
    item.add_argument("--reason", required=True)
    _person(item)
    item = verbs.add_parser("revoke", help="End the standing approval")
    item.add_argument("--reason", required=True)
    _person(item)
    verbs.add_parser("selftest", help="Boot the lab and try every verb of the adapter")
    item = verbs.add_parser("observe", help="Run one breakpoint experiment for a lead, without a verdict")
    item.add_argument("lead")
    item.add_argument("file", help="JSON experiment in the target")
    item = verbs.add_parser("settle", help="Let the debug agent look, correct and prove one lead on the running emulator")
    item.add_argument("lead")
    item.add_argument("--rounds", type=int, default=debugloop.ROUNDS)
    item.add_argument("--model", default=models.DEFAULT_FREE_MODELS[0])
    item = verbs.add_parser("prove", help="Run an approved plan with its controls and repeats")
    item.add_argument("lead")
    item.add_argument("plan", nargs="?")
    item.add_argument("--patched", action="store_true", help="Run it on the patched state")
    root = commands.add_parser("proof", help="Build or check the package that a vendor needs")
    root.add_argument("project")
    root.add_argument("verb", choices=("build", "check"))
    root.add_argument("lead")

    root = commands.add_parser("disclosure", help="Keep a disclosure case log. Sends nothing")
    root.add_argument("project")
    verbs = root.add_subparsers(dest="verb", required=True)
    verbs.add_parser("list", help="Show cases and due actions")
    verbs.add_parser("legal", help="List unanswered questions in LEGAL.md")
    case = verbs.add_parser("open", help="Open a case for accepted leads")
    case.add_argument("vendor")
    case.add_argument("product")
    case.add_argument("leads", nargs="+")
    case.add_argument("--policy", required=True, help="Policy URL and the date you saved a copy")
    case.add_argument("--days", type=int, default=disclosure.DEFAULT_DAYS)
    _person(case)
    for name, text in (("show", "Show one case"), ("ready", "List what blocks the report"), ("draft", "Write a report draft")):
        verbs.add_parser(name, help=text).add_argument("case")
    step = verbs.add_parser("record", help="Record something a person did or decided")
    step.add_argument("case")
    step.add_argument("event", choices=disclosure.STEPS)
    step.add_argument("text")
    step.add_argument("--on", help="YYYY-MM-DD. Defaults to today")
    step.add_argument("--value", help="New date or CVE identifier")
    _person(step)

    commands.add_parser("toolbox-build", help="Build the pinned analysis image. Needs the network")
    tool = commands.add_parser("toolbox", help="Run one analysis tool without network access")
    export = commands.add_parser("ghidra", help="Export one binary as decompiled C with an index")
    for item in (tool, export):
        item.add_argument("project")
        item.add_argument("file", help="Input path in the target")
        item.add_argument("name", help="New folder name under work/toolbox")
    tool.add_argument("tool", nargs="+", help="Tool and arguments after --. {in} is the input, /out the output")
    cal = commands.add_parser("calibrate", help="Measure a finder role on labelled cases")
    cal.add_argument("project")
    cal.add_argument("cases", help="JSON case list in the target")
    cal.add_argument("--answers", help="Score this JSON answer list instead of running a role")
    cal.add_argument("--role", choices=auditor.FINDERS, default=auditor.FINDERS[0])
    cal.add_argument("--model", default=models.DEFAULT_FREE_MODELS[0])
    cal.add_argument("--trials", type=int, default=3)


def _json(target, name):
    path = target / name
    if path.resolve() != path or not path.is_relative_to(target) or not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
        raise ValueError(f"No such file in the target: {name}")
    return importers.json_object(path.read_bytes())


def _audit(args, target):
    name = args.project
    if args.verb == "units":
        found = sinks.scan(target, args.root)
        if args.shipped:
            found["units"], found["shipped"] = liveness.assess(target, args.shipped, found["units"])
        return {"total": len(found["units"]), "skipped": found["skipped"], "shipped": found.get("shipped"), "units": found["units"][:args.limit]}, 0
    if args.verb in ("run", "task"):
        session = stages.Session(name, None, args.model)
        if args.verb == "run":
            result = auditor.run(session, args.root, args.limit, args.skeptic, args.shipped)
            return result, 1 if result["stopped"] or result["failed"] or result["invalid"] else 0
        if bool(args.files) == bool(args.lead):
            raise ValueError("Give either --files or --lead")
        result = (auditor.assess(session, args.lead, args.role, args.model) if args.lead
                  else auditor.task(session, args.role, args.model, args.files))
        return result, 0 if result["outcome"] in ("saved", "reused") else 1
    with store.database(store.WORK) as db:
        if args.verb == "decide":
            result = audit.decide(db, name, args.lead, args.decision, args.by, args.reason, args.value, args.key)
        elif args.verb == "import-result":
            result = {"record": audit.add_verification(db, name, args.lead, _json(target, args.file))}
        elif args.verb == "vex":
            result = audit.state_vex(db, name, args.vulnerability, args.product, args.status, args.by, args.reason,
                                     args.justification, args.evidence, args.key)
        elif args.verb == "export":
            result = outputs.save(db, name, args.author, args.elf)
        elif args.verb == "records":
            if args.kind:
                schema.load(args.kind)
            result = [{k: r[k] for k in ("ident", "kind", "parent", "producer", "model", "body")} for r in audit.records(db, name)
                      if r["kind"] != "candidate" and args.kind in (None, r["kind"])]
        else:
            items = audit.leads(db, name)
            if args.verb == "leads":
                result = {"leads": [audit.public(x) for x in items if args.state in (None, x["state"])],
                          "possible_shared_causes": audit.groups(items)}
            else:
                item = next((x for x in items if x["ident"] == args.lead), None)
                if item is None:
                    raise ValueError("Unknown lead")
                result = {**audit.public(item), "record": item["body"], "scoring": outputs.hint(item["exposure"]),
                          "attached": [{k: r[k] for k in ("ident", "kind", "producer", "model", "body")} for r in item["attached"]],
                          "decisions": [{k: d[k] for k in ("decision", "detail", "reason", "reviewer", "decided_at", "authenticated")}
                                        for d in item["decisions"]]}
    return result, 0


def _lab(args, target):
    name = args.project
    if args.verb == "check":
        return lab.check(name), 0
    if args.verb == "baseline":
        return lab.baseline(name), 0
    if args.verb == "plan":
        return {"plan": lab.add_plan(name, args.lead, _json(target, args.file))}, 0
    if args.verb == "show":
        return lab.review(name, args.lead, args.plan), 0
    if args.verb == "selftest":
        result = lab.selftest(name)
        return result, 0 if result["ok"] else 1
    if args.verb == "observe":
        return lab.observe(name, args.lead, _json(target, args.file)), 0
    if args.verb == "settle":
        result = debugloop.settle(stages.Session(name, None, args.model), args.lead, args.model, args.rounds)
        return {"lead": args.lead, "result": result, "history": f"work/debug/{args.lead}.json"}, 0 if result == "proven" else 1
    if args.verb == "revoke":
        return lab.revoke_standing(name, args.by, args.reason, args.key), 0
    if args.verb == "approve" and args.standing:
        if args.lead:
            raise ValueError("A standing approval covers the whole target. Leave out the lead")
        return lab.approve_standing(name, args.by, args.reason, args.checks, args.key), 0
    if args.verb == "approve":
        if args.checks:
            raise ValueError("--checks needs --standing")
        return lab.approve(name, args.by, args.reason, args.lead, args.plan, args.key), 0
    result = lab.prove(name, args.lead, args.plan, args.patched)
    return result, 0 if result["outcome"] in ("confirmed", "not_reproduced") else 1


def _disclosure(args, target):
    if args.verb == "legal":
        gaps = disclosure.legal_gaps(target)
        return {"open": gaps, "note": "This checks that questions were answered, not that the answers are right."}, 1 if gaps else 0
    with store.database(store.WORK) as db:
        if args.verb == "list":
            return disclosure.cases(db, args.project), 0
        if args.verb == "open":
            return disclosure.open_case(db, args.project, args.vendor, args.product, args.leads, args.policy, args.by, args.days, args.key), 0
        if args.verb == "show":
            return disclosure.show(db, args.project, args.case), 0
        if args.verb == "ready":
            missing = disclosure.readiness(db, args.project, args.case)
            return {"case": args.case, "missing": missing}, 1 if missing else 0
        if args.verb == "record":
            return disclosure.record(db, args.project, args.case, args.event, args.by, args.text, args.on, args.value, args.key), 0
        text = disclosure.draft(db, args.project, args.case)
    folder = target / "audit"
    if folder.resolve() != folder:
        raise ValueError("Linked audit directory")
    folder.mkdir(mode=0o700, exist_ok=True)
    path = folder / f"{args.case}-draft.md"
    if path.exists():
        raise ValueError(f"{path.name} exists. Move it aside first, so that your edits are not lost")
    store.publish(path, text)
    return {"draft": str(path)}, 0


def run(args):
    if args.action == "toolbox-build":
        return toolbox.build(), 0
    if args.action == "campaign":
        if args.status:
            return campaign.status(args.project), 0
        return campaign.run(args.project, args.product, campaign.parse_stages(args.stage), args.days, args.model, args.skeptic,
                            args.iterations, args.programs, args.batch, args.surface)
    scope.require(store.ROOT, args.project)
    target = scope.workspace(store.ROOT, args.project)
    if args.action not in ("disclosure",) and not (args.action == "audit" and args.verb in ("leads", "show", "records", "export")):
        scope.active(target)
    if args.action == "audit":
        return _audit(args, target)
    if args.action == "lab":
        return _lab(args, target)
    if args.action == "proof":
        if args.verb == "build":
            return proof.build(args.project, args.lead), 0
        missing = proof.check(args.project, args.lead)
        return {"lead": args.lead, "missing": missing}, 1 if missing else 0
    if args.action == "disclosure":
        return _disclosure(args, target)
    if args.action in ("toolbox", "ghidra"):
        result = (toolbox.run(args.project, args.file, args.name, args.tool) if args.action == "toolbox"
                  else toolbox.ghidra(args.project, args.file, args.name))
        return result, 1 if result["exit_code"] or result["escaping_links"] or result["sandbox_warning"] else 0
    cases = calibrate.load(_json(target, args.cases))
    if args.answers:
        return calibrate.by_origin(cases, _json(target, args.answers)["answers"]), 0
    session = stages.Session(args.project, None, args.model)
    answers, stopped = auditor.calibrate(session, args.role, args.model, cases, args.trials)
    path = target / "work" / f"calibration-{session.ident}.json"
    store.publish(path, json.dumps({"answers": answers}, indent=1) + "\n")
    result = {"role": args.role, "model": args.model, "answers": str(Path(path).relative_to(target)), "stopped": stopped}
    if stopped:
        return {**result, "note": "The run is incomplete, so no score is given. Repeat the command to continue."}, 1
    return {**result, **calibrate.by_origin(cases, answers)}, 0
