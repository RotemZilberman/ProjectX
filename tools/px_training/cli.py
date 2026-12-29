"""Command-line supervisor for ProjectX."""
import argparse
import json
import os
import sqlite3
import subprocess
import sys

from . import audit_cli, backup, evidence, fixture, history, mcp, memory, models, pipeline, project, provenance, review, scope, screen, stages, store


def parser():
    p = argparse.ArgumentParser(prog="tools/px-run.sh",
                                description="ProjectX project evidence and synthetic checks. Start with new, run, then verify.")
    commands = p.add_subparsers(dest="action", required=True)
    commands.add_parser("new", help="Initialize a project workspace").add_argument("project")
    run = commands.add_parser("run", help="Review project notes and exported reports locally")
    run.add_argument("project")
    run.add_argument("--task", default="Review supplied project evidence", help="Local task description")
    run.add_argument("--require", nargs="+", choices=project.REQUIREMENTS, default=[],
                     help="Flag missing records for the selected evidence categories")
    run.add_argument("--lab-checks", choices=("off", "local", "free"), default="off",
                     help="Also check the synthetic fixtures locally or with hosted free models")
    run.add_argument("--stop-after", choices=project.STOPS, help="Save progress before continuing later")
    full = commands.add_parser("pipeline", help="Run the agents that are needed, then review their evidence")
    recon = commands.add_parser("recon", help="Run only the research agent")
    emulate = commands.add_parser("emulate", help="Run only the emulation agent loop")
    for item in (full, recon, emulate):
        item.add_argument("project")
        if item is not emulate:
            item.add_argument("product", nargs="?", help="Defaults to the Target line in SCOPE.md")
        if item is not recon:
            item.add_argument("iterations", nargs="?", type=int, default=20)
        item.add_argument("model", nargs="?", help="OpenCode free catalog model ID")
    full.add_argument("--require", nargs="+", choices=project.REQUIREMENTS, default=[],
                      help="Evidence needed in addition to the four notes")
    secrets_check = commands.add_parser("screen", help="Look for secrets in files that Git tracks or would add")
    secrets_check.add_argument("--staged", action="store_true", help="Check only the staged content")
    debug = commands.add_parser("debug", help="Check the bundled teaching CPU in Docker")
    mode = debug.add_mutually_exclusive_group()
    mode.add_argument("--static", action="store_true", help="Show source and instructions without execution")
    mode.add_argument("--interactive", action="store_true", help="Control the live teaching CPU")
    mode.add_argument("--verify", metavar="SESSION", help="Verify a saved debug trace")
    demo = commands.add_parser("demo", help="Start a new exercise")
    demo.add_argument("--editor", type=models.model_id, help="Optional OpenCode free catalog model ID")
    demo.add_argument("--skeptic", type=models.model_id, help="Optional OpenCode free catalog model ID")
    demo.add_argument("--free-pool", "--local-pool", nargs="+", type=models.model_id,
                      help="Choose free models, using the first as editor and last as skeptic")
    demo.add_argument("--no-inference", action="store_true", help="Run the exercise using only local rules")
    demo.add_argument("--budget", type=int, default=32768, help="Max tokens reserved per run")
    demo.add_argument("--backend", choices=["memory", "docker"], default="memory")
    demo.add_argument("--attach", action="append", default=[], metavar="SHA256",
                      help="Digest from import-report. Repeat for up to eight reports.")
    demo.add_argument("--stop-after", choices=pipeline.STOP_POINTS, help="Persist a resumable checkpoint")
    commands.add_parser("resume", help="Continue a run or regenerate its files").add_argument("run")
    commands.add_parser("status", help="Show recent runs and decisions").add_argument("project", nargs="?")
    for name in ("search", "get", "context"):
        q = commands.add_parser(name, help="Inspect evidence available at a point in time")
        if name != "context":
            q.add_argument("query")
        q.add_argument("--as-of", help="RFC 3339 cutoff")
    validation = commands.add_parser("validate", help="Exercise Docker, OpenCode registration, reports and recovery")
    selection = validation.add_mutually_exclusive_group()
    selection.add_argument("--models", nargs="+", type=models.model_id)
    selection.add_argument("--no-inference", action="store_true",
                           help="Check Docker and OpenCode registration without hosted inference")
    bench = commands.add_parser("benchmark", help="Fit two offline classifiers or compare OpenCode model tags")
    bench.add_argument("--models", nargs="+", type=models.model_id)
    commands.add_parser("evaluate", help="Run labelled offline review checks")
    imp = commands.add_parser("import-report", help="Normalize a toy test report locally")
    imp.add_argument("kind", choices=("junit", "pytest", "coverage"))
    imp.add_argument("file")
    commands.add_parser("verify", help="Verify report hashes and show the decision").add_argument("run")
    decision = commands.add_parser("decide", help="Record your decision on one exact report")
    decision.add_argument("run")
    decision.add_argument("digest")
    decision.add_argument("decision", choices=("accept", "reject"))
    decision.add_argument("--reviewer", required=True, help="Your local alias")
    decision.add_argument("--key", help="SSH private key. Required once reviewers are enrolled")
    note = commands.add_parser("records", help="Check notes for unfilled sections, missing sources and contradictions")
    note.add_argument("project")
    note.add_argument("--check", nargs="+", choices=tuple(project.DOCUMENT_TYPES),
                      help="Exit with 1 unless these notes are complete")
    note.add_argument("--allow-partial", action="store_true", help="Let --check accept partly filled notes")
    origin = commands.add_parser("provenance", help="Bind one export to its build, tool version and date")
    origin.add_argument("project")
    origin.add_argument("file", help="File name in work/reports")
    for option in ("--build", "--tool", "--tool-version", "--collected-at"):
        origin.add_argument(option, required=True)
    past = commands.add_parser("history", help="Search completed reviews of one project in its current scope")
    past.add_argument("project")
    past.add_argument("query", nargs="?", default="")
    past.add_argument("--as-of", help="RFC 3339 cutoff. Later reviews and decisions are hidden")
    fix = commands.add_parser("correct", help="Propose a correction to one input of a completed run")
    for name in ("project", "run", "subject", "text"):
        fix.add_argument(name)
    fix.add_argument("--by", required=True, help="Your local alias")
    fixed = commands.add_parser("correction-decision", help="Accept or reject a proposed correction")
    fixed.add_argument("project")
    fixed.add_argument("correction", type=int)
    fixed.add_argument("decision", choices=("accept", "reject"))
    fixed.add_argument("--reviewer", required=True, help="Your local alias")
    fixed.add_argument("--key", help="SSH private key. Required once reviewers are enrolled")
    commands.add_parser("backup", help="Save the journal and reports, then test the copy").add_argument("file")
    recover = commands.add_parser("restore", help="Restore and verify a backup in a new directory")
    recover.add_argument("file")
    recover.add_argument("--into", help="Destination. Defaults to the private workspace, which must be empty")
    commands.add_parser("lessons", help="Show approved lessons and suggestions to choose from")
    suggestion = commands.add_parser("suggest", help="Propose an approved wording for a completed run")
    suggestion.add_argument("run")
    suggestion.add_argument("lesson_id")
    lesson = commands.add_parser("lesson-decision", help="Record a reviewer's lesson decision")
    lesson.add_argument("suggestion_id", type=int)
    lesson.add_argument("decision", choices=("accept", "reject"))
    commands.add_parser("opencode-check", help="Verify OpenCode roles and read-only MCP locally")
    audit_cli.add(commands)
    commands.add_parser("mcp", help="Serve four read-only tools over stdio")
    return p


def show(obj):
    print(json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=True))


def main(argv=None):
    args = parser().parse_args(argv)
    os.umask(0o077)
    try:
        if args.action == "new":
            show(project.initialize(args.project))
            return 0
        if args.action in audit_cli.ACTIONS:
            result, code = audit_cli.run(args)
            show(result)
            return code
        if args.action == "screen":
            result = screen.repository(args.staged)
            show(result)
            return 1 if result["findings"] else 0
        ledger = []
        if args.action in ("pipeline", "recon", "emulate"):
            if args.action == "pipeline" and not scope.workspace(store.ROOT, args.project).is_dir():
                project.initialize(args.project)
            session = stages.Session(args.project, getattr(args, "product", None), args.model)
            if args.action == "recon":
                return 0 if stages.recon(session) == "fresh" else 1
            if args.action == "emulate":
                stages.emulate(session, args.iterations)
                return 1 if stages.findings(session.rows())[0] else 0
            if not 1 <= args.iterations <= 999:
                raise ValueError("Use 1 to 999 iterations")
            stages.pipeline(session, args.iterations)
            ledger = session.rows()
            if any(row["outcome"] == "scope_changed" for row in ledger):
                raise ValueError("SCOPE.md changed while an agent was running. Check it before continuing")
            args.task, args.lab_checks = "Full pipeline review", "off"
            args.require = [*project.DOCUMENT_TYPES, *args.require]
        if args.action == "records":
            result = project.records(args.project)
            show(result)
            allowed = ("complete", "partial") if args.allow_partial else ("complete",)
            wanted = [project.DOCUMENT_TYPES[key] + ".md" for key in args.check or ()]
            return 0 if all(result["records"][name]["state"] in allowed for name in wanted) else 1
        if args.action == "restore":
            result = backup.restore(args.file, args.into or store.WORK)
            show(result)
            return 1 if result["damaged"] else 0
        if args.action == "debug":
            from . import debugger, teaching_cpu
            if args.static:
                print(debugger.listing_text(teaching_cpu.disassemble()))
                return 0
            if args.verify is not None:
                with store.database(store.WORK) as db:
                    show(debugger.verify(db, args.verify))
                return 0
            trace = debugger.capture(interactive=args.interactive)
            with store.database(store.WORK) as db:
                show(debugger.save(db, trace))
            return 0
        if args.action == "opencode-check":
            from .opencode_check import check
            show(check())
            return 0
        if args.action == "mcp":
            mcp.serve()
            return 0
        with store.database(store.WORK) as db:
            if args.action == "validate":
                from . import validate
                result = validate.run(db, args.models, no_inference=args.no_inference)
                show(result)
                return 0 if result["review"]["state"] == "draft" else 1
            if args.action == "benchmark":
                from . import benchmark
                show(benchmark.save(db, args.models))
                return 0
            if args.action == "evaluate":
                context = fixture.load_context()
                memory.ingest(db, context)
                result = review.evaluate()
                result["retrieval"] = memory.evaluate_retrieval(db, context["as_of"])
                result["passed"] = result["passed"] and result["retrieval"]["passed"]
                show(result)
                return 0 if result["passed"] else 1
            if args.action == "import-report":
                show(evidence.ingest(db, args.kind, args.file))
                return 0
            if args.action == "verify":
                show(evidence.verify(db, store.WORK, args.run))
                return 0
            if args.action == "decide":
                show(evidence.decide(db, store.WORK, args.run, args.digest, args.decision, args.reviewer, args.key))
                return 0
            if args.action == "provenance":
                scope.require(store.ROOT, args.project)
                show(provenance.record(scope.workspace(store.ROOT, args.project) / "work/reports", args.file,
                                       build=args.build, tool=args.tool, tool_version=args.tool_version,
                                       collected_at=args.collected_at))
                return 0
            if args.action == "history":
                show(history.search(db, args.project, args.query, as_of=args.as_of))
                return 0
            if args.action == "correct":
                show(history.propose(db, args.project, args.run, args.subject, args.text, args.by))
                return 0
            if args.action == "correction-decision":
                show(history.decide(db, args.project, args.correction, args.decision, args.reviewer, args.key))
                return 0
            if args.action == "backup":
                result = backup.create(db, store.WORK, args.file)
                show(result)
                return 1 if result["damaged"] else 0
            if args.action == "lessons":
                show({"accepted": memory.lessons(db), "catalogue": memory.catalogue()})
                return 0
            if args.action == "suggest":
                if "project" in json.loads(store.get_run(db, args.run)["config"]):
                    raise ValueError("Sorter lessons require a sorter run")
                evidence.verify(db, store.WORK, args.run)
                topic = next((i["topic"] for i in memory.catalogue() if i["lesson_id"] == args.lesson_id), None)
                show(memory.propose(db, args.run, topic, args.lesson_id))
                return 0
            if args.action == "lesson-decision":
                show(memory.decide_lesson(db, args.suggestion_id, args.decision))
                return 0
            if args.action in ("search", "get", "context"):
                context = fixture.load_context()
                memory.ingest(db, context)
                cutoff = args.as_of or context["as_of"]
                if args.action == "search":
                    show(memory.search(db, args.query, cutoff))
                elif args.action == "get":
                    result = memory.lookup(db, args.query, cutoff)
                    show(result)
                    return 0 if result else 1
                else:
                    show(memory.pack(db, cutoff))
                return 0
            if args.action == "status":
                if args.project:
                    scope.require(store.ROOT, args.project)
                show([dict(row) for row in db.execute(
                    """SELECT r.id, json_extract(r.config,'$.project') AS project, r.started, r.state,
                              r.error, s.disposition FROM runs r LEFT JOIN signoffs s ON s.run=r.id
                       WHERE ? IS NULL OR json_extract(r.config,'$.project')=?
                       ORDER BY r.rowid DESC LIMIT 20""", (args.project, args.project))])
                return 0
            if args.action in ("run", "pipeline"):
                config = project.configuration(args.project, args.task, args.lab_checks, args.require, ledger)
                run = pipeline.create(db, config)
            elif args.action == "demo":
                if args.no_inference:
                    if args.free_pool or args.editor or args.skeptic:
                        raise ValueError("Cannot combine --no-inference with a model selection")
                elif args.free_pool:
                    if args.editor or args.skeptic:
                        raise ValueError("Choose a free model pool or explicit roles")
                    args.editor, args.skeptic = models.select_roles(args.free_pool)
                elif args.editor is None and args.skeptic is None:
                    args.editor, args.skeptic = models.DEFAULT_FREE_MODELS
                config = pipeline.configuration(args.editor, args.skeptic, args.budget,
                                                backend=args.backend, attachments=args.attach)
                run = pipeline.create(db, config)
            else:
                run = args.run
                store.get_run(db, run)
            print("ProjectX run", run, flush=True)
            report = pipeline.execute(db, store.WORK, run, getattr(args, "stop_after", None))
            if report is None:
                print("Paused. Continue with tools/px-run.sh resume", run)
                return 0
            result = store.results(db, run)
            if "project" in result["intake"]:
                show({"project": result["intake"]["project"], "report": str(report),
                      "review": result["review"], "history": result["history"],
                      "exports": len(result["exports"]), "lab": result["lab"],
                      "bundle": evidence.verify(db, store.WORK, run)})
                return 0 if result["review"]["state"] == "draft" else 1
            for key in ("baseline", "current"):
                build = result["replay"][key]
                suite = build["suite"]
                print(f"{build['build']}   CASE-7 {build['historical']['outcome']}   "
                      f"{suite['passed']}/{suite['total']} generated cases passed")
            print("Review status", result["review"]["state"])
            print("Report", report)
            return 0 if result["review"]["state"] == "draft" else 1
    except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as exc:
        print(f"ProjectX stopped — {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
