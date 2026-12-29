"""Shared ProjectX supervisor. Only the supervisor touches persistent state."""
import json
import secrets
import sys

from . import evidence, fixture, history, isolation, memory, models, project, review, scope, store
from .scheduler import Job, schedule


STAGES = ("intake", "history", "replay", "evaluation", "retrieval", "attachments", "draft", "editor", "skeptic", "review")
STOP_POINTS = ("intake", "history", "evaluation", "draft", "review")


def configuration(editor=None, skeptic=None, budget=32768, *, backend="memory", attachments=()):
    if backend not in ("docker", "memory") or len(attachments) > 8:
        raise ValueError("Choose a supported environment and up to eight attachments")
    if not 0 <= budget <= 131072:
        raise ValueError("Token reservation limit must be between 0 and 131072")
    if (editor is None) != (skeptic is None):
        raise ValueError("Select both OpenCode free model IDs or neither")
    if editor is not None:
        models.model_id(editor)
        models.model_id(skeptic)
        if budget < 2 * models.RESERVE:
            raise ValueError("Each of the two model calls needs a 16384-token reservation")
    return {"editor": editor, "skeptic": skeptic, "budget": budget, "context_bytes": 16000,
            "backend": backend, "attachments": sorted(set(attachments))}


def fingerprint(config):
    return store.digest({"implementation": store.code_hash(), "context": fixture.CONTEXT_SHA256,
                         "python": sys.version, "platform": sys.platform, "config": config})


def create(db, config):
    if "project" in config:
        scope.require(store.ROOT, config["project"], config["scope_digest"])
        config = {**config, "corrections": history.corrections(db, config["project"], config["scope_digest"])}
        stages = project.STAGES
    else:
        for ident in config["attachments"]:
            evidence.fetch(db, ident)
        config = {**config, "reviewed_lessons": memory.lessons(db)}
        stages = STAGES
    run = secrets.token_hex(8)
    with db:
        db.execute("INSERT INTO runs VALUES(?,?,?,?,?,NULL)",
                   (run, store.now(), "new", store.encode(config), fingerprint(config)))
        db.executemany("INSERT INTO steps(run,role,state) VALUES(?,?,'queued')",
                       [(run, role) for role in stages])
        store.event(db, run, "supervisor", "created")
    return run


def _check_pack(context, pack):
    original = {record["id"]: record for record in context["records"]}
    if len(original) != len(pack["records"]):
        raise ValueError("Unexpected context population")
    for item in pack["records"]:
        fields = {k: v for k, v in item.items() if k not in ("source", "available_at", "sha256")}
        if fields != original.get(item["id"]):
            raise ValueError("History differs from the pinned training records")
    if pack["incomplete"] or not pack["methods"]:
        raise ValueError("Required method context is missing")
    return pack


def _review(results):
    checks = review.check(results["history"], results["draft"])
    replay = results["replay"]
    gates = {key: replay[key]["passed"] for key in ("readiness", "fidelity", "snapshot_reset")}
    gates.update({
        "evidence": checks["accepted"],
        "evaluation": results["evaluation"]["passed"],
        "retrieval": results["retrieval"]["passed"],
        "attachment_consistency": results["attachments"]["passed"],
        "both_controls": all(val["passed"] for val in replay["controls"].values()),
        "regression": (replay["baseline"]["suite"]["failed"] > 0
                       and replay["current"]["suite"]["failed"] == 0
                       and replay["baseline"]["historical"]["outcome"] == "failed"
                       and replay["current"]["historical"]["outcome"] == "passed"),
    })
    if results["skeptic"]["mode"] == "opencode":
        gates["model_agreement"] = results["skeptic"]["verdict"] == "supported"
        gates["model_negative_control"] = results["skeptic"]["separate"] == "disputed"
    return {"state": "draft" if all(gates.values()) else "needs_review",
            "checks": gates, "errors": checks["errors"]}


def _report(run, artifacts):
    replay, draft, audit = (artifacts[name] for name in ("replay", "draft", "review"))
    lines = ["# ProjectX training report", "",
             f"**{audit['state'].replace('_', ' ').upper()}** · Synthetic label sorter · Run `{run}`", "",
             "The recorded case requires two copies of blue. The regression suite also checks ordering and label counts.",
             "", "## Replay results", "",
             "| Build | CASE-7 actual | Expected | Outcome | Generated cases passed |",
             "|---|---|---|---|---|"]
    for key in ("baseline", "current"):
        build = replay[key]
        case, suite = build["historical"], build["suite"]
        lines.append(f"| {build['build']} | {', '.join(case['actual'])} | {', '.join(case['expected'])} "
                     f"| {case['outcome']} | {suite['passed']} / {suite['total']} |")
    lines += ["", "The generated suite covers lists up to length three over three labels. "
              "CASE-7 is recorded separately. The repeated run uses the same in-memory test driver.",
              "", "## Historical evidence", ""]
    if audit["checks"]["evidence"]:
        claims = list(draft["claims"])
        if "index" in artifacts["editor"]:
            claims.insert(0, claims.pop(artifacts["editor"]["index"]))
        for index, claim in enumerate(claims):
            if claim["kind"] == "observation" and "COV-2" not in claim["evidence"]:
                if index != 0 or "index" not in artifacts["editor"]:
                    continue
            lines.append(f"- {claim['text']} [{', '.join(claim['evidence'])}]")
        lines += ["", "### Gaps in the supplied records", ""] + ["- " + gap for gap in draft["unknowns"]]
    else:
        lines.append("Claim checks failed. The draft is withheld for human review.")
    attachments = artifacts["attachments"]
    metrics = artifacts["retrieval"]["metrics"]
    evaluation = artifacts["evaluation"]
    isolation_info = replay["isolation"]
    lines += ["", "## Evidence checks", "",
              f"- Environment — {isolation_info['backend']}.",
              f"- Reviewer checks — {evaluation['correct']}/{evaluation['total']} correct.",
              f"- Reference retrieval — {metrics['passed']}/{metrics['questions']} questions answered. "
              f"Time cutoff failures — {metrics['temporal_failures']}/{metrics['temporal_checks']}.",
              f"- Reviewed lessons available at intake — {len(artifacts['intake']['reviewed_lessons'])}.",
              f"- Imported reports — {len(attachments['reports'])}. Conflicts — {len(attachments['conflicts'])}."]
    if isolation_info["isolated"]:
        lines += ["- Docker used a read-only filesystem, no host mounts and no external network.",
                  f"- Container image ID `{isolation_info['image_id']}`."]
    for item in attachments["reports"]:
        summary = item["summary"]
        counts = (f"{summary['covered']}/{summary['total']} branch outcomes" if item["kind"] == "coverage"
                  else f"{summary['passed']}/{summary['total']} cases passed")
        lines.append(f"- {item['build']} · {item['kind']} · {counts} · [{item['sha256'][:12]}](attachments.json)")
    for conflict in attachments["conflicts"]:
        lines.append(f"- Review required for {conflict['case']} in {conflict['sha256'][:12]}.")
    for role in models.ROLES:
        vote = artifacts[role]
        if vote["mode"] == "opencode":
            lines.append(f"- {role.capitalize()} · {vote['model']} · {vote['tokens']} reported tokens.")
    lines += ["", "## Review checks", ""]
    for key, passed in sorted(audit["checks"].items()):
        lines.append(f"- {key.replace('_', ' ').capitalize()} — {'pass' if passed else 'review required'}")
    if artifacts["skeptic"]["mode"] == "rules":
        lines.append("- Optional model review was off.")
    lines += ["", "## Provenance", "",
              f"- Fixture SHA-256 `{fixture.CONTEXT_SHA256}`",
              f"- Environment SHA-256 `{replay['environment']['fingerprint_sha256']}`",
              f"- Evidence cutoff {artifacts['history']['as_of']}",
              "- [Evidence and source references](history.json) · [Debug trace and replay](replay.json) · "
              "[Calibration cases](evaluation.json) · [Execution ledger](ledger.json)",
              "", "Human decisions are stored separately. "
              "This report covers only the bundled synthetic exercise.", ""]
    return "\n".join(lines)


def publish(db, work, run, artifacts):
    path = store.run_path(work, run)
    ledger = {table: [dict(row) for row in db.execute(
        f"SELECT * FROM {table} WHERE run=? ORDER BY id", (run,))] for table in ("journal", "usage")}
    ledger["run"] = dict(store.get_run(db, run))
    ledger["run"]["config"] = json.loads(ledger["run"]["config"])
    ledger["provider_cost_usd"] = 0 if all(
        item["state"] == "measured" for item in ledger["usage"]) else None
    ledger["checkpoints"] = [dict(row) for row in db.execute(
        "SELECT role,attempts,sha256 FROM steps WHERE run=? ORDER BY rowid", (run,))]
    files = {name + ".json": json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
             for name, value in {**artifacts, "ledger": ledger}.items()}
    render = project.report if "project" in ledger["run"]["config"] else _report
    files["REPORT.md"] = render(run, artifacts)
    evidence.seal(db, path, run, files)
    return path / "REPORT.md"


def _exercise_jobs(db, run, config, data):
    context = fixture.load_context()

    def load_history():
        memory.ingest(db, context)
        return _check_pack(context, memory.pack(db, context["as_of"], config["context_bytes"]))

    def vote(role):
        pack = {**data["history"], "reviewed_lessons": data["intake"]["reviewed_lessons"]}
        return models.vote(db, run, role, config, pack, data["draft"])

    return {
        "intake": Job((), lambda: {"scope": context["scope"], "subject": context["subject"],
                                  "source": "bundled synthetic data", "sha256": fixture.CONTEXT_SHA256,
                                  "cutoff": context["as_of"], "code_sha256": store.code_hash(),
                                  "reviewed_lessons": config["reviewed_lessons"]}),
        "history": Job(("intake",), load_history, retry=True),
        "replay": Job(("history",), lambda: isolation.replay(context, config["backend"]), parallel=True),
        "evaluation": Job(("history",), review.evaluate, parallel=True, retry=True),
        "retrieval": Job(("history",), lambda: memory.evaluate_retrieval(db, context["as_of"])),
        "attachments": Job(("replay",), lambda: evidence.compare(db, config["attachments"], data["replay"])),
        "draft": Job(("evaluation", "attachments", "retrieval"), lambda: review.draft(data["history"]), retry=True),
        "editor": Job(("draft",), lambda: vote("editor")),
        "skeptic": Job(("draft",), lambda: vote("skeptic")),
        "review": Job(("editor", "skeptic"), lambda: _review(data)),
    }


def execute(db, work, run, stop_after=None):
    row = store.get_run(db, run)
    config = json.loads(row["config"])
    if "project" in config:
        scope.require(store.ROOT, config["project"], config["scope_digest"])
        if row["state"] not in ("draft", "needs_review"):
            scope.active(scope.workspace(store.ROOT, config["project"]))
    if row["fingerprint"] != fingerprint(config):
        raise ValueError("ProjectX code or environment changed. Start a fresh run.")
    data = store.results(db, run)
    if row["state"] in ("draft", "needs_review"):
        return publish(db, work, run, data)
    with db:
        db.execute("UPDATE runs SET state='running',error=NULL WHERE id=?", (run,))
        db.execute("UPDATE usage SET state='unconfirmed' WHERE run=? AND state='reserved'", (run,))
        store.event(db, run, "supervisor", "started" if row["state"] == "new" else "resumed")
    try:
        build = project.jobs if "project" in config else _exercise_jobs
        jobs = build(db, run, config, data)
        if not schedule(db, run, jobs, data, stop_after):
            return None
        state = data["review"]["state"]
        with db:
            db.execute("UPDATE runs SET state=? WHERE id=?", (state, run))
            store.event(db, run, "supervisor", state)
        return publish(db, work, run, data)
    except BaseException as exc:
        with db:
            db.execute("UPDATE runs SET state='failed',error=? WHERE id=?", (type(exc).__name__, run))
            db.execute("UPDATE steps SET state='interrupted' WHERE run=? AND state='running'", (run,))
            store.event(db, run, "supervisor", "failed", type(exc).__name__)
        raise
