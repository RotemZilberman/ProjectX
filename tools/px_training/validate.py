"""End-to-end integration check of the bundled training exercise."""
import json
from . import benchmark, debugger, evidence, models, opencode_check, pipeline, store


def _inference(scores, results):
    """Record what each hosted call reported. The event parser rejects any nonzero cost."""
    calls = [{"role": "grader", "model": s["model"], "tokens": s["tokens"], "provider_cost_usd": 0}
             for s in (scores["baseline"], *scores["alternatives"])]
    calls += [{"role": role, "model": results[role]["model"], "tokens": results[role]["tokens"],
               "provider_cost_usd": 0} for role in models.ROLES]
    return {"calls": calls, "negative_control": results["skeptic"]["separate"] == "disputed",
            "model_agreement": results["skeptic"]["verdict"] == "supported"}


def run(db, tags=None, *, no_inference=False):
    if no_inference and tags is not None:
        raise ValueError("Cannot select models with --no-inference")
    if not no_inference and tags is None:
        tags = models.DEFAULT_FREE_MODELS
    if tags is not None and (not 1 <= len(tags) <= 3 or len(set(tags)) != len(tags)):
        raise ValueError("Choose one to three distinct model IDs")
    samples = store.ROOT / "docs/examples/test-evidence/imports"
    inputs = {"junit": "toy-a.junit.xml", "pytest": "toy-b.pytest.json", "coverage": "toy-b.coverage.json"}
    ids = [evidence.ingest(db, key, samples / name)["sha256"] for key, name in inputs.items()]
    check = opencode_check.check()
    scores = benchmark.save(db, tags)
    editor, skeptic = (tags[0], tags[-1]) if tags else (None, None)
    config = pipeline.configuration(editor, skeptic, backend="docker", attachments=ids)
    ident = pipeline.create(db, config)
    paused = pipeline.execute(db, store.WORK, ident, "evaluation")
    if paused is not None or store.get_run(db, ident)["state"] != "paused":
        raise ValueError("Validation did not pause at the evaluation checkpoint")
    checkpoint = store.results(db, ident)
    if not {"evaluation", "replay"} <= checkpoint.keys():
        raise ValueError("Incomplete evaluation checkpoint")
    isolation = checkpoint["replay"]["isolation"]
    if (isolation.get("backend") != "docker" or isolation.get("isolated") is not True
            or isolation.get("matches_memory") is not True):
        raise ValueError("Validation requires an isolated Docker replay matching the reference")
    debug = debugger.save(db, debugger.capture())
    path = pipeline.execute(db, store.WORK, ident)
    original = evidence.verify(db, store.WORK, ident)
    pipeline.execute(db, store.WORK, ident)
    if evidence.verify(db, store.WORK, ident) != original:
        raise ValueError("Recreated report is inconsistent")
    results = store.results(db, ident)
    if any(results.get(key) != value for key, value in checkpoint.items()):
        raise ValueError("Checkpoint changed during recovery")
    expected_mode = "rules" if no_inference else "opencode"
    for role in models.ROLES:
        vote = results[role]
        if vote["mode"] != expected_mode or vote.get("model") != config[role]:
            raise ValueError("Unexpected review mode or model for " + role)
    check["model_inference"] = all(results[role]["mode"] == "opencode" for role in models.ROLES)
    comparisons = [scores["alternative"]] if no_inference else scores["alternatives"]
    summary = [{key: score[key] for key in ("model", "correct", "total")}
               for score in (scores["baseline"], *comparisons)]
    verdict = {"opencode": check, "report": str(path), "run": ident, "bundle": original,
               "benchmark_scores": summary, "benchmark_task": scores["task"],
               "benchmark_id": scores["benchmark_id"], "review": results["review"],
               "docker": results["replay"]["isolation"], "recovered": True, "teaching_cpu": debug}
    if not no_inference:
        verdict["inference"] = _inference(scores, results)
    store.publish(store.WORK / ("validation-" + ident + ".json"),
                  json.dumps(verdict, sort_keys=True, indent=2) + "\n")
    return verdict
