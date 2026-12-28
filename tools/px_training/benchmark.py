"""Bounded model evaluation for the sorter. Record predictions before scoring."""
from collections import Counter
import itertools
import json
from math import log
import secrets
from time import monotonic

from . import fixture, models, store


def _features(labels, build):
    return (build == "toy-b", len(set(labels)) < len(labels),
            list(labels) == sorted(labels), "cyan" in labels)


def _examples(length):
    for labels in itertools.product(("amber", "blue", "cyan"), repeat=length):
        for build, sorter in (("toy-a", fixture._toy_a), ("toy-b", fixture._toy_b)):
            actual = sorter(labels)
            passed = Counter(actual) == Counter(labels) and actual == sorted(actual)
            yield _features(labels, build), passed


def _bayes(train):
    """Fit Bernoulli naive Bayes with Laplace smoothing."""
    weights = {}
    for outcome in (False, True):
        subset = [x for x, y in train if y == outcome]
        prior = log((len(subset) + 1) / (len(train) + 2))
        probs = [(sum(column)+1)/(len(subset)+2) for column in zip(*subset)]
        weights[outcome] = prior, probs

    def predict(x):
        def score(outcome):
            prior, probabilities = weights[outcome]
            return prior + sum(log(p if feature else 1-p) for p, feature in zip(probabilities, x))
        return score(True) > score(False)
    return predict


def _tree(rows, depth=2):
    """Fit a shallow decision tree using weighted Gini impurity."""
    def impurity(samples):
        yes = sum(y for _, y in samples)
        return 2 * yes * (len(samples) - yes) / max(1, len(samples))
    if not depth or not impurity(rows):
        choice = 2 * sum(y for _, y in rows) >= len(rows)
        return lambda x: choice
    splits = []
    for i in range(len(rows[0][0])):
        groups = [[row for row in rows if row[0][i] == v] for v in (False, True)]
        if all(groups):
            splits.append((sum(map(impurity, groups)), i, groups))
    if not splits:
        return _tree(rows, 0)
    _, i, groups = min(splits)
    children = [_tree(group, depth - 1) for group in groups]
    return lambda x: children[x[i]](x)


def local():
    """Predict contract outcomes on longer lists withheld from fitting."""
    fixture.load_context()
    train = list(itertools.chain.from_iterable(_examples(length) for length in range(4)))
    held = list(_examples(4))
    scores = []
    for name, fit in (("bernoulli-naive-bayes", _bayes), ("decision-tree-depth-2", _tree)):
        start = monotonic()
        model = fit(train)
        predictions = [model(x) for x, _ in held]
        elapsed = monotonic() - start
        errors = [pred for pred, (_, actual) in zip(predictions, held) if pred != actual]
        scores.append({"model": name, "correct": len(held)-len(errors), "total": len(held),
                       "false_pass": sum(errors), "false_fail": len(errors)-sum(errors),
                       "fit_predict_ms": round(elapsed*1000, 3)})
    return {"task": "Predict label-sort test outcomes", "train": len(train), "held_out": len(held),
            "split": "Length 0–3 training, length 4 evaluation, three labels and two builds",
            "features": ["build", "duplicates", "already sorted", "contains cyan"],
            "baseline": scores[0], "alternative": scores[1],
            "limitation": "Classical classifiers on a small synthetic distribution. No language model inference."}


QUESTIONS = (
    ("CASE-7 expects two blue labels.", True),
    ("The baseline preserved all label counts on CASE-7.", False),
    ("Both records identify the same harness.", True),
    ("An independent replay established the cause of the change.", False),
    ("The recorded current run covered all eight branch outcomes.", False),
    ("The current result matched the expected list.", True),
    ("Branch coverage improved between builds.", False),
    ("The baseline output is in ascending order.", True),
)


def language(tags):
    """Compare one to three OpenCode free catalog models on identical synthetic data."""
    if not 1 <= len(tags) <= 3 or len(set(tags)) != len(tags):
        raise ValueError("Choose one to three distinct model tags")
    for tag in tags:
        models.model_id(tag)
    context = fixture.load_context()
    prompt = models.SKILLS["grader"] + "\n" + store.encode({
        "records": context["records"], "statements": [text for text, _ in QUESTIONS]})
    if len(prompt.encode()) > 8192:
        raise ValueError("Benchmark input exceeds its byte budget")
    scores = []
    for tag in tags:
        start = monotonic()
        raw = models._invoke("grader", tag, prompt)
        vote, usage = models.parse_events(raw, "grader", len(QUESTIONS))
        actual = [answer == "supported" for answer in vote["judgments"]]
        wrong = [pred for pred, (_, truth) in zip(actual, QUESTIONS) if pred != truth]
        scores.append({"model": tag, "predictions": vote["judgments"],
                       "total": len(QUESTIONS), "correct": len(QUESTIONS)-len(wrong),
                       "false_accepts": sum(wrong), "false_rejects": len(wrong)-sum(wrong),
                       "elapsed_seconds": round(monotonic()-start, 3), "tokens": usage})
    return {"task": "OpenCode evidence judgments", "prompt_digest": store.digest(prompt),
            "baseline": scores[0], "alternatives": scores[1:], "items": QUESTIONS,
            "token_reservation": models.RESERVE * len(tags)}


def save(db, tags):
    output = language(tags) if tags else local()
    ident = secrets.token_hex(8)
    with db:
        db.execute("CREATE TABLE IF NOT EXISTS benchmarks(id TEXT PRIMARY KEY, time TEXT, payload TEXT, digest TEXT)")
        db.execute("INSERT INTO benchmarks VALUES(?,?,?,?)",
                   (ident, store.now(), store.encode(output), store.digest(output)))
    store.publish(store.WORK / ("benchmark-" + ident + ".json"),
                  json.dumps(output, ensure_ascii=False, indent=2) + "\n")
    return {"benchmark_id": ident, **output}
