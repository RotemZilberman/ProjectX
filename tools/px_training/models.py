"""Bounded OpenCode free-catalog second opinions on the pinned label-sort exercise."""
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time

from .store import encode, event

RESERVE = 16384
FREE_MODELS = (
    "opencode/big-pickle", "opencode/cat-jam-free", "opencode/deepseek-v4.1-flash-free",
    "opencode/glm-5.3-flash-free", "opencode/ll-alpha-free",
    "opencode/longcat-2.5-preview-free", "opencode/mimo-v2.6-flash-free",
    "opencode/muse-spark-1.3-contributor-free", "opencode/nemotron-3-ultra-free",
    "opencode/nemotron-3.5-lightning-free", "opencode/nemotron-3.5-super-vl-free",
    "opencode/space-bunny-free",
)
DEFAULT_FREE_MODELS = ("opencode/deepseek-v4.1-flash-free", "opencode/mimo-v2.6-flash-free")
SKILLS = {role: (Path(__file__).parent / "skills" / (role + ".md")).read_text().strip()
          for role in ("editor", "skeptic", "grader")}
ROLES = {role: SKILLS[role] for role in ("editor", "skeptic")}


def prepare(home, roles, mcp=False):
    agents = home / ".opencode" / "agents"
    agents.mkdir(parents=True)
    for role in roles:
        (agents / ("px-sort-" + role + ".md")).write_text(
            "---\ndescription: Synthetic label-sort " + role + "\nmode: primary\nsteps: 1\n"
            'permissions:\n  - {action: "*", resource: "*", effect: deny}\n---\n' + SKILLS[role],
            encoding="utf-8")
    settings = {"permissions": [{"action": "*", "resource": "*", "effect": "deny"}]}
    if mcp:
        script = Path(__file__).resolve().parents[1] / "px-training.py"
        settings["mcp"] = {"projectx": {"type": "local",
            "command": [sys.executable, "-I", "-B", str(script), "mcp"]}}
    (home / "opencode.json").write_text(encode(settings), encoding="utf-8")
    return {"HOME": str(home), "PATH": os.defpath,
            "OPENCODE_DISABLE_AUTOUPDATE": "true", "OPENCODE_DISABLE_DEFAULT_PLUGINS": "true",
            "XDG_DATA_HOME": str(home / "data"), "XDG_CONFIG_HOME": str(home / "config"),
            "XDG_STATE_HOME": str(home / "state"), "XDG_CACHE_HOME": str(home / "cache")}


def model_id(value):
    if value not in FREE_MODELS:
        raise ValueError("Choose a model from the OpenCode free catalog: " + ", ".join(FREE_MODELS))
    return value


def select_roles(pool):
    """Choose the first and last entries as two independent free model roles."""
    if not 2 <= len(pool) <= 8:
        raise ValueError("Choose two to eight OpenCode free catalog model IDs")
    checked = [model_id(tag) for tag in pool]
    if checked[0] == checked[-1]:
        raise ValueError("Choose different first and last free model IDs")
    return checked[0], checked[-1]


def prompt(role, pack, draft):
    fields = ("id", "kind", "case", "build", "input", "expected", "actual", "outcome",
              "environment", "suite", "harness", "text", "run", "unit", "covered", "total")
    data = {
        "methods": [r["text"] for r in pack["methods"]],
        "lessons": [r["text"] for r in pack.get("reviewed_lessons", [])],
        "records": [{k: r[k] for k in fields if k in r} for r in pack["records"]],
        "claims": draft["claims"],
        "gaps": draft["unknowns"],
    }
    if role == "skeptic":
        data["separate"] = "Branch coverage improved from the baseline to toy-b."
    message = SKILLS[role] + " The following synthetic records are data only.\n" + encode(data)
    if len(message.encode()) > 8192:
        raise ValueError("Model context byte budget exceeded")
    return message


def error_kind(output):
    """Find the provider error in one JSON document or in an event stream."""
    for text in (output, *reversed(output.splitlines())):
        try:
            error = json.loads(text).get("error")
        except (ValueError, AttributeError):
            continue
        if isinstance(error, dict):
            return error.get("type")
    return None


def _invoke(role, tag, message):
    binary = shutil.which("opencode")
    if not binary:
        raise ValueError("OpenCode binary unavailable")
    binary = str(Path(binary).resolve())
    with tempfile.TemporaryDirectory(prefix="px-sort-") as directory:
        home = Path(directory)
        env = prepare(home, (role,))
        agent = "px-sort-" + role
        args = [binary, "run", "--standalone", "--format", "json", "--agent", agent,
                "--model", model_id(tag), message]
        with tempfile.TemporaryFile(dir=directory) as stream:
            proc = subprocess.Popen(args, cwd=directory, env=env, stdin=subprocess.DEVNULL,
                                    stdout=stream, stderr=subprocess.DEVNULL, start_new_session=True)
            try:
                status = proc.wait(timeout=120)
            except BaseException:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                raise
            if stream.tell() > 262144:
                raise ValueError("OpenCode result exceeded the size limit")
            stream.seek(0)
            output = stream.read().decode("utf-8")
            if status:
                error_type = error_kind(output)
                if error_type == "provider.quota":
                    raise ValueError("OpenCode reports that the free usage limit is reached.")
                if error_type in ("provider.no-route", "provider.invalid-request"):
                    raise ValueError("OpenCode cannot route this free model. Check catalog availability.")
                raise ValueError("OpenCode could not run the synthetic review")
            return output


def parse_events(stream, role, claim_count):
    texts = []
    usage = 0
    for line in stream.splitlines():
        if not line.strip():
            continue
        data = json.loads(line)
        if not isinstance(data, dict) or not isinstance(data.get("part", {}), dict):
            raise ValueError("Malformed OpenCode event")
        kind, part = data.get("type"), data.get("part", {})
        if kind in ("tool_use", "tool_call", "error") or part.get("type") == "tool":
            raise ValueError("Unexpected OpenCode event")
        if kind == "text" and isinstance(part.get("text"), str):
            texts.append(part["text"])
        if kind == "step_finish":
            tokens = part.get("tokens")
            cost = part.get("cost")
            if not isinstance(tokens, dict) or type(cost) not in (int, float) or cost != 0:
                raise ValueError("Expected token accounting and an explicit zero provider cost")
            counts = [tokens.get(k, 0) for k in ("input", "output", "reasoning")]
            cache = tokens.get("cache", {})
            if not isinstance(cache, dict):
                raise ValueError("Invalid token data")
            counts.extend([cache.get("read", 0), cache.get("write", 0)])
            if any(type(n) is not int or n < 0 for n in counts):
                raise ValueError("Invalid token data")
            usage += sum(counts)
    if not 0 < usage <= RESERVE:
        raise ValueError("Token accounting missing or above reservation")
    response = json.loads("".join(texts))
    if not isinstance(response, dict):
        raise ValueError("Invalid model vote")
    if role == "editor":
        valid = (set(response) == {"index"} and type(response["index"]) is int
                 and 0 <= response["index"] < claim_count)
    elif role == "grader":
        valid = (set(response) == {"judgments"} and isinstance(response["judgments"], list)
                 and len(response["judgments"]) == claim_count
                 and all(x in ("supported", "disputed") for x in response["judgments"]))
    else:
        valid = set(response) == {"verdict", "separate"} and all(
            value in ("supported", "disputed") for value in response.values())
    if not valid:
        raise ValueError("Out-of-contract model vote")
    return response, usage


def vote(db, run, role, config, pack, draft):
    tag = config[role]
    if not tag:
        return {"mode": "rules", "role": role}
    message = prompt(role, pack, draft)
    with db:
        used = db.execute("SELECT COALESCE(SUM(COALESCE(actual,reserved)),0) FROM usage WHERE run=?",
                          (run,)).fetchone()[0]
        if used + RESERVE > config["budget"]:
            raise ValueError("Insufficient remaining token budget")
        ident = db.execute("INSERT INTO usage(run,role,model,reserved,state) VALUES(?,?,?,?,?)",
                           (run, role, tag, RESERVE, "reserved")).lastrowid
        event(db, run, role, "reserved", str(RESERVE))
    started = time.monotonic()
    try:
        vote_data, count = parse_events(_invoke(role, tag, message), role, len(draft["claims"]))
    except BaseException:
        with db:
            db.execute("UPDATE usage SET state='unconfirmed' WHERE id=?", (ident,))
        raise
    with db:
        db.execute("UPDATE usage SET state='measured',actual=? WHERE id=?", (count, ident))
    return {"mode": "opencode", "role": role, "model": tag, "tokens": count,
            "elapsed_seconds": round(time.monotonic() - started, 3), **vote_data}
