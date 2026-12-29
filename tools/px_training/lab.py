"""Prove or refute one lead on our own lab copy. A person approves the exact plan, and scripts decide the result.

R4 means that the violation was observed. R5 means that its effect was shown end to end, and that the debugger saw our input at the
claimed line during the attack. Plans hold typed requests and probes. The only command that can run is written by the supervisor.
"""
import base64
import hashlib
import html
import io
import json
import os
from pathlib import Path
import re
import secrets
import struct
import subprocess
import tarfile
import time
from urllib.parse import unquote

from . import audit, confine, elf, importers, px_gdb, px_send, schema, scope, stages, store, toolbox

SENDER = Path(px_send.__file__).resolve()
SECONDS, REQUEST_BYTES = 600, 64 * 1024
LIMITS = {"requests": 50, "request_bytes": REQUEST_BYTES, "run_seconds": SECONDS, "ceiling": "R5"}
LEVEL = {"reached": "R2", "marker-at-sink": "R3", "oversize": "R3", "crash": "R4", "shell-syntax": "R4", "canary-read": "R4",
         "format-literal": "R4", "access": "R4", "command-run": "R4", "pc-control": "R4", "login": "R4"}  # A watched goal raises this to R5.
GROUPS = {"command": ("CWE-77", "CWE-78", "CWE-88", "CWE-94", "CWE-95"),
          "memory": ("CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-123", "CWE-131", "CWE-134", "CWE-190", "CWE-191", "CWE-415", "CWE-416", "CWE-680",
                     "CWE-787", "CWE-805", "CWE-806"),
          "credentials": ("CWE-200", "CWE-256", "CWE-312", "CWE-319", "CWE-384", "CWE-497", "CWE-522", "CWE-532", "CWE-538", "CWE-552", "CWE-640"),
          "access": ("CWE-259", "CWE-284", "CWE-285", "CWE-287", "CWE-288", "CWE-290", "CWE-294", "CWE-303", "CWE-305", "CWE-306", "CWE-321", "CWE-330",
                     "CWE-425", "CWE-613", "CWE-639", "CWE-798", "CWE-862", "CWE-863"),
          "path": ("CWE-22", "CWE-23", "CWE-36", "CWE-59", "CWE-73")}
# What counts as success for each kind of flaw. Weaker results are kept, but they do not settle a lead.
GOALS = {"command": (("command-run",), "Our command runs on the lab device: it writes a number that only a shell could have calculated"),
         "memory": (("pc-control",), "The program jumps to an address taken from our request, so an attacker controls what runs next"),
         "credentials": (("login",), "Without any credential, take one from the device and use it to open a page that only a logged-in user may see"),
         "access": (("access", "login"), "A user without the right gets the protected result"),
         "path": (("canary-read",), "The reply holds the content of a planted file that must stay out of reach"),
         "other": (("command-run", "pc-control", "login", "access", "canary-read", "crash"), "The effect that the claim names is seen from outside")}
ARTEFACT = {"crash": "crash-log", "access": "response-diff", "canary-read": "response-diff"}
SHELL_CWES = ("CWE-77", "CWE-78", "CWE-88")
# In a value with our command, only separators and quotes may stand around it. No other command fits in.
# The rest of a text line after a semicolon: name=value, a known flag, or the end of an address.
PARAMETER = re.compile(r"\s*(?:[\w.-]+=[^\s;]*|lr|ob|rport|@[\w.:\[\]-]+)?[\s>\"']*(?:SIP/2\.0)?\s*")
COMMAND_VALUE = re.compile(r"[^;|&<>\n\r$`(){}]*[;|&\n\r$(`'\"\s]*\{command(?::(?:raw|nospace|print))*\}[;|&#'\"\s)`]*")
AT_SINK = ("reached", "marker-at-sink", "oversize", "crash")  # These need a probe at the sink.
CRASH = re.compile(rb"AddressSanitizer|UndefinedBehaviorSanitizer|stack smashing detected|signal (?:11|6|7|4)\b|Segmentation fault|"
                   rb"SIGSEGV|SIGABRT|buffer overflow detected|core dumped", re.I)
SHELL_ERROR = re.compile(rb"unterminated quoted string|unexpected EOF while looking for matching|unmatched ['\"]", re.I)
FIELDS = {"schema_version", "network", "containers", "service", "endpoints", "identities", "states", "patched_state",
          "shipped_root", "container_root", "service_files", "baseline", "known_gaps"}


def group(cwe):
    return next((name for name, cwes in GROUPS.items() if cwe in cwes), "other")


def goal(cwe):
    """The checks that settle a flaw of this kind, and what they show."""
    checks, text = GOALS[group(cwe)]
    return {"checks": list(checks), "success": text}


def init(db):
    db.execute("""CREATE TABLE IF NOT EXISTS lab_runs(
        id INTEGER PRIMARY KEY, project TEXT NOT NULL, run TEXT NOT NULL UNIQUE, lead TEXT, plan TEXT, started TEXT NOT NULL,
        finished TEXT, outcome TEXT, detail TEXT)""")


# Adapter -----------------------------------------------------------------------------------------------------------

def adapter(target):
    """Read run/lab.json and check it strictly. run/px-lab is the only program of the target that this module calls."""
    paths = target / "run/lab.json", target / "run/px-lab"
    if any(p.resolve() != p or not p.is_file() for p in paths) or not os.access(paths[1], os.X_OK):
        raise ValueError("The target needs run/lab.json and an executable run/px-lab. See docs/LAB-ADAPTER.md")
    data = importers.json_object(paths[0].read_bytes())
    named = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,59}")
    parts = data.pop("components", [])
    if set(data) != FIELDS or data["schema_version"] != 1:
        raise ValueError("run/lab.json needs exactly these fields: " + ", ".join(sorted(FIELDS)))
    names = [data["network"], data["service"], *data["containers"], *data["endpoints"], *data["identities"], *data["states"]]
    if any(not isinstance(n, str) or not named.fullmatch(n) for n in names) or data["service"] not in data["containers"]:
        raise ValueError("run/lab.json has an invalid name, or the service is not one of its containers")
    for name, row in data["endpoints"].items():
        if set(row) != {"container", "port", "protocol", "exposure"} or row["container"] not in data["containers"] \
                or row["protocol"] not in ("http", "https", "tcp", "udp") or row["exposure"] not in ("remote", "local") \
                or type(row["port"]) is not int or not 0 < row["port"] < 65536:
            raise ValueError(f"Endpoint {name} needs a lab container, port, protocol and exposure")
    if data["identities"].get("anonymous", 0) is not None:
        raise ValueError("Identities need anonymous: null")
    if not data["states"] or data["patched_state"] not in (None, *data["states"]) or not data["baseline"] or not data["service_files"]:
        raise ValueError("Give at least one state, one baseline request and one service file")
    root = target / data["shipped_root"]
    if root.resolve() != root or not root.is_relative_to(target) or not root.is_dir():
        raise ValueError("shipped_root must be a folder in the target")
    for row in parts:
        if not isinstance(row, dict) or set(row) != {"name", "kind", "container", "file", "why"} or any(not isinstance(v, str) or not v for v in row.values()) \
                or row["kind"] not in ("shipped", "on-demand", "mock") or row["container"] not in data["containers"]:
            raise ValueError("Each component needs name, kind (shipped, on-demand or mock), container, file and why")
        base = target / "run" if row["kind"] == "mock" else root
        if (base / row["file"]).resolve() != base / row["file"] or not (base / row["file"]).is_file():
            raise ValueError(f"Component {row['name'][:40]} needs a real file: under run/ for a mock, and under shipped_root otherwise")
    data["components"] = parts
    data["digest"] = store.digest([stages._sha(p) for p in paths])
    return data


def _expanded(request):
    return px_send.message(px_send.prepare([request], px_send.kit())[0], "PXMARK" + "0" * 12, "lab")


def validate(target, lab, plan, cwe=None):
    """Refuse a plan that names anything outside the lab, exceeds the caps or could do more than its check needs.

    With a cwe, the shell rules apply to every check of a command injection lead, because no person reads the plan first.
    """
    schema.check(plan, "plan")
    oracle, probes = plan["oracle"], {p["name"]: p for p in plan["probes"]}
    groups = {k: plan.get(k, []) for k in ("requests", "control", "positive")}
    if not groups["requests"] or not groups["control"]:
        raise ValueError("A plan needs trigger requests and control requests")
    if plan["state"] not in lab["states"]:
        raise ValueError("Unknown lab state")
    for request in [*groups["requests"], *groups["control"], *groups["positive"], *lab["baseline"]]:
        _request(lab, request, oracle, cwe in SHELL_CWES)
    if groups["requests"] == groups["control"]:
        raise ValueError("The control must differ from the trigger")
    if len(probes) != len(plan["probes"]):
        raise ValueError("Probe names must be unique")
    for probe in probes.values():
        module = target / lab["shipped_root"] / probe["module"]
        if module.resolve() != module or not module.is_relative_to(target / lab["shipped_root"]) or not module.is_file():
            raise ValueError("A probe must name a real file in the shipped root")
        if not re.fullmatch(r"0x[0-9a-f]{1,16}", probe["address"]) or not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", probe["name"]) or any(
                not re.fullmatch(r"[a-z][a-z0-9]{1,4}", c["register"]) or not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", c["name"]) for c in probe["capture"]):
            raise ValueError("A probe needs a file address such as 0x1d2c4, plain names and plain register names")
    captures = {c["name"]: c["as"] for c in probes.get(plan.get("sink"), {"capture": []})["capture"]}
    if oracle in AT_SINK and plan.get("sink") not in probes:
        raise ValueError(f"The {oracle} check needs a probe at the sink")
    if oracle == "marker-at-sink" and "text" not in captures.values():
        raise ValueError("Capture the text that reaches the sink")
    if (oracle == "oversize" or (oracle == "crash" and "length" in plan)) and (captures.get(plan.get("length")) != "number" or "limit" not in plan):
        raise ValueError("Name the captured length and the size of the destination")
    if oracle in ("access", "login") and (not plan.get("proof_text") or not groups["positive"] or {r["identity"] for r in groups["requests"]}
                               & {r["identity"] for r in groups["positive"]}):
        raise ValueError("This check needs proof_text and a positive request by an allowed identity")
    text = json.dumps(groups["requests"])
    others = json.dumps([groups["control"], groups["positive"], lab["baseline"]])
    if (oracle == "command-run") != ("{command" in text) or (oracle == "pc-control") != ("{pattern:" in text) or "{command" in others or "{pattern:" in others:
        raise ValueError("Use {command} in the trigger of command-run and {pattern:N} in the trigger of pc-control, and nowhere else")
    if oracle in ("command-run", "pc-control", "login") and plan.get("sink") not in probes:
        raise ValueError(f"The {oracle} check needs a probe at the flawed line, named as sink")
    _login(plan, groups["requests"], oracle)
    if oracle in ("marker-at-sink", "format-literal") and "{marker}" not in text or oracle == "format-literal" and "{marker}%%{marker}" not in unquote(text.replace("%%", "%25%25")):
        raise ValueError("The trigger must contain {marker}" + ("%%{marker}" if oracle == "format-literal" else ""))
    if plan.get("positive_probe") not in (None, *probes):
        raise ValueError("Unknown positive probe")
    return plan


def _login(plan, requests, oracle):
    """A login chain starts with nothing, takes a value from a reply, and uses it in the last request."""
    rules, used = plan.get("extract", []), [m[1] or m[4] for m in px_send.GOT.finditer(json.dumps(requests))]
    if oracle != "login":
        if rules or used:
            raise ValueError("Only a login check takes values from replies")
        return
    names = [r["name"] for r in rules]
    if len(set(names)) != len(names) or set(used) - set(names) or any(not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", n) or r["request"] >= len(requests) - 1 for n, r in zip(names, rules)):
        raise ValueError("Name each captured value once, and take it from a request before the last one")
    if any(r["identity"] != "anonymous" for r in requests) or not px_send.GOT.search(json.dumps(requests[-1])):
        raise ValueError("A login chain is anonymous, and its last request must use a captured value")


def _strings(data):
    return [data] if isinstance(data, str) else [x for v in (data.values() if isinstance(data, dict) else data) for x in _strings(v)] if isinstance(data, (dict, list)) else []


def _values(body):
    """The separate values of a request body: JSON strings, XML texts or form fields."""
    if body.lstrip().startswith("<"):
        return [html.unescape(x) for x in re.split(r"<[^<>]*>", body)]
    try:
        return _strings(json.loads(body)) if body.lstrip()[:1] in ("{", "[") and body[1:2] != "c" else re.split(r"[&=?]", body)
    except ValueError:
        return re.split(r"[&=?]", body)


def _text(text, shell):
    """Check a message of a text protocol. In SIP, a semicolon starts a parameter, so only name=value may follow one."""
    if any(not c.isprintable() and c not in "\r\n\t" for c in text):
        raise ValueError("text holds printable characters and line ends. Use raw_hex for other bytes")
    whole = unquote(unquote(text))
    shell = shell or "{command" in whole
    for number, line in enumerate(re.split(r"[\r\n]+", whole)):
        # Our command and the separators around it count as one separator. What follows it must be harmless as well.
        rest = re.sub(r"[;|&$(`'\"\s]*\{command(?::(?:raw|nospace|print))*\}[;|&#'\"\s)`]*", ";", line)
        if re.search(r"\$\(|`|%[-\d$.*hlqjzt]*n", rest):
            raise ValueError("A request holds a command substitution or a %n format. The proof stops before code or memory changes")
        if shell and (re.search(r"[|&$]", rest) or any(p.strip() and not PARAMETER.fullmatch(p) for p in rest.split(";")[1:])
                      or number and line.strip() and not re.match(r"\s*[\w-]+\s*[:=]", line)):
            raise ValueError("Next to a shell check, a line may hold only parameters such as ;tag=1. To run a command, use {command}")


def _request(lab, request, oracle, shell=False):
    shell = shell or oracle in ("shell-syntax", "command-run")
    if request["endpoint"] not in lab["endpoints"] or request["identity"] not in lab["identities"]:
        raise ValueError("A request names an unknown endpoint or identity")
    tcp = lab["endpoints"][request["endpoint"]]["protocol"] in ("tcp", "udp")
    if tcp != bool({"raw_hex", "text"} & set(request)) or (tcp and set(request) not in ({"endpoint", "identity", "raw_hex"}, {"endpoint", "identity", "text"})):
        raise ValueError("Use text or raw_hex for a tcp or udp endpoint, and method, path, headers and body for a web endpoint")
    if "text" in request:
        _text(request["text"], shell)
    elif tcp:
        if not re.fullmatch(r"(?:[0-9a-f]{2}|\{marker\}|\{pattern:\d{1,5}\})+", request["raw_hex"]) or shell:
            raise ValueError("raw_hex takes lower-case hex pairs, and a shell check cannot use it")
    else:
        head = [request.get("method", "GET"), request.get("path", "/"), *(x for h in request.get("headers", []) for x in h)]
        if any(len(h) != 2 for h in request.get("headers", [])) or any(not x.isprintable() for x in head) or " " in request.get("path", "/") \
                or not re.fullmatch(r"[A-Z]{3,20}", head[0]) or not head[1].startswith("/"):
            raise ValueError("A request has an invalid method, path or header")
        values = [unquote(unquote(v)) for v in [*re.split(r"[&=?]", request.get("path", "")), *_values(request.get("body", ""))]]
        values += [unquote(h[1]) for h in request.get("headers", [])]
        ours = [v for v in values if "{command" in v]
        if any(not COMMAND_VALUE.fullmatch(v) for v in ours):
            raise ValueError("Around {command}, a value may hold plain text first, then only separators and quotes")
        values = [v for v in values if v not in ours]
        if any(re.search(r"\$\(|`|%[-\d$.*hlqjzt]*n", v) for v in values):
            raise ValueError("A request holds a command substitution or a %n format. The proof stops before code or memory changes")
        if shell and any(re.search(r"[;|&<>\n\r$]", v) for v in values):
            raise ValueError("A shell check may add one unmatched quote and no other shell syntax. To run a command, use {command}")
    if len(_expanded(request)) > REQUEST_BYTES:
        raise ValueError("A request is larger than 64 KiB")


def approval(lab, target, plan):
    """Everything an approval covers. Any change to it voids the approval."""
    files = [stages._sha(target / lab["shipped_root"] / f) for f in [*lab["service_files"], *(p["module"] for p in plan["probes"])]]
    return store.digest([plan, lab["digest"], files])


# Isolation ---------------------------------------------------------------------------------------------------------

def _docker(*args, seconds=60, data=None):
    done = subprocess.run(["docker", *args], capture_output=True, timeout=max(1, seconds), input=data)
    if done.returncode:
        raise ValueError(f"docker {args[0]} failed: " + done.stderr.decode(errors="replace").strip()[-200:])
    return done.stdout


def isolation_problems(lab, containers, networks, processes=()):
    """Judge Docker's own state. No packet is sent to test it, because a leak would then reach a real host."""
    found, allowed = [], set(lab["containers"])
    for row in containers:
        name, host = row["Name"].lstrip("/"), row["HostConfig"]
        if host.get("Privileged") or host.get("NetworkMode") == "host" or host.get("PidMode") == "host" or host.get("IpcMode") == "host":
            found.append(f"{name} shares the host's privileges, network or processes")
        if {c.upper().removeprefix("CAP_") for c in host.get("CapAdd") or ()} & {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_MODULE", "SYS_RAWIO"}:
            found.append(f"{name} has a powerful capability")
        if any(host.get("PortBindings") or {}) or any(v for v in (row["NetworkSettings"].get("Ports") or {}).values()):
            found.append(f"{name} publishes a port")
        if any("docker.sock" in m.get("Source", "") for m in row.get("Mounts") or ()):
            found.append(f"{name} can control Docker")
        for network in row["NetworkSettings"]["Networks"]:
            if network not in networks:
                found.append(f"{name} uses the unknown network {network}")
            elif not networks[network].get("Internal"):
                found.append(f"{name} is on {network}, which can reach other hosts")
    for network, row in networks.items():
        for extra in {c["Name"] for c in (row.get("Containers") or {}).values()} - allowed:
            found.append(f"{extra} is attached to {network} but is not part of the lab")
    if lab["network"] not in networks:
        found.append("The lab network is missing")
    for line in processes:
        if "qemu-system" in line and re.search(r"-(?:netdev|nic|net)[ =]\S*user", line):
            if any("restrict=on" not in part and "restrict=y" not in part for part in re.findall(r"-(?:netdev|nic|net)[ =](\S*user\S*)", line)):
                found.append("QEMU user networking runs without restrict=on")
    return sorted(set(found))


def prove_isolation(lab, seconds=60):
    containers = json.loads(_docker("inspect", "--type", "container", *lab["containers"], seconds=seconds))
    used = sorted({n for c in containers for n in c["NetworkSettings"]["Networks"]} | {lab["network"]})
    networks = {n["Name"]: n for n in json.loads(_docker("network", "inspect", *[n for n in used if n not in ("none",)], seconds=seconds))}
    networks["none"] = {"Internal": True}
    lines = []
    for row in containers:
        if row["State"]["Running"]:
            lines += _docker("top", row["Id"], "-eo", "pid,args", seconds=seconds).decode(errors="replace").splitlines()
    problems = isolation_problems(lab, containers, networks, lines)
    if problems:
        raise ValueError("The lab is not isolated. " + ". ".join(problems[:5]))
    service = next(c for c in containers if c["Name"].lstrip("/") == lab["service"])
    return {"boot": f"{service['Id'][:12]}@{service['State']['StartedAt']}", "image": service["Image"], "networks": sorted(set(networks) - {"none"})}


# Running -----------------------------------------------------------------------------------------------------------

class Lab:
    """One bounded session with the target's lab. Leaving the block always stops it."""

    def __init__(self, target, lab):
        self.target, self.lab, self.end, self.token = target, lab, time.monotonic() + SECONDS, secrets.token_hex(8)
        # An agent may have written px-lab, so it runs behind the same walls as the agent.
        self.box = confine.Box(target, "lab") if confine.available() and not confine.waived() else None

    def __enter__(self):
        if self.box:
            self.box.__enter__()
        return self

    def __exit__(self, *_):
        try:
            self.end = max(self.end, time.monotonic() + 60)
            self.call("down", check=False)
        finally:
            if self.box:
                self.box.__exit__()

    def _command(self, *args):
        """The command line and environment for one adapter verb."""
        args = [str(self.target / "run/px-lab"), *args]
        if self.box:
            return self.box.command(args), self.box.env
        return args, {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "DOCKER_HOST", "DOCKER_CONTEXT", "TMPDIR", "LANG")}

    def left(self, limit=SECONDS):
        rest = self.end - time.monotonic()
        if rest <= 0:
            raise ValueError("The run reached its time limit")
        return min(limit, rest)

    def call(self, *args, check=True, seconds=180):
        command, env = self._command(*args)
        try:
            done = subprocess.run(command, cwd=self.target / "run", env=env, stdin=subprocess.DEVNULL,
                                  capture_output=True, timeout=self.left(seconds))
        except subprocess.TimeoutExpired:
            if check:
                raise ValueError(f"px-lab {args[0]} took too long") from None
            return b""
        if check and done.returncode:
            raise ValueError(f"px-lab {args[0]} failed: " + done.stderr.decode(errors="replace").strip()[-200:])
        return done.stdout

    def start(self, state):
        self.call("reset", state)
        self.call("ready")
        return prove_isolation(self.lab, self.left(60))

    def matches_shipped(self, names):
        """Compare the files inside the lab with the extracted firmware, without trusting the adapter."""
        for name in sorted(set(names)):
            inside = self.lab["container_root"].rstrip("/") + "/" + name
            with tarfile.open(fileobj=io.BytesIO(_docker("cp", "-L", f"{self.holder(name)}:{inside}", "-", seconds=self.left(120)))) as tar:
                member = tar.next()
                data = tar.extractfile(member).read() if member and member.isfile() else b""
            if hashlib.sha256(data).hexdigest() != stages._sha(self.target / self.lab["shipped_root"] / name):
                return False
        return True

    def holder(self, name):
        """The container that runs this file."""
        return next((c["container"] for c in self.lab["components"] if c["file"] == name and c["kind"] != "mock"), self.lab["service"])

    def ran(self, values, phase):
        """Did our command run? Its result is a number that no request contained."""
        number = values["product"].encode()
        if any(number in x for x in [phase["log"].encode(), *_bodies(phase)]):
            return True
        for name in self.lab["containers"]:
            done = subprocess.run(["docker", "exec", name, "cat", "/tmp/" + values["file"]], capture_output=True, timeout=self.left(30))
            if done.returncode == 0 and done.stdout.strip() == number:
                return True
        return False

    def pids(self):
        return set(json.loads(self.call("ident"))["pids"])

    def maps(self):
        """Return {pid: {path: lowest address of a mapping at file offset 0}}."""
        found, pid = {}, None
        for line in self.call("maps").decode(errors="replace").splitlines():
            if match := re.fullmatch(r"== pid (\d+)", line.strip()):
                pid = int(match[1])
                found[pid] = {}
            elif pid is not None and (match := re.match(r"([0-9a-f]+)-[0-9a-f]+ \S+ ([0-9a-f]+) \S+ \d+\s+(/.+)", line)):
                if int(match[2], 16) == 0:
                    found[pid].setdefault(match[3], int(match[1], 16))
        return found

    def places(self):
        table = {}
        for name, row in self.lab["endpoints"].items():
            for who, file in self.lab["identities"].items():
                extra = []
                if file:
                    path = self.target / file
                    if path.resolve() != path or not path.is_relative_to(self.target / "work"):
                        raise ValueError("Credential files belong under work/")
                    extra = [list(h) for h in json.loads(path.read_text())["headers"].items()]
                table[f"{name}/{who}"] = [row["container"], row["port"], "udp" if row["protocol"] == "udp" else row["protocol"] == "https", extra]
        return table

    def send(self, requests, marker, extract=()):
        job = json.dumps({"requests": requests, "marker": marker, "places": self.places(), "extract": list(extract)}).encode()
        name = f"px-client-{self.token}-{secrets.token_hex(3)}"
        args = ["run", "--rm", "-i", "--name", name, "--network", self.lab["network"], "--read-only",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "256m", "--pids-limit", "32",
                "-v", f"{SENDER}:/px_send.py:ro", toolbox.IMAGE, "python3", "-I", "/px_send.py", "-"]
        try:
            return json.loads(_docker(*args, seconds=self.left(180), data=job))
        except BaseException:  # Stopping the client command leaves its container running on the lab network.
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60)
            raise

    def _script(self, probes):
        """Write the debugger file. Only checked names and numbers enter it, because such files can run programs."""
        pid, table = next(((p, t) for p, t in sorted(self.maps().items()) if all(self._inside(x) in t for x in probes)), (None, None))
        if pid is None:
            return None, None
        lines = ["set pagination off", "set confirm off", "set auto-load off", "set print elements 400", "set print repeats unlimited", "handle SIGPIPE nostop noprint pass"]
        for probe in probes:
            raw = (self.target / self.lab["shipped_root"] / probe["module"]).read_bytes()
            address = table[self._inside(probe)] - elf.load_address(raw) + int(probe["address"], 16)
            lines += [f"break *{address:#x}", "commands", "silent", f'printf "PXHIT {self.token} {probe["name"]}\\n"']
            for c in probe["capture"]:
                lines += [f'printf "PXCAP {self.token} {c["name"]} "', f"output/{'d (unsigned long)' if c['as'] == 'number' else 'x '}${c['register']}", 'printf "\\n"']
                if c["as"] == "text":
                    lines += [f'printf "PXTXT {self.token} {c["name"]} "', f"x/s ${c['register']}"]
            lines += ["continue", "end"]
        # Reading $pc fails when nothing is attached, and that ends the script before the ready line.
        return pid, "\n".join([*lines, f'printf "PXREADY {self.token} %#lx\\n", (unsigned long)$pc', "continue"]) + "\n"

    def _inside(self, probe):
        return self.lab["container_root"].rstrip("/") + "/" + probe["module"]

    def phase(self, requests, marker, probes=(), observer=None, extract=()):
        """Send one group of requests and collect everything that the checks may look at."""
        before, logs, output = self.pids(), self.call("logs"), b""
        if probes or observer:
            pid, script = observer or self._script(probes)
            if pid is None:
                raise ValueError("A probed file is not loaded in the running service")
            file = self.target / "run" / f".px-probe-{self.token}.gdb"
            file.write_text(script)
            file.chmod(0o644)  # The container may read it as another user. It holds no secret.
            command, env = self._command("probe", str(pid), str(file), "120")
            process = subprocess.Popen(command, cwd=self.target / "run", env=env,
                                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            try:
                os.set_blocking(process.stdout.fileno(), False)
                limit = time.monotonic() + self.left(60)

                def drain():
                    nonlocal output
                    output += process.stdout.read() or b""

                while f"PXREADY {self.token}".encode() not in output:
                    if process.poll() is not None or time.monotonic() > limit:
                        drain()
                        raise ValueError("The debugger did not attach: " + output.decode(errors="replace").strip()[-300:])
                    drain()
                    time.sleep(0.1)
                replies = self.send(requests, marker, extract)
                if process.poll() is None:
                    self.call("unprobe", check=False, seconds=30)  # The service may have died. A debugger that stays is caught below.
                stop = time.monotonic() + 20
                while process.poll() is None and time.monotonic() < stop:
                    drain()
                    time.sleep(0.05)
                drain()
                if process.poll() is None:  # A debugger that stays attached would blind the next phase.
                    raise ValueError("The debugger did not stop")
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                process.stdout.close()
                file.unlink(missing_ok=True)
        else:
            replies = self.send(requests, marker, extract)
            time.sleep(1)  # A crash and its log line can follow the reply.
        running = json.loads(_docker("inspect", self.lab["service"], seconds=self.left(30)))[0]["State"]["Running"]
        after_logs = self.call("logs", check=False)
        fresh = after_logs[len(logs):] if after_logs.startswith(logs) else after_logs
        gone = bool(before - (self.pids() if running else set()))
        return {"replies": replies, "log": fresh.decode(errors="replace"), "gone": gone, "hits": hits(output, self.token), "seen": px_gdb.read(output, self.token)}


def hits(output, token):
    """Parse debugger lines. The token is never sent to the target, so target text cannot forge a line."""
    found = []
    for line in output.decode(errors="replace").splitlines():
        kind, _, rest = line.partition(f" {token} ")
        name, _, value = rest.partition(" ")
        if kind.endswith("PXHIT"):
            found.append({"probe": name, "values": {}})
        elif found and kind.endswith("PXCAP") and re.fullmatch(r"\d+", value.strip()):
            found[-1]["values"][name] = int(value)
        elif found and kind.endswith("PXTXT"):
            found[-1]["values"][name] = value.partition("\t")[2]
    return found


# Verdict -----------------------------------------------------------------------------------------------------------

def _bodies(phase):
    return [base64.b64decode(r["body"]) for r in phase["replies"]]


def at_sink(plan, phase, marker):
    rows = [h["values"] for h in phase["hits"] if h["probe"] == plan["sink"]]
    if "length" in plan:
        return any(isinstance(v.get(plan["length"]), int) and v[plan["length"]] > plan["limit"] for v in rows)
    return any(isinstance(x, str) and marker in x for v in rows for x in v.values())


def detected(plan, phase, marker, canary):
    """Did this one group of requests show the violation?"""
    oracle, log = plan["oracle"], phase["log"].encode()
    if oracle == "reached":
        return any(h["probe"] == plan["sink"] for h in phase["hits"])
    if oracle in ("marker-at-sink", "oversize"):
        return at_sink(plan, phase, marker)
    if oracle == "crash":
        return phase["gone"] or bool(CRASH.search(log))
    if oracle in ("command-run", "pc-control"):
        return bool(phase.get(oracle))
    if oracle == "login":  # One opened page is enough to spoil a control. In the trigger, the last request must open it.
        return any(_opened(plan, r) for r in (phase["replies"] if phase.get("control") else phase["replies"][-1:]))
    everything = [log, *_bodies(phase)]
    if oracle == "shell-syntax":
        return any(SHELL_ERROR.search(x) for x in everything)
    if oracle == "canary-read":
        return any(canary.encode() in x for x in _bodies(phase))
    if oracle == "format-literal":
        return any(f"{marker}%{marker}".encode() in x for x in everything)
    return all(_opened(plan, r) for r in phase["replies"])


def _opened(plan, reply):
    good = "error" not in reply if reply["status"] is None else 200 <= reply["status"] < 300
    return good and plan["proof_text"].encode() in base64.b64decode(reply["body"])


def taken(seen, pattern, bits, big):
    """Where in our pattern does the address lie at which the program continued? None means that we do not control it."""
    width = 6 if bits == 64 else 4  # 64-bit addresses use 48 bits. The lowest bits select a mode or alignment.
    mask = (1 << 8 * width) - 4
    for event in seen:
        if event.get("kind") != "signal":
            continue
        values = [event["pc"]]
        if event["instruction"].startswith("ret") and event.get("stack_top") is not None:  # x86-64 refuses the address before it jumps.
            values.append(event["stack_top"])
        for at in range(len(pattern) - width + 1):
            raw = pattern[at:at + 8 if bits == 64 else at + 4].encode()
            number = int.from_bytes(raw[-width:] if big else raw[:width], "big" if big else "little")
            if any(number & mask == v & mask for v in values):
                return at
    return None


def healthy(phase):
    return bool(phase["replies"]) and not phase["gone"] and all(
        "error" not in r and (r["status"] is None or r["status"] < 500) for r in phase["replies"])


def judge(plan, passes, explained=True, shipped=True, cwe=None, watched=False):
    """Decide the result from the observations. Anything that weakens a control makes the run inconclusive."""
    hit, total = sum(p["trigger"] for p in passes), len(passes)
    positive = bool(passes) and all(p["positive"] for p in passes)
    row = {"hits": hit, "attempts": total, "negative_control": "also_triggered" if any(p["control"] for p in passes) else "clean",
           "positive_control": "fired" if positive else "silent", "level": "R0" if not shipped else "R5" if watched and plan["oracle"] in goal(cwe)["checks"] else LEVEL[plan["oracle"]],
           "environment": "shipped" if shipped else "rebuilt", "debugger_free": plan["oracle"] not in (*AT_SINK[:3], "pc-control")}

    def result(outcome, reason):
        return {**row, "outcome": outcome, "reason": reason, "level": row["level"] if outcome == "confirmed" else "R0"}

    if total < plan["repeats"]:
        return result("inconclusive", "Fewer repeats than planned")
    if not all(p["healthy"] for p in passes):
        return result("inconclusive", "The service did not answer normal requests")
    if not all(p["same_boot"] for p in passes):
        return result("inconclusive", "The lab restarted during a check")
    if row["negative_control"] != "clean":
        return result("inconclusive", "The control showed the same effect")
    if hit == total:
        if not explained:
            return result("inconclusive", "The effect repeated, but the debugger did not see our input at the claimed line. Find the line that really causes it")
        return result("confirmed", "Every repeat showed the effect, and no control did")
    if hit:
        return result("inconclusive", f"Only {hit} of {total} repeats showed the effect")
    if not positive:
        return result("inconclusive", "Nothing fired, and no positive control shows that the check works")
    return result("not_reproduced", "The check works, but this input did not cause the effect. That does not show safety")


def _approved(db, project, ident, decision, value):
    rows = [d for d in audit.all_decisions(db, project) if d["ident"] == ident and d["decision"] == decision]
    return bool(rows) and rows[-1]["detail"] == value


def _lead(db, project, ident):
    item = next((x for x in audit.leads(db, project) if x["ident"] == ident), None)
    if item is None:
        raise ValueError("Unknown lead")
    return item


def _plan(item, ident=None):
    plans = [r for r in item["attached"] if r["kind"] == "plan" and ident in (None, r["ident"])]
    if not plans:
        raise ValueError(f"{item['ident']} has no such plan. Add one with lab plan")
    return plans[-1]


def describe(target):
    """What a plan may use. Credential paths and values stay out."""
    lab = adapter(target)
    return {"endpoints": lab["endpoints"], "identities": sorted(lab["identities"]), "states": lab["states"], "known_gaps": lab["known_gaps"],
            "baseline": lab["baseline"], "placeholders": ["{marker}", "{fill:N}", "{command}", "{pattern:N}", "{got:name}", "{basic:user:name}"],
            "components": [{k: c[k] for k in ("name", "kind", "file")} for c in lab["components"]]}


def add_plan(project, lead, data):
    digest, target = scope.require(store.ROOT, project), scope.workspace(store.ROOT, project)
    validate(target, adapter(target), data)
    with store.database(store.WORK) as db:
        _lead(db, project, lead)
        with db:
            return audit.add(db, project, digest, "plan", data, "operator", parent=lead)


def review(project, lead, plan=None):
    """Show exactly what an approval would cover."""
    target = scope.workspace(store.ROOT, project)
    lab = adapter(target)
    with store.database(store.WORK) as db:
        item = _lead(db, project, lead)
        row = _plan(item, plan)
        body = validate(target, lab, row["body"])
        covers = approval(lab, target, body)
        done = _approved(db, project, row["ident"], "approve_plan", covers)
    return {"plan": row["ident"], "covers_sha256": covers, "approved": done, "level_if_confirmed": "R5" if body.get("sink") and body["oracle"] in goal(item["body"]["cwe"])["checks"] else LEVEL[body["oracle"]], "details": body,
            "bytes": {k: [len(_expanded(r)) for r in body.get(k, [])] for k in ("requests", "control", "positive")}}


def approve(project, reviewer, reason, lead=None, plan=None, key=None):
    """Record a person's approval of the lab adapter, or of one plan."""
    digest, target = scope.require(store.ROOT, project), scope.workspace(store.ROOT, project)
    lab = adapter(target)
    if lead is None:
        ident, decision, value, evidence = "lab", "approve_lab", lab["digest"], lab["digest"]
    else:
        view = review(project, lead, plan)
        ident, decision, value, evidence = view["plan"], "approve_plan", view["covers_sha256"], view["covers_sha256"]
    audit._line(reason)
    with store.database(store.WORK) as db:
        audit._save_decision(db, project, digest, ident, decision, value, reason, evidence, reviewer, key)
    return {"approved": ident, "sha256": value}


def _begin(project, lead, plan):
    run = time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3)
    folder = scope.workspace(store.ROOT, project) / "work/lab" / run
    if folder.parent.resolve() != folder.parent:
        raise ValueError("Linked lab directory")
    folder.mkdir(mode=0o700, parents=True)
    with store.database(store.WORK) as db, db:
        db.execute("INSERT INTO lab_runs(project,run,lead,plan,started) VALUES(?,?,?,?,?)", (project, run, lead, plan, store.now()))
    return run, folder


def _finish(run, outcome, detail):
    with store.database(store.WORK) as db, db:
        db.execute("UPDATE lab_runs SET finished=?, outcome=?, detail=? WHERE run=?", (store.now(), outcome, detail[:400], run))


def standing(db, project):
    """The checks that a person allowed once for this target, under the current scope. Editing SCOPE.md voids it."""
    digest = scope.require(store.ROOT, project)
    rows = [d for d in audit.all_decisions(db, project) if d["ident"] == "lab" and d["decision"] in ("approve_standing", "revoke_standing")]
    if not rows or rows[-1]["decision"] == "revoke_standing":
        return frozenset()
    rule = json.loads(rows[-1]["detail"])
    return frozenset(rule["checks"]) if (rule["scope"], rule["limits"]) == (digest, LIMITS) else frozenset()


def approve_standing(project, reviewer, reason, checks=(), key=None):
    """Allow every plan that stays within the rules of validate(), so that proofs can run unattended."""
    digest = scope.require(store.ROOT, project)
    if not confine.available() or confine.waived():
        raise ValueError("A standing approval needs the sandbox, because no person reads the adapter or the plans")
    checks = sorted(checks or LEVEL)
    audit._line(reason)
    detail = store.encode({"scope": digest, "checks": checks, "limits": LIMITS})
    with store.database(store.WORK) as db:
        audit._save_decision(db, project, digest, "lab", "approve_standing", detail, reason, store.digest(detail), reviewer, key)
    return {"approved": "standing", "checks": checks, "limits": LIMITS, "ends": "When SCOPE.md changes, or with lab revoke"}


def revoke_standing(project, reviewer, reason, key=None):
    digest = scope.require(store.ROOT, project)
    audit._line(reason)
    with store.database(store.WORK) as db:
        audit._save_decision(db, project, digest, "lab", "revoke_standing", None, reason, store.digest("revoked"), reviewer, key)
    return {"revoked": "standing"}


def _covered(allowed, check=None):
    """A standing approval counts only behind the sandbox."""
    return bool(allowed) and check in (None, *allowed) and confine.available() and not confine.waived()


def _need_adapter(db, project, lab):
    if not _covered(standing(db, project)) and not _approved(db, project, "lab", "approve_lab", lab["digest"]):
        raise ValueError("A person must approve this version of run/lab.json and run/px-lab first, with lab approve")


def prove(project, lead, plan=None, patched=False):
    """Run an approved plan from a clean state, several times, and save what was seen."""
    digest, target = scope.require(store.ROOT, project), scope.workspace(store.ROOT, project)
    lab = adapter(target)
    with store.database(store.WORK) as db:
        _need_adapter(db, project, lab)
        item = _lead(db, project, lead)
        row = _plan(item, plan)
        body = validate(target, lab, row["body"])
        covers = approval(lab, target, body)
        if _covered(standing(db, project), body["oracle"]):
            validate(target, lab, body, item["body"]["cwe"])
        elif not _approved(db, project, row["ident"], "approve_plan", covers):
            raise ValueError(f"A person must approve {row['ident']} in its current form first, with lab approve")
    if patched and not lab["patched_state"]:
        raise ValueError("run/lab.json names no patched_state")
    if any(stages._sha(target / e["path"]) != e["sha256"] for e in item["body"]["evidence"]):
        raise ValueError(f"A file cited by {lead} changed")
    toolbox.image_id()
    run, folder = _begin(project, lead, row["ident"])
    oracle, state = body["oracle"], lab["patched_state"] if patched else body["state"]
    shipped_names = [*lab["service_files"], *(p["module"] for p in body["probes"])]
    root = target / lab["shipped_root"]
    shipped_names += [str((target / e["path"]).relative_to(root)) for e in item["body"]["evidence"] if (target / e["path"]).is_relative_to(root)]
    passes, trace, explained, shipped, boot, line = [], [], True, True, None, None
    cwe, extract = item["body"]["cwe"], body.get("extract", [])
    flawed = next((p for p in body["probes"] if p["name"] == body.get("sink")), None)
    attack_only = body["control"]
    if oracle == "login":  # The same last request with a wrong value must be refused, or the captured value proves nothing.
        attack_only = [*body["control"], px_send.insert(body["requests"][-1], {r["name"]: secrets.token_hex(8) for r in extract})]
    try:
        with Lab(target, lab) as live:
            def fire(part, marker, probes=(), watch=False):
                """Send the control or the trigger, with fresh values, and note what only the supervisor can judge."""
                trigger, values = part == "trigger", px_send.kit()
                ready = px_send.prepare(body["requests"] if trigger else attack_only, values)
                observer = where = None
                if watch:
                    needles = [marker, values["sum"], values["pattern"][:16], "AAAAAAAA"]
                    pid, script, where = _watch(live, target, lab, exports(target), [{"name": flawed["name"], "at": f"{flawed['module']}+{flawed['address']}"}], needles)
                    observer = pid, script
                seen = live.phase(ready, marker, () if watch else probes, observer, extract if trigger else ())
                if oracle == "command-run":
                    seen[oracle] = live.ran(values, seen)
                elif oracle == "pc-control":
                    longest = max(int(n) for n in px_send.PATTERN.findall(json.dumps(body["requests"])))
                    at = taken(seen["seen"], values["pattern"][:longest], where.bits, where.big) if watch else None
                    seen |= {oracle: at is not None, "offset": at}
                seen["control"] = not trigger
                return seen, where

            def look():
                """One run under the debugger: what does the flawed line see in a normal request, and what during the attack?"""
                nonlocal shipped
                live.start(state)
                shipped = live.matches_shipped(shipped_names) and shipped
                marker, canary, rows = "PXMARK" + secrets.token_hex(6), "PXCANARY" + secrets.token_hex(12), {}
                if oracle == "canary-read":
                    live.call("canary", canary)
                for part in ("control", "trigger"):
                    seen, where = fire(part, marker, watch=True)
                    events = _explain(where, seen["seen"])
                    hit = [e for e in events if e["kind"] == "hit"]
                    best = next((e for e in hit if e["has_our_input"]), hit[0] if hit else None)
                    rows[part] = {"reached": bool(hit), "our_input": any(e["has_our_input"] for e in hit)}
                    if best and oracle != "login":  # Arguments of a login could hold a credential.
                        rows[part] |= {"arguments": [{**a, "value": hex(a["value"]), **({"text": a["text"][:160]} if "text" in a else {})} for a in best["arguments"]],
                                       "called_from": best.get("called_from", [])[:4]}
                    rows[part]["signals"] = [{k: e.get(k) for k in ("signal", "at", "instruction")} for e in events if e["kind"] == "signal"]
                return {"at": f"{flawed['module']}+{flawed['address']}", "attack": rows["trigger"], "normal": rows["control"]}

            def once(probes):
                nonlocal shipped, boot
                before = live.start(state)
                boot = before["boot"]
                shipped = live.matches_shipped(shipped_names) and shipped
                marker, canary = "PXMARK" + secrets.token_hex(6), "PXCANARY" + secrets.token_hex(12)
                if oracle == "canary-read":
                    live.call("canary", canary)
                parts = {"baseline": live.phase(lab["baseline"], marker, probes), "control": fire("control", marker, probes, oracle == "pc-control")[0]}
                if body.get("positive"):
                    parts["positive"] = live.phase(body["positive"], marker, probes)
                same = prove_isolation(lab, live.left(60))["boot"] == before["boot"]
                parts["trigger"] = fire("trigger", marker, probes, oracle == "pc-control")[0]
                after = prove_isolation(lab, live.left(60))["boot"]
                trace.append({"marker": marker, "canary": canary, "isolation": before, "phases": parts})
                return parts, marker, canary, same and (oracle in ("crash", "pc-control") or after == before["boot"])

            if oracle == "crash":  # One run explains the crash. The repeats then run without a debugger.
                parts, marker, _, _ = once(body["probes"])
                explained = at_sink(body, parts["trigger"], marker) and not at_sink(body, parts["control"], marker)
            if flawed and oracle not in AT_SINK[:3]:
                line = look()
                if oracle != "crash":
                    needs_input = oracle in ("command-run", "pc-control", "shell-syntax", "format-literal")
                    explained = line["attack"]["our_input" if needs_input else "reached"]
            for _ in range(body["repeats"]):
                parts, marker, canary, same = once(body["probes"] if oracle in AT_SINK[:3] else ())
                positive = (any(h["probe"] == body.get("positive_probe") for h in parts["baseline"]["hits"]) if oracle in AT_SINK[:3]
                            else any(e.get("kind") == "hit" for e in parts["control"]["seen"]) if oracle == "pc-control" else "positive" in parts and detected(body, parts["positive"], marker, canary))
                passes.append({"healthy": healthy(parts["baseline"]), "control": detected(body, parts["control"], marker, canary),
                               "trigger": detected(body, parts["trigger"], marker, canary), "positive": positive, "same_boot": same})
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        store.publish(folder / "trace.json", json.dumps(trace, indent=1) + "\n")
        _finish(run, "error", str(error))
        raise ValueError(f"Run {run} stopped: {error}") from error
    except BaseException:
        _finish(run, "error", "Interrupted")
        raise
    watched = bool(line and line["attack"]["reached"]) and explained
    verdict = judge(body, passes, explained, shipped or patched, cwe, watched)
    if patched:
        verdict["environment"] = "patched"
    log = folder / "trace.json"
    store.publish(log, json.dumps({"run": run, "plan": body, "line": line, "passes": passes, "trace": trace}, indent=1) + "\n")
    used = [(lab["endpoints"][r["endpoint"]]["exposure"], r["identity"]) for r in body["requests"]]
    exposure = ("local" if any(e == "local" for e, _ in used) else "preauth-remote" if all(w == "anonymous" for _, w in used) else "postauth-remote")
    offsets = sorted({t["phases"]["trigger"].get("offset") for t in trace} - {None})
    result = {**verdict, "goal": verdict["level"] == "R5", "line": line, "stand_ins": [c["name"] for c in lab["components"] if c["kind"] == "mock"],
              **({"offsets": offsets} if offsets else {}), "run": run, "boot": boot, "build": stages._sha(root / lab["service_files"][0]), "oracle": oracle,
              "artefact": ARTEFACT.get(oracle, "breakpoint-log"), "exposure": exposure, "plan": row["ident"], "covers_sha256": covers,
              "log": str(log.relative_to(target)), "log_sha256": stages._sha(log)}
    with store.database(store.WORK) as db, db:
        ident = audit.add(db, project, digest, "verification", result, "px-lab", parent=lead)
    _finish(run, verdict["outcome"], verdict["reason"])
    return {"record": ident, **result}


def baseline(project):
    """Boot once and see which leads are loaded, and which ones normal requests reach."""
    digest, target = scope.require(store.ROOT, project), scope.workspace(store.ROOT, project)
    lab = adapter(target)
    with store.database(store.WORK) as db:
        _need_adapter(db, project, lab)
        items = audit.leads(db, project)
    for request in lab["baseline"]:
        schema.check({"question": "x", "oracle": "reached", "state": "x", "requests": [request], "control": [], "probes": [], "repeats": 3,
                      "stop_condition": "x"}, "plan")
        _request(lab, request, "reached")
    places = {}
    for item in items:
        place = next((r["body"] for r in reversed(item["attached"]) if r["kind"] == "reach" and "file" in r["body"]), None)
        if place and item["state"] not in ("rejected", "hardening", "dropped"):
            places[item["ident"]] = place
    toolbox.image_id()
    run, folder = _begin(project, None, None)
    rows = {}
    try:
        with Lab(target, lab) as live:
            live.start(lab["states"][0])
            loaded = {path for table in live.maps().values() for path in table}
            probes = []
            for ident, place in places.items():
                if lab["container_root"].rstrip("/") + "/" + place["file"] not in loaded:
                    rows[ident] = {"step": "F3", "outcome": "not_exercised", "evidence": f"{place['file']} was not mapped in run {run}"}
                elif not live.matches_shipped([place["file"]]):
                    rows[ident] = {"step": "F3", "outcome": "lab_blocked", "evidence": f"The lab runs another build of {place['file']}"}
                else:
                    rows[ident] = {"step": "F3", "outcome": "loaded", "evidence": f"{place['file']} was mapped in run {run}"}
                    if "address" in place:
                        probes.append({"name": ident.lower(), "module": place["file"], "address": place["address"], "capture": []})
            seen, normal = set(), True
            # Libraries can sit in different processes, so each file gets its own debugger session.
            for module in sorted({p["module"] for p in probes}):
                part = live.phase(lab["baseline"], "PXMARK" + secrets.token_hex(6), [p for p in probes if p["module"] == module])
                seen |= {h["probe"] for h in part["hits"]}
                normal = normal and healthy(part)
            for probe in probes:
                ident = probe["name"].upper()
                rows[ident] = {"step": "F4", "outcome": "exercised" if probe["name"] in seen else "not_exercised" if normal else "lab_blocked",
                               "evidence": f"Normal requests {'reached' if probe['name'] in seen else 'did not reach'} the function in run {run}"}
            prove_isolation(lab, live.left(60))
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        _finish(run, "error", str(error))
        raise ValueError(f"Run {run} stopped: {error}") from error
    except BaseException:
        _finish(run, "error", "Interrupted")
        raise
    with store.database(store.WORK) as db, db:
        for ident, row in rows.items():
            audit.add(db, project, digest, "reach", schema.check(row, "reach"), "px-lab", parent=ident)
    store.publish(folder / "reach.json", json.dumps(rows, indent=1) + "\n")
    _finish(run, "done", f"{len(rows)} leads measured")
    return {"run": run, "leads": rows, "not_measured": sorted({x["ident"] for x in items} - set(rows))}


def check(project):
    """Report whether the adapter is valid and approved. Starts nothing."""
    target = scope.workspace(store.ROOT, project)
    lab = adapter(target)
    with store.database(store.WORK) as db:
        rows = [dict(r) for r in db.execute("SELECT run,lead,plan,started,finished,outcome,detail FROM lab_runs WHERE project=? ORDER BY id DESC LIMIT 20", (project,))]
        return {"adapter_sha256": lab["digest"], "approved": _approved(db, project, "lab", "approve_lab", lab["digest"]), "standing": sorted(standing(db, project)), "runs": rows}


# Looking inside ----------------------------------------------------------------------------------------------------

PLACE = re.compile(r"(?:(?P<kind>fn|sym):(?P<name>[A-Za-z_][A-Za-z0-9_.]{0,79})|(?P<module>[A-Za-z0-9_.+/@-]{1,200}?))(?:\+0x(?P<offset>[0-9a-f]{1,12}))?")


def exports(target):
    """Ghidra exports of this target by the hash of the program they describe."""
    found = {}
    for path in sorted((target / "work/toolbox").glob("*/export/ghidra-index.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            found[data["meta"]["input_sha256"]] = data
        except (ValueError, KeyError, OSError):
            continue
    return found


class Map:
    """Translate between addresses in the live process and places in the shipped files."""

    def __init__(self, target, lab, table, indexes):
        self.root, self.prefix = target / lab["shipped_root"], lab["container_root"].rstrip("/") + "/"
        self.bases, self.modules, self.entries = sorted((base, path) for path, base in table.items()), {}, {}
        self.bits, self.big = 64, False
        for path, base in table.items():
            name = path.removeprefix(self.prefix)
            file = self.root / name
            if file.is_file() and file.resolve().is_relative_to(self.root):
                raw = file.read_bytes()
                try:
                    start = elf.load_address(raw)
                    slots, span = elf.slots(raw), elf.span(raw)
                    machine = elf.MACHINES.get(elf._File(raw).machine)
                except (ValueError, IndexError, struct.error):
                    continue
                index = indexes.get(hashlib.sha256(raw).hexdigest())
                self.bits, self.big = 64 if raw[4] == 2 else 32, raw[5] == 2
                self.modules[name] = {"base": base, "start": start, "machine": machine, "index": index, "slots": slots, "span": span}
                if index:
                    self.entries[name] = sorted((r["offset"] + start, r["name"]) for r in index["functions"] if r.get("offset") is not None)

    def function(self, wanted):
        """Every place where a function of this name starts."""
        return [(module, at) for module, rows in self.entries.items() for at, name in rows if name.rpartition("::")[2] == wanted]

    def imported(self, name):
        """Where the live process keeps the real address of a library function, with the range of the file that holds it."""
        return [[self.live(module, row["slots"][name]), self.live(module, row["span"][0]), self.live(module, row["span"][1])]
                for module, row in self.modules.items() if name in row["slots"]][:40]

    def live(self, module, address):
        row = self.modules[module]
        return row["base"] - row["start"] + address

    def place(self, pc):
        base, path = next(((b, p) for b, p in reversed(self.bases) if b <= pc), (0, None))
        if path is None or pc - base > 64 * 1024 * 1024:
            return "outside every loaded file"
        name = (path or "").removeprefix(self.prefix)
        if name not in self.modules:
            return f"{name or 'unknown'} (not a shipped file)"
        address = pc - self.modules[name]["base"] + self.modules[name]["start"]
        inside = next((n for at, n in reversed(self.entries.get(name, ())) if at <= address), None)
        return f"{name}+{address:#x}" + (f" in {inside}" if inside else "")


def _place(text):
    match = PLACE.fullmatch(text)
    if not match or (match["module"] and not match["offset"]):
        raise ValueError("Write a place as fn:name, sym:name or path/of/file+0xaddress")
    return match


def _points(where, wanted):
    """Turn the named places into addresses. Only checked numbers and symbol names reach the debugger."""
    points = []
    for row in wanted:
        match = _place(row["at"])
        extra, point = int(match["offset"] or "0", 16), {"name": row["name"], "steps": row.get("steps", 0)}
        if match["module"]:
            if match["module"] not in where.modules:
                raise ValueError(f"{match['module'][:80]} is not a shipped file that the service has loaded")
            points.append({**point, "address": where.live(match["module"], extra)})
            continue
        found = where.function(match["name"]) if match["kind"] == "fn" else []
        if len(found) > 1:
            raise ValueError(f"{match['name']} exists more than once: " + ", ".join(f"{m}+{a:#x}" for m, a in found[:6]))
        if found:
            points.append({**point, "address": where.live(found[0][0], found[0][1] + extra)})
        elif extra:
            raise ValueError(f"The address of {match['name']} is unknown. Break on it first and read the address from the hit")
        else:
            points.append({**point, "symbol": match["name"], "slots": where.imported(match["name"])})
    return points


def _watch(live, target, lab, indexes, wanted, needles):
    """Choose the process to debug and write its script. A program that starts per request, such as a CGI, is caught as it starts."""
    tables = live.maps()
    if not tables:
        raise ValueError("The adapter reports no running process")
    prefix = lab["container_root"].rstrip("/") + "/"
    modules = {m["module"] for m in (_place(w["at"]) for w in wanted) if m["module"]}
    service = {prefix + f for f in lab["service_files"]}
    ranked = sorted(tables, key=lambda p: (not {prefix + m for m in modules} <= set(tables[p]), not service <= set(tables[p]), p))
    pid, short = ranked[0], {c["file"] for c in lab["components"] if c["kind"] == "on-demand"}
    named = [m for m in modules if m in short and not any(prefix + m in t for t in tables.values())]
    if not modules and short:  # A function name can point into a short-lived program too.
        names = {_place(w["at"])["name"] for w in wanted if w["at"].startswith("fn:")}
        for file in sorted(short):
            trial = Map(target, lab, {prefix + file: 0}, indexes)
            if any(trial.function(n) for n in names) and not any(Map(target, lab, t, indexes).function(n) for t in tables.values() for n in names):
                named = [file]
    if not named:
        where = Map(target, lab, tables[pid], indexes)
        machine = next((m["machine"] for m in where.modules.values()), None)
        return pid, px_gdb.script(live.token, needles, machine, _points(where, wanted)), where
    if len(named) > 1:
        raise ValueError("Watch one short-lived program at a time: " + ", ".join(sorted(named)))
    raw = (target / lab["shipped_root"] / named[0]).read_bytes()
    start = elf.load_address(raw)
    where = Map(target, lab, {prefix + named[0]: start}, indexes)  # Rebased once the program has started.
    points = [{k: v for k, v in p.items() if k != "slots"} for p in _points(where, wanted)]
    owner = next(c["container"] for c in lab["components"] if c["file"] == named[0])
    if owner != lab["service"]:
        raise ValueError("A short-lived program must run in the service container, or the debugger cannot follow it")
    return pid, px_gdb.script(live.token, needles, where.modules[named[0]]["machine"], points, prefix + named[0], start), where


def _explain(where, events):
    """Rewrite live addresses as places in the shipped files, which stay the same after a restart."""
    rows = []
    for event in events:
        if event["kind"] == "started":  # The short-lived program got its address.
            [(_, path)], [name] = where.bases, where.modules
            where.bases, where.modules[name]["base"] = [(event["base"], path)], event["base"]
            continue
        row = {k: v for k, v in event.items() if k not in ("pc", "frames", "trace")}
        if "pc" in event:
            row["at"] = where.place(event["pc"])
        if event.get("frames"):
            row["called_from"] = [where.place(pc) for pc in event["frames"]]
        if event.get("trace"):
            row["trace"] = [f"{where.place(pc)}: " + re.sub(r"0x[0-9a-f]{6,} (?=<)", "", asm) for pc, asm in event["trace"]]
        rows.append(row)
    return rows


def _differs(one, two):
    """The first instruction at which two traced runs part. That is usually the check that stops the input."""
    first, second = ([e["trace"] for e in rows if e.get("trace")] for rows in (one, two))
    if not first or not second:
        return None
    for number, (a, b) in enumerate(zip(first[0], second[0])):
        if a != b:
            return {"last_common": first[0][number - 1] if number else None, "requests": a, "compare": b}
    return "No difference in the traced part"


def observe(project, lead, body):
    """Run one experiment with breakpoints and line traces in the live emulator. It gives facts and never a verdict."""
    scope.require(store.ROOT, project)
    target = scope.workspace(store.ROOT, project)
    schema.check(body, "experiment")
    lab = adapter(target)
    with store.database(store.WORK) as db:
        _need_adapter(db, project, lab)
        item = _lead(db, project, lead)
    if body["state"] not in lab["states"]:
        raise ValueError("Unknown lab state")
    if len({p["name"] for p in body["breakpoints"]}) != len(body["breakpoints"]):
        raise ValueError("Breakpoint names must be unique")
    for point in body["breakpoints"]:
        _place(point["at"])
    for request in [*body["requests"], *body.get("compare", [])]:
        _request(lab, request, "reached", item["body"]["cwe"] in SHELL_CWES)
    if "{command" in json.dumps(body["requests"] + body.get("compare", [])):
        with store.database(store.WORK) as db:
            if not _covered(standing(db, project), "command-run"):
                raise ValueError("An experiment with {command} needs a standing approval that includes command-run")
    toolbox.image_id()
    run, folder = _begin(project, lead, None)
    try:
        with Lab(target, lab) as live:
            live.start(body["state"])
            indexes = exports(target)
            found = {}
            for part in ("compare", "requests"):  # The trigger comes last, because it may stop the service.
                if not body.get(part):
                    continue
                marker, values = "PXMARK" + secrets.token_hex(6), px_send.kit()
                pid, script, where = _watch(live, target, lab, indexes, body["breakpoints"], [marker, "AAAAAAAA", values["sum"], values["pattern"][:16]])
                seen = live.phase(px_send.prepare(body[part], values), marker, observer=(pid, script))
                found[part] = {"events": _explain(where, seen["seen"]), "service_died": seen["gone"], "marker": marker,
                               **({"our_command_ran": live.ran(values, seen)} if "{command" in json.dumps(body[part]) else {}),
                               **({"continued_at_our_address": taken(seen["seen"], values["pattern"], where.bits, where.big) is not None}
                                  if "{pattern:" in json.dumps(body[part]) else {}),
                               "replies": [{"status": r["status"], **({"error": r["error"]} if "error" in r else {}),
                                            "body": base64.b64decode(r["body"])[:300].decode(errors="replace")} for r in seen["replies"]],
                               "service_log": seen["log"][-1500:]}
            prove_isolation(lab, live.left(60)) if not found["requests"]["service_died"] else None
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        _finish(run, "error", str(error))
        raise ValueError(f"Run {run} stopped: {error}") from error
    except BaseException:
        _finish(run, "error", "Interrupted")
        raise
    if "compare" in found:
        found["first_difference"] = _differs(found["requests"]["events"], found["compare"]["events"])
    store.publish(folder / "observation.json", json.dumps({"run": run, "experiment": body, "found": found}, indent=1) + "\n")
    _finish(run, "observed", f"{sum(len(found[p]['events']) for p in ('requests', 'compare') if p in found)} events")
    return {"run": run, **found}


def selftest(project):
    """Boot the lab once and try every verb. The emulation agent gets the first problem back as its next task."""
    target = scope.workspace(store.ROOT, project)
    lab = adapter(target)
    with store.database(store.WORK) as db:
        _need_adapter(db, project, lab)
    for request in lab["baseline"]:
        _request(lab, request, "reached")
    toolbox.image_id()
    run, _ = _begin(project, None, None)
    try:
        with Lab(target, lab) as live:
            for state in lab["states"]:
                live.start(state)
            if len(lab["states"]) > 1:
                live.start(lab["states"][0])
            if not live.matches_shipped(lab["service_files"]):
                raise ValueError("A service file in the lab differs from the shipped file")
            tables = live.maps()
            if not live.pids() or not live.pids() <= set(tables):
                raise ValueError("ident and maps do not list the same processes")
            prefix = lab["container_root"].rstrip("/") + "/"
            loaded = {path.removeprefix(prefix) for table in tables.values() for path in table}
            for part in lab["components"]:
                if part["kind"] == "shipped" and part["file"] not in loaded:
                    raise ValueError(f"The component {part['name']} is not running, or ident and maps leave it out")
                if part["kind"] != "mock" and not live.matches_shipped([part["file"]]):
                    raise ValueError(f"The component {part['name']} differs from the shipped file")
            loaded = sorted(n for n in loaded if (target / lab["shipped_root"] / n).is_file())
            if not healthy(live.phase(lab["baseline"], "PXMARK" + secrets.token_hex(6))):
                raise ValueError("The service does not answer the baseline requests")
            pid = min(tables)
            script = px_gdb.script(live.token, "PXMARK", None, [{"name": "probe", "symbol": "read", "steps": 0}])
            seen = live.phase(lab["baseline"], "PXMARK" + secrets.token_hex(6), observer=(pid, script))
            if not healthy(seen):
                raise ValueError("The service does not answer while the debugger is attached")
            if live.pids() - set(live.maps()):
                raise ValueError("The service did not survive the debugger")
            prove_isolation(lab, live.left(60))
    except (ValueError, OSError, subprocess.SubprocessError, KeyError, TypeError) as error:
        _finish(run, "error", str(error))
        return {"ok": False, "problem": str(error), "adapter_sha256": lab["digest"]}
    except BaseException:
        _finish(run, "error", "Interrupted")
        raise
    _finish(run, "selftest", "Every verb worked")
    return {"ok": True, "problem": None, "adapter_sha256": lab["digest"],
            "covers": sorted({*loaded, *lab["service_files"], *(c["file"] for c in lab["components"] if c["kind"] != "mock")})}
