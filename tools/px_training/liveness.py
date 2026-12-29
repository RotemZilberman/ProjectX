"""Ask three cheap questions about code before a model reviews it: is it shipped, is it started, is there a path to it?

The answers come from the firmware's own files. They only order the work. A gap in the graph is 'unresolved', never 'dead'.
"""
from collections import deque
import hashlib
import json
from pathlib import PurePosixPath
import re
import struct

from . import elf, store

# Lower numbers are reviewed first. Only 'not_shipped' is parked, and even that lead stays listed.
RANK = {"live": 0, "unresolved": 0, "opt_in": 1, "no_known_path": 2, "not_started": 2, "not_shipped": 3}
RETRY = {"unresolved": "A lab run or a better export closes the gap", "opt_in": "The setting becomes a default",
         "no_known_path": "A new caller or entry point is found", "not_started": "A new trigger or start file is found",
         "not_shipped": "Another build ships this file"}
UNIT_DIRS = ("etc/systemd/system", "run/systemd/system", "usr/lib/systemd/system", "lib/systemd/system")
UNIT_KEYS = {"wants", "requires", "bindsto", "upholds", "requisite", "sockets", "unit", "service", "also"}
BIN_DIRS = ("bin", "sbin", "usr/bin", "usr/sbin", "usr/local/bin", "usr/local/sbin")
LIB_DIRS = ("lib", "usr/lib", "lib64", "usr/lib64", "usr/local/lib")
TEXT_LIMIT, FILE_LIMIT, MAX_FILES = 1024 * 1024, 256 * 1024 * 1024, 60_000
_PATH = re.compile(rb"/[A-Za-z0-9_.+@-]+(?:/[A-Za-z0-9_.+@-]+)+")
_WORD = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]+")


class Root:
    """An extracted file system. Links are resolved inside it, never on this computer."""

    def __init__(self, base):
        self.base, self.files, self.links = base, {}, {}
        for path in sorted(base.rglob("*")):
            name = path.relative_to(base).as_posix()
            if path.is_symlink():
                self.links[name] = str(path.readlink())
            elif path.is_file():
                self.files[name] = path
            if len(self.files) + len(self.links) > MAX_FILES:
                raise ValueError("Too many files. Name the extracted root itself")
        self._text, self._folders = {}, {}
        for name in [*self.files, *self.links]:
            self._folders.setdefault(name.rpartition("/")[0], []).append(name)

    def resolve(self, name):
        """Follow links part by part, so that /lib -> usr/lib also works."""
        todo, done = deque(PurePosixPath("/" + name).parts[1:]), []
        for _ in range(200):
            if not todo:
                return "/".join(done)
            part = todo.popleft()
            if part == "..":
                done = done[:-1]
            elif part != ".":
                link = self.links.get("/".join([*done, part]))
                if link is None:
                    done.append(part)
                else:
                    todo.extendleft(reversed([p for p in PurePosixPath(link).parts if p != "/"]))
                    done = [] if link.startswith("/") else done
        return None

    def find(self, name):
        real = self.resolve(name)
        return real if real in self.files else None

    def list(self, folder):
        return self._folders.get(self.resolve(folder) or "", [])

    def text(self, name):
        if name not in self._text:
            raw = self.files[name].read_bytes()[:TEXT_LIMIT]
            self._text[name] = "" if b"\0" in raw[:4096] else raw.decode("utf-8", errors="replace")
        return self._text[name]


def _command(root, line):
    """Files named by one command line, including an interpreter's script."""
    names = []
    for word in re.sub(r"^[-@:+!|]+", "", line.strip()).split()[:20]:
        word = word.strip("\"'")
        found = root.find(word) if word.startswith("/") else None
        if found is None and re.fullmatch(_WORD, word) and not names:
            found = next(filter(None, (root.find(f"{d}/{word}") for d in BIN_DIRS)), None)
        if found:
            names.append(found)
    return names


def _unit(root, name):
    return next(filter(None, (root.find(f"{folder}/{name}") for folder in UNIT_DIRS)), None)


def _systemd(root, start):
    """Units and programs that a default boot starts, or can start on demand through a socket, timer or path unit."""
    units, programs, queue = set(), {}, deque(start)
    while queue:
        name = queue.popleft()
        if name in units:
            continue
        units.add(name)
        template = re.sub(r"@[^.]*\.", "@.", name)
        for folder in UNIT_DIRS:
            for link in (f"{folder}/{unit}.{kind}" for unit in {name, template} for kind in ("wants", "requires", "upholds")):
                queue.extend(x.rpartition("/")[2] for x in root.list(link))
        path = _unit(root, name) or _unit(root, template)
        texts = [root.text(path)] if path else []
        texts += [root.text(real) for folder in UNIT_DIRS for x in root.list(f"{folder}/{name}.d") if x.endswith(".conf") and (real := root.find(x))]
        for line in "\n".join(texts).replace("\\\n", " ").splitlines():
            key, _, value = line.partition("=")
            key = key.strip().casefold()
            if key in UNIT_KEYS:
                queue.extend(value.split())
            elif key.startswith("exec"):
                for file in _command(root, value):
                    programs.setdefault(file, f"{name} {key}")
        if path and name.endswith((".socket", ".timer", ".path")):
            queue.append(name.rpartition(".")[0] + (".service" if "Accept=yes" not in "".join(texts) else "@.service"))
    return units, programs


def _init(root):
    """SysV, BusyBox and procd start files. Only enabled links in rc directories count."""
    programs = {}
    inittab = root.find("etc/inittab")
    if inittab:
        for line in root.text(inittab).splitlines():
            if not line.lstrip().startswith("#"):
                for file in _command(root, line.rpartition(":")[2]):
                    programs.setdefault(file, "etc/inittab")
    for name in [*root.files, *root.links]:
        if re.fullmatch(r"etc/(?:rc\d?\.d|rcS\.d|init\.d)/S\d\d.*|etc/init\.d/rcS|etc/rc\.local|etc/rc", name) and (real := root.find(name)):
            programs.setdefault(real, name)
    return programs


class Graph:
    """Which files a default boot uses, as far as their own references show."""

    def __init__(self, base):
        self.root, self.elves, self.why, self.referenced = Root(base), {}, {}, {}
        for name, path in self.root.files.items():
            with path.open("rb") as stream:
                if stream.read(4) != b"\x7fELF" or path.stat().st_size > FILE_LIMIT:
                    continue
            raw = path.read_bytes()
            try:
                self.elves[name] = {**elf.links(raw), "sha256": hashlib.sha256(raw).hexdigest(), "load_address": elf.load_address(raw),
                                    "paths": {m.decode() for m in _PATH.findall(raw)}}
            except (ValueError, struct.error):
                continue
        default = self.root.resolve("etc/systemd/system/default.target")
        if default not in self.root.files:
            default = next((r for d in UNIT_DIRS if (r := self.root.resolve(d + "/default.target")) in self.root.files), None)
        self.units, started = _systemd(self.root, [default.rpartition("/")[2]]) if default else (set(), {})
        for name, reason in _init(self.root).items():
            started.setdefault(name, reason)
        self.known_start = bool(started)
        self._spread(started, self.why)
        # Text in a live file names a path: perhaps a plugin, a CGI program or a setting. That is a hint and not a start.
        hints = {}
        for name in self.why:
            for file in self._mentions(name):
                if file not in self.why:
                    hints.setdefault(file, f"named in {name}")
        self._spread(hints, self.referenced)
        optional = {}
        for folder in UNIT_DIRS:
            for name in self.root.list(folder):
                unit = name.rpartition("/")[2]
                if name.endswith((".service", ".socket", ".timer")) and unit not in self.units and (real := self.root.find(name)):
                    for line in self.root.text(real).splitlines():
                        if line.strip().startswith("Exec"):
                            for file in _command(self.root, line.partition("=")[2]):
                                optional.setdefault(file, f"{unit} is shipped but not enabled")
        self.optional = {}
        self._spread(optional, self.optional)

    def _spread(self, start, seen):
        """Add libraries that the loader needs, and programs that a started script runs."""
        queue = deque(start.items())
        while queue:
            name, reason = queue.popleft()
            if name in seen:
                continue
            seen[name] = reason
            if name in self.elves:
                for library in self.elves[name]["needed"]:
                    real = self.library(library)
                    if real:
                        queue.append((real, f"needed by {name}"))
                continue
            text = self.root.text(name)
            if text.startswith("#!"):
                for line in text.splitlines():
                    if not line.lstrip().startswith("#") or line.startswith("#!"):
                        for part in re.split(r"[;&|()`]|\b(?:then|do|else|exec|start)\b", line.lstrip("#!")):
                            queue.extend((file, f"run by {name}") for file in _command(self.root, part))

    def library(self, name):
        return next(filter(None, (self.root.find(f"{d}/{name}") for d in LIB_DIRS)), None) or next(
            (n for n in self.elves if n.endswith("/" + name)), None)

    def _mentions(self, name):
        paths = self.elves[name]["paths"] if name in self.elves else {m.decode() for m in _PATH.findall(self.root.text(name).encode())}
        for path in paths:
            real = self.root.find(path)
            if real:
                yield real
            else:  # A document root or a plugin folder makes everything in it a possible target.
                yield from (r for x in self.root.list(path)[:2000] if path.count("/") > 1 and (r := self.root.find(x)))

    def file(self, name):
        for table, outcome in ((self.why, "live"), (self.optional, "opt_in"), (self.referenced, "unresolved")):
            if name in table:
                return outcome, table[name]
        if not self.known_start:
            return "unresolved", "No start files were understood in this root"
        if name in self.elves and self.elves[name]["shared"] and any(self.elves[n]["loads_plugins"] for n in self.why if n in self.elves):
            return "unresolved", "A live program loads libraries by name at run time"
        return "not_started", "No start file, script or live file names it"

    def function(self, index, entry, name):
        """Walk callers inside one binary. Stored addresses and unused exports leave the answer open."""
        rows = {row["entry"]: row for row in index["functions"]}
        callers = {}
        for row in rows.values():
            for callee in row["callees"]:
                callers.setdefault(callee, []).append(row["entry"])
        exported = self.elves[name]["exports"] if name in self.elves else set()
        used = {symbol for other in {**self.why, **self.optional} if other in self.elves for symbol in self.elves[other]["imports"]}
        seen, queue, gap = set(), deque([entry]), None
        while queue:
            at = queue.popleft()
            if at in seen or at not in rows:
                continue
            seen.add(at)
            row = rows[at]
            short = row["name"].rpartition("::")[2]
            if short in ("main", "_start", "entry", "_init", "init_module") or short in used & exported:
                return "live", f"called from {short}"
            if row.get("address_taken", True) or short in exported:
                gap = gap or f"{short} can be called through a stored address or by name"
            queue.extend(callers.get(at, ()))
        if gap or not index["counts"]["complete"] or index["meta"].get("analysis_timed_out"):
            return "unresolved", gap or "The export is incomplete"
        return "no_known_path", f"{len(seen)} callers walked, none is an entry point"


def _row(step, outcome, why, file=None, address=None):
    row = {"step": step, "outcome": outcome, "evidence": why[:400]}
    row |= ({"file": file} if file else {}) | ({"address": address} if address else {})
    return row | ({"retry_when": RETRY[outcome]} if outcome in RETRY else {})


def judge(graph, target, unit, indexes):
    """Give one outcome for one review unit, with the first question that decides it."""
    name = unit["file"]
    base = graph.root.base
    if (target / name).is_relative_to(base):
        inside = (target / name).relative_to(base).as_posix()
        return _row("F1", *graph.file(inside))
    match = re.fullmatch(r"(.+)/fn/[^/]+\.c", name)
    if match:
        path = target / match[1] / "ghidra-index.json"
        if path not in indexes:
            indexes[path] = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
        index = indexes[path]
        if index is None:
            return _row("F0", "unresolved", "The export has no index")
        digest = index["meta"]["input_sha256"]
        shipped = next((n for n, e in graph.elves.items() if e["sha256"] == digest), None)
        if shipped is None:
            return _row("F0", "unresolved" if not graph.elves else "not_shipped", f"No file in this root has SHA-256 {digest}")
        outcome, why = graph.file(shipped)
        row = next((r for r in index["functions"] if r.get("file") and name.endswith("/" + r["file"])), None)
        where = shipped, f"{row['offset'] + graph.elves[shipped]['load_address']:#x}" if row and row["offset"] is not None else None
        if outcome in ("not_started", "opt_in"):
            return _row("F1", outcome, f"{shipped}: {why}", *where)
        inner, reason = graph.function(index, row["entry"], shipped) if row else ("unresolved", "The index does not list this function")
        if inner == "live":
            return _row("F2", outcome, f"{shipped}: {why}; {reason}", *where)
        return _row("F2", inner, f"{shipped}: {reason}", *where)
    # A missing symbol proves nothing, because the compiler may have inlined the function.
    owner = next((n for n, e in graph.elves.items() if unit["function"] in e["exports"]), None)
    if owner:
        outcome, why = graph.file(owner)
        return _row("F1", outcome, f"exported by {owner}: {why}", owner)
    return _row("F0", "unresolved", "No shipped binary could be matched to this source")


def assess(target, root, units):
    base = (target / root).resolve()
    if base != target / root or not base.is_relative_to(target) or not base.is_dir():
        raise ValueError(f"No such extracted root in the target: {root}")
    graph, indexes = Graph(base), {}
    rows = [{**unit, "reach": judge(graph, target, unit, indexes)} for unit in units]
    rows.sort(key=lambda row: RANK[row["reach"]["outcome"]])  # Stable, so the sink order remains within one rank.
    return rows, {"files": len(graph.root.files), "elf": len(graph.elves), "started": len(graph.why), "root_digest":
                  store.digest(sorted((n, e["sha256"]) for n, e in graph.elves.items()))}
