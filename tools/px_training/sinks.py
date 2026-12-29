"""Pick the code worth reviewing: functions that call a risky interface. A match is not a finding."""
import json
import re

from . import store

LIMIT = 2 * 1024 * 1024
C_FILES, SCRIPT_FILES = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp"), (".sh", ".cgi", ".lua")
CALLS = {
    "command": ("CWE-78", "system popen execl execlp execle execv execvp execvpe posix_spawn"),
    "copy": ("CWE-787", "memcpy memmove strcpy strcat strncpy strncat sprintf vsprintf stpcpy bcopy alloca gets"),
    "scan": ("CWE-787", "scanf sscanf fscanf"),
    "format": ("CWE-134", "syslog vsyslog"),
    "path": ("CWE-22", "open fopen unlink rename remove mkdir chmod chown symlink"),
    "size": ("CWE-190", "malloc calloc realloc reallocarray"),
    "integrity": ("CWE-347", "EVP_VerifyFinal EVP_DigestVerifyFinal RSA_verify SSL_CTX_set_verify"),
}
NAMES = {name: (group, cwe) for group, (cwe, names) in CALLS.items() for name in names.split()}
ORDER = {group: number for number, group in enumerate(("command", "copy", "scan", "format", "integrity", "path", "size"))}
_C_CALL = re.compile(r"\b(" + "|".join(NAMES) + r")\s*\(")
_SCRIPT = re.compile(r"\beval\b|\bsh\s+-c\b|`[^`]*\$|\$\([^)]*\$|os\.execute|io\.popen|\bloadstring\b")
_HEAD = re.compile(r"([A-Za-z_]\w*)\s*\([^;{}]*\)[^;{}()]*$", re.S)
_KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof", "else", "do"}


def _blank(text):
    """Replace comments and literals with spaces, so that braces and names inside them do not count."""
    return re.sub(r"/\*.*?\*/|//[^\n]*|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'",
                  lambda m: re.sub(r"[^\n]", " ", m[0]), text, flags=re.S)


def functions(text):
    """Yield (name, first line, last line) for brace-delimited top-level functions."""
    clean, depth, start, head, name = _blank(text), 0, 0, 0, None
    for match in re.finditer(r"[{};]", clean):
        position = match.start()
        if match[0] == "{":
            if depth == 0:
                found = _HEAD.search(clean[head:position])
                name = found[1] if found and found[1] not in _KEYWORDS else None
                start = head + (found.start() if found else 0)
            depth += 1
        elif match[0] == "}":
            depth = max(0, depth - 1)
            if depth == 0:
                if name:
                    yield name, clean.count("\n", 0, start) + 1, clean.count("\n", 0, position) + 1
                head, name = position + 1, None
        elif depth == 0:
            head = position + 1


def _source(name, text):
    clean = _blank(text).splitlines()
    for function, first, last in functions(text):
        hits = [(number, call) for number in range(first, last + 1) for call in _C_CALL.findall(clean[number - 1])]
        if hits:
            yield {"file": name, "function": function, "lines": [first, last], "calls": sorted({c for _, c in hits}),
                   "group": min((NAMES[c][0] for _, c in hits), key=ORDER.get), "sites": len(hits)}


def _script(name, text):
    lines = text.splitlines()
    hits = [n for n, line in enumerate(lines, 1) if _SCRIPT.search(line) and not line.lstrip().startswith(("#", "--"))]
    if hits:
        yield {"file": name, "function": "script", "lines": [max(1, hits[0] - 80), min(len(lines), hits[-1] + 80)],
               "calls": ["shell"], "group": "command", "sites": len(hits)}


def _ghidra(name, text):
    """Read the index written by tools/static/ghidra_export.py."""
    data = json.loads(text)
    folder = name.rpartition("/")[0]
    for row in data["functions"]:
        risky = sorted({c for c in row["calls"] if c in NAMES})
        if risky and row.get("file"):
            yield {"file": f"{folder}/{row['file']}", "function": row["name"], "lines": None, "calls": risky,
                   "group": min((NAMES[c][0] for c in risky), key=ORDER.get), "sites": len(risky)}


def scan(target, roots):
    """Return units ordered by sink class, then by the number of call sites."""
    found, skipped = [], []
    for root in roots:
        base = (target / root).resolve()
        if not base.is_relative_to(target) or not base.exists():
            raise ValueError(f"No such folder in the target: {root}")
        for path in sorted([base] if base.is_file() else base.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            name, suffix = str(path.relative_to(target)), path.suffix.lower()
            reader = (_ghidra if path.name == "ghidra-index.json" else _source if suffix in C_FILES
                      else _script if suffix in SCRIPT_FILES else None)
            # An export's index already lists its C files, and it knows their callers.
            if reader is None or (reader is _source and path.parent.name == "fn" and (path.parent.parent / "ghidra-index.json").is_file()):
                continue
            if path.stat().st_size > (64 * LIMIT if reader is _ghidra else LIMIT):
                skipped.append(name)
                continue
            found += reader(name, path.read_text(encoding="utf-8", errors="replace"))
    found.sort(key=lambda row: (ORDER[row["group"]], -row["sites"], row["file"], row["function"]))
    return {"units": found, "skipped": skipped, "digest": store.digest(found)}
