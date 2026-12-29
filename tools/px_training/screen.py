"""Find likely secrets. Results contain a path, line, rule and hash, never the matched text."""
import hashlib
import re
import subprocess

from . import store

RULES = {
    "private-key": re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"),
    "github-token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})"),
    "aws-access-key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "api-token": re.compile(r"\b(?:sk-[A-Za-z0-9_-]{24,}|xox[abpr]-[A-Za-z0-9-]{20,}|AIza[0-9A-Za-z_-]{35})"),
    "password-hash": re.compile(r"\$(?:1|5|6|y|2[aby])\$[./A-Za-z0-9$]{20,}"),
    "url-password": re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/:@<>]+:[^\s/@<>]{6,}@"),
}


def text(name, content):
    return [{"path": name, "line": number, "rule": rule, "sha256": hashlib.sha256(match[0].encode()).hexdigest()}
            for number, line in enumerate(content.splitlines(), 1)
            for rule, pattern in RULES.items() if (match := pattern.search(line))]


def raw(name, content):
    return text(name, content.decode("utf-8", errors="replace"))


def _git(*args):
    done = subprocess.run(["git", "-C", str(store.ROOT), *args], capture_output=True, timeout=60)
    if done.returncode:
        raise ValueError("Git could not list the files to screen")
    return done.stdout


def repository(staged=False):
    """Screen staged content, or every file that Git tracks or would add."""
    listing = (_git("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z") if staged
               else _git("ls-files", "-co", "--exclude-standard", "-z"))
    found, names = [], [n for n in listing.decode("utf-8").split("\0") if n]
    for name in names:
        path = store.ROOT / name
        if staged:
            found += raw(name, _git("show", ":" + name))
        elif path.is_file() and not path.is_symlink():
            found += raw(name, path.read_bytes())
    return {"files": len(names), "findings": found}
