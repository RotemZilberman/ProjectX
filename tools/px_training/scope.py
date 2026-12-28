"""Fail closed on ProjectX's human authorization field, independent of other boxes."""
import hashlib
import os
from pathlib import Path
import re
import sys
import tempfile

BASIS = re.compile(r"^-\s+\*\*Basis for authorization(?: \(required\))?:\*\*\s*(.*)$", re.I)
BLOCKED = "STATUS: BLOCKED_NEEDS_HUMAN: no scope"


def authorized(text):
    fields = [match[1] for line in text.splitlines() if (match := BASIS.fullmatch(line))]
    if len(fields) != 1:
        return False
    selections = re.findall(r"\[[xX]\]\s*([^\[]*)", fields[0])
    return any(re.search(r"\w", value) and not re.search(r"<[^>]+>", value)
               for value in selections)


def check(target):
    if target.is_symlink() or target.parent.is_symlink() or not target.is_dir():
        return False
    scope = target / "SCOPE.md"
    if (not scope.is_symlink() and scope.is_file() and scope.stat().st_nlink == 1
            and scope.stat().st_size <= 65536):
        try:
            if authorized(scope.read_text(encoding="utf-8")):
                return True
        except UnicodeDecodeError:
            pass
    status = target / "EMULATION.md"
    if status.is_symlink() or (status.exists() and not status.is_file()):
        return False
    old = status.read_text(encoding="utf-8") if status.exists() else ""
    if old.startswith("STATUS:"):
        old = old.partition("\n")[2]
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=target, delete=False) as tmp:
        tmp.write(BLOCKED + "\n" + old)
    os.replace(tmp.name, status)
    return False


def workspace(root, name):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", name):
        raise ValueError("Invalid target directory")
    path = root / "targets" / name
    if path.resolve() != path:
        raise ValueError("Invalid target directory")
    return path


def require(root, name, expected=None):
    path = workspace(root, name)
    if not path.is_dir():
        raise ValueError(f"Create the workspace with tools/px-run.sh new {name}")
    if not check(path):
        raise ValueError(f"{BLOCKED}. Complete {path / 'SCOPE.md'}")
    digest = hashlib.sha256((path / "SCOPE.md").read_bytes()).hexdigest()
    if expected is not None and digest != expected:
        raise ValueError("Project scope changed. Start a new run.")
    return digest


if __name__ == "__main__":
    path = Path(sys.argv[1])
    if path.parent != Path("targets") or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", path.name):
        sys.exit(2)
    sys.exit(0 if check(path) else 2)
