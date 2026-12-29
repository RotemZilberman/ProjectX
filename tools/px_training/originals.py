"""Check that untouched originals match the hashes in their acquisition record."""
import hashlib
import re

from . import reports

RECORD = "PROVENANCE.txt"
MAX_FILES = 256


def review(target):
    folder = target / "orig"
    if folder.resolve() != folder:
        raise ValueError("Linked originals directory")
    if not folder.is_dir():
        return {"files": {}, "findings": []}
    record = folder / RECORD
    text = reports.read(record).decode("utf-8") if record.exists() or record.is_symlink() else ""
    known = set(re.findall(r"\b[0-9a-f]{64}\b", text.lower()))
    files, findings = {}, []
    paths = [p for p in sorted(folder.rglob("*")) if p != record and p.name != ".DS_Store"
             and (p.is_symlink() or not p.is_dir())]
    if len(paths) > MAX_FILES:
        return {"files": {}, "findings": [f"orig has more than {MAX_FILES} files. Store an archive and record its hash."]}
    for path in paths:
        name = "orig/" + path.relative_to(folder).as_posix()
        if path.is_symlink() or not path.is_file():
            findings.append(f"{name} is not a regular file.")
            continue
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
        files[name] = digest.hexdigest()
        if files[name] not in known:
            findings.append(f"{name} does not match a SHA-256 in orig/{RECORD}.")
    if files and not re.search(r"https?://|^source:\s*\S", text, re.I | re.M):
        findings.append(f"orig/{RECORD} does not name a source.")
    if files and not re.search(r"\b20\d\d-\d\d-\d\d\b", text):
        findings.append(f"orig/{RECORD} does not give an acquisition date.")
    return {"files": files, "findings": findings}
