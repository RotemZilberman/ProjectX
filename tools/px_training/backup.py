"""Back up the journal and reports, then prove that the copy can be restored."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import tarfile
import tempfile

from . import debugger, evidence, store

INDEX = "backup.json"
_RUN = re.compile(r"[0-9a-f]{16}")
_RUN_FILE = re.compile(r"(?:[a-z_]+\.json|REPORT\.md)")
_TOP_FILE = re.compile(r"(?:validation|benchmark|debug)-[0-9a-f]{16}\.json")


def _allowed(name):
    folder, slash, file = name.rpartition("/")
    if slash:
        return bool(_RUN.fullmatch(folder) and _RUN_FILE.fullmatch(file))
    return name == "state.db" or bool(_TOP_FILE.fullmatch(name))


def audit(db, work):
    """Check journal integrity, every sealed bundle and every debug trace. Return the damaged IDs."""
    if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
        raise ValueError("The journal failed its SQLite integrity check")
    damaged, total = [], 0
    for table, column, check in (("bundles", "run", evidence.verify_files), ("debug_sessions", "id", debugger.verify)):
        for (ident,) in db.execute(f"SELECT {column} FROM {table} ORDER BY rowid").fetchall():
            total += 1
            try:
                check(db, ident, work)
            except (OSError, ValueError):
                damaged.append(ident)
    return {"checked": total, "damaged": damaged}


def _collect(work):
    for path in sorted(work.iterdir()):
        if path.is_symlink():
            continue
        if path.is_dir() and _RUN.fullmatch(path.name):
            yield from (p for p in sorted(path.iterdir())
                        if _RUN_FILE.fullmatch(p.name) and p.is_file() and not p.is_symlink())
        elif path.is_file() and _TOP_FILE.fullmatch(path.name):
            yield path


def create(db, work, destination):
    destination = Path(destination).absolute()
    if destination.exists() or destination.is_symlink() or not destination.parent.is_dir():
        raise ValueError("Choose a new file name in an existing directory")
    if destination.resolve().is_relative_to(work.resolve()):
        raise ValueError("Keep the backup outside the private workspace")
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".px-backup-") as directory:
        base = Path(directory)
        copy = sqlite3.connect(base / "state.db")
        try:
            db.backup(copy)
            # A standalone file must not depend on a write-ahead log.
            copy.execute("PRAGMA journal_mode=DELETE")
        finally:
            copy.close()
        files = {"state.db": base / "state.db", **{str(p.relative_to(work)): p for p in _collect(work)}}
        index, archive = {}, base / "archive"
        with tarfile.open(archive, "x:gz") as tar:
            for name, path in files.items():
                raw = path.read_bytes()
                index[name] = hashlib.sha256(raw).hexdigest()
                _add(tar, name, raw)
            _add(tar, INDEX, store.encode({"schema_version": 1, "files": index}).encode())
        restored = restore(archive, base / "restored")
        if restored["damaged"] != audit(db, work)["damaged"]:
            raise ValueError("The restored copy does not match the workspace")
        # Linking fails if the destination appeared meanwhile.
        os.link(archive, destination)
    return {"backup": str(destination), "sha256": hashlib.sha256(destination.read_bytes()).hexdigest(),
            "files": len(index), "checked": restored["checked"], "damaged": restored["damaged"]}


def _add(tar, name, raw):
    info = tarfile.TarInfo(name)
    info.size, info.mode = len(raw), 0o600
    tar.addfile(info, io.BytesIO(raw))


def restore(archive, destination):
    """Unpack into a sibling directory, verify it, then move it into place."""
    destination = Path(destination).absolute()
    if destination.is_symlink() or (destination.exists() and (not destination.is_dir() or any(destination.iterdir()))):
        raise ValueError("Restore needs a new or empty directory. Move the existing workspace aside first")
    staging = Path(tempfile.mkdtemp(dir=destination.parent, prefix=".px-restore-"))
    try:
        found = {}
        try:
            with tarfile.open(archive, "r:gz") as tar:
                index = None
                for member in tar:
                    if not member.isreg() or member.name in found or (member.name != INDEX and not _allowed(member.name)):
                        raise ValueError("Unexpected backup member")
                    raw = tar.extractfile(member).read()
                    if member.name == INDEX:
                        index = json.loads(raw)
                        continue
                    found[member.name] = hashlib.sha256(raw).hexdigest()
                    path = staging / member.name
                    path.parent.mkdir(mode=0o700, exist_ok=True)
                    path.write_bytes(raw)
                    path.chmod(0o600)
        except (tarfile.TarError, EOFError) as exc:
            raise ValueError("Unreadable backup") from exc
        if not index or index.get("schema_version") != 1 or index["files"] != found or "state.db" not in found:
            raise ValueError("Backup contents differ from their index")
        with store.database(staging) as db:
            result = audit(db, staging)
        os.replace(staging, destination)
        return {"restored": str(destination), "files": len(found), **result}
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
