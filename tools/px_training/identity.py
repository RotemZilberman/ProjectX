"""Optional reviewer authentication with SSH signatures and a tracked allowed-signers file."""
from datetime import datetime, timezone
from pathlib import Path
import re
import subprocess
import tempfile

from . import store

NAMESPACE = "projectx-review"
FILE = "reviewers.allowed_signers"


def _signers():
    path = store.ROOT / FILE
    if path.is_symlink():
        raise ValueError("The reviewer list cannot be a link")
    if not path.exists():
        return None
    lines = path.read_text(encoding="utf-8").splitlines()
    return path if any(x.strip() and not x.lstrip().startswith("#") for x in lines) else None


def check_alias(alias):
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,40}", alias):
        raise ValueError("Invalid reviewer alias")
    return alias


def sign(alias, when, payload, key):
    """Return a signature, or None while no reviewer keys are enrolled."""
    check_alias(alias)
    if _signers() is None:
        if key:
            raise ValueError(f"Enrol the public key in {FILE} before signing decisions")
        return None
    if not key:
        raise ValueError(f"Reviewers are enrolled in {FILE}. Sign this decision with --key")
    # ssh-keygen may ask for a passphrase on the terminal.
    done = subprocess.run(["ssh-keygen", "-Y", "sign", "-n", NAMESPACE, "-f", str(Path(key).expanduser())],
                          input=store.encode(payload).encode(), stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=120)
    if done.returncode:
        raise ValueError("ssh-keygen could not sign the decision")
    signature = done.stdout.decode("ascii")
    verify(alias, when, payload, signature)
    return signature


def verify(alias, when, payload, signature):
    """Raise unless the signature belongs to a key valid for this alias at decision time."""
    if signature is None:
        return False
    signers = _signers()
    if signers is None:
        raise ValueError(f"A signed decision cannot be checked without {FILE}")
    moment = datetime.fromisoformat(when).astimezone(timezone.utc).strftime("%Y%m%d%H%M%SZ")
    with tempfile.NamedTemporaryFile("w", suffix=".sig") as stream:
        stream.write(signature)
        stream.flush()
        done = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(signers), "-I", alias, "-n", NAMESPACE,
                               "-s", stream.name, "-O", "verify-time=" + moment],
                              input=store.encode(payload).encode(), stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=30)
    if done.returncode:
        raise ValueError("Reviewer signature is not valid for this alias and decision")
    return True
