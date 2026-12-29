"""Run the pinned analysis tools without network access, on read-only input."""
import json
import os
import re
import secrets
import shutil
import subprocess

from . import scope, stages, store

IMAGE = "projectx-toolbox:1"
BUILD = store.ROOT / "lab/toolbox"


def build():
    done = subprocess.run(["docker", "build", "-t", IMAGE, str(BUILD)], timeout=3600)
    if done.returncode:
        raise ValueError("The toolbox image did not build")
    return {"image": IMAGE, "id": image_id()}


def image_id():
    if not shutil.which("docker"):
        raise ValueError("Docker is not available")
    done = subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", IMAGE], capture_output=True, text=True, timeout=60)
    if done.returncode:
        raise ValueError("Build the toolbox first with tools/px-run.sh toolbox-build")
    return done.stdout.strip()


def command(image, source, output, args, name="px-toolbox", memory="6g"):
    # The input is untrusted, so the container gets no network, no capabilities and one writable folder.
    return ["docker", "run", "--rm", "--name", name, "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--user", f"{os.getuid()}:{os.getgid()}", "--pids-limit", "512", "--memory", memory, "--cpus", "4",
            "--tmpfs", "/tmp:rw,nosuid,nodev,size=4g,mode=1777", "-e", "SEMGREP_ENABLE_VERSION_CHECK=0", "-e", "SEMGREP_SEND_METRICS=off",
            "-v", f"{source}:/in/{source.name}:ro", "-v", f"{output}:/out:rw",
            "-v", f"{store.ROOT / 'tools/static'}:/opt/px/static:ro", image,
            # Ghidra needs a home folder that its own user created.
            "sh", "-c", 'mkdir -p "$HOME" && exec "$@"', "sh", *args]


def _escapes(folder):
    """Extractors have been tricked into writing links that leave their folder, so check every link."""
    root, bad = folder.resolve(), []
    for path in folder.rglob("*"):
        if path.is_symlink() and not (path.parent / os.readlink(path)).resolve().is_relative_to(root):
            bad.append(str(path.relative_to(folder)))
    return bad


def run(project, file, name, args, seconds=3600):
    """Run one tool on one file of the target and record exactly what ran."""
    scope.require(store.ROOT, project)
    target = scope.workspace(store.ROOT, project)
    source = target / file
    if source.resolve() != source or not source.is_relative_to(target) or not source.exists() or ":" in str(source):
        raise ValueError(f"No such file in the target: {file}")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,59}", name):
        raise ValueError("Use a short name of letters, digits, dots and dashes for the output")
    output = target / "work/toolbox" / name
    if output.parent.resolve() != output.parent:
        raise ValueError("Linked output directory")
    image = image_id()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    args = [x.replace("{in}", f"/in/{source.name}") for x in args]
    container = "px-toolbox-" + secrets.token_hex(4)
    try:
        done = subprocess.run(command(image, source, output, args, container), stdin=subprocess.DEVNULL, capture_output=True, timeout=seconds)
    except BaseException:  # Stopping the client leaves the container running.
        subprocess.run(["docker", "rm", "-f", container], capture_output=True, timeout=60)
        raise
    (output / "stdout.txt").write_bytes(done.stdout[:16 * 1024 * 1024])
    (output / "stderr.txt").write_bytes(done.stderr[:16 * 1024 * 1024])
    result = {"image": image, "input": file, "input_sha256": stages._sha(source) if source.is_file() else None, "arguments": args,
              "exit_code": done.returncode, "finished": store.now(), "escaping_links": _escapes(output),
              "sandbox_warning": b"sandbox" in done.stderr.lower() and b"unavailable" in done.stderr.lower()}
    (output / "toolbox-run.json").write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    return {"output": str(output.relative_to(target)), **result}


def ghidra(project, file, name):
    return run(project, file, name, ["python3", "-I", "/opt/px/static/ghidra_export.py", "{in}", "/out/export"])
