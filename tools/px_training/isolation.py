"""Isolated Docker execution for bundled training exercises."""

from contextlib import contextmanager
import hashlib
import inspect
import json
import os
import re
import select
import shutil
import stat
import subprocess
import time
from pathlib import Path
from uuid import uuid4

from . import fixture


_IMAGES = (
    ("python:3.12-slim", "/usr/local/bin/python3"),
    ("python:3.11-slim", "/usr/local/bin/python3"),
    ("python:3.10-slim", "/usr/local/bin/python3"),
    ("ghcr.io/osgeo/gdal:ubuntu-small-3.13.4", "/usr/bin/python3"),
)
_CPUS = 0.5
_MEMORY_BYTES = 96 * 1024 * 1024
_PID_LIMIT = 32
_UID = 65534
_RUN_TIMEOUT = 15
_COMMAND_TIMEOUT = 10
_OUTPUT_LIMIT = 64 * 1024
_NONDETERMINISTIC = {"environment", "resources"}
_PROXY_ENV = ("HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "NO_PROXY", "ALL_PROXY")

# The guest receives only validated teaching commands over the attached stdin.
# No debug port, host files or program loader are needed.
_TEACHING_LOOP = """
import json, signal, sys
signal.alarm(900)
cpu = CPU()
for line in sys.stdin:
    if line == 'quit\\n':
        break
    print(json.dumps(cpu.command(line.strip()), separators=(',', ':')))
"""


class IsolationError(ValueError):
    """The local container could not be used or verified."""


def _environment(inherit_env=False):
    env = os.environ.copy()
    if not inherit_env:
        env.pop("DOCKER_CONTEXT", None)
        env.pop("DOCKER_HOST", None)
    return env


def _command(args, *, input_data=None, inherit_env=True, timeout=_COMMAND_TIMEOUT):
    try:
        return subprocess.run(
            args,
            input=input_data,
            stdin=subprocess.DEVNULL if input_data is None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            env=_environment(inherit_env),
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise IsolationError("The local Docker command exceeded its time limit.") from None
    except OSError:
        raise IsolationError("The local Docker CLI could not be executed.") from None


def _local_docker():
    cli = shutil.which("docker")
    if cli is None:
        raise IsolationError("Docker is unavailable. The Docker replay needs a local Docker CLI and cached image.")
    # Inspecting the client context reads local configuration without contacting its daemon.
    result = _command([cli, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"])
    configured_host = os.environ.get("DOCKER_HOST") if not os.environ.get("DOCKER_CONTEXT") else None
    try:
        endpoint = configured_host or result.stdout.decode("utf-8").strip()
        if result.returncode or not endpoint.startswith("unix:///"):
            raise ValueError
        socket_path = Path(endpoint.removeprefix("unix://"))
        if not stat.S_ISSOCK(socket_path.stat().st_mode):
            raise ValueError
    except (ValueError, OSError):
        raise IsolationError("The Docker replay requires a local Unix socket.") from None
    return [cli, "--host", endpoint]


def _docker(prefix, *args, input_data=None, timeout=_COMMAND_TIMEOUT):
    return _command([*prefix, *args], input_data=input_data, inherit_env=False, timeout=timeout)


def _object_output(result, message):
    if result.returncode or not 0 < len(result.stdout) <= _OUTPUT_LIMIT:
        raise IsolationError(message)
    try:
        output = json.loads(result.stdout)
    except (ValueError, RecursionError):
        raise IsolationError(message) from None
    if not isinstance(output, dict):
        raise IsolationError(message)
    return output


def _select_image(docker):
    if _docker(docker, "version", "--format", "{{.Server.Version}}").returncode:
        raise IsolationError("The local Docker daemon is unavailable.")
    for reference, python in _IMAGES:
        result = _docker(docker, "image", "inspect", "--format", "{{json .}}", reference)
        if result.returncode:
            continue
        image = _object_output(result, "The local Docker image metadata could not be verified.")
        image_id = image.get("Id", "")
        if (
            image.get("Os") == "linux"
            and isinstance(image_id, str)
            and re.fullmatch(r"sha256:[0-9a-f]{64}", image_id)
            and isinstance(image.get("Config"), dict)
            and not image["Config"].get("Volumes")
        ):
            return reference, image_id, python
    raise IsolationError("No compatible cached Python image was found. The Docker replay does not pull images.")


def _guest_checks():
    return (
        "\nimport os\n"
        "\nif os.getuid() != 65534 or os.getgid() != 65534:\n"
        "    raise RuntimeError('Unexpected container user')\n"
        "import fcntl, socket, struct\n"
        "with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:\n"
        "    for _, name in socket.if_nameindex():\n"
        "        if name != 'lo':\n"
        "            interface = struct.pack('256s', name.encode())\n"
        "            flags = fcntl.ioctl(control, 0x8913, interface)\n"  # Linux SIOCGIFFLAGS
        "            if struct.unpack_from('H', flags, 16)[0] & 1:\n"  # Linux IFF_UP
        "                raise RuntimeError('An external container interface is up')\n"
        "if not os.statvfs('/').f_flag & os.ST_RDONLY:\n"
        "    raise RuntimeError('Expected a read-only root filesystem')\n"
    )


def _payload(context):
    source = inspect.getsource(fixture)
    serialized = json.dumps(context, sort_keys=True, separators=(",", ":"))
    # The original fixture file path is unused because the validated example travels over stdin.
    runner = _guest_checks() + f"print(json.dumps(replay(json.loads({serialized!r})), separators=(',', ':')))\n"
    return ("__file__ = '/training/tools/px_training/fixture.py'\n" + source + runner).encode("utf-8")


def _verify_container(docker, name, image_id):
    result = _docker(docker, "container", "inspect", "--format", "{{json .}}", name)
    config = _object_output(result, "The Docker container settings could not be verified.")
    runtime = config.get("HostConfig") or {}
    security = runtime.get("SecurityOpt") or []
    if not (
        config.get("Image") == image_id
        and (config.get("Config") or {}).get("User") == f"{_UID}:{_UID}"
        and runtime.get("NetworkMode") == "none"
        and runtime.get("ReadonlyRootfs") is True
        and not runtime.get("Privileged")
        and not config.get("Mounts")
        and not runtime.get("Binds")
        and "ALL" in [cap.upper() for cap in runtime.get("CapDrop") or []]
        and any(option in ("no-new-privileges", "no-new-privileges=true") for option in security)
        and runtime.get("Memory") == runtime.get("MemorySwap") == _MEMORY_BYTES
        and runtime.get("NanoCpus") == int(_CPUS * 1_000_000_000)
        and runtime.get("PidsLimit") == _PID_LIMIT
    ):
        raise IsolationError("The Docker daemon did not apply the required isolation settings.")


@contextmanager
def _container(*, teaching=False):
    docker = _local_docker()
    reference, image_id, python = _select_image(docker)
    entry = ["-"]
    if teaching:
        from . import teaching_cpu
        source = inspect.getsource(teaching_cpu) + _guest_checks() + _TEACHING_LOOP
        entry = ["-u", "-c", source]
    # Docker clients can otherwise inherit proxy values from their local configuration.
    proxy_args = [argument for name in (*_PROXY_ENV, *(item.lower() for item in _PROXY_ENV))
                  for argument in ("--env", f"{name}=")]
    name = f"projectx-training-{uuid4().hex}"
    created = None
    try:
        created = _docker(
            docker, "container", "create", "--name", name, "--interactive", "--pull", "never",
            "--network", "none", "--read-only", "--user", f"{_UID}:{_UID}",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true", "--pids-limit", str(_PID_LIMIT),
            "--cpus", str(_CPUS), "--memory", str(_MEMORY_BYTES), "--memory-swap", str(_MEMORY_BYTES),
            "--ipc", "none", "--no-healthcheck", "--log-driver", "none", "--workdir", "/",
            *proxy_args, "--entrypoint", python, image_id, "-I", "-B", *entry,
        )
        if created.returncode:
            raise IsolationError("Docker failed to create the isolated training container.")
        _verify_container(docker, name, image_id)
        yield docker, name, reference, image_id
    finally:
        removed = _docker(docker, "container", "rm", "--force", name)
        if created is not None and not created.returncode and removed.returncode:
            raise IsolationError("Docker could not remove the training container after the run.")


def _read_state(stream):
    deadline = time.monotonic() + _RUN_TIMEOUT
    data = bytearray()
    while len(data) < _OUTPUT_LIMIT:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([stream], [], [], remaining)[0]:
            raise IsolationError("Teaching CPU timed out")
        block = os.read(stream.fileno(), 4096)
        if not block:
            raise IsolationError("Teaching CPU session ended unexpectedly or expired")
        data.extend(block)
        if data.endswith(b"\n"):
            return json.loads(data)
    raise IsolationError("Teaching CPU response exceeded the size limit")


@contextmanager
def teaching_session():
    """Keep a single CPU alive between requests until quit or a 15-minute deadline."""
    with _container(teaching=True) as (docker, name, reference, image_id):
        cmd = [*docker, "container", "start", "--attach", "--interactive", name]
        with subprocess.Popen(cmd, env=_environment(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as proc:
            def request(command):
                proc.stdin.write((command + "\n").encode("ascii"))
                proc.stdin.flush()
                return _read_state(proc.stdout)

            try:
                yield request, {"image": reference, "image_id": image_id, "network": "none"}
                proc.stdin.write(b"quit\n")
                proc.stdin.flush()
                if proc.wait(timeout=_RUN_TIMEOUT):
                    raise IsolationError("Teaching CPU exited with an error")
            finally:
                if proc.poll() is None:
                    proc.kill()


def _run_docker(context, expected):
    payload = _payload(context)
    with _container() as (docker, name, reference, image_id):
        output = _docker(
            docker, "container", "start", "--attach", "--interactive", name,
            input_data=payload, timeout=_RUN_TIMEOUT,
        )
        result = _object_output(output, "The isolated sorter exited without a valid replay result.")

    expected_stable = {key: value for key, value in expected.items() if key not in _NONDETERMINISTIC}
    actual_stable = {key: value for key, value in result.items() if key not in _NONDETERMINISTIC}
    if actual_stable != expected_stable:
        raise IsolationError("The Docker replay disagreed with the in-memory regression results.")
    environment = result.get("environment")
    resources = result.get("resources")
    if not (
        isinstance(environment, dict) and environment.get("platform") == "linux"
        and environment.get("context_sha256") == fixture.CONTEXT_SHA256
        and isinstance(resources, dict) and resources.get("case_runs") == expected["resources"]["case_runs"]
        and all(type(resources.get(key)) is int and resources[key] >= 0 for key in ("elapsed_ns", "process_cpu_ns"))
    ):
        raise IsolationError("The Docker replay returned invalid runtime metadata.")
    environment.pop("fingerprint_sha256", None)
    environment.update({"id": "docker-label-sort-v1", "image_id": image_id})
    environment["fingerprint_sha256"] = hashlib.sha256(fixture._canonical_json(environment)).hexdigest()
    result["isolation"] = {
        "backend": "docker",
        "isolated": True,
        "image": reference,
        "image_id": image_id,
        "network": "none",
        "read_only_rootfs": True,
        "host_mounts": [],
        "user": _UID,
        "cpus": _CPUS,
        "memory_bytes": _MEMORY_BYTES,
        "pid_limit": _PID_LIMIT,
        "timeout_seconds": _RUN_TIMEOUT,
        "matches_memory": True,
    }
    return result


def replay(context, backend="memory"):
    """Run only the pinned bundled sorter fixture with the selected backend."""
    if backend not in ("memory", "docker"):
        raise IsolationError("Use the memory or docker training replay backend.")
    pinned = fixture.load_context()
    try:
        context_json = fixture._canonical_json(context)
    except (TypeError, ValueError, RecursionError):
        context_json = b""
    if context_json != fixture._canonical_json(pinned):
        raise fixture.FixtureError("Replay requires the unmodified bundled training context.")
    expected = fixture.replay(pinned)
    if backend == "docker":
        return _run_docker(pinned, expected)
    expected["isolation"] = {"backend": "memory", "isolated": False}
    return expected
