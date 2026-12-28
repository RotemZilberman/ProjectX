"""Discover the real CLI, verify agent policies and connect the synthetic MCP server."""
import json
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time

from . import models


def check():
    binary = shutil.which("opencode")
    if not binary:
        raise ValueError("Install the official OpenCode CLI to check the integration")
    binary = str(Path(binary).resolve())
    with tempfile.TemporaryDirectory(prefix="px-oc-check-") as directory:
        home = Path(directory)
        env = models.prepare(home, models.SKILLS, mcp=True)
        def command(*args):
            completed = subprocess.run([binary, *args], env=env, cwd=home, timeout=30,
                                       stdin=subprocess.DEVNULL, capture_output=True, text=True)
            if completed.returncode:
                raise ValueError("OpenCode command failed during " + args[0])
            return completed.stdout

        version = command("--version").strip()
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        command("service", "set", "port", str(port))
        try:
            command("debug", "config")
            deadline = time.monotonic() + 15
            expected = {"px-sort-" + role for role in models.SKILLS}
            while time.monotonic() < deadline:
                agents = json.loads(command("debug", "agents"))
                found = {a["id"]: a for a in agents if a["id"] in expected}
                status = command("mcp", "list")
                if set(found) == expected and any(
                        "projectx" in line and line.strip().endswith(" connected")
                        for line in status.splitlines()):
                    break
                time.sleep(0.4)
            else:
                raise ValueError("OpenCode did not load all roles and the local MCP service")
            for name, agent in found.items():
                rules = agent.get("permissions", [])
                blocks = [i for i, r in enumerate(rules)
                          if r == {"action": "*", "resource": "*", "effect": "deny"}]
                if (not blocks or any(r["effect"] != "deny" for r in rules[blocks[-1]:])
                        or agent.get("steps") != 1 or agent.get("mode") != "primary"
                        or agent.get("system", "").strip() != models.SKILLS[name[8:]]):
                    raise ValueError("Unexpected effective permissions or skill for " + name)
            return {"version": version, "agents": sorted(found), "tools": "denied",
                    "mcp": "connected", "model_inference": False}
        finally:
            command("service", "stop")
