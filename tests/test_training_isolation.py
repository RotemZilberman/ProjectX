import json
import os
import subprocess
import unittest
from unittest.mock import patch

from tools.px_training import fixture, isolation


_IMAGE_ID = "sha256:" + "a" * 64
_DOCKER = ["docker", "--host", "unix:///var/run/docker.sock"]


def _finished(stdout=b"", returncode=0):
    return subprocess.CompletedProcess([], returncode, stdout=stdout)


def _settings():
    return {
        "Image": _IMAGE_ID,
        "Config": {"User": "65534:65534"},
        "Mounts": [],
        "HostConfig": {
            "NetworkMode": "none",
            "ReadonlyRootfs": True,
            "Privileged": False,
            "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges=true"],
            "Memory": 96 * 1024 * 1024,
            "MemorySwap": 96 * 1024 * 1024,
            "NanoCpus": 500_000_000,
            "PidsLimit": 32,
        },
    }


class TrainingIsolationTests(unittest.TestCase):
    def setUp(self):
        self.context = fixture.load_context()

    def test_default_memory_backend_does_not_start_docker(self):
        with patch.object(isolation, "_local_docker") as local_docker:
            result = isolation.replay(self.context)
        local_docker.assert_not_called()
        self.assertEqual(result["isolation"], {"backend": "memory", "isolated": False})
        self.assertEqual(result["baseline"]["historical"]["outcome"], "failed")
        self.assertEqual(result["current"]["historical"]["outcome"], "passed")

    def test_rejects_changed_context_or_unknown_backend_before_docker(self):
        with patch.object(isolation, "_local_docker") as local_docker:
            with self.assertRaises(isolation.IsolationError):
                isolation.replay(self.context, backend="other")
            self.context["records"][1]["input"].append("cyan")
            with self.assertRaises(fixture.FixtureError):
                isolation.replay(self.context, backend="docker")
        local_docker.assert_not_called()

    def test_remote_docker_endpoint_is_rejected_before_daemon_access(self):
        with patch.dict(os.environ, {"DOCKER_CONTEXT": "remote"}):
            with patch.object(isolation.shutil, "which", return_value="docker"):
                with patch.object(isolation, "_command", return_value=_finished(b"ssh://host\n")) as command:
                    with self.assertRaisesRegex(isolation.IsolationError, "local Unix socket"):
                        isolation.replay(self.context, backend="docker")
        self.assertEqual(command.call_count, 1)
        self.assertEqual(command.call_args.args[0][1:3], ["context", "inspect"])

    def test_no_cached_image_means_no_pull(self):
        def command(_prefix, *args, **_kwargs):
            return _finished(returncode=0 if args[0] == "version" else 1)

        with patch.object(isolation, "_docker", side_effect=command) as docker:
            with self.assertRaisesRegex(isolation.IsolationError, "cached Python image"):
                isolation._select_image(_DOCKER)
        self.assertTrue(all(call.args[1:3] == ("image", "inspect") for call in docker.call_args_list[1:]))

    def _replay_with_fake_docker(self, config, result):
        def command(_prefix, *args, **_kwargs):
            if args[1] == "inspect":
                return _finished(json.dumps(config).encode())
            if args[1] == "start":
                return _finished(json.dumps(result).encode())
            return _finished()

        with patch.object(isolation, "_local_docker", return_value=_DOCKER):
            with patch.object(isolation, "_select_image", return_value=("python:3.12-slim", _IMAGE_ID, "/usr/local/bin/python3")):
                with patch.object(isolation, "_docker", side_effect=command) as docker:
                    self.commands = docker
                    return isolation.replay(self.context, backend="docker")

    def test_docker_runs_only_after_safety_inspection_and_removes_container(self):
        guest = fixture.replay(self.context)
        guest["environment"]["platform"] = "linux"
        result = self._replay_with_fake_docker(_settings(), guest)
        self.assertTrue(result["isolation"]["matches_memory"])
        self.assertEqual(result["environment"]["image_id"], _IMAGE_ID)
        create, verify, start, remove = self.commands.call_args_list
        self.assertEqual([call.args[2] for call in (create, verify, start, remove)], ["create", "inspect", "start", "rm"])
        args = create.args
        self.assertEqual(args[args.index("--pull") + 1], "never")
        self.assertEqual(args[args.index("--network") + 1], "none")
        self.assertEqual(args[args.index("--user") + 1], "65534:65534")
        self.assertIn("--read-only", args)
        self.assertNotIn("--mount", args)
        self.assertIn(b"print(json.dumps(replay", start.kwargs["input_data"])
        self.assertEqual(start.kwargs["timeout"], 15)
        self.assertEqual(remove.args[-1], args[args.index("--name") + 1])

    def test_rejects_unexpected_mounts_and_never_starts_container(self):
        config = _settings()
        config["Mounts"] = [{"Type": "bind"}]
        with self.assertRaisesRegex(isolation.IsolationError, "isolation settings"):
            self._replay_with_fake_docker(config, {})
        self.assertEqual([call.args[2] for call in self.commands.call_args_list], ["create", "inspect", "rm"])

    def test_rejects_guest_results_that_disagree_with_memory(self):
        guest = fixture.replay(self.context)
        guest["current"]["historical"]["outcome"] = "failed"
        with self.assertRaisesRegex(isolation.IsolationError, "disagreed"):
            self._replay_with_fake_docker(_settings(), guest)
        self.assertEqual(self.commands.call_args.args[2], "rm")

    def test_attempts_cleanup_when_attached_execution_times_out(self):
        expected = fixture.replay(self.context)
        responses = [
            _finished(), _finished(json.dumps(_settings()).encode()),
            isolation.IsolationError("time limit"), _finished(),
        ]
        with patch.object(isolation, "_local_docker", return_value=_DOCKER):
            with patch.object(isolation, "_select_image", return_value=("python:3.12-slim", _IMAGE_ID, "/usr/local/bin/python3")):
                with patch.object(isolation, "_docker", side_effect=responses) as docker:
                    with self.assertRaisesRegex(isolation.IsolationError, "time limit"):
                        isolation._run_docker(self.context, expected)
        self.assertEqual([call.args[2] for call in docker.call_args_list], ["create", "inspect", "start", "rm"])

    @unittest.skipUnless(os.environ.get("PROJECTX_TEST_DOCKER") == "1", "Enable to use a cached local Docker image")
    def test_live_docker_replay(self):
        result = isolation.replay(self.context, backend="docker")
        self.assertTrue(result["isolation"]["isolated"])
        self.assertTrue(result["isolation"]["matches_memory"])
        self.assertEqual(result["baseline"]["suite"]["passed"], 16)
        self.assertEqual(result["current"]["suite"]["passed"], 40)
