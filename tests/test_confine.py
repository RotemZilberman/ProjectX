"""Test the walls around agents: the Docker guard, the web proxy and the macOS sandbox."""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

from tools.px_training import confine, store


class GuardTests(unittest.TestCase):
    """The rules alone. A table stands in for Docker."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.target = Path(folder.name).resolve() / "targets/toy"
        for name in ("work/data", "work/lab", "run"):
            (self.target / name).mkdir(parents=True)
        self.guard = confine.DockerGuard.__new__(confine.DockerGuard)
        self.guard.target, self.guard.name = self.target, "toy"
        rows = {"/containers/px-toy/json": {"Name": "/px-toy", "Config": {"Labels": {}}},
                "/containers/labelled/json": {"Name": "/labelled", "Config": {"Labels": {confine.LABEL: "toy"}}},
                "/containers/postgres/json": {"Name": "/postgres", "Config": {"Labels": {}}},
                "/containers/toyota/json": {"Name": "/toyota", "Config": {"Labels": {}}},
                "/networks/px-toy": {"Name": "px-toy", "Labels": {}, "Internal": True},
                "/networks/px-toy-open": {"Name": "px-toy-open", "Labels": {}, "Internal": False},
                "/networks/bridge": {"Name": "bridge", "Labels": {}, "Internal": False},
                "/exec/ab/json": {"ContainerID": "postgres"}}
        self.guard._ask = rows.get

    def allow(self, method, path, body=None, query=()):
        return self.guard.judge(method, path, list(query), body)

    def refuse(self, text, method, path, body=None, query=()):
        with self.assertRaisesRegex(confine.Refused, text):
            self.allow(method, path, body, query)

    def create(self, **host):
        return "POST", "/containers/create", {"Image": "x", "HostConfig": {"NetworkMode": "none", **host}}

    def test_normal_lab_work_passes(self):
        made = self.allow(*self.create(Binds=[f"{self.target}/work/data:/data:ro", f"{self.target}/work:/w:ro"], CapAdd=["SYS_PTRACE"], NetworkMode="px-toy",
                                       PidMode="container:px-toy"))
        self.assertEqual(made["Labels"], {confine.LABEL: "toy"})
        self.allow("POST", "/networks/create", {"Name": "px-toy", "Internal": True})
        self.allow("POST", "/build", None, [("t", "projectx-lab:toy")])
        self.allow("GET", "/containers/px-toy/json")
        self.allow("POST", "/containers/labelled/start")
        self.allow("DELETE", "/containers/px-toy")

    def test_nothing_reaches_the_host(self):
        for change, text in (({"Privileged": True}, "Privileged"), ({"CapAdd": ["CAP_SYS_ADMIN"]}, "capabilities"), ({"CapAdd": ["ALL"]}, "capabilities"),
                             ({"Binds": ["/:/host"]}, "Only folders inside"), ({"Binds": [f"{self.target}/../..:/x"]}, "Only folders inside"),
                             ({"Mounts": [{"Type": "bind", "Source": "/etc", "Target": "/x"}]}, "Only folders inside"),
                             ({"Binds": ["/var/run/docker.sock:/s"]}, "Only folders inside"), ({"Binds": ["data:/x"]}, "Named volumes"),
                             ({"Binds": [f"{self.target}/work:/x"]}, "supervisor records"), ({"Binds": [f"{self.target}/work/lab:/x"]}, "supervisor records"),
                             ({"PidMode": "host"}, "PidMode"), ({"PidMode": "container:postgres"}, "does not belong"), ({"Devices": [{}]}, "Devices"),
                             ({"SecurityOpt": ["seccomp=unconfined"]}, "stricter"), ({"PortBindings": {"80/tcp": [{}]}}, "Published ports"),
                             ({"NetworkMode": "host"}, "--network none"), ({"NetworkMode": "default"}, "--network none"),
                             ({"NetworkMode": "px-toy-open"}, "not internal"), ({"VolumesFrom": ["postgres"]}, "does not belong")):
            with self.subTest(change):
                self.refuse(text, *self.create(**change))
        for path in ("WORK/LAB", "Work", "orig", "ORIG/x", "Proof"):
            with self.subTest(path):
                self.refuse("supervisor records|Only folders inside", *self.create(Binds=[f"{self.target}/{path}:/x"]))
        self.allow(*self.create(Binds=[f"{self.target}/orig:/x:ro"]))
        (self.target / "work/link").symlink_to("/etc")
        self.refuse("Only folders inside", *self.create(Binds=[f"{self.target}/work/link:/x"]))

    def test_other_containers_and_images_are_out_of_reach(self):
        for method, path in (("POST", "/containers/postgres/exec"), ("GET", "/containers/postgres/json"), ("GET", "/containers/postgres/archive"),
                             ("DELETE", "/containers/postgres"), ("POST", "/containers/toyota/stop"), ("POST", "/exec/ab/start")):
            self.refuse("does not belong", method, path, {})
        self.refuse("not internal|Add --internal", "POST", "/networks/create", {"Name": "x"})
        self.refuse("projectx-lab", "POST", "/build", None, [("t", "projectx-toolbox:1")])
        self.refuse("default settings", "POST", "/build", None, [("t", "projectx-lab:x"), ("networkmode", "host")])
        self.refuse("projectx-lab", "POST", "/images/x/tag", None, [("repo", "projectx-toolbox"), ("tag", "1")])
        for method, path in (("POST", "/containers/prune"), ("POST", "/volumes/create"), ("POST", "/images/load"), ("POST", "/grpc"), ("POST", "/session"),
                             ("POST", "/swarm/init"), ("POST", "/plugins/pull"), ("GET", "/containers/px-toy/attach/ws"), ("POST", "/containers/px-toy/update")):
            self.refuse("not allowed", method, path, {})

    def test_a_folder_that_became_a_link_is_not_mounted(self):
        rows = {"/containers/px-toy/json": {"Name": "/px-toy", "Config": {"Labels": {}}, "HostConfig": {"Binds": [f"{self.target}/work/data:/x"]}}}
        self.guard._ask = rows.get
        self.allow("POST", "/containers/px-toy/start")
        (self.target / "work/data").rmdir()
        (self.target / "work/data").symlink_to("/etc")
        self.refuse("Only folders inside", "POST", "/containers/px-toy/start")

    def test_spelling_tricks_are_refused(self):
        with self.assertRaisesRegex(confine.Refused, "twice"):
            json.loads('{"HostConfig": {}, "hostconfig": {"Privileged": true}}', object_pairs_hook=confine._strict)
        with self.assertRaisesRegex(confine.Refused, "usual spelling"):
            confine._spelled({"HostConfig": {"privileged": True}})

    def test_a_second_hidden_request_never_reaches_docker(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as folder:
            seen, upstream = [], socket.socket(socket.AF_UNIX)
            upstream.bind(folder + "/up")
            upstream.listen()

            def docker():
                link, _ = upstream.accept()
                with link:
                    link.settimeout(1)
                    try:
                        while part := link.recv(65536):
                            seen.append(part)
                    except TimeoutError:
                        pass
                    link.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok")
            thread = threading.Thread(target=docker, daemon=True)
            thread.start()
            guard = confine.DockerGuard(folder + "/d", folder + "/up", self.target)
            self.addCleanup(guard.close)
            with socket.socket(socket.AF_UNIX) as client:
                client.connect(folder + "/d")
                client.sendall(b"GET /version HTTP/1.1\r\nHost: d\r\n\r\nPOST /containers/create HTTP/1.1\r\nHost: d\r\nContent-Length: 2\r\n\r\n{}")
                self.assertTrue(client.recv(100).startswith(b"HTTP/1.1 200"))
            thread.join(5)
            upstream.close()
            self.assertIn(b"GET /version", b"".join(seen))
            self.assertNotIn(b"create", b"".join(seen))


class ProxyTests(unittest.TestCase):
    def test_only_public_web_places_on_the_list(self):
        proxy = confine.WebProxy("sources")
        self.addCleanup(proxy.close)
        with mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("140.82.121.4", 443))]):
            self.assertEqual(proxy.address("codeload.github.com", 443), ("140.82.121.4", 443))
            for host, port, text in (("vendor-cloud.example", 443, "not on the list"), ("notgithub.com", 443, "not on the list"), ("github.com", 22, "Port 22")):
                with self.assertRaisesRegex(confine.Refused, text):
                    proxy.address(host, port)
        for address in ("192.168.1.1", "127.0.0.1", "10.0.0.5", "169.254.169.254", "::1"):  # A public name can point to a private place.
            with mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", (address, 443))]), self.assertRaisesRegex(confine.Refused, "not a public"):
                proxy.address("github.com", 443)


@unittest.skipUnless(confine.available(), "Needs the macOS sandbox")
class SandboxTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        for name in ("toy/work/lab", "toy/orig", "toy/run", "other"):
            (self.root / "targets" / name).mkdir(parents=True)
        (self.root / "targets/other/secret").write_text("x")
        (self.root / "targets/toy/SCOPE.md").write_text("scope")
        for change in (mock.patch.object(store, "ROOT", self.root), mock.patch.object(store, "WORK", self.root / ".px-training")):
            change.start()
            self.addCleanup(change.stop)
        self.target = self.root / "targets/toy"

    def sh(self, box, text):
        return subprocess.run(box.command(["/bin/bash", "-c", text]), env=box.env, cwd=self.root, capture_output=True, text=True, timeout=30).returncode == 0

    def test_local_services_are_out_of_reach(self):
        with socket.socket() as service, socket.socket() as later:
            service.bind(("127.0.0.1", 0))
            service.listen()
            with mock.patch.object(confine, "docker_socket", return_value=None), confine.Box(self.target, "ask") as box:
                later.bind(("127.0.0.1", 0))
                later.listen()
                connect = "exec 3<>/dev/tcp/127.0.0.1/"
                self.assertFalse(self.sh(box, connect + str(service.getsockname()[1])))
                self.assertTrue(self.sh(box, connect + str(later.getsockname()[1])))  # OpenCode needs this for its own server.

    def test_files_programs_and_ports(self):
        with socket.socket() as service, mock.patch.object(confine, "TEMPORARY_PORTS", range(0)):  # The long port list only slows this test.
            service.bind(("127.0.0.1", 0))
            service.listen()
            port = service.getsockname()[1]
            with mock.patch.object(confine, "docker_socket", return_value=None), confine.Box(self.target, "emulate") as box:
                for text in ("echo x > targets/toy/run/new", "echo x > $TMPDIR/new", "cat targets/toy/SCOPE.md", "ls targets", "cd targets/toy && /bin/pwd -P"):
                    self.assertTrue(self.sh(box, text), text)
                for text in ("echo x > targets/toy/SCOPE.md", "echo x > targets/toy/work/lab/forged", "echo x > targets/toy/orig/new", "echo x > new",
                             "mv targets/toy/work targets/toy/w2", "mv targets/toy targets/t2", "echo x > targets/toy/Work/LAB/forged",
                             "mkdir targets/toy/PROOF", "echo x > targets/toy/legal.md", "echo x > targets/toy/Scope.MD", "ln -s /tmp targets/toy/Proof",
                             "mv targets/toy/run targets/toy/audit", "ln targets/toy/SCOPE.md targets/toy/run/s && echo x > targets/toy/run/s", "cat targets/other/secret", f"ls '{Path.home()}'", "/usr/bin/ssh -V", "/usr/bin/sudo -n true",
                             f"exec 3<>/dev/tcp/127.0.0.1/{port}", "exec 3<>/dev/tcp/1.1.1.1/443"):
                    self.assertFalse(self.sh(box, text), text)
                self.assertTrue(self.sh(box, f"exec 3<>/dev/tcp/127.0.0.1/{box.web.port}"))
                self.assertNotIn("AWS_SECRET_ACCESS_KEY", box.env)
            with mock.patch.object(confine, "docker_socket", return_value=None), confine.Box(self.target, "recon") as box:
                self.assertTrue(self.sh(box, "echo x > targets/toy/orig/new"))


@unittest.skipUnless(os.environ.get("PROJECTX_TEST_DOCKER") == "1" and confine.available(), "Set PROJECTX_TEST_DOCKER=1 on macOS")
class RealDockerTests(unittest.TestCase):
    def test_the_docker_client_meets_the_guard(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            target = root / "targets/pxguard"
            (target / "run").mkdir(parents=True)
            (target / "run/Dockerfile").write_text("FROM projectx-toolbox:1\nLABEL a=b\n")
            with mock.patch.object(store, "ROOT", root), mock.patch.object(store, "WORK", root / ".px-training"), confine.Box(target, "emulate") as box:
                def sh(text):
                    return subprocess.run(box.command(["/bin/bash", "-c", text]), env=box.env, cwd=root, capture_output=True, text=True, timeout=60)
                done = sh("docker build -q -t projectx-lab:pxguard targets/pxguard/run && docker run --rm --network none projectx-lab:pxguard echo inside && docker rmi projectx-lab:pxguard")
                self.assertEqual((done.returncode, "inside" in done.stdout), (0, True), done.stderr)
                for text in ("docker run --rm projectx-toolbox:1 true", "docker run --rm --network none -v /:/host projectx-toolbox:1 true",
                             "docker run --rm --network none --privileged projectx-toolbox:1 true"):
                    done = sh(text)
                    self.assertNotEqual(done.returncode, 0, text)
                    self.assertIn("ProjectX refused this", done.stderr)


if __name__ == "__main__":
    unittest.main()
