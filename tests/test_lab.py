"""Test the liveness checks, the plan rules, the verdict logic and, with PROJECTX_TEST_DOCKER=1, real proofs on a toy device."""
import base64
import copy
from datetime import date
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from tools.px_training import audit, confine, disclosure, elf, lab, liveness, proof, scope, store, toolbox
from tests.test_audit import CANDIDATE, VECTOR

TOY = store.ROOT / "tests/samples/toylab"
FIRST, SECOND, THIRD = ("x0", "x1", "x2") if platform.machine() in ("arm64", "aarch64") else ("rdi", "rsi", "rdx")


def web(path, who="anonymous", **more):
    return {"endpoint": "web", "identity": who, "path": path, **more}


def plan(oracle, trigger, control, **more):
    return {"question": "Does the input break the rule?", "oracle": oracle, "state": "clean", "requests": [web(trigger)],
            "control": [web(control)], "probes": [], "repeats": 3, "stop_condition": "The effect is seen once per repeat", **more}


def reply(body=b"", status=200):
    return {"status": status, "body": base64.b64encode(body).decode()}


def phase(body=b"", log="", hits=(), gone=False, status=200):
    return {"replies": [reply(body, status)], "log": log, "hits": list(hits), "gone": gone}


class Target(unittest.TestCase):
    """A scratch project with the toy adapter and one lead."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name).resolve()
        self.name = "px-toylab-" + secrets.token_hex(3)
        self.target = root / "targets/toy"
        for name in ("work/rootfs/usr/bin", "work/cred", "src", "run"):
            (self.target / name).mkdir(parents=True)
        for name in ("lab.json", "px-lab"):
            copied = self.target / "run" / name
            shutil.copy2(TOY / "run" / name, copied)
            copied.write_text(copied.read_text().replace("px-toylab", self.name))  # Own names let tests run side by side.
        for name in ("toyd", "toytool"):
            (self.target / "work/rootfs/usr/bin" / name).write_bytes(b"binary")
        (self.target / "work/cred/admin.json").write_text('{"headers": {"X-Role": "admin"}}')
        for name in ("server.c", "tool.c"):
            shutil.copy2(TOY / name, self.target / "src" / name)
        (root / "templates").mkdir()
        shutil.copy2(store.ROOT / "templates/LEGAL.md", root / "templates/LEGAL.md")
        for change in (mock.patch.object(store, "ROOT", root), mock.patch.object(store, "WORK", root / ".px-training"),
                       mock.patch.object(scope, "require", return_value="scope"),
                       mock.patch.object(scope, "workspace", return_value=self.target)):
            change.start()
            self.addCleanup(change.stop)

    def device(self):
        """Compile the flawed server and its fixed twin, and return where their functions start."""
        build = self.target / "work/build"
        build.mkdir()
        done = subprocess.run(["docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}", "--tmpfs", "/tmp",
                               "-v", f"{self.target / 'src'}:/in:ro", "-v", f"{build}:/out", toolbox.IMAGE, "bash", "-c",
                               "gcc -DFLAWED -w -O1 -fno-stack-protector -o /out/flawed /in/server.c && gcc -w -O1 -o /out/fixed /in/server.c && "
                               "gcc -DFLAWED -w -O1 -fno-stack-protector -o /out/flawed-tool /in/tool.c && gcc -w -O1 -o /out/fixed-tool /in/tool.c && "
                               "nm /out/flawed && echo == && nm /out/fixed && echo == && nm /out/flawed-tool"],
                              capture_output=True, text=True, check=True, timeout=120)
        self.address = [{line.split()[2]: hex(int(line.split()[0], 16)) for line in part.splitlines() if len(line.split()) == 3} for part in done.stdout.split("==")]
        (self.target / "work/rootfs-fixed/usr/bin").mkdir(parents=True)
        shutil.copy2(build / "flawed", self.target / "work/rootfs/usr/bin/toyd")
        shutil.copy2(build / "fixed", self.target / "work/rootfs-fixed/usr/bin/toyd")
        shutil.copy2(build / "flawed-tool", self.target / "work/rootfs/usr/bin/toytool")
        shutil.copy2(build / "fixed-tool", self.target / "work/rootfs-fixed/usr/bin/toytool")
        self.addCleanup(lambda: self.assertEqual(subprocess.run(["docker", "ps", "-aq", "--filter", "name=" + self.name], capture_output=True).stdout, b""))

    def lead(self, function="copy_name", quote="memcpy(slot, name, length);", supported=True, cwe="CWE-787"):
        with store.database(store.WORK) as db, db:
            files = audit.pack(self.target, ["src/server.c"])
            body = {**copy.deepcopy(CANDIDATE), "root_function": function, "cwe": cwe, "evidence": audit.bind(
                [{"path": "src/server.c", "line": 1, "quote": quote}], files)}
            ident = audit.add(db, "toy", "scope", "candidate", body, "px-sink-triage", "opencode/a-1")
            if supported:
                audit.add(db, "toy", "scope", "check", {"verdict": "supported", "path_complete": True}, "px-lead-check", "opencode/a-1", parent=ident)
                audit.add(db, "toy", "scope", "challenge", {"verdict": "not_refuted"}, "px-skeptic", "opencode/b-1", parent=ident)
        return ident

    def record(self, ident, kind="verification", producer="px-lab", **body):
        base = {"outcome": "confirmed", "level": "R5", "environment": "shipped", "exposure": "preauth-remote"} if kind == "verification" else {}
        with store.database(store.WORK) as db, db:
            return audit.add(db, "toy", "scope", kind, {**base, **body}, producer, parent=ident)

    def show(self, ident):
        with store.database(store.WORK) as db:
            return next(x for x in audit.leads(db, "toy") if x["ident"] == ident)

    def decide(self, ident, decision, detail=None):
        with store.database(store.WORK) as db:
            return audit.decide(db, "toy", ident, decision, "alice", "A stated reason", detail)


class StateTests(Target):
    def test_only_an_r5_run_on_shipped_files_verifies(self):
        ident = self.lead()
        with self.assertRaisesRegex(ValueError, "no lab proof"):
            self.decide(ident, "accept")
        self.record(ident, producer="operator")  # An imported result informs, and does not count.
        self.record(ident, environment="rebuilt")
        self.assertEqual((self.show(ident)["level"], self.show(ident)["lab"]), ("R0", "reached"))
        self.record(ident, level="R4")  # A crash without its full effect is a finding, not a proof.
        self.assertEqual(self.show(ident)["lab"], "partial")
        self.assertEqual(self.decide(ident, "accept")["state"], "finding")
        self.record(ident)
        self.assertEqual(self.show(ident)["state"], "verified")
        self.record(ident, environment="patched", outcome="not_reproduced")
        self.assertEqual(self.show(ident)["state"], "fixed")
        self.record(ident, environment="patched")
        self.assertEqual(self.show(ident)["state"], "regressed")

    def test_a_waiver_allows_static_acceptance_but_never_verification(self):
        ident = self.lead()
        self.decide(ident, "waive_lab")
        self.assertEqual(self.decide(ident, "accept")["state"], "finding")
        self.assertEqual(proof.check("toy", ident), ["No confirmed lab run on the shipped build"])

    def test_a_lab_proof_outweighs_a_missing_review(self):
        ident = self.lead(supported=False)
        self.record(ident)
        self.assertEqual(self.decide(ident, "accept")["state"], "verified")

    def test_priority_needs_measurements(self):
        ident = self.lead()
        self.record(ident)
        self.assertEqual(self.decide(ident, "accept")["priority"], "P1")  # The finder claimed a default setting. Nothing measured it.
        self.record(ident, "reach", "px-liveness", step="F1", outcome="live", evidence="x")
        self.assertEqual(self.show(ident)["priority"], "P0")
        self.record(ident, "reach", "px-liveness", step="F1", outcome="opt_in", evidence="x")
        self.assertEqual(self.show(ident)["priority"], "P2")

    def test_a_failed_reproduction_changes_no_state(self):
        ident = self.lead()
        self.record(ident, outcome="not_reproduced")
        self.assertEqual((self.show(ident)["state"], self.show(ident)["lab"]), ("ready", "not_reproduced"))
        self.record(ident)
        self.assertEqual(self.show(ident)["lab"], "conflicting")


class DisclosureTests(Target):
    def test_the_whole_case_runs_on_a_proven_lead(self):
        ident = self.lead()
        self.record(ident)
        self.decide(ident, "accept")
        self.decide(ident, "score", VECTOR)
        with store.database(store.WORK) as db, mock.patch.object(proof, "check", return_value=[]):
            disclosure.open_case(db, "toy", "Vendor", "Toy 1", [ident], "https://example.com saved 2026-12-29", "alice")

            def step(event, text="Done", **more):
                return disclosure.record(db, "toy", "D-1", event, "alice", text, **more)

            with self.assertRaisesRegex(ValueError, "Legal question"):
                step("report_approved")
            answered = (store.ROOT / "templates/LEGAL.md").read_text().replace("| <answer> | <name> | <YYYY-MM-DD> |", "| not applicable, own code | alice | 2026-12-29 |")
            (self.target / "LEGAL.md").write_text(answered)
            step("report_approved")
            view = step("report_sent")
            self.assertEqual((date.fromisoformat(view["deadline"]) - date.fromisoformat(view["reported"])).days, 90)
            with self.assertRaises(ValueError):
                step("published")
            self.assertEqual((date.fromisoformat(step("exploitation_reported")["deadline"]) - date.today()).days, 7)
            step("legal_hold")
            with self.assertRaisesRegex(ValueError, "legal hold"):
                step("acknowledged")


class PlanTests(Target):
    def refuse(self, text, body):
        with self.assertRaisesRegex(ValueError, text):
            lab.validate(self.target, lab.adapter(self.target), body)

    def probe(self, **change):
        change.pop("spot", None)
        return {"name": "copy", "module": "usr/bin/toyd", "address": "0xf6c", "capture": [{"name": "size", "register": THIRD, "as": "number"}], **change}

    def test_accepts_each_kind_of_plan(self):
        settings = lab.adapter(self.target)
        for body in PLANS(self.probe).values():
            lab.validate(self.target, settings, body[0])

    def test_refuses_what_leaves_the_lab_or_adds_commands(self):
        good = plan("shell-syntax", "/ping?v={marker}%27", "/ping?v={marker}")
        for change in ({"endpoint": "http://192.0.2.1"}, {"identity": "root"}):
            self.refuse("unknown endpoint or identity", {**good, "requests": [{**good["requests"][0], **change}]})
        for value in ("%27;id", "%27%3Bid", "%2527%253Bid", "%27|id", "%27%26id"):
            self.refuse("no other shell syntax", {**good, "requests": [web("/ping?v=" + value)]})
        for value in ("%27$(id)", "`id`", "%25n", "%257$hhn"):
            self.refuse("stops before code", {**good, "requests": [web("/ping?v=" + value)]})
        self.refuse("larger than 64 KiB", {**good, "requests": [web("/ping?v={fill:65536}")]})
        self.refuse("needs trigger requests", {**good, "control": []})
        self.refuse("must differ", {**good, "control": good["requests"]})
        self.refuse("unknown field gdb", {**good, "gdb": "shell id"})
        self.refuse("Unknown lab state", {**good, "state": "live-device"})
        self.refuse("invalid method, path or header", {**good, "requests": [web("/ping", headers=[["A", "b\r\nC: d"]])]})

    def test_only_the_supervisor_writes_the_command(self):
        good = plan("command-run", "/ping?v=%27;{command};%27", "/ping?v=bob", probes=[self.probe()], sink="copy")
        lab.validate(self.target, lab.adapter(self.target), good, "CWE-78")
        for value in ("%27;id;{command}", "%27;{command};id", "%27;{command}%7Csh", "{command}/../x", "$(id;{command})"):
            self.refuse("Around {command}", {**good, "requests": [web("/ping?v=" + value)]})
        self.refuse("no other shell syntax", {**good, "requests": [web("/ping?v={command}&w=%27;id")]})
        self.refuse("Use {command}", {**good, "requests": [web("/ping?v={marker}")]})
        self.refuse("Use {command}", {**good, "oracle": "crash"})
        self.refuse("needs a probe at the flawed line", {**good, "sink": "other"})
        text = "INVITE sip:a SIP/2.0\r\nVia: SIP/2.0/UDP a;branch=1\r\nFrom: <sip:a>;tag=%s\r\n\r\n"
        sip = {"endpoint": "sip", "identity": "anonymous"}
        lab.validate(self.target, lab.adapter(self.target), {**good, "requests": [{**sip, "text": text % "';{command};'"}, {**sip, "text": "INVITE sip:';{command};'@10.0.0.1;lr SIP/2.0\r\nTo: <sip:a>\r\n\r\n"}]}, "CWE-78")
        for value in ("1;id", "1;id;{command}", "1|sh", "$(id)", "1;{command};id", "1;{command}\r\nid", "1;{command};id=1;reboot"):
            with self.subTest(value), self.assertRaises(ValueError):
                lab.validate(self.target, lab.adapter(self.target), {**good, "requests": [{**sip, "text": text % value}, web("/ping?v={command}")]}, "CWE-78")

    def test_a_login_chain_starts_with_nothing(self):
        good = PLANS(self.probe)["login"][0]
        with_admin = {**good, "requests": [web("/info", "admin"), good["requests"][1]]}
        self.refuse("allowed identity", with_admin)
        self.refuse("must use a captured value", {**good, "requests": [web("/info"), web("/panel")]})
        self.refuse("before the last one", {**good, "extract": [{**good["extract"][0], "request": 1}]})

    def test_components_must_be_real(self):
        file = self.target / "run/lab.json"
        settings = json.loads(file.read_text())
        for change, text in (({"kind": "fake"}, "Each component"), ({"file": "usr/bin/none"}, "real file"), ({"kind": "mock"}, "real file"),
                             ({"container": "other"}, "Each component")):
            file.write_text(json.dumps({**settings, "components": [{**settings["components"][0], **change}]}))
            with self.assertRaisesRegex(ValueError, text):
                lab.adapter(self.target)
        del settings["components"]  # Adapters from before this list stay valid.
        file.write_text(json.dumps(settings))
        self.assertEqual(lab.adapter(self.target)["components"], [])

    def test_refuses_debugger_text_in_probes(self):
        good = plan("oversize", "/copy?v={fill:900}", "/copy?v=a", probes=[self.probe()], sink="copy", length="size", limit=32)
        for change in ({"address": "0x1\nshell id"}, {"name": 'x"\nshell id'}, {"address": "main"},
                       {"capture": [{"name": "size", "register": "x0;sh", "as": "number"}]}):
            self.refuse("A probe needs", {**good, "probes": [self.probe(**change)]})
        self.refuse("real file", {**good, "probes": [self.probe(module="../../src/server.c")]})
        self.refuse("needs a probe at the sink", {**good, "sink": "other"})

    def test_an_approval_covers_one_exact_plan(self):
        ident = self.lead()
        body = plan("shell-syntax", "/ping?v={marker}%27", "/ping?v={marker}")
        lab.add_plan("toy", ident, body)
        with self.assertRaisesRegex(ValueError, "approve this version of run/lab.json"):
            lab.prove("toy", ident)
        lab.approve("toy", "alice", "Read it")
        with self.assertRaisesRegex(ValueError, "approve P-1 in its current form"):
            lab.prove("toy", ident)
        lab.approve("toy", "alice", "Read it", ident)
        self.assertTrue(lab.review("toy", ident)["approved"])
        (self.target / "work/rootfs/usr/bin/toyd").write_bytes(b"another build")
        self.assertFalse(lab.review("toy", ident)["approved"])
        script = self.target / "run/px-lab"
        script.write_text(script.read_text() + "\n# changed\n")
        self.assertFalse(lab.check("toy")["approved"])

    def test_a_model_plan_is_refused_before_a_successful_check(self):
        from tools.px_training import auditor
        session = mock.Mock(target=self.target)
        session.name = "toy"
        with self.assertRaisesRegex(ValueError, "Plan a proof after"):
            auditor.assess(session, self.lead(supported=False), "px-verify-dyn", "opencode/b-1")


class McpTests(unittest.TestCase):
    def test_the_radare2_server_starts_only_for_one_real_target(self):
        script = store.ROOT / "tools/px-radare2-mcp.sh"
        for name in ("", "../orig", "a/b", "no-such-target"):
            done = subprocess.run(["bash", script], env={**os.environ, "PX_TARGET": name}, stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
            self.assertEqual((done.returncode, done.stdout), (1, b""), name)
        text = script.read_text()
        for flag in ("--network none", "--read-only", "--cap-drop ALL", ':ro"'):
            self.assertIn(flag, text)


class IsolationTests(unittest.TestCase):
    LAB = {"containers": ["a"], "network": "n"}

    def problems(self, host=None, network=None, ports=None, process="", mounts=(), nets=("n",)):
        row = {"Name": "/a", "HostConfig": {"NetworkMode": "n", **(host or {})}, "Mounts": list(mounts),
               "NetworkSettings": {"Ports": ports or {}, "Networks": {n: {} for n in nets}}}
        return lab.isolation_problems(self.LAB, [row], {"n": {"Internal": True, "Containers": {"1": {"Name": "a"}}, **(network or {})},
                                                         "open": {"Internal": False}}, [process])

    def test_refuses_every_known_way_out(self):
        self.assertEqual(self.problems(), [])
        for case in ({"network": {"Internal": False}}, {"nets": ("n", "open")}, {"host": {"Privileged": True}}, {"host": {"NetworkMode": "host"}},
                     {"host": {"CapAdd": ["CAP_NET_ADMIN"]}}, {"host": {"PortBindings": {"80/tcp": [{}]}}},
                     {"mounts": [{"Source": "/var/run/docker.sock"}]}, {"network": {"Containers": {"1": {"Name": "a"}, "2": {"Name": "relay"}}}},
                     {"process": "1 qemu-system-arm -netdev user,id=n0"}, {"process": "1 qemu-system-arm -netdev user,id=a,restrict=on -nic user"}):
            self.assertTrue(self.problems(**case), case)
        self.assertEqual(self.problems(process="1 qemu-system-arm -netdev user,id=n0,restrict=on"), [])

    def test_the_sender_refuses_public_addresses(self):
        self.assertEqual(lab.px_send.private("127.0.0.1"), "127.0.0.1")
        for address in ("192.0.2.10", "8.8.8.8", "0.0.0.0"):
            with self.subTest(address), self.assertRaises(SystemExit):
                if address == "192.0.2.10":  # Python counts this documentation range as private, so test a public one instead.
                    address = "1.1.1.1"
                lab.px_send.private(address)


class VerdictTests(unittest.TestCase):
    GOOD = {"healthy": True, "control": False, "trigger": True, "positive": True, "same_boot": True}

    def outcome(self, *passes, explained=True, shipped=True, oracle="crash"):
        return lab.judge({"oracle": oracle, "repeats": 3}, passes, explained, shipped)

    def test_every_weak_control_is_inconclusive(self):
        self.assertEqual((self.outcome(*[self.GOOD] * 3)["outcome"], self.outcome(*[self.GOOD] * 3)["level"]), ("confirmed", "R4"))
        for change in ({"healthy": False}, {"control": True}, {"same_boot": False}, {"trigger": False}):
            result = self.outcome(self.GOOD, self.GOOD, {**self.GOOD, **change})
            self.assertEqual((result["outcome"], result["level"]), ("inconclusive", "R0"), change)
        self.assertEqual(self.outcome(self.GOOD)["outcome"], "inconclusive")
        self.assertEqual(self.outcome(*[self.GOOD] * 3, explained=False)["outcome"], "inconclusive")
        self.assertEqual(self.outcome(*[self.GOOD] * 3, shipped=False)["level"], "R0")

    def test_silence_counts_only_when_the_check_works(self):
        silent = {**self.GOOD, "trigger": False}
        self.assertEqual(self.outcome(*[silent] * 3)["outcome"], "not_reproduced")
        self.assertEqual(self.outcome(*[{**silent, "positive": False}] * 3)["outcome"], "inconclusive")

    def test_each_check_reads_its_own_evidence(self):
        mark, body = "PXMARKab", {"sink": "s", "length": "n", "limit": 32, "proof_text": "settings"}
        wide = [{"probe": "s", "values": {"n": 900}}]
        for oracle, yes, no in (
                ("crash", phase(gone=True), phase(log="signal strength 11 dB")), ("crash", phase(log="ERROR: AddressSanitizer: x"), phase()),
                ("oversize", phase(hits=wide), phase(hits=[{"probe": "s", "values": {"n": 32}}])),
                ("shell-syntax", phase(log="sh: 1: Syntax error: Unterminated quoted string"), phase(log=mark + "'")),
                ("canary-read", phase(b"PXCANARY1"), phase(b"", log="PXCANARY1")),
                ("format-literal", phase(f"{mark}%{mark}".encode()), phase(f"{mark}%%{mark}".encode())),
                ("access", phase(b"settings"), phase(b"settings", status=403)), ("access", phase(b"settings"), phase(b"login page"))):
            self.assertTrue(lab.detected({**body, "oracle": oracle}, yes, mark, "PXCANARY1"), oracle)
            self.assertFalse(lab.detected({**body, "oracle": oracle}, no, mark, "PXCANARY1"), oracle)

    def test_only_a_watched_goal_reaches_r5(self):
        for oracle, cwe, watched, level in (("command-run", "CWE-78", True, "R5"), ("command-run", "CWE-78", False, "R4"), ("shell-syntax", "CWE-78", True, "R4"),
                                            ("crash", "CWE-787", True, "R4"), ("pc-control", "CWE-787", True, "R5"), ("crash", "CWE-476", True, "R5"),
                                            ("access", "CWE-200", True, "R4"), ("login", "CWE-200", True, "R5"), ("access", "CWE-306", True, "R5")):
            result = lab.judge({"oracle": oracle, "repeats": 3}, [self.GOOD] * 3, cwe=cwe, watched=watched)
            self.assertEqual(result["level"], level, (oracle, cwe, watched))

    def test_the_jump_address_must_come_from_our_input(self):
        pattern = lab.px_send.kit()["pattern"][:300]
        for bits, big, width in ((64, False, 8), (32, False, 4), (32, True, 4)):
            raw = int.from_bytes(pattern[40:40 + width].encode(), "big" if big else "little")
            event = {"kind": "signal", "pc": raw, "instruction": "", "stack_top": None}
            self.assertIn(lab.taken([event], pattern, bits, big), range(37, 44))
            self.assertIsNone(lab.taken([{**event, "pc": 0x4141414141414141}], pattern, bits, big))
        late = {"kind": "signal", "pc": 0x401000, "instruction": "ret", "stack_top": int.from_bytes(pattern[40:48].encode(), "little")}
        self.assertEqual(lab.taken([late], pattern, 64, False), 40)
        self.assertIsNone(lab.taken([{**late, "instruction": "mov"}], pattern, 64, False))

    def test_captured_secrets_leave_only_as_hashes(self):
        send = lab.px_send
        sent, answers = [], iter([{"status": 200, "body": b"token=s3cret;", "head": "Set-Cookie: a=1"}, {"status": 200, "body": b"hello s3cret", "head": ""}])
        with mock.patch.object(send, "send", lambda host, port, tls, data, raw: sent.append(data) or next(answers)):
            rows = send.run([web("/info"), web("/panel", headers=[["X-Token", "{got:key}"]])], "PXMARKab", lambda r: ("127.0.0.1", 80, False, []),
                            [{"name": "key", "request": 0, "after": "token=", "before": ";"}])
        self.assertIn(b"X-Token: s3cret", sent[1])
        self.assertNotIn("s3cret", json.dumps(rows) + "".join(base64.b64decode(r["body"]).decode() for r in rows))
        self.assertEqual(len(rows[0]["captured"]["key"]), 64)

    def test_target_text_cannot_forge_a_probe_hit(self):
        output = b'PXHIT real s\nPXCAP real n 7\nPXTXT real t 0x1:\t"PXHIT fake s"\nPXHIT guess s\n'
        self.assertEqual(lab.hits(output, "real"), [{"probe": "s", "values": {"n": 7, "t": '"PXHIT fake s"'}}])


class LivenessTests(unittest.TestCase):
    """The binaries are replaced by their link tables, so this needs no compiler."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.target = Path(folder.name).resolve()
        self.base = self.target / "work/rootfs"
        table = {"usr/sbin/webd": (["libweb.so"], {"web_parse"}, set()), "usr/lib/libweb.so": ([], set(), {"web_parse", "web_old"}),
                 "usr/lib/libunused.so": ([], set(), set()), "usr/sbin/ftpd": ([], set(), set()), "usr/bin/helper": ([], set(), set()),
                 "usr/bin/orphan": ([], set(), set()), "usr/lib/plugins/mod.so": ([], set(), set())}
        for name in table:
            self.write(name, "\x7fELF" + name + ("\0/usr/lib/plugins/mod.so\0" if name.endswith("webd") else ""))
        units = "etc/systemd/system/"
        self.write("usr/lib/systemd/system/multi-user.target", "[Unit]\n")
        self.link("usr/lib/systemd/system/default.target", "multi-user.target")
        self.write("usr/lib/systemd/system/web.service", "[Service]\nExecStart=-/usr/sbin/webd -f /etc/web.conf\n")
        self.write("usr/lib/systemd/system/ftp.service", "[Service]\nExecStart=/usr/sbin/ftpd\n[Install]\nWantedBy=multi-user.target\n")
        self.link(units + "multi-user.target.wants/web.service", "/usr/lib/systemd/system/web.service")
        self.link(units + "multi-user.target.wants/boot.service", "/usr/lib/systemd/system/boot.service")
        self.write("usr/lib/systemd/system/boot.service", "[Service]\nExecStart=/usr/bin/boot.sh\n")
        self.write("usr/bin/boot.sh", "#!/bin/sh\n# orphan\nif true; then helper --now; fi\n")

        def links(raw):
            name = raw[4:].split(b"\0")[0].decode()
            needed, imports, exports = table[name]
            return {"needed": needed, "imports": imports, "exports": exports, "loads_plugins": False, "shared": ".so" in name}

        with mock.patch.object(elf, "links", links), mock.patch.object(elf, "load_address", return_value=0):
            self.graph = liveness.Graph(self.base)

    def write(self, name, text):
        (self.base / name).parent.mkdir(parents=True, exist_ok=True)
        (self.base / name).write_text(text)

    def link(self, name, to):
        (self.base / name).parent.mkdir(parents=True, exist_ok=True)
        (self.base / name).symlink_to(to)

    def test_files(self):
        for name, expected in {"usr/sbin/webd": "live", "usr/lib/libweb.so": "live", "usr/bin/helper": "live", "usr/sbin/ftpd": "opt_in",
                               "usr/lib/plugins/mod.so": "unresolved", "usr/bin/orphan": "not_started", "usr/lib/libunused.so": "not_started"}.items():
            self.assertEqual(self.graph.file(name)[0], expected, name)

    def index(self, digest, **change):
        rows = [("1", "web_parse", ["2"], False), ("2", "copy", [], False), ("3", "lonely", [], False), ("4", "handler", ["5"], True), ("5", "inner", [], False),
                ("6", "web_old", [], False)]
        return {"functions": [{"entry": e, "name": n, "callees": c, "address_taken": a, "offset": int(e), "file": f"fn/{e}.c", "calls": []} for e, n, c, a in rows],
                "counts": {"complete": True}, "meta": {"input_sha256": digest, "analysis_timed_out": False}, **change}

    def test_functions(self):
        folder = self.target / "work/toolbox/web/export"
        folder.mkdir(parents=True)

        def outcome(number, digest=self.graph.elves["usr/lib/libweb.so"]["sha256"], **change):
            (folder / "ghidra-index.json").write_text(json.dumps(self.index(digest, **change)))
            unit = {"file": f"work/toolbox/web/export/fn/{number}.c", "function": "x"}
            return liveness.judge(self.graph, self.target, unit, {})

        self.assertEqual(outcome(2)["outcome"], "live")
        self.assertEqual((outcome(2)["file"], outcome(2)["address"]), ("usr/lib/libweb.so", "0x2"))
        self.assertEqual(outcome(3)["outcome"], "no_known_path")
        self.assertEqual(outcome(5)["outcome"], "unresolved")  # Reached only through a stored address. Never parked.
        self.assertEqual(outcome(6)["outcome"], "unresolved")  # Exported, so a program may look it up by name.
        self.assertEqual(outcome(3, counts={"complete": False})["outcome"], "unresolved")
        self.assertEqual(outcome(2, digest="0" * 64)["outcome"], "not_shipped")
        self.assertEqual(liveness.judge(self.graph, self.target, {"file": "src/a.c", "function": "gone"}, {})["outcome"], "unresolved")

    def test_links_stay_inside_the_root(self):
        root = self.graph.root
        root.links |= {"out": "../../../../etc/passwd", "loop": "loop", "abs": "/usr/bin/helper"}
        self.assertEqual((root.resolve("out"), root.resolve("loop"), root.find("abs")), ("etc/passwd", None, "usr/bin/helper"))


def PLANS(probe):
    """One plan per check, the level it should reach, and the function it is about."""
    copy_probe = probe(capture=[{"name": "size", "register": THIRD, "as": "number"}, {"name": "text", "register": SECOND, "as": "text"}])
    return {
        "oversize": (plan("oversize", "/copy?v={fill:900}", "/copy?v={fill:31}", probes=[copy_probe], sink="copy", length="size", limit=32, positive_probe="copy"), "R3"),
        "marker-at-sink": (plan("marker-at-sink", "/copy?v={marker}", "/copy?v=bob", probes=[copy_probe], sink="copy", positive_probe="copy"), "R3"),
        "crash": (plan("crash", "/copy?v={fill:900}", "/copy?v={fill:31}", probes=[copy_probe], sink="copy", length="size", limit=32), "R4"),
        "shell-syntax": (plan("shell-syntax", "/ping?v={marker}%27", "/ping?v={marker}"), "R4"),
        "canary-read": (plan("canary-read", "/file?v=../canary", "/file?v=index.html"), "R4"),
        "format-literal": (plan("format-literal", "/note?v={marker}%25%25{marker}", "/note?v={marker}"), "R4"),
        "access": (plan("access", "/settings", "/reboot", positive=[web("/settings", "admin")], proof_text="device-settings"), "R4"),
        "command-run": (plan("command-run", "/ping?v=%27;{command};%27", "/ping?v=bob", probes=[probe(name="line", spot="route_ping")], sink="line"), "R5"),
        "pc-control": (plan("pc-control", "/copy?v={pattern:300}", "/copy?v=bob", probes=[probe()], sink="copy"), "R5"),
        "sip": ({**plan("pc-control", "/", "/", probes=[probe()], sink="copy"), "requests": [sip("{pattern:300}")], "control": [sip("bob")]}, "R5"),
        "tool": (plan("pc-control", "/tool?v={pattern:300}", "/tool?v=bob", probes=[probe(name="tool", module="usr/bin/toytool", spot="tool_copy")], sink="tool"), "R5"),
        "login": ({**plan("login", "/info", "/panel", positive=[web("/panel", "admin")], proof_text="panel v1", probes=[probe(name="leak", spot="route_info")], sink="leak"),
                   "requests": [web("/info"), web("/panel", headers=[["X-Token", "{got:key}"]])],
                   "extract": [{"name": "key", "request": 0, "after": "token=", "before": ";"}]}, "R5"),
        "watched-access": (plan("access", "/settings", "/reboot", positive=[web("/settings", "admin")], proof_text="device-settings",
                                probes=[probe(name="gate", spot="route_settings")], sink="gate"), "R5")}


def sip(name):
    return {"endpoint": "sip", "identity": "anonymous", "text": "REGISTER sip:toy SIP/2.0\r\nVia: SIP/2.0/UDP {host};branch=1\r\nContact: " + name + "\r\nContent-Length: {length}\r\n\r\n"}


CWES = {"command-run": "CWE-78", "shell-syntax": "CWE-78", "login": "CWE-200", "access": "CWE-862", "watched-access": "CWE-862", "canary-read": "CWE-22",
        "format-literal": "CWE-134"}


@unittest.skipUnless(os.environ.get("PROJECTX_TEST_DOCKER") == "1", "Set PROJECTX_TEST_DOCKER=1 after building the toolbox")
class ToyDeviceTests(Target):
    """Real proofs against a small server with one flaw per route, and against its fixed twin."""

    def setUp(self):
        super().setUp()
        self.device()
        lab.approve("toy", "alice", "Read the adapter")

    def probe(self, spot="copy_name", **change):
        table = {**self.address[2], **self.address[0]}
        return {"name": "copy", "module": "usr/bin/toyd", "address": table[spot], "capture": [], **change}

    def prove(self, names):
        for name in names:
            body, level = PLANS(self.probe)[name]
            ident = self.lead(cwe=CWES.get(name, "CWE-787"))
            lab.add_plan("toy", ident, body)
            lab.approve("toy", "alice", "Read the plan", ident)
            result = lab.prove("toy", ident)
            self.assertEqual((name, result["outcome"], result["level"], result["hits"]), (name, "confirmed", level, 3), result["reason"])
            if level == "R5":
                self.assertTrue(result["line"]["attack"]["reached"] and result["goal"], result["line"])
                self.assertTrue(name in ("login", "watched-access") or result["line"]["attack"]["our_input"], result["line"])
            if not body["probes"]:  # A probe address belongs to one build, so these plans do not fit the fixed one.
                result = lab.prove("toy", ident, patched=True)
                self.assertNotEqual((name, result["outcome"]), (name, "confirmed"))
                self.assertEqual(result["hits"], 0)
        return ident

    def test_crash(self):
        self.assertEqual(self.show(self.prove(["crash"]))["lab"], "partial")

    def test_command_run(self):
        self.prove(["command-run"])

    def test_login(self):
        ident = self.prove(["login"])
        runs = list((self.target / "work/lab").glob("*/trace.json"))
        self.assertTrue(runs)
        self.assertNotRegex("".join(p.read_text() for p in runs), r"token=[0-9a-f]{16}")
        self.assertEqual(self.show(ident)["lab"], "proven")

    def test_watched_access(self):
        self.prove(["watched-access"])

    def test_sip_over_udp(self):
        self.prove(["sip"])

    def test_a_program_that_starts_per_request(self):
        self.prove(["tool"])

    def repaired(self, name):
        """The same attack on the repaired build, where nothing may be confirmed."""
        shutil.copytree(self.target / "work/rootfs-fixed", self.target / "work/rootfs", dirs_exist_ok=True)
        lab.approve("toy", "alice", "Repaired build")
        self.address = [self.address[1], *self.address[1:]]
        ident = self.lead(cwe=CWES.get(name, "CWE-787"))
        lab.add_plan("toy", ident, PLANS(self.probe)[name][0])
        lab.approve("toy", "alice", "Read the plan", ident)
        result = lab.prove("toy", ident)
        self.assertEqual((name, result["hits"], result["level"]), (name, 0, "R0"))
        self.assertNotEqual(result["outcome"], "confirmed")

    def test_repaired_command(self):
        self.repaired("command-run")

    def test_repaired_login(self):
        self.repaired("login")

    def test_repaired_copy(self):
        self.repaired("pc-control")

    def test_repaired_access(self):
        self.repaired("watched-access")

    def test_control_and_package(self):
        ident = self.prove(["pc-control"])
        self.assertEqual(self.decide(ident, "accept")["state"], "verified")
        self.decide(ident, "score", VECTOR)
        built = proof.build("toy", ident)
        self.assertTrue(all("still has" in x for x in built["missing"]), built["missing"])
        folder = self.target / "proof" / ident
        (folder / "REPORT.md").write_text("# Checked by a person\n")
        self.assertEqual((proof.build("toy", ident)["kept"], proof.check("toy", ident)), (["REPORT.md", "DEVIATIONS.md"], []))
        (folder / "replay.py").write_text("changed")
        self.assertEqual(proof.check("toy", ident), ["replay.py is missing or changed"])

    def test_oversize(self):
        self.prove(["oversize"])

    def test_marker_at_sink(self):
        self.prove(["marker-at-sink"])

    def test_shell_syntax(self):
        self.prove(["shell-syntax"])

    def test_canary_read(self):
        self.prove(["canary-read"])

    def test_format_literal(self):
        self.prove(["format-literal"])

    def test_access(self):
        self.prove(["access"])

    def test_a_debugger_that_cannot_attach_is_an_error(self):
        script = self.target / "run/px-lab"
        script.write_text(script.read_text().replace("-p \"$1\"", "-p 99999"))
        settings = lab.adapter(self.target)
        body = PLANS(self.probe)["oversize"][0]
        with lab.Lab(self.target, settings) as live, self.assertRaisesRegex(ValueError, "did not attach"):
            live.start("clean")
            live.phase(body["control"], "PXMARKab", body["probes"])

    def test_baseline_separates_reached_from_unreached_code(self):
        reached, unreached = self.lead(), self.lead("never_called", "strcpy(slot, value);")
        for ident, name in ((reached, "copy_name"), (unreached, "never_called")):
            self.record(ident, "reach", "px-liveness", step="F2", outcome="live", evidence="x", file="usr/bin/toyd", address=self.address[0][name])
        rows = lab.baseline("toy")["leads"]
        self.assertEqual((rows[reached]["outcome"], rows[unreached]["outcome"]), ("exercised", "not_exercised"))

    def test_an_open_network_stops_the_run(self):
        script = self.target / "run/px-lab"
        script.write_text(script.read_text().replace("--internal ", ""))
        lab.approve("toy", "alice", "Test the isolation check")
        ident = self.lead()
        lab.add_plan("toy", ident, PLANS(lambda **c: {})["access"][0])
        lab.approve("toy", "alice", "Read the plan", ident)
        if confine.available():  # The Docker guard refuses first.
            with self.assertRaisesRegex(ValueError, "must be internal"):
                lab.prove("toy", ident)
        with mock.patch.dict(os.environ, PX_UNCONFINED="1"), self.assertRaisesRegex(ValueError, "not isolated"):  # Without it, the lab check does.
            lab.prove("toy", ident)


if __name__ == "__main__":
    unittest.main()
