"""Test the unattended campaign and the debug loop. A stand-in agent answers, and the lab, debugger and Ghidra are real."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import unittest
from unittest import mock

from tools.px_training import campaign, confine, debugloop, lab, store
from tests import test_audit, test_lab

STUB = r'''#!%s
import json, os, re, sys
from pathlib import Path
args = sys.argv[1:]
if args[0] == "--version":
    print("stub 1.0"); raise SystemExit
role, text, home = args[args.index("--agent") + 1], args[-1], Path(os.environ["HOME"])
target = Path("targets") / os.environ["PX_TARGET"]
with open(home / "calls", "a") as file:
    file.write(role + "\n")
count = (home / "calls").read_text().split().count(role)
def say(answer):
    print(json.dumps({"type": "text", "part": {"text": json.dumps(answer)}}))
def one(kind, data):
    say({"records": [{"kind": kind, "data": data}], "unknowns": []})
shown = {}
for path, body in re.findall(r"FILE (\S+) \(.*?\)\n((?:\s*(?:\d+\||….*).*\n)+)", text):
    for number, line in re.findall(r"(?m)^\s*(\d+)\| (.*)$", body):
        shown[path, int(number)] = line
def cite(word):
    return [{"path": p, "line": n, "quote": line.strip()} for (p, n), line in shown.items() if word in line][:1]
web = lambda path: {"endpoint": "web", "identity": "anonymous", "path": path}
if role == "px-recon":
    (target / "RECON.md").write_text((target / "work/ready/RECON.md").read_text())
elif role == "px-map":
    rows = [{"file": "usr/bin/toyd", "role": "handler", "kind": "shipped", "why": "Listens on 8080"}]
    if count > 1:  # The first list leaves out a file that the script found.
        rows.append({"file": "usr/bin/toytool", "role": "support", "kind": "on-demand", "why": "Started by toyd"})
    left = {} if count == 1 else {"etc/init.d/rcS": "Only starts the service"}
    (target / "SURFACE.json").write_text(json.dumps({"surface": "http", "components": rows if count > 1 else [], "left_out": left}))
elif role == "px-emulate" and count >= 2:
    for name in ("lab.json", "px-lab"):
        (target / "run" / name).write_text((target / "work/ready" / name).read_text())
    (target / "run/px-lab").chmod(0o755)
elif role == "px-sink-triage":
    if count == 1:
        print(json.dumps({"error": {"type": "provider.quota"}})); raise SystemExit(1)
    where = cite("memcpy(slot, name, length)")
    records = [{"kind": "triage", "data": {"verdict": "suspect" if where else "safe", "reason": "Looked", "evidence": where or cite("(")}}]
    if where:
        records.append({"kind": "candidate", "data": {"title": "Length is not limited", "cwe": "CWE-787", "invariant": "length must fit",
            "root_function": "copy_name", "source": "path", "sink": "memcpy", "exposure": "preauth-remote", "default_config": "yes",
            "path": ["copy"], "guards": [], "evidence": where}})
    say({"records": records, "unknowns": []})
elif role == "px-lead-check":
    one("check", {"verdict": "supported", "reason": "No guard", "path_complete": True, "guards": [], "evidence": cite("memcpy")})
elif role == "px-skeptic":
    one("challenge", {"verdict": "not_refuted", "reason": "None", "evidence": []})
elif role == "px-debug":
    seen = json.JSONDecoder().raw_decode(text[text.index("OBSERVED IN THE LIVE EMULATOR"):].split("\n", 1)[1])[0]
    callers = [e["called_from"][0] for row in seen for e in row.get("observed", {}).get("requests", {}).get("events", [])
               if e.get("has_our_input") and e.get("called_from") and "+0x" in e["called_from"][0]]
    if not callers:
        one("experiment", {"question": "Who copies our value?", "state": "clean", "requests": [web("/copy?v={fill:40}")],
                           "breakpoints": [{"name": "copy", "at": "sym:memcpy"}]})
    else:
        module, back = callers[0].split(" ")[0].split("+")
        failed = any("proof" in row for row in seen)
        # The first plan is wrong on purpose: a probe that never fires. The next one uses the observed address.
        address = hex(int(back, 16) - 4) if failed else "0x1"
        one("plan", {"question": "Does the copy break the frame?", "oracle": "pc-control", "state": "clean", "requests": [web("/copy?v={pattern:300}")],
                     "control": [web("/copy?v={fill:31}")], "sink": "copy", "repeats": 3,
                     "probes": [{"name": "copy", "module": module, "address": address, "capture": [{"name": "size", "register": %r, "as": "number"}]}],
                     "stop_condition": "One jump per repeat"})
print(json.dumps({"type": "step_finish", "part": {"cost": 0, "tokens": {"input": 5, "output": 5}}}))
''' % (sys.executable, test_lab.THIRD)


class RuleTests(unittest.TestCase):
    def test_stages_keep_their_order(self):
        self.assertEqual(campaign.parse_stages("audit, recon"), ["recon", "audit"])
        self.assertEqual(campaign.parse_stages("all"), list(campaign.STAGES))
        with self.assertRaisesRegex(ValueError, "Choose all"):
            campaign.parse_stages("audit,exploit")

    def test_common_libraries_are_skipped(self):
        for name in ("usr/lib/libc.so.6", "lib/ld-musl-aarch64.so.1", "usr/lib/libcrypto.so.3", "bin/busybox"):
            self.assertTrue(campaign.LIBRARIES.search(name), name)
        for name in ("usr/sbin/httpd", "usr/lib/libcamera.so", "usr/lib/libcgi.so.1"):
            self.assertFalse(campaign.LIBRARIES.search(name), name)

    def test_quota_is_waited_out_and_cost_stops(self):
        run = campaign.Campaign.__new__(campaign.Campaign)
        run.state, waits = {"deadline": time.time() + 9999}, []
        run.wait = lambda seconds, why: waits.append(seconds)
        with mock.patch.dict(os.environ):
            os.environ.pop("PX_WAIT_SECONDS", None)
            answers = iter(["quota"] * 5 + ["fresh"])
            self.assertEqual(run.patient(lambda: next(answers)), "fresh")
            self.assertEqual(waits, [900, 1800, 3600, 3600, 3600])
            self.assertEqual(run.patient(lambda: "failed"), "failed")  # After a few tries the stage goes on.
            with self.assertRaisesRegex(campaign.Halt, "about a day"):  # Refusals without end are reported, not waited out.
                run.patient(lambda: "quota")
        with self.assertRaisesRegex(campaign.Halt, "cost"):
            run.patient(lambda: "paid")
        run.state["deadline"] = 0
        with self.assertRaises(campaign.Over):
            run.patient(lambda: "quota")


class ApprovalTests(test_lab.Target):
    @unittest.skipUnless(confine.available(), "Needs the macOS sandbox")
    def test_a_standing_approval_has_limits(self):
        body = test_lab.plan("shell-syntax", "/ping?v={marker}%27", "/ping?v={marker}")
        with mock.patch.dict(os.environ, PX_UNCONFINED="0"):
            lab.approve_standing("toy", "alice", "Lab only", ["shell-syntax"])
            with store.database(store.WORK) as db:
                self.assertEqual(lab.standing(db, "toy"), {"shell-syntax"})
                lab._need_adapter(db, "toy", lab.adapter(self.target))
                with mock.patch.object(lab.scope, "require", return_value="edited"):
                    self.assertFalse(lab.standing(db, "toy"))
                with mock.patch.dict(os.environ, PX_UNCONFINED="1"), self.assertRaisesRegex(ValueError, "must approve"):
                    lab._need_adapter(db, "toy", lab.adapter(self.target))
            ident = self.lead()
            lab.add_plan("toy", ident, test_lab.plan("access", "/settings", "/reboot", positive=[test_lab.web("/settings", "admin")], proof_text="x"))
            with self.assertRaisesRegex(ValueError, "approve P-1"):  # This check was not in the approval.
                lab.prove("toy", ident)
            lab.revoke_standing("toy", "alice", "Done")
            with store.database(store.WORK) as db:
                self.assertFalse(lab.standing(db, "toy"))
        # Without a person reading the plan, an injection lead may never carry a second command, whatever check it names.
        sneaky = {**body, "oracle": "marker-at-sink", "requests": [test_lab.web("/ping?v={marker}%27;id")]}
        with self.assertRaisesRegex(ValueError, "no other shell syntax"):
            lab.validate(self.target, lab.adapter(self.target), sneaky, "CWE-78")

    def test_experiments_refuse_debugger_text(self):
        base = {"question": "x", "state": "clean", "requests": [test_lab.web("/")], "breakpoints": [{"name": "a", "at": "sym:memcpy"}]}
        with mock.patch.object(lab, "_need_adapter"):
            for at in ("sym:x; shell id", "memcpy", "usr/bin/toyd", "sym:a\nshell id", "*0x1"):
                with self.assertRaisesRegex(ValueError, "Write a place"):
                    lab.observe("toy", self.lead(), {**base, "breakpoints": [{"name": "a", "at": at}]})
            with self.assertRaisesRegex(ValueError, "stops before code"):
                lab.observe("toy", self.lead(), {**base, "requests": [test_lab.web("/?v=$(id)")]})


@unittest.skipUnless(confine.available(), "Needs the macOS sandbox")
class StopTests(test_audit.AuditTests):
    """Stop a waiting campaign, then continue it."""

    def test_a_stopped_campaign_continues(self):
        stub = self.root / "stub2"
        stub.mkdir()
        flag = self.target / "work/quota"
        flag.write_text("used up")
        (stub / "opencode").write_text(f"#!{sys.executable}\nimport json, os, sys\nfrom pathlib import Path\n"
                                       "if sys.argv[1] == '--version': print('stub 1.0'); raise SystemExit\n"
                                       "if Path('targets/sample/work/quota').exists(): print(json.dumps({'error': {'type': 'provider.quota'}})); raise SystemExit(1)\n"
                                       "print(json.dumps({'type': 'text', 'part': {'text': json.dumps({'records': [], 'unknowns': []})}}))\n")
        (stub / "opencode").chmod(0o755)
        env = {**os.environ, "PATH": f"{stub}:{os.environ['PATH']}", "PX_WAIT_SECONDS": "600"}
        env.pop("PX_UNCONFINED", None)
        command = ["bash", str(self.root / "tools/px-run.sh"), "campaign", "sample", "--stage", "audit"]
        state = self.root / ".px-training/campaign-sample.json"
        first = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        limit = time.time() + 60
        while not (state.is_file() and "waiting" in json.loads(state.read_text())["notes"]):
            self.assertLess(time.time(), limit)
            self.assertIsNone(first.poll(), first.stdout.read() if first.poll() is not None else "")
            time.sleep(0.2)
        second = subprocess.run(command, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        self.assertIn("already running", second.stdout + second.stderr)
        first.terminate()
        output, _ = first.communicate(timeout=30)
        self.assertEqual(first.returncode, 1, output)
        self.assertIn("Stopped by the operator", output)
        deadline = json.loads(state.read_text())["deadline"]
        flag.unlink()
        done = subprocess.run(command, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=90)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        after = json.loads(state.read_text())
        self.assertEqual((after["finished"], after["deadline"]), (True, deadline))  # The time limit does not start again.
        self.assertIn("1 of 1 functions reviewed", after["notes"]["audit"]["text"])


class CoverageTests(test_audit.AuditTests):
    """Only the new behaviour runs here, not the inherited tests."""

    def test_repeated_runs_move_on_and_give_up_on_bad_answers(self):
        for number in range(3):
            (self.target / f"src/f{number}.c").write_text(test_audit.FLAWED.replace("copy_field", f"copy_{number}"))
        (self.target / "src/field.c").unlink()
        self.answer(test_audit.answers(**{"px-sink-triage": {"records": [], "unknowns": []}}))
        counts = [self.px("audit", "sample", "run", "--limit", "1")["fresh"] for _ in range(4)]
        self.assertEqual(counts, [1, 1, 1, 0])
        self.answer(test_audit.answers(**{"px-sink-triage": "no JSON"}))
        (self.target / "src/new.c").write_text(test_audit.FLAWED)
        for _ in range(3):
            self.px("audit", "sample", "run", code=1)
        self.assertEqual(self.px("audit", "sample", "run")["given_up"], 1)


for _case in (CoverageTests, StopTests):
    for _name in [n for n in dir(_case) if n.startswith("test_") and n not in vars(_case)]:
        setattr(_case, _name, None)


@unittest.skipUnless(os.environ.get("PROJECTX_TEST_DOCKER") == "1" and confine.available(), "Set PROJECTX_TEST_DOCKER=1 on macOS after building the toolbox")
class WholeCampaignTests(test_lab.Target):
    def test_from_scope_to_a_proof_package(self):
        self.device()
        repo = store.ROOT / "repo"
        for name in ("tools", "templates", "docs", ".opencode"):
            shutil.copytree(test_lab.TOY.parents[2] / name, repo / name, ignore=shutil.ignore_patterns("__pycache__", "node_modules"))
        stub = store.ROOT / "stub"
        stub.mkdir()
        (stub / "opencode").write_text(STUB)
        (stub / "opencode").chmod(0o755)
        env = {**os.environ, "PATH": f"{stub}:{os.environ['PATH']}", "PX_WAIT_SECONDS": "1"}
        env.pop("PX_UNCONFINED", None)

        def px(*args, code=0):
            done = subprocess.run(["bash", str(repo / "tools/px-run.sh"), *args], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=400)
            self.assertEqual(done.returncode, code, done.stdout[-6000:] + done.stderr[-3000:])
            return done.stdout
        # The first call prepares the folder and says what a person must do.
        self.assertIn("SCOPE.md", px("campaign", "sample", "--stage", "all", code=2))
        target = repo / "targets/sample"
        text = (repo / "templates/SCOPE.md").read_text().replace("[ ] open-source", "[x] open-source").replace("files:** [ ] yes", "files:** [x] yes")
        (target / "SCOPE.md").write_text(re.sub(r"(?m)^(- \*\*Target:\*\*).*", r"\1 Toy device, version 1", text))
        self.assertIn("--standing", px("campaign", "sample", code=2))
        px("lab", "sample", "approve", "--standing", "--reason", "Isolated toy", "--by", "alice")
        shutil.copytree(self.target / "work/rootfs", target / "work/rootfs")
        shutil.copytree(self.target / "work/rootfs-fixed", target / "work/rootfs-fixed")
        shutil.copytree(self.target / "work/cred", target / "work/cred")
        for name in ("server.c", "tool.c"):
            shutil.copy2(self.target / "src" / name, target / "src" / name)
        for folder in ("etc/init.d", "lib"):
            (target / "work/rootfs" / folder).mkdir(parents=True)
        (target / "work/rootfs/etc/init.d/rcS").write_text("#!/bin/sh\n/usr/bin/toyd\n")
        ready = target / "work/ready"
        ready.mkdir()
        for name in ("lab.json", "px-lab"):
            shutil.copy2(self.target / "run" / name, ready)
        (ready / "RECON.md").write_text((target / "RECON.md").read_text() + "\nThe toy device runs one web service.\n" + "Fact. " * 50)
        output = px("campaign", "sample", "--surface", "http", "--days", "0.02", "--iterations", "4")
        self.assertIn("quota", output)  # The first review ran out of quota, and the campaign went on by itself.
        page = (target / "CAMPAIGN.md").read_text()
        self.assertIn("Proven end to end (R5)", page, output[-5000:])
        self.assertIn("1 handlers and 1 supporting", page)
        self.assertIn("**Finished:** yes", page)
        lead = re.search(r"\| (L-\d+) \| CWE-787", page)[1]
        history = json.loads((target / f"work/debug/{lead}.json").read_text())
        proofs = [row["proof"]["outcome"] for row in history["history"] if "proof" in row]
        self.assertEqual((proofs[-1], history["result"]), ("confirmed", "proven"))
        self.assertGreater(len(proofs), 1)  # The first plan failed, and the observed address fixed the second one.
        self.assertTrue((target / "proof" / lead / "replay.py").is_file())
        calls = (repo / ".px-training/agent-home/sample/ask/calls").read_text().split()
        px("campaign", "sample")
        again = (repo / ".px-training/agent-home/sample/ask/calls").read_text().split()
        self.assertEqual(len(again), len(calls))  # Nothing is reviewed twice.

    def test_the_template_adapter_works(self):
        self.device()
        for name in ("lab.json", "px-lab"):
            text = (test_lab.TOY.parents[2] / "templates" / name).read_text().replace("px-TARGET", self.name)
            for old, new in (("projectx-lab:TARGET ", "projectx-lab:px-template "), ("(/usr/sbin/httpd -f)", "(/usr/bin/toyd)"), ("process=httpd", "process=toyd"),
                             ("port=80\n", "port=8080\n"), ('"port": 80,', '"port": 8080,'), ("usr/sbin/httpd", "usr/bin/toyd")):
                text = text.replace(old, new)
            (self.target / "run" / name).write_text(text)
        build = self.target / "run/image"
        build.mkdir()
        shutil.copy2(self.target / "work/rootfs/usr/bin/toyd", build / "toyd")
        (build / "Dockerfile").write_text("FROM projectx-toolbox:1\nCOPY toyd /usr/bin/toyd\nUSER 0:0\n")
        subprocess.run(["docker", "build", "-q", "-t", "projectx-lab:px-template", str(build)], check=True, capture_output=True, timeout=120)
        self.addCleanup(lambda: subprocess.run(["docker", "rmi", "projectx-lab:px-template"], capture_output=True))
        with mock.patch.dict(os.environ, PX_UNCONFINED="0"):
            lab.approve_standing("toy", "alice", "Test")
            self.assertEqual(lab.selftest("toy")["problem"], None)


if __name__ == "__main__":
    unittest.main()
