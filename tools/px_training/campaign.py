"""Run the stages of one target for hours or days without a person at the keyboard.

Every stage keeps its own records, so a stopped campaign continues where it was. Quota pauses are waited out.
"""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time

from . import audit, auditor, confine, debugloop, lab, liveness, models, project, proof, scope, sinks, stages, store, surface, toolbox

STAGES = ("recon", "unpack", "map", "emulate", "decompile", "audit", "prove", "report")
QUOTA_WAITS, FAILURE_WAITS = (900, 1800, 3600), (60, 120, 300, 600, 1200)
MIN_FREE = 8 * 1024 ** 3
BLOCKED_LIMIT = 3
EXTEND_LIMIT = 4  # Attempts to add one more program to the lab.
QUOTA_LIMIT = 27  # About 26 hours, so a daily limit has had time to reset.
# Large common libraries cost hours to decompile, and their known flaws are found by version instead.
LIBRARIES = re.compile(r"(?:^|/)(?:ld[-.]|lib(?:c|m|dl|rt|pthread|resolv|crypt|gcc_s|stdc\+\+|crypto|ssl|z|xml2|glib-2\.0|gio-2\.0|sqlite3|curl|systemd|dbus-1)[-.0-9]*\.?so|busybox$)")
NETWORK = {"accept", "accept4", "recv", "recvfrom", "recvmsg", "listen", "getenv", "ap_hook_handler", "FCGX_Accept", "SSL_read"}


class Over(Exception):
    """The time is up."""


class Halt(Exception):
    """Something needs a person."""


def parse_stages(text):
    names = [x.strip() for x in text.split(",") if x.strip()]
    if names == ["all"]:
        return list(STAGES)
    if not names or set(names) - set(STAGES):
        raise ValueError("Choose all, or some of: " + ", ".join(STAGES))
    return [s for s in STAGES if s in names]


def find_root(target):
    """The extracted firmware root: the folder with the most files among those that look like a Linux root."""
    with contextlib.suppress(ValueError, OSError):
        return lab.adapter(target)["shipped_root"]
    best, base = (0, None), target / "work"
    skip = {"logs", "lab", "debug", "reports"}
    for folder, names, _ in os.walk(base):
        here = Path(folder)
        depth = len(here.relative_to(base).parts)
        names[:] = sorted(n for n in names if not (here / n).is_symlink() and not (depth == 0 and n in skip)) if depth < 14 else []
        if "etc" in names and {"bin", "sbin", "usr"} & set(names) and any((here / x).exists() for x in ("lib", "lib64", "usr/lib")):
            count = sum(len(files) for _, _, files in os.walk(here))
            if count > best[0]:
                best = count, here
            names[:] = []
    return str(best[1].relative_to(target)) if best[1] else None


def binaries(target, root, limit):
    """Programs worth decompiling: started by default first, then those that read the network and call risky functions."""
    graph, rows = liveness.Graph(target / root), []
    for name, entry in graph.elves.items():
        risky, size = entry["imports"] & set(sinks.NAMES), graph.root.files[name].stat().st_size
        outcome, _ = graph.file(name)
        if risky and not LIBRARIES.search(name) and size < 40 * 1024 * 1024:
            rows.append((liveness.RANK[outcome], -bool(entry["imports"] & NETWORK), -len(risky), name, entry["sha256"]))
    return [(name, sha) for *_, name, sha in sorted(rows)[:limit]], len(rows)


class Campaign:
    def __init__(self, name, product, chosen, days, model, skeptic, iterations, limit, batch, wanted=None):
        self.name, self.chosen, self.model, self.skeptic = name, chosen, model, skeptic
        self.iterations, self.limit, self.batch = iterations, limit, batch
        self.target = scope.workspace(store.ROOT, name)
        self.product, self.file = product, store.WORK / f"campaign-{name}.json"
        self.state = json.loads(self.file.read_text(encoding="utf-8")) if self.file.is_file() else {}
        if not self.state or self.state["finished"] or days is not None or time.time() >= self.state["deadline"]:
            self.state = {"started": store.now(), "deadline": time.time() + (days or 1) * 86400, "finished": False, "notes": {},
                          "turn": self.state.get("turn", 0), "adapter_ok": self.state.get("adapter_ok"), "waits": 0,
                          "covers": self.state.get("covers", []), "no_component": {}, "surface": self.state.get("surface")}
        for key, empty in (("covers", []), ("no_component", {}), ("surface", None)):  # Older campaigns lack these.
            self.state.setdefault(key, empty)
        if wanted is not None:
            surface.words(wanted)
            self.state["surface"] = wanted.strip()
        self.state["stages"] = chosen

    # State ---------------------------------------------------------------------------------------------------------

    def save(self, **change):
        self.state.update(change)
        store.publish(self.file, json.dumps(self.state, indent=1) + "\n")
        summary(self.name, self.state)

    def note(self, stage, text):
        self.state["notes"][stage] = {"at": store.now(), "text": text}
        print(f"== {stage}: {text}", flush=True)
        self.save()

    def over(self):
        return time.time() >= self.state["deadline"]

    def wait(self, seconds, why):
        until = min(time.time() + seconds, self.state["deadline"])
        self.note("waiting", f"{why}. Next try at {time.strftime('%Y-%m-%d %H:%M', time.localtime(until))}")
        self.state["waits"] += 1
        while time.time() < until:
            time.sleep(min(5, max(0.05, until - time.time())))
        self.state["notes"].pop("waiting", None)
        if self.over():
            raise Over

    def patient(self, call):
        """Repeat a call that ran out of quota for as long as it takes, and one that failed a few times."""
        quota = failures = 0
        short = os.environ.get("PX_WAIT_SECONDS")  # Tests shorten the pauses.
        while True:
            if self.over():
                raise Over
            outcome = call()
            if outcome == "deadline":
                raise Over
            if outcome == "quota":
                if quota >= QUOTA_LIMIT:
                    raise Halt("The provider refused every request for about a day. This is probably not a daily limit: its free tier may not accept "
                               "ProjectX's own agents. Choose another provider, see WHAT_LEFT_FOR_FULL_PIPLINE2.md")
                self.wait(float(short or QUOTA_WAITS[min(quota, len(QUOTA_WAITS) - 1)]), "The provider says that the free quota is used up")
                quota += 1
            elif outcome in ("failed", "interrupted") and failures < len(FAILURE_WAITS):
                self.wait(float(short or FAILURE_WAITS[failures]), f"The agent run ended as {outcome.replace('_', ' ')}")
                failures += 1
            elif outcome in ("paid", "scope_changed"):
                raise Halt({"paid": "An agent reported a cost, and only free models are allowed", "scope_changed": "SCOPE.md changed during a run"}[outcome])
            else:
                return outcome

    def turn(self):
        self.save(turn=self.state["turn"] + 1)
        return self.state["turn"]

    def room(self):
        if shutil.disk_usage(self.target).free < MIN_FREE:
            raise Halt("Less than 8 GB of disk space is free. Make room, then run the command again")

    # Stages --------------------------------------------------------------------------------------------------------

    def recon(self):
        if stages._has_research(self.name):
            return self.note("recon", "Already done")
        for _ in range(3):
            self.patient(lambda: stages.recon(self.session, self.turn(), f" The research is about this surface: {self.state['surface']}. "
                                               "Find out which services, protocols, open-source parts and ports the device uses for it." if self.state["surface"] else ""))
            if stages._has_research(self.name):
                return self.note("recon", "RECON.md is written")
        self.note("recon", "No usable RECON.md after three tries")

    def unpack(self):
        if found := find_root(self.target):
            return self.note("unpack", f"Using {found}")
        images = sorted((p for p in (self.target / "orig").rglob("*") if p.is_file() and not p.is_symlink() and p.stat().st_size > 65536),
                        key=lambda p: -p.stat().st_size)[:3]
        for image in images:
            self.room()
            name = "unpack-" + stages._sha(image)[:12]
            if not (self.target / "work/toolbox" / name).exists():
                print(f"== unpacking {image.name}", flush=True)
                toolbox.run(self.name, str(image.relative_to(self.target)), name, ["unblob", "-e", "/out", "{in}"])
        found = find_root(self.target)
        self.note("unpack", f"Found {found}" if found else "No Linux root was found. The image may be encrypted, or the target is source code"
                  if images else "orig/ holds no image. Only src/ will be reviewed")

    def surface_map(self):
        """The checked list. An agent can edit SURFACE.json later, so the copy in our own state counts."""
        data = self.state.get("surface_map")
        return data if data and data["surface"] == (self.state["surface"] or "network") else None

    def map(self):
        """List every part of the firmware that takes part in the wanted surface."""
        root, wanted = find_root(self.target), self.state["surface"]
        if not root:
            return self.note("map", "No extracted root, so the components are unknown")
        candidates, base, problem = surface.scan(self.target / root, wanted), self.target / root, None
        store.publish(self.target / "work/surface-candidates.json", json.dumps(candidates, indent=1) + "\n")
        for number in range(4):
            try:
                data = surface.read(self.target, base, wanted, candidates)
                break
            except (ValueError, OSError, KeyError, TypeError) as error:
                problem = str(error)
            if number < 3:
                self.patient(lambda: stages.map_once(self.session, self.turn(), f" The surface is: {wanted or 'network'}. The extracted firmware root is "
                             f"targets/{self.name}/{root}. A script listed {len(candidates)} candidates in work/surface-candidates.json. The last check said: {problem[:900]}."))
        else:
            data = surface.fallback(base, wanted, candidates)
            if data is None:
                raise Halt(f"Nothing in the firmware matches the surface {wanted or 'network'}. Try another word with --surface")
            surface.save(self.target, data)
            self.save(surface_map=data)
            return self.note("map", f"No agent wrote a valid map, so the script's {len(data['components'])} candidates are used. Check SURFACE.json yourself")
        self.save(surface_map=data)
        roles = [r["role"] for r in data["components"]]
        self.note("map", f"{data['surface']}: {roles.count('handler')} handlers and {roles.count('support')} supporting parts, {len(data['left_out'])} left out with a reason")

    def adapter_problem(self):
        """None if the lab works from a clean start, or else the first thing that is wrong."""
        try:
            digest = lab.adapter(self.target)["digest"]
            if self.state["adapter_ok"] == digest:
                return surface.gap(self.surface_map(), lab.adapter(self.target), self.state["covers"])
            print("== checking the lab adapter", flush=True)
            found = lab.selftest(self.name)
        except (ValueError, OSError, KeyError, TypeError, AttributeError) as error:
            return str(error)
        if found["ok"]:
            self.save(adapter_ok=digest, covers=found["covers"])
            return surface.gap(self.surface_map(), lab.adapter(self.target), found["covers"])
        return found["problem"]

    def component(self):
        """What the lab has to run. The rest of the firmware stays off."""
        if data := self.surface_map():
            return (f"The surface is {data['surface']}. SURFACE.json lists every component of it. The lab must run all of them together, so that a real "
                    f"{data['surface']} request passes through the same programs as on the device. ")
        root = find_root(self.target)
        names = [name for name, _ in binaries(self.target, root, 6)[0]] if root else []
        return ("The most exposed programs are, in this order: " + ", ".join(names) + ". Start with the first one that offers a network service. ") if names else ""

    def emulate(self):
        blocked, wanted = 0, self.component()
        for number in range(1, self.iterations + 1):
            problem = self.adapter_problem()
            if problem is None:
                return self.note("emulate", "The target runs, and the debugger works")
            status = stages._status(self.target)
            blocked = blocked + 1 if status == "BLOCKED_NEEDS_HUMAN" else 0
            if blocked > BLOCKED_LIMIT:
                return self.note("emulate", "Blocked, see EMULATION.md. The code review goes on without proofs")
            self.note("emulate", f"Iteration {number} of {self.iterations}. Open problem: {problem[:300]}")
            self.patient(lambda: stages.emulate_once(self.session, self.turn(), self.iterations, (
                " Your goal in this campaign is a lab adapter that passes the supervisor's check: run/lab.json and run/px-lab as described in "
                f"docs/LAB-ADAPTER.md. {wanted}Do not boot the rest of the firmware. Run these components from the shipped files, add the processes "
                f"that they need, and replace missing hardware and unrelated services with mocks. The last check said: {problem[:600]}.")))
        problem = self.adapter_problem()
        self.note("emulate", "The target runs, and the debugger works" if problem is None else f"Not finished after {self.iterations} iterations: {problem[:300]}")

    def decompile(self):
        root = find_root(self.target)
        if not root:
            return self.note("decompile", "No extracted root, so there is nothing to decompile")
        chosen, total = binaries(self.target, root, self.limit)
        if data := self.surface_map():  # Handlers come first in the list, and everything outside the surface stays out.
            graph, names = liveness.Graph(self.target / root), [r["file"] for r in sorted(data["components"], key=lambda r: r["role"])]
            chosen = [(n, graph.elves[n]["sha256"]) for n in names if n in graph.elves and not LIBRARIES.search(n)]
            chosen, total = chosen[:self.limit], len(chosen)
        done = failed = 0
        for name, sha in chosen:
            if self.over():
                raise Over
            folder = f"ghidra-{sha[:16]}"
            if sha not in lab.exports(self.target):
                output = self.target / "work/toolbox" / folder
                if (output / "toolbox-run.json").is_file():  # It ran to its end before and gave no usable index.
                    failed += 1
                    continue
                self.room()
                if output.exists():  # An interrupted run. Keep it, and use the next free name.
                    folder += f"-{self.turn()}"
                print(f"== decompiling {name}", flush=True)
                try:
                    toolbox.ghidra(self.name, f"{root}/{name}", folder)
                except (ValueError, OSError, subprocess.SubprocessError) as error:
                    print(f"   {error}", flush=True)
                if sha not in lab.exports(self.target):
                    failed += 1
                    continue
            done += 1
            self.note("decompile", f"{done} of {len(chosen)} programs")
        self.note("decompile", f"{done} programs exported, {failed} failed, {max(0, total - len(chosen))} left out by the limit")

    def roots(self):
        root = find_root(self.target)
        exports = sorted(str(p.parent.relative_to(self.target)) for p in (self.target / "work/toolbox").glob("*/export/ghidra-index.json"))
        source = ["src"] if (self.target / "src").is_dir() else []
        if root and (data := self.surface_map()):  # Only the programs and scripts of the surface.
            graph, names = liveness.Graph(self.target / root), {r["file"] for r in data["components"]}
            wanted = {graph.elves[n]["sha256"] for n in names if n in graph.elves}
            exports = [e for e in exports if json.loads((self.target / e / "ghidra-index.json").read_text(encoding="utf-8"))["meta"]["input_sha256"] in wanted]
            scripts = [f"{root}/{n}" for n in sorted(names) if n not in graph.elves]
            return [*exports, *source, *scripts], root
        return [*exports, *source, *([root] if root else [])], root

    def audit(self):
        """Review everything in small batches, and prove new leads after each batch, so that results come early."""
        folders, root = self.roots()
        if not folders:
            return self.note("audit", "There is no code to review yet")
        while True:
            tally = {}

            def batch():
                tally.update(auditor.run(self.session, folders, self.batch, self.skeptic, root, self.over))
                return tally["stopped"]
            self.patient(batch)
            self.note("audit", f"{tally['reviewed']} of {tally['units']} functions reviewed, {tally['parked']} parked as not shipped, {tally['given_up']} given up")
            if "prove" in self.chosen:
                self.prove()
            if not tally["fresh"]:
                return

    def program(self, item):
        """The shipped program that holds the flaw, as a path in the firmware root."""
        for row in reversed(item["attached"]):
            if row["kind"] == "reach" and row["body"].get("file"):
                return row["body"]["file"]
        root = self.target / lab.adapter(self.target)["shipped_root"]
        path = self.target / item["body"]["evidence"][0]["path"]
        if path.is_relative_to(root):
            return str(path.relative_to(root))
        for folder in path.parents:  # A Ghidra export names the program that it describes.
            if (folder / "ghidra-index.json").is_file():
                sha = json.loads((folder / "ghidra-index.json").read_text(encoding="utf-8"))["meta"]["input_sha256"]
                return next((n for n, e in liveness.Graph(root).elves.items() if e["sha256"] == sha), None)
        return None

    def extend(self, name):
        """Add one more program to the lab, because a lead is about it."""
        for number in range(1, EXTEND_LIMIT + 1):
            problem = self.adapter_problem()
            if problem is None and name in self.state["covers"]:
                self.note("emulate", f"Added {name}")
                return True
            self.note("emulate", f"Adding {name} for a lead, attempt {number} of {EXTEND_LIMIT}")
            self.patient(lambda: stages.emulate_once(self.session, self.turn(), EXTEND_LIMIT, (
                f" The lab already works. Leads now concern the shipped program {name}, which the lab does not run. Add it and only what it needs, "
                "with mocks for the rest. List it under components in run/lab.json, as on-demand if it starts per request. Keep everything that "
                f"works. The last check said: {(problem or 'the program is not listed or not loaded')[:600]}.")))
        if self.adapter_problem() is None and name in self.state["covers"]:
            return True
        self.state["no_component"][name] = "The lab could not run it"
        self.save()
        return False

    def waiting_leads(self):
        with store.database(store.WORK) as db:
            items = audit.leads(db, self.name)
        rows = [x for x in items if x["state"] in debugloop.TESTABLE and x["merged_into"] is None and x["level"] != "R5"
                and debugloop.finished(self.target, x["ident"]) is None]
        return sorted(rows, key=lambda x: (debugloop.TESTABLE.index(x["state"]), liveness.RANK.get(x["reach"], 0)))

    def second_look(self):
        """Another model tries once more what stayed open. A missed flaw costs more than a repeated test."""
        with store.database(store.WORK) as db:
            items = [x for x in audit.leads(db, self.name) if x["state"] in debugloop.TESTABLE and x["merged_into"] is None and x["level"] != "R5"]
        for item in items:
            if debugloop.finished(self.target, item["ident"]) in debugloop.OPEN and debugloop.details(self.target, item["ident"])["tries"] == 1:
                print(f"== second look at {item['ident']}: {item['title'][:100]}", flush=True)
                try:
                    outcome = self.patient(lambda: debugloop.settle(self.session, item["ident"], self.skeptic, stop=self.over, again=True))
                    self.note("prove", f"{item['ident']} ended as {outcome.replace('_', ' ')} after a second look")
                except ValueError as error:
                    print(f"   skipped: {error}", flush=True)

    def prove(self, last=False):
        if self.adapter_problem() is not None:
            return self.note("prove", "Leads wait, because the lab does not run yet")
        broken = 0
        for item in self.waiting_leads():
            name = self.program(item)
            if name and name not in self.state["covers"] and (name in self.state["no_component"] or not self.extend(name)):
                print(f"== {item['ident']} waits: the lab does not run {name}", flush=True)
                continue
            print(f"== testing {item['ident']}: {item['title'][:100]}", flush=True)
            try:
                outcome = self.patient(lambda: debugloop.settle(self.session, item["ident"], self.model, stop=self.over))
            except ValueError as error:
                print(f"   skipped: {error}", flush=True)
                continue
            broken = broken + 1 if outcome == "lab_error" else 0
            self.note("prove", f"{item['ident']} ended as {outcome.replace('_', ' ')}")
            if broken == 2:  # Two leads in a row failed on the lab itself, so check it again.
                self.save(adapter_ok=None)
                if problem := self.adapter_problem():
                    return self.note("prove", f"The lab stopped working: {problem[:300]}")
                broken = 0
        if last:
            self.second_look()

    def report(self):
        with store.database(store.WORK) as db:
            proven = [x["ident"] for x in audit.leads(db, self.name) if x["level"] in ("R4", "R5") and x["merged_into"] is None]
        for ident in proven:
            try:
                proof.build(self.name, ident)
            except (ValueError, OSError) as error:
                print(f"   {ident}: {error}", flush=True)
        self.note("report", f"{len(proven)} packages built. See CAMPAIGN.md")

    def run(self):
        self.session = stages.Session(self.name, self.product, self.model)
        self.save()
        image = toolbox.image_id() if set(self.chosen) & {"unpack", "decompile", "emulate", "prove"} else None
        reason, code = "Every stage ran to its end", 0
        try:
            for stage in self.chosen:
                if stage == "prove" and "audit" in self.chosen:
                    self.prove(last=True)  # The audit already proved most leads. This picks up what waited for the lab.
                    continue
                if image and toolbox.image_id() != image:
                    raise Halt("The analysis image changed during the campaign")
                print(f"== stage {stage}", flush=True)
                self.prove(last=True) if stage == "prove" else getattr(self, stage)()
        except Over:
            reason, code = "The time is up. Run the command again with --days to go on", 1
        except Halt as problem:
            reason, code = str(problem), 1
        except KeyboardInterrupt:
            self.note("stopped", "Stopped by the operator. Run the same command to continue")
            return {"project": self.name, "result": "stopped"}, 1
        if code and "report" in self.chosen:
            self.report()
        self.note("stopped", reason)
        self.save(finished=code == 0)
        return {"project": self.name, "result": reason, "summary": f"targets/{self.name}/CAMPAIGN.md"}, code


# Before the start --------------------------------------------------------------------------------------------------

def preflight(name, chosen):
    """List everything that only a person can settle, all at once, so that nothing stops the run later."""
    target, missing = scope.workspace(store.ROOT, name), []
    try:
        scope.require(store.ROOT, name)
        scope.active(target)
    except ValueError as error:
        return [f"Complete targets/{name}/SCOPE.md yourself: {error}"]
    if set(chosen) & {"audit", "prove"} and not audit.hosted_allowed(target):
        missing.append("Hosted models need your permission to read target files. Mark it in SCOPE.md, on the line 'Hosted models may read target files'")
    if not confine.available() or confine.waived():
        missing.append("Unattended agents need the macOS sandbox, and PX_UNCONFINED must not be set")
    if not shutil.which("opencode"):
        missing.append("Install the OpenCode CLI")
    if set(chosen) & {"unpack", "emulate", "decompile", "prove"}:
        try:
            toolbox.image_id()
        except (ValueError, subprocess.SubprocessError) as error:
            missing.append(str(error))
    if set(chosen) & {"emulate", "prove"}:
        with store.database(store.WORK) as db:
            if not lab.standing(db, name):
                missing.append(f'Approve lab checks once for this target: tools/px-run.sh lab {name} approve --standing --reason "<why>" --by <alias>')
    if shutil.disk_usage(target).free < MIN_FREE:
        missing.append("Free at least 8 GB of disk space")
    return missing


def summary(name, state):
    """Write the page that a person reads in the morning."""
    target = scope.workspace(store.ROOT, name)
    with store.database(store.WORK) as db:
        items = [x for x in audit.leads(db, name) if x["merged_into"] is None]
    tried = {x["ident"]: debugloop.finished(target, x["ident"]) for x in items}

    def group(item):
        if item["state"] in ("rejected", "dropped", "hardening"):
            return 5
        if item["level"] in ("R4", "R5"):
            return 0 if item["level"] == "R5" else 1
        return {"reached": 2, "not_reached": 4, "unsettled": 3}.get(tried[item["ident"]], 3)

    titles = ("Proven end to end (R5). Read these first", "Fault seen, full effect not shown (R4)", "The flawed code ran, no effect yet",
              "Not settled: not tested, or the line was never watched", "Not reached. This does not show that the code is safe", "Set aside")
    lines = [f"# Campaign: {name}", "", f"- **Started:** {state['started']}", "- **Ends:** " + time.strftime("%Y-%m-%d %H:%M", time.localtime(state["deadline"])),
             f"- **Stages:** {', '.join(state['stages'])}", f"- **Surface:** {_cell(state.get('surface') or 'every network service that starts by default')}", f"- **Finished:** {'yes' if state['finished'] else 'no'}", "", "| Stage | Status | Since (UTC) |", "|---|---|---|"]
    lines += [f"| {stage} | {_cell(row['text'])} | {row['at'][:16]} |" for stage, row in state["notes"].items()]
    for number, title in enumerate(titles):
        rows = [x for x in items if group(x) == number]
        if rows:
            lines += ["", f"## {title} ({len(rows)})", "", "| Lead | Weakness | Title | Review | Flawed line | What happened |", "|---|---|---|---|---|---|"]
            for x in rows[:200]:
                saved = debugloop.details(target, x["ident"])
                line, split = saved.get("line") or {}, saved.get("stopped_at") or {}
                why = saved.get("why", "Not tested yet" if number != 5 else "-") + (f" Paths part at {split['requests']}." if split else "")
                lines.append(f"| {x['ident']} | {x['cwe']} | {_cell(x['title'])} | {x['state'].replace('_', ' ')} | {_cell(line.get('at', '-'))} | {_cell(why)} |")
    if state.get("no_component"):
        lines += ["", "## Programs that the lab could not run", "", "Leads about them are not tested.", ""] + [f"- `{_cell(n)}`" for n in state["no_component"]]
    lines += ["", "## Your turn", "", f"- Read a lead with `tools/px-run.sh audit {name} show <lead>`. Proof packages are in `proof/<lead>/`.",
              f"- Accept or reject it with `tools/px-run.sh audit {name} decide <lead> accept --reason \"...\" --by <alias>`.",
              "- Check that the flaw is not already known before you contact the vendor. The campaign does not check this.", ""]
    store.publish(target / "CAMPAIGN.md", "\n".join(lines))


def _cell(text):
    return re.sub(r"[|\r\n`<>\[\]]", " ", str(text))[:300]


def status(name):
    file = store.WORK / f"campaign-{name}.json"
    if not file.is_file():
        raise ValueError("This target has no campaign yet")
    state = json.loads(file.read_text(encoding="utf-8"))
    return {"running": _locked(name), "ends": time.strftime("%Y-%m-%d %H:%M", time.localtime(state["deadline"])), "finished": state["finished"],
            "notes": {k: v["text"] for k, v in state["notes"].items()}, "summary": f"targets/{name}/CAMPAIGN.md"}


def _locked(name):
    path = store.WORK / f"campaign-{name}.lock"
    if not path.exists():
        return False
    with path.open("a") as file:
        try:
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
    return False


def run(name, product, chosen, days, model, skeptic, iterations, limit, batch, wanted=None):
    models.model_id(model), models.model_id(skeptic)
    if audit.family(model) == audit.family(skeptic):
        raise ValueError("Choose a skeptic model from a different family")
    if days is not None and not 0 < days <= 60 or not 1 <= iterations <= 999 or not 1 <= limit <= 1000 or not 1 <= batch <= 1000:
        raise ValueError("Use up to 60 days, 999 iterations, 1000 programs and batches of 1000")
    if not scope.workspace(store.ROOT, name).is_dir():
        project.initialize(name)
    if missing := preflight(name, chosen):
        return {"project": name, "started": False, "do_this_first": missing}, 2
    store.WORK.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (store.WORK / f"campaign-{name}.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("A campaign for this target is already running") from None

        def interrupt(*_):
            raise KeyboardInterrupt
        previous = signal.signal(signal.SIGTERM, interrupt)
        awake = subprocess.Popen(["/usr/bin/caffeinate", "-i", "-s", "-w", str(os.getpid())]) if sys.platform == "darwin" else None
        try:
            return Campaign(name, product, chosen, days, model, skeptic, iterations, limit, batch, wanted).run()
        finally:
            signal.signal(signal.SIGTERM, previous)
            if awake:
                awake.terminate()
                awake.wait()
