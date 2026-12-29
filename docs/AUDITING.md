# Audit code and prove leads

The audit starts after the target runs in the lab. It turns risky code into leads, checks each one, proves it on our lab copy and packs the proof for the vendor. A person makes every decision that leaves the machine.

```
units ─▶ is it live? ─▶ triage ─▶ check ─▶ lab baseline ─▶ skeptic ─▶ plan ─▶ PERSON approves ─▶ prove
         scripts         agent     agent    scripts          agent                                 scripts
                                                    PERSON accepts and scores ─▶ proof package ─▶ PERSON sends
```

A proof shows the real effect end to end (R5) and stops there. Nothing leaves the lab.

## What counts as success

A lead is proven (R5) only if its real effect is shown end to end, and the debugger saw the attack at the flawed line.

| Flaw | Success | Check |
|---|---|---|
| Command injection | Our command runs on the lab device. It writes a number that only a shell could have calculated | `command-run` |
| Memory corruption | The program jumps to an address taken from our request, at the same place each time | `pc-control` |
| Leaked credential or session | Start with nothing, take the secret from a reply, log in with it and open a protected page. A wrong value is refused | `login` |
| Missing or broken login check | A user without the right gets the protected result. The same user is refused elsewhere | `access` |
| Path traversal | The reply holds a planted file that must stay out of reach | `canary-read` |
| Other, such as a denial of service | The effect that the claim names | any of these, or `crash` |

A crash or a shell error alone is R4: the fault is real, but the lead stays "partial".

**The flawed line.** Each plan names one instruction as `sink`. Before the repeats, one run stops there under gdb, first with a normal request and then with the attack. The report returns the address, the registers with our input, the callers and any signal. The repeats of every check except `pc-control` then run without a debugger.

**A lead that is not proven always has a reason:** partial, the code ran without effect, not reached (with the instruction where the path parts), or not settled because the line was never watched. A second model tries each of them again. None of them means that the code is safe.

**Limits.** The only command that can run is written by the supervisor: one sum, saved to a new file in `/tmp`. `pc-control` shows control over the next address. It does not bypass protections or run code of its own. Format string flaws stop at R4 unless they give control without `%n`.

## 1. Choose the code

```sh
tools/px-run.sh toolbox-build                                  # once, about 3 GB
tools/px-run.sh ghidra <t> work/rootfs/usr/sbin/httpd httpd    # decompile one binary
tools/px-run.sh audit <t> units --root work/toolbox --shipped work/rootfs
```

`--shipped` names the extracted firmware root. It uses the firmware's own start files to order the work before any model runs.

| Outcome | Meaning | Effect |
|---|---|---|
| `live` | Started by default, with a path from an entry point | First |
| `unresolved` | The graph has a gap, such as a call through a stored address | First. Never treated as dead |
| `opt_in` | Runs only after a setting changes | Later. Priority is P2 at most |
| `no_known_path`, `not_started` | No caller or start file was found | Last, and sampled |
| `not_shipped` | The file is not in this image | Parked, except one in ten |

## 2. Find and check leads

```sh
tools/px-run.sh audit <t> run --root work/toolbox --shipped work/rootfs --limit 20
tools/px-run.sh audit <t> leads
```

Agents have no tools. They receive numbered code and return JSON, and every quoted line is compared with the file. The skeptic must come from another model family. It can dispute a lead but cannot delete it. Run the command again to continue after a quota stop.

`SCOPE.md` must say yes on "Hosted models may read target files". Without it no code leaves this computer.

## 3. Prove or refute

The target needs a [lab adapter](LAB-ADAPTER.md).

```sh
tools/px-run.sh lab <t> selftest                    # boot it and try every verb
tools/px-run.sh lab <t> approve --reason "Read both files" --by <alias>
tools/px-run.sh lab <t> baseline                    # which leads do normal requests reach?
tools/px-run.sh audit <t> task px-verify-dyn --lead L-1    # or write a plan yourself:
tools/px-run.sh lab <t> plan L-1 work/plan.json
tools/px-run.sh lab <t> show L-1                    # exactly what you would approve
tools/px-run.sh lab <t> approve L-1 --reason "Only the supervisor's command" --by <alias>
tools/px-run.sh lab <t> prove L-1
tools/px-run.sh lab <t> prove L-1 --patched         # the same plan on a fixed build
```

| Check | What it looks for | Level |
|---|---|---|
| `reached` | The function runs | R2 |
| `marker-at-sink` | Our marker arrives at the risky call | R3 |
| `oversize` | The copied length is larger than the destination | R3 |
| `crash` | The service dies without a debugger, after one run tied the crash to the sink | R4 |
| `shell-syntax` | One unmatched quote makes the shell report a syntax error | R4 |
| `canary-read` | The reply contains a secret that we placed outside the allowed folder | R4 |
| `format-literal` | `%%` comes back as `%` | R4 |
| `access` | The wrong identity gets protected data | R4 |
| `command-run` | The result of our calculation appears in a file, a log or a reply | R4 |
| `pc-control` | The program continues at an address from our request | R4 |
| `login` | A secret from a reply opens a protected page | R4 |

`crash`, `access`, `canary-read` and the last three become **R5** if they fit the kind of flaw and the debugger saw the attack at the line named as `sink`.

**Every run** starts from a clean state, repeats at least three times and includes normal requests and a control. The result is `inconclusive` if the control reacts, the service is unhealthy, the lab restarts or only some repeats succeed. `not_reproduced` requires a positive control, and it does not show that the code is safe.

**Not covered yet:** race rates, sanitizer rebuilds, update verification, and services inside a full-system VM.

Example plan:

```json
{"question": "Does the host value reach the shell unquoted?", "oracle": "command-run", "state": "clean",
 "requests": [{"endpoint": "web", "identity": "anonymous", "path": "/ping?v=%27;{command};%27"}],
 "control":  [{"endpoint": "web", "identity": "anonymous", "path": "/ping?v=bob"}],
 "probes": [{"name": "line", "module": "usr/bin/app", "address": "0x1f6c", "capture": []}], "sink": "line",
 "repeats": 3, "stop_condition": "The command runs once per repeat"}
```

## 4. Decide and package

```sh
tools/px-run.sh audit <t> decide L-1 accept --reason "Proven in three runs" --by <alias>
tools/px-run.sh audit <t> decide L-1 score "CVSS:4.0/AV:N/..." --reason "Remote, before login" --by <alias>
tools/px-run.sh proof <t> build L-1
tools/px-run.sh proof <t> check L-1
tools/px-run.sh audit <t> export --author "<name>" --elf work/rootfs
```

- **A lead needs a lab proof before it can be accepted.** If the lab cannot show it, record `waive_lab` with the reason. It is then marked static only and can never become `verified`.
- `proof/L-1/` holds the report, the exact requests, a replay script, the logs and a file list with hashes. `check` lists what is missing. You must fill in the parts marked `<…>`.
- `export` writes `audit/AUDIT-REPORT.md`, SARIF and, if you recorded statements with `audit vex`, OpenVEX.

ProjectX ends here. Contact with the vendor is up to you. An optional [case log](DISCLOSURE.md) is available.

## Measure the agents

```sh
cp -R tests/samples/calibration targets/<t>/src/calibration
tools/px-run.sh calibrate <t> src/calibration/cases.json --trials 3
```

The four bundled pairs are a smoke test. A role may be used as a filter only after 30 flawed and 30 fixed cases with three trials each.

## Unattended proofs

`campaign` does the steps above by itself after one standing approval per target. For each lead, the `px-debug` agent works on the running emulator:

1. It chooses breakpoints and requests. A place can be a function name, a library call (`sym:memcpy`) or `file+0xaddress`.
2. The supervisor runs them and returns what happened: arguments, callers, the executed instructions, signals and the reply. It can compare a normal request with a changed one.
3. The agent corrects its idea and looks again, or sends a proof plan with the addresses that it saw.
4. If the proof fails, the agent sees why and tries again, up to 16 rounds. A second model then gets one more try.

The agent never types debugger commands. It fills in a form, and the supervisor writes the gdb script. A lead counts as proven only if the proof itself passes with its control, three times from a clean start.

```bash
tools/px-run.sh lab <t> settle L-1                    # this loop for one lead
tools/px-run.sh lab <t> observe L-1 work/look.json    # one experiment, without an agent
```

The history of each lead is in `work/debug/<lead>.json`. "Not proven" does not mean safe.
