# Lead verification plan

> **Changed on 2026-12-29.** Success is now R5: the effect shown end to end. Where this document says that proof stops at R4, [What counts as success](AUDITING.md#what-counts-as-success) applies.

**Status, 2026-12-29:** slices 1–6 are built and tested on a toy device. See the [audit guide](AUDITING.md) for what works now. Slice 7, the first real target, is open. Not built: race rates, sanitizer replays, update-integrity checks, services inside a VM and `proof replay`. The text below is the original plan. Code references name functions, because the working tree is still changing. Extends [the audit design](AUDIT-ORCHESTRATION-DESIGN.md) §4.

## 1. Placement

**Split verification in two.** Liveness checks need no model, so they run early on everything. Proof needs an input and a person's approval, so it runs late on few leads.

```
sink scan ─▶ F0 shipped? ─▶ F1 started, on by default? ─▶ F2 static path? ─▶ TRIAGE (model) ─▶ dedupe
                 scripts only; they reorder or park work                                          │
   ┌──────────────────────────────────────────────────────────────────────────────────────────────┘
   ▼
CHECKER (model) ─▶ F3 loaded? F4 reached by normal requests? ─▶ SKEPTIC (model) ─▶ plan ─▶ person approves
                       one lab boot serves many leads                                          │
   ┌───────────────────────────────────────────────────────────────────────────────────────────┘
   ▼
F5 PROOF (R3/R4, control, repeats) ─▶ person accepts ─▶ score ─▶ package ─▶ person sends
```

| Step | Cost per lead | Expected effect (**hypothesis** until §8 measures it) |
|---|---|---|
| F0–F2 | Seconds, no model | Largest cut. OpenAnt reduced 64,132 functions to 2,281 reachable units before deep analysis ([paper](https://arxiv.org/html/2606.19149)) |
| Dedupe, checker | One model call | Removes repeats, missed guards and broken paths |
| F3–F4 | Shared boot, no model | Exposes wrong "remote" and "default" claims |
| Skeptic | One model call | Finds counter-arguments. **It orders the lab queue and does not gate it**: 26 of 100 alerts dismissed in FirmHive were real ([paper](https://arxiv.org/html/2511.18438v1)) |
| F5 | Minutes of lab time, plus a person | Settles the claim. In OpenAnt, 144 of 190 leads that survived its skeptic reproduced |

**Changes to what is built**

- `auditor.run` sends every scanned unit straight to triage (loop over `found["units"]`). Rank units with F0–F2 first.
- Acceptance is possible today with no lab evidence (`audit.decide`). Move it after F5, with a signed exception for leads the lab cannot reach.
- Any confirmed record makes an accepted lead `verified`, even an R1 process map (`audit._state`). Require R4.
- Priority uses the finder model's own `exposure` and `default_config` (`audit._priority`). Use measured values.
- Score after acceptance, from observed impact only.
- Never let `not_exercised` or `not_reproduced` support a VEX `not_affected` statement (`audit.state_vex`).

## 2. Liveness funnel

| Step | Question | Evidence | Limits |
|---|---|---|---|
| F0 | Is the code in the image? | File hash in the extracted root. For source leads, a matching symbol, string or build option in the shipped binary | Inlining removes symbols, so a missing symbol alone is `unresolved` |
| F1 | Does the default boot start it? | Unit closure from `default.target` (generalise `run/lab/unit-closure.py`), init scripts, sockets, timers, D-Bus activation, web-server config, `DT_NEEDED` | On-demand programs (CGI, socket, udev) count as live |
| F2 | Is there a static path from a listed entry point? | Reverse walk over the Ghidra index and script calls | See edge rules below |
| F3 | Is it loaded in the lab? | `/proc/*/maps` with a matching file hash (R1) | Short-lived programs need an exec trace |
| F4 | Do normal requests reach it? | Breakpoint hits at entry and root function during a fixed baseline request set (R2) | Limited by our requests and emulation gaps |
| F5 | Does this lead's input reach the sink and break the rule? | §3 (R3/R4) | |

**Edge rules for F2.** The walk joins direct calls, imports to exports across `DT_NEEDED`, and script calls to programs. These become *unresolved edges*, never missing ones:

- Calls through registers, which `tools/static/ghidra_export.py` already warns can be missing.
- Functions whose address is stored in data, such as handler tables and callbacks. Treat them as possible entry points.
- `dlopen`/`dlsym`. Resolve constant names from strings and config (`LoadModule`). Otherwise mark unresolved.
- Command lines and D-Bus names built at run time.

**Outcomes.** Each record holds one outcome, evidence and a "retry when" condition.

| Outcome | Meaning | Effect |
|---|---|---|
| `exercised` | Hit in the lab (R2) | Front of queue |
| `live` | Started by default, static path found | Normal |
| `opt_in` | Works only after a setting changes | Normal, one priority level lower. `default_config` = no |
| `not_exercised` | Loaded, but our requests did not hit it | **No penalty.** Improve the requests |
| `lab_blocked` | A named emulation gap stops it | **No penalty.** Goes to static review as "emulation-limited" |
| `unresolved` | The graph has gaps on the way | No penalty. Try F3/F4 |
| `no_known_path` | Complete export, no path and no unresolved edge | Back of queue |
| `not_started` | Shipped, but no default start or trigger found | Back of queue |
| `not_shipped` | Absent from the image or compiled out, with proof | Parked |

Only `not_shipped` stops model spending. **No outcome is called "dead".** Parked and back-of-queue leads stay listed and join the existing one-in-ten `review_sample`. A new build, lab route or entry point reopens them.

F1 reads the firmware's own boot configuration, not the lab process list. On the example target one route starts daemons by hand and the other has failed hardware units (`targets/axis-m1075l/EMULATION.md`), so absence there proves nothing about the device.

## 3. Confirming each flaw class

R3 means our input is seen at the sink, as a marker or as a value it controls (length, count). R4 means the violation itself was observed. Every row also needs a healthy **baseline** and a **positive control** (the probe fires on a known call). Otherwise a silent probe is `inconclusive`.

| Class | Settling observation | Tool | Negative control | Binary-only or unreachable |
|---|---|---|---|---|
| Memory write/read | R3: copy length exceeds destination size. R4: fault at that site, or sanitizer report | gdb probe before the copy; ASan replay | Same request at the largest legal length | R3 on the shipped binary plus a crash log. Destination size cited from disassembly |
| Command injection | R3: marker in the final command string. R4: one unmatched quote in the marker makes the shell report a syntax error, so input is parsed as syntax. **No second command is run** | Probe on `system`/`popen`/`execve`, or `strace -e execve` | Same marker without the quote | Works on binaries |
| Path traversal | R4: the open resolves outside the allowed folder, to a canary file placed by the supervisor | `openat` trace, response hash | Path inside the folder | Works on binaries |
| Format string | R3: the *format* argument holds the marker. R4: `%%` comes out as `%`. No `%n` and no memory reads | Probe at the call, output or log | Marker without `%` | Works on binaries |
| Integer/size | R3: computed size is smaller than the data that follows. R4: the resulting bad access | Probe at allocation and use; UBSan | Largest value that does not wrap | R3 with both values logged |
| Use-after-free | R4: ASan report with allocate, free and use stacks | ASan replay | Same requests in a safe order | Shipped: free, then use of the same pointer with no reallocation between |
| Race | R4: TSan/ASan report, or an effect rate above control, under a fixed attempt cap | TSan; A/B run | Same load without the overlapping shape | Report hits/attempts. Zero hits is `not_reproduced`, not "safe" |
| Missing auth | R4: a protected read or harmless setting change succeeds for the wrong identity, confirmed by reading state back | Replay as anonymous, low and admin | Admin succeeds, and a known protected route refuses anonymous | Works on binaries. Compare state, since login pages can return 200 |
| Configuration | R4: the *effective* setting in the running service permits the wrong access | Config dump plus one request | Same request with the setting corrected | If not runnable: hardening item at R0 |
| Update integrity | R4: the verifier accepts a lab copy with one changed byte. Stop before install or reboot | Verifier exit status, probe on result | Pristine file accepted, broken signature refused | Run the shipped verifier alone, in the same root |

**When only part can run.** Each record names its environment:

- `shipped`: hash-matched file in the lab. Only this raises the R level.
- `rebuilt`: matching source with sanitizers. It supports a memory finding only once R3 on `shipped` shows the same path, because vendor patches and flags may differ.
- `harness`: one function called directly. It never raises the level, because it skips the callers' checks.

**Two runs for R4.** A probe run explains the flaw. A second run without a debugger shows it happens on its own, as [Microsoft's report criteria](https://www.microsoft.com/en-us/msrc/bounty-example-report-submission) ask.

## 4. Proof package

Location: `targets/<t>/proof/<lead>/`, git-ignored with the rest of `targets/`.

| File | Contents |
|---|---|
| `REPORT.md` | `lab-workflow.md` Step 4 template, filled from records |
| `manifest.json` | SHA-256 of every file; firmware and binary hashes, build-id; adapter hash; lab image digest; state name; tool versions |
| `recipe.json` | The approved plan with exact requests |
| `inputs/` | Minimal input and control input |
| `replay.py` | Standard-library sender for the recipe. Refuses any address that is not loopback or private |
| `runs/<n>/` | Request, response, probe log, service log, run identity, isolation result |
| `patched/` | The same recipe on the fixed build, or the reason none exists |
| `DEVIATIONS.md` | Every lab patch, and whether it touches this path |

**Tied to build and boot.** A random run nonce goes into the marker and logs. Container ID, start time and guest `boot_id` are recorded before and after. The nonce is needed because a container shows the host's `boot_id` and a restored VM snapshot repeats the old one. The mapped file's hash must equal the shipped file's.

**Repeats.** Three of three from a clean state. Races report a rate under a preset cap (default 200 tries or 5 minutes).

**Patched check.** Use the vendor's newer build, or else a minimal local fix. The recipe must stay quiet *and* the baseline must pass.

**Completeness check** (`proof check`, no model). It fails on: missing file or hash; build mismatch; adapter changed since approval; fewer repeats than required; control not clean; missing positive control; no debugger-free run; isolation not proven; unexplained deviation on the path; missing CWE, CVSS or known-issue search; likely secrets (`screen.py`); or a forbidden artefact type. A missing patched build is a stated limitation, not a failure.

**Why stopping at R4 is enough.** Vendors need to reproduce the flaw and see its effect. CERT/CC lists specific detail and reproduction steps or proof-of-concept as [signs of credibility, and exaggerated impact as a sign against](https://certcc.github.io/CERT-Guide-to-CVD/topics/phases/validation/). The Linux kernel team wants a [tested reproducer and verifiable facts, not speculative implications](https://docs.kernel.org/process/security-bugs.html). Microsoft's criteria ask for a reliable, minimized proof and correct analysis. None of these pages requires a takeover exploit. A search excerpt of the example vendor's policy (page not opened) says it triages only reports with a working proof of concept showing clear, practical impact. So R3 alone is probably not enough there, while R4 on the shipped build should be (**hypothesis**). It also asks for CVSS **v3.1**; `cvss.py` supports only v4.0. A person must confirm both on the policy page.

## 5. Who does what

| Work | Script | Model | Person |
|---|---|---|---|
| F0–F4, dedupe, queue order | All | May suggest more baseline requests | Reviews the parked sample |
| Proof plan | Templates per class fill most fields | `px-verify-dyn` proposes missing values | Approves, singly or in batches |
| Running, oracles, verdict | All | | |
| Accept, score, send | Checks completeness | Drafts prose | Decides |

**A model never touches the lab.** It has no tools and returns one typed plan. The supervisor then:

1. **Validates.** Endpoint IDs must exist in the adapter. Addresses, shell text, gdb commands and file paths are refused. Probes are typed (module, offset, registers), and the supervisor writes the gdb file, because gdb files can run shell commands.
2. **Caps.** 50 requests, 64 KiB each (design §4.2) and 10 minutes, with a separate race cap. The oracle comes from a fixed list.
3. **Refuses beyond R4.** Inputs are marker text, a length, a quote, `%%`, a canary path, or bytes shown to the approver.
4. **Gets approval.** F3/F4 use only baseline requests and need none. Every F5 plan needs a signed decision over the plan, adapter and build hashes. Any change voids it.
5. **Proves isolation before and after** from Docker's own state: only `--internal` networks, no published port, host network, privileged mode or Docker socket, and `restrict=on` in QEMU's running command line. Do not reuse `run.sh verify`: it tries public addresses, which would be real traffic if isolation were broken.
6. **Restores state** and always stops the run at the deadline.

**Hostile target text.** Scripts compare logs and responses as bytes. A model sees them only fenced and masked, as `auditor._message` and `audit.pack` already do. Target text can never select an endpoint, approve a plan or set a verdict.

**Without model quota**, everything except triage, checker and skeptic still works.

## 6. Integration

**Three new modules.** `liveness.py` does F0–F2 and ranking. `lab.py` does adapters, isolation, sending, probes, limits and F3–F5, reusing Docker helpers from `isolation.py`. `proof.py` builds, checks and replays packages, using `outputs.py` for report text. Commands go in `audit_cli.py`.

**Extensions.** `elf.py`: `DT_NEEDED`, exports, `dlopen` use. `ghidra_export.py`: address-taken functions, indirect call sites, constant strings. `calibrate.py`: per-step scoring.

**Records and tables.** Reuse `audit_records`. Add kind `reach` (script-made, attached to a lead). F0–F2 results for code units with no lead go in one new table, `audit_units`. A second, `lab_runs`, keeps every run, including failed and refused ones.

- `plan` becomes typed: `oracle, level, environment, state, requests[], control[], positive_control, probes[], repeats, stop_condition`. Today `steps` is free text and cannot be run safely.
- `verification` gains `environment`, `run_ids`, `repeats {hits, attempts}`, `positive_control`, `debugger_free`, `plan_sha256`, and `blocked_by`. Only `lab.py` writes it. Operator-entered results stay as `imported` and cannot reach `verified`.

**States.** Keep the current list. Show a separate `lab` field: `none | reached | proven | not_reproduced | blocked | conflicting`. `not_reproduced` never drops a lead.

**Decisions.** Add `approve_plan` and `waive_lab`. A waived lead can become a `finding`, labelled "static only", but never `verified`, and `proof check` fails it.

**CLI**

```
px-run.sh liveness <t>                 F0–F2, no lab
px-run.sh lab check|baseline <t>       adapter and isolation; F3–F4
px-run.sh lab plan|approve|prove <t> <lead>
px-run.sh proof build|check|replay <t> <lead>
```

**Adapter contract.** Each target supplies `run/lab.json` and one executable, `run/px-lab`. A person approves their hash once.

- `lab.json` declares: route and known gaps; container and network names; endpoints (`ui-tls` → container, port, protocol); named clean states; identities (role → credential file under `work/`, never the value); shipped root path and firmware hash.
- `px-lab` verbs: `reset <state>`, `ready` (the needed service works, not merely an open port), `ident` (JSON), `maps`, `probe <gdb-file> <seconds>`, `logs <since>`, `down`.

The supervisor, not the adapter, sends requests, from its own client container on the lab network.

**On the example target:**

- The container route has a verified breakpoint (`DEBUG.md` §3). The full-system route has no verified process debugging (`EMULATION.md`), so it serves F3 and auth checks first.
- The VM uses raw flash images (`run/qemu/qemu-run.sh`), so "restore" means stop, copy a saved state folder and cold boot.
- `hostview.sh` adds a relay on a non-internal network with published loopback ports. The isolation proof must refuse while it runs.

## 7. Build order

Slices 1–4 use a fake adapter and need no Docker. Docker tests stay behind `PROJECTX_TEST_DOCKER=1`.

| # | Slice | Test |
|---|---|---|
| 1 | Fix audit semantics: `verified` needs R4, `reach` kind, measured priority, dedupe before checker, new decisions | R1 record does not verify; a parked lead is still listed and sampled |
| 2 | `liveness.py` F0–F2 and ranking in `auditor.run` | Synthetic root: started service, opt-in service, unused library, function-pointer handler. The handler must be `unresolved`, never parked |
| 3 | `lab.py` policy: adapter, typed plan, caps, approval, isolation check | One test per refusal: public address, raw gdb text, oversize, changed adapter, stale approval, second network |
| 4 | Oracles and verdict logic on recorded logs | Dirty control, silent positive control, wrong nonce and changed boot all give `inconclusive` |
| 5 | Toy service in Docker, flawed and fixed twins | Every seeded flaw reaches its expected level; twin stays quiet; decoys get the right outcome |
| 6 | `proof.py` | Package replays from clean state; removing any required file fails the check |
| 7 | First real target | Below |

**Toy service.** A small C HTTP server in a prebuilt local image. Seeded flaws: long header copy, shell quoting, path join, format string, missing role check. Decoys: an uncalled function, a library nobody loads, an opt-in module, a handler reached only by function pointer, a guarded copy, and a route that needs a missing device (`lab_blocked`).

**First real-target slice.** Use the container route and the documented `mod_http2` call site, not a new lead. F0–F3 should find the module shipped, enabled and loaded. F5 repeats the logged probe at `+0x1d2c4`: the 80-entry request makes the header table grow, and the 40-filler control does not (`ATTEMPTS.md` #54). Expected result: **R3, not R4**. The recorded no-debugger crash comparison (3/25 against 0/20) is called "directional only" there, so the tool must call R4 `inconclusive` until a preset, larger comparison settles it. No hosted model is needed.

## 8. Metrics

Measure on labelled pairs with `calibrate.py`, which already gives Wilson intervals and requires 30 cases per arm before a step may act as a filter.

| Metric | Aim |
|---|---|
| **True-lead retention per step** | The main number. Any true lead parked by F0–F2 is a bug to fix |
| Bad-lead removal per step; proof outcomes kept apart | Shows where cost is saved |
| Reversal rate in the parked sample | Near zero; if not, stop parking |
| False proof rate on fixed twins and decoys | Zero, reported with its interval |
| Model calls and human minutes per proven lead; vendor outcome | Track over time |

Also run once with ranking off; otherwise lost leads stay invisible.

## 9. Risks

- **Lab patches create or hide a flaw.** List deviations per proof; use a second route where possible.
- **An adapter is wrong or hostile.** Hash approval, plus an independent isolation check.
- **Rubber-stamp approval.** Show exact bytes, endpoint, oracle and caps; keep batches small.

## 10. Questions for the user

1. May hosted models read this target's files? Its `SCOPE.md` lacks the line that `audit.hosted_allowed` requires, so audit agents are blocked there.
2. Does the vendor's programme accept proof from an emulated device? `SCOPE.md` lists this as open. If not, do you own a unit for a final check?
3. Who approves proof plans, and is batch approval acceptable?
4. May a "static only" finding be sent to a vendor when the lab cannot reach it, or must it wait?
5. Is a newer vendor build available to use as the patched comparison?
