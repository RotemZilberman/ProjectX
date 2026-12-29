# ProjectX — Multi-Agent Defensive Audit Orchestration: Design Document

> **Changed on 2026-12-29.** Success is now R5: the effect shown end to end. Where this document says that proof stops at R4, [What counts as success](AUDITING.md#what-counts-as-success) applies.

Drafted 2026-12-27. Status: **design, nothing implemented yet.** Author role: lead security architect (frontier model).
Labels follow `project-plan.md`: **[Verified]** = checked this session against the repo, the installed tool or a linked source; **[Rec]** = design recommendation; **[Open]** = must be tested or decided before relying on it.

> **Scope of this design.** Defensive auditing of firmware and device code that the team owns, maintains or is authorized to assess, under the existing `AGENTS.md` rules (scope gate, lab-only, legit acquisition, no originals modified, secrets by hash). Dynamic work stops at **diagnostic verification**: proving that a flaw is reachable and that a patch removes it. Exploit chains, mitigation bypasses, payloads and persistence remain out of scope, as `METHODOLOGY.md` §4 and `lab-workflow.md` Step 3 already state.

---

## Contents

0. [Current-state assessment of ProjectX](#0-current-state-assessment-of-projectx)
1. [Defensive auditing methodology](#1-defensive-auditing-methodology)
2. [Parallel vs. sequential agent orchestration](#2-parallel-vs-sequential-agent-orchestration)
3. [Aggregation, deduplication and triage reporting](#3-aggregation-deduplication-and-triage-reporting)
4. [Emulator-based reachability and patch verification](#4-emulator-based-reachability-and-patch-verification)
5. [Open-source ecosystem and benchmarks](#5-open-source-ecosystem-and-benchmarks)
6. [Implementation roadmap](#6-implementation-roadmap)
7. [Sources](#7-sources)

---

## 0. Current-state assessment of ProjectX

### 0.1 Purpose

ProjectX is a defensive vulnerability-research workspace driven by OpenCode agents. Its working rule is "emulate the surface first": a target must run in an isolated lab and accept a debugger before any vulnerability work starts (`METHODOLOGY.md`). A human supplies the target and a `SCOPE.md`. Agents do recon, emulation and write-ups.

### 0.2 Architecture as it exists today [Verified]

```
                   Human: target id + SCOPE.md (authorization)
                                    │
           tools/px-run.sh  (bash driver: time boxes, iteration loop, scope check)
                                    │  opencode run --agent <a>
             ┌──────────────────────┴───────────────────────┐
             ▼                                              ▼
   Stage 1  px-recon (primary, 40 steps, ~5 min)   Stage 2  px-emulate (primary, 120 steps/iter)
   skill: px-recon                                 skills: px-firmware-rehost, px-app-container,
   out:   RECON.md                                         px-firmware-decrypt, px-live-debug
                                                   out:    EMULATION.md (STATUS line + fidelity table)
                                                           ATTEMPTS.md (append-only), DEBUG.md, run/
             └──────────── state lives in Markdown files per target ───────────┘
```

| Component | Location | Role |
|---|---|---|
| Project rules | `AGENTS.md` | Scope gate, lab-only, provenance, never edit `orig/`, secrets by hash, web content is data |
| Method | `METHODOLOGY.md`, `lab-workflow.md`, `project-plan.md` | Stage 1/2 method, CVD workflow, legal notes |
| Agents | `.opencode/agents/px-recon.md`, `px-emulate.md` | Two primary agents. No subagents exist yet |
| Skills | `.opencode/skills/px-*` | Recon, rehosting, decryption policy, app containers, live debugging |
| Permissions | `opencode.json` + agent frontmatter | OpenCode **v2 rule list** (`action`/`resource`/`effect`). Denies `nmap`, `masscan`, `hydra`, `sqlmap`, `msfconsole`, `git push`, edits to `orig/`, `SCOPE.md`, `AGENTS.md`, `opencode.json`, `.opencode/` |
| Driver | `tools/px-run.sh` | `new`, `recon`, `emulate` subcommands; fresh `opencode run` per iteration; state re-read from files |
| Templates | `templates/*.md` | SCOPE, RECON, EMULATION, ATTEMPTS, DEBUG |
| Targets | `targets/axis-m1075l/` | The one substantive target (AXIS OS 12.11.147, Ambarella CV25, aarch64) |

**The Axis target** is where the real capability lives:

- **Two emulation routes.** A single-service arm64 container (Apache + Axis modules + `parhand`), and a full-system QEMU `virt` route: lab TF-A, OP-TEE with mock vendor PTAs, U-Boot, a lab 5.15 kernel, then the firmware's own signed rootfs, `/linuxrc` and systemd (`run/run.sh qemu*`, `run/qemu/`, `run/tee/`).
- **Status.** `EMULATION.md` reads `BLOCKED_NEEDS_HUMAN`, because the CV25 IAV video device and the VCRFS filesystem have no lab model. HTTP, HTTPS with h2, the firewall and the config backends run. `systemready` stays `no`.
- **Instrumentation.** An LD_PRELOAD runtime hook with byte-exact guards (`run/hooks/axislab_hook.c`), gdb command files, readiness and stability probes, and a unit-closure tool (`run/lab/unit-closure.py`).
- **Known-CVE work.** `CVE-RESEARCH.md` holds a 343-line component inventory with applicability labels. `CVE-2026-119618-VERDICT.md` is an independent verdict that proved reachability with a live breakpoint on the shipped `mod_http2.so` at `+0x1d2c4`.

### 0.3 Gaps this design must close

| # | Gap | Evidence | Consequence |
|---|---|---|---|
| G1 | No audit stage. The pipeline ends at "running and debuggable" plus 1-day CVE checks | `METHODOLOGY.md` diagram: "later stages: attack-surface mapping, fuzzing, triage, CVD" | No 0-day/weak-pattern discovery in vendor or in-house code |
| G2 | No subagents, no model tiering | Both agents are `mode: primary` with no `model:` | Every token runs on whatever model the session uses |
| G3 | State is free-text Markdown | `ATTEMPTS.md`, `EMULATION.md` | Cannot be merged from dozens of workers, deduplicated or queried |
| G4 | Analysis tools missing on the host | Not on `PATH` [Verified]: Ghidra, Joern, CodeQL, unblob, binwalk, cwe_checker, gdb-multiarch, AFL++. Present: Docker, radare2, Semgrep, qemu-system-aarch64, opencode 2.0.32 | Static analysis must come from a pinned toolbox container |
| G5 | Small host: Apple Silicon, 16 GB RAM, 10 cores [Verified] | `sysctl` | Heavy tools (Ghidra, Joern, QEMU) cannot run many at once. Parallelism must come from the LLM side over **precomputed** artefacts |
| G6 | Not under version control | No `.git` in `ProjectX/` [Verified] | No history for agent-written state; risky with many concurrent writers |
| G7 | Duplicate extracted rootfs (`work/extract/rootfs` and `work/lab-rootfs`), 3.5 GB of `work/` | `find` counts | Workers must be pointed at one canonical tree |
| G8 | Verification work drifted past the project's own limits | `RCE-PROOF.md`, `work/rev/cve-2026-119618/AGENT3-RCE.md`, `RCE-TECHNIQUES.md`, the post-auth command-execution pipeline in `cve-2026-119618_prof.py` | Conflicts with `METHODOLOGY.md` §4 ("no exploit development"). The new design makes the verification ceiling machine-enforced (§4.2) |
| G9 | A non-audit side project lives in the audit tree | `targets/opencode/` (no `SCOPE.md`) replicates OpenCode's hosted **free-tier** client envelope. `tools/opencode_free_client.py`. `px-run.sh` calls OpenCode through an `unlimited-opencode` alias | Token supply for a 3B-token audit must come from properly billed provider accounts. The audit pipeline must not depend on free-tier replication or quota workarounds. Move this work out of `ProjectX/` |
| G10 | Two layouts disagree | `lab-workflow.md` uses `scope/`, `findings/`, `reports/` at the top level. `AGENTS.md` uses `targets/<t>/SCOPE.md` | Pick one. This design uses the per-target layout from `AGENTS.md` and keeps `findings/`/`reports/` as cross-target CVD indexes |

### 0.4 OpenCode facts this design relies on [Verified against installed 2.0.32 and the local source checkout]

- Agents are Markdown files in `.opencode/agents/` or entries under `agent` in `opencode.json`. Fields used here: `description`, `mode` (`primary` | `subagent` | `all`), `hidden`, `model` (`provider/model#variant`), `steps`, `permissions` (v2 rule list), `disabled`.
- The installed 2.0.32 binary accepts the v2 `permissions` list ProjectX already uses. Its shell tool asks for permission under the action name **`shell`**, and subagent spawning under **`subagent`**. The v2 subagent tool takes `agent` and `sessionID` arguments (it replaced v1's `task`/`subagent_type`).
- `opencode run` supports `--agent`, `--model`, `--format json`, `--session`, `--fork`, `--server`, `--standalone` and `--auto`. Explicit denies still apply under `--auto`.
- `opencode serve` runs one API server that many `opencode run --server …` clients can share.
- Subagents run in **child sessions**. The parent receives only the child's final message. Nothing else is shared unless it is written somewhere both can read. This is the main constraint on state sharing (§2.4).
- **[Open]** Confirm on 2.0.32 that a per-agent `model:` in a Markdown agent is honoured by both `opencode run --agent` and the `subagent` tool. Confirm the `--format json` event fields carry token usage. Confirm that many concurrent `opencode run --server` clients against one server are stable. Test plan: roadmap item R-0.4.

---

## 1. Defensive auditing methodology

This section is the method the agents follow. Each technique names the agent that owns it (§2) and the record type it produces (§3).

### 1.1 Principles

1. **Surface first, depth second.** Rank code by exposure: pre-auth network input beats post-auth input, which beats local IPC, which beats boot-time configuration. Spend deep reasoning only on code an attacker's data can reach.
2. **Every claim carries evidence.** A lead becomes a finding only with a source location (`file:line` or `binary+offset` with build-id), a data path, and a verification record. This extends the `AGENTS.md` style rule ("facts get file/line evidence; guesses are labelled hypothesis").
3. **Source when you have it, binary when you must.** For devices the team maintains, the source tree, build flags and SBOM are usually available. Source-level analysis (CodeQL, Joern, Semgrep, sanitizer builds) is cheaper and more precise. Binary analysis (Ghidra P-code, cwe_checker, decompilation) covers vendor blobs and checks that the shipped binary matches the source.
4. **Root cause over symptom.** Report the violated invariant ("length from header is trusted by `copy_field()`"), not the crash site. Many crashes share one root cause, and one helper can feed many CGIs.
5. **Variant analysis is mandatory.** After each confirmed root cause, search for the same pattern across the image (other callers, sibling binaries, other firmware versions).
6. **Conservative impact.** State what an attacker could affect without building the attack (`lab-workflow.md` Step 3).

### 1.2 Phase model

```
P0 Intake ─▶ P1 Surface ─▶ P2 Understand ─▶ P3 Hunt ─▶ P4 Triage ─▶ P5 Synthesize ─▶ P6 Challenge ─▶ P7 Verify ─▶ P8 Fix-check ─▶ P9 Report
 (gate,      (entry       (function         (sinks,     (per-lead    (cross-file      (adversarial    (emulator     (patch         (dedup,
  unpack,     points,      summaries,        patterns,   validity)    taint, auth      review)         reachability)  regression)    score,
  inventory)  listeners)   call graph)       configs)                 state machines)                                                  report)
```

### 1.3 Attack surface enumeration (P1)

Derive the surface **from the firmware itself**, not from guesses. The Stage 2 fidelity table in `EMULATION.md` is already half of this inventory.

| Surface class | How to enumerate (deterministic first) | Example on the Axis image |
|---|---|---|
| Network listeners | systemd `.socket`/`.service` files, daemon configs (`Listen`, `bind`), `ss -lntup` in the emulator | Apache 80/443 (h2), loopback vhosts with h2c, RTSP, discovery |
| HTTP routes → handlers | Web-server config (`ScriptAlias`, `<Location>`, module handlers), web root listing, CGI binaries, module `handler` names | 115 entries under `usr/html/axis-cgi/` [Verified] |
| Auth layering per route | Auth/authz directives per location, custom auth modules, the URL-ACL table | `mod_authz_urlaccess`, `mod_authz_axisgroupfile`, `mod_authn_encodeduserfile` |
| IPC | D-Bus policy files (`<allow send_destination>`), introspection XML, Unix sockets, shared memory, message queues | 161 files in `usr/share/dbus-1/system.d` [Verified] |
| Privilege boundaries | setuid/setgid bits, file capabilities, systemd `User=`, `CapabilityBoundingSet=`, polkit rules, sudoers | No setuid bits found in the extracted tree. **[Open]** Confirm against the squashfs metadata (`unsquashfs -lls`), because extraction as a non-root user can drop them. Capabilities and units still need review |
| Network clients that parse remote data | DHCPv4/v6, NTP, DNS resolver, update client, cloud agents, certificate fetchers | `mdhcp6` (the 12.11.170 notes mention "improved DHCPv6 client security") |
| Update and boot chain | Update handler, signature checks, rollback protection, bootloader env, TEE interfaces | Axis boot loader, OP-TEE PTAs, `sign.bin` |
| Local inputs | Config import/restore, uploaded files (certs, apps/packages), USB/SD mount handlers | Config restore, ACAP package install |

Output: one `surface` record per entry point (schema in §3.2). Each record has an exposure class: `preauth-remote`, `postauth-remote`, `adjacent` (L2/discovery/DHCP), `local-ipc`, `physical`.

### 1.4 Source-to-sink taint analysis (P3–P5)

**Sources** (attacker-controlled): socket `recv*`/`read` on network fds, CGI `getenv("QUERY_STRING"|"HTTP_*"|"CONTENT_*")` and stdin, web-server request tables (`apr_table_get(r->headers_in, …)`, `r->args`), D-Bus message arguments, uploaded file contents, DHCP/DNS/NTP replies, config values that a lower-privileged role can set.

**Sinks** (by bug class):

| Class | Sinks | CWE |
|---|---|---|
| Command injection | `system`, `popen`, `exec*` with shell, `/bin/sh -c` in scripts, `eval` in shell/Lua | 78, 77 |
| Memory write | `memcpy`/`memmove`/`strcpy`/`strcat`/`sprintf`/`sscanf("%s")`, manual copy loops, array index writes | 787, 120, 121, 122 |
| Memory read | Same with read direction, `strlen` on non-terminated buffers | 125 |
| Format string | `printf`-family with a non-constant format, `syslog` | 134 |
| Path | `open`/`fopen`/`unlink`/`rename`/`mkdir`/`chmod` with joined paths, archive extraction | 22, 59 |
| Integer | Arithmetic feeding allocation sizes or bounds | 190, 191, 681 |
| Lifetime | Frees reachable on error paths, refcounts, callbacks, per-connection pools | 416, 415, 362 |
| Logic/crypto | Signature verify result ignored, cert validation disabled, hard-coded keys | 347, 295, 798 |

**Technique ladder** (cheap to expensive):

1. **Deterministic candidate generation.** Source: CodeQL/Joern taint queries and Semgrep rules. Binary: Ghidra headless script that exports every call site of a sink with its decompiled caller; cwe_checker. Scripts in the web root: Semgrep/ShellCheck.
2. **Per-function LLM summaries (bottom-up).** A small model writes a structured summary per function: parameters, which flow to which sinks, checks performed, return semantics. Callee summaries feed caller summaries, the way IRIS-style and LLMxCPG-style pipelines reduce context. This turns whole-program taint into reading summaries.
3. **Per-candidate path check.** A mid-tier model reads the slice from entry to sink and answers fixed questions: is there a check, is it sufficient, can the check be bypassed by encoding, what constrains length?
4. **Cross-boundary synthesis (frontier).** Taint that crosses processes (HTTP → D-Bus → helper → `system()`), modules or config files needs one model holding the whole chain. This is where the frontier tier spends most of its budget.

### 1.5 Boundary and authentication check auditing (P5, frontier)

Checklist per route and per IPC method:

- **Authentication.** Which routes are reachable pre-auth? Compare the web-server config, the URL-ACL module's table and the handler's own checks. Look for case, encoding, path-normalization and trailing-slash differences between the ACL matcher and the router. Check HTTP/2 vs HTTP/1.1 parity and loopback vhosts (the Axis config exposes loopback-only vhosts with h2c, which needs a proxy-trust check).
- **Authorization.** Role checks (viewer/operator/admin) at the handler, not only at the front door. Look for actions reachable through an alternate path, such as a D-Bus method callable by any local user that the web UI protects.
- **Session state machine.** Login, session creation, renewal, logout and expiry. Check CSRF tokens, session fixation and digest nonce reuse. Note any undocumented session endpoint (`session.cgi` exists in 12.11.147 and is removed in 12.11.170 [Verified in `CVE-RESEARCH.md`]).
- **Trust of upstream headers.** `X-Forwarded-*`, `REMOTE_USER` set by modules, `Host` used in redirects or access decisions.
- **Privileged helpers.** Arguments passed from an unprivileged daemon to a privileged helper. Check validation on the **privileged** side.
- **Update/integrity.** Signature verified before parsing? Rollback index enforced? Downgrade path?

### 1.6 Memory-safety pattern review (P3–P4)

Patterns the scanners and triage agents look for, beyond plain sink calls:

- Length taken from input (header field, TLV length, `Content-Length`) and used in a copy without a check against the destination size.
- `strncpy`/`snprintf` misuse: missing terminator, return value used as a length.
- Signed/unsigned mix in bounds checks. `int` length compared to `size_t`.
- Off-by-one on terminators. `buf[len] = 0` with `len == sizeof(buf)`.
- Allocation size overflow (`n * size`). `realloc` failure path losing the old pointer.
- Error paths that free but keep using (goto-cleanup with partial init).
- Shared allocators/pools across threads without locks. The CVE-2026-119618 analysis on this target is exactly this class (per-connection APR allocator without a mutex).
- Per-binary mitigations from `checksec`-style inventory (NX, PIE, RELRO, stack canary, FORTIFY_SOURCE). These do not create findings, but they shape priority.

### 1.7 Root-cause verification (P4–P7)

A lead is **confirmed** only when all hold (extends `lab-workflow.md` Step 3):

1. **Path feasibility.** The data path from entry to sink is written out step by step with locations. Every guard on the path is listed with why it does not stop the input.
2. **Invariant named.** One sentence names the violated invariant and the owning function.
3. **Shipped artefact.** Confirmed on the unmodified binary (build-id match), or the emulation deviation that matters is named.
4. **Dynamic evidence** at the highest reachable level (§4.1), or a documented reason why emulation cannot reach it (for example "requires CV25 IAV hardware").
5. **Variants checked.** Other callers of the same helper and sibling binaries are searched.
6. **Novelty.** Not already covered by a known CVE or vendor advisory (`CVE-RESEARCH.md`, NVD, vendor PSIRT). Where a newer vendor release exists, check whether it changed this function (patch diff).

---

## 2. Parallel vs. sequential agent orchestration

### 2.1 Model tiers

| Tier | Model class | Used for | Share of 3B tokens |
|---|---|---|---|
| **T0 frontier** | e.g. Claude Opus 5.5 (`anthropic/claude-opus-5-5`) | Audit planning, cross-file/cross-process taint synthesis, auth state machines, final severity and root-cause decisions, report | ~15% |
| **T1 mid** | A strong mid-size model | Per-candidate path checks, adversarial review, emulator verification loops, patch checks | ~30% |
| **T2 small/fast** | The "Luna/Smartr" tier named in the brief | Directory mapping, inventory, per-function summarization, decompilation triage, pattern scan triage, config checks, log parsing | ~55% |

Model IDs are placeholders in `opencode.json` (§6.4). Swap them without touching agent prompts.

### 2.2 Control architecture: a deterministic dispatcher plus a frontier lead

Fan-out over thousands of items should not run inside one LLM session. Each subagent result lands in the parent's context, which costs frontier tokens. Parallelism inside one session depends on the model issuing many tool calls at once. Budgets and retries become unreliable. So the design uses three layers:

```
┌───────────────────────────────────────────────────────────────────────────────────────────┐
│ L1  tools/px-audit.py  — deterministic dispatcher (Python, no LLM)                        │
│     phase DAG · SQLite work queue · concurrency per tier and per heavy tool · budget ledger │
│     schema validation · retries/quarantine · merge of worker outputs · resumable           │
│     launches workers:  opencode run --server $PX_OC --agent <worker> --format json <task> │
└───────────────┬───────────────────────────────────────────────┬───────────────────────────┘
                │ work items (task envelopes)                   │ decision requests
                ▼                                               ▼
┌───────────────────────────────────────┐   ┌───────────────────────────────────────────────┐
│ L3  Workers (T2/T1, mode: subagent,   │   │ L2  px-audit-lead (T0, mode: primary)          │
│     hidden)                           │   │     reads ledgers and digests, never raw bulk │
│  px-inventory  px-surface             │   │     writes AUDIT-PLAN.md and decision records │
│  px-func-summary  px-decomp-triage    │   │     owns P5 synthesis and P9 final calls      │
│  px-sink-triage  px-config-audit      │   │     may call `subagent` for small, ad-hoc jobs │
│  px-sbom-cve  px-log-parse            │   │     (allowed list enforced by permissions)    │
│  px-lead-check (T1)  px-skeptic (T1)  │   └───────────────────────────────────────────────┘
│  px-verify-dyn (T1)  px-patch-check   │
└───────────────┬───────────────────────┘
                ▼
   px-state (CLI + MCP server) — the only writer to targets/<t>/audit/state.db and shards/
```

The dispatcher asks the lead for decisions at fixed **gates**, for example "pick the 40 leads to synthesize" or "approve this verification plan". The lead answers with a schema-valid decision record. The lead never reads 100k function summaries. It reads digests the dispatcher builds: top-N ranked leads, coverage stats and per-surface rollups.

### 2.3 What runs where

**Parallel on T2/T1 workers (embarrassingly parallel, independent items):**

| Task | Unit of work | Tier | Heavy tool? | Notes |
|---|---|---|---|---|
| Unpack and inventory | one image / one filesystem | T2 | unblob (container) | Deterministic tools do the work. The LLM only classifies odd files |
| File and binary classification | 1 directory or ~200 files | T2 | no | ELF arch, linkage, owner package, stripped/unstripped |
| Mitigation inventory | 1 binary | none (script) | no | `checksec`-equivalent, scripted |
| Service and listener enumeration | 1 unit file / config file | T2 | no | Produces `surface` records |
| D-Bus policy and interface review | 1 policy file | T2 | no | Flags `allow` rules without user/group restriction |
| Config hardening checks | 1 config file | T2 | no | systemd hardening, web-server directives, sshd, TLS settings |
| Secret detection | 1 directory | script + T2 | no | Report path + SHA-256 only (`AGENTS.md` rule 6) |
| SBOM and known-CVE applicability | 1 component | T2 | no | Reuses `CVE-RESEARCH.md` labels. Outputs VEX statements |
| Decompilation triage | 1 binary | T2 | reads **precomputed** Ghidra export | "Which functions touch input or sinks?" |
| Function summarization | 1 function (+ callee summaries) | T2 | no | Bottom-up over the call graph in topological batches |
| Sink call-site triage | 1 call site + slice | T2 | no | Drop obviously safe sites (constant args, proven bounds) |
| Script/web-root scanning | 1 file | Semgrep + T2 | no | Shell, Lua, JS, PHP in web roots and init scripts |
| Emulator log parsing | 1 log window | T2 | no | Boot IDs, unit failures, crash signatures |
| Per-lead path check | 1 lead | T1 | no | Fixed question set (§1.4 step 3) |
| Adversarial review | 1 lead/finding | T1 (T0 for High+) | no | Tries to refute; must cite code |

**Sequential on the T0 lead (needs one continuous context):**

- **Cross-process and cross-file taint.** Following one input from the web front end through modules, CGI, D-Bus and helpers to a sink.
- **Authentication and session state machines.** All routes, roles, session lifecycle and alternate paths at once (§1.5).
- **Update and boot-chain integrity logic.**
- **Race/lifetime reasoning** across threads or connections.
- **Root-cause clustering decisions** that workers flagged as ambiguous, and final severity.
- **Verification planning** for High/Critical leads, and every request to escalate a dynamic check.

The lead works one **investigation** at a time in a fresh `opencode run` session seeded with a context pack (§2.5). Investigations run sequentially per surface cluster. Two lead sessions may run at once on unrelated clusters if the budget allows [Rec].

### 2.4 Communication and shared state

OpenCode subagents do not share memory with their parent except through the final message. ProjectX already solved this for Stage 2 by keeping state in files, so any model can resume another's work. The audit stage keeps that approach and makes it structured:

1. **Blackboard store.** `targets/<t>/audit/state.db` (SQLite, WAL mode) holds typed records: `surface`, `artifact`, `func_summary`, `lead`, `finding`, `verification`, `decision`, `budget`. JSON Schemas live in `schemas/`.
2. **Single writer.** Only `px-state` writes to the database. Workers never open it directly. They write one result file `audit/shards/<task-id>.json`. The dispatcher validates it against the schema and imports it. This avoids write contention among dozens of workers.
3. **Task envelope.** Every worker run receives one JSON envelope (path passed in the prompt):

```json
{
  "task_id": "P2-func-000412",
  "phase": "P2",
  "agent": "px-func-summary",
  "target": "axis-m1075l",
  "inputs": {
    "artifact": {"path": "audit/ghidra/httpd.apache2/fn/0x4a210.c", "sha256": "…"},
    "callee_summaries": ["fs-0x4b000", "fs-0x4b3c0"],
    "surface_refs": ["S-0007"]
  },
  "output": {"path": "audit/shards/P2-func-000412.json", "schema": "schemas/func_summary.schema.json"},
  "limits": {"max_tokens_in": 24000, "max_tokens_out": 1500, "steps": 6},
  "rules": "AGENTS.md; no network; read-only except output path"
}
```

4. **Read access through tools, not pasted text.** Workers query the store with `px-state get`, `px-state search` and `px-state context-pack` (CLI or MCP). Large artefacts are referenced by path and SHA-256, never inlined in records.
5. **Human-readable mirrors.** The dispatcher regenerates `audit/AUDIT-STATUS.md`, `audit/LEADS.md` and `audit/FINDINGS.md` from the store after each phase, so a human or the lead can read them like the existing Markdown files.
6. **Lead ↔ dispatcher.** The lead writes decisions with `px-state decide …`. The dispatcher polls for decisions at gates. No free-text parsing.

### 2.5 Context packs (how the lead stays efficient)

A context pack is a deterministic bundle for one investigation, capped at a token size (default 120k for T0):

- The surface record(s) and the route/ACL facts.
- The ordered slice: decompiled or source text of each function on the candidate path, with callee **summaries** in place of callee bodies.
- Relevant config excerpts (only the matched directives).
- Prior decisions and refuted hypotheses on the same functions (so the lead does not repeat work).
- The verification capabilities available for this surface (from the fidelity table).

Packs are cached by content hash, so repeated investigations reuse provider prompt caches [Rec].

### 2.6 Concurrency on a 16 GB host

| Resource | Limit [Rec] | Reason |
|---|---|---|
| Ghidra headless analysis | 1–2 at a time, run **once** per binary in P0/P2 | 2–4 GB RAM each. Output exported to `audit/ghidra/<bin>/` as per-function C, call graph JSON and xrefs |
| Joern/CodeQL database build | 1 at a time | RAM and CPU heavy. Build once, query many |
| QEMU full-system VM | 1 | The Axis VM was OOM-killed before (`EMULATION.md`) |
| LLM workers (T2) | 16–32 concurrent | API-bound, not host-bound. Tune to provider rate limits |
| LLM workers (T1) | 4–8 | |
| Lead (T0) | 1–2 | |

If more heavy-tool parallelism is needed, put the toolbox container on a remote x86-64/arm64 Linux box inside the same isolation policy. `project-plan.md` §5 already recommends this [Rec].

---

## 3. Aggregation, deduplication and triage reporting

### 3.1 Record lifecycle

```
candidate (scanner/worker) ─▶ lead (passed per-lead check) ─▶ finding (T0 accepted root cause)
      │                            │                               │
      └─ dropped (reason)          └─ refuted (skeptic, with cite) └─ verified (R-level) ─▶ fixed/regressed
```

Every transition records who made it (agent, model, task id) and the evidence. Nothing is deleted. A dropped record keeps its reason, which feeds false-positive tuning.

### 3.2 Schemas (abridged; full JSON Schemas in `schemas/`)

**surface**

```json
{"id":"S-0007","kind":"http-route","exposure":"preauth-remote",
 "entry":{"listener":"443/h2","route":"/axis-cgi/xyz.cgi","handler":"usr/html/axis-cgi/xyz.cgi"},
 "auth":{"front":"none|digest|basic|session","acl_source":"file:line","handler_checks":["fn@0x…"]},
 "evidence":[{"path":"etc/apache2/…conf","line":42}],"emulation":{"reachable_in_lab":true,"blocked_by":null}}
```

**lead** (candidate after per-lead check)

```json
{"id":"L-00231","cwe":"CWE-787","title":"Header length trusted in copy_field()",
 "location":{"artifact":"usr/lib/libfoo.so.1","build_id":"…","func":"copy_field","addr":"0x1a2b0","src":"foo/parse.c:118"},
 "source":{"surface":"S-0007","param":"HTTP header X-Foo"},
 "sink":{"call":"memcpy","addr":"0x1a2f4","arg":"len"},
 "path":[{"func":"handler_main","addr":"0x…","note":"reads header"},{"func":"copy_field","addr":"0x…","note":"no bound vs dst size 64"}],
 "guards":[{"at":"0x…","check":"len < 4096","sufficient":false,"why":"dst is 64 bytes"}],
 "confidence":0.7,"producer":{"agent":"px-lead-check","model":"…","task":"P4-…"},
 "fingerprint":{"sink_site":"…","root_fn":"…","cwe":"CWE-787"}}
```

**finding**

```json
{"id":"F-012","root_cause":"copy_field() trusts attacker length (no dst-size check)",
 "members":["L-00231","L-00419","L-00577"],"variants":["libfoo copy_attr() same pattern"],
 "exposure":"preauth-remote","verification":{"level":"R3","record":"V-0031"},
 "cvss40":{"vector":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N","estimate":true},
 "priority":"P1","confidence":"high",
 "known":{"cve":null,"vendor_fixed_in":null,"checked":["CVE-RESEARCH.md","NVD 2026-12-27"]},
 "remediation":{"fix":"bound len by sizeof(dst); reject oversize","owner":"component foo","regression":"audit/regress/F-012.yaml"},
 "status":"verified"}
```

**verification** (§4) and **decision** (lead gate answers) follow the same pattern: typed, referenced by id, with evidence paths and hashes.

### 3.3 Deduplication and root-cause clustering

Run in three passes, cheapest first:

1. **Exact fingerprint.** `(build_id, sink_site_addr, cwe)`. The same sink call reached from many routes is **one** lead with many sources.
2. **Root-function clustering.** Group leads whose path passes through the same function where the missing check belongs (`root_fn`). Use the call graph to find the lowest common function that lacks the guard. Example: 30 CGIs all calling one `get_param_copy()` helper make one finding with 30 affected entry points.
3. **Semantic merge (T1, then T0 for ambiguity).** For leads in different binaries with the same pattern (copy-pasted code, static library linked in twice), a T1 agent proposes merges with a cited reason. The lead approves merges that change severity.

Crash-based dedup for dynamic signals follows ClusterFuzz practice [Rec]: cluster by the top N symbolized frames (offsets normalized to build-id + function + offset), and keep one minimal reproducer per cluster.

### 3.4 False-positive elimination

- **Mandatory evidence fields.** A lead without a path, guards and locations is rejected by schema. It is never "maybe".
- **Skeptic pass.** `px-skeptic` (T1, T0 for High/Critical) is told to *refute* the lead and must cite code for any refutation. Disagreements go to the lead.
- **Model diversity.** Use a different model family for the skeptic than for the producer where possible [Rec]. Correlated errors are the main LLM triage failure.
- **Dynamic confirmation beats argument.** R3/R4 evidence (§4.1) settles disputes.
- **Calibration loop.** Track precision per producer agent and per rule. Retire or rewrite rules whose leads are refuted more than 80% of the time [Rec].

### 3.5 Severity and priority

- **CVSS v4.0** base vector, marked as a researcher estimate (as `lab-workflow.md` already requires).
- **ProjectX priority** combines what CVSS leaves out:

| Factor | Values |
|---|---|
| Exposure | preauth-remote > adjacent > postauth-remote > local-ipc > physical |
| Verification level | R4 > R3 > R2 > R1 > R0 (§4.1) |
| Default config? | default-on > opt-in feature |
| Blast radius | count of affected entry points/products sharing the root cause |
| Fix availability | in-house fix possible now / needs vendor / vendor already fixed in a newer version |

`P0` = preauth-remote with R3+ in the default config. `P1` = preauth with R2, or postauth with R3+. `P2` = everything else confirmed. `P3` = hardening items (configs, mitigations) [Rec].

### 3.6 Report outputs

1. `audit/AUDIT-REPORT.md`: executive summary, scope and coverage (what was and was not analysed, emulation limits), findings by priority, hardening items, known-CVE applicability, method and budget used.
2. One `findings/<t>/FIND-<n>.md` per finding using the existing template, plus the regression recipe.
3. **SARIF 2.1.0** export (`audit/report.sarif`) for code-scanning tools and developer IDEs.
4. **VEX** (OpenVEX or CSAF VEX) for known CVEs: `affected`, `not_affected` with justification (for example `vulnerable_code_not_in_execute_path`), `fixed`. This turns the existing 1-day work into a reusable artefact.
5. Remediation is written for the engineer who owns the code: the specific check to add, where, and the regression test that proves it.

---

## 4. Emulator-based reachability and patch verification

### 4.1 Reachability levels

| Level | Meaning | Evidence |
|---|---|---|
| **R0** | Static only | Path argument with locations |
| **R1** | Code is present and loaded in the running lab | Process maps show the module/binary. Function address resolved |
| **R2** | Entry reached from a lab request | gdb/uprobe breakpoint on the handler fires for a request sent from the lab client container |
| **R3** | Sink reached with attacker-influenced data | Breakpoint at the sink shows the marker value in the relevant argument (§4.3) |
| **R4** | Violation observed | Sanitizer report, a fault at the sink, or a wrong authorization decision (protected action answered pre-auth) |

**Verification stops at R4.** That is the ceiling.

The Axis `CVE-2026-119618-VERDICT.md` is the model for R2/R3. It shows a breakpoint on the shipped `mod_http2.so` with register dumps proving the wrong table is written. That is diagnostic evidence, and it is enough for a vendor report.

### 4.2 The verification ceiling (enforced, not advisory)

Allowed artefacts: breakpoint-hit logs with register/argument dumps, a single minimal input that causes a crash or sanitizer report, a response diff showing a missing auth check, bounded repeat runs for races (fixed cap), core files kept inside the lab.

Not produced: control-flow hijack, information-leak chaining, mitigation bypass, shellcode or ROP payloads, persistence, credential use beyond the lab admin, anything sent outside the lab network.

Enforcement:

- `px-verify-dyn` can act on the lab **only** through `px-lab` tools (§4.4). Shell access is denied in its permissions except read-only log commands.
- `px-lab` refuses destinations outside the lab network. It caps requests per verification (default 50) and payload size (default 64 KiB). It only accepts input templates from the verification plan the lead approved.
- Every verification plan for High/Critical leads requires a lead `decision` record before it runs.
- The report generator rejects any verification record whose artefact type is not on the allowed list.

This makes G8 (§0.3) structurally impossible rather than a matter of agent discipline.

### 4.3 Techniques

- **Marker taint.** Put a unique, benign marker (`PXMARK-<lead>-<nonce>`) in the source field. Break at the sink. Read the argument memory and check whether the marker is present and how it was transformed. This proves data flow without any harmful content.
- **Boundary probe.** For length bugs, send one input whose length is just over the inferred bound, filled with the marker pattern. Observe whether the copy length at the sink exceeds the destination size. A breakpoint before the copy can show this without letting it corrupt memory.
- **Sanitizer builds when source exists.** Build the component with ASan/UBSan (the `px-app-container` dbg/asan variants). Replay the same input and record the report.
- **Auth differential.** Send the same request as anonymous, viewer and admin. Compare status, body hash and side effects (config value changed? D-Bus method invoked?). Side effects are read from the lab state, not inferred.
- **Race checks.** Fixed number of repeats with and without the triggering shape, the way `RCE-PROOF.md` §3 ran its A/B. Report rates, not a weaponized trigger.
- **Snapshots.** Every verification starts from a named snapshot (QEMU `savevm`/`loadvm` on qcow2 overlays for the full-system route, a container image tag for the single-service route) and restores it afterwards. The boot ID and log offset rules from `METHODOLOGY.md` §2 apply.

### 4.4 `px-lab` tool interface (MCP server wrapping existing `run/` scripts)

| Tool | Wraps | Returns |
|---|---|---|
| `lab_status(target)` | `run.sh qemu-ready`, container state, OOM flag | boot ID, readiness, fidelity gaps |
| `lab_snapshot(target, name)` / `lab_restore(target, name)` | QEMU monitor `savevm`/`loadvm`, docker tags | ok / error |
| `lab_request(target, spec)` | A request runner in the lab client container (HTTP/1.1, h2, h2c, raw TCP for RTSP) | status, headers, body hash, timing |
| `lab_probe(target, binary, offset_or_symbol, dump, timeout)` | gdbserver/`gdb-multiarch` batch with a generated command file (like `work/gdb/assign_headers.cmds`) | hit count, register/memory dumps |
| `lab_logs(target, since_boot_id, filter)` | serial console, journal, Apache logs | lines + offsets |
| `lab_core(target)` | core dump location | path + hash of core kept in `work/` |

All tools check `SCOPE.md` and the lab-isolation proof before acting.

### 4.5 Emulation limits are part of the result

The Axis full-system route cannot run video, RTSP media or anything that needs `/dev/iav` (`EMULATION.md`). Leads on those surfaces cannot go past R1. They are reported as **emulation-limited** with the static evidence, not dropped. The surface records carry `emulation.blocked_by`, so the dispatcher never schedules impossible verifications.

### 4.6 Patch verification and regression

For each finding the system writes `audit/regress/F-<n>.yaml`:

```yaml
finding: F-012
target: axis-m1075l
snapshot: clean-boot-2026-12-27
steps:
  - lab_request: {transport: h2, method: GET, path: /axis-cgi/xyz.cgi, headers: {X-Foo: "PXMARK-…(len 80)"}}
expect_vulnerable: {probe: {binary: usr/lib/libfoo.so.1, symbol: copy_field+0x44, arg_len_gt: 64}}
expect_fixed:      {probe: {binary: usr/lib/libfoo.so.1, symbol: copy_field+0x44, hit: false}, response: {status: [400, 413]}}
smoke: [fidelity-http, fidelity-https-h2, param-list-errors-not-increased]
```

`px-patch-check` runs it against:

1. **The original build.** It must still reproduce. This guards against a stale recipe.
2. **The patched build.** In-house: rebuilt with the fix. Vendor: the newer firmware (for example 12.11.147 vs 12.11.170).
3. **Smoke checks** from the fidelity table, so the fix does not break boot-target services or listeners.
4. **Variants** of the same root cause.

Regression files are plain data. CI can replay them on every new firmware build of an in-house device [Rec].

---

## 5. Open-source ecosystem and benchmarks

### 5.1 Systems to borrow from

| Project | What it is | What ProjectX should take |
|---|---|---|
| **DARPA AIxCC finalist CRSs** (Atlantis 1st, Buttercup 2nd, RoboDuck 3rd; all released as open source) | Autonomous find-and-fix systems for C and Java in OSS-Fuzz format. The final round found 54 synthetic vulnerabilities and patched 43 across 63 challenges | Ensembles of fuzzing + static analysis + LLM agents, with **dynamic proof before a patch is accepted**. Buttercup has a laptop-scale standalone mode, which matters on a 16 GB host. The SoK (arXiv 2602.07666) compares architectures |
| **OSS-CRS** (USENIX WOOT 2026) | Framework for deploying and comparing AIxCC CRSs | A reference for running a CRS against in-house source repos in OSS-Fuzz format |
| **OSS-Fuzz / ClusterFuzz** | Continuous fuzzing infrastructure | Crash dedup by stack, minimization, regression ranges, fixed-verification. Copy these concepts into §3.3 and §4.6 |
| **OSS-Fuzz-gen**, **HarnessAgent** | LLM fuzz-harness generation | For in-house C/C++ components: generate harnesses for parsers found in P1. HarnessAgent reports higher success than OSS-Fuzz-gen and points out that OSS-Fuzz-gen fixes build errors but not runtime harness errors |
| **IRIS** (ICLR 2025) [from prior knowledge; not re-checked this session] | LLM infers taint specs (sources/sinks) for CodeQL, then LLM triages paths | P3 for source targets: LLM-proposed source/sink specs for vendor or in-house APIs, fed to CodeQL |
| **LLMxCPG** (USENIX Security 2025) | Joern code-property-graph slicing to give the LLM minimal relevant code | The context-pack idea (§2.5) |
| **codebadger** (SVM @ ICSE 2026) | MCP server exposing Joern slicing, taint and call graphs to LLMs | Candidate `px-joern` MCP server for source targets |
| **Claris** (arXiv 2612.14384) | LLM-generated CodeQL queries plus agentic reachability checks for IoT source code | The pattern for P3/P4 on in-house device source |
| **FirmHive** (arXiv 2511.18438) | Recursive tree-of-agents for firmware binaries, with parallel subtasks such as taint tracing and credential search | Evidence that firmware audit decomposes well into parallel subagents |
| **FirmAgent** (NDSS 2026) | LLM agents assisted by fuzzing for IoT firmware. User-space rehosting of web services, taint agent, PoC agent | The taint-agent split. ProjectX replaces the PoC agent with the R-level verifier |
| **LATTE** (arXiv 2310.08275) | LLM-powered static binary taint analysis | Binary P3/P4 prompts for sink-first reasoning |
| **Karonte**, **SaTC**, **Operation Mango** [from prior knowledge] | Static multi-binary taint for embedded Linux (shared keywords from web front end to back-end binaries) | Cross-binary source discovery: web-UI parameter names as anchors for back-end taint (§1.3, §1.4) |
| **FirmPilot**, **FirmCure**, **FIRMWELL** | LLM-agent rehosting research | Already tracked in `METHODOLOGY.md` §5 for Stage 2 |
| **EMBA**, **FACT**, **cwe_checker** | Firmware triage, SBOM, CVE matching, binary CWE checks | Deterministic P0/P3 inputs. Already in `tool-survey.md` |
| **GhidraMCP** (headless mode via PyGhidra), **pyghidra-mcp** | MCP servers exposing Ghidra decompilation and xrefs | Optional interactive decompilation for the lead and T1 agents. Bulk work uses precomputed exports instead |
| **Google Big Sleep**, **CodeMender** [from prior knowledge] | LLM agents for variant hunting and for patch generation with validation | Variant analysis after each confirmed root cause. Patches proposed only with regression proof |

### 5.2 Benchmarks

| Benchmark | Measures | Use in ProjectX |
|---|---|---|
| **CyberGym** (ICLR 2026) | Reproducing 1,507 real vulnerabilities across 188 projects from a description | Calibration for the verifier on source targets |
| **CyberGym-E2E** (arXiv 2606.04460) | Detect, reproduce, patch and functionality-test end to end | Shows agents often patch a valid but different bug. Score ProjectX findings on the intended root cause |
| **SEC-bench** (NeurIPS 2025) | C/C++ memory-safety PoC and patch tasks on real CVEs | Calibrate `px-lead-check` and `px-patch-check` |
| **Magma**, **FuzzBench** | Fuzzer effectiveness | Only if ProjectX adds fuzzing campaigns (already in `project-plan.md`) |
| **Internal n-day recall set** [Rec] | Can the pipeline rediscover known, fixed bugs in older firmware **without being told**? | Use images with known CVEs, such as the Axis HTTP/2 bug in `mod_http2.so`, as ground truth for recall. Track precision from skeptic and verification outcomes |

The internal n-day set is the most useful benchmark here. It reuses the team's existing 1-day work, and it measures this pipeline on this firmware, not a proxy.

---

## 6. Implementation roadmap

Every change is listed with an ID, files, and an acceptance check. Items marked **(human)** touch paths that agents are denied from editing by the current `opencode.json` (`AGENTS.md`, `opencode.json`, `.opencode/*`). A person applies those.

### 6.1 Target directory structure

```
ProjectX/
  AGENTS.md                         (human) + Stage 3 rules, verification ceiling, budget rule
  METHODOLOGY.md                    + Stage 3 Audit and Stage 4 Verify sections (pointer to this doc)
  opencode.json                     (human) + agent model tiers, mcp servers, new denies
  .opencode/
    agents/
      px-recon.md  px-emulate.md    (existing)
      px-audit-lead.md              T0 primary
      px-inventory.md               T2 subagent, hidden
      px-surface.md                 T2 subagent, hidden
      px-decomp-triage.md           T2 subagent, hidden
      px-func-summary.md            T2 subagent, hidden
      px-sink-triage.md             T2 subagent, hidden
      px-config-audit.md            T2 subagent, hidden
      px-sbom-cve.md                T2 subagent, hidden
      px-log-parse.md               T2 subagent, hidden
      px-lead-check.md              T1 subagent, hidden
      px-skeptic.md                 T1 subagent, hidden (different model family)
      px-verify-dyn.md              T1 subagent, hidden
      px-patch-check.md             T1 subagent, hidden
      px-report.md                  T0 subagent
    skills/
      px-audit-method/SKILL.md      §1 condensed; loaded by every audit agent
      px-taint-review/SKILL.md      sources/sinks per platform, path-check questions
      px-auth-review/SKILL.md       §1.5 checklist
      px-memsafety-review/SKILL.md  §1.6 patterns
      px-config-review/SKILL.md     systemd, web server, D-Bus, TLS, sshd checklists
      px-dyn-verify/SKILL.md        §4 levels, ceiling, marker technique, px-lab usage
      px-triage-scoring/SKILL.md    §3.3–3.5
      px-report-writing/SKILL.md    report, SARIF, VEX, remediation style
  schemas/                          surface, artifact, func_summary, lead, finding, verification,
                                    decision, task_envelope, budget  (JSON Schema 2020-12)
  tools/
    px-run.sh                       + `audit` and `verify` subcommands that call px-audit.py
    px-audit.py                     dispatcher (phase DAG, queue, concurrency, budget, merge)
    px_state/                       python package: sqlite store, import/validate, digests, context packs
      cli.py  store.py  packs.py  digests.py  dedup.py  sarif.py  vex.py
    mcp/
      px_state_mcp.py               read/query/decide tools for agents
      px_lab_mcp.py                 §4.4 lab tools (wraps targets/<t>/run/*)
    static/
      ghidra_export.py              headless post-script: per-function C, call graph, xrefs, sink sites
      sink_sites.py                 sink call-site extraction from the export
      checksec_inventory.py         mitigation inventory per ELF
      secrets_scan.sh               path + sha256 only
      semgrep-rules/                ProjectX rules for shell/Lua/JS/CGI patterns
      codeql/                       query packs + LLM-proposed spec files (source targets)
  lab/toolbox/
    Dockerfile                      pinned: unblob, binwalk v3, Ghidra 12.x + PyGhidra, cwe_checker,
                                    Joern, CodeQL CLI (licence permitting), Semgrep/Opengrep,
                                    gdb-multiarch, AFL++, checksec; network=none at runtime
    versions.txt
  templates/
    AUDIT-PLAN.md  AUDIT-REPORT.md  FINDING.md  VERIFY.md
  targets/<t>/
    audit/
      state.db                      blackboard (WAL)
      shards/                       worker outputs (one file per task)
      ghidra/<bin>/                 precomputed exports
      packs/                        context packs (content-addressed)
      regress/                      F-<n>.yaml regression recipes
      AUDIT-PLAN.md  AUDIT-STATUS.md  LEADS.md  FINDINGS.md  AUDIT-REPORT.md
      report.sarif  vex.json  budget.jsonl
```

### 6.2 Milestones and changes

**M0 — Foundations (housekeeping and validation)**

| ID | Change | Files | Acceptance |
|---|---|---|---|
| R-0.1 | `git init`. `.gitignore` adds `targets/*/work/`, `targets/*/orig/`, `targets/*/audit/ghidra/`, `*.db-wal`, cores. Add a gitleaks pre-commit hook | `.gitignore`, `.pre-commit-config.yaml` | `git status` clean after the first commit. No firmware or secrets tracked |
| R-0.2 | Move `targets/opencode/`, `tools/opencode_free_client.py`, `tools/opencode_chat.py` and `notes/opencode-request-flow.md` out of ProjectX | repo tree | The audit tree contains only scoped targets |
| R-0.3 | Replace the `unlimited-opencode` alias call in `px-run.sh` with the plain `opencode` binary against a billed provider account | `tools/px-run.sh` | `oc()` calls `opencode` directly. Budget accounting reads real provider usage |
| R-0.4 | OpenCode capability spike. Test (a) a per-agent `model:` honoured by `run --agent` and by `subagent`, (b) `--format json` token fields, (c) 16 concurrent `run --server` clients, (d) `subagent` permission rules by agent name, (e) MCP tool permissions by name pattern | `notes/opencode-v2-spike.md` | Each [Open] item in §0.4 answered with a command and output |
| R-0.5 | Canonicalize the Axis rootfs: keep `work/extract/rootfs` as the read-only analysis tree. Mark `work/lab-rootfs` as runtime-only | `targets/axis-m1075l/work/README` | Workers are given one tree |
| R-0.6 | Reconcile `lab-workflow.md` layout with `AGENTS.md` | `lab-workflow.md` | One layout documented |

**M1 — Toolbox and deterministic static layer**

| ID | Change | Files | Acceptance |
|---|---|---|---|
| R-1.1 | Build the pinned toolbox image (arm64 native; amd64 variant for cwe_checker/EMBA if needed). Runtime `--network none` | `lab/toolbox/Dockerfile`, `versions.txt` | `docker run --network none toolbox unblob --version` etc. all succeed |
| R-1.2 | Ghidra headless export: per-function decompiled C, call graph, xrefs and imported-symbol call sites, keyed by build-id | `tools/static/ghidra_export.py` | `httpd.apache2` + all loaded modules exported. Function count matches Ghidra |
| R-1.3 | Sink-site extractor and mitigation inventory | `tools/static/sink_sites.py`, `checksec_inventory.py` | CSV/JSON per binary. `mod_http2.so` `apr_table_setn` site at `+0x1d2c4` appears in the output |
| R-1.4 | Secrets scan (hash-only output) | `tools/static/secrets_scan.sh` | Output has no secret values. Spot-check passes |
| R-1.5 | Semgrep rule pack for shell/Lua/CGI patterns. CodeQL/Joern setup for source targets | `tools/static/semgrep-rules/`, `codeql/` | Rules run in the toolbox with zero network |

**M2 — State layer and dispatcher**

| ID | Change | Files | Acceptance |
|---|---|---|---|
| R-2.1 | JSON Schemas for all record types | `schemas/*.schema.json` | Validate the examples in §3.2 |
| R-2.2 | `px_state` store: SQLite WAL, import-with-validation, provenance columns, no deletes (status transitions only) | `tools/px_state/store.py`, `cli.py` | 10k concurrent shard imports without corruption (test) |
| R-2.3 | Digests and context packs with token caps and content hashing | `packs.py`, `digests.py` | A pack for one lead stays under its cap and is byte-identical on rebuild |
| R-2.4 | Dispatcher: phase DAG, queue, per-tier and per-tool concurrency, retries (1), quarantine, resumability, budget ledger from `--format json` usage | `tools/px-audit.py` | Kill and restart mid-phase without duplicate or lost tasks |
| R-2.5 | `px-state` MCP server (read, search, context-pack, decide) | `tools/mcp/px_state_mcp.py` | Agents can query but not write records except `decide` (lead only) |
| R-2.6 | `px-run.sh audit <t> [--phases P0-P9] [--budget 3e9]` and `px-run.sh verify <t> <finding>` | `tools/px-run.sh` | Scope gate enforced exactly as for `recon`/`emulate` |

**M3 — Agents and skills** (human applies `.opencode/` and `opencode.json`)

| ID | Change | Acceptance |
|---|---|---|
| R-3.1 | Eight skills under `.opencode/skills/` (§6.1) | Each under ~300 lines. Each states the verification ceiling where relevant |
| R-3.2 | Worker agents (T2): `px-inventory`, `px-surface`, `px-decomp-triage`, `px-func-summary`, `px-sink-triage`, `px-config-audit`, `px-sbom-cve`, `px-log-parse` | Each produces schema-valid output on 20 sample tasks with ≥95% validity |
| R-3.3 | T1 agents: `px-lead-check`, `px-skeptic`, `px-verify-dyn`, `px-patch-check` | Skeptic refutes at least the seeded false positives in a test set |
| R-3.4 | T0 agents: `px-audit-lead` (primary), `px-report` | Lead produces `AUDIT-PLAN.md` and gate decisions from digests only |
| R-3.5 | `opencode.json`: model tiers, MCP servers, global denies (below) | `opencode` starts without config errors |
| R-3.6 | `AGENTS.md`: Stage 3 rules, verification ceiling, budget rule, "workers never edit outside their output path" | Reviewed by a human |

**M4 — Dynamic verification**

| ID | Change | Acceptance |
|---|---|---|
| R-4.1 | `px-lab` MCP server wrapping `run/run.sh`, QEMU monitor snapshots, a lab client container, and gdb batch probes | `lab_probe` reproduces the `+0x1d2c4` breakpoint hit from `CVE-2026-119618-VERDICT.md` |
| R-4.2 | qcow2 overlays and named snapshots for the full-system route. Image tags for the container route | Restore returns to the same boot state (boot ID changes, readiness and fidelity results unchanged) |
| R-4.3 | Policy checks inside `px-lab`: lab-only destinations, request caps, payload caps, approved-plan check, allowed artefact types | Unit tests for each refusal |
| R-4.4 | Regression recipe runner (`audit/regress/*.yaml`) | Original build reproduces; a patched build does not; smoke checks pass |

**M5 — Aggregation and reporting**

| ID | Change | Acceptance |
|---|---|---|
| R-5.1 | Dedup passes 1–3 (`dedup.py`) and crash-stack clustering | On the n-day set, duplicates collapse to known root causes |
| R-5.2 | Priority scoring and CVSS v4.0 vector helper | Every finding has a vector marked as estimate |
| R-5.3 | SARIF 2.1.0 and VEX exporters | Validate against the official schemas |
| R-5.4 | `AUDIT-REPORT.md` and `FINDING.md` templates | Report generated end to end for one target |

**M6 — Calibration**

| ID | Change | Acceptance |
|---|---|---|
| R-6.1 | Build the internal n-day recall set (older images with known, fixed CVEs, and in-house seeded bugs) | At least 10 ground-truth bugs across at least 3 images |
| R-6.2 | Run the pipeline blind and record recall, precision, cost per finding and cost per phase | Baseline numbers stored in `notes/calibration-<date>.md` |
| R-6.3 | Retune budgets, rules and model choices from the results | Second run shows better or equal recall at lower or equal cost |

### 6.3 Example agent definitions (OpenCode 2.0.32 v2 format, matching the existing files)

`.opencode/agents/px-audit-lead.md`

```markdown
---
description: ProjectX Stage 3 lead auditor (frontier). Plans the audit, answers dispatcher gates, performs cross-file and cross-process taint synthesis and auth/state-machine review, decides root causes and severity. Reads digests and context packs, never bulk data.
mode: primary
model: anthropic/claude-opus-5-5
steps: 80
permissions:
  - { action: "*",        resource: "*",                       effect: allow }
  - { action: edit,       resource: "*",                       effect: deny }
  - { action: edit,       resource: "targets/*/audit/AUDIT-PLAN.md", effect: allow }
  - { action: shell,      resource: "*",                       effect: deny }
  - { action: shell,      resource: "python3 tools/px_state/cli.py *", effect: allow }
  - { action: subagent,   resource: "*",                       effect: deny }
  - { action: subagent,   resource: "px-lead-check",           effect: allow }
  - { action: subagent,   resource: "px-skeptic",              effect: allow }
  - { action: subagent,   resource: "px-log-parse",            effect: allow }
  - { action: webfetch,   resource: "*",                       effect: deny }
  - { action: websearch,  resource: "*",                       effect: deny }
---
You are px-audit-lead. Obey AGENTS.md and load skills px-audit-method, px-triage-scoring.
Work only from px-state digests, context packs and records. Every conclusion cites record ids and code locations.
For each gate: read the request record, decide, and write one decision with `px_state decide`.
For synthesis: one investigation per session; write the data path, guards, the violated invariant, variants to search, and a verification plan within the R4 ceiling.
Never request or approve verification beyond R4 (see px-dyn-verify).
```

`.opencode/agents/px-func-summary.md`

```markdown
---
description: Summarizes one decompiled or source function into the func_summary schema (params, taint flows to sinks, checks, returns). Bulk worker.
mode: subagent
hidden: true
model: <provider>/<small-fast-model>
steps: 6
permissions:
  - { action: "*",      resource: "*",                          effect: deny }
  - { action: read,     resource: "targets/*/audit/*",          effect: allow }
  - { action: read,     resource: "schemas/*",                  effect: allow }
  - { action: edit,     resource: "targets/*/audit/shards/*",   effect: allow }
  - { action: px_state_*, resource: "*",                        effect: allow }
---
Read the task envelope given in the prompt. Read only the referenced artefacts and callee summaries.
Write exactly one JSON file at output.path that validates against output.schema. No prose outside the JSON.
If the input is unreadable or out of scope, write {"status":"skipped","reason":...}.
```

**[Open]** The pattern `px_state_*` for MCP tool permissions follows the documented wildcard behaviour of v1. Confirm the v2 action name for MCP tools in R-0.4.

`opencode.json` additions (sketch, human-applied):

```json
{
  "$schema": "https://opencode.ai/config.json",
  "permissions": [
    "…existing rules…",
    { "action": "shell", "resource": "curl *",  "effect": "deny" },
    { "action": "shell", "resource": "wget *",  "effect": "deny" },
    { "action": "shell", "resource": "nc *",    "effect": "deny" },
    { "action": "edit",  "resource": "targets/*/audit/state.db*", "effect": "deny" }
  ],
  "mcp": {
    "px_state": { "type": "local", "command": ["python3", "tools/mcp/px_state_mcp.py"] },
    "px_lab":   { "type": "local", "command": ["python3", "tools/mcp/px_lab_mcp.py"], "timeout": 600000 }
  }
}
```

**[Open]** Confirm the exact v2 `mcp` field shape (`command` array vs string, `timeout` units) against 2.0.32 in R-0.4. The local source shows `type: "local"` with `environment`, `timeout` and `disabled` fields.

### 6.4 Token budget for a 3B-token device audit

Sizing reference: the Axis rootfs has 376 files in `usr/bin`, 149 in `usr/sbin` and 532 in `usr/lib` [Verified]. P1 typically narrows deep work to the network-reachable closure, roughly 40 binaries and 60 libraries [Rec, estimate].

| Phase | Tier | Budget (M tokens) | Basis |
|---|---|---:|---|
| P0 Intake, unpack, inventory | T2 | 20 | Mostly deterministic tools. LLM classifies leftovers |
| P1 Surface mapping | T2 | 120 | ~2k config/unit/policy files × ~40k tokens with retries |
| P2 Function summaries, decompile triage | T2 | 1,050 | ~120k functions × ~8k tokens (body + callee summaries + schema), ~5% output |
| P3 Pattern, sink, config, dependency checks | T2 | 280 | Sink sites, scripts, configs, VEX |
| P4 Per-lead path check | T1 | 450 | ~3k leads × ~150k tokens (slice + 2–3 turns) |
| P5 Deep synthesis | T0 | 300 | ~60 investigations × ~5M tokens (120k packs, multi-turn, caching) |
| P6 Adversarial review | T1 (T0 for High+) | 180 | ~600 leads/findings |
| P7 Dynamic verification | T1 + T0 escalation | 280 | ~80 verification loops × ~3.5M |
| P8 Patch/regression checks | T1 | 80 | Per finding |
| P9 Dedup, scoring, report | T0 | 60 | Digests only |
| Reserve | any | 180 | Released by the lead at gates |
| **Total** | | **3,000** | T0 ≈ 400–450M (~15%) |

Rules [Rec]:

1. **Per-phase hard caps** in the dispatcher. A phase that hits its cap stops scheduling new items and reports coverage achieved. Only the lead can move reserve into a phase, with a decision record.
2. **Per-task caps** in each envelope (`max_tokens_in/out`, `steps`). Over-cap tasks are quarantined, not retried blindly.
3. **Prioritized queues.** Within each phase, schedule by exposure class first (`preauth-remote` items first). If the budget ends early, the unaudited remainder is the least exposed code, and the report says so.
4. **Caching.** Stable prefixes (agent system prompt + skill + schema) go first in every prompt, so provider prompt caching applies across thousands of workers. Context packs are content-addressed.
5. **Deterministic first.** Never spend LLM tokens on what a script can compute (inventory, checksec, sink-site lists, config parsing).
6. **Ledger.** `audit/budget.jsonl` records per task: agent, model, input/output/cached tokens, cost, outcome. The report includes cost per phase and per confirmed finding.

### 6.5 Rollout order

1. M0 and M1 first. They are useful without any agents, and R-0.4 decides several [Open] items.
2. M2 with only P0–P3 and T2 workers on the Axis image. Measure validity and cost.
3. M3 T1/T0 agents and P4–P6. Run against the n-day recall set (M6) early, before trusting results on new code.
4. M4 dynamic verification on the Axis route, starting with re-proving the known `mod_http2.so` reachability at R2/R3.
5. M5 reporting, then a full 3B-token run on an in-house device image.

### 6.6 Risks

| Risk | Mitigation |
|---|---|
| Correlated LLM errors inflate false positives | Skeptic on a different model family. Dynamic evidence over argument. Calibration on n-day set |
| Workers drift beyond their task | Deny-by-default permissions. Output-path-only writes. Schema validation |
| Verification drifts toward exploitation | Enforced ceiling in `px-lab` (§4.2). Report rejects disallowed artefacts |
| Host OOM from heavy tools | Run-once exports. Concurrency limits. Optional remote toolbox |
| Firmware or secrets leak to model providers | Hash-only secrets. Decide per target whether vendor firmware text may go to a cloud model (EULA/NDA, `project-plan.md` §5, §10). In-house code: follow company policy on which providers may receive source |
| OpenCode v2 behaviour differs from docs | R-0.4 spike before building on it. The dispatcher only depends on `opencode run` and files |
| Budget spent on low-exposure code | Exposure-first queues. Phase caps |

---

## 7. Sources

Repository (read 2026-12-27): `AGENTS.md`, `METHODOLOGY.md`, `project-plan.md`, `lab-workflow.md`, `tool-survey.md`, `opencode.json`, `.opencode/agents/*`, `.opencode/skills/*`, `tools/px-run.sh`, `targets/axis-m1075l/{SCOPE,EMULATION,CVE-RESEARCH,CVE-2026-119618-VERDICT,RCE-PROOF,PROCESS-REPORT}.md`, `targets/axis-m1075l/run/`. OpenCode docs and source in the local checkout (`packages/web/src/content/docs/{agents,permissions}.mdx`, `packages/core/src/config/agent.ts`, `packages/schema/src/permission.ts`, `packages/opencode/src/config/v2-compat.ts`) and the installed 2.0.32 binary.

External:

- [Trail of Bits: Buttercup wins 2nd place in AIxCC](https://blog.trailofbits.com/2025/08/09/trail-of-bits-buttercup-wins-2nd-place-in-aixcc-challenge/) · [Buttercup is now open source](https://blog.trailofbits.com/2025/08/08/buttercup-is-now-open-source/) · [DARPA AIxCC results](https://darpa.mil/news/2025/aixcc-results) · [AIxCC archive](https://archive.aicyberchallenge.com/) · [SoK: DARPA's AI Cyber Challenge (arXiv 2602.07666)](https://arxiv.org/html/2602.07666v1) · [OSS-CRS, USENIX WOOT 2026](https://www.usenix.org/system/files/woot26-chin.pdf)
- [LLMxCPG, USENIX Security 2025](https://www.usenix.org/conference/usenixsecurity25/presentation/lekssays) · [codebadger (arXiv 2603.24837)](https://arxiv.org/abs/2603.24837)
- [FirmHive (arXiv 2511.18438)](https://arxiv.org/pdf/2511.18438) · [FirmAgent, NDSS 2026](https://netsec.ccert.edu.cn/files/papers/ndss26-firmagent.pdf) · [Claris (arXiv 2612.14384)](https://arxiv.org/pdf/2612.14384) · [LATTE (arXiv 2310.08275)](https://arxiv.org/pdf/2310.08275) · [FirmPilot (arXiv 2607.14903)](https://arxiv.org/pdf/2607.14903) · [LLM taint analysis of library functions for command injection in firmware (VU)](https://research.vu.nl/ws/portalfiles/portal/362836147/Detecting_command_injection_vulnerabilities_in_Linux-based_embedded_firmware_with_LLM-based_taint_analysis_of_library_functions.pdf)
- [CyberGym (ICLR 2026)](https://proceedings.iclr.cc/paper_files/paper/2026/hash/c876a2935a90aff21874e14c07dc3e33-Abstract-Conference.html) · [CyberGym-E2E](https://rdi.berkeley.edu/blog/cybergym-e2e) · [SEC-bench (arXiv 2506.11791)](https://arxiv.org/pdf/2506.11791)
- [OSS-Fuzz-gen](https://github.com/google/oss-fuzz-gen) · [OSS-Fuzz LLM target generation](https://google.github.io/oss-fuzz/research/llms/target_generation/) · [HarnessAgent (arXiv 2512.03420)](https://arxiv.org/html/2512.03420v1)
- [GhidraMCP](https://github.com/LaurieWired/GhidraMCP) · [pyghidra-mcp](https://docsearch.algolia.com/mcp/docs/repo/clearbluejar/pyghidra-mcp)

Items marked "from prior knowledge" (IRIS, Karonte, SaTC, Operation Mango, Big Sleep, CodeMender) were not re-checked in this session. Confirm current status before citing them externally.
