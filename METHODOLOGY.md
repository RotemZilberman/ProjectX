# ProjectX Methodology — "Emulate the surface first"

For the implemented project evidence workflow, see the [ProjectX guide](README.md) and [current gaps](WHAT_LEFT_FOR_FULL_PIPLINE.md). `tools/px-run.sh pipeline` runs both agent stages below and then reviews their records. The `run` command reviews saved records without invoking the agents.

> **Core rule:** before looking for any vulnerability, make the target **run in our lab and be debuggable live**.
> If we can't run it and attach a debugger to it, we can't verify anything. Everything else waits until then.

All work is done by AI agents (opencode with models from the free catalog), driven by skills and templates rather than fixed scripts.
A human supplies the target name and the authorization. The agents do the research, the emulation work and the write-ups.

```
 Human: target name + SCOPE.md (authorization)
        │
        ▼
 ┌──────────────────────────────┐     ┌──────────────────────────────────────────────┐
 │ STAGE 1 — RECON  (~5 min AI) │ ──▶ │ STAGE 2 — EMULATE + DEBUG (AI, iterative)     │
 │ agent: px-recon              │     │ agent: px-emulate   (loops until RUNNING or   │
 │ out:   RECON.md              │     │                      BLOCKED_NEEDS_HUMAN)     │
 │  • product, versions, arch   │     │ out:   EMULATION.md  (how it runs, why)       │
 │  • firmware / source origin  │     │        ATTEMPTS.md   (every try, every fix)   │
 │  • CVE history + patches     │     │        DEBUG.md      (how to debug it live)   │
 │  • prior research, GPL code  │     │        run/          (reproducible launcher)  │
 │  • encryption? keys public?  │     └──────────────────────────────────────────────┘
 └──────────────────────────────┘                     │
                                                      ▼
                       STAGE 3 — AUDIT + PROVE ─▶ PROOF PACKAGE ─▶ DISCLOSURE
                       guide: docs/AUDITING.md         (a person decides and sends)
```

---

## 0. Gate: scope before anything

The agent does nothing until `targets/<target>/SCOPE.md` exists, the user has filled it in (template in `templates/SCOPE.md`), and it states the basis for authorization: you own the device, written permission, a VDP or bug-bounty scope, or open-source code tested locally.
**[Verified]** Legal background is in `project-plan.md` §7 (DOJ good-faith policy, DMCA §1201 exemption). Both assume lawful acquisition and good-faith, non-harmful research.

## 1. Stage 1 — Recon (time-boxed, ~5 minutes of agent time)

**Goal:** know what we're dealing with before trying to run it.

| Collect | Why it matters for emulation |
|---|---|
| Exact product / model / hardware revision, latest + historic firmware versions | Choose the version to study; spot hardware variants |
| SoC / CPU arch / endianness / kernel version (from FCC IDs, OpenWrt wiki/ToH, teardown posts, GPL tarball) | Picks the QEMU machine, kernel and toolchain |
| Where the firmware comes from: vendor download page, GPL source release, update server URLs published in docs | Legitimate acquisition. GPL tarballs often contain the kernel config and patched sources |
| Known CVEs + advisories + patches/diffs (NVD, vendor PSIRT, GitHub advisories, exploit-free write-ups) | Shows which services are historically weak and what has already been found |
| Prior public research (blogs, conference talks, theses, EMBA/FirmAE issue threads for this model) | Others may already have solved boot problems |
| Is the image encrypted or signed? Is any public decryption method documented? | Decides whether Stage 2 can start right away or needs the decrypt skill |
| For software: repo, build system, release tags, Dockerfiles, CI configs, existing fuzz harnesses (OSS-Fuzz) | Fastest route to a running, debuggable build |

**Output:** `RECON.md` (template in `templates/RECON.md`): facts with links, unknowns listed explicitly, and a recommended emulation strategy.

## 2. Stage 2 — Emulate the surface (AI-driven, iterative)

### 2.1 Pick the strategy (decision tree)

```
Is it source code / a normal Linux app?
 └─ yes → px-app-container: Docker image of the matching distro, build from source with -g (and an ASan
          variant), run the real service with its real config. Done in minutes.
Firmware image?
 ├─ encrypted?  → px-firmware-decrypt (public, documented methods only; else BLOCKED_NEEDS_HUMAN)
 ├─ Linux-based (has kernel + rootfs)?
 │    1. Map the surface (px-map): every component that takes part, for example in SIP → SURFACE.json
 │    2. Run exactly those components together from the shipped files (container, or chroot + qemu-user)
 │    3. Add what they turn out to need. Mock missing hardware, cloud and unrelated services
 │    4. Full system (FirmAE / EMBA / QEMU) only if a component depends on the kernel
 └─ RTOS / bare-metal → out of scope for now (note it in RECON.md; future: Fuzzware/HALucinator-style)
```

### 2.2 The AI fix loop (the heart of Stage 2)

Firmware is built to boot on **its own board**. In an emulator it usually fails somewhere, and the agent's job is to find out *why* and fix the environment, never the vulnerable code paths.

```
 run ─▶ observe (serial log, strace, qemu -d, process list, open ports)
  ▲          │
  │          ▼
  │     hypothesis: "httpd exits because nvram_get('lan_ipaddr') returns NULL"
  │          │   evidence from REVERSING: Ghidra/radare2 on the failing binary, strings, init scripts
  │          ▼
  └── fix (smallest change) ─ record in ATTEMPTS.md (what, why, result)
```

Typical failure classes the agent must recognise (details in `px-firmware-rehost`):

| Symptom | Usual root cause | Typical fix (environment only) |
|---|---|---|
| Kernel panic / no init | Wrong machine/kernel, missing rootfs driver | Use a FirmAE/EMBA prebuilt kernel for the arch; correct `root=` |
| Daemon exits immediately | NVRAM / config store missing (libnvram, `/dev/mtd*`, `/tmp/nvram`) | Emulated NVRAM (FirmAE's libnvram) seeded with defaults pulled from the firmware |
| Hangs waiting on hardware | `/dev/gpio`, watchdog, switch chip ioctls, LED daemons | Stub the device/ioctl, disable the non-target daemon in init |
| Network service not reachable | Interface names (eth0/br0/vlan), IP config, firewall | Set interfaces/IP as the init scripts expect |
| "Board check" / hardware ID mismatch | Reads MAC, serial or board ID from flash | Provide expected values in emulated flash/NVRAM |
| Web UI 500 / blank | Missing `/var` files, `/tmp` layout, time | Re-create the runtime files the init scripts would create |

**Principle:** every fix comes with evidence (log line + disassembly or script reference) and is minimal and reversible. Fixes go in `run/patches/`; the original image is never modified.

### Reproducible boot diagnosis (lessons from `axis-m1075l/PROCESS-REPORT.md`)

1. Before reading an old error, check the VM/container state, exit code and OOM flag. Give each
   run a fresh log boundary and boot ID. A live port relay can outlive a dead guest; a log match
   from an earlier boot is not evidence for this boot.
2. Follow the firmware's own boot chain and signed metadata. Read the boot image, device tree,
   rootfs integrity table, init scripts and unit dependency graph before guessing flash layout
   or startup order. Keep the original rootfs byte-identical wherever possible.
3. Measure readiness separately from reachability. Query the product's readiness API/state;
   HTTP 200 may still mean `ready=no`. On systemd, inspect `Progress`, `NJobs`, `list-jobs`
   and `--failed`: the running job that blocks startup may not be a failed unit.
4. Classify the first cause: missing kernel feature, vendor-only service/PTA, factory datum,
   device/SoC interface, or build error. Use logs, syscall tracing and reverse engineering of
   the caller and vendor handler. Distinguish a fixable lab omission from an absent physical
   sensor, secure element or DSP.
5. Fix at the boundary: add kernel features from the firmware's `modules.builtin`/`.ko`
   inventory, mock a missing interface with its real command/return shape, or provision lab
   identity through the firmware's own tools. Check the build actually embeds the requested
   key/config; do not mistake a wrong build variable for a signature barrier. A diagnostic
   stand-in (for example tmpfs in place of a vendor filesystem) is not a fidelity result.
6. Rebuild or bind-mount any edited launcher that was copied into a Docker image. Make each
   build fail if a required artifact or kernel option is missing. Limit build jobs to available
   memory, then inspect the effective guest command line on the next boot.
7. Test one change at a time. Log the hypothesis, change, result and remaining deviations in
   `ATTEMPTS.md` before ending the iteration. Update the fidelity table and debugger recipe.

**Stop conditions**
- `RUNNING_VERIFIED`: **every component of the surface runs together**. Handlers are the unchanged shipped files, support parts run or have a mock, a normal request passes through all handlers, and gdb hits a breakpoint in each on a real request. One answered page is not enough.
- `BLOCKED_NEEDS_HUMAN`: no public decryption method found, the hardware is truly required, the scope is unclear, or the iteration budget is used up. ATTEMPTS.md then explains exactly what was tried.

### 2.3 DEBUG.md — live debugging is a required output, not an extra

`DEBUG.md` (template in `templates/DEBUG.md`) must let a human or a later agent, within 5 minutes:
1. Start the target from scratch (one command).
2. Attach gdb to the **live target process**, inside the emulated system via gdbserver or on a qemu-user `-g` stub.
3. Trace syscalls (`strace -f`) and library calls where possible.
4. **Correlate with source:** match the firmware binary to the open-source component it comes from (GPL tarball or upstream at the matching version), build that source with symbols, and map firmware functions to source functions via Ghidra (function matching / version tracking).
5. Know the gotchas: stripped binaries, forking daemons (`set follow-fork-mode`), watchdog restarts, procd/init respawning, ASLR on or off.
6. Collect crashes: core dumps enabled, where they land, how to get them out of the emulator.

## 3. How the AI runs

| Piece | File |
|---|---|
| Project rules every agent obeys (scope gate, safety, layout) | `AGENTS.md` |
| Stage 1 agent | `.opencode/agents/px-recon.md` |
| Mapping agent | `.opencode/agents/px-map.md` |
| Stage 2 agent | `.opencode/agents/px-emulate.md` |
| Know-how loaded on demand | `.opencode/skills/px-*/SKILL.md` |
| Output templates | `templates/*.md` |
| Runner (full pipeline, time box, iteration loop) | `tools/px-run.sh` |
| Permissions (deny scanning, sudo, pushes, etc.) | `opencode.json` |

Each iteration of the emulate loop is a fresh `opencode run` that reads `EMULATION.md` and `ATTEMPTS.md` first. State lives in files, not in the model's context, so runs can last hours across many iterations and any model can continue another model's work.

## Stage 3 — Audit and prove

Follow the [audit guide](docs/AUDITING.md). Cheap checks run first: is the code shipped, started and connected? Models see it only after that. A lead becomes `verified` only when our own runner shows its effect end to end on the shipped files (R5), with controls and repeats, and the debugger saw our input at the flawed line. See [what counts as success](docs/AUDITING.md#what-counts-as-success).

A `campaign` runs all stages for days. Every lead is tried on the running emulator: an agent sets breakpoints, reads what the live process did, corrects its plan and tries again. See [unattended proofs](docs/AUDITING.md#unattended-proofs).

## 4. Safety boundaries (built into the agents)
- Only targets with a valid `SCOPE.md`. Everything runs in the isolated lab: the emulated network has no route out.
- No scanning, probing or logging into anything outside the lab: vendor clouds, update servers and real devices are off limits.
- Firmware comes only from legitimate public sources (vendor site, GPL releases) or the user's own device.
- Decryption only via documented, public methods (vendor-provided transition images, published research, the vendor's own GPL code). No attacks on vendor infrastructure or secure elements. If no public method exists, stop and ask the human.
- Stage 2 ends at "running and debuggable". No exploit development happens in these flows.

## 5. Tool notes for Stage 2 (Dec 2026)
- **FirmAE**: still the reference automated full-system emulator. Unmaintained, so expect to patch it (Ubuntu 22.04 Docker recommended; x86-64 host or amd64 container).
- **EMBA**: actively maintained; its system-emulation module carries the FirmAE approach forward and reports ~95% success on its test set (2.0). Try it in parallel with FirmAE.
- **Greenhouse** (USENIX Sec '23): single-service user-space rehosting, 39.7% of 7,140 images. Use it as the fallback approach.
- **Pandawan** (USENIX Sec '24): full user+kernel rehosting, building on FirmSolo.
- **LLM-agent rehosting (2025–26, research):** FirmPilot (multi-agent environment recovery), FirmCure, FIRMWELL (NDSS '26). These show that AI-driven fix loops are the current direction. **[Open]** Code availability and maturity not yet checked; evaluate before adopting.
- Sources in `sources.md` §"Stage 2 additions".
