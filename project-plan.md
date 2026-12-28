# ProjectX — Project Plan

*Defensive vulnerability research on software and firmware you own or are explicitly authorized to assess.*
Drafted 2026-12-02. Status: **planning, nothing tested yet.** No targets have been supplied or confirmed in scope.

**Labels used in all ProjectX files**

| Tag | Meaning |
|---|---|
| **[Verified]** | Checked against a source linked in `sources.md` during this session |
| **[Rec]** | Recommendation / judgement call. Reasonable people may choose differently |
| **[Open]** | Open question you need to answer (often with a lawyer or the vendor) |

---

> **Update 2026-12-02:** the working method is now defined in [`METHODOLOGY.md`](METHODOLOGY.md) (AI-driven Stage 1 Recon → Stage 2 Emulate + Debug). Phases below remain as long-term scope.

## 1. Mission

Find real, reproducible security defects in authorized software and firmware. Confirm them with the minimum proof needed. Report them to the vendor or maintainer through coordinated vulnerability disclosure (CVD), so that fixes ship before details become public.

**Out of scope for the whole project:** exploit development beyond what proves a bug exists, weaponization, attacks on third-party systems or production services, scanning networks you don't own, detection evasion, and any work on devices that real users rely on.

## 2. Proposed scope (phased)

**[Rec]** Start narrow. Firmware research gets expensive fast once hardware debugging and RTOS rehosting come in.

| Phase | Target class | Example of an acceptable target | Why this order |
|---|---|---|---|
| **0. Lab & process** (weeks 1–3) | Toolchain only | Intentionally vulnerable training images, CTF firmware, your own test builds | Prove the workflow, notes and isolation before touching real targets |
| **1. Open-source userland** (weeks 4–10) | Parsers, network daemons, libraries you can build from source | An OSS project with a published `SECURITY.md`, or code you wrote | Source available, sanitizers work, fuzzing is cheap, maintainers have clear channels |
| **2. Embedded Linux firmware you own** (weeks 8–16) | Router/IoT images for devices you bought and keep off-network | A consumer router you own, analysed from the vendor's public firmware download | Static analysis plus emulation; the vendor usually has a PSIRT |
| **3. (Optional) Bare-metal / RTOS** (later) | Microcontroller firmware | Dev boards, your own products | Hardest to rehost. Do it only once Phases 1–2 are producing results |

**Authorization rule [Rec]:** a target enters scope only when a signed or written record exists in `scope/` (see `lab-workflow.md` §1). Owning a device lets you analyse your copy. It does **not** authorize testing the vendor's cloud services, update servers, or other users' devices.

## 3. Goals and success criteria

| Goal | Success criterion (measurable) |
|---|---|
| Working isolated lab | Lab rebuilt from scratch with written notes in under 1 day; network egress from analysis VMs blocked by default and confirmed |
| Reproducible process | Every finding has a scope record, environment hash or version, input file, and replay steps that a second person can follow |
| Real findings | ≥1 confirmed, previously unreported defect reported to a maintainer within 6 months **[Rec — a realistic target, not a guarantee]** |
| Responsible disclosure | 100% of findings go through CVD, and none goes public before a fix ships or the agreed deadline passes |
| Low false-positive rate | Every report includes a minimal reproducer. Nothing goes out on scanner output alone |
| Learning output | Internal write-ups of methods (no exploit code) after each disclosure closes |

## 4. Required expertise

| Area | Needed for | Level |
|---|---|---|
| C/C++ memory-safety bug classes (CWE-787, -416, -125, -190, -78) | Triage of everything | Core |
| Linux internals, build systems (make/CMake/autotools) | Building harnesses, sanitizers | Core |
| Reverse engineering (Ghidra) and at least one ISA (ARM, MIPS) | Phase 2+ | Core |
| Fuzzing harness design | Phase 1+ | Core |
| Embedded Linux boot and filesystems (U-Boot, SquashFS, UBI, BusyBox) | Phase 2 | Intermediate |
| Hardware interfaces (UART, JTAG/SWD, SPI flash) | Phase 3 only | Optional |
| Technical writing; CVSS/CWE classification | Reports | Core |
| Legal / disclosure norms | Every phase | Awareness, plus access to counsel |

## 5. Lab equipment & compute

| Item | Purpose | Notes |
|---|---|---|
| Dedicated Linux workstation **or** a VM on your Mac (UTM/Parallels) running Ubuntu LTS (x86-64) | Main analysis host | **[Rec]** Most firmware tools (EMBA, FirmAE, AFL++ QEMU mode) assume x86-64 Linux; Apple Silicon needs x86 emulation or a remote x86 box for some of them |
| 32–64 GB RAM, 8+ cores, 1 TB SSD | Fuzzing and emulation are memory- and CPU-heavy | EMBA full scans can take hours **[Rec]** |
| Separate, air-gapped or VLAN-isolated network segment | Emulated and physical targets | No route to the internet or your home LAN by default |
| Snapshotting hypervisor | Revert after every session | — |
| (Phase 3) USB-UART adapter, SWD/JTAG probe, SOIC clip + SPI reader, logic analyser, bench PSU | Hardware debug of owned devices | Optional; ~US$150–400 for entry-level kit **[Rec — rough estimate]** |
| Optional cloud burst (spot VMs) | Long fuzzing campaigns on **open-source** targets only | Never upload vendor-confidential firmware or NDA material to cloud services without checking the licence/NDA first **[Open]** |

## 6. Datasets

| Dataset | Use | Caveat |
|---|---|---|
| Vendor-published firmware for devices you own | Phase 2 targets | Check the EULA. Redistribution is usually prohibited, so keep copies private |
| OSS project source + their existing fuzz corpora (e.g. OSS-Fuzz projects) | Phase 1 seeds | Check whether the project is already continuously fuzzed. If it is, avoid duplicate low-value reports |
| Benchmark suites (e.g. Magma, FuzzBench targets) | Validating your fuzzing setup | Training/benchmark use only |
| Public CVE/NVD and vendor advisories | Variant analysis, avoiding duplicates | — |

## 7. Legal, ethical and disclosure requirements

> **Not legal advice.** You appear to be based in Israel (inferred, not confirmed). The verified items below are mostly US/EU, so get local counsel on §7.4.

### 7.1 Verified facts
- **[Verified]** US DOJ (May 19, 2022) revised its CFAA charging policy: federal prosecutors should decline to prosecute *good-faith security research*, defined as access "solely for purposes of good-faith testing, investigation, and/or correction of a security flaw or vulnerability" and done to avoid harm. The policy binds only federal prosecutors. It does **not** cover state law or civil suits, and it doesn't protect research used for extortion.
- **[Verified]** US Copyright Office 9th triennial §1201 rule (effective 2024-10-28) renewed the exemption for circumventing access controls on computer programs for good-faith security research. A 10th triennial proceeding started 2026-06-09. Read the operative conditions in the Federal Register text before relying on it.
- **[Verified]** EU Cyber Resilience Act: *manufacturers'* reporting obligations for actively exploited vulnerabilities apply from 2026-09-11 via ENISA's Single Reporting Platform. The main obligations follow from 2027-12-11. This affects how EU vendors handle your reports. It does not put new duties on you as a researcher.
- **[Verified]** ISO/IEC 29147 (disclosure) and ISO/IEC 30111 (handling) are the international standards vendors use. ISO/IEC TR 5895:2022 covers multi-party CVD.
- **[Verified]** CERT/CC publishes a CVD guide and acts as a coordinator. Its default is to plan publication 45 days after first attempted vendor contact, adjustable by negotiation.
- **[Verified]** disclose.io provides open (CC0) safe-harbor policy templates. Check whether a target's VDP uses them.

### 7.2 Ethical rules for ProjectX [Rec]
1. Written authorization or ownership before any analysis. Respect EULA/NDA limits, or get a waiver.
2. Never touch production systems, real user data, or shared cloud backends.
3. Collect the minimum data needed and redact secrets/PII found in firmware (keys, credentials, customer data) from all notes and reports.
4. Proof of concept is limited to a crash, sanitizer report or logic demonstration. **No weaponized exploits.**
5. Report to the vendor first. Escalate to a coordinator (CERT/CC, national CERT such as CERT-IL, CISA) if the vendor doesn't respond.
6. No payment demands tied to non-disclosure, because that can be treated as extortion.

### 7.3 Disclosure defaults [Rec]
- Use the vendor's `SECURITY.md`, `/.well-known/security.txt`, PSIRT or bug-bounty channel.
- Default embargo 90 days from report, adjustable by mutual agreement. **[Verified context]** Large programs are moving toward shorter windows (Google Project Zero has trialled faster transparency since 2025), so treat 90 days as a ceiling for unresponsive vendors, not a floor.
- If a CNA covers the product, request a CVE through the vendor or that CNA.

### 7.4 Open legal questions
- **[Open]** Which jurisdiction(s) apply: your residence, the vendor's, where the device was bought? Israeli computer-crime law (Computers Law 5755-1995) wasn't researched here. Ask counsel.
- **[Open]** Do the EULAs of your Phase 2 devices prohibit reverse engineering, and is that enforceable where you live?
- **[Open]** Will you research as an individual or through a company? This affects liability, insurance and contract terms.
- **[Open]** Bug-bounty terms: do you accept platform NDAs that may limit later publication?

## 8. Recommended toolset (summary)

Full comparison in `tool-survey.md`. **[Rec]**

| Need | Primary | Backup |
|---|---|---|
| Firmware unpacking | unblob | binwalk v3 |
| Automated firmware triage | EMBA | FACT |
| Reverse engineering | Ghidra | radare2 |
| Static analysis (source) | CodeQL (where licence permits) + Semgrep CE/Opengrep | compiler warnings, clang-tidy |
| Static analysis (binary) | cwe_checker | Ghidra scripts |
| Fuzzing | AFL++ (+ ASan/UBSan) | libFuzzer harnesses (bug-fix-only maintenance) |
| Emulation | QEMU (user and system mode); EMBA's emulation modules | FirmAE (legacy) |
| Triage | ASan/UBSan, GDB + pwndbg/GEF, `afl-tmin`, `casr` **[unverified]** | — |

## 9. Milestones

| Week | Milestone | Exit check |
|---|---|---|
| 1 | Answer the open legal questions; choose Phase 1 targets; fill in scope records | Signed scope records in `scope/` |
| 2–3 | Build the lab (VM, isolation, tools pinned to versions) | Lab rebuild doc; egress test log |
| 3 | Dry run of the full workflow on a training target | Practice report written |
| 4–10 | Phase 1 fuzzing and static analysis | Triage log; ≥1 confirmed issue or a documented null result |
| 8–16 | Phase 2 firmware triage and emulation | Per-image analysis notes |
| Ongoing | Disclosure tracking | Disclosure log up to date |

## 10. Risks

| Risk | Mitigation |
|---|---|
| Emulated firmware phones home and hits real vendor cloud | Default-deny egress, DNS sinkhole, packet capture on lab bridge |
| Secrets in firmware leak through notes or AI tools | Redaction step; don't paste raw firmware strings or keys into cloud AI chats **[Rec]** |
| Duplicate reports on heavily fuzzed OSS | Check OSS-Fuzz coverage and the issue tracker first |
| Scanner false positives reported as vulns | Mandatory manual validation and minimal reproducer |
| Scope creep into vendor services | Scope record lists explicit exclusions; review it each session |
| Tool rot (abandoned projects) | Pin versions; prefer actively maintained tools (see survey) |

## 11. Using Claude in this project [Rec]
Good uses: summarizing papers, explaining decompiled code you're authorized to analyse, drafting harnesses for OSS targets, reviewing report wording, and checking CWE/CVSS classification.
Avoid: pasting vendor-confidential firmware or credentials, asking for weaponized exploits, and anything involving third-party systems. Claude will decline that last category, and it isn't part of this project anyway.
