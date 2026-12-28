# ProjectX — Reading List

Compiled 2026-12-02. Links are in `sources.md` (IDs in brackets). **[Verified]** = bibliographic details confirmed this session. Summaries of contribution are condensed from the sources; "How it informs ProjectX" is **[Rec]**.

## A. Disclosure, policy & law (read first)

| # | Source | What it contributes | How it informs ProjectX |
|---|---|---|---|
| A1 | **The CERT Guide to Coordinated Vulnerability Disclosure** (Householder et al., SEI, CMU/SEI-2017-SR-022) [S20] **[Verified]** | Defines CVD roles (finder, reporter, vendor, coordinator, deployer), phases, and common failure modes such as unresponsive vendors and leaks | Basis for our disclosure workflow and escalation path |
| A2 | **CERT/CC vulnerability disclosure guidance** [S21] **[Verified]** | Operational policy: 45-day default publication planning, when CERT/CC will coordinate | Escalation option when a vendor goes silent |
| A3 | **CISA Coordinated Vulnerability Disclosure Process** [S22] **[Verified]** | US government CVD program, five-step process; reports through it are not subject to VEP | Alternative coordinator for US vendors / ICS |
| A4 | **ISO/IEC 29147:2018 & ISO/IEC 30111** (+ TR 5895:2022) [S23, S24] **[Verified]** | International standards for vendor disclosure and internal handling | Frames what to expect from a mature PSIRT; cite when a vendor has no process |
| A5 | **NIST SP 800-216** (Federal vulnerability disclosure guidelines) [S24] | US federal implementation of the ISO model | Reference for government-product targets |
| A6 | **DOJ CFAA charging policy, May 2022** + law-firm analyses [S25, S26] **[Verified]** | Good-faith research definition and its limits (federal only, not civil) | Shapes our authorization and minimal-harm rules |
| A7 | **US Copyright Office §1201, 9th triennial (2024)** [S27, S28] **[Verified]** | Security-research exemption for circumventing access controls | Read before bypassing firmware encryption or signing, even on devices you own |
| A8 | **EU Cyber Resilience Act reporting (ENISA SRP FAQ, EC page)** [S29, S30] **[Verified]** | Manufacturer reporting duties from 2026-09-11 | EU vendors now have legal clocks running, so expect faster, more formal responses |
| A9 | **disclose.io safe-harbor framework** [S31] **[Verified]** | Standard safe-harbor terms for VDPs | Prefer targets whose VDP offers full safe harbor |
| A10 | **Google Project Zero disclosure policy + 2025 "Reporting Transparency"** [S32, S33] **[Verified]** | Industry reference for deadlines; trend toward faster transparency | Calibrates our 90-day default. Note later 2026 changes reported by press; confirm on Project Zero's site **[Open]** |

## B. Firmware analysis research

| # | Source | What it contributes | How it informs ProjectX |
|---|---|---|---|
| B1 | **Chen, Egele, Woo, Brumley — "Towards Automated Dynamic Analysis for Linux-based Embedded Firmware" (Firmadyne), NDSS 2016** [S40] **[Verified]** | First large-scale full-system emulation of embedded Linux firmware (23,035 images, 42 vendors); showed that emulation finds real bugs at scale | Explains why emulation fails (NVRAM, peripherals) and the pipeline shape EMBA still follows |
| B2 | **Kim et al. — "FirmAE: Towards Large-Scale Emulation of IoT Firmware for Dynamic Analysis", ACSAC 2020** [S41] **[Verified: tool/paper; success-rate figures]** | "Arbitration" heuristics raised emulation success from ~16% to ~79% | The heuristics are worth understanding when EMBA emulation fails on your image |
| B3 | **Scharnowski et al. — "Fuzzware: Using Precise MMIO Modeling for Effective Firmware Fuzzing", USENIX Security 2022** [S42] **[Verified]** | Rehosting bare-metal firmware with symbolic MMIO models; 77 images, 15 new bugs | Roadmap for Phase 3 (microcontrollers) |
| B4 | **OWASP Firmware Security Testing Methodology (FSTM)** [S43] **[Verified: exists, structure]** | Nine-stage practitioner methodology | Checklist for Phase 2. **We deliberately stop before FSTM's final "binary exploitation" stage**: validation only |
| B5 | **EMBA project wiki & talks (Black Hat EU 2022, TROOPERS22)** [S5, S44] | Practical firmware-analysis pipeline, emulation lessons, SBOM | Day-to-day operating manual for our main tool |
| B6 | **Fraunhofer FKIE FACT documentation** [S7] | Static analysis at scale and comparing images over time | Useful later for tracking a vendor's firmware versions |

## C. Fuzzing methodology

| # | Source | What it contributes | How it informs ProjectX |
|---|---|---|---|
| C1 | **Klees, Ruef, Cooper, Wei, Hicks — "Evaluating Fuzz Testing", CCS 2018** [S45] **[Verified]** | Showed most fuzzing papers evaluate poorly; recommends multiple trials, statistical tests, long runs, ground-truth bugs | Our success metrics: don't claim a harness "works" from one short run |
| C2 | **Schloegel et al. — "SoK: Prudent Evaluation Practices for Fuzzing", IEEE S&P 2024** [S46] **[Verified: exists]** | Re-checks 150 fuzzing papers against Klees' guidelines | Same lesson, updated; also covers reproducibility artefacts |
| C3 | **Fioraldi, Maier, Zhang, Balzarotti — "LibAFL: A Framework to Build Modular and Reusable Fuzzers", CCS 2022** [S47] **[Verified]** | Modular fuzzer design, combining 20+ prior techniques | Read before building a custom fuzzer for emulated targets |
| C4 | **AFL++ documentation ("fuzzing_in_depth")** [S11] | Harness writing, persistent mode, CmpLog, dictionaries, triage | Primary how-to for Phase 1 |
| C5 | **LLVM libFuzzer docs** [S12] **[Verified]** | Harness API; maintenance status | Harness format, maintenance caveat |
| C6 | **OSS-Fuzz documentation** [S13] | How continuous fuzzing is set up; how to integrate a project | Check existing coverage before picking an OSS target; contribute harnesses upstream as a defensive output |
| C7 | **Google "Fuzzing" book / The Fuzzing Book (Zeller et al.)** [S48] | Free, hands-on textbook on fuzzing techniques | Training material for Phase 0 |

## D. Reverse engineering & triage

| # | Source | What it contributes | How it informs ProjectX |
|---|---|---|---|
| D1 | **Ghidra docs & classes (bundled in `docs/GhidraClass`)** [S8] | Official training material from beginner to advanced | Phase 0 skill-up |
| D2 | **cwe_checker README / docs** [S10] **[Verified]** | Which CWE checks exist and their false-positive profile | Treat output as leads, not findings |
| D3 | **MITRE CWE Top 25 & CVSS v4.0 spec (FIRST)** [S49, S50] | Standard classification and severity scoring | Required in every report |

## E. Suggested reading order [Rec]
1. A1, A6, A7 (≈1 day): know the rules.
2. B4, C4, D1 (≈1 week, hands-on): know the tools.
3. B1, B2, C1 (≈2 days): understand why emulation and fuzzing fail.
4. B3, C3 when you reach Phase 3.

## F. Gaps / open questions
- **[Open]** No Israeli-law-specific source was found. Ask counsel, and check whether CERT-IL (INCD) publishes researcher guidance.
- **[Open]** Recent (2025–2026) papers on LLM-assisted vulnerability triage and harness generation are a fast-moving area. Do a dedicated survey before relying on AI-generated harnesses.
