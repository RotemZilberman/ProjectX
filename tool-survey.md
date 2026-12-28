# ProjectX — Open-Source Tool Survey

Surveyed 2026-12-02. Tags: **[Verified]** = checked in a linked source this session (see `sources.md`); **[Rec]** = recommendation; **[Open]** = still to confirm.

> **Version caveat:** Search results this session gave conflicting "latest version" claims for some tools (Ghidra especially). **Pin the version you install and read it off the official GitHub releases page on that day.** Versions below are only as current as the source cited.

## 1. Comparison table

Maturity: ★ = research prototype, ★★ = usable, ★★★ = industry standard. Setup: L/M/H effort.

### Firmware unpacking & triage

| Tool | What it does | Platforms | Maturity | Docs | Maintenance (as found) | Setup | Licence |
|---|---|---|---|---|---|---|---|
| **unblob** | Extracts firmware containers, filesystems and compression formats; carves unknown chunks | Linux, macOS (pip/Docker) | ★★★ | Good README and docs | **[Verified]** Active: release 26.3.24 (Mar 2026) added D-Link formats, QNX, UFS identification; automated GitHub releases | L | MIT |
| **binwalk v3** | Signature scan + extraction; entropy analysis | Linux, macOS (Rust/cargo, Docker) | ★★★ | Wiki | **[Verified]** Rust rewrite; v3.1.0 is current. The v2 Python line is end-of-life | L | MIT |
| **EMBA** | End-to-end firmware analyser: extraction, static checks, SBOM, CVE matching, system emulation, HTML report | Linux (Kali/Ubuntu), Docker | ★★★ | Extensive wiki | **[Verified]** Active; 2.0 release reports ~95% emulation success on its router test set | H (large install, long runs) | GPL-3.0 |
| **FACT (FACT_core)** | Web-based firmware analysis & comparison; searchable DB across images | Linux | ★★ | Good | **[Verified]** Fraunhofer FKIE project; purely static, so findings need confirmation **[Open: check latest commit]** | H | GPL-3.0 |

### Reverse engineering

| Tool | What it does | Platforms | Maturity | Docs | Maintenance | Setup | Licence |
|---|---|---|---|---|---|---|---|
| **Ghidra** | Disassembler/decompiler, scripting (Java/Python), many ISAs, collaboration server | Win/macOS/Linux (JDK) | ★★★ | Very good | **[Verified]** Very active (12.x line in 2026). Exact latest version conflicted across sources, so check GitHub | L | Apache-2.0 |
| **radare2** | CLI RE framework, scripting, debugging | All | ★★★ | Book, community | **[Verified]** Active: v6.1.0 Feb 2026 | M (steep learning curve) | LGPL-3.0 |
| **Rizin / Cutter** | radare2 fork + Qt GUI | All | ★★ | OK | **[Open]** No 2026 release found this session; last confirmed Cutter 2.3.4 (Mar 2024) | L | LGPL/GPL |

### Static analysis

| Tool | What it does | Platforms | Maturity | Maintenance | Setup | Licence / caveat |
|---|---|---|---|---|---|---|
| **CodeQL** | Semantic code queries (C/C++, Java, Python, Go, JS…) | All | ★★★ | Active (GitHub) | M | **[Verified]** Proprietary terms. Read them, because they limit some automated/commercial use on non-OSS code. Generally free for research on open-source code **[Open: confirm for your use]** |
| **Semgrep CE** | Pattern-based multi-language scanner | All | ★★★ | Active | L | **[Verified]** Engine LGPL-2.1. Semgrep-maintained *rules* are under a separate restrictive Rules License; consulting use needs a licence |
| **Opengrep** | Community fork of Semgrep CE | All | ★★ | Active | L | **[Verified]** LGPL-2.1, forked after the licence change |
| **cwe_checker** | Binary static analysis for CWE patterns via Ghidra P-Code | Linux/Docker | ★★ | **[Verified]** FKIE, Rust; integrated into FACT | M | LGPL-3.0 |

### Fuzzing

| Tool | What it does | Maturity | Maintenance | Setup | Notes |
|---|---|---|---|---|---|
| **AFL++** | Coverage-guided fuzzer; source instrumentation, QEMU/FRIDA/Unicorn modes for binaries | ★★★ | **[Verified]** Active: 5.0x releases in 2026. **v5.00c moved the project to AGPL-3.0** | M | Default choice. Check what AGPL means if you ship modified versions |
| **libFuzzer** | In-process fuzzer bundled with Clang | ★★★ | **[Verified]** Bug-fix-only maintenance; original authors moved to Centipede | L | Still the common harness format (`LLVMFuzzerTestOneInput`), and the same harness runs under AFL++ |
| **LibAFL** | Rust library for building custom fuzzers | ★★ | Active **[Open: version]** | H | Use for custom targets (e.g. emulated firmware) once AFL++ reaches its limits. Paper: CCS 2022 |
| **Fuzzware** | Rehosting + MMIO-model fuzzing for bare-metal Cortex-M firmware | ★ (research) | **[Open]** | H | Phase 3 only. USENIX Sec 2022: up to 3.25× coverage vs prior work, 15 new bugs |
| **OSS-Fuzz / ClusterFuzzLite** | Continuous fuzzing infrastructure | ★★★ | Active | M | Use to **check** whether a target is already fuzzed, and to contribute harnesses upstream |

### Emulation / rehosting

| Tool | What it does | Maturity | Maintenance | Setup | Notes |
|---|---|---|---|---|---|
| **QEMU** | User-mode (single binary) and full-system emulation, many ISAs | ★★★ | Very active | M | Foundation for most others |
| **EMBA emulation modules** | Automated system emulation of Linux firmware | ★★ | **[Verified]** Active; reimplements FirmAE-style approach | H | Preferred automated option **[Rec]** |
| **FirmAE** | Automated Linux firmware emulation (79% success vs Firmadyne's 16% in its paper) | ★★ | **[Verified]** Described as no longer actively maintained; tested on Ubuntu 18.04 | H | Legacy reference only |
| **Firmadyne** | Original large-scale firmware emulation system (NDSS 2016) | ★ | Unmaintained | H | Read the paper; don't build on it |
| **Qiling** | Instrumentable emulation framework (Unicorn-based), multi-OS | ★★ | **[Open]** No 2026 activity confirmed | M | Useful for emulating single functions/binaries |

### Triage & debugging

| Tool | Purpose | Notes |
|---|---|---|
| ASan / UBSan / MSan (Clang/GCC) | Turn silent memory corruption into precise reports | Most important triage tool for source targets **[Rec]** |
| GDB + pwndbg or GEF; `gdb-multiarch` | Crash analysis, remote debug of QEMU guests | — |
| `afl-tmin`, `afl-cmin` | Minimise crashing inputs and corpora | Built into AFL++ |
| CASR (crash triage & dedup) | Clustering crashes, severity estimates | **[Open]** not verified this session |
| Syft / Grype or EMBA SBOM | Component inventory → known CVEs | Separates known issues from new findings |

## 2. Recommended starter toolset [Rec]

Eight tools, all free, and enough to cover Phases 0–2:

1. **unblob** (binwalk v3 as a second opinion): extraction
2. **EMBA**: automated triage, SBOM and emulation for Linux firmware
3. **Ghidra**: reverse engineering
4. **cwe_checker**: fast binary pattern flags to prioritise Ghidra time
5. **Semgrep CE / Opengrep + CodeQL**: source-level static analysis on OSS targets
6. **AFL++** with **ASan/UBSan**, using libFuzzer-style harnesses
7. **QEMU** (user and system mode) + **gdb-multiarch**
8. A plain-text notebook (Markdown in git) for reproducibility (see `lab-workflow.md`)

### Tradeoffs

| Decision | Chosen | Alternative | Why |
|---|---|---|---|
| Unpacker | unblob | binwalk v3 | unblob is built for safe, complete extraction with good format coverage; binwalk is faster for quick looks. Use both, since they disagree in useful ways |
| Firmware framework | EMBA | FACT | EMBA does more (emulation, SBOM, reports) out of the box. FACT is better for comparing many images over time but needs a server and is static-only |
| RE | Ghidra | radare2, commercial (IDA, Binary Ninja) | Free, best decompiler in open source, scriptable, and EMBA/cwe_checker integrate with it |
| Fuzzer | AFL++ | LibAFL | AFL++ is ready to use. LibAFL is more flexible but you have to write the fuzzer yourself |
| Emulation | QEMU + EMBA | FirmAE | FirmAE is unmaintained; EMBA carries the approach forward |
| SAST | Semgrep/Opengrep + CodeQL | Commercial SAST | Free. Licence caveats are documented above |

### Not recommended now
- **Bare-metal rehosting (Fuzzware, LibAFL-QEMU custom setups):** high effort, so leave it for Phase 3.
- **Commercial tools:** revisit only if Ghidra limits throughput.
- **Anything that scans networks or touches live services:** out of scope for ProjectX.

## 3. Install hygiene [Rec]
- Install inside the analysis VM, never on your daily-use Mac.
- Pin versions; record them in `lab/versions.txt` with SHA-256 of downloads.
- Prefer official containers (EMBA, unblob, cwe_checker publish them) for reproducibility.
- Treat every firmware image as untrusted input. Extraction tools have had parser bugs themselves; e.g. a 2026 advisory reported a crafted-database DoS in Ghidra < 12.1.4 **[unverified secondary source]**.
