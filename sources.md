# ProjectX — Sources

Compiled 2026-12-02. **Status:** *Checked* = content confirmed through search results this session; *Ref* = canonical URL listed for reference, but the specific claims weren't rechecked this session; *Conflict* = sources disagreed (noted).

## Tools

| ID | Source | Used for | Status |
|---|---|---|---|
| S1 | unblob repo — https://github.com/onekey-sec/unblob | Licence, install | Checked |
| S2 | ONEKEY, "Latest Developments in Unblob: New Formats…" — https://www.onekey.com/resource/latest-developments-in-unblob-new-formats-smarter-extraction-and-a-more-hardened-release-pipeline | 26.3.24 release contents | Checked |
| S3 | binwalk repo — https://github.com/ReFirmLabs/binwalk | v3 Rust rewrite | Checked |
| S4 | binwalk crate — https://docs.rs/crate/binwalk/latest | v3.1.0 current | Checked |
| S5 | EMBA repo — https://github.com/e-m-b-a/emba | Features, wiki | Checked |
| S6 | heise, "EMBA 2.0: Firmware analyzer achieves 95 percent emulation success" — https://heise.de/-11119751 | EMBA 2.0 claim | Checked (article date not shown) |
| S7 | FACT_core — https://github.com/fkie-cad/FACT_core ; Fraunhofer FKIE page — https://www.fkie.fraunhofer.de/en/departments/cad/FACT.html | FACT capabilities, static-only caveat | Checked |
| S8 | Ghidra releases — https://github.com/NationalSecurityAgency/ghidra/releases | Version | **Conflict**: Wikipedia lists 12.2 (2026-10-22); another site cites 12.1.4. Check GitHub |
| S9 | radare2 — https://github.com/radareorg/radare2 | v6.1.0 (Feb 2026) | Checked (secondary review page) |
| S10 | cwe_checker — https://github.com/fkie-cad/cwe_checker | Rust, LGPL-3.0, FACT plugin | Checked |
| S11 | AFL++ releases — https://github.com/AFLplusplus/AFLplusplus/releases | 5.0x releases; AGPL-3.0 from v5.00c | Checked (year inferred as 2026) |
| S12 | LLVM libFuzzer docs — https://llvm.org/docs/LibFuzzer.html | Maintenance status (bug fixes; authors moved to Centipede) | Checked |
| S13 | OSS-Fuzz docs — https://google.github.io/oss-fuzz/ | Continuous fuzzing | Ref |
| S14 | CodeQL licence — https://securitylab.github.com/tools/codeql/license | Usage terms | Checked (partial) |
| S15 | Semgrep licensing — https://semgrep.dev/docs/licensing ; FAQ — https://semgrep.dev/docs/faq/overview | Engine LGPL-2.1, Rules License | Checked |
| S16 | Opengrep coverage — https://thenewstack.io/opengrep-launches-as-free-fork-after-semgrep-license-shift/ | Fork after licence change | Checked |
| S17 | FirmAE — https://github.com/pr0v3rbs/FirmAE | Success rate, maintenance | Checked (maintenance status from 2022 EMBA slides) |
| S18 | Qiling — https://github.com/qilingframework/qiling | Features, GPLv2 | Checked; 2026 activity not confirmed |
| S19 | Fuzzware — https://github.com/fuzzware-fuzzer/fuzzware | Code | Checked |

## Disclosure, policy, law

| ID | Source | Used for | Status |
|---|---|---|---|
| S20 | CERT Guide to CVD (SEI) — https://vuls.cert.org/confluence/display/CVD ; https://www.sei.cmu.edu/blog/the-cert-guide-to-coordinated-vulnerability-disclosure | CVD roles/process | Checked |
| S21 | CERT/CC disclosure guidance — https://kb.cert.org/vuls/guidance | 45-day default | Checked |
| S22 | CISA CVD — https://cisa.gov/coordinated-vulnerability-disclosure-process ; https://www.cisa.gov/resources-tools/programs/coordinated-vulnerability-disclosure-program | CISA process; VEP note | Checked |
| S23 | ISO/IEC 29147:2018 — https://iso.org/standard/72311.html | Disclosure standard | Checked |
| S24 | NIST page on ISO pubs / SP 800-216 — https://csrc.nist.gov/projects/vulnerability-disclosure-guidelines/iso-pubs | 30111, TR 5895, SP 800-216 | Checked |
| S25 | Morrison Foerster on DOJ CFAA policy — https://www.mofo.com/resources/insights/220525-cyber-crime-charging-policy | Good-faith definition | Checked |
| S26 | Wilson Sonsini analysis — https://www.wsgr.com/en/insights/doj-acknowledges-limits-to-the-cfaa-but-questions-and-possible-civil-liability-remain-for-security-researchers-and-others.html | Limits (civil, state) | Checked |
| S27 | Copyright Office §1201 2024 — https://copyright.gov/1201/2024/ | Exemption renewal | Checked |
| S28 | Federal Register final rule — https://govinfo.gov/content/pkg/FR-2024-10-28/pdf/2024-24563.pdf | Operative text | Ref (read before relying on it) |
| S29 | ENISA SRP FAQ — https://www.enisa.europa.eu/topics/product-security/single-reporting-platform-srp/frequently-asked-questions | CRA reporting channel | Checked |
| S30 | European Commission CRA reporting — https://digital-strategy.ec.europa.eu/en/policies/cra-reporting | Dates | Checked |
| S31 | disclose.io safe harbor — https://disclose.io/framework/terms/safe-harbor/ ; https://github.com/disclose/dioterms | Templates (CC0) | Checked |
| S32 | Project Zero policy — https://projectzero.google/vulnerability-disclosure-policy.html | 90+30 baseline | Checked |
| S33 | Project Zero, "Reporting Transparency" (Jul 2025) — https://projectzero.google/2025/07/reporting-transparency.html | Trial details | Checked. Press reports a further late-2026 change; **not confirmed from the primary source** |

## Research papers & methodology

| ID | Source | Status |
|---|---|---|
| S40 | Chen et al., Firmadyne, NDSS 2016, DOI 10.14722/ndss.2016.23415 — https://www.ndss-symposium.org/wp-content/uploads/2017/09/07_1-ndss2016-slides.pdf ; https://zenodo.org/records/4922202 | Checked (vulnerable-image count differs across sources: 887 vs 895) |
| S41 | Kim et al., FirmAE, ACSAC 2020 — https://github.com/pr0v3rbs/FirmAE | Tool and success rates checked via repo; ACSAC 2020 venue is Ref (not rechecked) |
| S42 | Scharnowski et al., Fuzzware, USENIX Security 2022 — https://usenix.org/conference/usenixsecurity22/presentation/scharnowski | Checked |
| S43 | OWASP FSTM — https://github.com/scriptingxss/owasp-fstm ; OWASP IoT — https://owasp.org/www-project-internet-of-things/ | Checked (stage count varies by mirror) |
| S44 | EMBA Black Hat EU 2022 slides — https://www.slideshare.net/MichaelM85042/emba-from-firmware-to-exploit-bheu22 | Checked |
| S45 | Klees et al., "Evaluating Fuzz Testing", CCS 2018, DOI 10.1145/3243734.3243804 — https://arxiv.org/abs/1808.09700 | Checked |
| S46 | Schloegel et al., "SoK: Prudent Evaluation Practices for Fuzzing", IEEE S&P 2024 — https://arxiv.org/abs/2405.10220 | Checked |
| S47 | Fioraldi et al., "LibAFL", CCS 2022, DOI 10.1145/3548606.3560602 — https://s3.eurecom.fr/docs/ccs22_fioraldi.pdf | Checked |
| S48 | The Fuzzing Book — https://www.fuzzingbook.org/ | Ref |
| S49 | MITRE CWE Top 25 — https://cwe.mitre.org/top25/ | Ref |
| S50 | FIRST CVSS v4.0 — https://www.first.org/cvss/v4.0/specification-document | Ref |

## Known weak or unverified claims
- Ghidra latest version (S8): conflicting sources.
- "CVE-2026-96273" Ghidra DoS advisory: from a single secondary site with inconsistent dates. **Treat it as unverified.**
- Project Zero late-2026 policy change and other vendors' shortened windows: press only.
- Qiling, Rizin/Cutter, FACT, LibAFL current maintenance: not confirmed for 2026.
- CASR crash-triage tool: listed from general knowledge, not checked this session.

## Stage 2 additions (emulation methodology, 2026-12-02)

| ID | Source | Used for | Status |
|---|---|---|---|
| S60 | Tay et al., "Greenhouse: Single-Service Rehosting…", USENIX Sec 2023 — https://www.usenix.org/conference/usenixsecurity23/presentation/tay ; code https://github.com/sefcom/Greenhouse | Single-service fallback; 39.7% of 7,140 images | Checked |
| S61 | Angelakopoulos et al., "Pandawan", USENIX Sec 2024 — https://usenix.org/conference/usenixsecurity24/presentation/angelakopoulos | User+kernel rehosting | Checked |
| S62 | FirmPilot (multi-agent LLM environment recovery) — https://arxiv.org/abs/2607.14903 | AI fix-loop direction | Checked exists; maturity [Open] |
| S63 | FirmCure — https://github.com/redtecher/FirmCure | LLM-agent rehosting from rootfs | Seen once in search; **unverified** |
| S64 | FIRMWELL, NDSS 2026 — https://www.ndss-symposium.org/ndss-paper/user-space-dependency-aware-rehosting-for-linux-based-firmware-binaries/ | User-space dependency rehosting | Checked exists |
| S65 | FirmAgent (NDSS 2026) — https://www.github.com/LeeHun9/FirmAgent ; FirmHive — https://arxiv.org/html/2511.18438v1 | LLM agents for firmware analysis (later stages) | Checked exists |
| S66 | EMUX — https://github.com/therealsaumil/emux | Docker + gdb-multiarch firmware debugging pattern | Checked |
| S67 | DVRF — https://github.com/praetorian-code/DVRF | chroot + qemu-user -g debugging pattern; training firmware | Checked (archived 2024) |
| S68 | opencode v2 docs: agents https://opencode.ai/v2/docs/agents/ , skills https://opencode.ai/v2/docs/skills/ , permissions https://opencode.ai/v2/docs/permissions/ | Agent/skill/permission format | Checked; agents load verified locally with opencode v2.0.32 |
