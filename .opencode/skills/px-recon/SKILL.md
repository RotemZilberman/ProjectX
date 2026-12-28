---
name: ProjectX Recon
description: Where and how to collect target intelligence for ProjectX Stage 1 (versions, architecture, firmware/GPL sources, CVE history, prior emulation work, encryption status). Load at the start of px-recon.
---

# Recon playbook (5-minute budget)

## Time plan
| Minute | Focus |
|---|---|
| 0–1 | Identify model/version/repo; find the official download + GPL page |
| 1–2 | Download (official only) + offline triage (`file`, `unblob`/`binwalk -E`, strings) |
| 2–3.5 | CVE history + advisories + patches |
| 3.5–4.5 | Prior emulation/research for this model or series; encryption methods if needed |
| 4.5–5 | Write RECON.md |

## Source list (prefer top of each list)
- **Versions/firmware:** vendor support/download page → vendor GPL code center → vendor FTP listed on the official site.
- **Hardware:** FCC ID search (internal photos show SoC and flash) → OpenWrt Table of Hardware/device page → WikiDevi-style DBs → teardown blogs.
- **CVEs:** NVD (nvd.nist.gov) / cve.org → vendor PSIRT advisories → GitHub Security Advisories → CISA KEV (shows actively exploited issues) → research write-ups.
  Record for each: CVE id, CVSS, CWE, affected versions, **component/daemon/endpoint**, fixed version, patch link.
- **Prior emulation:** GitHub issues for FirmAE (`pr0v3rbs/FirmAE`), EMBA (`e-m-b-a/emba`), Greenhouse (`sefcom/Greenhouse`); search "<vendor> <model> qemu", "<model> nvram emulation", "<model> firmadyne".
- **Open-source apps:** repo releases/tags, `Dockerfile`/CI configs (build recipe), distro packaging (Debian/Alpine build rules), OSS-Fuzz project dir (existing harnesses = known entry points), security policy (`SECURITY.md`).

## Offline triage cheatsheet (no execution of target code)
- `file`, `unblob -e work/extract orig/<img>` (or `binwalk -eM`), `binwalk -E` (entropy: flat ≈ 1.0 across the image means encrypted or compressed).
- Kernel version: `strings | grep -m1 "Linux version"`. Arch: `file` on `bin/busybox`.
- Daemons of interest: `find work/extract -path '*bin*' -type f | xargs file | grep ELF`, plus `etc/init.d/*`, `etc/inittab`, `etc/rc*`.
- Web stack: `www/`, `*.cgi`, `httpd`, `lighttpd`, `boa`, `goahead`, `uhttpd`, `mini_httpd`.
- Config store: `nvram`, `libnvram.so`, `/dev/mtd*` references, `cfm`, `apmib`, `flash` utilities.

## Patch-diff angle (useful context for later stages)
If a CVE was fixed in version N, note N-1 and N; diffing those binaries later shows the vulnerable function. In this stage, just record the version pair.

## Output quality bar
- Every fact has a link. Unknowns go in "Open questions".
- Recommendation names one strategy plus its first 3 concrete actions for px-emulate.
