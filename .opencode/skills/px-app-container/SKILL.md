---
name: ProjectX App Containerization
description: How to run an authorized open-source program or Linux software package in a Docker lab for ProjectX Stage 2 - matching distro and version, building from source with debug symbols and sanitizer variants, running the real service with realistic config, and keeping it network-isolated. Load when the target is source code or a regular Linux application.
---

# Software target → running, debuggable container

## 1. Match reality first
- Same version as studied in RECON.md (git tag/commit, or the exact distro package version).
- Same feature flags as real deployments: copy configure/CMake options from the distro package rules (Debian `debian/rules`, Alpine `APKBUILD`) or the vendor's build. Disabled features hide code paths.
- Base image = the distro the software normally ships on.

## 2. Two builds, one Dockerfile (multi-stage)
| Variant | Flags | Use |
|---|---|---|
| `dbg` | `-O0 -g3 -fno-omit-frame-pointer`, not stripped | live gdb with source |
| `asan` | `-O1 -g -fsanitize=address,undefined` | sanitizer reports when anything goes wrong |
| (optional) `release` | distro flags | check the behaviour matches production |
Watch for projects that hard-code `-O2/-Os/-Werror` in their build files. Override them, and record that in EMULATION.md.

## 3. Run it like production
- Real config file (from the package defaults), real ports, realistic data directory.
- Run in the foreground (`-f`, `--no-daemon`) in debug sessions; note how it forks otherwise.
- Dependencies (DB, broker) as extra compose services on the same **internal** network.

## 4. Isolation
- `docker compose` network with `internal: true` (no egress); no published ports unless needed (then bind to `127.0.0.1` only).
- For debugging add `cap_add: [SYS_PTRACE]` and `security_opt: [seccomp=unconfined]` to the debug container only.
- Verify from inside: `curl -m5 https://example.com` must fail. Record it.

## 5. Verify
Service answers a normal request from a second container; gdb attaches to it (see `px-live-debug`). Then fill in EMULATION.md and DEBUG.md.
