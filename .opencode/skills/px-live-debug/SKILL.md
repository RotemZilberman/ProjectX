---
name: ProjectX Live Debugging
description: How to make an emulated or containerized target debuggable while it runs and how to write targets/<t>/DEBUG.md - attaching gdb/gdbserver, qemu-user gdb stubs, strace/ltrace, handling forking daemons and respawns, core dumps, and correlating firmware binaries with matching source code. Load before writing DEBUG.md.
---

# Live debugging playbook

DEBUG.md must let someone go from nothing to "breakpoint hit on a live request" in about 5 minutes.

## 1. Pick the attach method
| Setup | Method |
|---|---|
| Container (source build) | `gdb -p $(pidof <svc>)` in the same container (needs SYS_PTRACE), or start it under gdb |
| Full-system QEMU (firmware) | a **gdbserver built for the target arch/libc** (static is easiest), copied into the guest via the patched rootfs; `gdbserver --attach :PORT <pid>`; host side `gdb-multiarch` with `set sysroot <extracted rootfs>` |
| Single-service (qemu-user) | start the daemon as `qemu-<arch>-static -g PORT <bin> ...` and connect `gdb-multiarch` with `target remote :PORT` (stops at entry, so set breakpoints first) |
| Kernel-level questions | QEMU `-s`/`-gdb tcp::1234` with the kernel image (vmlinux if available) |

## 2. Gotchas to handle and document
- **Forking/prefork daemons:** `set follow-fork-mode child`, `set detach-on-fork off`, or attach to the worker that handles requests (find it with `ps`/`/proc/<pid>/task`).
- **Supervisors** (procd, init respawn, watchdog) restart killed processes; note how to pause or disable respawn during debugging.
- **Timeouts:** a request blocked at a breakpoint times out on the client side; raise client timeouts.
- **ASLR:** document whether it's on; `setarch -R` or `echo 0 > /proc/sys/kernel/randomize_va_space` inside the lab guest for stable addresses during analysis.
- **Stripped binaries:** expect few or no symbols. Symbol recovery happens in Ghidra (next section); debug at source level on the `dbg` build when the same component is available as source.

## 3. Correlate firmware ↔ source (big time-saver)
1. Identify the open-source origin of the binary: version strings, `--version` output, GPL tarball, distro package.
2. Get the matching source version and build it with symbols (px-app-container recipe), for the target arch if possible.
3. In Ghidra, import both the firmware binary and your symbol-rich build; use Version Tracking / function matching (or BSim) to carry function names over to the firmware binary. Record the mapping table (firmware function ↔ source function/file:line) in DEBUG.md.
4. Use the source build for understanding and quick experiments; use the firmware binary to confirm real behaviour, because vendor patches differ from upstream.

## 4. Observability beyond gdb
- `strace -f -tt -s 256 -p <pid>`: syscalls per request (files read, sockets, execs).
- `ltrace` (where it works) for library calls; `LD_DEBUG=libs` for loader problems.
- Logs: syslog/logread location inside the guest; how to raise the daemon's verbosity.
- Network: `tcpdump` on the lab bridge to see requests and responses.

## 5. Crashes
- Enable core dumps (`ulimit -c unlimited`, `core_pattern` to a known path in the guest), and say how to copy cores out.
- For ASan builds: `ASAN_OPTIONS=abort_on_error=1:symbolize=1` and where reports are written.

## 6. DEBUG.md checklist
Start command · attach command (copy-paste) · one breakpoint location that fires on a normal request, verified · strace command · log locations · fork/respawn notes · source-correlation table · core dump path · known limitations.
