---
name: ProjectX Firmware Rehosting
description: How to make Linux-based device firmware run in an emulator for ProjectX Stage 2 - choosing FirmAE / EMBA / manual QEMU / single-service rehosting, reading boot failures, using reverse engineering to find what the firmware expects from its board, and applying minimal environment fixes. Load whenever px-emulate works on a firmware image.
---

# Firmware rehosting playbook

## 0. Lab baseline
- Run tools in Docker. FirmAE expects Ubuntu (20.04/22.04) on x86-64: on Apple Silicon use `--platform linux/amd64` (slow but works) or a remote x86 Linux box.
- Emulated network: QEMU tap or bridge on an **internal** Docker network, or `-netdev user,restrict=on`. Verify the guest can't reach the internet before running anything long.
- Keep `work/logs/<attempt#>/` for every run: serial console, qemu `-d guest_errors,unimp -D`, tool logs.

## 1. Extraction
`unblob` first, `binwalk -eM` as a second opinion. Identify: kernel, rootfs (squashfs/jffs2/ubifs/cramfs/ext), arch/endianness (`file bin/busybox`), libc (uClibc/musl/glibc), init (busybox init/inittab, rcS, procd, systemd).
Problems: unknown header means look for the vendor container format in prior research; UBI images need `ubireader`; LZMA variants need sasquatch for vendor-modified squashfs.

## 2. Strategy ladder
Start at level C with all components of the surface (`SURFACE.json`) in one container. Go to a full system only if a component depends on the kernel, and say why.

| Level | Tool | When | Watch out for |
|---|---|---|---|
| A | **FirmAE** (`./run.sh -r <brand> <img>`; `-d` = debug mode with shell/gdb) | Linux router/camera/NAS images | Unmaintained: may need Python/dep fixes; check `scratch/<id>/qemu.final.serial.log` |
| A' | **EMBA** system emulation (`-Q` modules L10…) | Run in parallel with FirmAE | Long runs; reads its own logs under `l10_*` |
| B | Manual `qemu-system-{arm,mips,mipsel,aarch64}` + FirmAE/EMBA prebuilt kernel + extracted rootfs | Automated tools fail but the kernel is the issue, not userland | Kernel must be built for the QEMU machine (`virt`, `malta`), not the board |
| C | **Single-service** (Greenhouse-style): `chroot` + `qemu-<arch>-static` (or native container if arch matches) running only the target daemon | Full system won't settle; the target is one daemon | You must recreate what init would have done for that daemon |

Change the level when about 5 attempts produce no new progress.

## 3. Reading the failure (first error wins)
| Where it stops | Look at | Common cause |
|---|---|---|
| No kernel output | qemu args | wrong machine / kernel / console (`ttyS0` vs `ttyAMA0`) |
| `VFS: Unable to mount root` | kernel cmdline, rootfs type | missing driver in kernel; use a FirmAE kernel with that FS |
| `Kernel panic - not syncing: No working init found` | rootfs `/sbin/init`, `/etc/inittab` | broken symlinks, wrong arch, need `init=/bin/sh` to explore |
| init runs, daemon never starts | `etc/init.d`, `rcS`, process list | earlier script blocks on hardware (`/dev/gpio`, `switch`, `wifi`, `led`) |
| daemon starts then exits | `strace -f` the daemon, its last log line | NVRAM/config key missing, file missing in `/var` or `/tmp`, hardware ioctl failing, board/model check |
| daemon runs, port closed | `netstat -lnp`/`ss`, interface config | listens on `br0`/specific IP that doesn't exist in the emulator |
| port open, requests 500/blank | web root, CGI, `/tmp`/`/var` runtime files | runtime files normally made by other daemons |

### Reproduce a failure without losing the cause
1. Check container state, exit code and OOM flag before interpreting a browser page. A relay may
   continue listening after its VM has died. Start a new log for each boot or mark a fresh byte
   offset; never accept a milestone from an earlier run.
2. Query the firmware's own readiness endpoint and read its client code to learn the actual method,
   response and timeout. A 200 response can still mean `ready=no`. Follow the backend's service
   dependencies until the first failed mount, unit, socket or hardware call is found. For systemd,
   read `Progress` and `NJobs`, then `systemctl list-jobs`: a single device job can hold dozens
   of services in `waiting` while `systemctl --failed` lists only a few failed units.
3. Separate the first fixable lab failure from downstream failures. Check the firmware's unit
   files (`Requires`, `After`, `Wants`), then test one change and re-measure readiness. If the next
   blocker requires absent sensor/DSP/MCU hardware, record it as such; do not forge a ready answer.
4. Preserve a known-good state before a reboot or factory reset. Record commands, hashes, console
   evidence and the resulting status in `ATTEMPTS.md` during the iteration.

### Build the environment from evidence
- Use the firmware's boot image, device tree, signed rootfs metadata and `modules.builtin`/`.ko`
  inventory to derive flash geometry, kernel features and boot arguments before guessing.
  Board kernel modules usually cannot load into a lab kernel with a different release/config;
  build the needed upstream features into the lab kernel. Treat vendor-only filesystems or
  drivers as a separate emulation boundary, not as ordinary missing storage.
- For a vendor PTA, identify UUID, commands, parameter layout and fatal return values. Register
  logging stubs first, then implement only commands proven necessary by caller and vendor handler.
- For a failed signature, first verify the key against the signed object offline and verify the
  build variable actually embeds that key. For secret-consuming paths, use lab values through the
  firmware's own provisioning tools. For hardware availability gates, prefer config or a narrowly
  matched runtime hook; log every deviation.
- Make each build fail on missing artifacts/options. Keep frequently edited launchers mounted into
  the container or rebuild the image after editing them. After boot, inspect the effective kernel
  command line and log timestamps. Limit parallel build jobs to the lab's memory budget.
- With QEMU user networking in `restrict=on`, test connectivity from the VM container's localhost
  and from a second container separately. If the guest has no route back to the second container,
  use a lab-only forwarder or an internal tap/bridge and recheck that guest egress still fails.

## 4. Use reverse engineering to explain failures (required, not optional)
When a binary exits or loops, find the code that causes it:
1. Take the last log line or error string → `grep -r` in the rootfs → find the binary.
2. Open it in **Ghidra headless** (`analyzeHeadless <proj> <name> -import <bin> -postScript ...`) or `radare2 -A`. Find the function that references the string and read its conditions: what it reads (`nvram_get("x")`, `open("/dev/x")`, `ioctl(fd, CMD)`, `fopen("/proc/...")`, `/var/run/*.pid`) and what makes it bail out.
3. Cross-check with `strace -f -s 200` output from the emulated run: last syscall before exit, failed opens (`ENOENT`), failed ioctls.
4. Write the explanation in ATTEMPTS.md with function address + string + syscall evidence.

## 5a. Missing real-world services: MOCK them, do not patch the firmware (required rule)
The firmware image never contains everything the device runs. Whenever RE shows the target waiting on, or failing
against, something that exists on the real device but not in the lab, the default fix is a **mock of that service**,
not a patch to the firmware binary. Typical cases:
- **Vendor secure-world services** (OP-TEE pseudo-TAs/TAs compiled into the vendor `tee.bin`, TrustZone SMCs):
  add lab stub/mock PTAs with the same UUIDs to the lab OP-TEE.
- **Factory-provisioned data** (serial, MAC, per-device secrets, bootblock, device certs, OTP/fuse values):
  provision lab values into the same partitions/files the firmware reads.
- **Peripheral MCUs, sensors, co-processors, cloud/update endpoints, D-Bus services backed by hardware:**
  a mock that speaks the same interface (socket, D-Bus name, ioctl, register range).

How to build a mock:
1. RE the caller to get the exact interface: UUID/name, command IDs, parameter layout, which return codes it treats as fatal.
2. If the vendor implementation is in the image (e.g. PTA handlers in `tee.bin`), RE it too, so the mock returns the
   same *shape* of answer.
3. Start with the smallest mock that lets the caller proceed the way the real device would (a clean "not found"
   if the caller tolerates it; otherwise minimal working behaviour with lab-derived keys/data).
4. Mocks live in `run/` (e.g. `run/tee/pta/`, `run/mocks/`), never in `orig/`; one row per mock in the EMULATION.md
   fidelity table ("mocked: <what>, evidence: <addr/string>, real behaviour: <...>").

Patching the firmware binary (e.g. NOP/`ret` an instruction) is the **last resort**, allowed only when a mock is not
feasible. Reason: a patched binary is no longer the code under study, each patch hides behaviour that later stages may
depend on, and patches accumulate per call site where a mock fixes every caller at once. If you patch: patch a copy,
record the offset, original bytes, new bytes and why a mock was not possible, and re-evaluate it every iteration.

### 5b. Gates that block the run: classify, then hook in the process (required triage)
When a boot/service step fails on a key, certificate, signature or "is X present" gate, find the check in the binary
(r2/rabin2 static RE, then confirm live: QEMU gdbstub for secure world/kernel, gdb/gdbserver or a probe inside the
guest process) and classify it BEFORE acting:
1. **Build/environment bug** (wrong key compiled in, missing kernel option): fix the build. Always check first: a
   "signature failure" is often our own wrong key (ATTEMPTS #35).
2. **Verification-only** (signature/cert/hash/presence check whose only output is pass/fail): hook it to pass.
3. **Secret-consuming** (value feeds a KDF/HMAC/decrypt): "return true" cannot work; provision a lab value through the
   firmware's own tooling (e.g. bootblocktool), stored by path + hash only.
4. **Missing hardware** (secure element, MCU, sensor): mock per §5a; if a mock is not feasible, hook the availability gate.
Prefer firmware config over code (e.g. a settings key) when one exists.

How to hook without touching the signed image: an in-process runtime patcher (`run/hooks/axislab_hook.c`, loaded with
LD_PRELOAD from a systemd drop-in on the writable overlay). Each row: exe path, offset, ORIGINAL bytes, new bytes, reason.
The hook applies only if `/proc/self/exe` matches and the original bytes match exactly, otherwise it refuses and logs,
so a firmware update can never get a blind patch. Every hook is a row in EMULATION.md and an ATTEMPTS entry.

## 5. Fix catalog (environment-side; smallest first)
| Need | Fix |
|---|---|
| NVRAM keys | FirmAE `libnvram` via `LD_PRELOAD`, seeded from defaults found in the firmware (`nvram.default`, `/etc/*.default`, strings near `nvram_get` calls). Add keys one at a time based on evidence |
| `/dev/*` nodes | create nodes; for unsupported ioctls, add a small `LD_PRELOAD` stub that returns success for that specific ioctl, and document it |
| Network interfaces | create the expected names (`br0`, `eth0.1`) and IPs inside the guest; match the daemon's bind address |
| Hardware/board check | provide the expected value (MAC/model/serial) in NVRAM or the file it reads; if the check is code-only, stub that one check and record it explicitly as a deviation from real behaviour |
| Missing runtime files | recreate what other init steps would produce (`/var/run`, `/tmp/*.conf`); take content from the scripts that normally write them |
| Watchdog/reboot loops | disable the watchdog daemon in init, or stub `/dev/watchdog` |
| Unneeded daemons crashing | remove them from init in the patched copy (wifi, LEDs, cloud agents); the cloud agent must never get network anyway |

Every fix is a file in `run/patches/` plus a line in ATTEMPTS.md: *why (evidence)*, *what*, *result*.

## 6. Done criteria
See px-emulate "Verification". Then write DEBUG.md with the `px-live-debug` skill.
