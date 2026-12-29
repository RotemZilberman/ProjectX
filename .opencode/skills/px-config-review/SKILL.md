---
name: ProjectX Config Review
description: What to check in systemd units, web servers, TLS, SSH, firmware updates and debug access, and how to tell a hardening suggestion from a vulnerability.
---

# Config review

| Area | Check | Acceptable difference |
|---|---|---|
| systemd | Non-root user, `NoNewPrivileges`, `ProtectSystem=strict`, small capability set, system call filter, limited address families, no secrets in `Environment=` | Hardware or update services that need more, with the reason stated |
| Web server | Default deny, no `.htaccess` overrides, internal locations marked internal, normalization enabled | Hidden version banners are hygiene only |
| TLS | 1.2 or 1.3 only, no static RSA, one private key per device, outgoing clients verify chain and host name | Self-signed certificate on a local device with its own key |
| SSH | Off by default or keys only, no root password login, no forwarding, host keys generated per device | Enabled later by an authenticated administrator |
| Updates | Signature checked before anything is parsed, mounted or run. Manifest bound to each image by hash. Same bytes checked and installed | Writing to an inactive slot first |
| Rollback | Version compared with a protected counter. A valid signature does not prevent a downgrade | Authorized recovery to a permitted version |
| Credentials | Unique per device or set by the user. Not derived from a serial or MAC address | None |
| Debug | Serial console, telnet, test endpoints disabled or protected | Physical access with protection |

The first value wins in `sshd_config`. Read `Include` and `Match` in order. An unsupported systemd setting is ignored silently, so confirm it on the running service.

## Vulnerability or hardening?
Report a `candidate` only if all of these hold: a named attacker with a starting position, a boundary that the product promises, reachable in the shipped configuration, and a gain the attacker did not already have. Otherwise use `triage` with the reason.

Missing sandbox options, banners and missing HSTS on a local address are hardening. Shared default passwords, shared private keys, unsigned updates from an untrusted channel and unauthenticated state changes are flaws.

Record a found password, key or token by path and line only. Never quote its value.

Sources: [systemd.exec](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html), [Mozilla TLS](https://ssl-config.mozilla.org/guidelines/latest.json), [RFC 9325](https://datatracker.ietf.org/doc/html/rfc9325), [NIST SP 800-193](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-193.pdf), [ETSI EN 303 645](https://www.etsi.org/deliver/etsi_en/303600_303699/303645/03.01.03_60/en_303645v030103p.pdf), [OWASP ISVS](https://github.com/OWASP/IoT-Security-Verification-Standard-ISVS), [Linux kernel on security bugs](https://docs.kernel.org/process/security-bugs.html)
