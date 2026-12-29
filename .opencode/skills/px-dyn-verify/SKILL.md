---
name: ProjectX Dynamic Verification
description: How to plan a lab check that confirms or refutes one lead, which controls it needs, and where it must stop.
---

# Dynamic verification

Run only against our own copy in the isolated lab. A person approves each plan, or approves the target once with a standing approval. The supervisor's limits apply in both cases.

| Level | What it shows |
|---|---|
| R1 | The code is loaded in the running lab |
| R2 | A lab request reaches the entry function |
| R3 | Marked input reaches the sink |
| R4 | The fault itself: a crash at the sink, a shell error, a wrong access decision |
| R5 | The real effect, end to end, while the debugger saw our input at the flawed line |

**Aim for R5.** R4 leaves the lead "partial". The measured facts give the goal for this flaw. Stop there: no persistence, no protection bypass, no other command, no traffic outside the lab.

## Choose the check
Every R5 plan needs a probe at the flawed instruction, named as `sink`. `capture` may be empty.

| Claim | `oracle` | Trigger | Control |
|---|---|---|---|
| Command injection | `command-run` (R5) | Close the quote, then `{command}`: `%27;{command};%27` | An ordinary value |
| Memory corruption | `pc-control` (R5) | `{pattern:N}`, long enough to reach the return address | An ordinary value that reaches the same line |
| Leaked secret | `login` (R5) | First request leaks it, last one uses `{got:name}` | The protected page without a secret |
| Missing access check | `access` (R5) | Request by the wrong identity, with `proof_text` | A route known to refuse that identity |
| Path traversal | `canary-read` (R5) | Path to the planted canary | Path inside the folder |
| Denial of service | `crash` (R5) | The input that stops it | The largest legal input |
| First steps | `marker-at-sink`, `oversize` (R3), `shell-syntax`, `format-literal` (R4) | `{marker}`, `{fill:N}`, one quote, `{marker}%25%25{marker}` | The same without the trigger |

`access` and `login` need `positive`: the same page opened by an allowed identity.

**Placeholders.** `{command}` is the only way to run something. The supervisor writes it: a sum saved to a new file. Around it, use only separators and quotes. `{command:nospace}` avoids spaces, `{command:print}` prints to the reply, `{command:raw}` skips URL encoding. For `login`, add
`"extract": [{"name": "key", "request": 0, "after": "token=", "before": ";"}]`. It searches headers and body of that reply. `{got:key:url}` encodes the value, and `{basic:admin:key}` builds a Basic login.

**Text protocols.** A `tcp` or `udp` endpoint takes `text` with real line ends, or `raw_hex`. `{length}` is the body size and `{host}` the lab address:
`{"endpoint": "sip", "identity": "anonymous", "text": "OPTIONS sip:{host} SIP/2.0\\r\\nContent-Length: {length}\\r\\n\\r\\n"}`

A marker at the sink proves reachability, not injection. Races and sanitizer builds have no automatic check yet. Say so in `unknowns`.

## Controls
1. Normal input: the service stays healthy.
2. Negative control: the same request without the trigger. The detector stays silent.
3. Positive control: a known call that proves the breakpoint works.
4. Patched build, if one exists: the effect is gone and normal use still works.
5. Repeat from a clean snapshot, at least three times.

## Read the result honestly
`confirmed` needs a clean negative control. `not_reproduced` does not mean safe. Use `inconclusive` if the lab lacks hardware or a control failed. Code that our requests did not reach is not proven dead.

Tie the log to the run: build hash, boot or container ID, run token, exact request and time. Loading a snapshot restores an old boot ID, so the run token is needed too.

Sources: [Project Naptime](https://projectzero.google/2024/06/project-naptime.html), [OWASP authorization tests](https://wstg.owasp.org/latest/09-Authorization/02-Bypassing_Authorization_Schema/), [AddressSanitizer](https://clang.llvm.org/docs/AddressSanitizer.html), [QEMU user mode](https://www.qemu.org/docs/master/user/main.html), [GDB dprintf](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Dynamic-Printf.html), [Klees et al.](https://arxiv.org/abs/1808.09700)
