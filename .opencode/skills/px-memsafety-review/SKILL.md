---
name: ProjectX Memory Safety Review
description: Questions that confirm or refute buffer, integer, lifetime and format flaws in C and decompiled code, with the common false positives.
---

# Memory-safety review

Prove a bound with exact types and ranges: largest possible input, size of the destination, width and sign of each variable, on this processor.

| Pattern | Question that decides it | Often a false alarm because |
|---|---|---|
| Copy without a limit | What is the longest source over all callers? | The source is constant or already limited |
| Limit taken from the source | Is the limit compared with the destination size? | An earlier check bounds it |
| Off by one | At the longest input, which index receives the final zero byte? | The buffer is declared one byte larger |
| `snprintf` result reused | Is the return value used as an offset or length? | The result is ignored and the text only truncates |
| `strncpy` without a final zero | Is it read as a string before it is terminated? | The buffer was zeroed and the copy is one shorter |
| `n * size` in an allocation | Can `n` reach the wrap value at this width? | `n` comes from a 16-bit field |
| `len - header` | Is `len >= header` shown on every path? | A minimum length was checked first |
| Signed length | Can it be negative when it becomes `size_t`? | The comparison is already unsigned |
| Narrow variable | Do check, allocation and copy use the same width? | The protocol limits the value |
| `sizeof` of a pointer | Is the operand an array here, or a parameter? | It is a real array in scope |
| Use after free | Which copies of the pointer survive the free, and is one used? | It is reassigned, or the paths exclude each other |
| Double free | Can one path reach both frees with one value? | The pointer was set to NULL |
| Uninitialized read | Does a success path skip the write? | The callee writes on all paths |
| Format string | Can the attacker influence the format, not just an argument? | The format is constant |
| Shared state | Can two threads or connections reach it without a lock? | The object belongs to one connection |

Mitigations such as stack canaries do not remove a flaw. Record them only as context. The compiler can delete checks that rely on undefined behavior, so a check in the source may be missing from the binary.

Sources: [SEI CERT C](https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard), [Trail of Bits Testing Handbook](https://appsec.guide/docs/languages/c-cpp/), [TAOSSA sample chapter](https://ptgmedia.pearsoncmg.com/images/9780321444424/samplepages/0321444426.pdf), [CWE-787](https://cwe.mitre.org/data/definitions/787.html)
