---
name: ProjectX Taint Review
description: How to judge whether attacker-controlled data reaches a command, path, format or query without a sufficient check, including flows between processes.
---

# Taint review

**Sources:** CGI variables and standard input, request headers and body, sockets, D-Bus and ubus arguments, uploaded files, replies to DHCP, DNS, NTP or update requests, and settings that a lower role can write.
**Hops that hide a flow:** NVRAM, UCI and other settings stores, files, environment variables, sockets, generated configuration files.
**Sinks:** `system`, `popen`, `sh -c`, `eval`, Lua `os.execute`, vendor wrappers around them, file names, format strings, archive extraction.

## Is the check enough?
1. Does it run on every path, for every writer of the value? The weakest writer decides.
2. Is the checked value the used value? Look for later decoding, copying or parsing.
3. Does it fit the sink? Blocking one character does not make text safe for a shell. An allow list of characters can.
4. Is the quoting meant for this interpreter? Lua `%q` quotes for Lua. Double quotes still allow shell expansion.
5. Is the pattern anchored at both ends? `inet_aton` in glibc accepts trailing text.
6. With no shell involved, can the value still become an option such as `-o`?
7. Does a failed check stop processing? What happens to truncated input?

## Flows between processes
Pair each reader with its writers by the shared key. Record `writer:line`, key, check, `reader:line`, user of the reader, `sink:line`. If the other side is not shown, name the key in `unknowns`.

## Usually not a flaw
- The value passes through an integer conversion and only the number reaches the command. The number can still be a bad size or index.
- The program runs through `execve` with a fixed path and separate arguments.
- The dangerous call exists, but another variable reaches it.
- Only an administrator can set the value, and administrators may already run commands.

Sources: [Karonte](https://sites.cs.ucsb.edu/~vigna/publications/2020_SP_Karonte.pdf), [Mango](https://www.usenix.org/system/files/usenixsecurity24-gibbs.pdf), [SaTC](https://huhong789.github.io/papers/chen:satc.pdf), [LuaTaint](https://arxiv.org/pdf/2402.16043), [CERT STR02-C](https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard/recommendations/characters-and-strings-str/str02-c), [Talos 2024-2023](https://talosintelligence.com/vulnerability_reports/TALOS-2024-2023)
