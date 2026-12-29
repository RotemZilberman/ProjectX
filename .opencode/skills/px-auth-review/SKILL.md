---
name: ProjectX Auth Review
description: How to check authentication, authorization, sessions and trust boundaries in device web interfaces, D-Bus services and privileged helpers.
---

# Auth review

**Main question:** which part decides access, on which form of the request, and does the part that acts use the same form and the same identity?

## Web
1. List every route with its handler, required role and the line that enforces it. A route without a stated role is an open question.
2. Compare how the access rule and the handler decode, merge slashes, resolve dots and treat case, suffixes and trailing segments.
3. Apache: `<Location>` can override `<Directory>`, and many URLs can reach one file. `<Limit>` may leave other methods open.
4. nginx: `proxy_pass` without a path forwards the client's original form. A nested block that sets one header drops the inherited ones.
5. lighttpd: the first matching `auth.require` prefix wins, after rewriting.
6. Is the rule the same over HTTP/1.1 and HTTP/2, IPv4 and IPv6, and each virtual host?
7. Does any part take an identity, address or verdict from a header that the client can set?
8. Can remote traffic arrive from loopback through a proxy?
9. Does every case in the handler call the permission check? Follow it into included files and called programs.
10. What happens if the check fails to run: timeout, missing file, failed lookup? It must deny.

## Sessions
New token at login, old token refused, logout and password change end sessions on the server, unpredictable tokens, state changes protected against cross-site requests.

## D-Bus, sockets and helpers
- Build a table of every method and its check. An open `send_destination` is not a flaw if the service authorizes each call.
- A polkit subject built from a process ID can change before the check. The bus name is safer.
- A root proxy may replace the caller's identity with its own.
- Arguments must be checked on the privileged side.
- Abstract Unix sockets have no file permissions.

## Not enough on its own
A 200 response, a different error page, a public login route, a hidden button that the server still protects, or a setuid bit. Evidence is the deciding line, the acting line and an action or protected data obtained by the wrong role.

Sources: [Orange Tsai](https://blog.orange.tw/posts/2024-08-confusion-attacks-en/), [Searchlight Cyber on PAN-OS](https://slcyber.io/blog/nginx-apache-path-confusion-to-auth-bypass-in-pan-os), [watchTowr on FortiWeb](https://labs.watchtowr.com/when-the-impersonation-function-gets-used-to-impersonate-users-fortinet-fortiweb-auth-bypass/), [Apache sections](https://httpd.apache.org/docs/2.4/sections.html), [OWASP ASVS 5](https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en), [Backhouse on polkit](https://blog.github.com/security/vulnerability-research/privilege-escalation-polkit-root-on-linux-with-bug/), [SUSE on qSnapper](https://security.opensuse.org/2026/05/26/qsnapper-dbus-issues.html)
