# ProjectX — Controlled Lab Workflow

Drafted 2026-12-02. Everything here is **[Rec]** unless tagged. The workflow covers only targets with a scope record. It contains no exploitation, scanning of others' systems, or evasion steps.

```
 ┌─────────┐   ┌──────────┐   ┌──────────┐   ┌───────────┐   ┌──────────┐   ┌────────────┐
 │0 Scope  │──▶│1 Acquire │──▶│2 Analyse │──▶│3 Validate │──▶│4 Report  │──▶│5 Close-out │
 │ record  │   │ & isolate│   │ (static, │   │ (minimal, │   │ (CVD)    │   │ & archive  │
 └─────────┘   └──────────┘   │  fuzz,   │   │  in lab)  │   └──────────┘   └────────────┘
      ▲                       │  emulate)│   └───────────┘
      └──── scope check at the start of every session ───┘
```

## Folder layout

```
ProjectX/
  scope/            one file per target: SCOPE-<id>.md (+ signed authorization PDFs)
  lab/              versions.txt, VM build notes, network config
  targets/<id>/     firmware/binaries (encrypted at rest, git-ignored)
  notes/<id>/       dated session logs (Markdown, in git)
  findings/<id>/    FIND-<n>.md, reproducer inputs, sanitizer logs
  reports/<id>/     vendor reports as sent, plus correspondence log
  disclosure-log.md one row per finding: dates, status, deadlines
```

---

## Step 0 — Record scope (before anything else)

Create `scope/SCOPE-<id>.md`:

```markdown
# SCOPE-<id>
- Target: <product, version/build, SHA-256 of image>
- Basis for authorization: [ ] I own the device/software  [ ] Written permission from <org/person>, dated <...>  [ ] Public VDP/bug bounty: <URL>, version of policy saved on <date>
- In scope: <e.g., static analysis of firmware v1.2.3; emulation in isolated lab; fuzzing of local copies>
- Explicitly OUT of scope: vendor cloud/APIs, update servers, other users' devices, any network outside lab VLAN, DoS of anything not in the lab
- Licence/EULA constraints: <reverse-engineering clause? NDA?>
- Data-handling: <expected secrets/PII? where stored?>
- Disclosure channel: <security.txt / PSIRT / bounty platform / maintainer email>
- Review date: <...>
```

**Gate:** no scope file means no analysis. Re-read the out-of-scope list at the start of every session and record that you did in the session log.

## Step 1 — Acquire & isolate

**Lab isolation:**
- Analysis VM(s) with snapshots. Revert to a clean snapshot after each session or target.
- **Default-deny egress**: host-only or internal network for emulated targets, no NAT. If a target needs "internet" to boot, give it a fake one (local DNS sinkhole and dummy HTTP), never the real internet.
- Capture all lab traffic (`tcpdump` on the lab bridge) so you can see attempted outbound connections and record them as findings if relevant.
- Physical devices (Phase 3) go on a separate switch/VLAN with no uplink, and never on your home Wi-Fi.
- Keep the analysis VM separate from accounts holding personal data (email, password manager, cloud sync off).

**Acquisition:**
- Download firmware only from the vendor's official public source or your own device. Record URL, date and SHA-256.
- Store originals read-only and encrypted at rest; work on copies.
- Treat images as untrusted: extract inside the VM with up-to-date tools.

## Step 2 — Analyse

Recommended order (cheap to expensive):

1. **Inventory**: `unblob` (and `binwalk` for comparison) → filesystem tree. EMBA run for SBOM and known-CVE matching.
   *Known CVEs in old components are inventory, not new research. Note them, but the vendor probably already knows.*
2. **Static triage**: `cwe_checker` on network-facing binaries; grep configs for hard-coded credentials and keys; Semgrep/CodeQL on any available source.
3. **Manual RE** in Ghidra on high-value code: network daemons, web/CGI handlers, update and authentication logic, parsers.
4. **Dynamic analysis in emulation**: QEMU user mode for single binaries, EMBA/QEMU system emulation for whole images. Interact only from inside the lab network.
5. **Fuzzing**: AFL++ + ASan/UBSan on OSS source builds; AFL++ QEMU mode for binary-only targets. Seed from legitimate sample inputs. Run campaigns ≥24h, repeated, before drawing conclusions (per Klees et al. 2018 **[Verified]**).

**Reproducible notes**: each session gets `notes/<id>/YYYY-MM-DD.md`:

```markdown
## Session YYYY-MM-DD  (scope re-read: yes)
- VM snapshot: <name>   Tools: see lab/versions.txt @ <git commit>
- Goal:
- Commands run (copy-paste, exact):
- Observations:
- Leads (hypotheses, not findings):
- Next:
```

Commit notes to git after each session. Never commit firmware, secrets or PII; enforce with `.gitignore` and a pre-commit secret scanner (e.g. gitleaks).

## Step 3 — Validate safely

A lead becomes a **finding** only when all of these are true:

- [ ] Reproduces from a clean snapshot using the recorded steps
- [ ] Root cause identified at code/function level (source line or Ghidra address)
- [ ] Shown on the **unmodified** target build (or the emulation difference is explained)
- [ ] Impact stated conservatively: what an attacker *could* affect, without building the attack
- [ ] Not already public (checked CVE/NVD, vendor advisories, issue tracker)
- [ ] Classified: CWE ID, CVSS v4.0 vector (mark it as your estimate)

**Proof-of-concept limits:**
- Allowed: a crashing input, a sanitizer report, a request that shows an auth check is skipped *against your emulated instance*, a screenshot or log.
- Not done in ProjectX: chaining bugs, bypassing mitigations, payloads or shellcode, persistence, anything run against real deployments. If a vendor needs more to reproduce it, offer a call or a more detailed root-cause write-up instead.

Write `findings/<id>/FIND-<n>.md` with the checklist above plus the minimal reproducer.

## Step 4 — Report (coordinated disclosure)

1. **Find the channel**: `security.txt`, `SECURITY.md`, PSIRT page, bug bounty. Follow the program's rules if one exists.
2. **First contact**: if no encrypted channel exists, send a short message asking for a security contact, without details. Use PGP if offered.
3. **Report template:**

```markdown
Subject: Security vulnerability report — <product> <version> — <short CWE title>

Summary: one paragraph, plain language.
Affected: product, versions/builds tested (SHA-256), configuration.
Not tested: other versions/models (state explicitly).
Classification: CWE-<id>; CVSS v4.0 <vector> (researcher estimate).
Technical details: root cause, location (function/offset/file:line).
Reproduction: environment (emulated/physical), minimal steps, attached input file.
Impact: conservative statement of what is affected.
Suggested remediation: e.g., bounds check, auth check, update component X.
Disclosure intent: I follow coordinated disclosure. Proposed public date: <report date + 90 days>,
  flexible if a fix is in progress. Please confirm receipt within 7 days.
Researcher: name/handle, contact, whether credit is desired.
```

4. **Track** in `disclosure-log.md`:

| ID | Vendor | Reported | Ack | Fix ETA | CVE | Public date | Status |
|---|---|---|---|---|---|---|---|

5. **Escalation timeline (default):**
   - No acknowledgement after 7 days: resend through an alternative channel.
   - No acknowledgement after 30 days: contact a coordinator (CERT/CC, CISA for US/ICS, the national CERT, e.g. CERT-IL/INCD).
   - Deadline reached without a fix: discuss with the coordinator. Publish an advisory (impact, affected versions, mitigations, **no exploit code**) only after the coordinator agrees or the agreed date passes.
6. **Never** condition disclosure on payment. Accept bounties only under published program terms.

## Step 5 — Close-out

- Publish (or let the vendor publish) the advisory once the fix ships. Credit as agreed.
- Archive: findings, reports and correspondence. **Securely delete** vendor firmware if the EULA/NDA requires it.
- Write a short internal lessons-learned note covering methods, tool gaps and time spent. No weaponized detail.

---

## Protecting sensitive data & real users (summary)

| Risk | Control |
|---|---|
| Emulated device contacts real vendor/cloud services | Default-deny egress, DNS sinkhole, packet capture, no NAT |
| Hard-coded keys / customer data found in firmware | Store only a hash + location; redact in notes and reports; tell the vendor privately |
| Leaking firmware through cloud tools or AI chats | Keep raw images and secrets local; give AI tools only small, redacted snippets you're allowed to share |
| Affecting real users | Never test against deployed devices or production endpoints; all PoCs run against lab instances only |
| Personal data on the analysis host | Separate VM, no personal accounts, disk encryption |
| Premature disclosure | Embargo tracked in disclosure log; findings repo private; no social-media teasers |
| Report lands with the wrong party | Verify the security contact via the vendor's official domain before sending details |
