---
name: ProjectX Encrypted Firmware Handling
description: What to do when a firmware image is encrypted - how to detect it, which legitimate public sources to search for documented decryption methods, legal gating, and when to stop and hand over to the human. Load when entropy analysis or recon shows an encrypted image.
---

# Encrypted firmware: legitimate routes only

## Detect
- `binwalk -E`: entropy near 1.0 across the whole image with no recognisable headers. Distinguish from plain compression: compressed data still has headers and boundaries that `unblob`/`binwalk` recognise.
- Vendor container headers with an "encrypted" flag, or images that won't extract while older versions of the same model do.

## Allowed routes, in order
1. **Older unencrypted version of the same model/series.** Vendors often introduce encryption at a certain version. The last unencrypted image may contain the code that decrypts newer ones (a "transition" image). Analysing your own downloaded copy of public firmware is normal practice. Record which version and why.
2. **Vendor GPL source releases.** Sometimes they include the update/decrypt tooling.
3. **Published research.** Blog posts, conference talks or papers that document the scheme for this vendor/series, and open-source tools that implement it (e.g., community firmware-decryption repos referenced by EMBA/unblob issues). Use them as published. Record links and licences.
4. **The user's own device.** If the human owns the device, they can supply a flash dump or an already-decrypted image from their hardware. This is a BLOCKED_NEEDS_HUMAN request, not something the agent does.

## Not allowed
- Attacking vendor servers, update endpoints or accounts to get keys or images.
- Extracting keys from secure elements/TPMs/TrustZone of devices, or any hardware attack. Out of scope for the agent.
- Using leaked confidential vendor material (leaked SDKs, NDA documents).
- Searching the web with secrets or private data from the target.

## Legal gate
Before using any decryption method, add a note to RECON.md: method, source link, and "basis: SCOPE.md authorization + lawfully obtained image; see project-plan §7 (DMCA §1201 security-research exemption, local law [Open])". If the scope file doesn't clearly cover decryption, set BLOCKED_NEEDS_HUMAN: "confirm decryption is in scope".

## If nothing public exists
Stop. Write in EMULATION.md: `STATUS: BLOCKED_NEEDS_HUMAN: encrypted image, no public method`, list the routes checked and what the human could provide (owned-device dump, vendor cooperation via the disclosure contact, a different in-scope model).
