---
name: ProjectX Triage and Scoring
description: How to group leads by root cause, estimate CVSS v4.0, and set priority without mixing severity, likelihood and urgency.
---

# Triage and scoring

## Group
- Two leads share a cause if one fix stops both. The same sink reached by many routes is one flaw with many entry points.
- Equal stack traces or equal functions only suggest a group. A person confirms it, and a split undoes it.

## CVSS v4.0
Score one flaw at a time, on the shipped configuration that is vulnerable. Give a reason for each metric.
- **AC** is about defenses that must be defeated, such as a secret or address randomization. **AT** is about conditions that must exist, such as a race or a position on the network path.
- **PR** counts privileges needed before the attack. **UI** is passive if a normal action is enough.
- **VC, VI, VA** describe the vulnerable system. **SC, SI, SA** describe other systems that are harmed.
- Claim only the impact that the evidence supports. A read overflow is not automatically full loss of confidentiality.
- The score is an estimate by a named person. It is not risk.

## Priority
| Priority | Rule |
|---|---|
| P0 | Remote before login, default configuration, shown at R3 or higher |
| P1 | Remote before login at R2 or higher, or after login at R3 or higher |
| P2 | Other accepted findings |
| P3 | Hardening |

Keep three separate facts: severity (CVSS), likelihood (EPSS or known exploitation) and priority. Never multiply them. An unpublished flaw has no EPSS value, which is not the same as zero.

## Known vulnerabilities
`not_affected` needs evidence and a person. "We could not reproduce it" is `under_investigation`.

Sources: [CVSS v4.0](https://www.first.org/cvss/v4.0/specification-document), [EPSS FAQ](https://www.first.org/epss/faq), [CISA SSVC](https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc), [CNA rules](https://www.cve.org/Resources/Roles/Cnas/CNA_Rules_v4.2.1.pdf), [Klees et al.](https://arxiv.org/pdf/1808.09700), [OpenVEX](https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md)
