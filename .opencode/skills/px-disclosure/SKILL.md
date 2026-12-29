---
name: ProjectX Disclosure Records
description: How to prepare a coordinated disclosure case with tools/px-run.sh disclosure, and which steps only a person may take. Load when asked about reporting to a vendor, deadlines, CVE requests or legal questions.
---

# Disclosure records

You may prepare drafts and point out missing records. **You may not** contact anyone, submit a form, approve a report, set severity, change a deadline, publish, accept terms or answer a legal question. Never write a person's alias into a command for them.

1. `tools/px-run.sh disclosure <t> legal` lists unanswered questions in `LEGAL.md`. A person or their lawyer answers them.
2. `disclosure <t> ready <case>` lists what blocks the report. `draft <case>` writes the text.
3. `disclosure <t> list` shows due actions. Tell the operator about anything overdue.

Defaults, which a person can change: publication 90 days after the first report, second attempt after 5 working days, then consider a coordinator after 5 more, and 7 days once exploitation is known. Project Zero plans 60 days from February 2027 and 30 days from January 2028. CERT/CC uses 45.

- A `security.txt` file is a contact, not permission to test.
- Never test a key or password from firmware against a live service.
- Stop at any legal threat. Record `legal_hold`.
- Telling a manufacturer about active exploitation may start its 24-hour reporting duty in the EU, so state the evidence and time exactly.

Sources: [CERT/CC policy](https://certcc.github.io/certcc_disclosure_policy/), [Project Zero policy](https://projectzero.google/vulnerability-disclosure-policy.html), [ZDI policy](https://www.zerodayinitiative.com/advisories/disclosure_policy/), [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116.html), [EU reporting](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting)
