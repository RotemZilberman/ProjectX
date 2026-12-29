# Disclosure and legal records

**Optional.** The operator handles vendors outside ProjectX and has postponed the legal questions. The audit and proof steps do not need this page.

ProjectX keeps the case log, computes dates and lists what is missing. **It contacts nobody and decides nothing.** This page is not legal advice. Sources were read in December 2026.

```sh
cp templates/LEGAL.md targets/<t>/LEGAL.md                # a person or lawyer fills this in
tools/px-run.sh disclosure <t> legal                       # open questions
tools/px-run.sh disclosure <t> open "<vendor>" "<product>" L-1 --policy "<URL>, saved <date>" --by <alias>
tools/px-run.sh disclosure <t> ready D-1                   # what blocks the report
tools/px-run.sh disclosure <t> draft D-1
tools/px-run.sh disclosure <t> record D-1 report_approved "Read and approved" --by <alias>
tools/px-run.sh disclosure <t> record D-1 report_sent "Vendor portal, ticket 123" --by <alias>
tools/px-run.sh disclosure <t> list                        # due actions
```

A report can be approved only after every legal question has an answer, every lead has a complete proof package and a severity, and the cited files are unchanged.

## Dates

| Rule | Default | Source |
|---|---|---|
| Planned publication | 90 days after the first report | [Project Zero](https://projectzero.google/vulnerability-disclosure-policy.html). It plans 60 days from February 2027 and 30 from January 2028. [CERT/CC](https://certcc.github.io/certcc_disclosure_policy/) uses 45 |
| Second attempt | 5 working days | [ZDI](https://www.zerodayinitiative.com/advisories/disclosure_policy/) |
| Consider a coordinator | 5 more working days | ZDI |
| Known exploitation | 7 days | [Google](https://about.google/company-info/appsecurity/) |

Set another period with `--days`. Change a date with `deadline_changed` and `--value`. Public holidays are not known to the tool.

## Only a person may

Confirm the authorization, approve and send a report, choose the severity, change a deadline, bring in a coordinator, request a CVE ID, accept program terms, publish, and clear a legal hold.

## Before you report

- A `security.txt` file is a contact, not permission. A bounty policy may limit publication or forbid sharing that a report exists.
- Send no details to a general mailbox. Ask for a secure channel first.
- Never test a key or password from firmware against a live service.
- The supplier's own CVE authority must get the first chance to assign an ID ([CNA rules](https://www.cve.org/Resources/Roles/Cnas/CNA_Rules_v4.2.1.pdf)).
- **On a legal threat:** stop testing and publication, record `legal_hold`, keep everything and reply only through a lawyer.

## Background for your lawyer

**Israel.** Section 4 of the [Computers Law, 5755-1995](https://www.wipo.int/wipolex/edocs/lexdocs/laws/he/il/il089he.pdf) covers unlawful intrusion into computer material. Section 6 covers software made for unlawful acts. We saw no research exemption in the text. State Attorney Guideline 2.38 is [reported](https://www.law.co.il/en/news/2018/08/27/state-attorney-guidelines-unlawful-penetration-computers/) to weigh good faith, but we could not open the guideline. We found no current rule on whether sending a reproducer abroad needs an export licence.

**United States.** [Federal charging policy](https://www.justice.gov/jm/jm-9-48000-computer-fraud) declines good-faith research cases but creates no rights. The [DMCA exemption](https://govinfo.gov/content/pkg/FR-2024-10-28/pdf/2024-24563.pdf) needs a lawfully acquired device or the owner's permission, and it does not protect against other laws. It must be renewed in October 2027.

**European Union.** [Reporting duties](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting) under the Cyber Resilience Act fall on manufacturers. Your message about active exploitation may start their 24-hour period, so state evidence and time exactly. Researcher protection differs by country.
