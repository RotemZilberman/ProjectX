---
name: ProjectX Report Writing
description: How to write a vulnerability report that a vendor can reproduce and act on. Uses only accepted records.
---

# Report writing

Use only the records you were given, and cite their IDs. Add no new claim, number or impact.

1. **Title:** flaw, component, attacker position, effect.
2. **Affected:** exact product, version and hash. List tested versions apart from versions you only infer.
3. **Attacker:** starting position, needed privileges, needed configuration, and what they gain that they lacked before.
4. **Reproduction:** numbered steps from a clean state, expected result, actual result, success rate and negative control.
5. **Cause:** file, function, line or offset, the missing check and the CWE.
6. **Impact:** list what was shown and what is possible but not shown separately.
7. **Fix:** the check to add and where. Say whether it was tested.
8. **Method:** tools, versions and any AI assistance.

**Reports get rejected for** vague versions, exaggerated impact, no gain for the attacker, raw tool output, or steps that do not work. Before sending, someone who did not find the flaw reproduces it from the text alone, and every cited line is checked in the stated version.

Write plainly. Give no exploit code, secrets or personal data, and never link disclosure to payment.

Sources: [CERT/CC useful reports](https://certcc.github.io/CERT-Guide-to-CVD/howto/initiation/useful_reports/), [CERT/CC validation](https://certcc.github.io/CERT-Guide-to-CVD/howto/coordination/validation/), [Microsoft requirements](https://www.microsoft.com/en-us/msrc/requirements-for-complete-vulnerability-reports), [Stenberg on AI reports](https://daniel.haxx.se/blog/2025/07/14/death-by-a-thousand-slops/)
