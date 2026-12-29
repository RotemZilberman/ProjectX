# Give authorization and workflow rules their own coverage report

ProjectX architecture proposal · 29 December 2026 · Design only

**Add a second review queue to Stage 3.** Keep the current code review running. Populate the new queue from approved product rules and existing acceptance tests. Give each documented workflow a place in the report even when the code review produces zero candidates. Use 10 or 20 as a batch size. Keep the full backlog visible.

The question behind “A missing login check elsewhere can slip through” is simple. If a release promises that a user must sign in for two different operations, can we show evidence for **both**? A useful report should name the operation we cannot account for, even when every test that ran passed.

## Where the current architecture loses that information

| Current behavior | Consequence for the design |
| --- | --- |
| [The campaign](../tools/px_training/campaign.py#L296-L310) calls the auditor in batches and reports functions reviewed. [The auditor](../tools/px_training/auditor.py#L156-L170) starts with `sinks.scan()` and [assigns those units to sink triage](../tools/px_training/auditor.py#L189-L198). | Changing the triage prompt cannot give a documented rule its own work item if no unit represents it. |
| [The role map](../tools/px_training/auditor.py#L10-L15) already supplies authorization guidance to surface and configuration review. Several other roles share taint and memory safety guidance. | Reuse the existing authorization vocabulary. Give policy review its own inputs and completion criteria. |
| [Task coverage](../tools/px_training/auditor.py#L255-L262) groups outcomes by role. [Release evidence](../README.md#L75-L85) includes test totals, code coverage and descriptive IDA counts. | None of these totals says how many required permissions or state transitions have matching evidence. |

This is a gap in what ProjectX can account for. It does not establish that any product lacks a login check.

## What counts as a flow?

Use a named product operation with a defined starting state and expected outcome. Group related operations into one workflow for a reviewer. Count each independently required behavior within it as a separate **case**.

A binary can have a manageable number of functions and still have too many execution paths to enumerate. Loops repeat, configuration changes behavior, and a workflow may span several requests or processes. Conversely, two operations can use the same function while promising different behavior. Counting functions would merge those promises.

Keep IDA references as optional, build-specific annotations on a case. The [current IDA readers](../tools/px_training/reports.py#L115-L128) summarize exports. A reference can help a maintainer locate implementation context. It cannot establish the intended permission, certify that every flow is known, or substitute for a test result. Start with the product contract. If only a binary is available, report **inventory incomplete** until an owner supplies or approves a behavioral specification.

## Worked example — a fictional document editor

Suppose the release specification says that saving and publishing both require sign-in, only an editor may publish, and publication requires approval. The team has five acceptance cases for this example.

| Case | Operation and starting conditions | Required outcome | Evidence in this build |
| --- | --- | --- | --- |
| S1 | Signed-out user saves a draft | Denied, draft unchanged | Matches |
| S2 | Author saves their own draft | Saved, still a draft | Matches |
| P1 | Signed-out user publishes an approved draft | Denied, draft stays approved | Missing |
| P2 | Signed-in reader publishes an approved draft | Denied, draft stays approved | Matches |
| P3 | Editor publishes an unapproved draft | Denied, draft stays unpublished | Matches |

The report should say **4 of 5 cases have matching evidence. Publishing is incomplete.** S1 cannot close P1, even if both operations share a login component. P2 cannot close it either, because a signed-in reader has a different identity state. A denial message alone leaves the stored state unknown.

There is a second gap here. The five cases omit successful publication by an editor. A reviewer should flag that omission for the policy owner. If approved, the new case enters the next inventory revision and the report becomes 4 of 6. Preserve the old snapshot. This is why even 100% of a declared inventory needs a scope statement.

## Proposed data flow

1. **Define the inventory before reading results.** A maintainer approves a versioned list of workflows, cases, policy citations and exclusions. Start with product requirements, role tables and lifecycle specifications. Compare that list with the existing acceptance suite in both directions. Show rules without tests and tests without rules. If sources disagree, record the question for the owner.
2. **Join saved evidence locally.** Reuse [ProjectX report provenance](../README.md#L87-L94). Add a case-level result file alongside aggregate test reports. Require a stable test ID, build, configuration, rule revision, test revision, result digest and observed assertions. A test count or test name alone cannot close a case.
3. **Compute outcomes in code.** For each case, require all declared assertions. A current observed contradiction requires review even if another run passed. Missing, skipped, stale or partial evidence stays incomplete, with its reason. Keep unclear policy separate. Record approved exclusions with rationale and show their count.
4. **Review one workflow at a time.** Give the reviewer the relevant rules, related cases, saved assertions and unresolved questions. Ask for a short explanation of what is supported, what is missing and which source resolves each claim. Have a second reviewer check disputed interpretations. Only a policy owner can change expectations or approve exclusions.
5. **Publish alongside the existing summary.** Show the inventory revision, build, included workflows, case outcomes and pending reviews. Leave [existing proof and human decision gates](AUDITING.md#L1-L12) intact. A missing test is a coverage gap. A conflicting result needs investigation. Neither automatically becomes a verified finding.

A minimal proposed record for the missing case looks like this.

```json
{
  "workflow": "publication",
  "case_id": "P1",
  "policy_ref": "editor-spec@3#publication",
  "given": {"identity": "signed_out", "document": "approved"},
  "action": "publish",
  "expected": {"decision": "deny", "document_after": "approved"},
  "test_ids": [],
  "evidence": []
}
```

Keep expected behavior in the approved inventory and observations in separate append-only records. The example shows their joined view. Reuse reviews only when the policy, build, configuration, test and evidence identities still match.

## How to spend ten agent reviews

Run the inexpensive comparison over **every** case first. Spend agent time on interpretation. One task covers a workflow and its related cases so the reviewer can see omissions across roles and states.

| Slots per ten | Review assignment |
| --- | --- |
| 4 | Changed requirements or disputed evidence awaiting a release decision |
| 3 | Workflows with incomplete evidence, oldest first |
| 2 | Least recently reviewed workflows from different product areas |
| 1 | A reproducible sample of apparently complete work to check review quality |

Double the allocation for twenty. Deduplicate by workflow, fill spare slots from the oldest outstanding work and persist the queue between batches. Display all contradictions immediately, regardless of the batch limit. If 30 workflows need review and ten are assigned, the report must still show the other 20. A finished agent task never changes a missing observation into a pass.

## Smallest useful implementation

**First change — a local report with synthetic fixtures.** Add a proposed `policy_coverage.py` beside [reports.py](../tools/px_training/reports.py) and a separate `tests/test_policy_coverage.py`. Read two saved files, the inventory and case results. Produce a deterministic table with evidence references. No IDA integration, model calls or live execution are needed for this milestone.

**Second change — independent scheduling.** Once the report is reliable, add an optional review step in [campaign.py](../tools/px_training/campaign.py#L296-L310) alongside the current audit. Schedule it independently of the existing early return when no code folders exist. Preserve the [methodology's scope, lab and readiness gates](../METHODOLOGY.md#stage-3--audit-and-prove). Keep the two budgets and progress counters separate.

**Third change — evaluate the agent contribution.** Compare the deterministic table alone with the same table plus reviewer notes on a held-out set of fictional workflows. Measure valid omissions identified, unsupported claims, reviewer minutes and cost. Add agent review only where it improves decisions.

### Pilot acceptance criteria

- An empty code review queue still produces the five-case example and names P1.
- A shared implementation reference, duplicate test or aggregate green suite cannot inflate coverage.
- A changed configuration invalidates old evidence. Contradictory current results remain visible.
- An empty inventory reports unknown scope. A batch limit never shrinks the denominator.
- The report distinguishes a missing rule, a missing observation and an observed disagreement. Each has an owner and a different next action.

**Start with the five-case fixture.** If ProjectX can explain exactly why publishing remains unaccounted for while saving is covered, the architecture has addressed the original concern at the reporting layer. Whether the product actually enforces the rule remains a separate evidence question.
