# ProjectX remaining work and design coverage

**29 December 2026 · Reviewed revision `c2bde24276ed7572a73570abc0881971c1629496`**

The single-command pipeline is implemented. The two main validation gaps are **a complete run with real OpenCode agents** and **a successful hosted free-model check**. A third, narrower gap concerns IDA XML compatibility. The current deliverable is a reviewable evidence bundle. The broader audit design describes capabilities beyond that deliverable.

This register reconciles the [project plan](project-plan.md), [lab workflow](lab-workflow.md), [methodology](METHODOLOGY.md), [audit design](docs/AUDIT-ORCHESTRATION-DESIGN.md), [testing and memory guide](docs/TEST-METHODS-AND-AGENT-MEMORY.md), [training guide](docs/TRAINING.md) and [first gap report](WHAT_LEFT_FOR_FULL_PIPLINE.md) against tracked code and tests. It preserves the original requirement IDs. The review covered source and documentation only. Test results below come from the recorded handoff. No private workspace, installed application, provider account or target was checked again.

- [Immediate verification](#1-immediate-verification)
- [Execution and trust boundaries](#2-execution-and-trust-boundaries)
- [Original requirements](#3-original-requirements)
- [Phases, agents and skills](#4-phases-agents-and-skills)
- [Test evidence, history and evaluation](#5-test-evidence-history-and-evaluation)
- [Lab operations and disclosure](#6-lab-operations-and-disclosure)
- [Milestone reconciliation](#7-milestone-reconciliation)

## Implementation update

**29 December 2026, after the reviewed revision.** The sections below describe revision `c2bde24`. This table records what has changed since then. Everything not listed keeps its original assessment.

| Item | Status | Evidence and limits |
|---|---|---|
| V1 · Real agent run | **Open, blocks real use** | On 29 December 2026 the free tier answered OpenCode's default agent, and in the same minute refused `px-sink-triage` and `px-skeptic` with HTTP 429 `FreeUsageLimitError`, on both default models. Hypothesis: free models accept only OpenCode's own agent, so waiting does not help. Another provider, a paid model or a local model is needed. No agent has completed a stage. |
| V2 · Hosted inference | **Partly open** | A short prompt to the default agent works, also inside the sandbox. ProjectX's agents are refused, see V1. |
| V3 · IDA XML | **Closed for one toy program** | [Sample](tests/samples/toy.ida.xml) from IDA 9.4 with Ghidra's `idaxml.py` v5.0.2. The reader's two functions and three segments match IDA's own API. The exporter ran in batch mode with its version banner skipped. It writes the input MD5 as raw bytes, so other programs can produce invalid XML, which the reader rejects. |
| §2 · Intake | Closed, except for human judgment | The product must match the scope's `Target` line. An optional expiry date blocks new work. [Originals](tools/px_training/originals.py) are checked against their acquisition record. |
| §2 · Recon, emulation and recovery | Closed | A [stage ledger](tools/px_training/stages.py) records how each agent stage ended and seals it into the review. Tests cover reuse, failure, timeout, quota and a scope change during a stage. An interrupted agent stage restarts. It does not resume midway. |
| §2 · Free models only | Mostly closed | Both paths refuse unlisted models, stop on any reported cost and stop on quota. The check relies on the cost that OpenCode reports. The agents still use the operator's global OpenCode settings. |
| R-0.1, R-1.4 · Secrets | Implemented, hook not enabled | [Screening](tools/px_training/screen.py) covers tracked files, notes and tool reports. A test shows the hook rejecting a synthetic key. Enable it with `git config core.hooksPath .githooks`. Agent logs and attachments are not screened. |
| R-0.5 · Source lineage | Partial | Originals are hashed. Derived copies are not tracked. |
| R-2.4 · Stage ledger | Partial | Joined to the review. Load testing and per-tool limits remain. |
| R-4.4 · Regression evidence | Closed for supplied records | [Run records](tools/px_training/runrecords.py) compare two builds only when everything else matches. |
| §5 · Method coverage | Mostly closed | One record format covers the twelve methods, and SARIF 2.1.0 has a reader. The SARIF reader was tested with synthetic files only. |
| §5 · Project history | Partial | A cutoff hides later reviews and decisions. Attempt IDs are kept. Advisory history and reviewer evidence packets remain. |
| `px-test-evidence` skill | Added | [Skill](.opencode/skills/px-test-evidence/SKILL.md) |

| R-3.1 to R-3.4 · Audit skills and roles | Built, not yet run with a real model | 14 roles without tools and 9 new skills, based on published research. Tests use a stand-in agent. |
| R-5.1 to R-5.3 · Grouping, severity, exports | Closed | CVSS v4.0 matches the official examples. SARIF 2.1.0, OpenVEX and a report come from saved records. |
| R-1.1, R-1.2 · Offline toolbox and Ghidra | Built and run on arm64 | Pinned tools without network access. Tested on toy programs. The x86 build is untested. |
| R-6 · Calibration | Built, not measured | Four seeded pairs. A role needs 30 cases per arm before it may filter. |
| §6 · Disclosure and legal records | Tool support built | [Guide](docs/DISCLOSURE.md). Optional and outside the project's scope, see below. |
| Lead verification (new) | Built, tested on a toy device | [Audit guide](docs/AUDITING.md). No real target has been proven with it. |

| R-2.5 · Project MCP service | Dropped by the operator | The emulation agent uses an existing server instead, [radare2-mcp](tools/px-radare2-mcp.sh) 1.9.0: eight tools, offline, read-only and limited to one target. |

**Unattended campaign, 29 December 2026.** `campaign <target> --stage all --days N` runs every stage.

| Gap | Status | Evidence and limits |
|---|---|---|
| One command for all stages | Built | [campaign.py](tools/px_training/campaign.py). Tested from scope to proof package on the toy device with a stand-in agent. |
| Quota and restarts | Built | Waits 15, 30, then 60 minutes, and stops with a message after about a day of refusals. A stopped campaign continues. Tested. |
| Lab adapter | Built | [Template](templates/px-lab) and a self-test whose first error goes back to the emulation agent. No real agent has written an adapter for a real target yet. |
| Approval per plan | Changed | One standing approval per target. It ends when SCOPE.md changes and counts only while the sandbox is on. |
| Addresses and debugging | Built | The [debug loop](tools/px_training/debugloop.py) sets breakpoints on the live process, traces instructions, compares two requests and corrects its plan. |
| Audit coverage | Built | The limit counts new functions only. A function is given up after three unusable answers. |
| Agent access | Built for macOS | [Sandbox](tools/px_training/confine.py) for files, programs, local services, web and Docker. **Open:** a Docker build step can reach the internet. |

**Emulator goal and success, 29 December 2026.** All of it was tested on the toy device with stand-in agents.

| Topic | Now | Limits |
|---|---|---|
| What the emulator runs | Every component of one surface, such as SIP, from [a checked list](tools/px_training/surface.py). Missing hardware is mocked. The lab is not ready until the list is covered | The search for components was tested on an invented SIP firmware only. A link that leaves no trace in the files can be missed |
| Success | R5: the effect is shown end to end. [Definition](docs/AUDITING.md#what-counts-as-success) | Format string flaws and races usually stop below R5. Older R4 records now count as partial |
| The flawed line | The debugger stops there during the attack, and the result returns its address, registers and callers | gdb only. IDA supplies addresses through its exports and is not attached live |
| Leads that were dropped too early | Up to 16 rounds, a second model tries again, and each open lead has a reason | A wrong idea by both models still stays open |
| Text protocols | TCP and UDP requests with `text`, tested with a SIP message | One reply address. No multi-step dialog with values from earlier replies outside `login` |

**Operator decisions, 29 December 2026.**

- Approvals from vendors and contact with them are outside this project. ProjectX stops at the proof package.
- Legal answers are postponed until the first proof exists. Work stays local, in the emulator.
- The `disclosure` commands remain available and nothing depends on them.

**Per-role write limits (R-3.6).** The sandbox now limits where the recon and emulation agents can write. The audit roles have no tools.

## 1. Immediate verification

| Item | Current evidence | Record needed to close |
|---|---|---|
| V1 · Real agent run | [Runner integration tests](tests/test_runner.py#L60) substitute an agent process. They establish orchestration, handling of a missing result and timeout behavior. | A scoped, isolated run on an approved sample with the actual primary agents. Preserve revision, scope digest, free model IDs, stage outcomes, evidence references, final run ID, verified report digest and reviewer disposition. Record any reused stage separately. A blocked run demonstrates stop handling only. |
| V2 · Hosted inference | The [verification record](WHAT_LEFT_FOR_FULL_PIPLINE.md) reports exhausted free usage. Local validation and agent registration passed. | When free quota returns, retain the output of `tools/px-run.sh validate` and its `.px-training/validation-<run-id>.json`. Confirm inference was enabled, each call identifies its model and tokens with zero provider cost, and the unsupported claim was disputed. Inspect agreement and review status separately. See [validation logic](tools/px_training/validate.py#L6). |
| V3 · IDA XML | The [reader](tools/px_training/reports.py) accepts a limited XML structure. A genuine IDA 9.4 text listing is [covered](tests/test_records.py#L120). The handoff reports no XML exporter plugin. | A sanitized XML export of a toy program, exporter and IDA versions, provenance, independently counted expected elements, and a passing reader test. Keep malformed and incompatible exports in rejection tests. |

**Reported first-run condition.** The operator identified `axis-m1075l` as blocked, with an incomplete fidelity table, an incomplete latest attempt and a missing source cited by `RECON.md`. The expected disposition is `needs_review`. This is an input-quality issue for that workspace. Only genuine supporting records and a resolved blocker can change that assessment. No target files were inspected for this document.

**Optional deployment choice.** SSH decision signing is available. The handoff reports no enrolled keys. If authenticated decisions are required, the deployment owner must maintain the [reviewer list and key history](README.md#signed-decisions). An unenrolled alias is a label. Two distinct reviewers and independent custody of the decision log are separate policy choices.

### Completed work excluded from the backlog

| Delivered | Evidence and limits |
|---|---|
| Joined stages and timeout correction | [Runner](tools/px-run.sh#L30) and [runner tests](tests/test_runner.py#L65). The time limit also signals the agent process. |
| Export provenance and comparable builds | [Provenance](tools/px_training/provenance.py), [comparison rules](tools/px_training/project.py#L112) and [samples](tests/samples). Required exports must share a build. Same-suite counts are compared within a build. The pytest teardown-error case is covered. |
| Notes and source review | [Document checks](tools/px_training/documents.py) and [record tests](tests/test_records.py#L32) cover incomplete templates, missing and changed citations, verification references and contradictions. The [emulation instructions](.opencode/agents/px-emulate.md) require log citations. |
| Scoped history and reviewed corrections | [History](tools/px_training/history.py) and [scope separation tests](tests/test_records.py#L186). Accepted corrections appear in later reports while the original remains intact. |
| Reviewer signatures | [Identity checks](tools/px_training/identity.py) and [signature tests](tests/test_records.py#L241) cover decisions and corrections. |
| Journal backup and verified restore | [Backup code](tools/px_training/backup.py) and [restore tests](tests/test_records.py#L272). The operator reported 12 of 12 items verified on a journal copy. The archive excludes target workspaces. |
| Initial Git baseline | Git HEAD is `c2bde24`, “Add ProjectX lab pipeline and evidence review”. The working tree was clean before this document was added. This supersedes the earlier no-commit entry. |
| Integration suite | The [recorded run](WHAT_LEFT_FOR_FULL_PIPLINE.md#verification-record) passed 128 tests with Docker and OpenCode enabled, plus validation with inference disabled. The operator also reported a separate passing file-copy test with those integrations skipped. |

## 2. Execution and trust boundaries

`tools/px-run.sh pipeline <target> "<product>"` is the entry point. The [shell runner](tools/px-run.sh#L55) owns the two primary agents. The [Python supervisor](tools/px_training/project.py#L158) owns the subsequent review. This distinction determines what can be resumed and what evidence a successful exit supplies.

| Boundary | Current behavior | Residual assurance gap |
|---|---|---|
| Intake | The runner initializes a workspace if necessary. The [scope gate](tools/px_training/scope.py#L13) requires one basis field with a completed selection. | A person must establish authority, permitted work, exclusions, product, version and expiry. There is no general check that the product argument or submitted artifact matches the authorized build throughout the agent stages. |
| Recon | Existing material can satisfy `has_research` with `--allow-partial`. Missing research skips emulation. | A reused or partial record cannot demonstrate that fresh work succeeded. Record fresh, reused, skipped, failed and timed-out outcomes separately. |
| Emulation | Iterations stop on a verified or blocked status or the iteration limit. Both agent pipelines continue after nonzero process results. | Retain exit and termination reasons alongside the artifact revision. Test stale prior success, an unchanged note after failure and a scope change between stages. A cited old result can be valid history while being unsuitable for the current run. |
| Evidence review | The review graph contains `intake`, `history`, `documents`, `exports`, `lab` and `review`. The joined command requires research, emulation, attempts and debug notes. | Tests, coverage, IDA exports and optional lab checks are separate requirements. The default command does not require them. A free-text task labels a review. It does not select arbitrary work. |
| Recovery | [Scheduling](tools/px_training/scheduler.py) and [resume](tools/px_training/pipeline.py) persist review checkpoints and validate dependencies. | Restarting the shell uses workspace state. A review run ID does not capture both preceding agent processes. Bind stage history to the same run and retain shell, configuration, agent and skill revisions alongside the [package fingerprint](tools/px_training/store.py#L31). |
| Decision | [Verification](tools/px_training/evidence.py) checks the bundle and its bindings. A draft awaits a decision. A `needs_review` bundle can only be rejected. | A reviewer must assess whether the sources justify the claims. A valid hash, a verified boot, a model vote and a human approval answer different questions. None establishes a vulnerability on its own. |

**Free models only.** The [training adapter](tools/px_training/models.py#L14) restricts model IDs, reserves tokens and checks returned cost. The [agent launcher](tools/px-run.sh#L40) resolves OpenCode through an interactive shell, accepts an optional model and otherwise inherits defaults. The tracked launcher alone cannot attest to its resolved executable, provider, cost or model. A release record should establish free-only enforcement across both paths, refusal of unknown or paid selections, and a clear stop on quota exhaustion. The 3-billion-token scenario in the design is a planning example. It grants no spending authority.

## 3. Original requirements

This section uses the [original M0–M6 numbering](docs/AUDIT-ORCHESTRATION-DESIGN.md#L606). **Partial** means a narrower implementation exists. **Absent** means the proposed capability was not identified in the tracked implementation. **Unverified** means evidence is missing or outside the reviewed tree. **Superseded** means a later decision changed the requirement. **Outside scope** identifies design coverage only. Entries marked outside scope are excluded from the release checklist for the evidence pipeline.

### M0 · Foundations

| ID | Assessment | Remaining difference |
|---|---|---|
| R-0.1 | Partial | Git and [ignore rules](.gitignore) are in place. A tracked pre-commit secret scanner and a documented check that rejects a synthetic secret before publication are absent. |
| R-0.2 | Unverified | The named unrelated client files are excluded from version control. The reviewed tree does not establish whether local copies were relocated. |
| R-0.3 | Superseded | The original billed-provider proposal conflicts with the free-only requirement. The residual concern is uniform launcher enforcement in §2. |
| R-0.4 | Partial | [Training checks](tools/px_training/opencode_check.py) cover role registration and a limited MCP configuration. No complete record covers per-agent versus inherited model selection, delegated permissions, tool-specific denials, measured usage and the proposed 16-client server test. The proposed concurrency figure remains experimental. |
| R-0.5 | Unverified | The design raised ambiguity between a reference filesystem and a runtime copy. No reviewed workspace manifest establishes the canonical source digest, derivative lineage and read-only status. |
| R-0.6 | Partial | [Workspace rules](AGENTS.md) use per-target records. The [older layout](lab-workflow.md#L14) separates scope, notes, findings and disclosure records. Document authoritative locations, private indexes, archive ownership and migration of earlier records. |

### M1 · Reproducible tools

| ID | Assessment | Remaining difference |
|---|---|---|
| R-1.1 | Partial | [Docker isolation](tools/px_training/isolation.py) covers the exercise. The general offline toolbox, platform compatibility matrix, pinned version manifest, license review and clean rebuild record are absent. |
| R-1.2 | Absent | No project-wide Ghidra export integration or per-build completeness report is present. IDA listing and XML counts cover a different artifact type. |
| R-1.3 | Outside scope | The proposed site analysis and binary mitigation inventory have no corresponding project report in the current readers. |
| R-1.4 | Partial | [Handling rules](AGENTS.md) and exclusions exist. Automated screening across notes, logs, attachments and published reports with path-and-hash-only output is unproven. |
| R-1.5 | Outside scope | The proposed analyzer rule and query packs are absent. The [tool survey](tool-survey.md) compares options and does not certify availability or support. |

### M2 · State, scheduling and recovery

| ID | Assessment | Remaining difference |
|---|---|---|
| R-2.1 | Partial | [Example schemas](docs/examples/test-evidence) cover a narrower review contract. The design names nine families — `surface`, `artifact`, `func_summary`, `lead`, `finding`, `verification`, `decision`, `task_envelope` and `budget`. A complete versioned set with compatibility tests is absent. |
| R-2.2 | Partial | [SQLite storage](tools/px_training/store.py#L63) and a single writer exist. The proposed 10,000-result concurrent import test, duplicate handling under interruption and audit-wide transition history lack recorded results. |
| R-2.3 | Partial | [Training memory](tools/px_training/memory.py) supports controlled reference material. Rebuilding an identical, size-bounded project evidence packet from a historical cutoff with a complete omissions list remains unproven. |
| R-2.4 | Partial | The scheduler supports one to four threads, dependency validation, selective retry and recovery. There is no unified stage ledger for both agent processes and review, resource limits per tool and model, quarantine of malformed results or demonstrated restart under load without duplicate publication. |
| R-2.5 | Partial | The [read-only MCP service](tools/px_training/mcp.py) uses pinned exercise data. A project-scoped service with authenticated, role-specific access is absent. The existing human decision command remains the approval path. |
| R-2.6 | Outside scope | The design's audit command and individual finding verification are absent. The delivered `pipeline` command joins the operational stages. `verify <run-id>` checks bundle integrity. |

### M3 · Roles and policy

| ID | Assessment | Remaining difference |
|---|---|---|
| R-3.1 | Absent | The eight proposed audit skills are listed in §4. The companion guide adds a separate evidence-reading skill. |
| R-3.2 | Outside scope | Eight proposed T2 roles are absent. The original target of 95% valid structured responses across 20 samples per role has no recorded result. Format validity alone would leave factual accuracy unknown. |
| R-3.3 | Outside scope | Four proposed T1 roles are absent. The training skeptic has a negative control on synthetic claims. This supplies no project-level estimate of false-positive rejection. |
| R-3.4 | Outside scope | The two proposed T0 roles and their gate decisions are absent. Current report generation is deterministic for project records. |
| R-3.5 | Partial | [Project configuration](opencode.json) contains permission rules. There is no project model-tier mapping or registered project state and lab service pair. Training uses separate temporary configuration. |
| R-3.6 | Partial | Human rules and selected denials exist. Default permissions are broad. No evidence establishes per-role write confinement, mandatory review of exceptions, or a common enforcement point for data handling and resource ceilings. |

### M4 · Environment and change verification

| ID | Assessment | Remaining difference |
|---|---|---|
| R-4.1 | Outside scope | The proposed live lab MCP interface is absent. The [teaching debugger](tools/px_training/debugger.py) operates on the bundled teaching CPU. |
| R-4.2 | Partial | General snapshot identity and restoration parity across container and emulated environments remain unverified. A journal restore covers saved evidence. A lab restore also needs independent readiness and fidelity observations from a fresh session. |
| R-4.3 | Partial | Training isolation has concrete checks. There is no equivalent project-wide record of refusal tests for unauthorized destinations, unapproved operations, excess resource use or disallowed artifact types. |
| R-4.4 | Partial | Individual test summaries are accepted. A reviewed before-and-after regression record linking contract, two builds, matched environments, repeated outcomes and unaffected controls is absent. |

### M5 · Aggregation and publication

| ID | Assessment | Remaining difference |
|---|---|---|
| R-5.1 | Absent | No reviewed root-cause grouping or diagnostic clustering with traceable merges, splits and retained counterevidence. Matching export counts does not establish common cause. |
| R-5.2 | Absent | No structured severity estimate, rationale, confidence, owner or distinction between remediation priority and CVSS v4.0 severity. |
| R-5.3 | Absent | No schema-validated SARIF 2.1.0 or VEX output with stable record identities, applicability rationale and revision history. |
| R-5.4 | Partial | A [project report](tools/px_training/project.py#L181) exists. The proposed plan, status, leads, findings, verification and audit-report files in the [design tree](docs/AUDIT-ORCHESTRATION-DESIGN.md#L593) are absent. A private maintainer report and reviewed redacted release are separate deliverables. |

### M6 · Calibration

| ID | Assessment | Remaining difference |
|---|---|---|
| R-6.1 | Unverified | No tracked evidence demonstrates the design's benchmark of at least ten independently labeled cases across at least three images. Its applicability to the narrower review product has not been established. |
| R-6.2 | Partial | The [training benchmark](tools/px_training/benchmark.py) has offline classifiers and eight hosted reference judgments. A blind project-review baseline with precision, recall, abstention, review effort and cost by stage is missing. |
| R-6.3 | Unverified | No paired, repeated evaluation establishes equal or better quality at equal or lower cost on a frozen held-out set. Quota interruptions and failed calls belong in reliability and cost results. |

### Cross-check against the original ten gaps

The [initial assessment](docs/AUDIT-ORCHESTRATION-DESIGN.md#L64) describes an earlier revision. **G1–G2** refer to the separate audit proposal and its agents. **G3** is partly addressed by structured review state. **G4** remains a reproducibility question because historical host inventories age. **G5** has bounded local scheduling without a measured system-wide capacity limit. **G6** is closed by the first commit. **G7** is unverified for private workspaces. **G8** remains a distinction between written limits and demonstrated enforcement. **G9** splits into repository separation and provider eligibility. **G10** remains a documentation and records-ownership issue.

## 4. Phases, agents and skills

### Which agents actually run

The [project roster](.opencode/agents) contains **two primary agents**. The shell invokes [`px-recon`](.opencode/agents/px-recon.md) when research is needed and [`px-emulate`](.opencode/agents/px-emulate.md) when the workspace is eligible for another iteration. The Python review jobs are functions. Neither stage loads the [14 additional roles in the design](docs/AUDIT-ORCHESTRATION-DESIGN.md#L546). Those comprise one additional primary and thirteen subagents.

| Design group | Named roles absent from the project roster |
|---|---|
| T0 · Primary | `px-audit-lead` |
| T0 · Subagent | `px-report` |
| T1 · Four subagents | `px-lead-check`, `px-skeptic`, `px-verify-dyn`, `px-patch-check` |
| T2 · Eight subagents | `px-inventory`, `px-surface`, `px-decomp-triage`, `px-func-summary`, `px-sink-triage`, `px-config-audit`, `px-sbom-cve`, `px-log-parse` |

[Training role creation](tools/px_training/models.py#L29) produces temporary, one-step primary roles named `px-sort-editor`, `px-sort-skeptic` and `px-sort-grader` for synthetic work. Separate sessions may use the same model in single-model validation. Different sessions alone do not establish independent corroboration, distinct model families or separation of human duties.

The [five installed project skills](.opencode/skills) are `px-recon`, `px-app-container`, `px-firmware-rehost`, `px-firmware-decrypt` and `px-live-debug`. They provide instructions. Their presence cannot establish that any tool ran successfully.

The [eight proposed audit skills](docs/AUDIT-ORCHESTRATION-DESIGN.md#L562) are absent — `px-audit-method`, `px-taint-review`, `px-auth-review`, `px-memsafety-review`, `px-config-review`, `px-dyn-verify`, `px-triage-scoring` and `px-report-writing`. The companion's [`px-test-evidence`](docs/TEST-METHODS-AND-AGENT-MEMORY.md#L138) is also absent as a project skill. Several of its evidence rules have narrower equivalents in the [training method library](tools/px_training/methods.json).

### What the original phase names cover

The [P0–P9 diagram](docs/AUDIT-ORCHESTRATION-DESIGN.md#L103) is a design reference. These identifiers are separate from the six Python review jobs.

| Original labels | Coverage at the reviewed revision |
|---|---|
| P0 · Intake | Scope and workspace handling exist. A product string does not guarantee general source-tree or firmware ingestion, reproducible preparation or a complete inventory. |
| P1 · Surface and P2 · Understand | Recon and fidelity notes can describe a system. No complete, versioned surface map, call graph or function-summary collection is produced by the review. |
| P3 · Hunt, P4 · Triage and P5 · Synthesize | Automated discovery, data-flow analysis, authorization-boundary analysis, memory-safety review and cross-file root-cause synthesis are outside the evidence workflow. |
| P6 · Challenge | Project records receive deterministic checks and a human decision. The synthetic skeptic supplies no independent technical review of a project claim. |
| P7 · Verify and P8 · Fix-check | Emulation status concerns the environment. There is no project-wide technical verdict on individual findings or matched patch-regression outcome. |
| P9 · Report | The current report covers records, source integrity, missing evidence and review status. The design's issue-level reporting, prioritization and disclosure products are separate. |

**Flow analysis and fuzzing.** The design discusses flow analysis in [§1.4](docs/AUDIT-ORCHESTRATION-DESIGN.md#L129). It discusses fuzzing in [§5](docs/AUDIT-ORCHESTRATION-DESIGN.md#L499) and makes campaigns conditional. Its roster names no dedicated fuzzing agent, and its budget has no dedicated campaign allowance. The [companion example](docs/TEST-METHODS-AND-AGENT-MEMORY.md#L317) describes interpreting pre-existing synthetic results. ProjectX has no general campaign report reader. A supported coverage file alone says nothing about how the inputs were generated.

**Claim levels.** The [design example](docs/AUDIT-ORCHESTRATION-DESIGN.md#L356) labels an R3 observation verified. The [R0–R4 definitions](docs/AUDIT-ORCHESTRATION-DESIGN.md#L416) distinguish observed flow from an observed violation. The [companion](docs/TEST-METHODS-AND-AGENT-MEMORY.md#L30) flags this ambiguity. Preserve environment validity, observation, repeatability, interpretation, remediation status and approval as separate fields. The project has no implemented equivalent of the proposed [candidate-to-disposition history](docs/AUDIT-ORCHESTRATION-DESIGN.md#L322) with reasons for dropping, refuting, reopening or closing individual claims.

**Product boundary.** The workflow excludes autonomous vulnerability discovery, exploit and PoC generation against real firmware, and automated control of IDA's live debugger. This register records the difference in scope. These capabilities are outside the acceptance criteria for the current release.

## 5. Test evidence, history and evaluation

### Method coverage

The [companion guide](docs/TEST-METHODS-AND-AGENT-MEMORY.md#L34) describes twelve methods. The [project readers](tools/px_training/reports.py) retain bounded summaries for JUnit XML, pytest JSON, coverage.py JSON and two IDA formats. The [exercise importers](tools/px_training/importers.py) have separate semantics. The following distinctions apply to **existing approved reports**.

| Method | Evidence still unavailable in a general project review |
|---|---|
| Example and regression tests | Stable case identity, contract revision, expected and observed outcome, independent repeats and linked change history. Aggregate counts are available. |
| Property-based testing | Property revision, preconditions, example population and reviewed example identity. |
| Stateful testing | Initial state, reference model revision, sequence identity and expected versus observed state. |
| Differential testing | Paired observations, controlled differences, normalization and an explicit basis for deciding which result is correct. |
| Metamorphic testing | Relation identity, assumptions and paired observations. |
| Combinatorial testing | Parameter model, constraints, interaction strength and omitted combinations. |
| Coverage-guided fuzzing | Existing run identity, harness and corpus revisions, feedback definition, measured work, interruptions and reviewed outcome categories. |
| Instrumented runtime checks | Detector configuration, normalized diagnostic, evidence reference and distinction between a clean observation and an inactive detector. |
| Structural coverage | Line and branch totals exist. Missing comparisons include population identity, exclusions, matching instrumentation and a validated baseline. |
| Mutation testing | Separate totals for detected, surviving, uncovered, timed-out and equivalent changes. |
| Static analysis reports | Approved result identity, rule revision, stable fingerprint, measured scope and evidence of whether the rule ran. IDA counts cannot answer those questions. |
| Dependency and advisory review | Component identity and revision, advisory aliases and withdrawals, local applicability rationale, review date and disposition history. |

The [report contract](docs/TEST-METHODS-AND-AGENT-MEMORY.md#L77) goes beyond export provenance. Comparable observations require suite and harness revisions, environment identity, planned and observed duration, termination reason, measurement unit and denominator, baseline, replay outcome and permitted audience. Keep completed, interrupted, harness failure, environment failure and unknown results distinct. A missing denominator makes a rate unavailable. An absent record cannot be counted as a pass.

### What remains beyond searchable history

| Memory type | Remaining coverage and acceptance evidence |
|---|---|
| Method library | Link each reviewed method to the source revision, supported claim, review date, limitations and replacement history. A superseded method remains retrievable for historical decisions. |
| Project history | Preserve all attempt identities, source sections, evidence revisions, disagreements and unresolved questions across a review. The current document check inspects the latest attempt. A historical query should exclude corrections that became available after its cutoff. |
| Build and test history | Link source commit and parents, artifact digest, environment, suite, contract, execution and measurement. Two observations on one build remain distinguishable. An unknown build remains background evidence. |
| Advisory and remediation history | Preserve inventory revisions, advisory identifiers and aliases, withdrawals, product-specific assessments and reviewed fixes. The [guide](docs/TEST-METHODS-AND-AGENT-MEMORY.md#L241) discusses CycloneDX, OSV, CWE and VEX. Retain an explicit unresolved state where applicability is uncertain. |

[Historical retrieval](docs/TEST-METHODS-AND-AGENT-MEMORY.md#L251) still lacks a demonstrated project-level record of the scope, audience, policy, subject, cutoff, exact revisions supplied to a reviewer, and omitted material. Required corrections and conflicts must remain visible. If they cannot fit, mark the review incomplete. A second summary derived from the same source counts as one evidence trail. The exercise's reference index does not authorize exporting project history to a hosted provider.

### Evaluation and release criteria

Use the [companion evaluation](docs/TEST-METHODS-AND-AGENT-MEMORY.md#L347) to distinguish a useful review feature from a larger system with the same accuracy. Compare deterministic review, one free model with current synthetic evidence, and the same model with eligible history on identical frozen cases. Separate related case families, withhold the answer key, freeze cutoffs and thresholds, and report repeated trials including failures.

The eight measures are relevant history retrieved, citation support, correction handling, unsupported certainty, incorrect abstention, comparison accuracy, reviewer time and edits, and total cost per accepted summary. Record denominators, invalid comparisons, latency, failed attempts and resource use. Zero provider charge does not measure reviewer time or local compute. Cross-scope disclosure, unauthorized writes or accepted fabricated evidence block release. Embeddings, additional model tiers and new services remain conditional on measured benefit.

## 6. Lab operations and disclosure

### Environment readiness and debugging

The [project plan](project-plan.md#L24) separates lab practice, open-source userland, embedded Linux and optional bare-metal or RTOS work. The [methodology](METHODOLOGY.md#L52) describes possible environments. The [training lab](docs/TRAINING.md#L17) demonstrates a sorter and a teaching CPU. No general compatibility claim follows from those exercises.

| Owner | Evidence that remains outstanding at project level |
|---|---|
| Lab operator | A clean rebuild in under one day, pinned inputs, isolation and egress-denial evidence, snapshot recovery, resource limits and an explicit support matrix by architecture and environment. Record unsupported combinations and hardware dependencies. |
| Intake reviewer | An acquisition record linking legitimate source, date, SHA-256, exact product version, immutable original, working copy and approved use. Preserve reasons for each local patch. A decryption permission is separate from authorization, and unsupported acquisition or decryption remains blocked for human review. |
| Environment reviewer | A [fresh session record](METHODOLOGY.md#L97) separating liveness, reachability, application readiness, service completeness and hardware deviations. Retain boot identity, log interval, exit or memory failures and observations supporting each [fidelity criterion](.opencode/agents/px-emulate.md#L84), including five-minute stability. Document checks alone cannot evaluate these observations. |
| Debugging reviewer | Independent confirmation of the [five-minute handoff goal](METHODOLOGY.md#L127), matching symbols and source revision, thread support, trace availability, diagnostic storage, restart behavior and known limitations. Link static artifacts and live observations to the same build and session. A listing line count or teaching CPU trace cannot establish this. |
| Records custodian | A retention and recovery plan for the separate target originals, workspace records, access policy, signer history, private reports and correspondence. Document storage encryption, access review, recovery ownership and deletion requirements. Test whether a second authorized operator can resolve the cited files after a restore. |

The [tool survey](tool-survey.md) spans extraction, reverse engineering, static review, test generation, emulation and diagnostics. It is a catalog. Current evidence does not establish a supported integration for every listed product. The [reading list](reading-list.md) and [source notes](sources.md) likewise need dated review before they support operational decisions.

### Human decisions and coordinated vulnerability disclosure

The [original mission and success criteria](project-plan.md#L18) extend past the current local decision. A reviewed report is private until an authorized person approves a specific disclosure. The following evidence remains outside the automated review.

| Responsibility | Record needed |
|---|---|
| Scope owner | Named accountable person, written authorization and exclusions, scope review date, and decisions on the [open legal and contractual questions](project-plan.md#L106), including jurisdiction, employer obligations, licence and confidentiality restrictions. |
| Technical reviewer | [Independent validation](lab-workflow.md#L86) of any submitted claim, including provenance, repeatability, competing explanations, known duplicates, affected and untested versions, limitations and bounded impact. Preserve negative and inconclusive results. |
| Report owner | A private [maintainer report](lab-workflow.md#L103) with reviewed classification, evidence references, conservative impact, suggested remediation, change verification, preferred credit, redaction review and explicit approval for the recipient. |
| Disclosure coordinator | A private case log with owner, authorized contact channel, submission and acknowledgment dates, identifier, fix estimate, agreed disclosure date, escalation decisions and final status. The workflow's 7-, 30- and 90-day examples are planning defaults subject to the applicable agreement. |
| Custodian and project lead | [Close-out](lab-workflow.md#L136) with verified disposition, publication approval, correspondence archive, retention or deletion decision, credits and internal lessons. Review whether corrections reached every affected report. |

The plan's six-month reporting objective is an outcome measure. A passing test suite cannot demonstrate it. The plan also calls for complete coordinated disclosure coverage, a second person's reproducibility check and lessons after closure. No case count, success rate or deadline adherence can be inferred from the reviewed repository.

## 7. Milestone reconciliation

The [training guide](docs/TRAINING.md#L49) reuses milestone numbers for a different breakdown. This table maps the later five-part product plan to that breakdown and the original roadmap in §3. M9 and M10 remain deferred.

| Product milestone | Expanded milestones | Original design areas | Remaining decision or evidence |
|---|---|---|---|
| M0 · Intake and isolation | M0 | Foundations and lab policy | Confirm product-to-scope binding, enforce permissions and free-only provider selection, and retain isolation evidence. |
| M1 · Emulation | M1 | Toolbox and environment verification | Demonstrate V1, reproducible restoration, measured fidelity and an independently usable debugging record. |
| M2 · Intelligence and memory | M2, M3 | State and calibration | Demonstrate historical reconstruction, source lineage, contradiction handling and retrieval quality on held-out records. |
| M3 · AI orchestration | M5, M6, M7 | Dispatcher, roles and calibration | Demonstrate V2, consistent cost controls and recovery across the entire run. Measure any additional review role against the single-model baseline. |
| M4 · Testing and reporting | M4, M8 | Verification, aggregation and reporting | Resolve V3, document supported evidence formats, verify matched comparisons and retain independent review and close-out records. |
| Deferred | M9, M10 | Capacity planning and long-term analytics | Scaling requires measurements of memory, throughput, queue delay, quota failures and recovery. Dashboard work remains deferred and is unnecessary for the current command-line release. |

**Completion rule.** Close V1, V2 and V3 independently against dated evidence. Report the exact scope of each result. A passing exercise, a successful agent run and a supported export format cannot substitute for one another. Keep proposals outside the current product boundary separate from release defects, and retain unresolved assumptions alongside the relevant decision.
