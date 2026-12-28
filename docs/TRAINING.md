# ProjectX training lab

For the shared CLI, project evidence intake and review decisions, start with the [ProjectX guide](../README.md). The `training` prefix in these examples is optional.

Run the complete synthetic regression exercise from the project root.

```sh
tools/px-run.sh training demo
```

The default run uses Python 3.10+ on macOS or Linux and sends synthetic review prompts to two hosted OpenCode free models. It requires the OpenCode CLI and available free quota. For an offline run with only Python, use `tools/px-run.sh training demo --no-inference`. Both modes read the [bundled label-sort exercise](examples/test-evidence/context.json) and write private local results to `.px-training/<run-id>/REPORT.md`. Each invocation creates a fresh run.

**Expected result.** CASE-7 asks for two occurrences of blue. The earlier sorter loses one and passes 16 of 40 generated cases. The corrected sorter preserves both and passes 40 of 40. The independent test oracle counts occurrences of each label. Merely checking the output order would miss this error.

The exercise covers the supervised evidence workflow in [the companion design](TEST-METHODS-AND-AGENT-MEMORY.md#7-a-complete-worked-example). It accepts only the pinned example and runs two bundled Python functions. It does not load user projects, execute submitted code, emulate hardware, inspect firmware, or generate security proofs. It never invokes the legacy recon and emulation agents.

## Inspect and debug the teaching CPU

The [teaching CPU](../tools/px_training/teaching_cpu.py) runs one eight-byte program that sums four numbers. Its instruction set and source listing are specific to this exercise. The debugger needs no model access. Live sessions require a local Docker engine and one of the cached images described below.

| Command | What happens |
|---|---|
| `tools/px-run.sh training debug --static` | Print the program counter (PC), byte, symbol, instruction and source line without starting Docker or executing instructions. |
| `tools/px-run.sh training debug` | Stop before each addition in Docker, check each step, reset and compare a second run. |
| `tools/px-run.sh training debug --interactive` | Open a console attached to one running CPU in Docker. |
| `tools/px-run.sh training debug --verify <session>` | Compare a saved trace with its SHA-256 in the local journal. |

Try these commands at the `sum-four>` prompt.

```text
break accumulate
continue
list
registers
step
clear accumulate
continue
memory
reset
quit
```

The first stop is PC 3, before `total += item` on source line 5. The current instruction is marked with an arrow in `list`. One step adds 2 to the total. Continuing with the breakpoint cleared halts at PC 7 after 20 instructions, with 17 in memory cell 4. Use `break 3` to set the same breakpoint by address. The command `reset` restores the initial state and clears all breakpoints.

The [debugger](../tools/px_training/debugger.py) checks each reply against the static listing and a local copy of the same interpreter. Its automated check also computes the expected totals independently with Python arithmetic. The guest has a 15-minute lifetime and each reply has a 15-second deadline. Each session records up to 256 snapshots. Commands travel over standard input with no debugger port or host mounts.

On normal exit, the CLI prints the session ID and saves the listing, commands, states, and image ID in `.px-training/debug-<session>.json`. An interactive trace can end before halt. Verification checks file integrity only. The combined validation command records the automated result under `teaching_cpu` separately from the sorter report.

## M0–M8 implementation and checks

Run the combined integration check with the locally installed Docker engine and OpenCode CLI.

```sh
tools/px-run.sh training validate
```

The command imports three example reports, verifies agent definitions and MCP registration, scores the selected models, runs the exercise with Docker, pauses and resumes, then verifies a second publication against the original digest. Both `demo` and `validate` use `opencode/deepseek-v4.1-flash-free` and `opencode/mimo-v2.6-flash-free` by default. You can pass one to three distinct free model IDs with `validate --models`. The first serves as the benchmark baseline and editor. The last serves as skeptic. With one ID both roles use separate sessions of that model.

If free quota is exhausted, hosted validation stops. Run `tools/px-run.sh training validate --no-inference` to check Docker, OpenCode registration, MCP, evidence, recovery and reports without calling a hosted model. This mode uses two local classifiers for the benchmark and rules for review. The result in `.px-training/validation-<run-id>.json` records `model_inference: false`. Benchmark scores are reported separately from the draft review gates. A draft still needs human review.

| Milestone | Implemented for this exercise |
|---|---|
| M0 | [Intake](../tools/px_training/fixture.py) checks file type, size, symlinks and SHA-256. [Storage](../tools/px_training/store.py) requires a private directory and a single writer. Training state stays out of Git. The [legacy scope validator](../tools/px_training/scope.py) handles the authorization field separately from decryption. |
| M1 | [Environment checks](../tools/px_training/isolation.py) verify a restricted local Docker container and compare the entire stable replay with the in-memory control. |
| M2 | [Evidence](../tools/px_training/evidence.py) records digests, normalization, run attachments, report manifests and decisions in SQLite. |
| M3 | [Memory](../tools/px_training/memory.py) tracks provenance, historical cutoffs, ten [methods](../tools/px_training/methods.json), reviewed lessons and retrieval scores. Exact lookup and FTS5 have a plain-text fallback. |
| M4 | [Readers](../tools/px_training/importers.py) normalize toy JUnit XML, pytest JSON and coverage.py JSON. Contradictory case outcomes block acceptance. |
| M5 | [Model evaluation](../tools/px_training/benchmark.py) compares two fitted classifiers offline or scores OpenCode responses against eight reference judgments. The two tasks use different metrics and data. |
| M6 | [Dependency scheduling](../tools/px_training/scheduler.py) validates the graph and checkpoint dependencies. The [supervisor](../tools/px_training/pipeline.py) commits results, retries selected local tasks and preserves successful parallel work. |
| M7 | [Model roles](../tools/px_training/models.py) use separate editor, skeptic and grader instructions. [OpenCode checks](../tools/px_training/opencode_check.py) verify registration, deny rules, single-step limits and MCP readiness. |
| M8 | [Review](../tools/px_training/review.py) checks citations, comparable records, measurements and gaps. A human can accept or reject a specific verified bundle separately from the model's votes. |

### Isolation and trust boundary

`demo` defaults to the in-process educational fixture. Use `demo --backend docker` to require a second, isolated replay. It selects an already cached Python 3.10–3.12 slim image or the cached GDAL Ubuntu image listed in the source and records the immutable image ID. It uses a Unix Docker socket and disables pulls. The container has no external network, no mounts, no capabilities, a read-only root filesystem, user 65534, 96 MiB of memory, half a CPU, 32 processes and a 15-second attached execution timeout. The supervisor checks the container configuration and deterministic result parity. It removes the container afterward. Failure stops the run.

These restrictions apply to the container. The trusted supervisor runs locally and also executes the fixed reference calculation. The agent policy runs in temporary OpenCode configuration. Existing global OpenCode settings and legacy target workflows are unchanged by training. The operating-system account remains the trust boundary. File hashes detect corruption but cannot defend against a person who controls both files and database.

### Add synthetic test evidence

```sh
tools/px-run.sh training import-report junit docs/examples/test-evidence/imports/toy-a.junit.xml
tools/px-run.sh training import-report pytest docs/examples/test-evidence/imports/toy-b.pytest.json
tools/px-run.sh training import-report coverage docs/examples/test-evidence/imports/toy-b.coverage.json
```

Pass the returned SHA-256 to `demo --attach <digest>`, repeating up to eight times. The CLI accepts regular files in [the examples directory](examples/test-evidence/imports/) or the private `.px-training/inbox/` created on first use. The 256 KiB readers accept only the documented toy subsets with explicit build and bounded case IDs. See the [normalized schema](examples/test-evidence/imports/normalized.schema.json). Only normalized data and the input hash enter the store. Imported test output never enters model prompts. A coverage attachment lacks a population identity and is displayed separately from baseline evidence.

### Review and memory

```sh
tools/px-run.sh training verify <run-id>
tools/px-run.sh training decide <run-id> <verified-digest> accept --reviewer <alias>
tools/px-run.sh training lessons
tools/px-run.sh training suggest <run-id> LESSON-COMPARE-1
tools/px-run.sh training lesson-decision <suggestion-id> accept
```

Inspect the report and underlying evidence first. Substitute `reject` to decline a report or lesson. A [decision](examples/test-evidence/decision.schema.json) binds to the digest of the exact [manifest](examples/test-evidence/manifest.schema.json). An alias is a local attribution field unless [signed decisions](../README.md#signed-decisions) are enabled. Verification displays the recorded decision. The draft remains unchanged. Acceptance is blocked by failed gates and altered artifacts. The system never records a human acceptance automatically.

Suggestions use five fixed teaching notes. Only accepted lessons reach new tasks. They are frozen at run creation and do not change a historical context or an existing run. Nothing retrains a provider or changes permissions.

### Evaluate the models separately

```sh
tools/px-run.sh training opencode-check
tools/px-run.sh training benchmark
tools/px-run.sh training benchmark --models opencode/deepseek-v4.1-flash-free opencode/mimo-v2.6-flash-free
```

The first command runs the installed CLI in a private temporary home with an ephemeral loopback service. It checks the three effective agent definitions, waits for the synthetic MCP connection and stops that service. It consumes no model tokens.

The default benchmark trains Bernoulli naive Bayes and a depth-two decision tree on 80 sorter observations. It tests 162 length-four cases withheld from fitting. This measures simple outcome prediction with features including build and duplicate presence. The results do not estimate language-model accuracy.

With model IDs, the grader sends the same eight statements and synthetic records to each OpenCode free catalog model via `opencode run --standalone`. It keeps the expected judgments out of the prompt and records false accepts, false rejects, latency and tokens. The first model serves as baseline. An unavailable provider stops the check. A successful result is saved in SQLite and `.px-training/benchmark-<id>.json`.

A [separate session evaluation](examples/test-evidence/session-evaluation.json) records one blind trial each with Luna and Sol through Codex subagents. Both answered eight of eight questions correctly. A fresh Sol reviewer disputed the unsupported coverage improvement. These results cannot establish performance on other tasks or prove OpenCode inference.

## Inspect and resume

```sh
tools/px-run.sh training status
tools/px-run.sh training demo --stop-after evaluation
tools/px-run.sh training evaluate
tools/px-run.sh training get RUN-2
tools/px-run.sh training search blue
tools/px-run.sh training context --as-of 2026-12-26T09:15:00Z
```

The pause command prints the exact resume command. Use `tools/px-run.sh training resume <run-id>` with the printed ID. Available pause points are `intake`, `history`, `evaluation`, `draft` and `review`. The evaluation checkpoint includes the parallel replay. A completed run can regenerate reports from its checkpoints. An interrupted process may leave a running status until the next resume.

The dispatcher checks the configuration, implementation fingerprint, Python version and stored result digests before resuming. After a code change, start a new demo. Retained reports from earlier versions remain readable. A single retry covers transient timeout or interruption errors on sequential local computations. Model calls have no automatic retry. Failed or incomplete calls consume the reserved budget. A retry with insufficient budget stops before launching another model.

The earlier cutoff above excludes RUN-2, COV-2 and the later gap summary. It selects the first revision of the comparison method. Search accepts an exact ID, a record digest or words. The project's source examples and method library are hash-pinned. The CLI has no free-form record import.

## Reading a result

| Artifact | Meaning |
|---|---|
| `REPORT.md` | Human-readable comparison, unresolved questions and checks |
| `intake.json`, `history.json` | Fixture identity, cutoff, evidence records, source pointers, hashes and reviewed methods |
| `replay.json` | Actual outputs, all generated cases, controls, counter reset, elapsed and process CPU time, limitations and trace |
| `draft.json` | Claims and citations shaped like the [review schema](examples/test-evidence/review.schema.json) |
| `editor.json`, `skeptic.json` | Optional model decisions or explicit rules mode |
| `evaluation.json`, `review.json` | Labelled checks, false accept and reject counts, gates and overall draft status |
| `retrieval.json`, `attachments.json` | Retrieval checks, historical cutoffs, sanitized import summaries and conflicts |
| `manifest.json` | SHA-256 values for all twelve result files |
| `ledger.json` | Checkpoint digests, attempts, timing, selected models and token reservations |
| `.px-training/state.db` | Authoritative local run journal, evidence index and checkpoint cache |

A successful run produces a **draft**. A failed gate produces **needs_review** and exit code 1. A processing failure or invalid option returns 2. An intentional pause returns 0. The historical test failure is expected. The retained coverage observation is six of eight branch outcomes from the supplied record. The replay does not measure coverage. The baseline has no coverage record, so no trend is inferred.

The reset affects only the toy driver's in-memory counter. Repetition in one process and checks by deterministic code do not establish an independent human review. The report and any subsequent human disposition remain local.

## OpenCode free model roles

The workflow uses OpenCode's hosted free catalog for model-backed review. It sends only the bounded synthetic evidence context to OpenCode; firmware and target directories are never part of the model prompt. The CLI must have access to the free catalog and available quota. The training program does not install models or configure paid providers. The accepted catalog IDs are pinned in `tools/px_training/models.py`.

```sh
tools/px-run.sh training demo
tools/px-run.sh training demo --free-pool opencode/deepseek-v4.1-flash-free opencode/mimo-v2.6-flash-free
tools/px-run.sh training demo --editor opencode/deepseek-v4.1-flash-free --skeptic opencode/mimo-v2.6-flash-free --budget 32768
```

Use one form. A pool assigns its first model to the editor and last to the skeptic. These two IDs must differ. Pool order expresses your preference. The older `--local-pool` spelling also selects hosted free models. The two roles receive separate sessions. The editor can nominate only a claim index. The skeptic must classify the claims and a separate unsupported coverage assertion. Disagreement or failure to flag the unsupported assertion requires review. Model output cannot trigger new work.

The adapter invokes the OpenCode binary directly with standalone JSON output, isolated temporary configuration and a deny-all agent tool policy. It never uses the project's interactive OpenCode alias or sends tools to the model. OpenCode account/provider authentication and quota are managed by OpenCode. Calls are limited to the exact free catalog IDs accepted in the source. See [OpenCode providers](https://opencode.ai/docs/providers/) and [OpenCode permissions](https://opencode.ai/docs/permissions/) for the CLI integration and policy format.

Each role has a 120-second process timeout, 8,192-byte prompt bound and a 16,384-token reservation. The dispatcher checks the reservation before launching, then requires a zero-cost step event and measured tokens within the reservation. These checks control scheduling and reject overruns after a response. They cannot cap an inference already in progress. The ledger excludes local equipment and electricity costs. The adapter requires compatible JSON events. Its automated tests simulate the model boundary. No live inference result is implied by those tests.

## Read-only MCP

Run `tools/px-run.sh training mcp` as a stdio server from an MCP host using the absolute path to the launcher and arguments `training`, `mcp`. No global configuration is changed. The server builds its own in-memory index from pinned data and then enables SQLite query-only mode. It accepts newline-delimited JSON-RPC with the standard initialization handshake and a 16,384-byte request limit.

| Tool | Inputs |
|---|---|
| `record_get` | `record_id`, for example RUN-1 |
| `history_search` | `query` and optional `limit` from 1 to 8 |
| `method_get` | `method_id`, for example compare-runs, and optional integer `revision` |
| `compare_get` | `case_id` equal to CASE-7 |

All four tools accept an optional `as_of` UTC timestamp ending in Z at or before the bundled cutoff. There are no shell, file, write or URL parameters. This endpoint never reads the persistent journal or live targets.

## Verification

```sh
python3 -B -m unittest discover -s tests -v
PROJECTX_TEST_DOCKER=1 PROJECTX_TEST_OPENCODE=1 python3 -B -m unittest discover -s tests -v
bash -n tools/px-run.sh
```

The suite covers scope rejection, control cases, historical cutoffs, method revisions, idempotent import, checkpoint integrity, writer locking, interruption and retry, model accounting, simulated OpenCode events, report regeneration and the MCP handshake. No external provider or target is needed.
