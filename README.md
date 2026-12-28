# ProjectX

Use one command line to review local project records, collect supported tool reports, and optionally check the bundled training exercises. The supervisor shares the run journal, scheduler, checkpoints, report verification and human decisions across both kinds of work.

## Start a project

Run from the repository root with Python 3.10 or newer on macOS or Linux.

```sh
tools/px-run.sh new sample
```

Complete `targets/sample/SCOPE.md` yourself. State the authorization basis, project version, permitted work and exclusions. Running `new` again preserves existing records. If you already have a workspace, you can use its ID directly.

## Run the whole pipeline

```sh
tools/px-run.sh pipeline sample "<product or repo>" [max-iterations] [model]
```

One command checks the scope, runs the recon agent, loops the emulation agent, then reviews everything they wrote. It creates the workspace if needed and stops until you complete `SCOPE.md`. Finished stages are kept, so you can run it again after a pause. If recon writes nothing, emulation is skipped and the review records the gap. The agents run through OpenCode with the permissions in `opencode.json`. Their time limits are `PX_RECON_SECONDS` and `PX_ITER_SECONDS`. Exit code 0 means the evidence is ready for your decision, and 1 means it needs work.

The pipeline ends at a running, debuggable and reviewed target. It does not search for vulnerabilities or write exploits.

## Review existing records only

Place existing reports in `targets/sample/work/reports/`. Keep sensitive information out of task descriptions and filenames because both appear in the private journal. Then run the review.

```sh
tools/px-run.sh run sample --task "Review release evidence" --require tests coverage
tools/px-run.sh status sample
```

The task text is a label. The `--require` choices define the checks. Omit that flag for an inventory. The `run` command reads existing files locally. It never launches a submitted program, a target agent or IDA Pro.

| Requirement | Evidence collected |
|---|---|
| `research`, `emulation`, `attempts`, `debug` | A complete `RECON.md`, `EMULATION.md`, `ATTEMPTS.md` or `DEBUG.md` respectively. A partly filled template does not count. Requiring `emulation` also requires the declared status `RUNNING_VERIFIED`. |
| `tests` | Case counts in `*.junit.xml` or `*.pytest.json`. Files with the same stem and build are compared. Conflicting counts require review. |
| `coverage` | Line or branch totals in `*.coverage.json`. No improvement is inferred from a single report. |
| `ida` | Section and element counts from `*.ida.xml` with a `PROGRAM` root, or a line count from a nonempty `*.ida.lst`. These are descriptive counts only. |

Use up to 32 regular report files of at most 4 MiB each. Filenames must start with a letter or digit and can include letters, digits, dots, underscores and hyphens. Unsupported files, links and malformed reports stop collection. The [readers](tools/px_training/reports.py) retain hashes and counts. They discard case names, messages, symbols and listing text.

### Record where each report came from

```sh
tools/px-run.sh provenance sample unit.junit.xml --build <build-id> --tool pytest --tool-version 9.0.2 --collected-at 2026-12-29T10:00:00Z
```

This writes `work/reports/provenance.json` and binds the entry to the file's SHA-256. Missing, outdated or conflicting provenance requires review. Reports from different builds are never compared as one suite. Required tool reports must share a build. The details are the operator's statement. Only coverage.py exports carry a version that can be cross-checked.

### Check the notes

```sh
tools/px-run.sh records sample --check research debug
```

The [document review](tools/px_training/documents.py) lists unfilled template sections, cited files that are missing, and contradictions such as `RUNNING_VERIFIED` without a completed `DEBUG.md`. Cite workspace files as `work/logs/boot.log:12`. `RUNNING_VERIFIED` needs such a citation for every item under Verification. A cited file that changes after its note was first reviewed is flagged until the note is updated. In `ATTEMPTS.md` only the latest entry is checked. These checks cannot tell whether a cited log supports the claim. Cited paths appear in the private journal.

## Optional lab checks

```sh
tools/px-run.sh run sample --require tests --lab-checks local
```

The default is `off`. The `local` setting checks Docker, the sorter, the teaching CPU, OpenCode role registration, MCP and recovery. It requires Docker with a compatible cached image and the OpenCode CLI. The `free` setting also requests hosted free-model grading and review of synthetic data. Quota failure stops the run. Project records never enter the model prompt. A passing lab check cannot satisfy a project evidence requirement.

See [training checks and prerequisites](docs/TRAINING.md) for standalone exercises. Commands such as `tools/px-run.sh debug --static` also work with the optional `training` prefix.

## History and corrections

```sh
tools/px-run.sh history sample "words to find"
tools/px-run.sh correct sample <run-id> RECON.md "The kernel is 5.15, not 5.10" --by <alias>
tools/px-run.sh correction-decision sample <correction-id> accept --reviewer <alias>
```

Results cover one project under its current `SCOPE.md`. Editing the scope starts a separate history. Accepted corrections appear in later reports. They never change an earlier report or clear a finding.

## Resume, verify and review

The command prints a run ID. Use `--stop-after exports` to pause before lab checks. Other pause points are `intake`, `lab` and `review`. Substitute the printed values below.

```sh
tools/px-run.sh resume <run-id>
tools/px-run.sh verify <run-id>
tools/px-run.sh decide <run-id> <digest> accept --reviewer <alias>
```

Read `.px-training/<run-id>/REPORT.md` and the supporting evidence before making a decision. The journal lives at `.px-training/state.db`. A draft can be accepted or rejected. A run marked `needs_review` can only be rejected. A decision records a local alias against one exact bundle. It does not update the target's emulation status.

### Signed decisions

By default an alias is only a label. To require proof of identity, add each reviewer's SSH public key to `reviewers.allowed_signers` in the repository root and commit it.

```text
ann namespaces="projectx-review" ssh-ed25519 AAAA...
```

From then on `decide` and `correction-decision` need `--key <private-key>`, and verification checks the signature. To retire a key, add `valid-before="YYYYMMDD"` to its line. Deleting the line makes its earlier decisions unverifiable. Someone who can edit both the key list and the journal can still remove decisions, so review changes to the list in Git.

### Backup

```sh
tools/px-run.sh backup ~/projectx-backup.tar.gz
tools/px-run.sh restore ~/projectx-backup.tar.gz --into /path/to/new-directory
```

The backup holds the journal, sealed reports, validation results and debugger traces. It does not include `targets/`. Each backup is restored to a temporary directory and checked before the command succeeds. Restore refuses a directory that already has files.

Exit code 0 means draft, successful operation or intentional pause. Code 1 means review is required. Code 2 means the operation stopped. Resume uses saved checkpoints. Changed scope, code or input files require a fresh run for unfinished work. Verification checks the saved bundle, the authorization digest and any linked exercise and debugger trace. Run a new review to compare current inputs with the previous completed run in the same scope.

See [remaining work and verification limits](WHAT_LEFT_FOR_FULL_PIPLINE.md).
