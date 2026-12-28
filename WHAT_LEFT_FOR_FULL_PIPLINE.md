# ProjectX remaining work

Reviewed 2026-12-29. See the [operator guide](README.md) for the current commands.

**The stages now run as one pipeline.** `tools/px-run.sh pipeline <target> "<product>"` checks the scope, runs recon, loops emulation and reviews the resulting evidence. The join was tested with a stub in place of the agents. It has not yet been run with real agents on a real target.

## Still open

| Gap | Status | What closes it |
|---|---|---|
| Free-model inference | Tried again on 2026-12-29. OpenCode reported that the free usage limit was reached. | Run `tools/px-run.sh validate` when quota is available. The `inference` block in the saved validation file lists each call's model, tokens and zero cost, plus the negative control. |
| First full run | Not done | Run `pipeline` on an authorized target and read the report. |
| IDA XML export | Unverified. The installed IDA 9.4 has no XML exporter plugin. | Install the plugin, export a toy program and add the sample to `tests/samples/`. |
| Git baseline | No commits yet. A copy of the files Git would track passed the test suite. | A person reviews the files and makes the first commit. |
| Reviewer keys | Implemented, with no reviewers enrolled | Add public keys to `reviewers.allowed_signers` if decisions need authentication. |

## Closed

| Gap | What was added | Evidence |
|---|---|---|
| Separate agent stages | The `pipeline` command. The time box now stops the agent process as well as its shell. | [Runner tests](tests/test_runner.py) |
| Provenance | [Build, tool version and date](tools/px_training/provenance.py) bound to each export's hash. Different builds are not compared. | [Samples](tests/samples) from pytest 9.0.2, pytest-json-report 1.5.0, coverage.py 7.18.1 and an IDA 9.4 listing |
| Documentation review | [Checks](tools/px_training/documents.py) for partial templates, missing or changed sources, uncited status claims and contradictions | [Record tests](tests/test_records.py) |
| Project history | [Search and reviewed corrections](tools/px_training/history.py) bound to one project and scope | Tests with a changed scope and a second project |
| Reviewer identity | Optional [SSH signatures](tools/px_training/identity.py) on decisions | Tests with wrong, missing and unenrolled keys and an altered decision |
| Recovery | [Backup and restore](tools/px_training/backup.py) with a verified copy | Tests, plus a round trip of the working journal |

## Deliberate limits

| Area | Boundary |
|---|---|
| Vulnerability discovery and PoCs | Automated discovery and exploit generation against real firmware are outside this workflow. No report, model vote or approval establishes exploitability. |
| Meaning of evidence | The review checks structure, citations and hashes. It cannot tell whether a log supports a claim, or whether a permission or provenance statement is true. |
| Running targets | Only the emulation agent starts a target, inside the lab. The evidence review never executes one. |
| IDA Pro | Exports are read. ProjectX does not launch IDA or control its debugger. |
| Trust | The same operating-system account controls the files and journal. Signatures show who made a decision, but cannot stop that account from deleting it. |

## Verification record

```sh
PROJECTX_TEST_DOCKER=1 PROJECTX_TEST_OPENCODE=1 python3 -B -m unittest discover -s tests
tools/px-run.sh validate --no-inference
```

The full suite passed 128 tests with Docker and OpenCode integration enabled. The offline validation also passed. Real pytest output exposed a reader error that synthetic samples had missed. pytest counts a teardown error as an extra test, and the JUnit reader rejected such reports. It is fixed and covered by a sample.
