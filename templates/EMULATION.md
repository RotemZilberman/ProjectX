STATUS: NOT_STARTED

# EMULATION — <target id>

## How to run (one command)
```
targets/<t>/run/run.sh
```

## Setup
- Strategy / level:
- Emulator + kernel / container base:
- Network (isolation proof: command + result):

## Fixes applied (each one also in run/patches/)
| # | Fix | Why (evidence) | Deviation from real device? |
|---|---|---|---|

## Fidelity table (vs the real device; derived from the firmware)
| Area | Item | Device evidence (file:line) | Lab state | Reason if missing |
|---|---|---|---|---|
| Service | | | running / not | |
| Listener | | | up / down | |
| Provisioning | | | done / not | |
| Config backend | | | ok / errors (n) | |
| Debug | gdb + threads + cores | | | |

## Verification
<!-- Cite a saved record for every item, for example work/logs/<file>.log:<line>. RUNNING_VERIFIED needs all of them. -->
- Service response from inside the lab:
- Stability (5 min):
- Debugger attached (see DEBUG.md):
