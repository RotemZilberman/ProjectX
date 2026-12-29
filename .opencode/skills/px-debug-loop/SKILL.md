---
name: ProjectX Debug Loop
description: How to use breakpoints and line traces in the live emulator to find real addresses, see where an input stops, and correct a proof plan.
---

# Debug loop

The emulator is running. Ask it instead of guessing.

## Experiment
```json
{"question": "Does the long value reach the copy?", "state": "clean",
 "requests": [{"endpoint": "web", "identity": "anonymous", "path": "/copy?v={fill:40}"}],
 "compare":  [{"endpoint": "web", "identity": "anonymous", "path": "/copy?v=bob"}],
 "breakpoints": [{"name": "entry", "at": "fn:route_copy", "steps": 200}, {"name": "copy", "at": "sym:memcpy"}]}
```

| Place | Meaning |
|---|---|
| `sym:memcpy` | A library function. Reported when an argument holds our input. `called_from` then gives the real address of the caller |
| `fn:route_copy` | A function in the shipped code |
| `usr/bin/app+0x1f6c` | One instruction, as file address. Use addresses exactly as an observation printed them |

Every hit lists the argument registers with their value and text. `steps` walks the function line by line from that point and steps over calls. `compare` runs first, and `first_difference` names the instruction where the two runs part. That is usually the check that stops the input.

## Order of work
1. **Find the place.** Send `{marker}` or `{fill:N}` and break on the risky library function. Take the caller from `called_from`.
2. **No hit?** Break on the function and on its callers with `steps`. Compare with a request that works. Read the branch before the split and change the request to satisfy it.
3. **Hit?** Read the registers. Which one holds our text, and which one the length?
4. **Plan.** Put the probe on the call instruction: `module` is the part before `+`, `address` the part after it, and `capture` the registers that you saw. `called_from` is the return address, so the call is the instruction before it: 4 bytes earlier on ARM64.
5. **Plan failed?** Read `reason`. A silent positive control means that the probe sits in the wrong place. A control that reacts means that the check is too broad.

6. **R4 but not R5?** The fault is real. Now show its effect: `{command}` instead of a quote, or `{pattern:N}` instead of `{fill:N}`. An experiment reports `our_command_ran` and `continued_at_our_address`.

Only R5 settles a lead: the goal in the measured facts, with our input seen at the flawed line. `proof.line` shows what the debugger saw there. If `our_input` is false, the probe is on the wrong instruction or the input stops earlier.

A program that starts per request (`on-demand`) works too: use `path/of/program+0x…` or its function name. The debugger waits until it starts.
