# Lab adapter

ProjectX proves leads through two files in the target. The emulation agent writes them, starting from [lab.json](../templates/lab.json) and [px-lab](../templates/px-lab). Working example: [toy device](../tests/samples/toylab/run/px-lab).

A person approves them in one of two ways:

- `lab <t> approve` covers these exact files. Any change voids it.
- `lab <t> approve --standing` covers this target until its SCOPE.md changes, including later versions of the files. It only counts while the macOS sandbox is on. `lab <t> revoke` ends it.

`lab <t> selftest` boots the lab from a clean start and tries every verb.

## `run/lab.json`

| Field | Content |
|---|---|
| `schema_version` | `1` |
| `network` | The internal Docker network |
| `containers`, `service` | Every container of the lab, and the one that runs the tested service |
| `endpoints` | Name → `container`, `port`, `protocol` (`http`, `https`, `tcp`, `udp`), `exposure` (`remote`, `local`) |
| `identities` | `"anonymous": null`, and role → JSON file under `work/` with `{"headers": {...}}` |
| `states`, `patched_state` | Names that `reset` accepts, and the one with a fixed build, or `null` |
| `shipped_root`, `container_root` | Extracted firmware in the target, and where it sits in the container |
| `service_files` | Files that must match the shipped firmware in every run |
| `baseline` | Normal requests that a healthy service answers |
| `known_gaps` | Hardware or services that the lab lacks |
| `components` | Every process of the lab. See below. Optional in old adapters |

### Components

The lab runs all components of the chosen surface, not the whole firmware. Each row has `name`, `kind`, `container`, `file` and `why`.

| `kind` | `file` | The self-test checks |
|---|---|---|
| `shipped` | Path in `shipped_root` | It runs, and it equals the shipped file |
| `on-demand` | Path in `shipped_root` | It equals the shipped file. The debugger waits for it to start. It must be in the `service` container |
| `mock` | Path under `run/` | The file exists. `why` must contain the path of the shipped file that it replaces |

`ident` and `maps` must list the processes of all `shipped` components. In a `campaign`, the lab is ready only when it covers every program in `SURFACE.json`. A program that handles the surface cannot be a mock.

## `run/px-lab`

An executable with these verbs. It runs in `run/`.

| Verb | Duty |
|---|---|
| `reset <state>` | Remove the old lab and start a clean one |
| `ready` | Wait until the service works. Exit with an error otherwise |
| `ident` | Print `{"pids": [..]}` for the service processes |
| `maps` | For each process, print `== pid N` and its `/proc/N/maps` |
| `probe <pid> <file> <seconds>` | Run gdb on that process with the file. Print its output |
| `unprobe` | Interrupt gdb and wait until it has detached |
| `logs` | Print all service logs since `reset` |
| `canary <value>` | Write the value to a file outside the folder that the service may read. Needed only for `canary-read` |
| `down` | Stop and remove everything that `reset` made |

Use one worker process if the service allows it, because the debugger attaches to one process.

## Sandbox

`px-lab` runs without internet access. It can write only inside the target and its temporary folder, and it reaches Docker through a filter. The filter allows only containers, networks and images of this target, and refuses published ports, privileged containers, networks that are not internal and mounts outside the target.

A Docker **build** step can still reach the internet, because it has to install packages. Do not start the target during a build.

## Isolation

ProjectX reads Docker's own state before and after each check, and sends no packet to test it. It refuses to run if a lab container publishes a port, joins a network that is not internal, uses host networking, runs privileged or can reach the Docker socket, if an unlisted container is on the lab network, or if QEMU user networking lacks `restrict=on`.
