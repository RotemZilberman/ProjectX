"""Source-level inspection and live debugging for the bundled sum-four teaching ROM."""
import hashlib
import json
import re
import secrets

from . import isolation, store, teaching_cpu


HELP = ("Commands: list, break PC|SYMBOL, clear PC|SYMBOL, continue, step, registers, "
        "memory, status, reset, help, quit")
_MAX_EVENTS = 256


def listing_text(listing, current=None):
    lines = [f"{listing['program']}   initial memory {listing['initial_memory']}",
             "   PC  Byte  Symbol        Instruction          Line  Source"]
    rom = bytes.fromhex(listing["rom_hex"])
    for row in listing["instructions"]:
        pc = row["pc"]
        marker = "->" if current == pc else "  "
        lines.append(f"{marker} {pc:2d}   {rom[pc]:02X}   {row['symbol'] or '':13} "
                     f"{row['asm']:21} {row['line']:3d}  {row['source']}")
    return "\n".join(lines)


def _display(state):
    row = state["instruction"]
    r = state["registers"]
    print(f"{state['reason']}   steps={state['steps']}  PC={row['pc']}  {row['asm']}  "
          f"(line {row['line']}, {row['source'].strip()})")
    print(f"  total={r['total']}  index={r['index']}  item={r['item']}  "
          f"memory={state['memory']}  breaks={state['breakpoints']}", flush=True)


def _script(listing):
    address = listing["symbols"]["accumulate"]
    yield f"break {address}"
    for _ in listing["initial_memory"][:4]:
        yield "continue"
        yield "step"
    yield f"clear {address}"
    yield "continue"
    yield "reset"
    yield "continue"


def _check_script(listing, events):
    # Use arithmetic on the initial data as an independent check on CPU semantics.
    values = listing["initial_memory"][:4]
    stops = [e for e in events if e["reason"] == "breakpoint"]
    steps = [e for e in events if e["reason"] == "stepped"]
    if len(stops) != len(values) or len(steps) != len(values):
        raise ValueError("Unexpected number of loop stops")
    for index, (stop, step) in enumerate(zip(stops, steps)):
        if (stop["pc"] != listing["symbols"]["accumulate"]
                or stop["instruction"]["opcode"] != "ADD"
                or stop["registers"] != {"index": index, "total": sum(values[:index]), "item": values[index]}
                or step["steps"] != stop["steps"] + 1 or step["pc"] != stop["pc"] + 1
                or step["registers"]["total"] != sum(values[:index + 1])):
            raise ValueError("Incorrect accumulator transition")
    first, reset, second = events[-3:]
    if (not first["halted"] or first["memory"] != [*values, sum(values)]
            or reset["reason"] != "ready" or reset["steps"] or reset["breakpoints"]
            or reset["memory"] != listing["initial_memory"] or first != second):
        raise ValueError("Teaching CPU reset or repeated result failed")


def _console(listing, events):
    print(HELP)
    while len(events) < _MAX_EVENTS:
        try:
            line = input("sum-four> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if line == "quit":
            return
        if line == "list":
            print(listing_text(listing, events[-1]["pc"]))
        elif line in ("help", ""):
            print(HELP)
        else:
            op, _, argument = line.partition(" ")
            if op in ("break", "clear") and argument in listing["symbols"]:
                line = f"{op} {listing['symbols'][argument]}"
            yield line
    print("Session trace limit reached.")


def capture(*, interactive=False):
    listing = teaching_cpu.disassemble()
    if interactive:
        print(listing_text(listing))
    reference = teaching_cpu.CPU()
    commands, events = [], []
    with isolation.teaching_session() as (request, environment):
        def exchange(line):
            try:
                expected = reference.command(line)
            except ValueError as exc:
                if not interactive:
                    raise
                print(exc)
                return
            state = request(line)
            if (store.encode(state) != store.encode(expected)
                    or state["instruction"] != listing["instructions"][state["pc"]]):
                raise ValueError("Live CPU state disagrees with the reference or static listing")
            commands.append(line)
            events.append(state)
            if interactive:
                _display(state)

        exchange("status")
        for line in (_console(listing, events) if interactive else _script(listing)):
            exchange(line)
    if not interactive:
        _check_script(listing, events)
    return {"listing": listing, "docker": environment, "commands": commands, "events": events,
            "mode": "interactive" if interactive else "self-check", "recorded_at": store.now()}


def save(db, trace):
    ident = secrets.token_hex(8)
    path = store.WORK / f"debug-{ident}.json"
    content = json.dumps(trace, indent=2, sort_keys=True) + "\n"
    digest = hashlib.sha256(content.encode()).hexdigest()
    with db:
        db.execute("INSERT INTO debug_sessions VALUES(?,?,?)", (ident, trace["recorded_at"], digest))
        store.publish(path, content)
    return verify(db, ident)


def verify(db, ident, work=None):
    if not re.fullmatch("[0-9a-f]{16}", ident):
        raise ValueError("Invalid debug session ID")
    row = db.execute("SELECT digest FROM debug_sessions WHERE id=?", (ident,)).fetchone()
    path = (work or store.WORK) / f"debug-{ident}.json"
    if not row or path.is_symlink() or not path.is_file() or path.stat().st_size > 2**20:
        raise ValueError("Missing or invalid debug trace")
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != row["digest"]:
        raise ValueError("Debug trace digest mismatch")
    trace = json.loads(raw)
    events = trace["events"]
    return {"session": ident, "path": str(path), "sha256": row["digest"], "mode": trace["mode"],
            "program": trace["listing"]["program"], "listing_sha256": trace["listing"]["sha256"],
            "stops": [e["registers"]["total"] for e in events if e["reason"] == "breakpoint"],
            "after_steps": [e["registers"]["total"] for e in events if e["reason"] == "stepped"],
            "halted": events[-1]["halted"], "memory": events[-1]["memory"]}
