"""Write the debugger script for one experiment, and read back what it saw. No text from a model or the target enters the script."""
import json

ARGUMENTS = {"aarch64": ["x0", "x1", "x2", "x3", "x4", "x5"], "x86-64": ["rdi", "rsi", "rdx", "rcx", "r8", "r9"], "arm": ["r0", "r1", "r2", "r3"],
             "mips": ["a0", "a1", "a2", "a3"], "riscv": ["a0", "a1", "a2", "a3", "a4", "a5"], "powerpc": ["r3", "r4", "r5", "r6"]}
STEPS, EVENTS = 400, 40

_BODY = r'''
import gdb, json, os, re
S = json.loads(%s)
last, counts, plain = [], {}, {}
CALL = re.compile(r"(?:bl|blx|blr\w*|call\w*|jalr?|jalx|bal|bctrl)(?:\s|$)")
gdb.events.stop.connect(last.append)

def out(**row):
    gdb.write("\nPXOBS " + S["token"] + " " + json.dumps(row) + "\n")
    gdb.flush()

def text(address):
    for size in (400, 160, 32, 8):
        try:
            raw = bytes(gdb.selected_inferior().read_memory(address, size)).split(b"\0")[0]
        except gdb.error:
            continue
        return raw.decode("latin-1") if len(raw) > 3 and all(31 < c < 127 or c in (9, 10, 13) for c in raw) else None

def arguments():
    rows = []
    for name in S["registers"]:
        try:
            value = int(gdb.parse_and_eval("(unsigned long)$" + name))
        except gdb.error:
            continue
        row = {"register": name, "value": value}
        found = text(value) if value > 4095 else None
        rows.append({**row, "text": found} if found else row)
    return rows

def frames():
    found = []
    try:
        frame = gdb.newest_frame().older()
        while frame is not None and len(found) < 8:
            found.append(int(frame.pc()))
            frame = frame.older()
    except gdb.error:
        pass
    return found

def here():
    return int(gdb.newest_frame().pc())

def asm(pc):
    try:
        return gdb.newest_frame().architecture().disassemble(pc)[0]["asm"].replace("\t", " ")[:100]
    except gdb.error:
        return "?"

def alive():
    return gdb.selected_inferior().pid != 0

def resume(command):
    """Go on, and return the event that stopped the process next."""
    del last[:]
    gdb.execute(command, to_string=True)
    return last[-1] if last and alive() else None

def over(pc, size):
    """Let one call run to its end, and still report the breakpoints inside it."""
    stop = gdb.Breakpoint("*%%#x" %% (pc + size), internal=True, temporary=True)
    for _ in range(3000):
        event = resume("continue")
        if event is None or isinstance(event, gdb.SignalEvent):
            break
        if here() == pc + size:
            return None
        if isinstance(event, gdb.BreakpointEvent):
            hit(event, False)
    if stop.is_valid():
        stop.delete()
    return event

def trace(limit):
    """Walk the function line by line and step over its calls."""
    back, rows = (frames() or [0])[0], []
    for _ in range(limit):
        pc = here()
        if pc == back:
            break
        line = gdb.newest_frame().architecture().disassemble(pc)[0]
        rows.append([pc, asm(pc)])
        event = over(pc, line["length"] + S["delay"]) if CALL.match(line["asm"]) else resume("stepi")
        if not alive():
            break
        if isinstance(event, gdb.SignalEvent):
            return rows, event
        if isinstance(event, gdb.BreakpointEvent):
            hit(event, False)
    return rows, None

def hit(event, deep=True):
    """Report one breakpoint. Library calls that carry none of our input are mostly noise."""
    signal = None
    for point in event.breakpoints:
        name = names.get(point.number)
        if name is None:
            continue
        spec, given = points[name], arguments()
        ours = any(n in a.get("text", "") for a in given for n in S["needles"])
        if "symbol" in spec and not ours:
            plain[name] = plain.get(name, 0) + 1
            if plain[name] > 2:
                if plain[name] > 3000:
                    point.enabled = False
                continue
        counts[name] = counts.get(name, 0) + 1
        if counts[name] > 6:
            point.enabled = False
            continue
        row = {"kind": "hit", "breakpoint": name, "pc": here(), "frames": frames(), "arguments": given, "has_our_input": ours}
        if deep and spec["steps"] and counts[name] == 1:
            row["trace"], signal = trace(spec["steps"])
        out(**row)
    return signal

def died(event):
    if event.stop_signal == "SIGINT":
        return True
    try:
        top = int(gdb.parse_and_eval("*(unsigned long *)$sp"))
    except gdb.error:
        top = None
    out(kind="signal", signal=event.stop_signal, pc=int(gdb.parse_and_eval("(unsigned long)$pc")), stack_top=top, frames=frames(),
        instruction=asm(here()), arguments=arguments())
    # Let go after a crash. The faulting instruction then runs again and ends the service in the normal way.
    return event.stop_signal in ("SIGSEGV", "SIGBUS", "SIGILL", "SIGFPE", "SIGABRT", "SIGTRAP", "SIGSYS")

def bound(point):
    """The real address of a library function, as the loader stored it. Some functions have several versions, so a name is not enough."""
    kind = gdb.lookup_type("unsigned long").pointer()
    for slot, low, high in point.get("slots", []):
        try:
            value = int(gdb.Value(slot).cast(kind).dereference())
        except gdb.error:
            continue
        if value and not low <= value < high:  # Before its first call, the slot still points back into its own file.
            return "*%%#x" %% value
    try:  # Until then, every call passes through the stub in the calling file.
        return "*%%#x" %% int(gdb.parse_and_eval("(unsigned long)&'" + point["symbol"] + "@plt'"))
    except gdb.error:
        return None

points, names = {p["name"]: p for p in S["points"]}, {}

def arm():
    for p in S["points"]:
        place = "*%%#x" %% p["address"] if "address" in p else bound(p) or p["symbol"]
        try:
            made = gdb.Breakpoint(place)
            names[made.number] = p["name"]
            if made.pending:
                out(kind="problem", breakpoint=p["name"], text="No loaded file has this symbol")
        except (gdb.error, RuntimeError) as problem:
            out(kind="problem", breakpoint=p["name"], text="This place cannot take a breakpoint: " + str(problem)[:120])

def started():
    """The wanted program has just been started: place the breakpoints before its first instruction."""
    pid = gdb.selected_inferior().pid
    try:
        if os.readlink("/proc/%%d/exe" %% pid) != S["program"]:
            return False
        with open("/proc/%%d/maps" %% pid) as file:
            base = next(int(l.split("-")[0], 16) for l in file if l.rstrip().endswith(S["program"]) and int(l.split()[2], 16) == 0)
    except (OSError, StopIteration):
        return False
    for p in S["points"]:
        if "address" in p:
            p["address"] += base - S["start"]
    out(kind="started", base=base)
    gdb.execute("set follow-fork-mode parent", to_string=True)
    arm()
    return True

waiting = bool(S["program"])
if waiting:
    gdb.execute("set follow-fork-mode child", to_string=True)
    gdb.execute("catch exec", to_string=True)
else:
    arm()
gdb.write("PXREADY " + S["token"] + " %%#x\n" %% here())
gdb.flush()
try:
    for _ in range(20000):
        event = resume("continue")
        if not alive():
            out(kind="exited")
            break
        if waiting and not isinstance(event, gdb.SignalEvent):
            waiting = not started()
            continue
        if isinstance(event, gdb.BreakpointEvent):
            event = hit(event)
        if isinstance(event, gdb.SignalEvent) and died(event):
            break
        if not alive():
            out(kind="exited")
            break
except (gdb.error, KeyboardInterrupt) as problem:
    if not isinstance(problem, KeyboardInterrupt):
        out(kind="problem", text=str(problem)[:200])
if alive():
    for point in gdb.breakpoints():
        point.enabled = False
    gdb.execute("detach", to_string=True)
'''


def script(token, needles, machine, points, program=None, start=0):
    """needles are the texts that count as our input. With a program, the debugger follows the service until it starts that program."""
    spec = {"token": token, "needles": [needles] if isinstance(needles, str) else list(needles), "program": program, "start": start, "registers": ARGUMENTS.get(machine, []), "delay": 4 if machine == "mips" else 0,
            "points": [{**p, "steps": min(p.get("steps", 0), STEPS)} for p in points]}
    return "\n".join(["set pagination off", "set confirm off", "set auto-load off", "set breakpoint pending on", "handle SIGPIPE nostop noprint pass",
                      "python", (_BODY % repr(json.dumps(spec))).strip(), "end", ""])


def read(output, token):
    """Only lines that carry the token count. The token is never sent to the target."""
    rows = []
    for line in output.decode(errors="replace").splitlines():
        if line.startswith(f"PXOBS {token} "):
            try:
                rows.append(json.loads(line.split(" ", 2)[2]))
            except ValueError:
                continue
    return rows[:EVENTS]
