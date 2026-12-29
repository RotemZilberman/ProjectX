#!/usr/bin/env python3
"""Export one binary with Ghidra 12.2 and PyGhidra: an index plus one C file per function.

Run it in the toolbox:  tools/px-run.sh ghidra <target> <binary> <name>
The output is text from an untrusted program. Read it as data only.
"""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import time

import pyghidra


def main(binary, out, analysis_seconds=1800, function_seconds=60):
    out = Path(out)
    out.mkdir(exist_ok=True)
    if any(out.iterdir()):
        raise SystemExit("The output folder must be empty")
    (out / "fn").mkdir()
    pyghidra.start()
    with tempfile.TemporaryDirectory() as folder, pyghidra.open_project(folder, "p", create=True) as project:
        loader = pyghidra.program_loader().project(project).source(binary).name("target")
        with loader.load() as loaded:
            loaded.save(pyghidra.task_monitor())
        with pyghidra.program_context(project, "/target") as program:
            monitor = pyghidra.task_monitor(analysis_seconds)
            started = time.monotonic()
            pyghidra.analyze(program, monitor)
            elapsed = time.monotonic() - started
            data = export(program, out, function_seconds)
            # The monitor also reads as cancelled after a normal end, so compare the time instead.
            data["meta"]["analysis_timed_out"] = elapsed >= analysis_seconds
    data["meta"]["input_sha256"] = hashlib.sha256(Path(binary).read_bytes()).hexdigest()
    (out / "ghidra-index.json").write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")
    print(json.dumps({**data["counts"], "analysis_timed_out": data["meta"]["analysis_timed_out"]}))
    return 0 if data["counts"]["complete"] else 1


def export(program, out, seconds):
    from ghidra.app.decompiler import DecompileOptions, DecompInterface
    from ghidra.app.util.bin.format.elf.info import NoteGnuBuildId
    manager, references, base = program.getFunctionManager(), program.getReferenceManager(), program.getImageBase()
    internal, external = list(manager.getFunctions(True)), list(manager.getExternalFunctions())

    def callers(function):
        # Imports are normally reached through a thunk, so count references to the thunks as well.
        places = [function.getEntryPoint(), *(function.getFunctionThunkAddresses(True) or [])]
        found = []
        for place in places:
            for reference in references.getReferencesTo(place):
                if reference.getReferenceType().isCall():
                    inside = manager.getFunctionContaining(reference.getFromAddress())
                    found.append({"at": str(reference.getFromAddress()), "caller": str(inside.getEntryPoint()) if inside else None})
        return found

    def stored(entry):
        # Unwind and symbol tables name every function. Only code and data that the program itself uses can hold a handler.
        for reference in references.getReferencesTo(entry):
            kind, block = reference.getReferenceType(), program.getMemory().getBlock(reference.getFromAddress())
            if not kind.isCall() and not kind.isJump() and block is not None and block.isLoaded() and not str(block.getName()).startswith(
                    (".eh_frame", ".gcc_except_table", ".ARM.ex", ".dynsym", ".symtab", ".gnu", "_elf", "segment_")):
                return True
        return False

    decompiler = DecompInterface()
    decompiler.setOptions(DecompileOptions())
    if not decompiler.openProgram(program):
        raise SystemExit(f"The decompiler did not start: {decompiler.getLastMessage()}")
    rows = []
    try:
        for function in internal:
            entry = function.getEntryPoint()
            called = list(function.getCalledFunctions(None))
            row = {"entry": str(entry), "name": str(function.getName(True)), "file": None,
                   "offset": int(entry.subtract(base)) if entry.getAddressSpace().equals(base.getAddressSpace()) else None,
                   "callees": sorted(str(c.getEntryPoint()) for c in called),
                   "calls": sorted({str((c.getThunkedFunction(True) if c.isThunk() else c).getName()) for c in called})}
            # An address stored in data or passed as a value may be a handler that no direct call shows.
            row["address_taken"] = stored(entry)
            if function.isThunk():
                row["status"] = "thunk"
            else:
                result = decompiler.decompileFunction(function, seconds, None)
                if result.decompileCompleted() and result.getDecompiledFunction():
                    row["status"], row["file"] = "ok", f"fn/{len(rows):06d}.c"
                    (out / row["file"]).write_text(str(result.getDecompiledFunction().getC()), encoding="utf-8")
                else:
                    row["status"] = "timeout" if result.isTimedOut() else "error"
            rows.append(row)
    finally:
        decompiler.dispose()
    counts = {state: sum(r["status"] == state for r in rows) for state in ("ok", "thunk", "timeout", "error")}
    counts |= {"internal": len(internal), "external": len(external),
               # This shows that everything Ghidra found was exported. It does not show that Ghidra found everything.
               "complete": int(manager.getFunctionCount()) == len(internal) + len(external) and len(rows) == len(internal)}
    note = NoteGnuBuildId.fromProgram(program)
    return {"schema": 1, "functions": rows, "counts": counts,
            "imports": [{"name": str(x.getName()), "calls": callers(x)} for x in external],
            "meta": {"language": str(program.getLanguageID()), "image_base": str(base),
                     "build_id": str(note.getDescriptionAsHexString()) if note else None,
                     "indirect_calls": "Calls through function pointers can be missing from this index."}}


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("Usage: ghidra_export.py <binary> <empty output folder>")
    sys.exit(main(sys.argv[1], sys.argv[2]))
