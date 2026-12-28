"""A fixed eight-instruction teaching ROM and its single-step interpreter.

Each byte represents one operation with implicit operands. The only data cells
are the four input numbers and one result. No code or data loader is provided.
"""
import hashlib
import json
import re


_ROM = bytes((0x10, 0x11, 0x20, 0x30, 0x31, 0x42, 0x54, 0xFF))
_INITIAL = (2, 3, 5, 7, 0)
_SOURCE = (
    "total = 0",
    "index = 0",
    "repeat",
    "    item = memory[index]",
    "    total += item",
    "    index += 1",
    "until index == 4",
    "memory[4] = total",
    "halt",
)
_SYMBOLS = {"start": 0, "loop": 2, "accumulate": 3, "save": 6, "stop": 7}
_DECODE = {
    0x10: ("ZERO total", 1),
    0x11: ("ZERO index", 2),
    0x20: ("LOAD item, [index]", 4),
    0x30: ("ADD total, item", 5),
    0x31: ("INC index", 6),
    0x42: ("BLT index, 4, loop", 7),
    0x54: ("STORE [4], total", 8),
    0xFF: ("HALT", 9),
}
_MAX_STEPS = 32


def _instruction(pc):
    asm, line = _DECODE[_ROM[pc]]
    symbol = next((name for name, address in _SYMBOLS.items() if address == pc), None)
    return {"pc": pc, "opcode": asm.split()[0], "asm": asm, "symbol": symbol,
            "line": line, "source": _SOURCE[line - 1]}


def disassemble():
    """Describe the bundled program without executing it. Lines are one-based."""
    listing = {"program": "sum-four-v1", "source": list(_SOURCE), "symbols": dict(_SYMBOLS),
               "instructions": [_instruction(pc) for pc in range(len(_ROM))],
               "initial_memory": list(_INITIAL), "rom_hex": _ROM.hex()}
    payload = json.dumps(listing, sort_keys=True, separators=(",", ":")).encode()
    return {**listing, "sha256": hashlib.sha256(payload).hexdigest()}


class CPU:
    """Maintain one live machine. Breakpoints stop before instruction execution."""

    def __init__(self):
        self._reset()

    def _reset(self):
        self._pc = self._steps = 0
        self._halted = self._at_breakpoint = False
        self._registers = {"index": 0, "item": 0, "total": 0}
        self._memory = list(_INITIAL)
        self._breakpoints = set()

    def _snapshot(self, reason):
        return {"reason": reason, "pc": self._pc, "steps": self._steps, "halted": self._halted,
                "registers": dict(self._registers), "memory": list(self._memory),
                "breakpoints": sorted(self._breakpoints), "instruction": _instruction(self._pc)}

    def _step(self):
        if self._steps >= _MAX_STEPS:
            raise ValueError("Teaching CPU instruction limit reached")
        self._at_breakpoint = False
        registers = self._registers
        next_pc = self._pc + 1
        match _ROM[self._pc]:
            case 0x10:
                registers["total"] = 0
            case 0x11:
                registers["index"] = 0
            case 0x20:
                registers["item"] = self._memory[registers["index"]]
            case 0x30:
                registers["total"] += registers["item"]
            case 0x31:
                registers["index"] += 1
            case 0x42:
                if registers["index"] < 4:
                    next_pc = _SYMBOLS["loop"]
            case 0x54:
                self._memory[4] = registers["total"]
            case 0xFF:
                self._halted = True
                next_pc = self._pc
            case _:
                raise ValueError("Unknown teaching CPU instruction")
        self._pc = next_pc
        self._steps += 1

    def command(self, line):
        """Return a detached, JSON-compatible snapshot after one debugger command."""
        if not isinstance(line, str) or len(line) > 32:
            raise ValueError("Expected a short debugger command")
        if line == "reset":
            self._reset()
            return self._snapshot("ready")
        if line in ("registers", "memory", "status"):
            return self._snapshot("inspected")
        match = re.fullmatch(r"(break|clear) ([0-7])", line)
        if match:
            pc = int(match[2])
            if match[1] == "break":
                self._breakpoints.add(pc)
                return self._snapshot("breakpoint_set")
            self._breakpoints.discard(pc)
            if pc == self._pc:
                self._at_breakpoint = False
            return self._snapshot("breakpoint_cleared")
        if line not in ("step", "continue"):
            raise ValueError("Expected a debugger command or break/clear with address 0 to 7")
        while not self._halted:
            # Continuing from a stop runs that instruction once before rearming.
            if line == "continue" and self._pc in self._breakpoints and not self._at_breakpoint:
                self._at_breakpoint = True
                return self._snapshot("breakpoint")
            self._step()
            if line == "step" and not self._halted:
                return self._snapshot("stepped")
        return self._snapshot("halted")
