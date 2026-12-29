"""Read hardening properties from ELF files directly. These facts shape priority and are not findings."""
import struct

PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_NOTE, PT_STACK, PT_RELRO = 1, 2, 3, 4, 0x6474E551, 0x6474E552
MACHINES = {3: "x86", 8: "mips", 20: "powerpc", 21: "powerpc64", 40: "arm", 62: "x86-64", 183: "aarch64", 243: "riscv"}


class _File:
    def __init__(self, raw):
        if raw[:4] != b"\x7fELF" or raw[4] not in (1, 2) or raw[5] not in (1, 2):
            raise ValueError("Not a supported ELF file")
        self.raw, self.wide, self.order = raw, raw[4] == 2, "<" if raw[5] == 1 else ">"
        word = "Q" if self.wide else "I"
        self.type, self.machine, _, _, self.phoff, _, _, _, self.phsize, self.phnum = self.read(
            "HHI" + word * 3 + "IHHH", 16)
        self.segments = []
        for number in range(self.phnum):
            at = self.phoff + number * self.phsize
            if self.wide:
                kind, flags, offset, address, _, size, memory, _ = self.read("IIQQQQQQ", at)
            else:
                kind, offset, address, _, size, memory, flags, _ = self.read("IIIIIIII", at)
            self.segments.append((kind, flags, offset, address, size, memory))

    def read(self, layout, at):
        size = struct.calcsize(self.order + layout)
        if at < 0 or at + size > len(self.raw):
            raise ValueError("Truncated ELF file")
        return struct.unpack_from(self.order + layout, self.raw, at)

    def offset(self, address):
        for kind, _, offset, start, size, _ in self.segments:
            if kind == PT_LOAD and start <= address < start + size:
                return offset + address - start
        return None

    def text(self, at):
        end = self.raw.find(b"\0", at)
        return self.raw[at:end if end >= 0 else at].decode("utf-8", errors="replace")


def _dynamic(file):
    entries = []
    for kind, _, offset, _, size, _ in file.segments:
        if kind == PT_DYNAMIC:
            step = 16 if file.wide else 8
            for at in range(offset, offset + size - step + 1, step):
                tag, value = file.read("QQ" if file.wide else "II", at)
                if tag == 0:
                    break
                entries.append((tag, value))
    return entries


def _symbols(file, tags):
    """Read dynamic symbols as (imports, exports). The string table must follow the symbol table, as linkers place it."""
    symbols, strings = (file.offset(tags[t]) if t in tags else None for t in (6, 5))
    if symbols is None or strings is None or strings <= symbols:
        return None
    imports, exports, step = set(), set(), 24 if file.wide else 16
    for at in range(symbols, strings - step + 1, step):
        name, section = (file.read("IBBH", at)[0], file.read("IBBH", at)[3]) if file.wide else (
            file.read("I", at)[0], file.read("H", at + 14)[0])
        if name:
            (exports if section else imports).add(file.text(strings + name).split("@")[0])
    return imports, exports


def links(raw):
    """What one ELF file needs, offers and uses. The liveness check joins files with it."""
    file = _File(raw)
    entries = _dynamic(file)
    tags = dict(entries)
    imports, exports = _symbols(file, tags) or (set(), set())
    strings = file.offset(tags[5]) if 5 in tags else None
    needed = [file.text(strings + value) for tag, value in entries if tag == 1] if strings is not None else []
    return {"needed": needed, "imports": imports, "exports": exports,
            "loads_plugins": bool(imports & {"dlopen", "dlmopen", "apr_dso_load", "g_module_open"}),
            "shared": file.type == 3 and not any(kind == PT_INTERP for kind, *_ in file.segments)}


JUMPS = {183: (1025, 1026), 62: (6, 7), 40: (21, 22), 3: (6, 7), 243: (2, 5), 21: (20, 21), 20: (20, 21)}


def slots(raw):
    """Where the file keeps the resolved address of each imported function: {name: file address}. MIPS has no such records."""
    file = _File(raw)
    tags, kinds, found = dict(_dynamic(file)), JUMPS.get(file.machine, ()), {}
    symbols, strings = (file.offset(tags[t]) if t in tags else None for t in (6, 5))
    if symbols is None or strings is None:
        return {}
    full = tags.get(20, 7) == 7  # The jump table states its own form.
    for table, size, addend in ((23, 2, full), (7, 8, True), (17, 18, False)):
        start, step = file.offset(tags[table]) if table in tags else None, (24 if addend else 16) if file.wide else (12 if addend else 8)
        for at in range(start, start + min(tags.get(size, 0), 1 << 22) - step + 1, step) if start is not None else ():
            place, info = file.read("QQ" if file.wide else "II", at)
            kind, number = (info & 0xFFFFFFFF, info >> 32) if file.wide else (info & 0xFF, info >> 8)
            if kind in kinds and number:
                name = file.text(strings + file.read("I", symbols + number * (24 if file.wide else 16))[0]).split("@")[0]
                found.setdefault(name, place)
    return found


def span(raw):
    """The first and last file address of the loaded parts."""
    parts = [(address, address + memory) for kind, _, _, address, _, memory in _File(raw).segments if kind == PT_LOAD]
    return min(a for a, _ in parts), max(b for _, b in parts)


def load_address(raw):
    """The page address of the first loaded segment, for turning file addresses into process addresses."""
    return min(address & ~0xFFF for kind, _, _, address, *_ in _File(raw).segments if kind == PT_LOAD)


def _build_id(file):
    for kind, _, offset, _, size, _ in file.segments:
        at = offset
        while kind == PT_NOTE and at + 12 <= offset + size:
            name, length, note = file.read("III", at)
            body = at + 12 + (name + 3 & ~3)
            if note == 3 and file.raw[at + 12:at + 12 + name] == b"GNU\0":
                return file.raw[body:body + length].hex()
            at = body + (length + 3 & ~3)
    return None


def inspect(raw):
    file = _File(raw)
    entries = _dynamic(file)
    tags = dict(entries)
    stack = next((flags for kind, flags, *_ in file.segments if kind == PT_STACK), None)
    now = 24 in tags or bool(tags.get(30, 0) & 8) or bool(tags.get(0x6FFFFFFB, 0) & 1)
    relro = any(kind == PT_RELRO for kind, *_ in file.segments)
    symbols = _symbols(file, tags) if entries else None
    imports = symbols[0] if symbols else None
    interpreter = any(kind == PT_INTERP for kind, *_ in file.segments)
    pie_flag = bool(tags.get(0x6FFFFFFB, 0) & 0x08000000)
    kind = ("executable" if file.type == 2 else "pie" if file.type == 3 and (interpreter or pie_flag)
            else "shared object" if file.type == 3 else "other")
    fortified = sorted(n for n in imports or () if n.startswith("__") and n.endswith("_chk") and n != "__stack_chk_fail")
    return {"machine": MACHINES.get(file.machine, str(file.machine)), "bits": 64 if file.wide else 32, "kind": kind,
            "build_id": _build_id(file), "linking": "dynamic" if entries else "static",
            # Without PT_GNU_STACK the kernel default applies, which differs by architecture.
            "nx_stack": None if stack is None else not stack & 1,
            "writable_code": any(k == PT_LOAD and f & 3 == 3 for k, f, *_ in file.segments),
            "relro": "full" if relro and now else "partial" if relro else "none",
            # Absence proves nothing: small functions need no canary, and static files import no symbols.
            "canary_seen": None if imports is None else bool(imports & {"__stack_chk_fail", "__stack_chk_guard"}),
            "fortify_seen": None if imports is None else bool(fortified),
            "risky_imports": sorted((imports or set()) & {"system", "popen", "strcpy", "strcat", "sprintf", "gets", "vsprintf"})}


def inventory(target, roots, limit=20000):
    rows, errors, count = [], [], 0
    for root in roots:
        base = (target / root).resolve()
        if not base.is_relative_to(target) or not base.exists():
            raise ValueError(f"No such folder in the target: {root}")
        for path in sorted([base] if base.is_file() else base.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            with path.open("rb") as stream:
                if stream.read(4) != b"\x7fELF":
                    continue
                count += 1
                if count > limit:
                    raise ValueError("Too many ELF files. Choose a smaller folder")
                raw = b"\x7fELF" + stream.read()
            name = str(path.relative_to(target))
            try:
                rows.append({"path": name, **inspect(raw)})
            except (ValueError, struct.error) as exc:
                errors.append({"path": name, "error": str(exc)[:120]})
    return {"files": rows, "errors": errors}
