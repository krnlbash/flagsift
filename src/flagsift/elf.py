"""Small read-only ELF reader for a first look at a program. Never loads or runs it."""

from __future__ import annotations

import struct

MACHINES = {3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 40: "ARM", 62: "x86-64", 183: "ARM64", 243: "RISC-V"}
MAX_SYMBOLS = 50000


def _text(table: bytes, start: int) -> str:
    end = table.find(b"\0", start)
    return table[start:end if end >= 0 else start + 200][:200].decode("utf-8", "replace") if 0 <= start < len(table) else ""


def read_elf(data: bytes) -> dict:
    """Return protections and symbol names; raise ValueError for a damaged header."""
    if data[:4] != b"\x7fELF" or len(data) < 52 or data[4] not in (1, 2) or data[5] not in (1, 2):
        raise ValueError("not a complete ELF header")
    wide, order = data[4] == 2, "<" if data[5] == 1 else ">"
    try:
        kind, machine = struct.unpack_from(order + "HH", data, 16)
        if wide:
            phoff, shoff = struct.unpack_from(order + "QQ", data, 32)
            phsize, phnum, shsize, shnum = struct.unpack_from(order + "HHHH", data, 54)
        else:
            phoff, shoff = struct.unpack_from(order + "II", data, 28)
            phsize, phnum, shsize, shnum = struct.unpack_from(order + "HHHH", data, 42)
    except (struct.error, OverflowError):
        raise ValueError("truncated ELF header") from None

    result = {"bits": 64 if wide else 32, "machine": MACHINES.get(machine, f"machine {machine}"),
              "type": {1: "object", 2: "program", 3: "shared", 4: "core dump"}.get(kind, "other"),
              "interpreter": None, "stack": None, "relro": "none", "needed": [], "soname": None, "imports": [], "exports": [], "functions": [],
              "stripped": True, "static": True, "pie": False, "sections": []}
    relro = now = pie_flag = False
    for index in range(min(phnum, 256)):
        at = phoff + index * phsize
        try:
            if wide:
                tag, flags, offset, _, _, size = struct.unpack_from(order + "IIQQQQ", data, at)
            else:
                tag, offset, _, _, size, _, flags = struct.unpack_from(order + "IIIIIII", data, at)
        except (struct.error, OverflowError):
            break
        if tag == 3:
            result["interpreter"] = data[offset:offset + min(size, 200)].split(b"\0")[0].decode("utf-8", "replace")
        elif tag == 0x6474E551:
            result["stack"] = "executable" if flags & 1 else "not executable"
        elif tag == 0x6474E552:
            relro = True
        elif tag == 2:
            result["static"] = False
    sections = []
    for index in range(min(shnum, 512)):
        try:
            if wide:
                name, tag, _, _, offset, size, link = struct.unpack_from(order + "IIQQQQI", data, shoff + index * shsize)
            else:
                name, tag, _, _, offset, size, link = struct.unpack_from(order + "IIIIIII", data, shoff + index * shsize)
        except (struct.error, OverflowError):
            break
        sections.append((name, tag, offset, size, link))

    def body(index):
        if index >= len(sections):
            return b""
        return data[sections[index][2]:sections[index][2] + sections[index][3]]

    names_index = struct.unpack_from(order + "H", data, 62 if wide else 50)[0] if len(data) >= (64 if wide else 52) else 0
    labels = body(names_index)
    result["sections"] = [_text(labels, row[0]) for row in sections]
    imports, exports, functions = set(), set(), set()
    for index, (_, tag, _, _, link) in enumerate(sections):
        if tag in (2, 11):  # symbol table, dynamic symbol table
            result["stripped"] &= tag != 2
            table, strings, step = body(index), body(link), 24 if wide else 16
            for at in range(0, min(len(table), MAX_SYMBOLS * step) - step + 1, step):
                if wide:
                    name, info, _, section, _ = struct.unpack_from(order + "IBBHQ", table, at)
                else:
                    name, _, _, info, _, section = struct.unpack_from(order + "IIIBBH", table, at)
                label = _text(strings, name).split("@")[0]
                if not label:
                    continue
                if section == 0:
                    imports.add(label)
                    continue
                if tag == 11:
                    exports.add(label)
                if info & 15 == 2:
                    functions.add(label)
        elif tag == 6:  # dynamic section
            table, strings, form = body(index), body(link), order + ("QQ" if wide else "II")
            step = struct.calcsize(form)
            for at in range(0, len(table) - step + 1, step):
                key, value = struct.unpack_from(form, table, at)
                if key == 0:
                    break
                if key == 1:
                    result["needed"].append(_text(strings, value))
                elif key == 14:
                    result["soname"] = _text(strings, value)
                now |= key == 24 or key == 30 and bool(value & 8) or key == 0x6FFFFFFB and bool(value & 1)
                pie_flag |= key == 0x6FFFFFFB and bool(value & 0x08000000)
    result["pie"] = kind == 3 and (pie_flag or result["interpreter"] is not None)
    if kind == 3 and result["pie"]:
        result["type"] = "program"
    result["relro"] = "full" if relro and now else "partial" if relro else "none"
    result["imports"], result["exports"], result["functions"] = sorted(imports), sorted(exports), sorted(functions)
    result["canary"] = any(name.startswith("__stack_chk_fail") for name in imports | functions)
    return result
