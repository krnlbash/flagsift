"""Follow a short x86 listing and find the first step where a player's path leaves the real one.

Only values that the listing itself establishes are used. Anything else is unknown, and a branch
that depends on an unknown value is reported as undecided, never guessed. Nothing is executed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

MAX_STEPS = 200_000
SIZES = {"BYTE": 8, "WORD": 16, "DWORD": 32, "QWORD": 64}
REGISTERS = {}
for _name in ("ax", "bx", "cx", "dx"):
    REGISTERS |= {"r" + _name: ("r" + _name, 64), "e" + _name: ("r" + _name, 32), _name: ("r" + _name, 16), _name[0] + "l": ("r" + _name, 8)}
for _name in ("si", "di", "bp", "sp"):
    REGISTERS |= {"r" + _name: ("r" + _name, 64), "e" + _name: ("r" + _name, 32), _name: ("r" + _name, 16), _name + "l": ("r" + _name, 8)}
for _number in range(8, 16):
    REGISTERS |= {f"r{_number}": (f"r{_number}", 64), f"r{_number}d": (f"r{_number}", 32), f"r{_number}w": (f"r{_number}", 16), f"r{_number}b": (f"r{_number}", 8)}
# condition: how to say it, and how to decide it from (zero, sign, overflow, carry)
CONDITIONS = {
    "e": ("equal", lambda z, s, o, c: z), "ne": ("not equal", lambda z, s, o, c: not z), "l": ("less", lambda z, s, o, c: s != o), "ge": ("greater or equal", lambda z, s, o, c: s == o),
    "le": ("less or equal", lambda z, s, o, c: z or s != o), "g": ("greater", lambda z, s, o, c: not z and s == o), "b": ("below", lambda z, s, o, c: c), "ae": ("above or equal", lambda z, s, o, c: not c),
    "be": ("below or equal", lambda z, s, o, c: c or z), "a": ("above", lambda z, s, o, c: not c and not z), "s": ("negative", lambda z, s, o, c: s), "ns": ("not negative", lambda z, s, o, c: not s)}
NEEDS = {"e": "z", "ne": "z", "l": "so", "ge": "so", "le": "zso", "g": "zso", "b": "c", "ae": "c", "be": "zc", "a": "zc", "s": "s", "ns": "s"}
ALIASES = {"z": "e", "nz": "ne", "nge": "l", "nl": "ge", "ng": "le", "nle": "g", "c": "b", "nae": "b", "nc": "ae", "nb": "ae", "na": "be", "nbe": "a"}


@dataclass
class Step:
    at: int
    operation: str
    operands: list
    text: str


class Unsupported(ValueError):
    pass


def parse(listing: str) -> tuple[list[Step], bool]:
    """Read gdb or objdump output in Intel syntax; the flag says whether offsets are relative."""
    steps, relative = [], bool(re.search(r"<(?:[\w.@]+)?\+\d+>:", listing))
    for line in listing.splitlines()[:20000]:
        match = re.match(r"\s*(?:=>\s*)?(?:0x[0-9a-f]+\s+)?<(?:[\w.@]+)?\+(\d+)>:\s*(\S.*)", line) if relative else re.match(r"\s*([0-9a-f]+):\s+(.*)", line)
        if not match:
            continue
        body = match[2]
        if not relative:
            body = re.sub(r"^(?:[0-9a-f]{2} )+\s*", "", body + " ").strip()
        body = re.sub(r"\s+", " ", re.split(r"\s[#;]", body)[0]).strip()
        if not body:
            continue
        if "%" in body:
            raise Unsupported("this listing is in AT&T syntax. Make it again with objdump -d -M intel, or set disassembly-flavor intel in gdb")
        operation, _, rest = body.partition(" ")
        steps.append(Step(int(match[1], 10 if relative else 16), operation.lower(), [part.strip() for part in rest.split(",")] if rest else [], body))
    if not steps:
        raise Unsupported("no instructions found. Use gdb or objdump output in Intel syntax")
    if len({step.at for step in steps}) != len(steps):
        raise Unsupported("the same offset appears twice. Give the listing of one function")
    return steps, relative


def _signed(value: int, bits: int) -> int:
    return value - (1 << bits) if value >> (bits - 1) & 1 else value


class Machine:
    def __init__(self, steps: list[Step], relative: bool, values: dict[str, int]):
        self.steps, self.relative = {step.at: step for step in steps}, relative
        self.after = {first.at: second.at for first, second in zip(steps, steps[1:])}
        self.registers, self.memory, self.flags, self.compared = {}, {}, (None,) * 4, ""
        for name, value in values.items():
            if name.lower() not in REGISTERS:
                raise Unsupported(f"unknown register {name}")
            base, bits = REGISTERS[name.lower()]
            self.registers[base] = value % (1 << bits)

    def label(self, at: int) -> str:
        return f"+{at}" if self.relative else f"0x{at:x}"

    def _operand(self, text: str, bits: int | None = None):
        """Return kind, detail and width of an operand."""
        name = text.lower()
        if name in REGISTERS:
            return "register", REGISTERS[name][0], REGISTERS[name][1]
        if re.fullmatch(r"-?(?:0x[0-9a-f]+|\d+)", name):
            return "number", int(name, 0), bits
        match = re.fullmatch(r"(?:(BYTE|WORD|DWORD|QWORD) PTR )?(?:[a-z]s:)?\[(.+)\]", text, re.I)
        if match:
            simple = re.fullmatch(r"(rbp|rsp|ebp|esp)(?:([+-])(0x[0-9a-f]+|\d+))?", match[2].lower())
            place = (simple[1], int((simple[2] or "+") + (simple[3] or "0"), 0)) if simple and ":" not in text else None
            return "memory", place, SIZES[match[1].upper()] if match[1] else bits
        return "other", None, bits

    def read(self, text: str, bits: int | None = None):
        kind, detail, width = self._operand(text, bits)
        if kind == "number":
            return detail % (1 << (bits or 64))
        if kind == "register":
            value = self.registers.get(detail)
            return None if value is None else value % (1 << width)
        if kind == "memory" and detail and self.memory.get(detail, (None, 0))[1] == width:
            return self.memory[detail][0]
        return None

    def write(self, text: str, value: int | None, bits: int | None = None) -> None:
        kind, detail, width = self._operand(text, bits)
        if kind == "register":
            if width < 32:
                old = self.registers.get(detail)
                value = None if old is None or value is None else old >> width << width | value % (1 << width)
            self.registers[detail] = None if value is None else value % (1 << max(width, 32))
            if detail in ("rbp", "rsp"):
                self.memory = {place: item for place, item in self.memory.items() if place[0][1:] != detail[1:]}
        elif kind == "memory":
            if detail is None or not width:
                self.memory.clear()  # an unknown address may point anywhere
                return
            base, start = detail
            self.memory = {place: item for place, item in self.memory.items()
                           if place[0] == base and (place[1] + item[1] // 8 <= start or start + width // 8 <= place[1])}
            if value is not None:
                self.memory[detail] = (value % (1 << width), width)

    def width(self, *operands: str) -> int:
        for text in operands:
            kind, _, bits = self._operand(text)
            if kind in ("register", "memory") and bits:
                return bits
        return 32

    def _result_flags(self, value, bits, carry=None, overflow=None):
        self.flags = (None,) * 4 if value is None else (value == 0, bool(value >> bits - 1 & 1), overflow, carry)

    def _subtract(self, a, b, bits):
        if a is None or b is None:
            self.flags = (None,) * 4
            return None
        value = (a - b) % (1 << bits)
        self._result_flags(value, bits, a < b, not -(1 << bits - 1) <= _signed(a, bits) - _signed(b, bits) < 1 << bits - 1)
        return value

    def target(self, step: Step) -> int | None:
        text = step.operands[0] if step.operands else ""
        match = re.search(r"<(?:[\w.@]+)?\+(\d+)>", text) if self.relative else re.match(r"(?:0x)?([0-9a-f]+)", text)
        return int(match[1], 10 if self.relative else 16) if match else None

    def run(self, step: Step) -> tuple[int | None, str, bool]:
        """Apply one instruction; return the next offset, why, and whether that is certain."""
        operation, operands, following = step.operation, step.operands, self.after.get(step.at)
        first = operands[0] if operands else ""
        second = operands[1] if len(operands) > 1 else ""
        here = self.label(step.at)
        if operation == "jmp":
            to = self.target(step)
            return to, f"The jmp at {here} always goes to {self.label(to)}." if to is not None else f"The jump at {here} depends on a value the listing does not show.", to is not None
        if operation.startswith("j"):
            name = ALIASES.get(operation[1:], operation[1:])
            if name not in CONDITIONS:
                raise Unsupported(f"flagsift does not know the instruction {operation} at {here}")
            words, test = CONDITIONS[name]
            to, known = self.target(step), dict(zip("zsoc", self.flags))
            if any(known[flag] is None for flag in NEEDS[name]):
                return None, f"The {operation} at {here} depends on a value the listing does not show.", False
            taken = bool(test(*self.flags))
            goal = to if taken else following
            return goal, (f"The {operation} at {here} jumps only if the result is {words}. {self.compared} So it "
                          f"{'jumps to' if taken else 'does not jump and continues at'} {self.label(goal) if goal is not None else 'a line outside the listing'}."), goal is not None
        if operation in ("ret", "retq", "hlt"):
            return None, f"The function ends at {here}.", True
        bits = self.width(*operands)
        if operation in ("nop", "endbr64", "endbr32", "nopw", "nopl", "data16", "cs", "xchg") and (operation != "xchg" or first == second):
            pass
        elif operation in ("mov", "movabs"):
            self.write(first, self.read(second, bits), bits)
        elif operation in ("movzx", "movsx", "movsxd"):
            size, value = self.width(second), self.read(second)
            self.write(first, value if operation == "movzx" or value is None else _signed(value, size) % (1 << bits), bits)
        elif operation == "lea":
            self.write(first, self._address(second, bits), bits)
        elif operation in ("add", "sub", "xor", "and", "or", "cmp", "test"):
            a, b = self.read(first, bits), self.read(second, bits)
            if operation in ("sub", "cmp"):
                value = self._subtract(a, b, bits)
            elif operation == "xor" and first == second:
                value = 0
                self._result_flags(0, bits, False, False)
            elif a is None or b is None:
                value, self.flags = None, (None,) * 4
            elif operation == "add":
                value = (a + b) % (1 << bits)
                self._result_flags(value, bits, a + b >> bits > 0, not -(1 << bits - 1) <= _signed(a, bits) + _signed(b, bits) < 1 << bits - 1)
            else:
                value = a ^ b if operation == "xor" else a | b if operation == "or" else a & b
                self._result_flags(value, bits, False, False)
            if operation == "cmp":
                shown = "" if a is None or b is None else f"{_signed(a, bits)} was compared with {_signed(b, bits)}."
            else:
                shown = "" if value is None else f"The {operation} at {here} gave {_signed(value, bits)}."
            self.compared = shown
            if operation not in ("cmp", "test"):
                self.write(first, value, bits)
        elif operation in ("inc", "dec", "neg", "not"):
            a, carry = self.read(first, bits), self.flags[3]
            if a is None:
                value, self.flags = None, (None,) * 4 if operation != "not" else self.flags
            elif operation == "not":
                value = ~a % (1 << bits)
            elif operation == "neg":
                value = self._subtract(0, a, bits)
            else:
                value = (a + (1 if operation == "inc" else -1)) % (1 << bits)
                self._result_flags(value, bits, carry, a == ((1 << bits - 1) - 1 if operation == "inc" else 1 << bits - 1))
            if operation != "not":
                self.compared = "" if value is None else f"The {operation} at {here} gave {_signed(value, bits)}."
            self.write(first, value, bits)
        elif operation in ("shl", "sal", "shr", "sar"):
            a, count = self.read(first, bits), self.read(second, 8) if second else 1
            if a is None or count is None:
                value, self.flags = None, (None,) * 4
            else:
                count &= 63 if bits == 64 else 31
                value = (a << count if operation in ("shl", "sal") else a >> count if operation == "shr" else _signed(a, bits) >> count) % (1 << bits)
                if count:
                    self._result_flags(value, bits)
                    self.compared = f"The {operation} at {here} gave {_signed(value, bits)}."
            self.write(first, value, bits)
        elif operation == "imul" and len(operands) > 1:
            a, b = (self.read(text, bits) for text in (operands if len(operands) == 2 else operands[1:]))
            self.write(first, None if a is None or b is None else a * b % (1 << bits), bits)
            self.flags = (None,) * 4
        elif operation in ("cdq", "cqo"):
            value, size = self.read("eax" if operation == "cdq" else "rax"), 32 if operation == "cdq" else 64
            self.write("edx" if size == 32 else "rdx", None if value is None else ((1 << size) - 1) * (value >> size - 1))
        elif operation in ("cdqe", "cwde"):
            value = self.read("eax" if operation == "cdqe" else "ax")
            self.write("rax" if operation == "cdqe" else "eax", None if value is None else _signed(value, 32 if operation == "cdqe" else 16))
        elif operation == "idiv" and bits in (32, 64):
            low, high, by = ("eax", "edx", self.read(first, bits)) if bits == 32 else ("rax", "rdx", self.read(first, bits))
            a, b, self.flags = self.read(low), self.read(high), (None,) * 4
            quotient = rest = None
            if None not in (a, b, by) and by:
                whole, by = _signed(b << bits | a, 2 * bits), _signed(by, bits)
                quotient = abs(whole) // abs(by) * (1 if (whole < 0) == (by < 0) else -1)
                rest = whole - quotient * by
            self.write(low, quotient), self.write(high, rest)
        elif operation in ("push", "pop", "leave", "call"):
            if operation == "pop":
                self.write(first, None)
            if operation == "leave":
                self.write("rbp", None)
            if operation == "call":
                for name in ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"):
                    self.registers[name] = None
                self.memory.clear()
                self.flags = (None,) * 4
            else:
                self.memory = {place: item for place, item in self.memory.items() if place[0] not in ("rsp", "esp")}
        else:
            raise Unsupported(f"flagsift does not know the instruction {operation} at {here}")
        if following is None:
            return None, f"The listing ends after {here}.", False
        return following, f"{operation} at {here} is not a jump, so the next line is {self.label(following)}.", True

    def _address(self, text: str, bits: int) -> int | None:
        match = re.fullmatch(r"\[(.+)\]", re.sub(r"^\w+ PTR ", "", text))
        total = 0
        for sign, term in re.findall(r"([+-]?)([^+-]+)", match[1] if match else "?"):
            name, _, scale = term.strip().partition("*")
            value = self.read(name) if name.lower() in REGISTERS else int(name, 0) if re.fullmatch(r"0x[0-9a-f]+|\d+", name) else None
            if value is None:
                return None
            total += (-1 if sign == "-" else 1) * value * int(scale or 1)
        return total % (1 << bits)


def first_divergence(listing: str, path: list[int], values: dict[str, int]) -> dict:
    """Compare a player's path with the listing, starting at the path's first line."""
    steps, relative = parse(listing)
    machine = Machine(steps, relative, values)
    for at in path:
        if at not in machine.steps:
            raise Unsupported(f"{machine.label(at)} is not the start of an instruction in this listing")
    at, count = steps[0].at, 0
    while at != path[0]:  # establish values from the lines before the path
        at, _, certain = machine.run(machine.steps[at])
        count += 1
        if not certain or at not in machine.steps or count > MAX_STEPS:
            machine = Machine(steps, relative, values)  # the start of the path cannot be reached for sure
            break
    history, undecided = [], []
    for index, at in enumerate(path):
        step = machine.steps[at]
        following, reason, certain = machine.run(step)
        history.append(f"{machine.label(at):>7}  {step.text}")
        if index + 1 == len(path):
            break
        claimed = path[index + 1]
        if certain and claimed != following:
            return {"status": "wrong", "at": machine.label(at), "claimed": machine.label(claimed), "actual": machine.label(following) if following is not None else "the end",
                    "text": step.text, "reason": reason, "history": history, "undecided": undecided, "skipped": following is not None and following > claimed > at}
        if not certain:
            if claimed not in (machine.target(step), machine.after.get(at)):
                return {"status": "wrong", "at": machine.label(at), "claimed": machine.label(claimed), "actual": "one of its two targets", "text": step.text,
                        "reason": f"{step.text.split()[0]} at {machine.label(at)} cannot lead to {machine.label(claimed)}.", "history": history, "undecided": undecided, "skipped": False}
            undecided.append(reason)
    return {"status": "undecided" if undecided else "right", "history": history, "undecided": undecided, "steps": len(path)}
