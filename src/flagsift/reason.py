"""Find where a player's reasoning leaves the evidence, and give the smallest useful hint.

Four checks, each decided by calculation: a rule against the challenge's rule, an answer against the
expected one, a path through assembly, and how much of a Git repository was looked at. When the
evidence does not decide, the result says so. No answer to the challenge is printed.
"""

from __future__ import annotations

import ast
import base64
import binascii
import copy
import itertools
import operator
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .trace import first_divergence

MAX_TRIES = 60_000
MAX_LINES = 200_000


@dataclass
class Hint:
    status: str                 # contradicted, incomplete, inconclusive or consistent
    nudge: str
    explain: list = field(default_factory=list)
    prove: list = field(default_factory=list)
    coverage: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)   # what was not checked; shown at every level


# --- rules -----------------------------------------------------------------------------------

OPERATORS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod,
             ast.BitAnd: operator.and_, ast.BitOr: operator.or_, ast.BitXor: operator.xor}
COMPARISONS = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge,
               ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b}
FUNCTIONS = {"count": lambda line, text: line.count(text), "startswith": lambda line, text: line.startswith(text), "endswith": lambda line, text: line.endswith(text),
             "len": lambda line, value: len(value), "abs": lambda line, value: abs(value), "int": lambda line, value: int(value), "digitsum": lambda line, value: sum(map(int, str(abs(value))))}
VARIABLES = {"line": lambda line: line, "zeros": lambda line: line.count("0"), "ones": lambda line: line.count("1"), "length": len, "n": lambda line: int(line)}


def parse_rule(text: str) -> ast.expr:
    """Accept a small expression language: comparisons, and/or/not, whole-number arithmetic."""
    if len(text) > 500:
        raise ValueError("the rule is too long")
    try:
        tree = ast.parse(text.strip(), mode="eval").body
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        raise ValueError(f"cannot read the rule: {text}") from None
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id not in VARIABLES and node.id not in FUNCTIONS:
            raise ValueError(f"unknown name {node.id} in the rule. Use {', '.join(VARIABLES)} or {', '.join(name + '()' for name in FUNCTIONS)}")
        if isinstance(node, ast.Call) and (not isinstance(node.func, ast.Name) or node.func.id not in FUNCTIONS or len(node.args) != 1 or node.keywords):
            raise ValueError("the rule uses a function that flagsift does not know")
        if isinstance(node, ast.Constant) and (not isinstance(node.value, (int, str)) or isinstance(node.value, int) and abs(node.value) > 10 ** 30):
            raise ValueError("the rule may only hold whole numbers and text")
        if not isinstance(node, (ast.BoolOp, ast.And, ast.Or, ast.UnaryOp, ast.Not, ast.USub, ast.BinOp, ast.Compare, ast.Call, ast.Name, ast.Load, ast.Constant, *OPERATORS, *COMPARISONS)):
            raise ValueError("the rule uses something flagsift does not support. Keep to and, or, not, comparisons and + - * // %")
    return tree


def evaluate(node: ast.expr, line: str):
    if isinstance(node, ast.BoolOp):
        test = all if isinstance(node.op, ast.And) else any
        return test(evaluate(value, line) for value in node.values)
    if isinstance(node, ast.UnaryOp):
        value = evaluate(node.operand, line)
        return not value if isinstance(node.op, ast.Not) else -value
    if isinstance(node, ast.BinOp):
        left, right = evaluate(node.left, line), evaluate(node.right, line)
        if not isinstance(left, int) or not isinstance(right, int) or abs(left) > 10 ** 60 or abs(right) > 10 ** 60:
            raise ValueError("the rule calculates with something that is not a reasonable number")
        return OPERATORS[type(node.op)](left, right)
    if isinstance(node, ast.Compare):
        left = evaluate(node.left, line)
        for kind, other in zip(node.ops, node.comparators):
            right = evaluate(other, line)
            if not COMPARISONS[type(kind)](left, right):
                return False
            left = right
        return True
    if isinstance(node, ast.Call):
        return FUNCTIONS[node.func.id](line, evaluate(node.args[0], line))
    if isinstance(node, ast.Name):
        return VARIABLES[node.id](line)
    return node.value


def _parts(node: ast.expr, line: str) -> list[str]:
    """Show each comparison with its numbers filled in."""
    if isinstance(node, ast.BoolOp):
        return [text for value in node.values for text in _parts(value, line)]
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return [f"not ({text})" for text in _parts(node.operand, line)]
    if isinstance(node, ast.Compare) and len(node.ops) == 1:
        try:
            left, answer = evaluate(node.left, line), "yes" if evaluate(node, line) else "no"
        except (ValueError, ZeroDivisionError, TypeError):
            return []
        names = sorted({item.id for item in ast.walk(node.left) if isinstance(item, ast.Name) and item.id in VARIABLES and item.id != "line"})
        given = ", ".join(f"{name} = {VARIABLES[name](line)}" for name in names)
        value = "" if isinstance(node.left, ast.Name) else f"the left side is {left!r}, "
        return [f"{ast.unparse(node)}: {given + ', ' if given else ''}{value}so {answer}"]
    return []


def _candidates(rules: list[ast.expr], lines: list[str]):
    """Small inputs first; shaped like the data when there is some."""
    nodes = [node for rule in rules for node in ast.walk(rule)]
    if any(isinstance(node, ast.Name) and node.id == "n" for node in nodes):
        yield from (str(number) for number in range(MAX_TRIES // 2))
        return
    letters = {char for node in nodes if isinstance(node, ast.Constant) and isinstance(node.value, str) for char in node.value}
    names = {node.id for node in nodes if isinstance(node, ast.Name)}
    letters |= {"0"} if "zeros" in names else set()
    letters |= {"1"} if "ones" in names else set()
    letters |= {char for line in lines[:200] for char in line} if lines else set() if len(letters) > 1 else {"a"}
    sizes = sorted({len(line) for line in lines}) if lines else range(1, 17)
    for size in sizes:
        yield from ("".join(item) for item in itertools.product(sorted(letters)[:6], repeat=size))


def check_rule(rule: str, mine: str, data: str | None) -> Hint:
    trees = [parse_rule(rule), parse_rule(mine)]
    everything = data.splitlines() if data is not None else []
    lines = everything[:MAX_LINES]

    def verdicts(line):
        try:
            return tuple(bool(evaluate(tree, line)) for tree in trees)
        except ZeroDivisionError:
            return None
        except (TypeError, ValueError):
            return None

    results = [(number, line, verdicts(line)) for number, line in enumerate(lines, 1)]
    usable = [row for row in results if row[2]]
    if lines and not usable:
        raise ValueError("the rules do not fit any line of this data")
    different = [row for row in usable if row[2][0] != row[2][1]]
    tried, skipped, over = 0, [row[0] for row in results if not row[2]], len(everything) - len(lines)
    notes = []
    if skipped:
        listed = ", ".join(map(str, skipped[:10])) + (" and more" if len(skipped) > 10 else "")
        notes.append(f"{len(skipped)} of {len(everything)} lines could not be checked, because the rules do not work on them: line {listed}. "
                     "If the challenge counts such lines, that alone could explain your result.")
    if over:
        notes.append(f"{over} more lines are over the limit of {MAX_LINES} and were not checked.")

    def result(hint: Hint) -> Hint:
        hint.notes = notes
        hint.coverage = {"lines_total": len(everything), "lines_checked": len(usable), "lines_not_checkable": len(skipped), "first_not_checkable": skipped[:10],
                         "lines_over_limit": over, "generated_examples": tried}
        return hint
    if different:
        number, example, (theirs, _) = min(different, key=lambda row: (len(row[1]), row[0]))
        missed, extra = sum(row[2][0] for row in different), sum(row[2][1] for row in different)
        counts = []
        totals = [f"The challenge's rule counts {sum(row[2][0] for row in usable)} lines and yours counts {sum(row[2][1] for row in usable)}."]
        where = f"Your rule disagrees with the challenge's rule on {len(different)} of {len(usable)} lines: it " + " and it ".join(
            text for text in (f"leaves out {missed} that count" if missed else "", f"counts {extra} that do not" if extra else "") if text) + "."
        place = f"Line {number}: {example}"
    else:
        found, totals = None, []
        for line in itertools.islice(_candidates(trees, lines), MAX_TRIES):
            answer = verdicts(line)
            tried += answer is not None
            if answer and answer[0] != answer[1]:
                found = line, answer[0]
                break
        if not found:
            if not tried:
                raise ValueError("the rules do not fit any input flagsift tried")
            scope = f"on {'all' if len(usable) == len(everything) else 'the'} {len(usable)} lines that could be checked, and " if lines else ""
            advice = "Look at the lines that could not be checked first." if notes else "The mistake is probably somewhere else: check how you read the file or count."
            return result(Hint("inconclusive", f"Both rules agree {scope}on {tried} small inputs that flagsift made up. That is not a proof. {advice}"))
        example, theirs = found
        counts = [f"Both rules agree on the {len(usable)} lines that could be checked, so this difference is not why your count is off."] if lines else []
        where = ("Your rule is not the same as the challenge's rule, although this data does not show it. " if lines else "Your rule is not the same as the challenge's rule. ") + (
            "It leaves out something that counts." if theirs else "It counts something that should not.")
        place = f"Smallest example flagsift made up: {example!r}"
    return result(Hint("contradicted" if different or not lines else "consistent", where,
                [place, f"The challenge's rule says {'yes' if theirs else 'no'}, yours says {'no' if theirs else 'yes'}.", *counts],
                ["The challenge's rule:", *("  " + text for text in _parts(trees[0], example)), "Your rule:", *("  " + text for text in _parts(trees[1], example)), *totals,
                 "This only holds if you wrote down the challenge's rule correctly."]))


def _holds(tree: ast.expr, line: str) -> bool | None:
    try:
        return bool(evaluate(tree, line))
    except (ValueError, TypeError, ZeroDivisionError):
        return None


def _rule_slips(tree: ast.expr):
    """Yield the rule with one common slip in it."""
    flips = {ast.Lt: ast.LtE, ast.LtE: ast.Lt, ast.Gt: ast.GtE, ast.GtE: ast.Gt, ast.Eq: ast.NotEq, ast.NotEq: ast.Eq}
    for index, node in enumerate(ast.walk(tree)):
        if not isinstance(node, (ast.BoolOp, ast.Compare)):
            continue
        changed = copy.deepcopy(tree)
        target = next(itertools.islice(ast.walk(changed), index, None))
        if isinstance(target, ast.BoolOp):
            was, target.op = ("or", ast.And()) if isinstance(target.op, ast.Or) else ("and", ast.Or())
            yield f"your program uses {'and' if was == 'or' else 'or'} where the rule says {was}", changed
        elif len(target.ops) == 1 and type(target.ops[0]) in flips:
            before = ast.unparse(target)
            target.ops = [flips[type(target.ops[0])]()]
            yield f"your program checks {ast.unparse(target)} instead of {before}", changed


def _program_slips(tree: ast.expr, lines: list[str]):
    """Yield (what went wrong, resulting count) for common mistakes in reading and counting."""
    known = {line: _holds(tree, line) for line in lines}  # each different line is worked out once
    fits = [bool(known[line]) for line in lines]
    total = sum(fits)

    def count(rows, rule=tree):
        return sum(bool(_holds(rule, line)) * times for line, times in Counter(rows).items())

    yield "the first line is skipped, for example as a header", total - fits[0]
    yield "the last line is skipped", total - fits[-1]
    if "" in known:
        yield "reading stops at the first empty line", sum(fits[:lines.index("")])
        yield "every empty line is counted", total + lines.count("") * (not known[""])
    yield "repeated lines are only counted once", sum(map(bool, known.values()))
    yield "repeated lines right after each other are only counted once", sum(bool(known[line]) for line, _ in itertools.groupby(lines))
    yield "the line break is still at the end of each line", count(line + "\n" for line in lines)
    if any(line != line.strip() for line in known):
        yield "spaces around the lines are removed first", count(line.strip() for line in lines)
    yield "it counts the lines that do not fit", sum(known[line] is False for line in lines)
    yield "it counts every line", len(lines)
    unclear = sum(known[line] is None for line in lines)
    if unclear:
        yield "lines that the rule does not work on are counted too", total + unclear
    for text, changed in _rule_slips(tree):
        yield text, count(lines, changed)


def check_count(rule: str, mine: str | None, data: str, got: int) -> Hint:
    """Say how much of a wrong count the player's rule explains, and what would explain the rest."""
    challenge, own = parse_rule(rule), parse_rule(mine if mine is not None else rule)
    everything = data.splitlines()
    lines = everything[:MAX_LINES]
    skipped = [number for number, line in enumerate(lines, 1) if _holds(challenge, line) is None or _holds(own, line) is None]
    if not lines or len(skipped) == len(lines):
        raise ValueError("the rules do not fit any line of this data")
    right, planned = (sum(bool(_holds(tree, line)) for line in lines) for tree in (challenge, own))
    notes = [f"{len(skipped)} of {len(everything)} lines could not be checked, because the rules do not work on them: line {', '.join(map(str, skipped[:10]))}."] if skipped else []
    if len(everything) > len(lines):
        notes.append(f"{len(everything) - len(lines)} more lines are over the limit of {MAX_LINES} and were not checked.")
    proof = [f"The challenge's rule gives {right}" + (f", your rule gives {planned}" if mine is not None else "") + f", your program gave {got}.", "This only holds if you wrote down the challenge's rule correctly."]

    def result(status, nudge, explain=()):
        return Hint(status, nudge, list(explain), proof, {"lines_total": len(everything), "lines_checked": len(lines) - len(skipped), "lines_not_checkable": len(skipped), "first_not_checkable": skipped[:10],
                    "lines_over_limit": len(everything) - len(lines), "generated_examples": 0}, notes)

    example = [] if planned == right and mine is None else check_rule(rule, mine or rule, data).explain[:2]
    if got == right:
        if planned != right:
            return result("inconclusive", "Your count is what the challenge's rule gives, but not what your own rule gives. So your program does something else than you think.", example)
        return result("consistent", "Your count is what this rule gives. If it is not accepted, the rule is not what the challenge means, or the answer needs another form.")
    if mine is not None and got == planned:
        return result("contradicted", "Your rule explains the whole difference. Fix the rule and your count will be right.", [f"Your count is off by {abs(right - got)}, all of it because of your rule.", *example])

    slips: dict[str, None] = {}
    outcomes = set()
    for text, count in _program_slips(own, lines):
        if count != planned:
            outcomes.add(count)
            if count == got:
                slips[text] = None
    luck = len(outcomes) / (len(lines) + 1)
    found = list(slips)
    if found:
        rest = ["This would give exactly your count: " + text + "." for text in found[:4]]
        if len(found) > 1:
            rest.append("More than one mistake fits. Test each of them on a few lines by hand.")
        if luck > 0.1:
            rest.append(f"With only {len(lines)} lines, a match like this can be luck.")
    else:
        rest = ["None of the common mistakes flagsift knows gives exactly your count."] + (["You are off by one, so also check where your counter starts."] if abs(got - planned) == 1 else [])
    if mine is None:
        return result("contradicted", "Your count is not what this rule gives. " + ("A common slip in the program fits, but with so little data that could also be luck." if found and luck > 0.1 else
                                                                                           "A common slip in the program would explain it exactly." if found else "The mistake is in how your program reads, checks or counts the lines."),
                      [f"Your count is {abs(got - right)} too {'high' if got > right else 'low'}.", *rest])
    if planned == right:
        return result("contradicted", "Your rule is not the reason: on this data it gives the right count. Your program does not do what your rule says.", [f"Your count is {abs(got - right)} too {'high' if got > right else 'low'}.", *rest])
    return result("contradicted", "Your rule explains only part of the difference. Your program also does not do what your own rule says, so fixing the rule alone will not be enough.",
                  [f"Your count is off by {abs(right - got)}. The rule accounts for {abs(right - planned)} {'too few' if planned < right else 'too many'}, the program for {abs(planned - got)} {'too few' if got < planned else 'too many'}.", *example, *rest])


# --- answers ---------------------------------------------------------------------------------

def _number(text: str) -> int | None:
    value = text.strip().replace("_", "")
    if re.fullmatch(r"[+-]?\d{1,400}", value):
        return int(value)
    return int(value, 16) if re.fullmatch(r"0[xX][0-9a-fA-F]{1,400}", value) else None


def _forms(data: bytes) -> dict[str, bytes]:
    """Other ways the same bytes are commonly written."""
    text, forms = data.strip(), {}
    try:
        plain = text.decode("ascii")
    except UnicodeDecodeError:
        plain = ""
    compact = re.sub(r"0x|\\x|[\s:,]", "", plain)
    if len(compact) >= 2 and len(compact) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact):
        forms["hex"] = bytes.fromhex(compact)
    if len(plain) >= 4 and re.fullmatch(r"[A-Za-z0-9+/\s]+={0,2}", plain):
        try:
            forms["base64"] = base64.b64decode("".join(plain.split()), validate=True)
        except (binascii.Error, ValueError):
            pass
    bits = "".join(plain.split())
    if len(bits) >= 8 and len(bits) % 8 == 0 and re.fullmatch(r"[01]+", bits):
        forms["binary digits"] = int(bits, 2).to_bytes(len(bits) // 8, "big")
    if re.fullmatch(r"\[?\s*\d{1,3}(?:[\s,]+\d{1,3})+\s*\]?", plain) and max(map(int, re.findall(r"\d+", plain))) < 256:
        forms["a list of decimal byte values"] = bytes(map(int, re.findall(r"\d+", plain)))
    return forms


def _is_text(data: bytes) -> bool:
    try:
        return all(char.isprintable() or char in "\t\r\n" for char in data.decode("utf-8"))
    except UnicodeDecodeError:
        return False


def _compare_numbers(mine: int, right: int, my_text: str) -> Hint | None:
    gap = mine - right
    for bits in (8, 16, 32, 64):
        size = 1 << bits
        if gap and gap % size == 0 and (-size // 2 <= min(mine, right) < 0 or max(mine, right) >= size) and abs(gap) == size:
            return Hint("contradicted", "Your calculation looks right, but not the number type you read it as.",
                        [f"The two values are the same {bits}-bit pattern: one is read with a sign or without wrapping around, the other is not."], [f"The difference is exactly 2^{bits}."])
    for size in (2, 4, 8):
        if mine != right and 0 <= mine < 1 << 8 * size and 0 <= right < 1 << 8 * size and max(mine, right) > 255 and mine.to_bytes(size, "big") == right.to_bytes(size, "little"):
            return Hint("contradicted", "You have the right bytes in the wrong order.", ["One value is little endian, the other is big endian."], [f"Reversing the {size} bytes of one value gives the other."])
    digits = my_text.strip().lower()
    if re.fullmatch(r"\d+", digits) and int(digits, 16) == right:
        return Hint("contradicted", "You read a hexadecimal number as decimal.", ["The digits you gave are the expected value written in hex."], [f"0x{digits} in decimal is the expected value."])
    if re.fullmatch(r"\d+", digits) and format(right, "d") and re.fullmatch(r"\d+", str(right)) and int(str(right), 16) == mine:
        return Hint("contradicted", "You converted a number from hex that was already decimal.", ["The expected digits, read as hex, give your value."], [])
    if abs(gap) == 1:
        return Hint("contradicted", "You are off by one. Check the first and last item, and whether you start counting at 0 or 1.", [f"Your value is one {'more' if gap > 0 else 'less'} than expected."],
                    ["Typical causes: a loop that runs once too often or stops one early, a header or empty last line, < where <= is needed."])
    if right and mine and abs(gap) <= 5:
        return Hint("contradicted", "You are close. That points at a few edge cases, not at the main idea.", [f"Your value is {abs(gap)} {'more' if gap > 0 else 'less'} than expected."],
                    ["Look at the rare inputs: empty lines, zero, duplicates, the first and the last item.", "If you have both rules, flagsift why --rule finds the exact case."])
    return None


def check_answer(mine: bytes, right: bytes) -> Hint:
    if mine == right:
        return Hint("consistent", "Both are exactly the same, so the answer itself is not the problem. Check the flag format and where you submit it.")
    if mine.split() == right.split():
        returns, breaks = [text.count(b"\r") for text in (mine, right)], [text.count(b"\n") for text in (mine, right)]
        return Hint("contradicted", "The content is right. Only spaces or line endings differ.", ["Often it is a line break at the end, or Windows line endings."],
                    [f"Yours has {returns[0]} carriage returns and {breaks[0]} line breaks, the expected one has {returns[1]} and {breaks[1]}."])
    first, second = mine.strip(), right.strip()
    if first.lower() == second.lower():
        return Hint("contradicted", "Only upper and lower case differ.")
    numbers = _number(first.decode("latin-1")), _number(second.decode("latin-1"))
    if None not in numbers:
        if numbers[0] == numbers[1]:
            return Hint("contradicted", "Same number, written differently. Check which form the challenge wants.")
        hint = _compare_numbers(*numbers, first.decode("latin-1"))
        if hint:
            return hint
    for name, value in _forms(first).items():
        if value.strip() == second:
            return Hint("contradicted", "You are one step short: your result is still encoded.", [f"Your result is the expected one written as {name}."], [f"Decode it from {name} and compare again."])
    for name, value in _forms(second).items():
        if value.strip() == first:
            return Hint("contradicted", "You went one step too far: the challenge wants it encoded.", [f"The expected result is yours written as {name}."], [f"Encode it as {name} and compare again."])
    if len(first) >= 3 and first[::-1] == second:
        return Hint("contradicted", "You have everything, but backwards.", ["One is the other in reverse order."], [])
    ours, theirs = first.splitlines(), second.splitlines()
    if _is_text(first) and _is_text(second) and max(len(ours), len(theirs)) > 1:
        if sorted(ours) == sorted(theirs):
            return Hint("contradicted", "All lines are right, but the order is not.", ["Check how the challenge wants them sorted: as numbers or as text, up or down."], [])
        missing, extra = [line for line in theirs if line not in set(ours)], [line for line in ours if line not in set(theirs)]
        if not extra or not missing:
            return Hint("contradicted", f"What you have is right, but you {'miss some lines' if missing else 'have some lines too many' if extra else 'have a different number of repeats'}.",
                        [f"You have {len(ours)} lines, {len(theirs)} are expected."], [f"The first one concerned is line {(theirs if missing else ours).index((missing or extra)[0]) + 1}."] if missing or extra else [])
        place = next(index for index, pair in enumerate(itertools.zip_longest(ours, theirs), 1) if pair[0] != pair[1])
        return Hint("contradicted", f"Everything before line {place} is right. Your mistake starts there." if place > 1 else "The very first line already differs. Look at the start of your method.",
                    [f"{sum(a != b for a, b in itertools.zip_longest(ours, theirs))} of {max(len(ours), len(theirs))} lines differ."], ["Work through that single line by hand."])
    if len(first) == len(second) >= 4:
        if len({a ^ b for a, b in zip(first, second)}) == 1:
            return Hint("contradicted", "One and the same change separates every byte of your result from the right one.", ["Every byte differs by the same XOR value, so your key or one step with a constant is off."], [f"The XOR value is 0x{first[0] ^ second[0]:02x}."])
        if len({(a - b) % 256 for a, b in zip(first, second)}) == 1:
            return Hint("contradicted", "One and the same shift separates every byte of your result from the right one.", ["Every byte is off by the same amount, so a shift or start value is off."], [f"Yours is {(first[0] - second[0]) % 256} higher, counted modulo 256."])
    place = next((index for index, pair in enumerate(zip(first, second)) if pair[0] != pair[1]), min(len(first), len(second)))
    if place == min(len(first), len(second)):
        return Hint("contradicted", f"Your result is right as far as it goes, but it is too {'short' if len(first) < len(second) else 'long'}.", [f"Yours has {len(first)} bytes, {len(second)} are expected."], [])
    if place >= 4:
        return Hint("contradicted", f"The first {place} bytes are right. Something changes after that.", [f"{sum(a != b for a, b in zip(first, second))} of the {min(len(first), len(second))} compared bytes differ."],
                    ["If your key or block has a length that fits this position, start there."])
    return Hint("inconclusive", "The two results have nothing in common that flagsift can recognise. That usually means a wrong step early on, not a detail at the end.",
                ["Tested: spacing, case, number types, byte order, hex, base64, reversal, line order, and a constant XOR or shift."])


# --- assembly --------------------------------------------------------------------------------

def check_trace(listing: str, path: list[int], values: dict[str, int]) -> Hint:
    result = first_divergence(listing, path, values)
    notes = [f"Not decided by the listing: {text}" for text in result["undecided"][:3]]
    if result["status"] == "wrong":
        return Hint("contradicted", f"Your path is right up to {result['at']}. Look again at what happens after that instruction.",
                    [f"After {result['at']} ({result['text']}) you go to {result['claimed']}. It really goes to {result['actual']}.",
                     *(["So your calculation includes an instruction that never runs."] if result["skipped"] else []), *notes],
                    [result["reason"], "Your path up to there:", *result["history"][-12:]])
    if result["status"] == "undecided":
        return Hint("inconclusive", "Your path is possible, but it depends on a value the listing does not show.", notes, ["If you know the value, add it: --set edi=5"])
    return Hint("consistent", f"All {result['steps']} steps are in the right order. If the result is still wrong, the arithmetic is the place to look.", ["This checks the order of the instructions, not the values you calculated."])


# --- Git repositories ------------------------------------------------------------------------

def _read_text(path: Path, limit: int = 4 * 1024 * 1024) -> str:
    if path.is_symlink() or not path.is_file():
        return ""
    with open(path, "rb") as stream:
        return stream.read(limit).decode("utf-8", "replace")


def find_repository(folder: Path) -> Path | None:
    """Return the .git folder at or below a challenge folder. Git itself is never run on it."""
    for depth in ("", "*/", "*/*/"):
        for found in sorted(folder.glob(depth + ".git")):
            if (found / "HEAD").is_file() and not found.is_symlink():
                return found
    return folder if (folder / "HEAD").is_file() and (folder / "objects").is_dir() else None


def check_repository(git: Path) -> Hint:
    refs: dict[str, str] = {}
    for line in _read_text(git / "packed-refs").splitlines():
        match = re.fullmatch(r"([0-9a-f]{40,64}) (refs/\S+)", line)
        if match:
            refs[match[2]] = match[1]
    root = git / "refs"
    for path in itertools.islice(sorted(root.rglob("*")), 5000):
        value = _read_text(path, 200).strip()
        if re.fullmatch(r"[0-9a-f]{40,64}", value):
            refs[path.relative_to(git).as_posix()] = value
    head = _read_text(git / "HEAD", 500).strip()
    current = head.removeprefix("ref: ") if head.startswith("ref: ") else ""
    here = refs.get(current, "" if current else head)
    kinds = (("branch", "refs/heads/"), ("remote branch", "refs/remotes/"), ("tag", "refs/tags/"), ("stash", "refs/stash"))
    seen, other = {here}, []
    for kind, prefix in kinds:
        for name, commit in sorted(refs.items()):
            if name.startswith(prefix) and name != current and not name.endswith("/HEAD") and commit not in seen:
                seen.add(commit)
                other.append((kind, name.removeprefix(prefix) or "stash", commit))
    named = set(refs.values()) | {here}
    past = {commit for line in _read_text(git / "logs/HEAD").splitlines() for commit in line.split()[:2] if re.fullmatch(r"[0-9a-f]{40,64}", commit) and set(commit) != {"0"}}
    loose = sorted(past - named)
    now = current.removeprefix("refs/heads/") or "a single commit"
    if not here:
        return Hint("inconclusive", f"The checked-out version ({now}) has no commits. Look for other branches with git branch -a.")
    if not other:
        return Hint("inconclusive", f"There is only one version here ({now}), but it has a history. Check what earlier commits removed.",
                    [f"{len(loose)} earlier commits are named in the log of this copy."] if loose else [], ["git log --all --stat", "git log -p"])
    total = len(other) + 1
    return Hint("incomplete", f"You are looking at 1 of {total} versions in this repository. It may only look broken or unfinished because of that.",
                [f"Checked out: {now}", *(f"Not checked out: {kind} {name}" for kind, name, _ in other[:12]), *([f"and {len(other) - 12} more"] if len(other) > 12 else [])],
                ["See them all: git log --all --oneline --graph", f"Compare one: git diff {here[:10]} {other[0][2][:10]}",
                 *([f"{len(loose)} more commits are only named in the log: git reflog"] if loose else []), "flagsift cannot know which of them you already looked at."])
