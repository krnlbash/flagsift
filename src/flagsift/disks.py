"""List and read files in disk images: MBR and GPT partitions with FAT, ext2/3/4 or NTFS.

Read-only and in memory. Deleted files are included when their records still say where the
content was; that content may have been overwritten since, and FAT files are assumed to be in one
piece. Encrypted, compressed and other file systems are not read.
"""

from __future__ import annotations

import bz2
import lzma
import struct
import zlib
from dataclasses import dataclass, field

BLOCK = 1 << 16
MAX_IMAGE = 8 << 30
MAX_KEPT = 256 << 20
MAX_FILES = 3000
MAX_RUNS = 200_000


class Source:
    """Random access to bytes; reads past the end are cut."""
    size = 0

    def read(self, at: int, count: int) -> bytes:
        raise NotImplementedError


class FileSource(Source):
    def __init__(self, stream, size: int):
        self.stream, self.size = stream, size

    def read(self, at, count):
        if at < 0 or at >= self.size:
            return b""
        self.stream.seek(at)
        return self.stream.read(min(count, self.size - at))


class BytesSource(Source):
    def __init__(self, data: bytes):
        self.data, self.size = data, len(data)

    def read(self, at, count):
        return self.data[at:at + count] if at >= 0 else b""


class SparseSource(Source):
    """A decompressed image that keeps only blocks with content, and equal blocks once."""

    def __init__(self, packed: bytes, kind: str):
        self.blocks, self.complete, kept, pool, empty = {}, False, 0, {}, bytes(BLOCK)
        stream = zlib.decompressobj(31) if kind == "gzip" else bz2.BZ2Decompressor() if kind == "bzip2" else lzma.LZMADecompressor(memlimit=256 << 20)
        waiting, number, feed = b"", 0, packed
        try:
            while self.size < MAX_IMAGE and kept < MAX_KEPT:
                part = stream.decompress(feed, 1 << 20)
                feed = stream.unconsumed_tail if kind == "gzip" else b""
                waiting += part
                done = stream.eof or not part
                while len(waiting) >= BLOCK or done and waiting:
                    block, waiting = waiting[:BLOCK], waiting[BLOCK:]
                    self.size += len(block)
                    if block != empty[:len(block)]:
                        if block not in pool:
                            pool[block] = block
                            kept += len(block)
                        self.blocks[number] = pool[block]
                    number += 1
                if done:
                    self.complete = stream.eof
                    break
        except (zlib.error, OSError, EOFError, lzma.LZMAError, ValueError):
            pass

    def read(self, at, count):
        count = min(count, self.size - at)
        output = bytearray()
        while at >= 0 and len(output) < count:
            number, inside = divmod(at + len(output), BLOCK)
            take = min(BLOCK - inside, count - len(output))
            block = self.blocks.get(number)
            output += block[inside:inside + take] if block else bytes(take)
        return bytes(output)


class RunSource(Source):
    """A file made of pieces: (length, position in the parent or None for a hole)."""

    def __init__(self, parent: Source, runs: list, size: int):
        self.parent, self.runs, self.size = parent, runs, size

    def read(self, at, count):
        count, output, start = min(count, self.size - at), bytearray(), 0
        if at < 0 or count <= 0:
            return b""
        for length, place in self.runs:
            if start + length > at and start < at + count:
                first, last = max(at, start), min(at + count, start + length)
                piece = bytes(last - first) if place is None else self.parent.read(place + first - start, last - first)
                output += piece.ljust(last - first, b"\0")
            start += length
            if start >= at + count:
                break
        return bytes(output.ljust(count, b"\0"))


@dataclass
class DiskFile:
    path: str
    source: Source
    deleted: bool = False
    note: str = ""


@dataclass
class Disk:
    what: str
    volumes: list = field(default_factory=list)
    notes: list = field(default_factory=list)


def _clip(source: Source, start: int, size: int) -> Source:
    return RunSource(source, [(size, start)], size)


def _partitions(source: Source) -> list[tuple[int, int]]:
    """Return (start, size) of each partition in bytes, or the whole image when there is no table."""
    first = source.read(0, 1024)
    if first[510:512] != b"\x55\xaa":
        return []
    rows, extended = [], []
    for index in range(4):
        _, kind, start, count = struct.unpack_from("<B3xB3xII", first, 446 + 16 * index)
        if kind == 0xEE:
            header = source.read(512, 92)
            if header[:8] != b"EFI PART":
                return []
            place, amount, size = struct.unpack_from("<QII", header, 72)
            for number in range(min(amount, 128)):
                entry = source.read(place * 512 + number * size, 48)
                if len(entry) == 48 and entry[:16].strip(b"\0"):
                    start, end = struct.unpack_from("<QQ", entry, 32)
                    rows.append((start * 512, (end - start + 1) * 512))
            return [row for row in rows if 0 < row[0] < source.size and row[1] > 0]
        if kind in (5, 0xF, 0x85) and start:
            extended.append(start)
        elif kind and start and count:
            rows.append((start * 512, count * 512))
    for base in extended:
        at, seen = base, set()
        while at not in seen and len(seen) < 64:
            seen.add(at)
            table = source.read(at * 512, 512)
            if table[510:512] != b"\x55\xaa":
                break
            _, kind, start, count = struct.unpack_from("<B3xB3xII", table, 446)
            if kind and count:
                rows.append(((at + start) * 512, count * 512))
            _, kind, start, _ = struct.unpack_from("<B3xB3xII", table, 462)
            if not kind or not start:
                break
            at = base + start
    return [row for row in rows if row[0] < source.size]


# --- FAT -------------------------------------------------------------------------------------

def _is_fat(boot: bytes) -> bool:
    if len(boot) < 512 or boot[510:512] != b"\x55\xaa":
        return False
    size, per, reserved, copies = struct.unpack_from("<HBHB", boot, 11)
    return size in (512, 1024, 2048, 4096) and per and not per & per - 1 and reserved > 0 and copies in (1, 2) and boot[21] >= 0xF0


def _fat_files(source: Source, notes: list):
    boot = source.read(0, 512)
    size, per, reserved, copies, entries, small, _, fat16 = struct.unpack_from("<HBHBHHBH", boot, 11)
    total = small or struct.unpack_from("<I", boot, 32)[0]
    fat = fat16 or struct.unpack_from("<I", boot, 36)[0]
    root_at = (reserved + copies * fat) * size
    data_at, cluster = root_at + -(-entries * 32 // size) * size, size * per
    clusters = max(0, (total * size - data_at) // cluster)
    kind = 12 if clusters < 4085 else 16 if clusters < 65525 else 32
    table = source.read(reserved * size, min(fat * size, 64 << 20))

    def following(number):
        if kind == 12:
            value = int.from_bytes(table[number * 3 // 2:number * 3 // 2 + 2], "little")
            value = value >> 4 if number & 1 else value & 0xFFF
            return value if value < 0xFF7 else 0
        width = 2 if kind == 16 else 4
        value = int.from_bytes(table[number * width:number * width + width], "little") & (0xFFFF if kind == 16 else 0xFFFFFFF)
        return value if value < (0xFFF7 if kind == 16 else 0xFFFFFF7) else 0

    def content(first, length, deleted):
        if deleted:
            return RunSource(source, [(length, data_at + (first - 2) * cluster)], length)
        runs, number, seen = [], first, set()
        while 2 <= number < clusters + 2 and number not in seen and len(seen) < MAX_RUNS and len(seen) * cluster < length:
            seen.add(number)
            place = data_at + (number - 2) * cluster
            if runs and runs[-1][1] + runs[-1][0] == place:
                runs[-1] = (runs[-1][0] + cluster, runs[-1][1])
            else:
                runs.append((cluster, place))
            number = following(number)
        return RunSource(source, runs, length)

    def walk(raw, path, gone, depth, visited):
        parts = []
        for at in range(0, len(raw) - 31, 32):
            entry = raw[at:at + 32]
            if entry[0] == 0:
                break
            attributes, deleted = entry[11], entry[0] == 0xE5
            if attributes & 0x3F == 0x0F:
                parts.append((entry[1:11] + entry[14:26] + entry[28:32]).decode("utf-16-le", "replace").split("\0")[0].rstrip("\uffff"))
                continue
            base, ending = entry[:8].decode("cp437").rstrip(), entry[8:11].decode("cp437").rstrip()
            name = "".join(reversed(parts)) or (("_" + base[1:]) if deleted else base) + (f".{ending}" if ending else "")
            parts = []
            if attributes & 8 or base in (".", ".."):
                continue
            first = (int.from_bytes(entry[20:22], "little") << 16 if kind == 32 else 0) | int.from_bytes(entry[26:28], "little")
            length = int.from_bytes(entry[28:32], "little")
            deleted |= gone
            if attributes & 16:
                if 2 <= first < clusters + 2 and first not in visited and depth < 24:
                    visited.add(first)
                    inner = source.read(data_at + (first - 2) * cluster, cluster) if deleted else (lambda item: item.read(0, item.size))(_whole_chain(first))
                    yield from walk(inner, f"{path}{name}/", deleted, depth + 1, visited)
            elif not length or 2 <= first < clusters + 2:
                yield DiskFile(path + name, content(first, length, deleted) if length else BytesSource(b""), deleted)

    def _whole_chain(first):
        number, count, seen = first, 0, set()
        while 2 <= number < clusters + 2 and number not in seen and len(seen) < 4096:
            seen.add(number)
            count += 1
            number = following(number)
        return content(first, count * cluster, False)

    root = source.read(root_at, entries * 32) if kind != 32 else (lambda item: item.read(0, item.size))(_whole_chain(struct.unpack_from("<I", boot, 44)[0]))
    yield from walk(root, "", False, 0, set())


# --- ext2, ext3, ext4 ------------------------------------------------------------------------

def _ext_files(source: Source, notes: list):
    head = source.read(1024, 1024)
    inodes, _ = struct.unpack_from("<II", head)
    first_block, log = struct.unpack_from("<I", head, 20)[0], struct.unpack_from("<I", head, 24)[0]
    per_blocks, _, per_inodes = struct.unpack_from("<III", head, 32)
    revision = struct.unpack_from("<I", head, 76)[0]
    inode_size = struct.unpack_from("<H", head, 88)[0] if revision else 128
    features = struct.unpack_from("<I", head, 96)[0]
    if struct.unpack_from("<I", head, 100)[0] & 0x200:
        notes.append("This ext file system uses clusters (bigalloc), which flagsift cannot read.")
        return
    if log > 6 or not per_inodes or not per_blocks or inode_size < 128:
        notes.append("The ext file system header is damaged.")
        return
    block, width = 1024 << log, (struct.unpack_from("<H", head, 254)[0] or 64) if features & 0x80 else 32

    def inode(number):
        group, index = divmod(number - 1, per_inodes)
        entry = source.read((first_block + 1) * block + group * width, width)
        if len(entry) < 32:
            return b""
        table = struct.unpack_from("<I", entry, 8)[0] | (struct.unpack_from("<I", entry, 40)[0] << 32 if width >= 64 else 0)
        return source.read(table * block + index * inode_size, inode_size)

    def runs_of(raw, size):
        """Turn extents or block pointers into runs."""
        area, flags, runs = raw[40:100], struct.unpack_from("<I", raw, 32)[0], []
        if flags & 0x10000000:
            return None
        if flags & 0x80000:
            pieces, waiting = [], [(area, 0)]
            while waiting and len(pieces) < MAX_RUNS:
                node, depth = waiting.pop()
                magic, count, _, level = struct.unpack_from("<4H", node)
                if magic != 0xF30A or depth > 5:
                    continue
                for index in range(min(count, (len(node) - 12) // 12)):
                    logical, low, high_or, last = struct.unpack_from("<IIHH", node, 12 + 12 * index)
                    if level:
                        waiting.append((source.read((low | high_or << 32) * block, block), depth + 1))
                    else:
                        logical, length, high, start = struct.unpack_from("<IHHI", node, 12 + 12 * index)
                        pieces.append((logical, length - 32768 if length > 32768 else length, None if length > 32768 else (high << 32 | start) * block))
            at = 0
            for logical, length, place in sorted(pieces, key=lambda item: item[0]):
                if logical > at:
                    runs.append(((logical - at) * block, None))
                runs.append((length * block, place))
                at = logical + length
            return runs
        needed, pointers = -(-size // block), []

        def follow(number, level):
            if len(pointers) >= min(needed, MAX_RUNS):
                return
            if not level:
                pointers.append(number)
            elif not number:
                pointers.extend([0] * min(needed - len(pointers), (block // 4) ** level))
            else:
                for value in struct.unpack(f"<{block // 4}I", source.read(number * block, block).ljust(block, b"\0")):
                    follow(value, level - 1)
        for index, number in enumerate(struct.unpack("<15I", area)):
            follow(number, max(0, index - 11))
        for number in pointers:
            place = number * block if number else None
            if runs and place is not None and runs[-1][1] is not None and runs[-1][0] + runs[-1][1] == place:
                runs[-1] = (runs[-1][0] + block, runs[-1][1])
            else:
                runs.append((block, place))
        return runs

    def content(raw):
        size = struct.unpack_from("<I", raw, 4)[0] | (struct.unpack_from("<I", raw, 108)[0] << 32 if raw[1] & 0xF0 == 0x80 else 0)
        flags = struct.unpack_from("<I", raw, 32)[0]
        if flags & 0x800:
            return None
        if raw[1] & 0xF0 == 0xA0 and size < 60:
            return BytesSource(raw[40:40 + size])
        runs = runs_of(raw, size)
        if runs is None:  # small files are stored in the inode; longer ones continue in an attribute
            return BytesSource(raw[40:40 + size]) if size <= 60 else None
        return RunSource(source, runs, size)

    seen, linked, waiting, locked = {2}, set(), [(2, "", 0)], 0
    while waiting:
        number, path, depth = waiting.pop(0)
        raw = inode(number)
        folder = content(raw) if len(raw) >= 128 else None
        if folder is None:
            locked += 1
            continue
        data, at = folder.read(0, min(folder.size, 16 << 20)), 0
        while at + 8 <= len(data):
            child, length, size, kind = struct.unpack_from("<IHBB", data, at)
            if length < 8:
                at = (at // block + 1) * block
                continue
            name = data[at + 8:at + 8 + size].decode("utf-8", "replace")
            at += length
            if not child or child > inodes or name in (".", "..") or not name:
                continue
            linked.add(child)
            entry = inode(child)
            mode = entry[1] & 0xF0 if len(entry) >= 128 else 0
            if mode == 0x40:
                if child not in seen and depth < 40:
                    seen.add(child)
                    waiting.append((child, f"{path}{name}/", depth + 1))
            elif mode in (0x80, 0xA0):
                item = content(entry)
                if item is None:
                    locked += 1
                else:
                    yield DiskFile(path + name, item, note="link" if mode == 0xA0 else "")
    for number in range(11, min(inodes, 200_000) + 1):
        if number % per_inodes == 1 and not source.read((first_block + 1) * block + (number - 1) // per_inodes * width, width).strip(b"\0"):
            continue
        raw = inode(number) if number not in linked else b""
        if len(raw) >= 128 and raw[1] & 0xF0 == 0x80 and struct.unpack_from("<I", raw, 20)[0] and number not in seen:
            item = content(raw)
            if item and item.size and any(place for _, place in getattr(item, "runs", [])):
                yield DiskFile(f"deleted/inode-{number}", item, True)
    if locked:
        notes.append(f"{locked} folders or files are encrypted, damaged or stored in a way flagsift cannot read.")


# --- NTFS ------------------------------------------------------------------------------------

def _ntfs_files(source: Source, notes: list):
    boot = source.read(0, 512)
    sector, per = struct.unpack_from("<HB", boot, 11)
    cluster = sector * (per if per < 128 else 1 << 256 - per)
    start, raw_size = struct.unpack_from("<Q", boot, 48)[0], struct.unpack_from("<b", boot, 64)[0]
    record = raw_size * cluster if raw_size > 0 else 1 << -raw_size
    if not 256 <= record <= 65536 or sector not in (512, 1024, 2048, 4096) or not cluster:
        notes.append("The NTFS header is damaged.")
        return

    def fixed(raw):
        """Undo the update sequence that protects each sector."""
        if raw[:4] != b"FILE" or len(raw) < record:
            return None
        data, (at, count) = bytearray(raw), struct.unpack_from("<HH", raw, 4)
        for index in range(1, count):
            end = index * 512
            if end > len(data) or at + 2 * index + 2 > len(data) or data[end - 2:end] != raw[at:at + 2]:
                return None
            data[end - 2:end] = raw[at + 2 * index:at + 2 * index + 2]
        return bytes(data)

    def runs_of(raw):
        runs, at, place = [], 0, 0
        while at < len(raw) and raw[at] and len(runs) < MAX_RUNS:
            low, high = raw[at] & 15, raw[at] >> 4
            length = int.from_bytes(raw[at + 1:at + 1 + low], "little")
            if high:
                place += int.from_bytes(raw[at + 1 + low:at + 1 + low + high], "little", signed=True)
            runs.append((length * cluster, place * cluster if high else None))
            at += 1 + low + high
        return runs

    def attributes(raw):
        at = struct.unpack_from("<H", raw, 20)[0]
        while at + 24 <= len(raw):
            kind, length = struct.unpack_from("<II", raw, at)
            if kind == 0xFFFFFFFF or length < 24 or at + length > len(raw):
                return
            body = raw[at:at + length]
            name = body[struct.unpack_from("<H", body, 10)[0]:][:2 * body[9]].decode("utf-16-le", "replace")
            flags = struct.unpack_from("<H", body, 12)[0]
            if body[8]:
                if length >= 64:
                    first, size = struct.unpack_from("<Q", body, 16)[0], struct.unpack_from("<Q", body, 48)[0]
                    yield kind, name, flags, first, RunSource(source, runs_of(body[struct.unpack_from("<H", body, 32)[0]:]), size)
            else:
                size, offset = struct.unpack_from("<IH", body, 16)
                yield kind, name, flags, 0, BytesSource(body[offset:offset + size])
            at += length

    own = fixed(source.read(start * cluster, record))
    table = next((item for kind, name, _, _, item in attributes(own) if kind == 0x80 and not name), None) if own else None
    if table is None:
        notes.append("The NTFS file table is damaged.")
        return
    names, files, protected = {5: ("", 5)}, [], 0
    for number in range(min(table.size // record, 200_000)):
        raw = fixed(table.read(number * record, record))
        if raw is None or struct.unpack_from("<Q", raw, 32)[0] & 0xFFFFFFFFFFFF:
            continue
        flags, best, streams = struct.unpack_from("<H", raw, 22)[0], None, []
        for kind, name, marks, first, item in attributes(raw):
            if kind == 0x30:
                body = item.read(0, item.size)
                if len(body) >= 66 and (best is None or body[65] != 2):
                    best = body[66:66 + 2 * body[64]].decode("utf-16-le", "replace"), struct.unpack_from("<Q", body)[0] & 0xFFFFFFFFFFFF
            elif kind == 0x80 and not first:
                if marks & 0x4001:
                    protected += 1
                else:
                    streams.append((name, item))
        if best:
            if number != 5:
                names[number] = best
            if not flags & 2 or any(name for name, _ in streams):
                files.append((number, not flags & 1, streams))

    def path_of(number):
        parts, seen = [], set()
        while number != 5 and number in names and number not in seen:
            seen.add(number)
            name, number = names[number]
            parts.append(name)
        return "/".join(reversed(parts)) if number == 5 else "/".join(["lost", *reversed(parts)])

    for number, deleted, streams in files:
        if number < 24 and number != 5:
            continue  # the file system's own tables
        for name, item in streams:
            yield DiskFile((path_of(number) or "root") + (f":{name}" if name else ""), item, deleted, "hidden stream" if name else "")
    if protected:
        notes.append(f"{protected} compressed or encrypted NTFS files were not read.")


def looks_like_disk(head: bytes) -> bool:
    """Cheap test on the first bytes; open_disk decides."""
    if head[:4] in (b"PK\x03\x04", b"\x89PNG", b"\x7fELF", b"%PDF") or len(head) < 2048:
        return False
    return head[510:512] == b"\x55\xaa" or head[1024 + 56:1024 + 58] == b"\x53\xef"


def open_disk(source: Source) -> Disk | None:
    """Return the volumes of an image, each with an iterator over its files, or None."""
    disk = Disk("disk image")
    places = _partitions(source)
    boot = source.read(0, 512)
    if not places or _is_fat(boot) or boot[3:11] == b"NTFS    ":
        places = [(0, source.size)]
    unknown = 0
    for start, size in places:
        part = _clip(source, start, min(size, source.size - start)) if start or size != source.size else source
        boot, head = part.read(0, 512), part.read(1024, 1024)
        kind = "NTFS" if boot[3:11] == b"NTFS    " else "ext" if head[56:58] == b"\x53\xef" else "FAT" if _is_fat(boot) else None
        if kind is None:
            unknown += 1
            continue
        reader = {"NTFS": _ntfs_files, "ext": _ext_files, "FAT": _fat_files}[kind]
        disk.volumes.append((kind, _guarded(reader, part, disk.notes)))
    if not disk.volumes:
        return None
    if unknown:
        disk.notes.append(f"{unknown} partition{'s' * (unknown != 1)} with a file system that flagsift cannot read.")
    disk.what = "disk image, " + " and ".join(kind for kind, _ in disk.volumes[:4]) + (f" ({len(places)} partitions)" if len(places) > 1 else "")
    return disk


def _guarded(reader, part, notes):
    """Damaged structures end the listing; what was read so far stays."""
    try:
        for number, item in enumerate(reader(part, notes)):
            if number >= MAX_FILES:
                notes.append(f"Only the first {MAX_FILES} files were listed.")
                return
            yield item
    except (struct.error, IndexError, OverflowError, RecursionError, ValueError, MemoryError):
        notes.append("The file system is damaged: files after the damage are missing.")
