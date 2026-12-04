"""The parts of the Office file formats needed to read macros: compound files and VBA compression.

Written from the published [MS-CFB] and [MS-OVBA] specifications. Every length and chain in
the input is bounded, since the files that matter here are the crafted ones.
"""
import struct
from typing import Dict, List, Optional, Tuple

from .common import MAX_PART, MAX_UNPACKED

COMPOUND = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
END_OF_CHAIN = 0xFFFFFFFA
MOST_ENTRIES = 5000
MOST_MODULES = 200
# The most one document may unpack, however many compound files it carries.
MOST_UNPACKED = 8 * 1024 * 1024


class Compound:
    """A compound file as a mapping of stream paths to their bytes."""

    def __init__(self, data: bytes, spent: Optional[List[int]] = None) -> None:
        """`spent` counts what has been unpacked for the whole document this file sits in."""
        if len(data) < 512 or not data.startswith(COMPOUND):
            raise ValueError("not a compound file")
        self.data = data
        shift, mini = struct.unpack_from("<HH", data, 30)
        if shift not in (9, 12) or mini != 6:
            raise ValueError("unusual sector size")
        self.size = 1 << shift
        count_fat, directory = struct.unpack_from("<II", data, 44)
        self.cutoff, first_mini, _, first_difat, count_difat = struct.unpack_from("<IIIII", data, 56)
        sectors = len(data) // self.size + 1
        table = list(struct.unpack_from("<109I", data, 76))
        seen = set()
        while first_difat < END_OF_CHAIN and first_difat not in seen and len(seen) < min(count_difat, sectors):
            seen.add(first_difat)
            values = self._words(self._sector(first_difat))
            table.extend(values[:-1])
            first_difat = values[-1] if values else END_OF_CHAIN
        self.fat: List[int] = []
        for sector in [s for s in table if s < END_OF_CHAIN][: min(count_fat, sectors)]:
            self.fat.extend(self._words(self._sector(sector)))
        self.total = 0
        self.spent = [0] if spent is None else spent
        self.broken = False
        self.minifat = self._words(self._chain(first_mini, MAX_PART))
        raw = self._chain(directory, MOST_ENTRIES * 128)
        entries = []
        for position in range(0, len(raw) - 127, 128):
            entry = raw[position : position + 128]
            length = min(struct.unpack_from("<H", entry, 64)[0], 64)
            name = entry[: max(length - 2, 0)].decode("utf-16-le", errors="replace")
            left, right, child = struct.unpack_from("<III", entry, 68)
            start = struct.unpack_from("<I", entry, 116)[0]
            size = struct.unpack_from("<I" if self.size == 512 else "<Q", entry, 120)[0]
            entries.append((name, entry[66], left, right, child, start, size))
        if not entries:
            raise ValueError("no directory")
        self.root = entries[0]
        self.mini = self._chain(self.root[5], min(self.root[6], MAX_PART))
        self.streams: Dict[str, Tuple[int, int]] = {}
        stack = [(self.root[4], "")]
        visited = set()
        while stack:
            index, prefix = stack.pop()
            if index >= len(entries) or index in visited:
                continue
            visited.add(index)
            name, kind, left, right, child, start, size = entries[index]
            stack.append((left, prefix))
            stack.append((right, prefix))
            if kind == 1:
                stack.append((child, prefix + name + "/"))
            elif kind == 2:
                self.streams[prefix + name] = (start, size)

    @staticmethod
    def _words(raw: bytes) -> List[int]:
        return list(struct.unpack("<%dI" % (len(raw) // 4), raw[: len(raw) // 4 * 4]))

    def _sector(self, number: int) -> bytes:
        start = (number + 1) * self.size
        return self.data[start : start + self.size]

    def _chain(self, start: int, limit: int) -> bytes:
        parts, length, seen = [], 0, set()
        while start < END_OF_CHAIN and length < limit:
            if start in seen or start >= len(self.fat):
                break
            seen.add(start)
            part = self._sector(start)
            parts.append(part)
            length += len(part)
            start = self.fat[start]
        if start < END_OF_CHAIN and length >= limit:
            # The chain goes on past what is read.
            self.broken = self.broken or limit == MOST_ENTRIES * 128
        return b"".join(parts)[:limit]

    def expand(self, data: bytes) -> bytes:
        """Decompress within what this one file may unpack in all."""
        room = MOST_UNPACKED - self.spent[0]
        if room <= 0:
            self.broken = True
            raise ValueError("unpacked too much")
        made = bytearray()
        try:
            return decompress(data, min(room, MAX_PART), made)
        finally:
            # Work that ends in an error counts as well.
            self.spent[0] += len(made)

    def read(self, path: str) -> bytes:
        start, size = self.streams[path]
        wanted = min(size, MAX_PART)
        if self.total > MAX_UNPACKED:
            self.broken = True
            return b""
        if size < self.cutoff:
            parts, seen = [], set()
            while start < END_OF_CHAIN and len(parts) * 64 < wanted and start not in seen and start < len(self.minifat):
                seen.add(start)
                parts.append(self.mini[start * 64 : start * 64 + 64])
                start = self.minifat[start]
            data = b"".join(parts)[:wanted]
        else:
            data = self._chain(start, wanted)
        self.total += len(data)
        if len(data) < size:
            self.broken = True
        return data


def decompress(data: bytes, limit: int = MAX_PART, into: Optional[bytearray] = None) -> bytes:
    """[MS-OVBA] 2.4.1. Raises ValueError when the container is not one."""
    if not data or data[0] != 1:
        raise ValueError("not a compressed container")
    out = bytearray() if into is None else into
    position = 1
    while position + 2 <= len(data) and len(out) < limit:
        header = struct.unpack_from("<H", data, position)[0]
        if (header >> 12) & 7 != 3:
            if not out:
                raise ValueError("not a compressed container")
            break
        end = min(position + (header & 0x0FFF) + 3, len(data))
        position += 2
        base = len(out)
        if not header & 0x8000:
            out += data[position : position + 4096]
            position += 4096
            continue
        while position < end:
            flags = data[position]
            position += 1
            for bit in range(8):
                if position >= end:
                    break
                if not flags & (1 << bit):
                    out.append(data[position])
                    position += 1
                    continue
                if position + 2 > end:
                    position = end
                    break
                token = struct.unpack_from("<H", data, position)[0]
                position += 2
                done = len(out) - base
                if not done or done > 4096:
                    raise ValueError("impossible copy")
                bits = max((done - 1).bit_length(), 4)
                length = (token & (0xFFFF >> bits)) + 3
                offset = (token >> (16 - bits)) + 1
                if offset > done:
                    raise ValueError("impossible copy")
                for _ in range(length):
                    out.append(out[-offset])
                if len(out) - base > 4096:
                    raise ValueError("chunk too long")
        position = end
    return bytes(out[:limit])


def _modules(directory: bytes) -> List[Tuple[str, int]]:
    """(stream name, offset of its source) for every module the `dir` stream lists."""
    found: List[Tuple[str, int]] = []
    position, name = 0, ""
    while position + 6 <= len(directory) and len(found) < MOST_MODULES:
        record, size = struct.unpack_from("<HI", directory, position)
        position += 6
        if record == 0x0009:
            # PROJECTVERSION states a size of 4 and holds 6 bytes.
            size = 6
        body = directory[position : position + size]
        position += size
        if record == 0x001A:
            name = body.decode("latin-1")
        elif record == 0x0032:
            name = body.decode("utf-16-le", errors="replace") or name
        elif record == 0x0031 and len(body) >= 4:
            found.append((name, struct.unpack_from("<I", body)[0]))
    return found


def _search(data: bytes, compound: "Compound") -> bytes:
    """Source found by its first words, for modules the `dir` stream does not lead to."""
    position = 0
    for _ in range(20):
        found = data.find(b"\x00Attribut", position)
        if found < 3:
            break
        try:
            return compound.expand(data[found - 3 :])
        except ValueError:
            position = found + 1
    return b""


def macros(compound: Compound) -> Tuple[bool, List[Tuple[str, str]], bool]:
    """Whether there is a VBA project, its modules as (name, source), and whether all were read."""
    folders = sorted(p[: -len("dir")] for p in compound.streams if p.lower().endswith("vba/dir"))
    present = bool(folders) or any("_vba_project" in p.lower() for p in compound.streams)
    modules: List[Tuple[str, str]] = []
    complete = True
    for folder in folders:
        lookup = {p[len(folder) :].lower(): p for p in compound.streams if p.startswith(folder) and "/" not in p[len(folder) :]}
        try:
            listed = _modules(compound.expand(compound.read(lookup["dir"])))
        except (ValueError, KeyError, struct.error):
            listed = []
            complete = False
        read = set()
        if len(listed) >= MOST_MODULES:
            complete = False
        for name, offset in listed:
            path = lookup.get(name.lower())
            if path is None:
                complete = False
                continue
            if path in read:
                continue
            try:
                modules.append((name, compound.expand(compound.read(path)[offset:]).decode("latin-1")))
                read.add(path)
            except ValueError:
                complete = False
        # Streams the list leaves out are looked at too: the list is the author's word.
        for short, path in sorted(lookup.items()):
            if path in read or short in ("dir", "_vba_project") or short.startswith("__srp"):
                continue
            if len(modules) >= MOST_MODULES:
                complete = False
                break
            source = _search(compound.read(path), compound)
            if source:
                modules.append((short, source.decode("latin-1")))
    if present and not modules:
        complete = False
    return present, modules, complete and not compound.broken
