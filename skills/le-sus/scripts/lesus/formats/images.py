"""Pictures: what sits after the end of the image or in its text fields. Pixels are not examined."""
import re
import struct
from typing import List, Optional, Tuple

from ..model import Coverage, Finding, Source
from .common import PROGRAMS, addressed_to_assistant, inflate, note

PNG = b"\x89PNG\r\n\x1a\n"
JPEG = b"\xff\xd8\xff"
GIF = (b"GIF87a", b"GIF89a")
ARCHIVES = ((b"PK\x03\x04", "ZIP archive"), (b"Rar!\x1a\x07", "RAR archive"), (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
            (b"%PDF-", "PDF document"), (b"\xd0\xcf\x11\xe0", "Office or installer file"), (b"\x1f\x8b\x08", "gzip data"))
SCRIPT = re.compile(
    r"<\?php\b|<script\b|^#!/|\beval\s*\(|\brequire\s*\(\s*['\"]|child_process|\bimport (?:os|subprocess|socket)\b|process\.env"
    r"|\bpowershell(?:\.exe)?\s+-|\b(?:curl|wget)\s[^\n]{0,200}https?://|\bInvoke-(?:Expression|WebRequest)\b|\bWScript\.Shell\b",
    re.I | re.M,
)
ENCODED = re.compile(rb"[A-Za-z0-9+/]{200,}={0,2}")
# Stands among the texts of a picture for one that could not be unpacked.
UNREAD = "\x00unread"
MOST_TEXT = 512 * 1024
MOST_UNPACKED = 8 * 1024 * 1024
MOST_TEXTS = 20000
# Phones append further pictures and short videos; follow that many before giving up.
DEPTH = 8


def recognise(data: bytes, name: str) -> bool:
    return (data.startswith((PNG, JPEG) + GIF) or (data.startswith(b"RIFF") and data[8:12] == b"WEBP")
            or (data.startswith(b"BM") and name.endswith(".bmp")))


def _keep(texts: List[str], body: bytes) -> None:
    if len(texts) < MOST_TEXTS:
        texts.append(body.decode("utf-8", errors="replace"))
    elif texts[-1] != UNREAD:
        texts.append(UNREAD)


def _png(data: bytes) -> Tuple[Optional[int], List[str]]:
    position, texts, room = 8, [], MOST_UNPACKED
    while position + 12 <= len(data):
        length, kind = struct.unpack_from(">I4s", data, position)
        end = position + 12 + length
        if end > len(data):
            break
        body = data[position + 8 : end - 4]
        text, packed = b"", None
        if kind == b"tEXt":
            text = body.replace(b"\x00", b" ", 1)
        elif kind == b"zTXt" and b"\x00" in body:
            key, rest = body.split(b"\x00", 1)
            text, packed = key + b" ", rest[1:]
        elif kind == b"iTXt" and b"\x00" in body:
            key, rest = body.split(b"\x00", 1)
            parts = rest[2:].split(b"\x00", 2)
            if len(parts) == 3:
                if rest[:1] == b"\x01":
                    text, packed = key + b" ", parts[2]
                else:
                    text = key + b" " + parts[2]
        if packed is not None:
            out, whole = inflate(packed, room) if room > 0 else (b"", False)
            room -= len(out)
            text += out
            if not whole:
                texts.append(UNREAD)
        if text:
            _keep(texts, text)
        position = end
        if kind == b"IEND":
            return position, texts
    return None, texts


def _jpeg(data: bytes) -> Tuple[Optional[int], List[str]]:
    position, texts = 2, []
    size = len(data)
    while position + 1 < size:
        if data[position] != 0xFF:
            return None, texts
        marker = data[position + 1]
        if marker == 0xFF:
            position += 1
            continue
        if marker == 0xD9:
            return position + 2, texts
        if marker == 0x01 or 0xD0 <= marker <= 0xD8:
            position += 2
            continue
        if position + 4 > size:
            break
        length = struct.unpack_from(">H", data, position + 2)[0]
        if length < 2:
            return None, texts
        body = data[position + 4 : position + 2 + length]
        if (marker == 0xFE or 0xE0 <= marker <= 0xEF) and body:
            _keep(texts, body.replace(b"\x00", b" "))
        position += 2 + length
        if marker == 0xDA:
            # Compressed picture data runs to the next marker that is neither stuffing nor a restart.
            while True:
                position = data.find(b"\xff", position)
                if position < 0 or position + 1 >= size:
                    return None, texts
                follower = data[position + 1]
                if follower != 0x00 and follower != 0xFF and not 0xD0 <= follower <= 0xD7:
                    break
                position += 1 if follower == 0xFF else 2
    return None, texts


def _blocks(data: bytes, position: int) -> Tuple[int, bytes]:
    parts = []
    while position < len(data) and data[position]:
        parts.append(data[position + 1 : position + 1 + data[position]])
        position += 1 + data[position]
    return position + 1, b"".join(parts)


def _gif(data: bytes) -> Tuple[Optional[int], List[str]]:
    if len(data) < 13:
        return None, []
    position, texts = 13, []
    if data[10] & 0x80:
        position += 3 * (2 << (data[10] & 7))
    while position < len(data):
        mark = data[position]
        if mark == 0x3B:
            return position + 1, texts
        if mark == 0x21 and position + 2 <= len(data):
            label = data[position + 1]
            position, body = _blocks(data, position + 2)
            if label in (0xFE, 0x01, 0xFF) and body:
                _keep(texts, body)
        elif mark == 0x2C and position + 10 <= len(data):
            flags = data[position + 9]
            position += 10 + (3 * (2 << (flags & 7)) if flags & 0x80 else 0)
            position, _ = _blocks(data, position + 1)
        else:
            break
    return None, texts


def _read(data: bytes) -> Tuple[Optional[int], List[str]]:
    """Where the picture ends, or None when that cannot be told, and the text it carries."""
    if data.startswith(PNG):
        return _png(data)
    if data.startswith(JPEG):
        return _jpeg(data)
    if data.startswith(GIF):
        return _gif(data)
    if data.startswith((b"RIFF", b"BM")) and len(data) >= 8:
        declared = struct.unpack_from("<I", data, 4 if data.startswith(b"RIFF") else 2)[0]
        end = declared + 8 if data.startswith(b"RIFF") else declared
        return (end if 12 <= end <= len(data) else None), []
    return None, []


def _hidden(tail: bytes) -> str:
    """What kind of program or archive the appended bytes hold, if any."""
    for magic, name in ARCHIVES:
        if tail.startswith(magic):
            return name
    if tail.startswith(PROGRAMS) or (tail.startswith((b"BM", b"RIFF")) and any(m in tail[:64] for m in PROGRAMS[:2])):
        return "program"
    if b"PK\x03\x04" in tail and b"PK\x05\x06" in tail:
        return "ZIP archive"
    if b"This program cannot be run in DOS mode" in tail or b"MZ\x90\x00\x03\x00" in tail:
        return "Windows program"
    return ""


def _around(text: str, position: int) -> str:
    """The part of a long text worth analyzing: what surrounds the match."""
    return text[max(position - 65536, 0) : position + MOST_TEXT].replace("\x00", " ")


def inspect(data: bytes, path: str, coverage: Coverage, notes: List[Finding]) -> List[Source]:
    sources: List[Source] = []
    end, texts = _read(data)
    tail, rest, posing = b"", b"", False
    if end is None:
        # Nothing can be said about what follows a picture whose end is unknown, so look for the worst anywhere.
        coverage.skip("image structure could not be followed to its end", path)
        if b"PK\x03\x04" in data and b"PK\x05\x06" in data:
            note(notes, "LS921", "high", "Program or archive appended to an image", path, "ZIP archive inside a damaged image")
    else:
        tail = rest = data[end:].lstrip(b"\x00 \r\n\t\xff")
        for _ in range(DEPTH):
            if not recognise(rest, ".bmp"):
                break
            further, found = _read(rest)
            if further is None:
                # It begins like a picture and is not one.
                posing = True
                break
            texts.extend(found)
            rest = rest[further:].lstrip(b"\x00 \r\n\t\xff")
        else:
            coverage.skip("too many pictures appended to one another", path, incomplete=True)
    if len(tail) >= 8:
        # Everything after the first picture is searched, further pictures included: a declared
        # length can swallow anything. What is merely odd is judged on what they leave over.
        hidden = _hidden(tail) or (_hidden(rest) if rest else "")
        text = tail.decode("utf-8", errors="replace")
        left = rest if len(rest) >= 8 else b""
        printable_share = sum(32 <= b < 127 or b in (9, 10, 13) for b in left[:4096]) / max(min(len(left), 4096), 1)
        if hidden:
            note(notes, "LS921", "high", "Program or archive appended to an image", path, "%s, %d bytes after the picture" % (hidden, len(tail)))
        script = SCRIPT.search(text)
        encoded = ENCODED.search(left)
        if script:
            note(notes, "LS922", "high", "Script appended to an image", path, script.group(0))
            sources.append(Source(path + "#appended.js", _around(text, script.start())))
        elif left and not hidden and (encoded or (printable_share > 0.9 and len(left) >= 64)):
            note(notes, "LS923", "medium", "Text or encoded data appended to an image", path, left[:120].decode("utf-8", errors="replace"))
            sources.append(Source(path + "#appended.txt", _around(left.decode("utf-8", errors="replace"), encoded.start() if encoded else 0)))
        elif left and not hidden and posing:
            note(notes, "LS923", "medium", "Data after an image that only looks like another picture", path, "%d bytes" % len(left))
        elif left and not hidden and len(left) >= 4096 and left[4:8] != b"ftyp":
            note(notes, "LS923", "low", "Unexplained data after the end of an image", path, "%d bytes" % len(left))
        addressed_to_assistant(text, path, notes)
    if UNREAD in texts:
        coverage.skip("text in an image larger than the limit or damaged", path, incomplete=True)
    carried = "\n".join(t for t in texts if t != UNREAD)
    if carried:
        match = SCRIPT.search(carried)
        if match:
            note(notes, "LS922", "medium", "Script stored in the text fields of an image", path, match.group(0))
            sources.append(Source(path + "#metadata.txt", _around(carried, match.start())))
        addressed_to_assistant(carried, path, notes)
    return sources
