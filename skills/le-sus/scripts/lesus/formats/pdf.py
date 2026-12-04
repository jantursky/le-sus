"""PDF: actions that run on their own, scripts, programs and attached files.

What a PDF says about itself is not relied on. Every place a stream could start is tried with
every decoder, whatever the dictionary claims, and names are searched in the file as it lies as
well as in everything unpacked. Pages are not rendered, so text drawn with embedded fonts is
not recovered.
"""
import base64
import binascii
import bisect
import re
import urllib.parse
import zlib
from typing import Dict, List, Optional, Tuple

from ..model import Coverage, Finding, Source
from .common import MAX_PART, PROGRAMS, RUNNABLE, addressed_to_assistant, decoded, note

# "stream" and the end of its line. Readers forgive spaces there, and nothing has to precede it.
STREAM = re.compile(rb"(?<!end)stream[ \t\x00\x0c]{0,64}(?:\r\n|\n|\r)")
OBJECT = re.compile(rb"(?<![0-9])([0-9]{1,10})[\x00\t\n\x0c\r ]{1,32}[0-9]{1,5}[\x00\t\n\x0c\r ]{1,32}obj(?![A-Za-z])")
ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")
# Only names that use an escape, so that the many that do not cost nothing.
ESCAPED = re.compile(rb"/[^\x00\t\n\x0c\r /<>\[\](){}%#]{0,126}#[^\x00\t\n\x0c\r /<>\[\](){}%]{1,126}")
SENSITIVE = (b"/JavaScript", b"/JS", b"/OpenAction", b"/AA", b"/Launch", b"/EmbeddedFile", b"/SubmitForm", b"/ImportData", b"/GoToR",
             b"/GoToE", b"/URI", b"/Filter", b"/ObjStm", b"/FlateDecode")
# A name ends only at white space or a delimiter; base64 in metadata is full of "/JS+".
END = rb"(?![^\x00\t\n\x0c\r /<>\[\](){}%])"
# White space and comments, which may stand between any two parts.
GAP = rb"(?:[\x00\t\n\x0c\r ]|%[^\r\n]{0,200}[\r\n]){0,64}"
SCRIPT = re.compile(rb"/(?:JavaScript|JS)" + END)
LAUNCH = re.compile(rb"/Launch" + END)
EMBEDDED = re.compile(rb"/EmbeddedFile" + END)
SENDS = re.compile(rb"/(SubmitForm|ImportData|GoToR|GoToE)" + END)
REFERENCE = re.compile(GAP + rb"([0-9]{1,10})" + GAP + rb"[0-9]{1,5}" + GAP + rb"R(?![A-Za-z])")
OPENING = re.compile(rb"/OpenAction" + END)
NEXT = re.compile(rb"/Next" + END + GAP + rb"\[?")
JS_VALUE = re.compile(rb"/JS" + END + GAP)
FILE_NAME = re.compile(rb"/(?:UF|F)" + END + GAP + rb"(?=[(<])")
URI = re.compile(rb"/URI" + END + GAP + rb"(?=[(<])")
SPECIAL = re.compile(rb"[\\()]")
HEXADECIMAL = re.compile(rb"[0-9A-Fa-f\x00\t\n\x0c\r ]{16}")
BASE85 = re.compile(rb"(?:<~)?[!-uz\x00\t\n\x0c\r ]{16}")
FILTER = re.compile(rb"/Filter(?![^\x00\t\n\x0c\r /<>\[\](){}%])")
BETWEEN = re.compile(rb"(?:[\x00\t\n\x0c\r ]+|%[^\r\n]*)*")
PAIRS = re.compile(rb"\s*(?:[0-9]{1,10}\s+[0-9]{1,10}\s+){1,5000}")
# Image codecs hold pictures, which are not examined either way.
PICTURES = (b"DCTDecode", b"DCT", b"JPXDecode", b"CCITTFaxDecode", b"CCF", b"JBIG2Decode")
OPENED = (b"FlateDecode", b"Fl", b"ASCIIHexDecode", b"AHx", b"ASCII85Decode", b"A85")
MOST_STREAMS = 20000
# The most unpacked from one document, counting everything that was only looked at.
MOST_WORK = 48 * 1024 * 1024
MOST_HEADS = 64 * 1024 * 1024
MOST_VALUES = 20000
MOST_LAYERS = 4
MOST_STRINGS = 4 * 1024 * 1024
MOST_SCRIPTS = 20
MOST_TEXT = 512 * 1024
FETCHED = tuple(e for e in RUNNABLE if e not in (".com", ".app", ".js", ".sh"))


def _names(data: bytes) -> Tuple[bytes, List[bytes]]:
    """Spell out names written with #xx escapes, and report the sensitive ones that were hidden so."""
    disguised: List[bytes] = []

    if b"#" not in data:
        return data, disguised

    def plain(match):
        raw = match.group(0)
        name = ESCAPE.sub(lambda m: bytes([int(m.group(1), 16)]), raw)
        if name in SENSITIVE:
            disguised.append(raw)
        return name

    return ESCAPED.sub(plain, data), disguised


def _run(data: bytes, start: int, stop: int, limit: int, step: int) -> Tuple[bytes, int, bool, bool]:
    """Raw deflate over data[start:stop]: output, where reading ended, final block seen, error hit."""
    engine = zlib.decompressobj(-15)
    parts: List[bytes] = []
    size, position = 0, start
    try:
        while position < stop and not engine.eof and size < limit:
            piece = data[position : min(position + step, stop)]
            position += len(piece)
            while piece and size < limit and not engine.eof:
                out = engine.decompress(piece, limit - size)
                parts.append(out)
                size += len(out)
                piece = engine.unconsumed_tail
    except zlib.error:
        return b"".join(parts), position, False, True
    return b"".join(parts), position - len(engine.unused_data), engine.eof, False


def _inflate(data: bytes, start: int, end: int, limit: int) -> Tuple[bytes, int, bool]:
    """Unpack zlib data beginning at `start`, reading as far as the data itself says.

    `end` is where the next "endstream" is. Returns the output, where the compressed data ended,
    and whether nothing is missing. The checksum is not demanded, as readers do not demand it.
    """
    while data[start : start + 1] in (b"\r", b"\n", b" ", b"\t"):
        start += 1
    header = data[start : start + 2]
    if len(header) < 2 or header[0] & 0x0F != 8 or header[1] & 0x20 or (header[0] * 256 + header[1]) % 31:
        return b"", start, False
    out, stopped, final, _ = _run(data, start + 2, len(data), limit, 65536)
    if final:
        return out, stopped, True
    # No proper end: take what lies before "endstream". A writer may leave out the final block.
    out, _, _, failed = _run(data, start + 2, max(end, start + 2), limit, 65536)
    if failed:
        out = _run(data, start + 2, max(end, start + 2), limit, 512)[0]
    whole = not failed and bool(out) and len(out) < limit
    # That "endstream" may have been part of the data, so whatever unpacks beyond it is searched as well.
    beyond = _run(data, start + 2, len(data), limit, 512)[0]
    return max(out, beyond, key=len), end, whole


def _declared(head: bytes) -> Tuple[int, bool, bool]:
    """From a stream dictionary: how many filters it names that can be opened, whether it names
    only picture codecs, and whether it names one this cannot open.

    Every "/Filter" counts, wherever it stands: skipping strings or comments to find the real one
    would mean trusting our idea of where they end.
    """
    names: List[bytes] = []
    foreign = False
    layers = 0
    for count, match in enumerate(FILTER.finditer(head)):
        if count == 20:
            foreign = True
            break
        position = BETWEEN.match(head, match.end()).end()
        if head[position : position + 1] == b"[":
            end = head.find(b"]", position, position + 4000)
            value = re.sub(rb"%[^\r\n]*", b" ", head[position + 1 : end]) if end >= 0 else b""
            found = re.findall(rb"/([A-Za-z0-9]+)", value)
            foreign = foreign or not found or bool(re.search(rb"[0-9]\s+R", value))
        else:
            name = re.compile(rb"/([A-Za-z0-9]+)").match(head, position)
            found = [name.group(1)] if name else []
            foreign = foreign or not found
        names.extend(found)
        layers = max(layers, sum(n in OPENED for n in found))
    foreign = foreign or any(n not in OPENED and n not in PICTURES for n in names)
    return layers, bool(names) and all(n in PICTURES for n in names), foreign


class _Document:
    def __init__(self) -> None:
        self.structure: List[bytes] = []
        self.objects: Dict[int, bytes] = {}
        self.streams: Dict[int, bytes] = {}
        self.drawn: List[str] = []
        self.problems: set = set()
        self.disguised: List[bytes] = []
        self.work = 0
        self.strings = 0
        self.heads = 0
        self.plain: Dict[int, Tuple[int, int]] = {}

    def add(self, segment: bytes, numbered: bool = True) -> bytes:
        clean, disguised = _names(segment)
        self.disguised.extend(disguised[:5])
        self.structure.append(clean)
        if numbered:
            starts = list(OBJECT.finditer(clean))
            for index, match in enumerate(starts):
                end = starts[index + 1].start() if index + 1 < len(starts) else len(clean)
                # Later definitions replace earlier ones, as in an incrementally saved file.
                self.objects[int(match.group(1))] = clean[match.end() : min(end, match.end() + 65536)]
        return clean

    def packed(self, data: bytes) -> None:
        """An object stream, recognised by how it begins rather than by what its dictionary says."""
        header = PAIRS.match(data)
        if not header or data[header.end() : header.end() + 1] not in (b"<", b"[", b"(", b"/"):
            return
        numbers = [int(n) for n in header.group(0).split()]
        pairs = list(zip(numbers[::2], numbers[1::2]))
        first = header.end()
        offsets = sorted({offset for _, offset in pairs})
        for number, offset in pairs:
            after = bisect.bisect_right(offsets, offset)
            end = first + offsets[after] if after < len(offsets) else len(data)
            self.objects[number] = _names(data[first + offset : min(end, first + offset + 65536)])[0]
            self.work += min(end - first - offset, 65536) if end > first + offset else 0
            if self.work > MOST_WORK:
                self.problems.add("more packed objects than the limit")
                return

    def string(self, data: bytes, position: int) -> Optional[bytes]:
        """The literal or hex string starting at `position`, within what one document may ask for."""
        if self.strings > MOST_STRINGS:
            self.problems.add("more strings than the limit")
            return None
        stop = min(len(data), position + MOST_TEXT)
        if data[position : position + 1] == b"<" and data[position + 1 : position + 2] != b"<":
            end = data.find(b">", position, stop)
            self.strings += (end if end >= 0 else stop) - position
            if end < 0:
                return None
            digits = re.sub(rb"[^0-9A-Fa-f]", b"", data[position + 1 : end])
            return binascii.unhexlify(digits + b"0" * (len(digits) % 2))
        if data[position : position + 1] != b"(":
            return None
        out: List[bytes] = []
        depth, index, copied = 0, position, position + 1
        escapes = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f"}
        while True:
            found = SPECIAL.search(data, index, stop)
            if not found:
                out.append(data[copied:stop])
                index = stop
                break
            index = found.start()
            byte = found.group(0)
            if byte == b"\\":
                out.append(data[copied:index])
                following = data[index + 1 : index + 2]
                octal = re.match(rb"[0-7]{1,3}", data[index + 1 : index + 4])
                if octal:
                    out.append(bytes([int(octal.group(0), 8) & 255]))
                    index += 1 + len(octal.group(0))
                else:
                    if following not in (b"\r", b"\n"):
                        out.append(escapes.get(following, following))
                    index += 2
                copied = index
                continue
            depth += 1 if byte == b"(" else -1
            index += 1
            if not depth:
                out.append(data[copied : index - 1])
                break
        self.strings += index - position
        return b"".join(out)


def _layer(document: _Document, data: bytes, start: int, end: int) -> Tuple[Optional[bytes], bool]:
    """One layer of whatever encoding data[start:] turns out to carry, and whether it came out whole."""
    room = min(MAX_PART, MOST_WORK - document.work)
    if room <= 0:
        document.problems.add("more compressed data than the limit")
        return None, True
    out, _, whole = _inflate(data, start, end, room)
    if out or whole:
        document.work += len(out)
        return out, whole
    opening = data[start : start + 64].lstrip()
    hexadecimal, base85 = HEXADECIMAL.match(opening), BASE85.match(opening)
    if not (hexadecimal or base85):
        return None, True
    body = data[start:end].strip()
    document.work += len(body)
    try:
        if hexadecimal:
            digits = re.sub(rb"[^0-9A-Fa-f]", b"", body.split(b">", 1)[0])
            return binascii.unhexlify(digits + b"0" * (len(digits) % 2)), True
        text = body.split(b"~>", 1)[0]
        return base64.a85decode(text[2:] if text.startswith(b"<~") else text, ignorechars=b" \t\n\r\x0b\x0c\x00"), True
    except (ValueError, binascii.Error):
        return None, True


def _decode(document: _Document, data: bytes, start: int, end: int) -> List[bytes]:
    """Every layer that can be unpacked from a stream, outermost first."""
    layers: List[bytes] = []
    source, position, stop = data, start, end
    while len(layers) < MOST_LAYERS:
        out, whole = _layer(document, source, position, stop)
        if not whole:
            document.problems.add("a compressed part is damaged or larger than the limit")
        if out is None or out == b"":
            if out == b"" and not layers:
                layers.append(out)
            break
        layers.append(out)
        source, position, stop = out, 0, len(out)
    return layers


def _parse(data: bytes) -> _Document:
    """Unpacking only ever adds to what is searched. Nothing in the file as it lies is left out,
    because telling which bytes a reader will never look at is exactly what cannot be relied on."""
    document = _Document()
    ends = [m.start() for m in re.finditer(rb"endstream", data)]
    for count, match in enumerate(STREAM.finditer(data)):
        if count >= MOST_STREAMS:
            document.problems.add("too many parts")
            break
        start = match.end()
        after = bisect.bisect_left(ends, start)
        end = ends[after] if after < len(ends) else len(data)
        floor = max(match.start() - 65536, 0)
        keyword = data.rfind(b"obj", floor, match.start())
        while keyword > 0 and data[keyword - 3 : keyword] == b"end":
            keyword = data.rfind(b"obj", floor, keyword - 3)
        opened = list(OBJECT.finditer(data, max(keyword - 80, 0), keyword + 4)) if keyword >= 0 else []
        begin = opened[-1].end() if opened else floor
        document.heads += match.start() - begin
        if document.heads > MOST_HEADS:
            document.problems.add("more dictionaries than the limit")
            break
        head = _names(data[begin : match.start()])[0]
        number = int(opened[-1].group(1)) if opened else None
        declared, pictures, foreign = _declared(head)
        layers = _decode(document, data, start, end)
        if number is not None:
            document.plain[number] = (start, end)
        if foreign:
            document.problems.add("a part uses compression that is not supported")
        if not layers:
            if declared and not pictures and not foreign:
                document.problems.add("a compressed part is damaged")
            continue
        if declared > len(layers):
            document.problems.add("a compressed part is packed more times than could be undone")
        if re.search(rb"/ObjStm" + END, head) and re.search(rb"/Predictor\s+(?:[2-9]|1[0-9])", head):
            document.problems.add("objects are stored in a way that is not supported")
        if number is not None:
            document.streams[number] = layers[-1]
        for content in layers:
            document.add(content, numbered=False)
            document.packed(content)
            if b"BT" in content:
                document.drawn.append(_drawn(content))
    document.add(data)
    return document


def _drawn(content: bytes) -> str:
    """Text a page draws with ordinary encodings. Pieces of one text block belong together."""
    blocks = []
    position = 0
    while len(blocks) < 5000:
        start = content.find(b"BT", position)
        if start < 0:
            break
        end = content.find(b"ET", start + 2)
        if end < 0:
            break
        pieces = re.findall(rb"\((?:\\.|[^\\()]){0,2000}\)", content[start:end])
        blocks.append(b"".join(p[1:-1] for p in pieces))
        position = end + 2
    return b" ".join(blocks)[:MOST_TEXT].decode("latin-1")


def _opens_with(document: _Document) -> str:
    """What the action run on opening does, following references a few steps."""
    pending: List[Tuple[bytes, int]] = []

    def follow(part: bytes, position: int, depth: int) -> None:
        reference = REFERENCE.match(part, position)
        if reference:
            pending.append((document.objects.get(int(reference.group(1)), b""), depth))
            return
        after = part[position : position + 2000]
        if after.lstrip().startswith(b"<<"):
            pending.append((after, depth))

    for part in document.structure:
        for count, match in enumerate(OPENING.finditer(part)):
            if count == 100:
                break
            follow(part, match.end(), 0)
    seen = 0
    while pending and seen < 300:
        action, depth = pending.pop()
        seen += 1
        # An inline action ends with its dictionary; a referenced one is its whole object.
        own = action.split(b">>", 1)[0] if action.lstrip().startswith(b"<<") else action[:2000]
        if LAUNCH.search(own):
            return "starts a program"
        if SCRIPT.search(own):
            return "runs a script"
        if depth < 4:
            for count, match in enumerate(NEXT.finditer(action[:4000])):
                if count == 20:
                    break
                follow(action, match.end(), depth + 1)
    return ""


def _scripts(document: _Document, data: bytes) -> List[str]:
    found: List[str] = []
    known = set()
    tried = 0
    for part in document.structure:
        for match in JS_VALUE.finditer(part):
            tried += 1
            if len(found) >= MOST_SCRIPTS or tried > 2000:
                document.problems.add("more scripts than the limit")
                return found
            reference = REFERENCE.match(part, match.end())
            if reference:
                number = int(reference.group(1))
                value = document.streams.get(number)
                holder = document.objects.get(number, b"").strip()
                if value is None and number in document.plain and STREAM.search(holder):
                    start, end = document.plain[number]
                    value = data[start : min(end, start + MOST_TEXT)].rstrip(b"\r\n")
                elif value is None:
                    value = document.string(holder, 0) if holder else None
            else:
                value = document.string(part, match.end())
            if value:
                text = decoded(value[:MOST_TEXT]).replace("\r", "\n")
                if text not in known:
                    known.add(text)
                    found.append(text)
    return found


def _values(document: _Document, pattern) -> List[str]:
    found: List[str] = []
    for part in document.structure:
        for match in pattern.finditer(part):
            value = document.string(part, match.end())
            if value:
                found.append(decoded(value[:2000]).strip("\x00"))
            if len(found) >= MOST_VALUES or document.strings > MOST_STRINGS:
                document.problems.add("more names and addresses than the limit")
                return found
    return found


def _dangerous(address: str) -> bool:
    lower = address.lower().strip()
    if lower.startswith(("javascript:", "file:", "\\\\", "ms-msdt:", "search-ms:")):
        return True
    try:
        parts = urllib.parse.urlsplit(lower)
    except ValueError:
        return False
    # Only the path names a file; "example.com" is not a program.
    return parts.scheme in ("http", "https", "ftp") and parts.path.endswith(FETCHED)


def inspect(data: bytes, path: str, coverage: Coverage, notes: List[Finding]) -> List[Source]:
    document = _parse(data)
    coverage.analyzed += 1
    def holds(pattern):
        return next(filter(None, (pattern.search(part) for part in document.structure)), None)

    if holds(re.compile(rb"/Encrypt" + END)):
        note(notes, "LS917", "medium", "Protected document whose content cannot be read", path, "PDF encryption")
        coverage.skip("encrypted document, content not read", path, incomplete=True)
    opening = _opens_with(document)
    scripts = _scripts(document, data)
    if opening:
        note(notes, "LS902", "high", "PDF %s as soon as it is opened" % opening, path, scripts[0][:120] if scripts else "")
    if scripts or holds(SCRIPT):
        note(notes, "LS901", "medium", "PDF contains a script", path, scripts[0][:120] if scripts else "")
    if holds(LAUNCH):
        note(notes, "LS903", "high", "PDF can start a program or open a file outside itself", path, "/Launch")
    if holds(EMBEDDED):
        names = _values(document, FILE_NAME)
        runnable = next((n for n in names if n.lower().rstrip(". ").endswith(RUNNABLE)), "")
        program = any(s.startswith(PROGRAMS) for s in document.streams.values()) or any(data.startswith(PROGRAMS, a) for a, _ in document.plain.values())
        note(notes, "LS904", "high" if runnable or program else "medium", "File attached inside a document", path, runnable or ", ".join(names[:3]))
    sent = holds(SENDS)
    if sent:
        note(notes, "LS905", "medium", "PDF sends data or opens another file (%s)" % sent.group(1).decode(), path)
    address = next((a for a in _values(document, URI) if _dangerous(a)), "")
    if address:
        note(notes, "LS905", "medium", "PDF link runs code, opens a local or network file or fetches a program", path, address)
    if document.disguised:
        note(notes, "LS906", "medium", "PDF spells an action name with escapes", path, document.disguised[0].decode("latin-1"))
    strings = re.findall(rb"\((?:\\.|[^\\()]){8,2000}\)", document.structure[-1][: 4 * 1024 * 1024])[:5000]
    spoken = "\n".join(document.drawn)[:MOST_TEXT] + "\n" + "\n".join(decoded(s[1:-1]) for s in strings)[:MOST_TEXT]
    addressed_to_assistant(spoken, path, notes)
    for problem in sorted(document.problems):
        coverage.skip("PDF read only in part: %s" % problem, path, incomplete=True)
    return [Source("%s#pdf-script-%d.js" % (path, number), text) for number, text in enumerate(scripts, 1)]
