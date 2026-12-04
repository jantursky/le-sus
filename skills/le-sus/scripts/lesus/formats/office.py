"""Office documents, both the zip kind (docx, xlsx, pptx) and the older compound kind (doc, xls, ppt)."""
import html
import io
import re
import struct
import zipfile
from typing import List, Optional, Tuple

from ..model import Coverage, Finding, Source
from . import vba
from .common import MAX_PART, MAX_UNPACKED, PROGRAMS, RUNNABLE, addressed_to_assistant, inflate, note, remote

COMPOUND = vba.COMPOUND
EXTENSIONS = (".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm", ".xlsb", ".xltx", ".xltm", ".xlam", ".pptx", ".pptm", ".ppsx", ".ppsm",
              ".potx", ".potm", ".ppam", ".vsdx", ".vsdm")
LAYOUT = ("word/", "xl/", "ppt/", "visio/")
MOST_MEMBERS = 3000
MOST_TEXT = 1024 * 1024
# Documents carry documents, such as the workbook behind a chart.
MOST_DEPTH = 2
# Parts that are pictures, sound or fonts under names nothing runs.
INERT = (".fntdata", ".dat", ".emf", ".wmf", ".tif", ".tiff", ".wdp", ".odttf", ".ttf", ".otf", ".mp3", ".mp4", ".m4a", ".wav", ".avi", ".mov", ".ico")
# A ">" inside a quoted value does not end the element.
RELATIONSHIP = re.compile(r"<(?:\w+:)?Relationship\b(?:[^<>\"']|\"[^\"<]{0,4000}\"|'[^'<]{0,4000}'){0,4000}>")
ATTRIBUTE = re.compile(r"\b(Type|Target|TargetMode)\s*=\s*(\"[^\"]*\"|'[^']*')")
# Relationships through which Office fetches and uses what it finds elsewhere.
LOADS = ("attachedtemplate", "oleobject", "frame", "subdocument", "externallinkpath", "externallink", "package", "control", "webextension")
INSTRUCTION = re.compile(r"<w:fldChar\b[^<>]{0,400}?\bw:fldCharType\s*=\s*[\"'](begin|separate|end)|<w:(?:instrText|delInstrText)\b[^<>]{0,400}>([^<]*)<"
                         r"|<w:fldSimple\b[^<>]{0,400}?\bw:instr\s*=\s*\"([^\"<]{0,2000})\"")
DDE = re.compile(r"(?:^|[\s{}\"=])DDE(?:AUTO)?\b", re.I)
FORMULA = re.compile(r"<f\b[^<>]{0,400}>([^<]{0,2000})</f>|<definedName\b[^<>]{0,400}>([^<]{0,2000})</definedName>")
COMMAND = re.compile(r"\b(?:cmd|powershell|mshta|msexcel|rundll32|regsvr32|certutil)(?:\.exe)?['\"]?\s*\|", re.I)
PARAGRAPH = re.compile(r"</(?:w:p|a:p|si|c|text:p)>|<w:(?:br|tab)\b[^<>]{0,400}>")
TAG = re.compile(r"<[^<>]{0,4000}>")
SPOKEN = re.compile(r"^(?:word/(?:document|header\d*|footer\d*|footnotes|endnotes|comments)|xl/(?:sharedstrings|comments\d*)|xl/worksheets/[^/]+"
                    r"|ppt/(?:slides|notesslides|comments)/[^/]+|docprops/(?:core|custom|app))\.xml$")
AUTORUN = re.compile(
    r"^[ \t]*(?:(?:public|private|friend|static)[ \t]+)*(?:sub|function)[ \t]+"
    r"(auto_?open|auto_?exec|auto_?close|auto_?new|autoexit|document_(?:open|close|new)|workbook_(?:open|activate|beforeclose|beforesave)"
    r"|presentation_open|app_documentopen|\w+_(?:layout|painted|documentcomplete|mousehover))\b",
    re.I | re.M,
)
POWER = re.compile(
    r"\b(wscript\.shell|shell\.application|powershell|cmd(?:\.exe)?[ \t]+/[ck]|urldownloadtofile\w*|msxml2\.(?:server)?xmlhttp|microsoft\.xmlhttp"
    r"|winhttp\.winhttprequest\S*|adodb\.stream|shellexecute\w*|virtualalloc\w*|createthread|createremotethread|rtlmovememory|mshta|certutil"
    r"|bitsadmin|win32_process|executeexcel4macro|macscript|appletscripttask|regwrite|vbproject\.vbcomponents)\b"
    r"|^[ \t]*(?:(?:public|private)[ \t]+)?(declare[ \t]+(?:ptrsafe[ \t]+)?(?:function|sub)[ \t]+\w+[ \t]+lib)\b",
    re.I | re.M,
)
# The bare statement, looked for outside quoted text.
SHELL = re.compile(r"(?<![.\w])(shell)(?=[ \t]*\(|[ \t]+[\"\w])(?![ \t]+(?:as\b|=))", re.I)
QUOTED = re.compile(r'"[^"\n]*"')
COMMENT = re.compile(r"(?m)^[ \t]*(?:'|rem[ \t]).*$", re.I)
BUILT = re.compile(r"\bchrw?\$?\s*\(\s*([^()\n]{0,40})", re.I)
REVERSED = re.compile(r"\bstrreverse\s*\(|\bcallbyname\s*\(|\b(?:createobject|getobject)\s*\(\s*(?![\"\s),])", re.I)


def is_package(data: bytes, name: str) -> bool:
    if name.endswith(EXTENSIONS):
        return True
    if b"[Content_Types].xml" not in data:
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return has_layout(archive.namelist())
    except Exception:  # not readable as a zip after all
        return False


def has_layout(names: List[str]) -> bool:
    lowered = [n.lower() for n in names]
    return "[content_types].xml" in lowered and any(n.startswith(LAYOUT) for n in lowered)


def _macros(compound: vba.Compound, path: str, coverage: Coverage, notes: List[Finding]) -> List[Source]:
    present, modules, complete = vba.macros(compound)
    if not present:
        return []
    note(notes, "LS911", "medium", "Document carries macros", path, ", ".join(name for name, _ in modules[:8]))
    if not complete:
        coverage.skip("macro code could not be read in full", path, incomplete=True)
    code = "\n".join(source for _, source in modules)
    # Line continuations join what a pattern needs to see together.
    joined = COMMENT.sub("", re.sub(r"[ \t]_\r?\n", " ", code))
    autorun = AUTORUN.search(joined)
    power = POWER.search(joined) or SHELL.search(QUOTED.sub('""', joined))
    disguised = REVERSED.search(joined) or _spelled(joined)
    reason = next((g for g in power.groups() if g), "") if power else ("names built while running" if disguised else "")
    if autorun and (power or disguised):
        note(notes, "LS912", "high", "Macro runs on its own and can run programs or reach the network", path, "%s, %s" % (autorun.group(1), reason))
    elif power or disguised:
        note(notes, "LS913", "medium", "Macro can run programs or reach the network", path, reason)
    return [Source("%s#macro-%d-%s.vba" % (path, number, re.sub(r"[^\w.-]", "_", name)[:60]), source.replace("\r\n", "\n"))
            for number, (name, source) in enumerate(modules, 1)]


def _spelled(code: str) -> bool:
    """Whether text is put together character by character; a line break written as Chr(10) is not that."""
    arguments = [a.strip() for a in BUILT.findall(code)]
    letters = [int(a) for a in arguments if a.isdigit() and len(a) < 4 and 33 <= int(a) < 127]
    worked_out = sum(not a.isdigit() for a in arguments)
    return (len(letters) >= 15 and len(set(letters)) >= 6) or worked_out >= 15


def _excel4(book: bytes) -> Tuple[str, bool, str]:
    """The name of an old style macro sheet in a binary workbook, and whether the workbook is locked."""
    position, locked, link = 0, False, ""
    for _ in range(100000):
        if position + 4 > len(book):
            break
        record, size = struct.unpack_from("<HH", book, position)
        body = book[position + 4 : position + 4 + size]
        position += 4 + size
        if record == 0x01AE and len(body) > 5 and body[:2] == b"\x00\x00":
            wide = body[4] & 1
            address = body[5 : 5 + struct.unpack_from("<H", body, 2)[0] * (2 if wide else 1)].decode("utf-16-le" if wide else "latin-1", errors="replace")
            # A link naming a program and a topic, separated by this character, is DDE.
            if "\x03" in address[1:] and not address.startswith("\x01"):
                link = address.replace("\x03", "|")
        elif record == 0x002F:
            locked = True
        elif record == 0x0085 and len(body) >= 8 and body[5] == 1:
            return body[8 : 8 + body[6] * (2 if body[7] & 1 else 1)].decode("utf-16-le" if body[7] & 1 else "latin-1", errors="replace"), locked, link
        elif record == 0x000A:
            break
    return "", locked, link


def _slides(stream: bytes) -> Tuple[List[bytes], bool]:
    """Compound files stored, compressed, among the records of a presentation, and whether all were reached."""
    found: List[bytes] = []
    position, room, whole = 0, MAX_UNPACKED, True
    for _ in range(200000):
        if position + 8 > len(stream):
            return found, whole
        first, kind, size = struct.unpack_from("<HHI", stream, position)
        position += 8
        if first & 0x0F == 0x0F:
            # A container: its records follow directly.
            continue
        body = stream[position : position + size]
        position += size
        if kind == 0x1011:
            if first >> 4 == 1:
                body, complete = inflate(body[4:], min(room, MAX_PART)) if room > 0 else (b"", False)
                room -= len(body)
                whole = whole and complete
            if body.startswith(COMPOUND):
                found.append(body)
    return found, False


def _attached(native: bytes) -> str:
    """The file name inside an "Ole10Native" package."""
    return native[6:600].split(b"\x00", 1)[0].decode("latin-1")


FIELD = re.compile("\x13[ \t]*(?:\x00)?DDE(?:AUTO)?\\b|DDEAUTO\\b", re.I)


def inspect_compound(data: bytes, path: str, coverage: Coverage, notes: List[Finding], spent: Optional[List[int]] = None) -> List[Source]:
    spent = [0] if spent is None else spent
    compound = vba.Compound(data, spent)
    names = {p.lower(): p for p in compound.streams}
    sources = _macros(compound, path, coverage, notes)
    known = bool(sources) or any(p.endswith("_vba_project") for p in names)
    if "encryptedpackage" in names:
        known = True
        note(notes, "LS917", "medium", "Protected document whose content cannot be read", path, "password protected Office file")
        coverage.skip("encrypted document, content not read", path, incomplete=True)
    for lower, original in sorted(names.items()):
        short = lower.rsplit("/", 1)[-1]
        if short == "\x01ole10native":
            known = True
            native = compound.read(original)
            name = _attached(native)
            runnable = name.lower().rstrip(". ").endswith(RUNNABLE)
            note(notes, "LS904", "high" if runnable else "medium", "File attached inside a document", path, name)
        elif short in ("workbook", "book"):
            known = True
            sheet, locked, link = _excel4(compound.read(original))
            if link:
                note(notes, "LS915", "high", "Document starts a program through a DDE link", path, link)
            if sheet:
                note(notes, "LS916", "high", "Excel 4 macro sheet, which can run commands", path, sheet)
            if locked:
                note(notes, "LS917", "medium", "Protected document whose content cannot be read", path, "encrypted workbook")
                coverage.skip("encrypted document, content not read", path, incomplete=True)
        elif short == "worddocument":
            known = True
            body = compound.read(original)
            # A field begins with this character, whether the text is stored in one byte or two.
            if any(FIELD.search(text) for text in (body.decode("latin-1"), body.decode("utf-16-le", "replace"), body[1:].decode("utf-16-le", "replace"))):
                note(notes, "LS915", "high", "Document starts a program through a DDE field", path, "DDE")
        elif short == "powerpoint document":
            known = True
            storages, whole = _slides(compound.read(original))
            if not whole:
                coverage.skip("presentation read only in part", path, incomplete=True)
            for storage in storages[:20]:
                inner = vba.Compound(storage, spent)
                found = _macros(inner, path, coverage, notes)
                sources.extend(found)
                if not found:
                    note(notes, "LS904", "medium", "Object embedded in a document", path, ", ".join(sorted(inner.streams)[:3]))
                    coverage.skip("embedded object, not analyzed", path, incomplete=True)
        elif short == "__properties_version1.0":
            known = True
        elif short == "__substg1.0_37010102":
            # A file attached to a saved message.
            folder = lower[: -len(short)]
            title = next((compound.read(names[folder + "__substg1.0_" + tag]).decode(codec, "replace").strip("\x00")
                          for tag, codec in (("3707001f", "utf-16-le"), ("3707001e", "latin-1"), ("3704001f", "utf-16-le"), ("3704001e", "latin-1"))
                          if folder + "__substg1.0_" + tag in names), "")
            program = title.lower().rstrip(". ").endswith(RUNNABLE) or compound.read(original).startswith(PROGRAMS)
            note(notes, "LS904", "high" if program else "medium", "File attached to a message", path, title)
            coverage.skip("attachment of a message, not analyzed; save and scan it on its own", path, incomplete=True)
    if compound.broken:
        coverage.skip("document read only in part", path, incomplete=True)
    if known:
        coverage.analyzed += 1
    else:
        coverage.skip("compound file of an unknown kind, not analyzed", path, incomplete=True)
    return sources


PLAIN = re.compile(r"[a-z0-9]{1,40}")


def _relationships(part: str, text: str, path: str, notes: List[Finding]) -> None:
    for element in RELATIONSHIP.findall(text):
        values = {key: html.unescape(value[1:-1]) for key, value in ATTRIBUTE.findall(element)}
        if values.get("TargetMode", "").lower() != "external":
            continue
        kind = values.get("Type", "").rstrip("/").rsplit("/", 1)[-1].lower()
        target = values.get("Target", "")
        if kind == "hyperlink" or not remote(target):
            continue
        # The document's author wrote it, so only a plain word may go into a title.
        label = kind if PLAIN.fullmatch(kind) else "unusual relationship type"
        if kind in LOADS:
            severity = "medium" if kind.startswith("externallink") else "high"
            note(notes, "LS914", severity, "Document loads a template or object from elsewhere (%s)" % label, path, target)
        else:
            note(notes, "LS914", "medium" if target.startswith(("\\\\", "file:")) else "low", "Document fetches content from elsewhere (%s)" % label, path, target)


def inspect_package(data: bytes, path: str, coverage: Coverage, notes: List[Finding]) -> List[Source]:
    coverage.analyzed += 1
    return _open(data, path, coverage, notes, [0, 0], 0)


def _open(data: bytes, path: str, coverage: Coverage, notes: List[Finding], used: List[int], depth: int) -> List[Source]:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return _package(archive, path, coverage, notes, used, depth)


def _uncommented(text: str) -> str:
    """Without XML comments, which may be put in the middle of a word."""
    pieces, position = [], 0
    while True:
        start = text.find("<!--", position)
        end = text.find("-->", start + 4) if start >= 0 else -1
        if end < 0:
            pieces.append(text[position:])
            return "".join(pieces)
        pieces.append(text[position:start])
        position = end + 3


def _fields(text: str) -> str:
    """The instructions of every field, one field apart from the next."""
    pieces = []
    for mark, instruction, simple in INSTRUCTION.findall(text.replace("<![CDATA[", "").replace("]]>", "")):
        pieces.append("\n" if mark else instruction if instruction else "\n%s\n" % simple)
    return html.unescape("".join(pieces))


def _package(archive: zipfile.ZipFile, path: str, coverage: Coverage, notes: List[Finding], used: List[int], depth: int) -> List[Source]:
    from . import images

    sources: List[Source] = []
    spoken: List[str] = []
    # Shared by every compound file in the document: what has been unpacked from them.
    spent = [used[1]]
    members = [i for i in archive.infolist() if not i.is_dir()]
    if len(members) > MOST_MEMBERS:
        coverage.skip("document has too many parts, the rest not read", path, incomplete=True)
    for item in members[:MOST_MEMBERS]:
        name = item.filename.replace("\\", "/")
        lower = name.lower()
        inside = path + "!" + name
        if item.file_size > MAX_PART or used[0] + item.file_size > MAX_UNPACKED:
            coverage.skip("part of a document larger than the limit", inside, incomplete=True)
            continue
        try:
            with archive.open(item) as handle:
                body = handle.read(MAX_PART)
        except Exception:  # encrypted, damaged or an unsupported method
            coverage.skip("part of a document could not be read", inside, incomplete=True)
            continue
        used[0] += len(body)
        if body.startswith(COMPOUND):
            if not lower.endswith("vbaproject.bin"):
                note(notes, "LS904", "medium", "Object embedded in a document", path, name)
            try:
                compound = vba.Compound(body, spent)
                if any(p.lower().endswith("_vba_project") or p.lower().endswith("vba/dir") for p in compound.streams):
                    sources.extend(_macros(compound, path, coverage, notes))
                else:
                    inspect_compound(body, inside, coverage, notes, spent)
            except (ValueError, struct.error):
                coverage.skip("part of a document could not be read", inside, incomplete=True)
            continue
        if body.startswith(PROGRAMS) or lower.endswith(RUNNABLE):
            note(notes, "LS904", "high", "Program or script packed inside a document", path, name)
            if not body.startswith(PROGRAMS):
                sources.append(Source(inside, body.decode("utf-8", errors="replace").replace("\x00", " ")))
            continue
        if body.startswith(b"PK") and is_package(body, lower):
            if depth < MOST_DEPTH:
                used[1] = spent[0]
                sources.extend(_open(body, inside, coverage, notes, used, depth + 1))
                spent[0] = used[1]
            else:
                coverage.skip("documents nested too deeply, not analyzed", inside, incomplete=True)
            continue
        if images.recognise(body, lower):
            sources.extend(images.inspect(body, inside, coverage, notes))
            continue
        if "/macrosheets/" in "/" + lower:
            note(notes, "LS916", "high", "Excel 4 macro sheet, which can run commands", path, name)
        if "/activex/" in "/" + lower and lower.endswith(".xml"):
            note(notes, "LS904", "medium", "ActiveX control embedded in a document", path, name)
        if not lower.endswith((".xml", ".rels", ".vml")):
            if lower.startswith("xl/") and lower.endswith(".bin") and "printersettings" not in lower:
                coverage.skip("binary workbook part, not analyzed", inside, incomplete=True)
            elif "embeddings/" in lower:
                note(notes, "LS904", "medium", "Object embedded in a document", path, name)
                coverage.skip("embedded object, not analyzed", inside, incomplete=True)
            elif (lower.endswith(INERT) and (not lower.endswith(".dat") or lower.startswith("[trash]/"))) or "printersettings" in lower:
                pass
            elif b"\x00" in body:
                coverage.skip("part of a document that is not an ordinary one, not analyzed", inside, incomplete=True)
            else:
                # Nothing Office puts there; read it as whatever it may be.
                sources.append(Source(inside, body.decode("utf-8", errors="replace")))
            continue
        text = _uncommented(body.decode("utf-16" if body[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", errors="replace"))
        if lower.endswith(".rels"):
            _relationships(name, text, path, notes)
            continue
        if lower.startswith("word/"):
            instructions = _fields(text)
            # Pieces on their own too, for instructions written without the marks that open a field.
            pieces = (html.unescape(i or s) for _, i, s in INSTRUCTION.findall(text))
            if DDE.search(instructions) or any(DDE.search(piece) for piece in pieces):
                note(notes, "LS915", "high", "Document starts a program through a DDE field", path, instructions.strip()[:150])
        elif lower.startswith("xl/"):
            if "<ddeLink" in text or ":ddeLink" in text:
                note(notes, "LS915", "high", "Document starts a program through a DDE link", path, name)
            for first, second in FORMULA.findall(text):
                formula = html.unescape(first or second)
                if COMMAND.search(formula):
                    note(notes, "LS915", "high", "Formula that starts a program", path, formula)
                    break
        if SPOKEN.match(lower):
            spoken.append(html.unescape(TAG.sub("", PARAGRAPH.sub(" ", text[: 2 * MOST_TEXT]))))
    addressed_to_assistant("\n".join(spoken)[:MOST_TEXT], path, notes)
    used[1] = spent[0]
    return sources
