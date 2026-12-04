"""Rich Text Format: embedded objects, remote templates and DDE fields. The text itself is read like any other."""
import re
from typing import List

from ..model import Coverage, Finding, Source
from .common import addressed_to_assistant, note, remote

HEXED = re.compile(r"\\'([0-9a-fA-F]{2})")
UNICODE = re.compile(r"\\u(-?\d{1,7}) ?(?:\?|\\'[0-9a-fA-F]{2})?")
TEMPLATE = re.compile(r"\\\*\\template(?![a-z])\s*([^{}]{1,400})")
CONTROL = re.compile(r"\\[a-z]{1,32}-?\d{0,10} ?|\\\*|[{}\r\n]")
DDE = re.compile(r"\bDDEAUTO\b|\x01\s*DDE\b", re.I)


def _character(code: int) -> str:
    return chr(code % 65536)


def inspect(data: bytes, path: str, coverage: Coverage, notes: List[Finding]) -> List[Source]:
    text = data.decode("latin-1")
    if b"\x00" in data:
        coverage.analyzed += 1
    if "\\objdata" in text:
        automatic = "\\objupdate" in text or "\\objautlink" in text
        note(notes, "LS904", "high" if automatic else "medium", "Object embedded in a document" + (", updated on opening" if automatic else ""), path, "\\objdata")
    # Characters may be written as escapes anywhere, including inside an address.
    spelled = UNICODE.sub(lambda m: _character(int(m.group(1))), HEXED.sub(lambda m: chr(int(m.group(1), 16)), text))
    for match in TEMPLATE.finditer(spelled):
        target = match.group(1).strip().replace("\\\\", "\\")
        if remote(target):
            note(notes, "LS914", "high", "Document loads a template or object from elsewhere (template)", path, target)
            break
    plain = CONTROL.sub("", spelled.replace("\\fldinst", "\x01"))
    if DDE.search(plain):
        note(notes, "LS915", "high", "Document starts a program through a DDE field", path, "DDE")
    addressed_to_assistant(plain, path, notes)
    return []
