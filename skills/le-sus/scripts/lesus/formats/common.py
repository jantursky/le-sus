import re
import urllib.parse
import zlib
from typing import List, Tuple

from ..analyzers import agents
from ..model import Finding, Source, printable

# The largest document or image that is read, and the most any one of them may unpack to.
MAX_BINARY = 12 * 1024 * 1024
MAX_PART = 8 * 1024 * 1024
MAX_UNPACKED = 48 * 1024 * 1024
# Extensions that start a program when someone opens the file.
RUNNABLE = (".exe", ".dll", ".scr", ".com", ".pif", ".msi", ".jar", ".app", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
            ".hta", ".lnk", ".reg", ".sh", ".command", ".scpt", ".iso", ".img", ".docm", ".xlsm", ".pptm")
PROGRAMS = (b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\x00asm")
SCHEMES = re.compile(r"^(?:https?|ftp|mhtml|ms-msdt|search-ms|smb|dav|webdav):", re.I)


def remote(target: str) -> bool:
    """Whether opening `target` reaches another machine or a handler that runs things."""
    text = urllib.parse.unquote(target).strip()
    if SCHEMES.match(text) or text.startswith(("\\\\", "//")):
        return True
    if not text.lower().startswith("file:"):
        return False
    rest = text[5:]
    path = rest.lstrip("/\\")
    lead = rest[: len(rest) - len(path)]
    if re.match(r"[A-Za-z][:|]", path):
        return False
    # "file://host/", "file:////host/" and "file:///\\\\host\\" name a host; "file:///home/" does not.
    if "\\" in lead or len(lead) >= 4:
        return True
    return len(lead) == 2 and not path.lower().startswith("localhost/")


def note(notes: List[Finding], rule: str, severity: str, title: str, path: str, evidence: str = "") -> None:
    notes.append(Finding(rule, severity, title, path, 0, printable(evidence)))


def addressed_to_assistant(text: str, path: str, notes: List[Finding]) -> None:
    """Documents and pictures are often handed to an assistant, which may read their text as orders."""
    for found in agents.injections(Source(path, text)):
        note(notes, "LS924", "medium", "Text in a document or image that tries to steer an AI assistant", path, found.evidence)
        return


def inflate(data: bytes, limit: int = MAX_PART) -> Tuple[bytes, bool]:
    """Decompress zlib data up to `limit`. The flag says whether everything came out."""
    engine = zlib.decompressobj()
    try:
        out = engine.decompress(data, limit)
    except zlib.error:
        return b"", False
    return out, engine.eof


def decoded(data: bytes) -> str:
    if data[:2] in (b"\xfe\xff", b"\xff\xfe"):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8", errors="replace")
