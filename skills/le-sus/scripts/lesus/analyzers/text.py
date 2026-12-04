"""Hidden characters, hidden layout, obfuscation and download-and-run commands."""
import re
from typing import Iterator

from ..model import Finding, Source
from .common import CODE, PROSE, finding, matches

REORDERING = re.compile("[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]+")
# Zero-width characters are ordinary inside emoji and non-Latin scripts, so only
# runs that touch ASCII are flagged.
INVISIBLE = re.compile("[\u200b-\u200f\u2060-\u2064\ufeff\u3164\uffa0]+")
PADDING = re.compile(r"\S[ \t]{80,}(?=\S)[^\n]{0,80}")
BLANK_RUN = re.compile(r"\n(?:[ \t\r]*\n){200,}[^\n]{0,80}")
DOWNLOAD_RUN = re.compile(
    r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"
    r"|\bpowershell(?:\.exe)?\b[^\n]{0,80}\s-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}"
    r"|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{0,200}\|\s*(?:iex|Invoke-Expression)\b",
    re.I,
)
DECODE_RUN = re.compile(
    r"(?:\beval|\bnew\s+Function|\bFunction|\bexec)\s*\([^\n]{0,120}?(?:atob\s*\(|b64decode|['\"]base64['\"]|fromCharCode)"
    r"|\bFunction\s*\(\s*['\"]require['\"]"
)
OBFUSCATED = re.compile(r"\b_0x[0-9a-f]{4,}\b")
BLOB = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{800,}={0,2}")
DYNAMIC = re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(|\bchild_process\b|\bos\.system\s*\(|\bsubprocess\.")


def _plain(character: str) -> bool:
    return " " <= character <= "~"


def _invisible(source: Source) -> Iterator[Finding]:
    found = 0
    for match in INVISIBLE.finditer(source.text):
        before = source.text[max(match.start() - 1, 0) : match.start()]
        after = source.text[match.end() : match.end() + 1]
        if (before and _plain(before)) or (after and _plain(after)):
            yield finding(source, "LS102", "medium", "Invisible characters next to plain text", match.start(), match.group(0)[:20])
            found += 1
            if found == 3:
                return


def analyze(source: Source) -> Iterator[Finding]:
    is_code = source.name.endswith(CODE)
    body = source.text[1:] if source.text.startswith("\ufeff") else source.text
    shifted = Source(source.path, body)
    yield from matches(shifted, REORDERING, "LS101", "high", "Characters that reorder or hide text")
    yield from _invisible(shifted)
    runs_itself = is_code or source.name.endswith(".json")
    yield from matches(source, PADDING, "LS103", "high" if runs_itself else "medium", "Content pushed far off screen by whitespace")
    yield from matches(source, BLANK_RUN, "LS104", "medium", "Content hidden below a very long run of blank lines")
    severity = "medium" if source.name.endswith(PROSE) else "high"
    yield from matches(source, DOWNLOAD_RUN, "LS105", severity, "Downloads something and runs it")
    yield from matches(source, DECODE_RUN, "LS106", "high", "Decodes data and executes it")
    if len(OBFUSCATED.findall(source.text)) >= 10:
        yield from matches(source, OBFUSCATED, "LS107", "high", "Obfuscator-style identifiers", limit=1)
    if is_code:
        for match in list(BLOB.finditer(source.text))[:3]:
            yield finding(source, "LS108", "medium", "Long encoded blob inside code", match.start(), match.group(0))
        yield from matches(source, DYNAMIC, "LS109", "low", "Runs commands or builds code at runtime")
