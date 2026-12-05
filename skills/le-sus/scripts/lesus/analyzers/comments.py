"""Whether a place in a script lies in a comment, answered with yes only when that is certain.

Only the comments a file opens with are recognized. Past the first line of anything else, a sign of a
comment may stand in a string, a here-document or a pattern, and telling that apart for certain takes a
reader of the whole language.
"""
import re
from typing import List, Optional, Tuple

SHELL = (".sh", ".bash", ".zsh")
POWERSHELL = (".ps1",)
PYTHON = (".py",)
JAVASCRIPT = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")

# Ends of lines that are not counted here: a lone carriage return and the Unicode separators.
OTHER_BREAK = re.compile("\r(?!\n|\\Z)|[\u2028\u2029]")
# What could open something that reaches past its line.
OPENS = re.compile(r"[\"'`\\]|<<|\$\(|\$\{")
# A Python file in an unusual encoding does not say what it seems to.
CODING = re.compile(r"\A(?:[^\n]*\n)?[ \t\f]*#[^\n]*?coding[:=][ \t]*([-\w.]+)")
PLAIN_CODING = re.compile(r"(?:utf-?8(?:-\w+)?|(?:us-)?ascii|latin-?1|iso-?8859-\d+|cp125\d)\Z", re.I)


def commented(text: str, start: int, end: int, extension: str, known: Optional[dict] = None) -> bool:
    """True when `text[start:end]` is one piece of the comments a file of this kind opens with.

    `known` keeps those comments between questions about one text.
    """
    known = {} if known is None else known
    if "spans" not in known:
        known["spans"] = _opening(text, extension)
    return any(low <= start and end <= high for low, high in known["spans"])


def _opening(text: str, extension: str) -> List[Tuple[int, int]]:
    """Where the comments stand that come before anything else in the file."""
    if extension in SHELL:
        line_sign, block = "#", None
    elif extension in POWERSHELL:
        line_sign, block = "#", ("<#", "#>")
    elif extension in PYTHON:
        line_sign, block = "#", None
        coding = CODING.match(text)
        if coding and not PLAIN_CODING.match(coding.group(1)):
            return []
    elif extension in JAVASCRIPT:
        line_sign, block = "//", ("/*", "*/")
    else:
        return []
    spans: List[Tuple[int, int]] = []
    at = 1 if text.startswith("\ufeff") else 0
    first = True
    while at < len(text):
        stop = text.find("\n", at)
        stop = len(text) if stop < 0 else stop
        line = text[at:stop]
        said = line.lstrip(" \t")
        begins = stop - len(said)
        if block and said.startswith(block[0]):
            close = text.find(block[1], begins + 2)
            if close < 0:
                return spans
            stop = text.find("\n", close)
            stop = len(text) if stop < 0 else stop
            if OTHER_BREAK.search(text, begins, stop) or text[close + 2 : stop].strip(" \t\r"):
                return spans
            spans.append((begins, close + 2))
        elif OTHER_BREAK.search(line):
            return spans
        elif first and extension in SHELL and said.startswith("#"):
            # A shell takes a byte order mark, which is gone by now, for part of a word, so the first
            # line may not be the comment it looks like.
            if OPENS.search(line):
                return spans
        elif first and said.startswith("#!"):
            pass
        elif said.startswith(line_sign):
            spans.append((begins, stop))
        elif said.strip("\r"):
            return spans
        at, first = stop + 1, False
    return spans
