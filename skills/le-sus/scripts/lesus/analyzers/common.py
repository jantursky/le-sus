import json
import re
from typing import Iterator, Optional, Pattern

from ..model import FULL_TEXT, Finding, Source, printable

CODE = (".rs", ".go", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".py", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".rb", ".php", ".vbs", ".vba", ".hta")
PROSE = (".md", ".mdx", ".txt", ".rst")


def says(text: str, words) -> bool:
    """Whether any of these appears. Far cheaper than a pattern, so it is asked first.

    The words must be such that the pattern cannot match without one of them.
    """
    return any(word in text for word in words)


def may_say(text: str, words) -> bool:
    """The same before a pattern that ignores case. Outside ASCII some letters match ones they do not
    lower to, so there the pattern is always asked.
    """
    return not text.isascii() or says(text.lower(), words)


def finding(source: Source, rule: str, severity: str, title: str, offset: Optional[int] = None, evidence: str = "") -> Finding:
    line = 0 if offset is None else source.line_of(offset)
    return Finding(rule, severity, title, source.path, line, printable(evidence))


def matches(source: Source, pattern: Pattern, rule: str, severity: str, title: str, limit: int = 3) -> Iterator[Finding]:
    for count, match in enumerate(pattern.finditer(source.text)):
        if count == limit:
            return
        yield finding(source, rule, severity, title, match.start(), match.group(0))


def load_json(text: str):
    """Parse JSON, tolerating the comments and trailing commas editor configs allow."""
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        pass
    # Only configurations are written that loosely, and they are small.
    if len(text) > FULL_TEXT:
        return None
    # Unterminated strings and comments are consumed whole, and nothing repeats a group per character.
    stripped = re.sub(r'("[^"\\\n]*(?:\\.[^"\\\n]*)*"?)|//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)', lambda m: m.group(1) or "", text)
    stripped = re.sub(r",(\s*[}\]])", r"\1", stripped)
    try:
        return json.loads(stripped)
    except (ValueError, RecursionError):
        return None
