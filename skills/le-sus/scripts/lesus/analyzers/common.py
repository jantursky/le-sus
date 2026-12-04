import json
import re
from typing import Iterator, Optional, Pattern

from ..model import Finding, Source, printable

CODE = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".py", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".rb", ".php", ".vbs", ".vba", ".hta")
PROSE = (".md", ".mdx", ".txt", ".rst")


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
    # Unterminated strings and comments are consumed whole, which keeps this linear.
    stripped = re.sub(r'("(?:\\.|[^"\\\n])*"?)|//[^\n]*|/\*(?:[^*]|\*(?!/))*(?:\*/)?', lambda m: m.group(1) or "", text)
    stripped = re.sub(r",(\s*[}\]])", r"\1", stripped)
    try:
        return json.loads(stripped)
    except (ValueError, RecursionError):
        return None
