from dataclasses import dataclass, field
from typing import Dict, List

SEVERITIES = ("high", "medium", "low", "info")
EVIDENCE_LIMIT = 160


def printable(text: str, limit: int = EVIDENCE_LIMIT) -> str:
    """Make untrusted text safe to show to a terminal, a Markdown page or a model."""
    flat = " ".join(text[: limit * 2].split())
    shown = "".join(c if c.isprintable() else "<U+%04X>" % ord(c) for c in flat).replace("`", "'")
    return shown if len(shown) <= limit else shown[:limit] + "..."


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    title: str
    path: str
    line: int = 0
    evidence: str = ""


@dataclass
class Coverage:
    analyzed: int = 0
    skipped: Dict[str, List[str]] = field(default_factory=dict)
    incomplete: bool = False
    online: str = "not requested"

    def skip(self, reason: str, path: str, incomplete: bool = False) -> None:
        self.skipped.setdefault(reason, []).append(path)
        self.incomplete = self.incomplete or incomplete


@dataclass(frozen=True)
class Source:
    """One text file taken from the target, held in memory."""

    path: str
    text: str

    @property
    def name(self) -> str:
        return self.path.rsplit("/", 1)[-1].lower()

    def line_of(self, offset: int) -> int:
        return self.text.count("\n", 0, offset) + 1


def verdict(findings: List[Finding], coverage: Coverage) -> str:
    found = {f.severity for f in findings}
    if "high" in found:
        return "HIGH-RISK INDICATORS"
    if "medium" in found:
        return "NEEDS REVIEW"
    if coverage.incomplete or not coverage.analyzed:
        return "INCOMPLETE"
    return "NO KNOWN INDICATORS"


EXIT_CODES = {"NO KNOWN INDICATORS": 0, "NEEDS REVIEW": 1, "HIGH-RISK INDICATORS": 2, "INCOMPLETE": 3}
