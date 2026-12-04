import re
from dataclasses import dataclass, field
from typing import Dict, List

SEVERITIES = ("high", "medium", "low", "info")
EVIDENCE_LIMIT = 160


MASK = "********"
KNOWN_SECRETS = re.compile(
    r"\b(?:npm_[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}"
    r"|sk-[A-Za-z0-9_-]{16,}|xox[abprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+)"
)
# Each keeps the first group and hides what follows it.
LABELLED_SECRETS = (
    re.compile(r"(\b[A-Za-z][\w+.-]{0,30}://)[^/\s'\"<>]{1,300}@"),
    re.compile(r"(\b(?:Bearer|Basic)\s+)[A-Za-z0-9+/=._~-]{8,}", re.I),
    re.compile(
        r"((?:token|secret|passwd|password|api[_-]?key|_auth|authorization|credential)[\w-]{0,20}[\"']?(?:\s*[:=]\s*|\s+(?=[\w+/=.-]{12}))"
        r"[\"']?(?!(?:Bearer|Basic)\b|\$|\*))[^\s'\",;&|}]{6,}",
        re.I,
    ),
)
# Characters that pass isprintable() yet show nothing.
UNSEEN = re.compile("[\u115f\u1160\u3164\uffa0\ufe00-\ufe0f\U000e0100-\U000e01ef]")


def redact(text: str) -> str:
    text = KNOWN_SECRETS.sub(lambda m: m.group(0)[:4] + MASK, text)
    for pattern in LABELLED_SECRETS:
        text = pattern.sub(lambda m: m.group(1) + MASK + ("@" if m.group(0).endswith("@") else ""), text)
    return text


def printable(text: str, limit: int = EVIDENCE_LIMIT) -> str:
    """Make untrusted text safe to show to a terminal, a Markdown page or a model."""
    # Redact before cutting, so a cut cannot leave half a secret unrecognised.
    flat = redact(" ".join(text[: limit * 8].split()))
    shown = "".join(c if c.isprintable() and not UNSEEN.match(c) else "<U+%04X>" % ord(c) for c in flat).replace("`", "'")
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

    @property
    def code_name(self) -> str:
        """The name, with a suffix borrowed from the shebang when a script has none."""
        name = self.name
        if "." not in name.lstrip(".") and self.text.startswith("#!"):
            first = self.text[:200].split("\n", 1)[0]
            for word, suffix in (("node", ".js"), ("deno", ".ts"), ("bun", ".js"), ("python", ".py"), ("sh", ".sh"), ("ruby", ".rb")):
                if word in first:
                    return name + suffix
        return name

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
