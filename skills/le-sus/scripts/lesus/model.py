import hashlib
import re
from dataclasses import dataclass, field
from typing import Dict, List, Set

SEVERITIES = ("high", "medium", "low", "info")
EVIDENCE_LIMIT = 160


MASK = "********"
# Read up to a larger size than other text: the dependency rules and online checks live on them.
LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
# Up to this size every rule reads a text. A larger lockfile gets only those whose cost grows with its length.
FULL_TEXT = 2 * 1024 * 1024
KNOWN_SECRETS = re.compile(
    r"\b(?:npm_[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}"
    r"|sk-(?:ant|proj)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+)"
)
LABEL = r"(?:token|secret|passwd|password|passphrase|api[_-]?key|private[_-]?key|_auth|authorization|credential|(?<=[_-])pass|(?<=[_-])pwd)"
FLAG = r"--?(?:[\w-]{0,20}-)?(?:token|secret|password|passwd|api[_-]?key|pat|auth-key)"
# Each keeps the first group and hides what follows it.
LABELLED_SECRETS = (
    # Credentials in an address. A "?" or "#" ends the host, so neither may be swallowed.
    re.compile(r"(\b[A-Za-z][\w+.-]{0,30}://)[^/?#\s'\"<>]{1,300}@"),
    re.compile(r"(\b[A-Za-z][\w+.-]{0,30}://)[^/?#\s:@'\"<>]{1,100}:(?!\d{1,5}/)[^?#\s@'\"<>]{1,200}@"),
    re.compile(r"(hooks\.slack\.com/services/|discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot)[\w/:-]{10,}"),
    re.compile(r"(\s(?:-u|--user)[ =]?[\"']?[^\s:'\"]{1,80}:)[^\s'\"]{3,}"),
    re.compile(r"(\b(?:Bearer|Basic)\s+)[A-Za-z0-9+/=._~-]{8,}", re.I),
    # Quoted values are hidden up to the closing quote, whatever they contain.
    re.compile(r"(" + LABEL + r"[\w-]{0,20}[\"']?\s*[:=]\s*([\"']))(?!\$|\*|(?:Bearer|Basic)\b)(?:(?!\2)[^\n]){4,300}", re.I),
    re.compile(r"(" + LABEL + r"[\w-]{0,20}\s*=\s*)(?!\$|\*|[\w.]*\()[^\s'\",;&|()}]{6,}", re.I),
    # After a colon only something that looks generated is hidden; prose follows colons too.
    re.compile(r"(" + LABEL + r"[\w-]{0,20}[\"']?\s*:\s*)(?=[^\s'\",;&|()}]{0,80}\d|[^\s'\",;&|()}]{20})(?!\$|\*)[^\s'\",;&|()}]{8,}", re.I),
    re.compile(r"((?<![\w-])" + FLAG + r"[ =]+[\"']?)(?!\$|\*|-)[^\s'\",;&|]{6,}", re.I),
)
# Characters that pass isprintable() yet show nothing.
UNSEEN = re.compile("[\u115f\u1160\u3164\uffa0\ufe00-\ufe0f\U000e0100-\U000e01ef]")


def _hide(match) -> str:
    return match.group(1) + MASK + ("@" if match.group(0).endswith("@") else "")


def redact(text: str) -> str:
    text = KNOWN_SECRETS.sub(lambda m: m.group(0)[:4] + MASK, text)
    for pattern in LABELLED_SECRETS:
        text = pattern.sub(_hide, text)
    return text


def printable(text: str, limit: int = EVIDENCE_LIMIT, secrets: bool = True) -> str:
    """Make untrusted text safe to show to a terminal, a Markdown page or a model."""
    # Redact before cutting, so a cut cannot leave half a secret unrecognised.
    flat = " ".join(text[: limit * 8].split())
    if secrets:
        flat = redact(flat)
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
    # Only set when a package version is compared with an earlier one.
    new: bool = False


@dataclass
class Coverage:
    analyzed: int = 0
    skipped: Dict[str, List[str]] = field(default_factory=dict)
    incomplete: bool = False
    online: str = "not requested"
    # For each path a finding can carry, one digest of all the content read for it, in order and with repeats,
    # so that a baseline can tell whether anything changed. Not part of any report.
    digests: Dict[str, str] = field(default_factory=dict, repr=False)
    # Files in a language of build hooks that fetch or decode something. Not part of any report either.
    fetching: Dict[str, Set[str]] = field(default_factory=dict, repr=False)

    def skip(self, reason: str, path: str, incomplete: bool = False) -> None:
        self.skipped.setdefault(reason, []).append(path)
        self.incomplete = self.incomplete or incomplete

    def remember(self, path: str, content: str) -> None:
        """`content` is a digest of what a finding on this path rests on."""
        self.digests[path] = hashlib.sha256((self.digests.get(path, "") + content).encode("utf-8", errors="surrogatepass")).hexdigest()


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
