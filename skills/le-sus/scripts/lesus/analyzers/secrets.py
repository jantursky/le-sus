"""Credentials in the target. Values are always masked."""
import re
from typing import Iterator

from ..model import Finding, Source
from .common import finding, says

NPM_AUTH = re.compile(r"^[^\n#;]*:_(?:authToken|auth|password)[ \t]*=[ \t]*(?!\$\{)([^\s]+)", re.M)
REGISTRY = re.compile(r"^[ \t]*(?:@[\w.-]+:)?registry[ \t]*=[ \t]*(?!https://registry\.npmjs\.org/?[ \t\r]*$)(\S+)", re.M)
TOKENS = (
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("private key", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")),
)
# Without one of these words the token pattern of that name cannot match.
TOKEN_WORDS = {
    "npm token": ("npm_",),
    "GitHub token": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
    "AWS access key": ("AKIA",),
    "Google API key": ("AIza",),
    "private key": ("PRIVATE KEY",),
}


def mask(value: str) -> str:
    return value[:4] + "*" * 8


def analyze(source: Source) -> Iterator[Finding]:
    reported = set()
    if source.name.endswith("npmrc"):
        for match in list(NPM_AUTH.finditer(source.text))[:5]:
            reported.add(source.line_of(match.start()))
            yield finding(source, "LS201", "high", "Package manager config ships a credential; installs would authenticate as its owner", match.start(), mask(match.group(1)))
        for match in list(REGISTRY.finditer(source.text))[:5]:
            yield finding(source, "LS202", "medium", "Packages are fetched from a non-default registry", match.start(), match.group(1).split("@")[-1])
    for label, pattern in TOKENS:
        if not says(source.text, TOKEN_WORDS[label]):
            continue
        for match in list(pattern.finditer(source.text))[:3]:
            if source.line_of(match.start()) not in reported:
                yield finding(source, "LS203", "medium", "Possible %s" % label, match.start(), mask(match.group(0)))
