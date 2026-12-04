"""Exact npm versions a lockfile pins, for the online checks."""
import re
from typing import Iterator, Tuple

from .analyzers.common import load_json
from .analyzers.dependencies import PUBLIC
from .model import Source

VERSION = re.compile(r"^\d+\.\d+\.\d+(?:[-+][\w.+-]+)?$")
YARN = re.compile(
    r"^\"?(@?[^@\"\s,]+)@[^\n]*:[ \t\r]*\n[ \t]+version:?[ \t]+\"?([^\"\s]+)\"?[^\n]*(?:\n[ \t]+resolved:?[ \t]+\"?([^\"\s]+))?",
    re.M,
)
PNPM = re.compile(r"^  ['\"]?/?(@[\w.-]+/[\w.-]+|[\w.-]+)[@/](\d+\.\d+\.\d+[\w.+-]*)(?:\([^\n]*\))?['\"]?:[ \t\r]*$", re.M)
MARKER = "node_modules/"


def _public(resolved) -> bool:
    """Names from private registries stay on this machine."""
    return not isinstance(resolved, str) or not resolved.startswith("http") or resolved.startswith(PUBLIC)


def _npm(data) -> Iterator[Tuple[str, str]]:
    packages = data.get("packages")
    if isinstance(packages, dict):
        for key, entry in packages.items():
            if MARKER in key and isinstance(entry, dict) and not entry.get("link") and _public(entry.get("resolved")):
                yield entry.get("name") or key.rsplit(MARKER, 1)[1], entry.get("version")
        return
    stack = [data.get("dependencies")]
    while stack:
        entries = stack.pop()
        if isinstance(entries, dict):
            for name, entry in entries.items():
                if isinstance(entry, dict):
                    stack.append(entry.get("dependencies"))
                    if _public(entry.get("resolved")):
                        yield name, entry.get("version")


def _pairs(source: Source) -> Iterator[Tuple[str, str]]:
    if source.name in ("package-lock.json", "npm-shrinkwrap.json"):
        data = load_json(source.text)
        if isinstance(data, dict):
            yield from _npm(data)
    elif source.name == "yarn.lock":
        for match in YARN.finditer(source.text):
            if _public(match.group(3)):
                yield match.group(1), match.group(2)
    elif source.name == "pnpm-lock.yaml":
        for match in PNPM.finditer(source.text):
            yield match.group(1), match.group(2)


def versions(source: Source) -> Iterator[Tuple[str, str]]:
    for name, version in _pairs(source):
        if isinstance(name, str) and isinstance(version, str) and VERSION.match(version):
            yield name, version
