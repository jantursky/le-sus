"""Exact npm versions a lockfile pins, and which names must not leave this machine."""
import re
from typing import Iterator, Optional, Tuple

from .analyzers.common import load_json
from .analyzers.dependencies import PUBLIC, npm_entries
from .model import Source

VERSION = re.compile(r"^\d+\.\d+\.\d+(?:[-+][\w.+-]+)?$")
LOCAL_VERSION = "0.0.0-use.local"
# An entry is a header at one indent followed by its more deeply indented lines.
YARN_ENTRY = re.compile(r"^(\"?[^\s#][^\n]*):[ \t\r]*\n((?:[ \t]+[^\n]*\n?)+)", re.M)
PNPM_ENTRY = re.compile(r"^  (?! )([^\n]+?):[ \t\r]*(?:\{\})?[ \t\r]*\n((?:(?:    [^\n]*)?\r?\n?)*)", re.M)
PNPM_KEY = re.compile(r"^['\"]?/?(@[\w.-]+/[\w.-]+|[\w.-]+)[@/](\d+\.\d+\.\d+[\w.+-]*?)(?:[_(].*)?['\"]?$")
FIELD = r"^[ \t]+%s:?[ \t]+\"?([^\"\s]+)"
YARN_VERSION = re.compile(FIELD % "version", re.M)
YARN_RESOLVED = re.compile(FIELD % "resolved", re.M)
YARN_RESOLUTION = re.compile(FIELD % "resolution", re.M)
SNAPSHOTS = re.compile(r"^snapshots:[ \t\r]*$", re.M)
TARBALL_FIELD = re.compile(r"\btarball:[ \t]*['\"]?([^'\"\s,}]+)")
GIT_FIELD = re.compile(r"\b(?:repo|directory):|\btype:[ \t]*(?:git|directory)\b")

# (name, version, how we know where it came from): True public, False private or local, None unstated
Entry = Tuple[str, Optional[str], Optional[bool]]


def _origin(resolved) -> Optional[bool]:
    if resolved is None:
        return None
    return isinstance(resolved, str) and resolved.startswith(PUBLIC)


def _yarn(text: str) -> Iterator[Entry]:
    for match in YARN_ENTRY.finditer(text):
        header = match.group(1).split(",")[0].strip().strip('"')
        body = match.group(2)
        at = header.find("@", 1)
        if at < 0:
            continue
        name, spec = header[:at], header[at + 1 :]
        if spec.startswith("npm:") and "@" in spec[5:]:
            name = spec[4 : spec.index("@", 5)]
        version = YARN_VERSION.search(body)
        version = version.group(1) if version else None
        resolved = YARN_RESOLVED.search(body)
        resolution = YARN_RESOLUTION.search(body)
        if resolved:
            yield name, version, _origin(resolved.group(1))
        elif resolution:
            # Berry records no address; only registry entries are candidates.
            target, found, pinned = resolution.group(1).rpartition("@npm:")
            if found and "::" not in pinned:
                yield target, version, None
            else:
                yield name, version, False
        else:
            yield name, version, False


def _pnpm(text: str) -> Iterator[Entry]:
    # "snapshots:" repeats every package without saying where it came from.
    text = SNAPSHOTS.split(text, 1)[0]
    for match in PNPM_ENTRY.finditer(text):
        key = PNPM_KEY.match(match.group(1))
        if not key:
            continue
        body = match.group(2)
        tarball = TARBALL_FIELD.search(body)
        origin = False if GIT_FIELD.search(body) else _origin(tarball.group(1) if tarball else None)
        yield key.group(1), key.group(2), origin


def entries(source: Source) -> Iterator[Entry]:
    if source.name in ("package-lock.json", "npm-shrinkwrap.json"):
        for name, entry in npm_entries(load_json(source.text)):
            if not entry.get("link"):
                # Without an address there is no telling a private package from a public one.
                yield name, entry.get("version"), _origin(entry.get("resolved")) is True
    elif source.name == "yarn.lock":
        yield from _yarn(source.text)
    elif source.name == "pnpm-lock.yaml":
        yield from _pnpm(source.text)


def pinned(version) -> bool:
    return isinstance(version, str) and version != LOCAL_VERSION and bool(VERSION.match(version))
