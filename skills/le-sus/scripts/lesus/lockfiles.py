"""Exact versions that lock files pin, and where each says it came from."""
import re
from typing import Iterator, Optional, Tuple

from .analyzers.common import load_json
from .analyzers.dependencies import PUBLIC, npm_entries
from .model import Source

VERSION = re.compile(r"^\d+\.\d+\.\d+(?:[-+][\w.+-]+)?$")
LOCAL_VERSION = "0.0.0-use.local"
LINE = re.compile(r"[^\n]*\n|[^\n]+\Z")
# Longer than any entry header a package manager writes.
MAX_HEADER = 2000
PNPM_KEY = re.compile(r"^['\"]?/?(@[\w.-]+/[\w.-]+|[\w.-]+)[@/](\d+\.\d+\.\d+[\w.+-]*?)(?:[_(].*)?['\"]?$")
FIELD = r"^[ \t]+%s:?[ \t]+\"?([^\"\s]+)"
YARN_VERSION = re.compile(FIELD % "version", re.M)
YARN_RESOLVED = re.compile(FIELD % "resolved", re.M)
YARN_RESOLUTION = re.compile(FIELD % "resolution", re.M)
SNAPSHOTS = re.compile(r"^snapshots:[ \t\r]*$", re.M)
TARBALL_FIELD = re.compile(r"\btarball:[ \t]*['\"]?([^'\"\s,}]+)")
GIT_FIELD = re.compile(r"\b(?:repo|directory):|\btype:[ \t]*(?:git|directory)\b")

# Matched against the path: projects also keep these files in a folder of that name.
PIP_LOCK = re.compile(r"(?:^|/)(?:requirements[\w.-]*|requirements/[^/]+)\.txt$", re.I)
CONTINUED = re.compile(r"\\\r?\n")
# Stated in place of an origin: code that lies in or beside the project, never to be asked about.
LOCAL = "local"
# One exact version and nothing that widens it.
PIP_PIN = re.compile(r"[ \t]*([A-Za-z0-9][\w.-]{0,200})[ \t]*(?:\[[^\]\n]{0,200}\][ \t]*)?===?[ \t]*v?([0-9][\w.!+-]{0,100})[ \t]*(?=$|;|#|\\|--)")
TOML_KEY = re.compile(r"[\"']?([\w-]+)[\"']?[ \t]*=[ \t]*(.*)")
TOML_TABLE = re.compile(r"\[\[?[ \t]*[\w.\"' -]{1,200}[ \t]*\]\]?[ \t]*(?:#.*)?\Z")
PACKAGE_TABLE = re.compile(r"\[\[[ \t]*package[ \t]*\]\]")
SOURCE_TABLE = re.compile(r"\[[ \t]*package[ \t]*\.[ \t]*source[ \t]*\]")
TOML_STRING = re.compile(r"[\"']([^\"'\n]{0,500})[\"']")
INLINE = re.compile(r"\b(registry|git|url|path|directory|editable|virtual)[ \t]*=[ \t]*[\"']([^\"'\n]{0,500})[\"']")
PYPI_INDEX = re.compile(r"https://pypi\.org/simple/?$")
CRATES = ("registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/")
GO_SUM = re.compile(r"[ \t]*([^\s]{1,500})[ \t]+v(\d+\.\d+\.\d+[\w.+-]{0,100})[ \t]+h1:")

# (name, version, how we know where it came from): True public, False private or local, None unstated
Entry = Tuple[str, Optional[str], Optional[bool]]


def _origin(resolved) -> Optional[bool]:
    if resolved is None:
        return None
    return isinstance(resolved, str) and resolved.startswith(PUBLIC)


def _blocks(text: str, header, belongs) -> Iterator[Tuple[str, str]]:
    """Header and body of each entry: a line `header` names, and the lines after it that `belongs` accepts.

    Read line by line; a pattern over whole entries takes memory in proportion to the lines it repeats over.
    """
    name, body = None, []
    for found in LINE.finditer(text):
        line = found.group(0)
        if name is not None and belongs(line):
            body.append(line)
            continue
        if name is not None:
            yield name, "".join(body)
        name, body = header(line.rstrip("\r\n \t")), []
    if name is not None:
        yield name, "".join(body)


def _yarn_header(line: str):
    if len(line) > MAX_HEADER or not line.endswith(":") or line[:1] in ("", " ", "\t", "#"):
        return None
    return line[:-1]


def _pnpm_header(line: str):
    if line.endswith("{}"):
        line = line[:-2].rstrip(" \t\r")
    if len(line) > MAX_HEADER or not line.endswith(":") or not line.startswith("  ") or line[2:3] in ("", " "):
        return None
    return line[2:-1]


def _yarn(text: str) -> Iterator[Entry]:
    for found, body in _blocks(text, _yarn_header, lambda line: line[:1] in (" ", "\t")):
        if not body:
            continue
        header = found.split(",")[0].strip().strip('"')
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
    for found, body in _blocks(text, _pnpm_header, lambda line: line.startswith("    ") or not line.strip("\r\n")):
        key = PNPM_KEY.match(found)
        if not key:
            continue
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


def _toml_packages(text: str) -> Iterator[Tuple[dict, Optional[dict]]]:
    """Top level keys of each `[[package]]`, and of its `[package.source]` table if it has one. Read line by line."""
    package, source, table = None, None, None
    for found in LINE.finditer(text):
        line = found.group(0).strip()
        if line.startswith("[") and TOML_TABLE.match(line):
            if PACKAGE_TABLE.match(line):
                if package is not None:
                    yield package, source
                package, source = {}, None
                table = package
            elif SOURCE_TABLE.match(line) and package is not None:
                source = table = {}
            else:
                table = None
        elif table is not None:
            pair = TOML_KEY.match(line)
            if pair:
                table.setdefault(pair.group(1), pair.group(2))
    if package is not None:
        yield package, source


def _string(value) -> Optional[str]:
    found = TOML_STRING.match(value or "")
    return found.group(1) if found else None


def _toml(source: Source) -> Iterator[Tuple[str, str, Optional[bool]]]:
    for package, own in _toml_packages(source.text):
        name, version = _string(package.get("name")), _string(package.get("version"))
        if not name or not version:
            continue
        if source.name == "cargo.lock":
            if "source" not in package:
                yield name, version, LOCAL  # a member of the workspace, or a folder beside it
                continue
            yield name, version, _string(package["source"]) in CRATES
        elif source.name == "uv.lock":
            kinds = dict(INLINE.findall(package.get("source", "")))
            if set(kinds) & {"editable", "virtual", "directory", "path"}:
                yield name, version, LOCAL  # the project itself and folders beside it
            elif not kinds:
                yield name, version, False if "source" in package else None
            else:
                yield name, version, bool(PYPI_INDEX.match(kinds.get("registry", "")))
        elif own is None:
            yield name, version, None
        elif _string(own.get("type")) in ("directory", "file"):
            yield name, version, LOCAL
        else:
            yield name, version, bool(PYPI_INDEX.match(_string(own.get("url")) or ""))


def joined(text: str) -> str:
    """A requirements file with continued lines put together."""
    return CONTINUED.sub(" ", text)


def others(source: Source) -> Iterator[Tuple[str, str, str, Optional[bool]]]:
    """Ecosystem, name, version and stated origin for what Python, Rust and Go lock files pin."""
    if PIP_LOCK.search(source.path):
        for found in LINE.finditer(joined(source.text)):
            pin = PIP_PIN.match(found.group(0).rstrip("\r\n"))
            if pin:
                yield "PyPI", pin.group(1), pin.group(2), None
    elif source.name in ("poetry.lock", "uv.lock", "cargo.lock"):
        ecosystem = "crates.io" if source.name == "cargo.lock" else "PyPI"
        for name, version, origin in _toml(source):
            yield ecosystem, name, version, origin
    elif source.name == "go.sum":
        for found in LINE.finditer(source.text):
            line = GO_SUM.match(found.group(0))
            # A line for "/go.mod" alone records a module that was looked at, not one that is built.
            if line and "/go.mod " not in found.group(0):
                yield "Go", line.group(1), line.group(2), None
