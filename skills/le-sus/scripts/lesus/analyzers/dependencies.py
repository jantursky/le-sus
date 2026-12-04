"""Dependencies that bypass the public registry, judged from files alone."""
import posixpath
import re
from bisect import bisect_right
from itertools import islice
from typing import Dict, Iterator, List, Optional, Tuple

from ..model import LOCKFILES, Finding, Source
from .common import finding, load_json, matches

SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
REMOTE = re.compile(r"^(?:git\b|git\+|https?:|ssh:|github:|gitlab:|bitbucket:|gist:|file:|\.{1,2}/|~?/|[\w.-]+/[\w.-]+(?:#.*)?$)", re.I)
RESOLVED = re.compile(r"(?:\bresolved\s+\"|\btarball:\s*)((?:https?:|git\+|git:|ssh:)[^\"\s,}]+)")
TARBALL = re.compile(r"^https://registry\.(?:npmjs\.org|yarnpkg\.com)/((?:@[^/]+(?:/|%2[fF]))?[^/@]+)/-/[^/]+?-(\d+\.\d+\.\d+[^/]*?)\.tgz(?:[#?].*)?$")
PUBLIC = ("https://registry.npmjs.org/", "https://registry.yarnpkg.com/")
# Longer than any address the registry hands out.
MAX_ADDRESS = 1000


def declared(source: Source) -> Dict[str, str]:
    """Name to version spec for every dependency a package.json declares."""
    data = load_json(source.text) if source.name == "package.json" else None
    found: Dict[str, str] = {}
    if isinstance(data, dict):
        for section in SECTIONS:
            entries = data.get(section)
            if isinstance(entries, dict):
                found.update({k: v for k, v in entries.items() if isinstance(v, str)})
    return found


def inside(source: Source, spec: str) -> Optional[str]:
    """The folder within the target that a path dependency names, if its path keeps within it."""
    if spec.startswith("file:"):
        spec = spec[5:]
    elif not spec.startswith("."):
        return None
    spec = spec.replace("\\", "/")
    if not spec or spec.startswith(("/", "~")) or ":" in spec or "$" in spec:
        return None
    folder = posixpath.dirname(source.path)
    reached = posixpath.normpath(posixpath.join(folder, spec))
    # Files taken out of a package or document are named after it; the path must not climb out of that.
    outer = max((folder.rfind(mark) for mark in "!#"), default=-1)
    held = folder[: outer + 1]
    if reached == ".." or reached.startswith("../") or not reached.startswith(held):
        return None
    return reached


def local(source: Source) -> List[Tuple[str, str, str]]:
    """Name, spec and folder of each declared dependency whose path keeps within the target."""
    found = ((name, spec, inside(source, spec)) for name, spec in declared(source).items() if REMOTE.match(spec))
    return [item for item in found if item[2] is not None]


def local_finding(source: Source, name: str, spec: str, read: bool) -> Finding:
    offset = max(source.text.find('"%s"' % name), 0)
    if read:
        return finding(source, "LS401", "low", "Dependency is a folder inside the target", offset, "%s: %s" % (name, spec))
    return finding(source, "LS401", "medium", "Dependency comes from outside the registry", offset, "%s: %s" % (name, spec))


def redirects(source: Source) -> Dict[str, str]:
    """Override and resolution entries that swap a package for a different origin."""
    data = load_json(source.text) if source.name == "package.json" else None
    found: Dict[str, str] = {}
    if not isinstance(data, dict):
        return found
    pnpm = data.get("pnpm")
    stack = [data.get("overrides"), data.get("resolutions"), pnpm.get("overrides") if isinstance(pnpm, dict) else None]
    while stack:
        entries = stack.pop()
        if not isinstance(entries, dict):
            continue
        for key, spec in entries.items():
            if isinstance(spec, dict):
                stack.append(spec)
                continue
            # "a>b", "**/a/b" and "a@1" all name the package being replaced last.
            parts = [p for p in key.split(">")[-1].split("/") if p]
            name = "/".join(parts[-2:]) if len(parts) > 1 and parts[-2].startswith("@") else (parts[-1] if parts else key)
            name = name[:1] + name[1:].split("@")[0]
            if isinstance(spec, str) and (REMOTE.match(spec) or (spec.startswith("npm:") and aliased(name, spec) != name)):
                found[name] = spec
    return found


def aliased(name: str, spec: str) -> str:
    """The package an `npm:` spec really installs."""
    target = spec[4:]
    return (target[:1] + target[1:].split("@")[0]) or name


PYPI = re.compile(r"https://(?:pypi\.org|files\.pythonhosted\.org)/")
PIP_FILE = re.compile(r"^(?:requirements|constraints)[\w.-]*\.(?:txt|in)$|^pip\.(?:conf|ini)$")
PIP_SOURCE = re.compile(
    r"^[ \t]*(?:-i[ \t]|--(?:extra-)?index-url\b|--find-links\b|--trusted-host\b|-f[ \t]|(?:extra-)?index-url[ \t]*=|trusted-host[ \t]*=)[^\n]*"
    r"|^[ \t]*(?:-e[ \t]+)?(?:[\w.\[\], -]{1,80}@[ \t]*)?(?:git\+|hg\+|svn\+|https?://)[^\n]*",
    re.M,
)
PYPROJECT_SOURCE = re.compile(
    r"^[ \t]*(?:index-url|extra-index-url|url)[ \t]*=[ \t]*[\"']https?://[^\n]*"
    r"|@[ \t]*(?:git\+|https?://)[^\n\"']*|\bgit[ \t]*=[ \t]*[\"'][^\n\"']*",
    re.M,
)
URL_SECTION = re.compile(r"[ \t]*\[\[?(?:tool\.(?:poetry\.source|uv\.index|uv\.sources)|source)\b")
TABLE = re.compile(r"^[ \t]*\[[^\n]*", re.M)
CARGO = re.compile(r"^[ \t]*\[(?:patch\b|replace\])[^\n]*|\b(?:git|registry)[ \t]*=[ \t]*\"[^\n\"]*\"|^[ \t]*replace-with[ \t]*=[^\n]*", re.M)
MAVEN_BLOCK = re.compile(r"<(?:repository|pluginRepository|mirror)>")
MAVEN_URL = re.compile(r"<url>\s*([^<\s]{1,300})")
GRADLE_URL = re.compile(r"\b(?:url|setUrl)\b[ \t]*(?:=[ \t]*)?\(?[ \t]*(?:uri[ \t]*\([ \t]*)?[\"'](https?://[^\"'\n]{1,300})")
CENTRAL = re.compile(r"https://(?:repo\.maven\.apache\.org|repo1\.maven\.org|maven\.google\.com|dl\.google\.com|plugins\.gradle\.org)/")


def _python(source: Source) -> Iterator[Finding]:
    title = "Python packages come from outside PyPI"
    if PIP_FILE.match(source.name):
        pattern = PIP_SOURCE
    elif source.name in ("pyproject.toml", "pipfile"):
        pattern = PYPROJECT_SOURCE
    else:
        return
    tables = [(m.start(), bool(URL_SECTION.match(m.group(0)))) for m in TABLE.finditer(source.text)] if pattern is PYPROJECT_SOURCE else []
    starts = [start for start, _ in tables]
    found = 0
    for match in pattern.finditer(source.text):
        line = match.group(0).strip()
        if PYPI.search(line):
            continue
        # A bare `url =` in pyproject matters only in a package source table.
        if pattern is PYPROJECT_SOURCE and line.startswith("url"):
            current = bisect_right(starts, match.start()) - 1
            if current < 0 or not tables[current][1]:
                continue
        yield finding(source, "LS404", "medium", title, match.start(), line)
        found += 1
        if found == 5:
            return


def _other_ecosystems(source: Source) -> Iterator[Finding]:
    path = "/" + source.path.lower()
    yield from _python(source)
    if source.name == "cargo.toml" or path.endswith(("/.cargo/config", "/.cargo/config.toml")):
        yield from matches(source, CARGO, "LS405", "medium", "Cargo dependency or source is redirected", limit=5)
    found = []
    if source.name in ("pom.xml", "settings.xml"):
        for block in list(MAVEN_BLOCK.finditer(source.text))[:50]:
            url = MAVEN_URL.search(source.text, block.end(), block.end() + 600)
            if url:
                found.append(url)
    elif source.name.endswith((".gradle", ".gradle.kts")):
        found = list(GRADLE_URL.finditer(source.text))[:50]
    for url in [u for u in found if not CENTRAL.match(u.group(1))][:5]:
        yield finding(source, "LS406", "medium", "Java packages come from an additional repository", url.start(), url.group(1))


def npm_entries(data) -> Iterator[Tuple[str, dict]]:
    """Name and entry for everything a package-lock records, in both of its shapes."""
    if not isinstance(data, dict):
        return
    packages = data.get("packages")
    if isinstance(packages, dict):
        for key, entry in packages.items():
            if key and isinstance(entry, dict):
                yield entry.get("name") or key.rsplit("node_modules/", 1)[-1], entry
        return
    stack = [data.get("dependencies")]
    while stack:
        entries = stack.pop()
        if isinstance(entries, dict):
            for name, entry in entries.items():
                if isinstance(entry, dict):
                    stack.append(entry.get("dependencies"))
                    version = entry.get("version")
                    if isinstance(version, str) and version.startswith("npm:"):
                        name, version = version[4:].rsplit("@", 1)[0], version.rsplit("@", 1)[-1]
                        entry = dict(entry, version=version)
                    yield name, entry


def _lockfile(source: Source) -> Iterator[Finding]:
    foreign: List[Tuple[int, str]] = []
    swapped: List[Tuple[int, str]] = []
    if source.name in ("package-lock.json", "npm-shrinkwrap.json"):
        data = load_json(source.text)
        if data is None and source.text.strip():
            yield finding(source, "LS308", "medium", "Lockfile could not be parsed")
        for name, entry in npm_entries(data):
            resolved = entry.get("resolved")
            if not isinstance(resolved, str) or entry.get("link"):
                continue
            if not resolved.startswith(PUBLIC):
                foreign.append((resolved, resolved))
                continue
            if len(resolved) > MAX_ADDRESS:
                foreign.append((resolved, resolved))
                continue
            match = TARBALL.match(resolved)
            if match:
                actual = match.group(1).replace("%2f", "/").replace("%2F", "/")
                version = entry.get("version")
                if actual != name or (isinstance(version, str) and version[:1].isdigit() and version.split("+")[0] != match.group(2).split("+")[0]):
                    swapped.append((resolved, "%s %s: %s" % (name, version, resolved)))
        if isinstance(data, dict) and isinstance(data.get("resolved"), str) and not data["resolved"].startswith(PUBLIC):
            foreign.append((data["resolved"], data["resolved"]))
    else:
        foreign = [(m.start(), m.group(1)) for m in islice((m for m in RESOLVED.finditer(source.text) if not m.group(1).startswith(PUBLIC)), 5)]
    for place, url in foreign[:5]:
        yield finding(source, "LS402", "medium", "Lockfile downloads from outside the public registry", _offset(source, place), url)
    for place, detail in swapped[:5]:
        yield finding(source, "LS407", "high", "Lockfile entry downloads a different package or version", _offset(source, place), detail)


def _offset(source: Source, place) -> int:
    """`place` is an offset already, or an address to look up; only the findings shown are searched for."""
    return place if isinstance(place, int) else max(source.text.find(place), 0)


def analyze(source: Source) -> Iterator[Finding]:
    for name, spec in list(redirects(source).items())[:20]:
        offset = max(source.text.find(spec), 0)
        yield finding(source, "LS403", "medium", "Override swaps a dependency for another package or origin", offset, "%s: %s" % (name, spec))
    yield from _other_ecosystems(source)
    remote = [(n, s) for n, s in declared(source).items() if REMOTE.match(s)]
    # Those that may turn out to be folders of the target come last, so they crowd out no others.
    remote.sort(key=lambda item: inside(source, item[1]) is not None)
    for name, spec in remote[:20]:
        if spec:
            offset = max(source.text.find('"%s"' % name), 0)
            yield finding(source, "LS401", "medium", "Dependency comes from outside the registry", offset, "%s: %s" % (name, spec))
    if source.name in LOCKFILES:
        yield from _lockfile(source)
