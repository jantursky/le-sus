"""Dependencies that bypass the public registry, judged from files alone."""
import re
from typing import Dict, Iterator

from ..model import Finding, Source
from .common import finding, load_json, matches

SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
REMOTE = re.compile(r"^(?:git\b|git\+|https?:|ssh:|github:|file:|[\w.-]+/[\w.-]+(?:#.*)?$)", re.I)
LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
RESOLVED = re.compile(r"(?:\"resolved\"\s*:\s*\"|\bresolved\s+\"|\btarball:\s*)(https?://[^\"\s,}]+)")
PUBLIC = ("https://registry.npmjs.org/", "https://registry.yarnpkg.com/")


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
URL_SECTION = re.compile(r"^[ \t]*\[\[?(?:tool\.(?:poetry\.source|uv\.index|uv\.sources)|source)\b", re.M)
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
    found = 0
    for match in pattern.finditer(source.text):
        line = match.group(0).strip()
        if PYPI.search(line):
            continue
        # A bare `url =` in pyproject matters only in a package source table.
        if pattern is PYPROJECT_SOURCE and line.startswith("url"):
            tables = [t.start() for t in URL_SECTION.finditer(source.text, 0, match.start())]
            if not tables or "\n[" in source.text[tables[-1] + 1 : match.start()]:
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


def analyze(source: Source) -> Iterator[Finding]:
    for name, spec in list(redirects(source).items())[:20]:
        offset = max(source.text.find(spec), 0)
        yield finding(source, "LS403", "medium", "Override swaps a dependency for another package or origin", offset, "%s: %s" % (name, spec))
    yield from _other_ecosystems(source)
    remote = [(n, s) for n, s in declared(source).items() if REMOTE.match(s)]
    for name, spec in remote[:20]:
        if spec:
            offset = max(source.text.find('"%s"' % name), 0)
            yield finding(source, "LS401", "medium", "Dependency comes from outside the registry", offset, "%s: %s" % (name, spec))
    if source.name in LOCKFILES:
        foreign = [m for m in RESOLVED.finditer(source.text) if not m.group(1).startswith(PUBLIC)]
        for match in foreign[:5]:
            yield finding(source, "LS402", "medium", "Lockfile downloads from outside the public registry", match.start(), match.group(1))
