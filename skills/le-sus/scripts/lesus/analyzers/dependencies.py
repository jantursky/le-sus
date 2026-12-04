"""Dependencies that bypass the public registry, judged from files alone."""
import re
from typing import Dict, Iterator

from ..model import Finding, Source
from .common import finding, load_json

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


def analyze(source: Source) -> Iterator[Finding]:
    remote = [(n, s) for n, s in declared(source).items() if REMOTE.match(s)]
    for name, spec in remote[:20]:
        if spec:
            offset = max(source.text.find('"%s"' % name), 0)
            yield finding(source, "LS401", "medium", "Dependency comes from outside the registry", offset, "%s: %s" % (name, spec))
    if source.name in LOCKFILES:
        foreign = [m for m in RESOLVED.finditer(source.text) if not m.group(1).startswith(PUBLIC)]
        for match in foreign[:5]:
            yield finding(source, "LS402", "medium", "Lockfile downloads from outside the public registry", match.start(), match.group(1))
