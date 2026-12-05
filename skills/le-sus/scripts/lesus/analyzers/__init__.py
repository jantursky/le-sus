import dataclasses
import hashlib
from typing import Iterator

from ..model import FULL_TEXT, LOCKFILES, Finding, Source
from . import agents, behavior, dependencies, secrets, text, triggers

ANALYZERS = (text, secrets, triggers, dependencies, agents, behavior)
# What these say about a file depends on nothing but what is named here and the content. Published
# packages repeat their files across wheels and releases, so each is worked out once. The others read
# the path and are asked every time.
DEPENDS_ON = {
    text: lambda s: (s.code_name, s.name, text._translation(s), text._right_to_left(s)),
    secrets: lambda s: (s.name.endswith("npmrc"),),
    behavior: lambda s: (s.code_name,),
}
MAX_REMEMBERED = 100000
_REMEMBERED: dict = {}


def _once(analyzer, source: Source, digest: bytes) -> Iterator[Finding]:
    key = (analyzer.__name__, DEPENDS_ON[analyzer](source), digest)
    found = _REMEMBERED.get(key)
    if found is None:
        found = tuple(analyzer.analyze(source))
        if len(_REMEMBERED) >= MAX_REMEMBERED:
            _REMEMBERED.clear()
        _REMEMBERED[key] = found
    return (dataclasses.replace(f, path=source.path) for f in found)


def analyze(source: Source) -> Iterator[Finding]:
    large = source.name in LOCKFILES and len(source.text) > FULL_TEXT
    digest = hashlib.sha256(source.text.encode("utf-8", "surrogatepass")).digest()
    for analyzer in (secrets, dependencies) if large else ANALYZERS:
        yield from _once(analyzer, source, digest) if analyzer in DEPENDS_ON else analyzer.analyze(source)
