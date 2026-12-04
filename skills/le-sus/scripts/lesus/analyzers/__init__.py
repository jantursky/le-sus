from typing import Iterator

from ..model import FULL_TEXT, LOCKFILES, Finding, Source
from . import agents, behavior, dependencies, secrets, text, triggers

ANALYZERS = (text, secrets, triggers, dependencies, agents, behavior)


def analyze(source: Source) -> Iterator[Finding]:
    large = source.name in LOCKFILES and len(source.text) > FULL_TEXT
    for analyzer in (secrets, dependencies) if large else ANALYZERS:
        yield from analyzer.analyze(source)
