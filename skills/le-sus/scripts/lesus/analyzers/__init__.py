from typing import Iterator

from ..model import Finding, Source
from . import agents, dependencies, secrets, text, triggers

ANALYZERS = (text, secrets, triggers, dependencies, agents)


def analyze(source: Source) -> Iterator[Finding]:
    for analyzer in ANALYZERS:
        yield from analyzer.analyze(source)
