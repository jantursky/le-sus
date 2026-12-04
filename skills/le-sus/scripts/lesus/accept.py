"""Findings the caller has judged and sets aside.

Only what the caller names has any effect: nothing in a target configures a scan. A baseline entry holds for
exactly the files that were judged, so any change to a file brings its findings back.
"""
import fnmatch
import hashlib
import json
import os
import re
from typing import List, NamedTuple, Optional, Sequence, Tuple

from . import __version__
from .model import Coverage, Finding, printable

SCHEMA = 1
MAX_BYTES = 20 * 1024 * 1024
# Paths under which findings from a registry or GitHub are filed. No file stands behind them, even if one is so named.
UNFILED = ("registry metadata", "repository metadata")
IGNORE = re.compile(r"(LS\d{3})(?::(.+))?\Z", re.S)


class BadAcceptance(ValueError):
    """An option or a baseline that cannot be used; the message is fit to show."""


class Accepted(NamedTuple):
    finding: Finding
    reason: str


def parse_ignore(value: str) -> Tuple[str, str]:
    found = IGNORE.match(value)
    if not found:
        raise BadAcceptance("--ignore %s: write it as RULE or RULE:path-pattern, for example LS108:vendor/*" % printable(value, 200))
    return found.group(1), found.group(2) or ""


def fingerprint(finding: Finding, coverage: Coverage) -> str:
    """Rests on the content of the file the finding came from; empty when there is no such file."""
    content = coverage.digests.get(finding.path)
    if not content or finding.path.endswith(UNFILED):
        return ""
    parts = [finding.rule, finding.severity, finding.path, finding.evidence, content]
    return hashlib.sha256("\0".join(parts).encode("utf-8", errors="surrogatepass")).hexdigest()


def _shown(path: str) -> str:
    return printable(path, 400, secrets=False)


def _within(path: str, target: str) -> bool:
    """Whether the path, as written or as resolved, is the target or lies below it."""
    for current in (os.path.abspath(path), os.path.realpath(path)):
        while True:
            try:
                if os.path.samefile(current, target):
                    return True
            except OSError:
                pass
            parent = os.path.dirname(current)
            if parent == current:
                break
            current = parent
    return False


def outside(option: str, path: str, target: Optional[str]) -> None:
    """A baseline the target could have written must never be read."""
    if target is not None and _within(path, target):
        raise BadAcceptance("%s %s: lies inside the target; keep it where the target cannot write it" % (option, printable(path, 400)))


def writable(option: str, path: str) -> None:
    """Fails before the scan where writing a new file afterwards could only fail."""
    named = "cannot write %s %s" % (option, printable(path, 400))
    if os.path.lexists(path):
        raise BadAcceptance("%s: already exists, it is never overwritten" % named)
    folder = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(folder) or not os.access(folder, os.W_OK):
        raise BadAcceptance("%s: its folder is missing or cannot be written to" % named)


def same_new_file(first: str, second: str) -> bool:
    """Case is ignored: on some disks two spellings are one file."""
    return os.path.realpath(first).casefold() == os.path.realpath(second).casefold()


def load(path: str, target: Optional[str]) -> set:
    outside("--baseline", path, target)
    named = "--baseline %s" % printable(path, 400)
    try:
        if not os.path.isfile(path):
            raise BadAcceptance("%s: not a file" % named)
        with open(path, "rb") as handle:
            data = handle.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise BadAcceptance("%s: larger than 20 MiB" % named)
        document = json.loads(data.decode("utf-8"))
        if document["schema"] != SCHEMA:
            raise BadAcceptance("%s: written with another schema" % named)
        return {(str(e["rule"]), str(e["path"]), str(e["fingerprint"])) for e in document["findings"]}
    except BadAcceptance:
        raise
    except OSError as error:
        raise BadAcceptance("%s: %s" % (named, error.strerror))
    except (ValueError, KeyError, TypeError, RecursionError):
        raise BadAcceptance("%s: not a Le Sus baseline" % named)


def _matches(path: str, pattern: str) -> bool:
    if path == pattern:
        return True
    if path.startswith("/") or ".." in path.split("/"):
        # Such a name only looks as if it lay under a folder.
        return False
    for mark in "#!":
        # Something taken out of a file answers to the file's name, not to how the part is called.
        if mark not in pattern:
            path = path.split(mark, 1)[0]
    return fnmatch.fnmatchcase(path, pattern)


def apply(findings: List[Finding], coverage: Coverage, ignored: Sequence[Tuple[str, str]], known: set):
    """Returns the findings that still count and those set aside."""
    kept: List[Finding] = []
    aside: List[Accepted] = []
    for finding in findings:
        rule = next((r for r in ignored if r[0] == finding.rule and (not r[1] or _matches(finding.path, r[1]))), None)
        if rule:
            aside.append(Accepted(finding, "--ignore " + ":".join(filter(None, rule))))
            continue
        mark = fingerprint(finding, coverage) if known else ""
        if mark and (finding.rule, _shown(finding.path), mark) in known:
            aside.append(Accepted(finding, "baseline"))
        else:
            kept.append(finding)
    return kept, aside


def write(path: str, findings: List[Finding], coverage: Coverage) -> Tuple[int, int]:
    """Writes a new file; returns how many findings it holds and how many cannot be held."""
    entries, left = {}, 0
    for finding in findings:
        mark = fingerprint(finding, coverage)
        if mark:
            entries[finding.rule, _shown(finding.path), mark] = finding.severity
        else:
            left += 1
    listed = [{"rule": r, "path": p, "fingerprint": m, "severity": s, "note": ""} for (r, p, m), s in sorted(entries.items())]
    text = json.dumps({"schema": SCHEMA, "tool": "le-sus", "version": __version__, "findings": listed}, indent=2) + "\n"
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise BadAcceptance("--write-baseline %s: %d findings make a file larger than the 20 MiB that can be read back" % (printable(path, 400), len(listed)))
    with open(path, "x", encoding="utf-8") as handle:
        handle.write(text)
    return len(listed), left
