import argparse
import os
import sys
import time
from typing import Dict, List, Optional

from . import __version__, follow, osv, package, registry, report
from .analyzers import agents, analyze
from .model import EXIT_CODES, Coverage, Finding, Source, printable, verdict
from .private import Plan
from .walker import exists_inside, read_inside, walk

MAX_MENTIONED = 200
# Crafted files can be slow to match; past this the answer is "incomplete" rather than late.
MAX_SECONDS = 120


def _read(target: str, coverage: Coverage, findings: List[Finding], plan: Plan) -> None:
    analyzed = set()
    mentioned: List[List[str]] = []
    triggered: Dict[str, str] = {}
    deadline = time.monotonic() + MAX_SECONDS
    for source in walk(target, coverage, findings):
        if time.monotonic() > deadline:
            coverage.skip("time limit reached, this and later files not analyzed", source.path, incomplete=True)
            break
        analyzed.add(source.path)
        _analyze(source, findings, coverage)
        if agents.INSTRUCTIONS.search(source.path):
            mentioned.extend(_mentions(source, coverage))
        references = follow.references(source)
        if len(references) > follow.MAX_REFERENCES:
            coverage.skip("trigger reference limit reached", source.path, incomplete=True)
        for path in references[: follow.MAX_REFERENCES]:
            triggered.setdefault(path, source.path)
        plan.read(source)
    _follow(target, triggered, analyzed, findings, coverage)
    _read_mentioned(target, mentioned, analyzed, findings, coverage)


def _analyze(source: Source, findings: List[Finding], coverage: Coverage) -> None:
    try:
        findings.extend(list(analyze(source)))
    except Exception as error:  # one hostile file must not end the whole investigation
        coverage.skip("analysis failed (%s)" % type(error).__name__, source.path, incomplete=True)


def _mentions(source: Source, coverage: Coverage) -> List[List[str]]:
    found = follow.mentions(source)
    if len(found) > follow.MAX_MENTIONS:
        coverage.skip("instruction reference limit reached", source.path, incomplete=True)
    return found


def investigate(target: str, online: bool = False, get=registry.fetch, send=osv.post):
    """`get` and `send` do the online requests; hosts without sockets supply their own."""
    coverage = Coverage()
    findings: List[Finding] = []
    plan = Plan()
    _read(target, coverage, findings, plan)
    if online:
        wanted, locked = plan.decide(coverage)
        findings.extend(registry.check(wanted, coverage, get, locked=locked))
        findings.extend(osv.check(locked, coverage, send))
    # A file read in two encodings must not report the same thing twice.
    return list(dict.fromkeys(findings)), coverage


def online_plan(target: str):
    """What `--online` would send, without sending it."""
    coverage = Coverage()
    plan = Plan()
    _read(target, coverage, [], plan)
    wanted, locked = plan.decide(coverage)
    return wanted, locked, coverage


def _follow(target, triggered, analyzed, findings, coverage) -> None:
    """Read what triggers start, even in skipped folders; say so when that is impossible."""
    for path, origin in sorted(triggered.items()):
        candidates = [path + ending for ending in follow.RESOLUTIONS]
        if any(c in analyzed for c in candidates):
            continue
        sources: List[Source] = []
        if os.path.isdir(target):
            found = next((c for c in candidates if exists_inside(target, c)), path)
            sources = list(read_inside(target, found, coverage, findings))
        for source in sources:
            analyzed.add(source.path)
            _analyze(source, findings, coverage)
        if not sources:
            findings.append(Finding("LS601", "medium", "Automatic trigger refers to a file that is missing or was not read", origin, 0, printable(path)))
            coverage.incomplete = True


def _read_mentioned(target, mentioned, analyzed, findings, coverage) -> None:
    """Files that agent instructions point at are instructions too. Missing ones are ordinary in prose."""
    if not os.path.isdir(target):
        return
    queue = list(mentioned)
    done = set()
    position = 0
    while position < len(queue):
        for path in queue[position]:
            if path in done or not exists_inside(target, path):
                continue
            if len(done) == MAX_MENTIONED:
                coverage.skip("instruction reference limit reached", path, incomplete=True)
                return
            done.add(path)
            fresh = path not in analyzed
            # A file seen during the walk only needs the extra instruction checks.
            sink, notes = (coverage, findings) if fresh else (Coverage(), [])
            for source in read_inside(target, path, sink, notes):
                if fresh:
                    analyzed.add(path)
                    _analyze(source, findings, coverage)
                if path.lower().endswith((".md", ".mdc", ".txt")):
                    if not agents.INSTRUCTIONS.search(path):
                        findings.extend(agents.injections(source))
                    queue.extend(_mentions(source, coverage))
        position += 1


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="le-sus", description="Investigate a repo, folder, file or archive without running it.")
    parser.add_argument("target", help="a folder, file or archive, or a published package as npm:name[@version] or pypi:name[==version]")
    parser.add_argument("--against", default="", help="for a package: the earlier version to compare with (default: the release before)")
    parser.add_argument("--online", action="store_true", help="check npm packages against the public registry and OSV (sends names and locked versions)")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--output", help="write the report to this new file instead of stdout")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    named = package.is_package(args.target)
    if not named and not os.path.exists(args.target):
        print("le-sus: target not found", file=sys.stderr)
        return 64
    if args.against and not named:
        print("le-sus: --against is only for npm: and pypi: targets", file=sys.stderr)
        return 64
    try:
        summary = None
        if named:
            # Naming a package is asking for it: this contacts the registry and OSV.
            findings, coverage, summary = package.investigate(args.target, args.against)
            shown = args.target
        else:
            findings, coverage = investigate(args.target, args.online)
            shown = os.path.abspath(args.target)
        render = report.to_json if args.format == "json" else report.to_markdown
        text = render(shown, findings, coverage, summary)
    except package.BadSpec as error:
        print("le-sus: %s" % error, file=sys.stderr)
        return 64
    except Exception as error:  # a crash must never look like a verdict
        print("le-sus: investigation failed, result is INCOMPLETE (%s)" % type(error).__name__, file=sys.stderr)
        return EXIT_CODES["INCOMPLETE"]
    if args.output:
        try:
            with open(args.output, "x", encoding="utf-8") as handle:
                handle.write(text)
        except OSError as error:
            print("le-sus: cannot write report: %s" % error.strerror, file=sys.stderr)
            return 64
    else:
        sys.stdout.buffer.write((text + "\n").encode("utf-8", errors="replace"))
    return EXIT_CODES[verdict(findings, coverage)]
