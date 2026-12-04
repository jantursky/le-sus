import argparse
import os
import sys
from typing import Dict, List, Optional, Tuple

from . import __version__, follow, lockfiles, osv, registry, report
from .analyzers import agents, analyze, dependencies
from .model import EXIT_CODES, Coverage, Finding, printable, verdict
from .walker import exists_inside, read_inside, walk

MAX_MENTIONED = 200


def investigate(target: str, online: bool = False):
    coverage = Coverage()
    findings: List[Finding] = []
    wanted: Dict[str, str] = {}
    local = set()
    analyzed = set()
    triggered: Dict[str, str] = {}
    mentioned: List[List[str]] = []
    locked: Dict[Tuple[str, str], str] = {}
    for source in walk(target, coverage, findings):
        analyzed.add(source.path)
        if agents.INSTRUCTIONS.search(source.path):
            mentioned.extend(follow.mentions(source))
        if online:
            for pair in lockfiles.versions(source):
                locked.setdefault(pair, source.path)
        findings.extend(analyze(source))
        for path in follow.references(source):
            triggered.setdefault(path, source.path)
        for name, spec in dependencies.declared(source).items():
            if spec.startswith("workspace:") or dependencies.REMOTE.match(spec):
                local.add(name)
            elif spec.startswith("npm:"):
                wanted.setdefault(spec[4:].rsplit("@", 1)[0] or name, source.path)
            else:
                wanted.setdefault(name, source.path)
        if online:
            for name, spec in dependencies.redirects(source).items():
                if spec.startswith("npm:"):
                    wanted.setdefault(dependencies.aliased(name, spec), source.path)
    _follow(target, triggered, analyzed, findings, coverage)
    _read_mentioned(target, mentioned, analyzed, findings, coverage)
    if online:
        wanted = {k: v for k, v in wanted.items() if k not in local}
        locked = {k: v for k, v in locked.items() if k[0] not in local}
        findings.extend(registry.check(wanted, coverage, locked=locked))
        findings.extend(osv.check(locked, coverage))
    return findings, coverage


def _follow(target, triggered, analyzed, findings, coverage) -> None:
    """Read what triggers start, even in skipped folders; say so when that is impossible."""
    for path, origin in sorted(triggered.items()):
        if path in analyzed:
            continue
        sources = list(read_inside(target, path, coverage, findings)) if os.path.isdir(target) else []
        for source in sources:
            findings.extend(analyze(source))
        if not sources:
            findings.append(Finding("LS601", "medium", "Automatic trigger refers to a file that is missing or was not read", origin, 0, printable(path)))
            coverage.incomplete = True


def _read_mentioned(target, mentioned, analyzed, findings, coverage) -> None:
    """Files that agent instructions point at are instructions too. Missing ones are ordinary in prose."""
    if not os.path.isdir(target):
        return
    queue = list(mentioned)
    done = set()
    while queue:
        for path in queue.pop(0):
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
                    findings.extend(analyze(source))
                if path.lower().endswith((".md", ".mdc", ".txt")):
                    if not agents.INSTRUCTIONS.search(path):
                        findings.extend(agents.injections(source))
                    queue.extend(follow.mentions(source))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="le-sus", description="Investigate a repo, folder, file or archive without running it.")
    parser.add_argument("target")
    parser.add_argument("--online", action="store_true", help="check npm packages against the public registry and OSV (sends names and locked versions)")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--output", help="write the report to this new file instead of stdout")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    if not os.path.exists(args.target):
        print("le-sus: target not found", file=sys.stderr)
        return 64
    findings, coverage = investigate(args.target, args.online)
    render = report.to_json if args.format == "json" else report.to_markdown
    text = render(os.path.abspath(args.target), findings, coverage)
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
