import argparse
import os
import posixpath
import sys
import time
from typing import Dict, Iterable, List, Optional, Tuple

from . import __version__, follow, github, osv, package, registry, report
from .analyzers import agents, analyze, dependencies
from .model import EXIT_CODES, FULL_TEXT, LOCKFILES, Coverage, Finding, Source, printable, verdict
from .private import Plan
from .walker import DISK, exists_inside, read_inside, walk

MAX_MENTIONED = 200
# Crafted files can be slow to match; past this the answer is "incomplete" rather than late.
MAX_SECONDS = 120


def _read(target: str, coverage: Coverage, findings: List[Finding], plan: Plan, fs=DISK) -> None:
    analyzed = set()
    mentioned: List[List[str]] = []
    triggered: Dict[str, str] = {}
    pointing: List[Tuple[Source, list]] = []
    partial = set()
    deadline = time.monotonic() + MAX_SECONDS
    for source in walk(target, coverage, findings, fs):
        if time.monotonic() > deadline:
            coverage.skip("time limit reached, this and later files not analyzed", source.path, incomplete=True)
            break
        analyzed.add(source.path)
        _analyze(source, findings, coverage)
        if source.name in LOCKFILES and len(source.text) > FULL_TEXT:
            partial.add(source.path)
        if source.name == "package.json":
            found = dependencies.local(source)
            if found:
                pointing.append((source, found))
        if agents.INSTRUCTIONS.search(source.path):
            mentioned.extend(_mentions(source, coverage))
        references = follow.references(source)
        if len(references) > follow.MAX_REFERENCES:
            coverage.skip("trigger reference limit reached", source.path, incomplete=True)
        for path in references[: follow.MAX_REFERENCES]:
            triggered.setdefault(path, source.path)
        try:
            plan.read(source)
        except Exception as error:
            coverage.skip("analysis failed (%s)" % type(error).__name__, source.path, incomplete=True)
    for path in sorted(triggered):
        if any(path + ending in partial for ending in follow.RESOLUTIONS):
            coverage.skip("started by a trigger but read for dependencies and credentials only", path, incomplete=True)
    _judge_local(pointing, analyzed, findings)
    _follow(target, triggered, analyzed, findings, coverage, fs)
    _read_mentioned(target, mentioned, analyzed, findings, coverage, fs)


def _judge_local(pointing, analyzed, findings: List[Finding]) -> None:
    """A dependency on a folder of the target is low only if that folder's manifest was read here."""
    reported = {(f.path, f.evidence): at for at, f in enumerate(findings) if f.rule == "LS401"}
    for source, found in pointing:
        unread = 0
        for name, spec, folder in found:
            read = posixpath.normpath(posixpath.join(folder, "package.json")) in analyzed
            at = reported.get((source.path, printable("%s: %s" % (name, spec))))
            if read and at is not None:
                findings[at] = dependencies.local_finding(source, name, spec, True)
            elif not read and at is None and unread < 20:
                unread += 1
                findings.append(dependencies.local_finding(source, name, spec, False))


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


def investigate(target: str, online: bool = False, get=registry.fetch, send=osv.post, fs=DISK):
    """`get` and `send` do the online requests; hosts without sockets supply their own."""
    coverage = Coverage()
    findings: List[Finding] = []
    plan = Plan()
    _read(target, coverage, findings, plan, fs)
    if online:
        wanted, locked = plan.decide(coverage)
        findings.extend(registry.check(wanted, coverage, get, locked=locked))
        findings.extend(osv.check(locked, coverage, send))
    # A file read in two encodings must not report the same thing twice.
    return list(dict.fromkeys(findings)), coverage


def referenced(target: str, fs=DISK, also: Iterable[str] = ()) -> List[str]:
    """Paths inside a folder that triggers or agent instructions point at.

    Hosts that fetch a target file by file ask this, to get what dependency folders would hide.
    `also` names files from those folders already fetched, so that their own pointers are followed.
    """
    wanted: List[str] = []

    def sources():
        yield from ((s, bool(agents.INSTRUCTIONS.search(s.path))) for s in walk(target, Coverage(), [], fs))
        for path in also:
            # Reached through a pointer, so a text among them is instructions as well.
            yield from ((s, s.path.lower().endswith((".md", ".mdc", ".txt"))) for s in read_inside(target, path, Coverage(), [], fs))

    for source, instructs in sources():
        for path in follow.references(source):
            wanted.extend(path + ending for ending in follow.RESOLUTIONS)
        if instructs:
            wanted.extend(p for places in follow.mentions(source) for p in places)
    return wanted


def online_plan(target: str):
    """What `--online` would send, without sending it."""
    coverage = Coverage()
    plan = Plan()
    _read(target, coverage, [], plan)
    wanted, locked = plan.decide(coverage)
    return wanted, locked, coverage


def _follow(target, triggered, analyzed, findings, coverage, fs=DISK) -> None:
    """Read what triggers start, even in skipped folders; say so when that is impossible."""
    for path, origin in sorted(triggered.items()):
        candidates = [path + ending for ending in follow.RESOLUTIONS]
        if any(c in analyzed for c in candidates):
            continue
        sources: List[Source] = []
        if fs.isdir(target):
            found = next((c for c in candidates if exists_inside(target, c, fs)), path)
            sources = list(read_inside(target, found, coverage, findings, fs))
        for source in sources:
            analyzed.add(source.path)
            _analyze(source, findings, coverage)
        if not sources:
            findings.append(Finding("LS601", "medium", "Automatic trigger refers to a file that is missing or was not read", origin, 0, printable(path)))
            coverage.incomplete = True


def _read_mentioned(target, mentioned, analyzed, findings, coverage, fs=DISK) -> None:
    """Files that agent instructions point at are instructions too. Missing ones are ordinary in prose."""
    if not fs.isdir(target):
        return
    queue = list(mentioned)
    done = set()
    position = 0
    while position < len(queue):
        for path in queue[position]:
            if path in done or not exists_inside(target, path, fs):
                continue
            if len(done) == MAX_MENTIONED:
                coverage.skip("instruction reference limit reached", path, incomplete=True)
                return
            done.add(path)
            fresh = path not in analyzed
            # A file seen during the walk only needs the extra instruction checks.
            sink, notes = (coverage, findings) if fresh else (Coverage(), [])
            for source in read_inside(target, path, sink, notes, fs):
                if fresh:
                    analyzed.add(path)
                    _analyze(source, findings, coverage)
                if path.lower().endswith((".md", ".mdc", ".txt")):
                    if not agents.INSTRUCTIONS.search(path):
                        findings.extend(agents.injections(source))
                    queue.extend(_mentions(source, coverage))
        position += 1


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        """A mistake on the command line must not exit with the code of a verdict."""
        self.print_usage(sys.stderr)
        self.exit(64, "%s: error: %s\n" % (self.prog, printable(message, 400)))


def main(argv: Optional[List[str]] = None) -> int:
    parser = _Parser(prog="le-sus", description="Investigate a repo, folder, file or archive without running it.")
    parser.add_argument("target", help="a folder, file or archive (zip, tar, wheel or egg), a published package as npm:name[@version] or pypi:name[==version], "
                        "or a public GitHub repository as https://github.com/owner/repo or github:owner/repo[@ref]")
    parser.add_argument("--against", default="", help="for a package: the earlier version to compare with (default: the release before)")
    parser.add_argument("--online", action="store_true", help="check npm packages against the public registry and OSV (sends names and locked versions)")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--output", help="write the report to this new file instead of stdout")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    named = package.is_package(args.target)
    linked = github.is_repository(args.target)
    if not (named or linked) and not os.path.exists(args.target):
        print("le-sus: target not found", file=sys.stderr)
        return 64
    if args.against and not named:
        print("le-sus: --against is only for npm: and pypi: targets", file=sys.stderr)
        return 64
    try:
        summary = repository = None
        shown = args.target
        if named:
            # Naming a package or a repository is asking for it: this contacts where it is published.
            findings, coverage, summary = package.investigate(args.target, args.against)
        elif linked:
            findings, coverage, repository = github.investigate(args.target, args.online)
        else:
            findings, coverage = investigate(args.target, args.online)
            shown = os.path.abspath(args.target)
        render = report.to_json if args.format == "json" else report.to_markdown
        text = render(shown, findings, coverage, summary, repository)
    except (package.BadSpec, github.BadSpec) as error:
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
