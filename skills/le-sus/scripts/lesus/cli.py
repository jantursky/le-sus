import argparse
import dataclasses
import os
import posixpath
import sys
import time
from typing import Dict, Iterable, List, Optional, Tuple

from . import __version__, accept, follow, github, osv, package, policy, progress, registry, report, sarif
from .analyzers import agents, analyze, dependencies, triggers
from .model import EXIT_CODES, FULL_TEXT, LOCKFILES, SEVERITIES, Coverage, Finding, Source, printable, verdict
from .private import Plan
from .walker import DISK, exists_inside, read_inside, walk

MAX_MENTIONED = 200
MAX_HOOKS = 2000
MAX_RESTED = 20000
# Crafted files can be slow to match; past this the answer is "incomplete" rather than late.
MAX_SECONDS = 120


def _read(target: str, coverage: Coverage, findings: List[Finding], plan: Plan, fs=DISK) -> None:
    analyzed = set()
    mentioned: List[List[str]] = []
    triggered: Dict[str, str] = {}
    pointing: List[Tuple[Source, list]] = []
    partial = set()
    hooks: List[tuple] = []
    deadline = time.monotonic() + MAX_SECONDS
    for source in walk(target, coverage, findings, fs):
        if time.monotonic() > deadline:
            coverage.skip("time limit reached, this and later files not analyzed", source.path, incomplete=True)
            break
        analyzed.add(source.path)
        _analyze(source, findings, coverage)
        if len(hooks) < MAX_HOOKS:
            hooks.extend((source,) + hook for hook in follow.hooks(source))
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
        if any(path + ending in partial for ending in follow.resolutions(triggered[path])):
            coverage.skip("started by a trigger but read for dependencies and credentials only", path, incomplete=True)
    _venv_settings(target, plan, coverage, fs)
    _judge_local(pointing, analyzed, findings)
    _follow(target, triggered, analyzed, findings, coverage, fs)
    _read_mentioned(target, mentioned, analyzed, findings, coverage, fs)
    _judge_hooks(hooks, coverage, findings)


def _venv_settings(target: str, plan: Plan, coverage: Coverage, fs=DISK) -> None:
    """pip reads a configuration of each virtual environment, which the walk leaves out with the folder."""
    if not fs.isdir(target):
        return
    folders = [p for reason, paths in coverage.skipped.items() if reason.startswith("dependency or build folder") for p in paths]
    for folder in [p for p in folders if p.rstrip("/").rsplit("/", 1)[-1] in ("venv", ".venv")][:50]:
        for name in ("pip.conf", "pip.ini"):
            if exists_inside(target, folder + name, fs):
                for source in read_inside(target, folder + name, Coverage(), [], fs):
                    plan.read(source)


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


def _judge_hooks(hooks, coverage: Coverage, findings: List[Finding]) -> None:
    """A build hook is as grave as the code it starts, which may lie in files read earlier or later.

    Its findings rest on those files too, so that a baseline notices when they change.
    """
    if not hooks:
        return
    below: Dict[str, List[str]] = {}
    for path in coverage.digests:
        names = {path, path[:-3] if path.endswith(".py") else path, "."}
        parent = path
        while "/" in parent:
            parent = parent.rsplit("/", 1)[0]
            names.add(parent)
        for name in names:
            below.setdefault(name, []).append(path)
    reported: Dict[Tuple[str, str, str], int] = {}
    for at, item in enumerate(findings):
        reported.setdefault((item.path, item.rule, item.evidence if item.rule == "LS323" else ""), at)
    rested = set()
    for source, rule, event, command, files in hooks:
        started = sorted({p for f in files for p in below.get(f, ())})
        for path in started:
            if (source.path, path) not in rested and len(rested) < MAX_RESTED:
                rested.add((source.path, path))
                coverage.remember(source.path, path + "\0" + coverage.digests[path])
        language = {"LS320": ".rs", "LS323": ".php", "LS324": ".py"}[rule]
        runs = next((p for p in started if language in coverage.fetching.get(p, ())), None)
        if runs is None:
            continue
        key = (source.path, rule, printable(command) if rule == "LS323" else "")
        at = reported.get(key)
        if at is None and rule == "LS323":
            reported[key] = at = len(findings)
            findings.append(triggers.composer_finding(source, event, command, "low"))
        if at is not None and findings[at].severity != "high":
            item = findings[at]
            findings[at] = dataclasses.replace(item, severity="high", title=item.title + " and starts code that fetches or decodes",
                                               evidence=printable("%s (%s)" % (item.evidence, runs)))
            reported[key] = at


def _analyze(source: Source, findings: List[Finding], coverage: Coverage) -> None:
    found = triggers.languages(source)
    if found:
        coverage.fetching.setdefault(source.path, set()).update(found)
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
        for ecosystem, pinned in sorted(plan.others(coverage).items()):
            findings.extend(osv.check(pinned, coverage, send, ecosystem))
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
            wanted.extend(path + ending for ending in follow.resolutions(source.path))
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
        candidates = [path + ending for ending in follow.resolutions(origin)]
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


RENDERERS = {"markdown": report.to_markdown, "json": report.to_json, "sarif": sarif.to_sarif}


def exit_code(findings: List[Finding], coverage: Coverage, fail_on: Optional[str] = None) -> int:
    """With a threshold, only findings at or above it fail; what was not read never passes."""
    if not fail_on:
        return EXIT_CODES[verdict(findings, coverage)]
    failing = SEVERITIES[: SEVERITIES.index(fail_on) + 1]
    found = {f.severity for f in findings}.intersection(failing)
    if "high" in found:
        return EXIT_CODES["HIGH-RISK INDICATORS"]
    if found:
        return EXIT_CODES["NEEDS REVIEW"]
    if coverage.incomplete or not coverage.analyzed:
        return EXIT_CODES["INCOMPLETE"]
    return 0


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        """A mistake on the command line must not exit with the code of a verdict."""
        self.print_usage(sys.stderr)
        self.exit(64, "%s: error: %s\n" % (self.prog, printable(message, 400)))


def _emit(text: str, output: Optional[str]) -> bool:
    if not output:
        sys.stdout.buffer.write((text + "\n").encode("utf-8", errors="replace"))
        return True
    try:
        with open(output, "x", encoding="utf-8", errors="replace") as handle:
            handle.write(text)
    except OSError as error:
        print("le-sus: cannot write report to --output %s: %s" % (printable(output, 400), error.strerror), file=sys.stderr)
        return False
    return True


def _installed(parser, args) -> int:
    from . import inventory

    for option, given in (("a target", args.target is not None), ("--online", args.online), ("--against", args.against),
                          ("--baseline", args.baseline is not None), ("--write-baseline", args.write_baseline is not None),
                          ("--policy", args.policy is not None)):
        if given:
            parser.error("--installed does not take %s" % option)
    if args.home is not None and not os.path.isdir(args.home):
        parser.error("--home: not a folder")
    try:
        ignored = [accept.parse_ignore(value) for value in args.ignore]
        for option, value in (("--output", args.output), ("--snapshot", args.snapshot), ("--since", args.since)):
            if value == "":
                raise accept.BadAcceptance("%s: needs a file name, got an empty value" % option)
        for option, value in (("--output", args.output), ("--snapshot", args.snapshot)):
            if value:
                accept.writable(option, value)
        if args.output and args.snapshot and accept.same_new_file(args.output, args.snapshot):
            raise accept.BadAcceptance("--snapshot and --output name the same file")
        saved = inventory.load(args.since) if args.since else None
    except (accept.BadAcceptance, inventory.BadSnapshot) as error:
        print("le-sus: %s" % error, file=sys.stderr)
        return 64
    try:
        with progress.shown(sys.stderr):
            items, findings, coverage = inventory.collect(args.home or "")
        accepted = None
        if ignored:
            findings, accepted = accept.apply(findings, coverage, ignored, set())
        about = inventory.summary(items, saved)
        shown = "installed agent extensions"
        if args.format == "sarif":
            text = sarif.to_sarif(shown, findings, coverage, None, None, accepted)
        else:
            text = RENDERERS[args.format](shown, findings, coverage, None, None, accepted, about)
    except Exception as error:
        print("le-sus: inventory failed, result is INCOMPLETE (%s)" % type(error).__name__, file=sys.stderr)
        return EXIT_CODES["INCOMPLETE"]
    if not _emit(text, args.output):
        return 64
    if args.snapshot:
        try:
            inventory.save(args.snapshot, items)
        except OSError as error:
            print("le-sus: cannot write --snapshot %s: %s" % (printable(args.snapshot, 400), error.strerror), file=sys.stderr)
            return 64
        print("le-sus: snapshot written with %d item(s)" % len(items), file=sys.stderr)
    return exit_code(findings, coverage, args.fail_on)


def main(argv: Optional[List[str]] = None) -> int:
    parser = _Parser(prog="le-sus", description="Investigate a repo, folder, file or archive without running it.")
    parser.add_argument("target", nargs="?", help="a folder, file or archive (zip, tar, wheel or egg), a published package as npm:name[@version] or pypi:name[==version], "
                        "or a public GitHub repository as https://github.com/owner/repo or github:owner/repo[@ref]")
    parser.add_argument("--installed", action="store_true", help="instead of a target: the skills, plugins, hooks and MCP servers installed for coding agents of this user; reads only, sends nothing")
    parser.add_argument("--home", help="with --installed: look below this folder instead of your home folder")
    parser.add_argument("--snapshot", help="with --installed: save names and digests of what was found to this new file")
    parser.add_argument("--since", help="with --installed: say what was added, changed or removed since this snapshot")
    parser.add_argument("--against", default="", help="for a package: the earlier version to compare with (default: the release before)")
    parser.add_argument("--online", action="store_true", help="check npm packages against the public registry and OSV (sends names and locked versions)")
    parser.add_argument("--format", choices=tuple(RENDERERS), default="markdown")
    parser.add_argument("--fail-on", choices=SEVERITIES, help="exit 0 unless a finding of this severity or higher is reported; an incomplete scan still exits 3")
    parser.add_argument("--output", help="write the report to this new file instead of stdout")
    parser.add_argument("--ignore", action="append", default=[], metavar="RULE[:PATTERN]", help="set aside findings of this rule, optionally only on paths matching the pattern; repeatable")
    parser.add_argument("--baseline", help="set aside the findings listed in this file, as long as their files are unchanged; it must lie outside the target")
    parser.add_argument("--write-baseline", help="write the findings of this scan to this new file outside the target")
    parser.add_argument("--policy", help="apply the policy in this file: rules left out, severities changed, suppressions with an expiry date; it must lie outside the target")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--mcp", action="store_true", help="serve the MCP protocol on stdin and stdout; takes nothing else")
    args = parser.parse_args(argv)
    if args.mcp:
        if len(sys.argv[1:] if argv is None else argv) != 1:
            parser.error("--mcp takes nothing else")
        from . import mcp  # imports this module, so only here

        return mcp.main()
    if args.installed:
        return _installed(parser, args)
    if args.home is not None or args.snapshot is not None or args.since is not None:
        parser.error("--home, --snapshot and --since are only for --installed")
    if args.target is None:
        parser.error("give a target, or --installed")
    named = package.is_package(args.target)
    linked = github.is_repository(args.target)
    if not (named or linked) and not os.path.exists(args.target):
        print("le-sus: target not found: %s" % printable(args.target, 400), file=sys.stderr)
        return 64
    if args.against and not named:
        print("le-sus: --against is only for npm: and pypi: targets", file=sys.stderr)
        return 64
    local = None if named or linked else args.target
    try:
        # Mistakes in these must not cost a scan first.
        ignored = [accept.parse_ignore(value) for value in args.ignore]
        for option, value in (("--baseline", args.baseline), ("--write-baseline", args.write_baseline), ("--output", args.output), ("--policy", args.policy)):
            if value == "":
                raise accept.BadAcceptance("%s: needs a file name, got an empty value" % option)
        known = accept.load(args.baseline, local) if args.baseline else set()
        policy_file = policy.load(args.policy, local) if args.policy else None
        if args.output:
            accept.writable("--output", args.output)
        if args.write_baseline:
            accept.outside("--write-baseline", args.write_baseline, local)
            accept.writable("--write-baseline", args.write_baseline)
            if args.output and accept.same_new_file(args.output, args.write_baseline):
                raise accept.BadAcceptance("--write-baseline and --output name the same file")
    except accept.BadAcceptance as error:
        print("le-sus: %s" % error, file=sys.stderr)
        return 64
    try:
        summary = repository = outcome = None
        shown = args.target
        with progress.shown(sys.stderr):
            if named:
                # Naming a package or a repository is asking for it: this contacts where it is published.
                findings, coverage, summary = package.investigate(args.target, args.against)
            elif linked:
                findings, coverage, repository = github.investigate(args.target, args.online)
            else:
                findings, coverage = investigate(args.target, args.online)
                shown = os.path.abspath(args.target)
        if policy_file:
            outcome = policy.apply(findings, policy_file)
            findings = outcome.findings
        accepted = list(outcome.accepted) if outcome else None
        if ignored or args.baseline:
            if args.write_baseline:
                # What an earlier baseline holds goes into the new one; what an option ignores does not.
                judged = accept.apply(findings, coverage, ignored, set())[0]
            findings, more = accept.apply(findings, coverage, ignored, known)
            accepted = more if accepted is None else accepted + more
        elif args.write_baseline:
            judged = findings
        if args.format == "sarif":
            text = sarif.to_sarif(shown, findings, coverage, summary, repository, accepted)
        else:
            text = RENDERERS[args.format](shown, findings, coverage, summary, repository, accepted,
                                          policy=outcome.summary if outcome else None)
    except (package.BadSpec, github.BadSpec) as error:
        option = getattr(error, "option", "target")
        print("le-sus: %s %s: %s" % (option, printable(args.against if option == "--against" else args.target, 400), error), file=sys.stderr)
        return 64
    except Exception as error:  # a crash must never look like a verdict
        print("le-sus: investigation failed, result is INCOMPLETE (%s)" % type(error).__name__, file=sys.stderr)
        return EXIT_CODES["INCOMPLETE"]
    if not _emit(text, args.output):
        return 64
    if args.write_baseline:
        try:
            held, left = accept.write(args.write_baseline, judged, coverage)
        except accept.BadAcceptance as error:
            print("le-sus: %s" % error, file=sys.stderr)
            return 64
        except OSError as error:
            print("le-sus: cannot write --write-baseline %s: %s" % (printable(args.write_baseline, 400), error.strerror), file=sys.stderr)
            return 64
        note = "; %d rest on no file and cannot be listed" % left if left else ""
        print("le-sus: baseline written with %d finding(s)%s" % (held, note), file=sys.stderr)
    return exit_code(findings, coverage, args.fail_on)
