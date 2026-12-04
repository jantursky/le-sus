import argparse
import os
import sys
from typing import Dict, List, Optional

from . import __version__, follow, registry, report
from .analyzers import analyze, dependencies
from .model import EXIT_CODES, Coverage, Finding, printable, verdict
from .walker import read_inside, walk


def investigate(target: str, online: bool = False):
    coverage = Coverage()
    findings: List[Finding] = []
    wanted: Dict[str, str] = {}
    local = set()
    analyzed = set()
    triggered: Dict[str, str] = {}
    for source in walk(target, coverage, findings):
        analyzed.add(source.path)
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
    _follow(target, triggered, analyzed, findings, coverage)
    if online:
        findings.extend(registry.check({k: v for k, v in wanted.items() if k not in local}, coverage))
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


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="le-sus", description="Investigate a repo, folder, file or archive without running it.")
    parser.add_argument("target")
    parser.add_argument("--online", action="store_true", help="look up declared npm packages on the public registry (sends their names)")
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
