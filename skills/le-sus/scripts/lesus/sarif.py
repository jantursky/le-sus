"""The report as SARIF 2.1.0, for code hosts and pipelines."""
import hashlib
import json
import re
from typing import List, Optional
from urllib.parse import quote

from . import __version__
from .model import Coverage, Finding, printable, verdict
from .report import ordered, seen_coverage

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
HOME = "https://github.com/jantursky/le-sus"
MAX_PATH = 2000
LEVELS = {"high": "error", "medium": "warning", "low": "note", "info": "note"}


def _message(text: str) -> str:
    """Quoted target text must not become a link or a placeholder in a SARIF message."""
    return re.sub(r"([\\\[\]])", r"\\\1", text).replace("{", "{{").replace("}", "}}")


def fingerprint(finding: Finding) -> str:
    """Stable while the rule, the file and the quoted evidence stay the same; moving a line does not change it."""
    parts = "\0".join((finding.rule, finding.path, finding.evidence))
    return hashlib.sha256(parts.encode("utf-8", errors="surrogatepass")).hexdigest()


def _uri(path: str) -> str:
    """The exact path, percent encoded. A name that reaches outside the target is kept as one segment,
    so that a code host cannot take it for a host, an absolute path or another file."""
    try:
        raw = path.encode("utf-8", errors="surrogateescape")
    except UnicodeError:
        raw = path.encode("utf-8", errors="surrogatepass")
    if len(raw) > MAX_PATH:
        return "unsafe-path/too-long-" + hashlib.sha256(raw).hexdigest()
    if path.startswith("/") or ".." in path.split("/"):
        return "unsafe-path/" + quote(raw, safe="").replace("..", "%2E%2E")
    return quote(raw, safe="/!")


def _result(finding: Finding, index: int) -> dict:
    location = {"artifactLocation": {"uri": _uri(finding.path)}}
    if finding.line:
        location["region"] = {"startLine": finding.line}
    text = "%s: %s" % (finding.title, finding.evidence) if finding.evidence else finding.title
    properties = {"severity": finding.severity, "new": finding.new}
    if location["artifactLocation"]["uri"].startswith("unsafe-path/") and not finding.path.startswith("unsafe-path/"):
        properties["unsafePath"] = True
    return {
        "ruleId": finding.rule,
        "ruleIndex": index,
        "level": LEVELS[finding.severity],
        "message": {"text": _message(text)},
        "locations": [{"physicalLocation": location}],
        "partialFingerprints": {"leSus/v1": fingerprint(finding)},
        "properties": properties,
    }


def to_sarif(
    target: str, findings: List[Finding], coverage: Coverage, package: Optional[dict] = None, repository: Optional[dict] = None,
    accepted: Optional[list] = None,
) -> str:
    rules: List[dict] = []
    positions = {}
    results = []
    reasons = {a.finding: a.reason for a in accepted or []}
    for finding in ordered(findings) + ordered(list(reasons)):
        if finding.rule not in positions:
            positions[finding.rule] = len(rules)
            rules.append({"id": finding.rule, "shortDescription": {"text": _message(finding.title)}, "helpUri": HOME + "/blob/main/skills/le-sus/references/rules.md"})
        result = _result(finding, positions[finding.rule])
        if finding in reasons:
            result["suppressions"] = [{"kind": "external", "justification": _message(printable(reasons[finding], 200))}]
        results.append(result)
    seen = seen_coverage(coverage)
    unread = [
        {"level": "warning" if coverage.incomplete else "note", "message": {"text": _message("%s (%d)" % (reason, len(paths)))}}
        for reason, paths in sorted(coverage.skipped.items())
    ]
    properties = {"target": printable(target, 400, secrets=False), "verdict": verdict(findings, coverage), "coverage": seen}
    if package is not None:
        properties["package"] = package
    if repository is not None:
        properties["repository"] = repository
    if accepted is not None:
        properties["accepted"] = len(accepted)
    run = {
        "tool": {"driver": {"name": "Le Sus", "version": __version__, "informationUri": HOME, "rules": rules}},
        "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": unread}],
        "results": results,
        "properties": properties,
    }
    return json.dumps({"$schema": SCHEMA, "version": "2.1.0", "runs": [run]}, indent=2)
