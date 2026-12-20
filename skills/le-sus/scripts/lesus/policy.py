"""A policy the caller names: rules left out, severities changed and dated suppressions.

It is read only from the path the caller gives with --policy, never from inside the target, for the same reason as a
baseline: nothing in a target configures a scan. A suppression stops applying on its expiry date, and its finding is
reported again.
"""
import datetime
import dataclasses
import json
import os
from typing import List, NamedTuple, Optional, Sequence, Tuple

from . import accept
from .accept import BadAcceptance

from .model import SEVERITIES, Finding, printable

SCHEMA = 1
MAX_BYTES = 1024 * 1024
KEYS = ("schema", "disabled_rules", "severity_overrides", "suppressions")
SUPPRESSION_KEYS = ("rule", "path", "reason", "expires")

RULES = frozenset({
    "LS101", "LS102", "LS103", "LS104", "LS105", "LS106", "LS107", "LS108", "LS109", "LS110",
    "LS111", "LS112", "LS113", "LS114", "LS201", "LS202", "LS203", "LS301", "LS302", "LS303",
    "LS304", "LS305", "LS306", "LS307", "LS308", "LS309", "LS310", "LS311", "LS312", "LS313",
    "LS314", "LS315", "LS316", "LS317", "LS318", "LS319", "LS320", "LS321", "LS322", "LS323",
    "LS324", "LS401", "LS402", "LS403", "LS404", "LS405", "LS406", "LS407", "LS408", "LS410",
    "LS411", "LS412", "LS413", "LS414", "LS415", "LS420", "LS421", "LS423", "LS424", "LS425",
    "LS426", "LS427", "LS428", "LS429", "LS430", "LS501", "LS502", "LS503", "LS504", "LS505",
    "LS506", "LS507", "LS508", "LS509", "LS601", "LS701", "LS702", "LS703", "LS704", "LS801",
    "LS802", "LS803", "LS804", "LS805", "LS806", "LS901", "LS902", "LS903", "LS904", "LS905",
    "LS906", "LS911", "LS912", "LS913", "LS914", "LS915", "LS916", "LS917", "LS921", "LS922",
    "LS923", "LS924",
})


class Suppression(NamedTuple):
    rule: str
    path: str
    reason: str
    expires: datetime.date


class Policy(NamedTuple):
    name: str
    disabled: frozenset
    overrides: dict
    suppressions: Tuple[Suppression, ...]


class Outcome(NamedTuple):
    findings: List[Finding]
    accepted: List[accept.Accepted]
    summary: dict


def _bad(path: str, message: str) -> BadAcceptance:
    return BadAcceptance("--policy %s: %s" % (printable(path, 400, secrets=False), message))


def _rule(path: str, value, where: str) -> str:
    if not isinstance(value, str) or value not in RULES:
        raise _bad(path, "%s is not a rule ID: %s" % (where, printable(str(value), 80, secrets=False)))
    return value


def _date(path: str, value, where: str) -> datetime.date:
    try:
        if not isinstance(value, str) or len(value) != 10:
            raise ValueError
        return datetime.date.fromisoformat(value)
    except ValueError:
        raise _bad(path, "%s must be a date as YYYY-MM-DD, got %s" % (where, printable(str(value), 40, secrets=False)))


def _suppression(path: str, entry, index: int) -> Suppression:
    where = "suppressions[%d]" % index
    if not isinstance(entry, dict):
        raise _bad(path, "%s must be an object" % where)
    unknown = sorted(set(entry) - set(SUPPRESSION_KEYS))
    if unknown:
        raise _bad(path, "%s has an unknown key %s" % (where, printable(unknown[0], 40, secrets=False)))
    for key in SUPPRESSION_KEYS:
        if key not in entry:
            raise _bad(path, "%s has no %s" % (where, key))
    rule = _rule(path, entry["rule"], where + ".rule")
    pattern, reason = entry["path"], entry["reason"]
    if not isinstance(pattern, str) or not pattern:
        raise _bad(path, "%s.path must be a non-empty pattern" % where)
    if not isinstance(reason, str) or not reason.strip():
        raise _bad(path, "%s has no reason; say why the finding is accepted" % where)
    return Suppression(rule, pattern, reason.strip(), _date(path, entry["expires"], where + ".expires"))


def load(path: str, target: Optional[str]) -> Policy:
    """Reads the policy the caller names; raises BadAcceptance with a message fit to show."""
    accept.outside("--policy", path, target)
    try:
        if not os.path.isfile(path):
            raise _bad(path, "not a file")
        with open(path, "rb") as handle:
            data = handle.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise _bad(path, "larger than 1 MiB")
        document = json.loads(data.decode("utf-8"))
    except BadAcceptance:
        raise
    except OSError as error:
        raise _bad(path, error.strerror or "cannot be read")
    except (ValueError, RecursionError):
        raise _bad(path, "not valid JSON")
    if not isinstance(document, dict):
        raise _bad(path, "must be a JSON object")
    unknown = sorted(set(document) - set(KEYS))
    if unknown:
        raise _bad(path, "unknown key %s" % printable(unknown[0], 40, secrets=False))
    if document.get("schema") != SCHEMA or isinstance(document.get("schema"), bool):
        raise _bad(path, "schema must be %d" % SCHEMA)
    disabled = document.get("disabled_rules", [])
    if not isinstance(disabled, list):
        raise _bad(path, "disabled_rules must be a list")
    overrides = document.get("severity_overrides", {})
    if not isinstance(overrides, dict):
        raise _bad(path, "severity_overrides must be an object")
    suppressions = document.get("suppressions", [])
    if not isinstance(suppressions, list):
        raise _bad(path, "suppressions must be a list")
    changed = {}
    for rule, severity in overrides.items():
        _rule(path, rule, "severity_overrides key")
        if severity not in SEVERITIES:
            raise _bad(path, "severity_overrides.%s: %s is not a severity" % (rule, printable(str(severity), 40, secrets=False)))
        changed[rule] = severity
    return Policy(
        name=os.path.basename(path),
        disabled=frozenset(_rule(path, rule, "disabled_rules entry") for rule in disabled),
        overrides=changed,
        suppressions=tuple(_suppression(path, entry, index) for index, entry in enumerate(suppressions)),
    )


def apply(findings: List[Finding], policy: Policy, today: Optional[datetime.date] = None) -> Outcome:
    """Drops disabled rules, changes severities, sets aside suppressed findings; expired ones stay and say so."""
    today = today or datetime.datetime.now(datetime.timezone.utc).date()
    kept: List[Finding] = []
    aside: List[accept.Accepted] = []
    expired = 0
    for finding in findings:
        if finding.rule in policy.disabled:
            continue
        if finding.rule in policy.overrides:
            finding = dataclasses.replace(finding, severity=policy.overrides[finding.rule])
        match = next((s for s in policy.suppressions if s.rule == finding.rule and accept._matches(finding.path, s.path)), None)
        if match and match.expires >= today:
            aside.append(accept.Accepted(finding, "policy: " + printable(match.reason, 200, secrets=False)))
        elif match:
            expired += 1
            kept.append(dataclasses.replace(finding, title="%s (suppression expired %s: %s)" % (
                finding.title, match.expires.isoformat(), printable(match.reason, 200, secrets=False))))
        else:
            kept.append(finding)
    summary = {
        "file": policy.name,
        "disabled": sorted(policy.disabled),
        "overridden": sorted(policy.overrides),
        "suppressed": len(aside),
        "expired": expired,
    }
    return Outcome(kept, aside, summary)
