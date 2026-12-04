"""Optional lookup of locked npm versions in the OSV database. Sends names and versions only."""
import http.client
import json
import urllib.request
from typing import Callable, Dict, Iterator, List, Tuple

from .model import Coverage, Finding, printable
from .registry import NAME, _context

URL = "https://api.osv.dev/v1/querybatch"
BATCH = 500
MAX_VERSIONS = 5000
MAX_BODY = 20 * 1024 * 1024
MAX_ADVISORIES = 50


def post(payload: dict) -> dict:
    request = urllib.request.Request(
        URL, data=json.dumps(payload).encode(), headers={"User-Agent": "le-sus", "Content-Type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=30, context=_context()) as response:
        body = response.read(MAX_BODY + 1)
    if len(body) > MAX_BODY:
        raise ValueError("OSV answer too large")
    return json.loads(body)


def check(locked: Dict[Tuple[str, str], str], coverage: Coverage, send: Callable[[dict], dict] = post) -> Iterator[Finding]:
    """`locked` maps (name, version) to the lockfile that pins it."""
    pairs: List[Tuple[str, str]] = sorted(p for p in locked if NAME.match(p[0]))
    if not pairs:
        return
    if len(pairs) > MAX_VERSIONS:
        pairs = pairs[:MAX_VERSIONS]
        coverage.incomplete = True
    checked = advisories = 0
    for start in range(0, len(pairs), BATCH):
        batch = pairs[start : start + BATCH]
        queries = [{"package": {"name": n, "ecosystem": "npm"}, "version": v} for n, v in batch]
        try:
            results = send({"queries": queries})["results"]
            if len(results) != len(batch):
                raise ValueError("OSV answer does not match the question")
        except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException) as error:
            coverage.incomplete = True
            coverage.online += "; OSV failed: %s" % printable(str(error))
            break
        checked += len(batch)
        for (name, version), result in zip(batch, results):
            ids = [str(v.get("id")) for v in (result or {}).get("vulns") or []]
            if not ids:
                continue
            label = "%s@%s: %s" % (name, version, ", ".join(sorted(ids, key=lambda i: not i.startswith("MAL-"))[:4]))
            if any(i.startswith("MAL-") for i in ids):
                yield Finding("LS413", "high", "Locked version is reported as malicious", locked[name, version], 0, printable(label))
            elif advisories < MAX_ADVISORIES:
                advisories += 1
                yield Finding("LS414", "low", "Locked version has known vulnerabilities", locked[name, version], 0, printable(label))
    coverage.online += "; %d locked version(s) checked in OSV" % checked
