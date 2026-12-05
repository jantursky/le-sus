"""Optional lookup of locked versions in the OSV database. Sends names and versions only."""
import http.client
import json
import re
import urllib.request
from typing import Callable, Dict, Iterator, List, Tuple

from .model import Coverage, Finding, printable
from .registry import NAME, open_url

URL = "https://api.osv.dev/v1/querybatch"
BATCH = 500
MAX_VERSIONS = 5000
MAX_BODY = 20 * 1024 * 1024
MAX_ADVISORIES = 50
# What a name may look like before it is put into a question, outside npm.
NAMES = {
    "PyPI": re.compile(r"[A-Za-z0-9][\w.-]{0,200}\Z"),
    "crates.io": re.compile(r"[A-Za-z][\w-]{0,63}\Z"),
    "Go": re.compile(r"(?=.{1,500}\Z)[\w.~-]+(?:/[\w.~+-]+)*\Z"),
}


def post(payload: dict) -> dict:
    request = urllib.request.Request(
        URL, data=json.dumps(payload).encode(), headers={"User-Agent": "le-sus", "Content-Type": "application/json"}
    )
    with open_url(request, ("api.osv.dev",), 30) as response:
        body = response.read(MAX_BODY + 1)
    if len(body) > MAX_BODY:
        raise ValueError("OSV answer too large")
    return json.loads(body)


def reported_malicious(name: str, ecosystem: str, send: Callable[[dict], dict] = post) -> List[str]:
    """Malware advisories for a name at any version, which outlive the package's removal."""
    results = send({"queries": [{"package": {"name": name, "ecosystem": ecosystem}}]})["results"]
    found = (results[0] or {}).get("vulns") or []
    return sorted(str(v.get("id")) for v in found if str(v.get("id")).startswith("MAL-"))


def check(
    locked: Dict[Tuple[str, str], str], coverage: Coverage, send: Callable[[dict], dict] = post, ecosystem: str = "npm"
) -> Iterator[Finding]:
    """`locked` maps (name, version) to the lockfile that pins it."""
    valid = NAMES.get(ecosystem, NAME)
    pairs: List[Tuple[str, str]] = sorted(p for p in locked if valid.match(p[0]))
    if not pairs:
        return
    if len(pairs) > MAX_VERSIONS:
        pairs = pairs[:MAX_VERSIONS]
        coverage.incomplete = True
    checked = advisories = 0
    for start in range(0, len(pairs), BATCH):
        batch = pairs[start : start + BATCH]
        queries = [{"package": {"name": n, "ecosystem": ecosystem}, "version": v} for n, v in batch]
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
    coverage.online += "; %d locked %sversion(s) checked in OSV" % (checked, "" if ecosystem == "npm" else ecosystem + " ")
