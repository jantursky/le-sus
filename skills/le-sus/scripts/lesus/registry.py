"""Optional lookups on the public npm registry. Anonymous, metadata only, nothing installed."""
import http.client
import json
import os
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Callable, Dict, Iterator, List, Optional, Tuple

from .model import Coverage, Finding, printable

BASE = "https://registry.npmjs.org/"
NEW_DAYS = 30
MAX_LOOKUPS = 300
MAX_PER_NAME = 20
MAX_BODY = 150 * 1024 * 1024
NAME = re.compile(r"^(?:@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*$", re.I)
INSTALL_SCRIPTS = ("preinstall", "install", "postinstall")
SYSTEM_CA = "/etc/ssl/cert.pem"


class Missing(Exception):
    pass


def _context() -> ssl.SSLContext:
    """Verification stays on. Some Python builds ship without a CA bundle, so borrow the system's."""
    context = ssl.create_default_context()
    if not ssl.get_default_verify_paths().cafile and os.path.isfile(SYSTEM_CA):
        context.load_verify_locations(SYSTEM_CA)
    return context


class _Pinned(urllib.request.HTTPRedirectHandler):
    def __init__(self, hosts) -> None:
        self.hosts = hosts

    def redirect_request(self, request, handle, code, message, headers, new):
        if not within(new, self.hosts):
            raise urllib.error.URLError("redirect to another host refused")
        return super().redirect_request(request, handle, code, message, headers, new)


def within(url: str, hosts) -> bool:
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    return parts.scheme == "https" and parts.netloc in hosts


def open_url(request: urllib.request.Request, hosts, timeout: int):
    """Opens a request that may be redirected only within `hosts`."""
    opener = urllib.request.build_opener(_Pinned(hosts), urllib.request.HTTPSHandler(context=_context()))
    return opener.open(request, timeout=timeout)


def read_url(url: str, hosts, limit: int) -> bytes:
    """Anonymous GET of at most `limit` bytes, staying on `hosts`. A 404 raises `Missing`."""
    if not within(url, hosts):
        raise ValueError("address outside the expected hosts")
    request = urllib.request.Request(url, headers={"User-Agent": "le-sus"})
    try:
        with open_url(request, hosts, 30) as response:
            body = response.read(limit + 1)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            raise Missing(url) from error
        raise
    if len(body) > limit:
        raise ValueError("download larger than %d MiB" % (limit // (1024 * 1024)))
    return body


def fetch(name: str) -> dict:
    url = BASE + urllib.parse.quote(name, safe="@")
    request = urllib.request.Request(url, headers={"User-Agent": "le-sus", "Accept": "application/json"})
    try:
        with open_url(request, ("registry.npmjs.org",), 20) as response:
            body = response.read(MAX_BODY + 1)
        if len(body) > MAX_BODY:
            raise ValueError("metadata too large for %s" % name)
        return json.loads(body)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            raise Missing(name) from error
        raise


def _age_days(meta: dict, now: datetime) -> Optional[int]:
    created = (meta.get("time") or {}).get("created")
    if not isinstance(created, str):
        return None
    try:
        return (now - datetime.fromisoformat(created[:19]).replace(tzinfo=timezone.utc)).days
    except ValueError:
        return None


def _latest(meta: dict) -> dict:
    version = (meta.get("dist-tags") or {}).get("latest")
    return (meta.get("versions") or {}).get(version) or {}


def _judge(report, meta: dict, pins: List[str], now: datetime) -> Tuple[List[Finding], List[str]]:
    """What one package's metadata says, and which of its dependencies to look up as well."""
    found: List[Finding] = []
    children: List[str] = []
    latest = _latest(meta)
    published = meta.get("versions") or {}
    noted = {"LS415": 0, "LS412": 0}
    for version in pins:
        if published and version not in published:
            if noted["LS415"] < MAX_PER_NAME:
                noted["LS415"] += 1
                found.append(report("LS415", "high", "Locked version is not on the public registry", ": " + version))
        elif version in published:
            scripts = [s for s in INSTALL_SCRIPTS if s in (published[version].get("scripts") or {})]
            if scripts and published[version] != latest and noted["LS412"] < MAX_PER_NAME:
                noted["LS412"] += 1
                found.append(report("LS412", "low", "Published package has install scripts", "@%s: %s" % (version, ", ".join(scripts))))
    age = _age_days(meta, now)
    if age is not None and age < NEW_DAYS:
        found.append(report("LS411", "medium", "Package is very new", ": created %d day(s) ago" % age))
        children = sorted(latest.get("dependencies") or {})
    scripts = latest.get("scripts") or {}
    hooks = [s for s in INSTALL_SCRIPTS if s in scripts]
    if hooks:
        found.append(report("LS412", "low", "Published package has install scripts", ": " + ", ".join(hooks)))
    return found, children


def check(
    wanted: Dict[str, str],
    coverage: Coverage,
    get: Callable[[str], dict] = fetch,
    now: Optional[datetime] = None,
    locked: Optional[Dict[Tuple[str, str], str]] = None,
) -> Iterator[Finding]:
    """`wanted` maps a package name to the file that declares it.

    Dependencies of a very new package are looked up too, because a clean
    wrapper can hide its payload one level down.
    """
    now = now or datetime.now(timezone.utc)
    pinned: Dict[str, List[str]] = {}
    for name, version in sorted(locked or {}):
        pinned.setdefault(name, []).append(version)
    queue: List[Tuple[str, str, str]] = [(name, path, "") for name, path in sorted(wanted.items())]
    seen = set()
    done = failed = 0
    reason = ""
    while queue:
        name, path, parent = queue.pop(0)
        if name in seen or not NAME.match(name):
            continue
        if done == MAX_LOOKUPS:
            coverage.incomplete = True
            break
        seen.add(name)
        done += 1
        label = "%s (required by %s)" % (name, parent) if parent else name

        def report(rule: str, severity: str, title: str, detail: str = "") -> Finding:
            return Finding(rule, severity, title, path, 0, printable(label + detail))

        try:
            meta = get(name)
            found, children = _judge(report, meta, pinned.get(name, []), now)
        except Missing:
            yield report("LS410", "high", "Package is not on the public registry: removed, private or never published")
            continue
        # Metadata is written by publishers; an odd shape costs that one lookup, nothing else.
        except (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError, http.client.HTTPException) as error:
            reason = printable(str(error))
            failed += 1
            coverage.incomplete = True
            continue
        yield from found
        for child in children:
            queue.insert(0, (child, path, name))
    coverage.online = "%d package(s) looked up, %d failed" % (done, failed)
    if failed:
        coverage.online += " (last error: %s)" % reason
