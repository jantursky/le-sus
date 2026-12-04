"""Checks a published npm or PyPI package by name, before anyone installs it.

The archives are downloaded into memory and read like any other archive. Nothing is installed,
built or extracted, and no package manager is called. The planning and examining steps take
their bytes from the caller, so a host without sockets can supply them.
"""
import base64
import binascii
import contextlib
import dataclasses
import hashlib
import http.client
import json
import os
import re
import tempfile
import time
import urllib.parse
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional, Tuple, Iterator

from . import osv, registry
from .analyzers.common import load_json
from .model import Coverage, Finding, printable, Source
from .walker import walk

PREFIXES = ("npm:", "pypi:")
HOSTS = ("registry.npmjs.org", "pypi.org", "files.pythonhosted.org")
MAX_METADATA = 150 * 1024 * 1024
MAX_ARTIFACT = 60 * 1024 * 1024
# A release may have dozens of builds; these bound how many are read.
MAX_BUILDS = 4
MAX_BUILD_BYTES = 80 * 1024 * 1024
MAX_SECONDS = 240
STRENGTH = ("sha512", "sha384", "sha256", "sha1")
OUTSIDE = "(outside the package folder)/"
EXACT = {"npm": re.compile(r"^v?\d+\.\d+\.\d+"), "pypi": re.compile(r"^v?\d")}
FRESH_DAYS = 3
DORMANT_DAYS = 365
LISTED = 50
EARLIER_PUBLISHERS = 20
PYPI_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,200}[A-Za-z0-9])?$")
VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+!_-]{0,100}$")
PRERELEASE = {"npm": re.compile(r"^[^+]*-"), "pypi": re.compile(r"(?:a|b|rc|alpha|beta|dev|preview)\.?\d*", re.I)}
SDIST = (".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".zip")
DIST_INFO = re.compile(r"^[^/]+\.(dist-info|data)/")
REQUIRES = re.compile(r"^Requires-Dist:[ \t]*([A-Za-z0-9][A-Za-z0-9._-]*)([^\n]*)", re.M | re.I)
# A requirement that only an optional extra asks for.
EXTRA_ONLY = re.compile(r";(?![^\n]*\bor\b)[^\n]*\bextra\s*==")
METADATA = "registry metadata"


class BadSpec(ValueError):
    """What was asked cannot be used; `option` names the argument at fault."""

    def __init__(self, message: str, option: str = "target") -> None:
        super().__init__(message)
        self.option = option


@dataclasses.dataclass(frozen=True)
class Spec:
    ecosystem: str
    name: str
    version: str = ""

    def __str__(self) -> str:
        return "%s:%s%s" % (self.ecosystem, self.name, "@" + self.version if self.version else "")


@dataclasses.dataclass(frozen=True)
class Artifact:
    kind: str  # "npm", "sdist" or "wheel"
    filename: str
    url: str
    digests: Tuple[Tuple[str, str], ...]  # (algorithm, hex)


@dataclasses.dataclass
class Release:
    version: str
    published: Optional[datetime]
    artifacts: List[Artifact]
    meta: dict
    unread: List[str] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class Plan:
    spec: Spec
    metadata: dict
    release: Optional[Release]
    previous: Optional[Release]
    findings: List[Finding] = dataclasses.field(default_factory=list)

    def downloads(self) -> List[str]:
        releases = [r for r in (self.release, self.previous) if r]
        return [a.url for r in releases for a in r.artifacts]


def is_package(target: str) -> bool:
    return target.startswith(PREFIXES)


def parse(target: str) -> Spec:
    ecosystem, _, rest = target.partition(":")
    if ecosystem + ":" not in PREFIXES:
        raise BadSpec("start with npm: or pypi:")
    if ecosystem == "pypi" and "==" in rest:
        name, _, version = rest.partition("==")
    else:
        at = rest.rfind("@")
        name, version = (rest[:at], rest[at + 1 :]) if at > 0 else (rest, "")
    pattern = registry.NAME if ecosystem == "npm" else PYPI_NAME
    if len(name) > 214 or not pattern.match(name):
        raise BadSpec("not a valid %s package name" % ecosystem)
    if version and not VERSION.match(version):
        raise BadSpec("not a valid version")
    return Spec(ecosystem, name, version)


def metadata_url(spec: Spec) -> str:
    if spec.ecosystem == "npm":
        return registry.BASE + urllib.parse.quote(spec.name, safe="@")
    return "https://pypi.org/pypi/%s/json" % urllib.parse.quote(spec.name, safe="")


def allowed(url: str) -> bool:
    return registry.within(url, HOSTS)


def download(url: str, limit: int) -> bytes:
    """Anonymous, and only ever to the public registries."""
    return registry.read_url(url, HOSTS, limit)


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _when(value) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value[:19]).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _order(version: str) -> Tuple[int, ...]:
    release = re.match(r"^(?:\d+!)?(\d+(?:\.\d+)*)", version)
    numbers = [int(n) for n in release.group(1).split(".")] if release else []
    return tuple(numbers + [0] * (4 - len(numbers)))


def _hex(integrity: str) -> Optional[Tuple[str, str]]:
    algorithm, _, encoded = integrity.partition("-")
    if algorithm not in ("sha512", "sha384", "sha256", "sha1"):
        return None
    try:
        return algorithm, base64.b64decode(encoded.split("?")[0], validate=True).hex()
    except (binascii.Error, ValueError):
        return None


def _npm_release(version: str, metadata: dict) -> Release:
    meta = _dict(_dict(metadata.get("versions")).get(version))
    dist = _dict(meta.get("dist"))
    digests = [d for d in (_hex(i) for i in str(dist.get("integrity") or "").split()) if d]
    if not digests and isinstance(dist.get("shasum"), str):
        digests = [("sha1", dist["shasum"].lower())]
    url = dist.get("tarball")
    release = Release(version, _when(_dict(metadata.get("time")).get(version)), [], meta)
    if isinstance(url, str) and allowed(url):
        release.artifacts.append(Artifact("npm", "package.tgz", url, tuple(digests)))
    else:
        release.unread.append("archive address is missing or outside the public registry")
    return release


def _pypi_files(version: str, metadata: dict) -> List[dict]:
    files = _dict(metadata.get("releases")).get(version)
    return [f for f in files if isinstance(f, dict)] if isinstance(files, list) else []


def _pypi_release(version: str, metadata: dict) -> Release:
    files = _pypi_files(version, metadata)
    uploaded = [w for w in (_when(f.get("upload_time_iso_8601")) for f in files) if w]
    release = Release(version, min(uploaded) if uploaded else None, [], {"files": files})
    sources = [f for f in files if f.get("packagetype") == "sdist"]
    wheels = sorted((f for f in files if str(f.get("filename", "")).endswith(".whl")),
                    key=lambda f: (not str(f["filename"]).endswith("-none-any.whl"), str(f["filename"])))
    others = [f for f in files if f not in sources and f not in wheels]
    total = 0
    # Installers pick by machine, so every build is a candidate: sources, portable wheels, then the rest.
    for kind, item in [("sdist", f) for f in sources] + [("wheel", f) for f in wheels]:
        url, name = item.get("url"), str(item.get("filename"))
        size = item.get("size") if isinstance(item.get("size"), int) else 0
        digest = _dict(item.get("digests")).get("sha256")
        if kind == "sdist" and not name.lower().endswith(SDIST):
            release.unread.append("%s: unsupported format" % name)
        elif not (isinstance(url, str) and allowed(url)):
            release.unread.append("%s: address outside the public registry" % name)
        elif len(release.artifacts) == MAX_BUILDS or size > MAX_ARTIFACT or total + size > MAX_BUILD_BYTES:
            release.unread.append("%s: over the download limit" % name)
        else:
            total += size
            digests = (("sha256", digest.lower()),) if isinstance(digest, str) else ()
            release.artifacts.append(Artifact(kind, name, url, digests))
    release.unread.extend("%s: unsupported kind of build" % f.get("filename") for f in others)
    return release


def _yanked(version: str, metadata: dict) -> bool:
    files = _pypi_files(version, metadata)
    return bool(files) and all(f.get("yanked") for f in files)


def _earlier(spec: Spec, version: str, metadata: dict, release_of) -> Optional[str]:
    """The release a user would most likely be upgrading from."""
    listed = _dict(metadata.get("versions" if spec.ecosystem == "npm" else "releases"))
    when = release_of(version, metadata).published
    prerelease = PRERELEASE[spec.ecosystem]
    candidates = []
    for other in listed:
        if other == version or not VERSION.match(other):
            continue
        if prerelease.search(other) and not prerelease.search(version):
            continue
        if spec.ecosystem == "pypi" and (not _pypi_files(other, metadata) or _yanked(other, metadata)):
            continue
        published = release_of(other, metadata).published
        if published and when and published < when:
            candidates.append((_order(other) <= _order(version), _order(other), published, other))
    return max(candidates)[3] if candidates else None


def _canonical(version: str) -> str:
    """PyPI spellings of one version, folded together."""
    match = re.match(r"^v?((?:\d+!)?\d+(?:\.\d+)*)(.*)$", version.lower())
    if not match:
        return version.lower()
    return re.sub(r"(?:\.0)+$", "", match.group(1)) + re.sub(r"[-_.]", "", match.group(2))


def _resolve(ecosystem: str, asked: str, metadata: dict, listed: dict, latest: str) -> str:
    """The published version that `asked` stands for. Ranges are refused rather than reported as missing."""
    if asked in listed:
        return asked
    tags = _dict(metadata.get("dist-tags"))
    if ecosystem == "npm" and isinstance(tags.get(asked), str):
        return tags[asked]
    if ecosystem == "pypi" and asked == "latest":
        return latest
    if not EXACT[ecosystem].match(asked):
        raise BadSpec("give an exact version or a tag the registry knows, not %s" % asked)
    if ecosystem == "npm":
        return asked[1:] if asked[1:] in listed and asked.startswith("v") else asked
    return next((v for v in listed if _canonical(v) == _canonical(asked)), asked)


def plan(spec: Spec, metadata: Optional[dict], against: str = "", now: Optional[datetime] = None) -> Plan:
    """Decides what to download. `metadata` is None when the registry does not know the name."""
    now = now or datetime.now(timezone.utc)
    if metadata is None:
        missing = Finding("LS410", "high", "Package is not on the public registry: removed, private or never published", METADATA, 0, str(spec))
        return Plan(spec, {}, None, None, [missing])
    release_of = _npm_release if spec.ecosystem == "npm" else _pypi_release
    listed = _dict(metadata.get("versions" if spec.ecosystem == "npm" else "releases"))
    latest = _dict(metadata.get("dist-tags")).get("latest") if spec.ecosystem == "npm" else _dict(metadata.get("info")).get("version")
    latest = latest if isinstance(latest, str) else ""
    version = _resolve(spec.ecosystem, spec.version, metadata, listed, latest) if spec.version else latest
    if against:
        try:
            against = _resolve(spec.ecosystem, against, metadata, listed, latest)
        except BadSpec as error:
            raise BadSpec(str(error), "--against")
    if version not in listed or (spec.ecosystem == "pypi" and not _pypi_files(version, metadata)):
        title = "Version is not on the public registry: removed or never published" if version else "Package has no published version"
        return Plan(spec, metadata, None, None, [Finding("LS415", "high", title, METADATA, 0, printable("%s %s" % (spec.name, version)))])
    spec = dataclasses.replace(spec, version=version)
    earlier = against or _earlier(spec, version, metadata, release_of)
    previous = release_of(earlier, metadata) if earlier and earlier in listed else None
    result = Plan(spec, metadata, release_of(version, metadata), previous)
    if against and not previous:
        raise BadSpec("version to compare against is not published", "--against")
    result.findings = list(_signals(result, now))
    return result


def _publisher(meta: dict) -> str:
    return str(_dict(meta.get("_npmUser")).get("name") or "")


def _hooks(meta: dict) -> Dict[str, str]:
    scripts = _dict(meta.get("scripts"))
    return {k: str(scripts[k]) for k in registry.INSTALL_SCRIPTS if k in scripts}


def _depends(meta: dict) -> Dict[str, str]:
    found: Dict[str, str] = {}
    for key in ("dependencies", "optionalDependencies"):
        found.update({str(k): str(v) for k, v in _dict(meta.get(key)).items()})
    # npm installs peers by itself unless they are marked optional.
    optional = _dict(meta.get("peerDependenciesMeta"))
    for name, version in _dict(meta.get("peerDependencies")).items():
        if not _dict(optional.get(name)).get("optional"):
            found.setdefault(str(name), str(version))
    return found


def _provenance(meta: dict) -> bool:
    return bool(_dict(meta.get("dist")).get("attestations"))


def _signals(plan: Plan, now: datetime):
    """What the registry itself says about this release."""
    spec, release, previous = plan.spec, plan.release, plan.previous

    def note(rule: str, severity: str, title: str, detail: str = "") -> Finding:
        return Finding(rule, severity, title, METADATA, 0, printable(detail or "%s %s" % (spec.name, release.version)))

    every = [_npm_release, _pypi_release][spec.ecosystem == "pypi"]
    listed = _dict(plan.metadata.get("versions" if spec.ecosystem == "npm" else "releases"))
    dates = [w for w in (every(v, plan.metadata).published for v in listed) if w]
    created = min(dates) if dates else None
    if created and (now - created).days < registry.NEW_DAYS:
        yield note("LS411", "medium", "Package is very new", "%s: created %d day(s) ago" % (spec.name, (now - created).days))
    if release.published and (now - release.published).days < FRESH_DAYS:
        yield note("LS421", "low", "This version was published only days ago", "%s %s: %d day(s) ago" % (spec.name, release.version, (now - release.published).days))
    if previous and previous.published and release.published and (release.published - previous.published).days > DORMANT_DAYS:
        yield note("LS429", "low", "First release after a long silence", "%d days after %s" % ((release.published - previous.published).days, previous.version))
    if spec.ecosystem == "pypi":
        if _yanked(release.version, plan.metadata):
            reason = next((str(f["yanked_reason"]) for f in release.meta["files"] if f.get("yanked_reason")), "")
            yield note("LS427", "medium", "This version was withdrawn by its publisher (yanked)", reason)
        info = _dict(plan.metadata.get("info"))
        if not (info.get("project_urls") or info.get("home_page")):
            yield note("LS428", "low", "No source repository or home page is listed")
        return
    meta = release.meta
    if meta.get("deprecated"):
        yield note("LS427", "low", "This version is marked deprecated", str(meta["deprecated"]))
    if not meta.get("repository"):
        yield note("LS428", "low", "No source repository or home page is listed")
    who = _publisher(meta)
    before = sorted(
        (v for v in listed if (every(v, plan.metadata).published or now) < (release.published or now)),
        key=lambda v: every(v, plan.metadata).published or now,
    )[-EARLIER_PUBLISHERS:]
    known = {_publisher(_dict(listed[v])) for v in before} - {""}
    if who and known and who not in known:
        severity = "low" if _provenance(meta) else "medium"
        yield note("LS423", severity, "Published by an account that did not publish the earlier versions", "%s; earlier: %s" % (who, ", ".join(sorted(known)[:5])))
    if not previous:
        return
    old = previous.meta
    for name, command in sorted(_hooks(meta).items()):
        if _hooks(old).get(name) != command:
            word = "changed" if name in _hooks(old) else "added"
            yield note("LS424", "medium", "Install script %s since %s" % (word, printable(previous.version, 40)), "%s: %s" % (name, command))
    added = sorted(set(_depends(meta)) - set(_depends(old)))
    if added:
        yield note("LS425", "low", "Dependencies added since %s" % printable(previous.version, 40), ", ".join(added))
    if _provenance(old) and not _provenance(meta):
        yield note("LS426", "medium", "Build provenance is missing, although %s had it" % printable(previous.version, 40))


@contextlib.contextmanager
def _saved(artifact: Artifact, data: bytes):
    """The archive as a file the reader accepts, gone again afterwards."""
    with tempfile.TemporaryDirectory(prefix="le-sus-") as folder:
        # A name of our own: nothing from the registry decides where bytes are written.
        path = os.path.join(folder, "archive" + _suffix(artifact))
        with open(path, "wb") as handle:
            handle.write(data)
        yield path


def _label(release: Release, artifact: Artifact) -> str:
    if len(release.artifacts) == 1:
        return ""
    if sum(a.kind == artifact.kind for a in release.artifacts) == 1:
        return artifact.kind + "/"
    # Several wheels: tell them apart by the machines they are for.
    return "%s[%s]/" % (artifact.kind, printable("-".join(artifact.filename[:-4].split("-")[-3:]), 80, secrets=False))


def sources(release: Release, files: Dict[str, bytes]) -> Iterator[Source]:
    """The text files of a release, named as findings name them."""
    for artifact in release.artifacts:
        if artifact.url not in files:
            continue
        with _saved(artifact, files[artifact.url]) as path:
            for source in walk(path, Coverage(), []):
                yield Source(_label(release, artifact) + _inner(artifact.kind, source.path), source.text)


def texts(release: Release, files: Dict[str, bytes], wanted) -> Dict[str, str]:
    """The text of the files named by finding paths."""
    return {s.path: s.text for s in sources(release, files) if s.path in wanted}


Key = Tuple[str, str, str, str, str]  # rule, kind, path, evidence, the whole line


@dataclasses.dataclass
class _Contents:
    findings: Dict[Key, Finding]
    files: Dict[Tuple[str, str], set]
    coverage: Coverage
    manifests: Dict[str, str]
    kinds: set = dataclasses.field(default_factory=set)
    altered: List[str] = dataclasses.field(default_factory=list)


def _parts(path: str) -> List[str]:
    return [p for p in path.split("/") if p not in ("", ".")]


def _inner(kind: str, path: str) -> str:
    """The path as it compares between versions: without the folder that carries the version."""
    parts = _parts(path)
    if kind == "wheel":
        return DIST_INFO.sub(r"*.\1/", "/".join(parts))
    # Installers drop the top folder; what lies outside it never lands in the package.
    return "/".join(parts[1:]) if len(parts) > 1 else OUTSIDE + "/".join(parts)


def _suffix(artifact: Artifact) -> str:
    if artifact.kind == "wheel":
        return ".whl"
    return next((s for s in SDIST if artifact.filename.lower().endswith(s)), ".tar.gz")


def _matches(artifact: Artifact, data: bytes) -> bool:
    """Judged by the strongest checksum given, so a weak one cannot vouch for a failed strong one."""
    best = min((a for a, _ in artifact.digests), key=STRENGTH.index)
    return any(a == best and hashlib.new(a, data).hexdigest() == value for a, value in artifact.digests)


def _read(release: Release, files: Dict[str, bytes], failures: Dict[str, str], deadline: float) -> _Contents:
    from .cli import investigate as scan

    contents = _Contents({}, {}, Coverage(), {})
    for artifact in release.artifacts:
        label = _label(release, artifact)
        data = files.get(artifact.url)
        if data is None:
            contents.coverage.skip("download failed: %s" % failures.get(artifact.url, "not received"), artifact.filename, incomplete=True)
            continue
        if time.monotonic() > deadline:
            contents.coverage.skip("time limit reached, archive not analyzed", artifact.filename, incomplete=True)
            continue
        if artifact.digests:
            if not _matches(artifact, data):
                bad = Finding("LS420", "high", "Archive does not match the checksum the registry gives for it", label + METADATA, 0, printable(artifact.filename))
                contents.findings[("LS420", artifact.kind, "", artifact.filename, "")] = bad
                contents.altered.append(artifact.filename)
        else:
            contents.coverage.skip("registry gives no usable checksum, archive not verified", artifact.filename, incomplete=True)
        lines: Dict[str, List[str]] = {}
        with _saved(artifact, data) as path:
            findings, coverage = scan(path)
            for source in walk(path, Coverage(), []):
                contents.kinds.add(artifact.kind)
                inner = _inner(artifact.kind, source.path)
                digest = hashlib.sha256(source.text.encode("utf-8", "replace")).hexdigest()
                contents.files.setdefault((artifact.kind, inner), set()).add(digest)
                lines[source.path] = source.text.split("\n")
                parts = _parts(source.path)
                if artifact.kind == "npm" and len(parts) == 2 and parts[1] == "package.json":
                    # The last entry wins when the archive is unpacked.
                    contents.manifests["npm"] = source.text
                elif artifact.kind == "wheel" and len(parts) == 2 and parts[0].endswith(".dist-info") and parts[1] == "METADATA":
                    contents.manifests["wheel"] = source.text
        for finding in findings:
            inner = _inner(artifact.kind, finding.path)
            text = lines.get(finding.path, [])
            # Evidence is cut short; the whole line tells two versions of it apart.
            line = text[finding.line - 1] if 0 < finding.line <= len(text) else ""
            # A release naming its own version is not a change worth marking.
            line, evidence = (t.strip().replace(release.version, "<version>") for t in (line, finding.evidence))
            key = (finding.rule, artifact.kind, inner, evidence, hashlib.sha256(line.encode("utf-8", "replace")).hexdigest())
            contents.findings.setdefault(key, dataclasses.replace(finding, path=label + inner))
        for entry, content in coverage.digests.items():
            # Entries that fold to one name here are all remembered, each under the name it has in the archive.
            contents.coverage.remember(label + _inner(artifact.kind, entry), entry.replace(release.version, "<version>") + "\0" + content)
        contents.coverage.analyzed += coverage.analyzed
        contents.coverage.incomplete |= coverage.incomplete
        for reason, paths in coverage.skipped.items():
            contents.coverage.skipped.setdefault(reason, []).extend(label + _inner(artifact.kind, p) for p in paths)
    return contents


def _mismatch(release: Release, contents: _Contents):
    """npm installs what the archive says; people read what the registry page says."""
    data = load_json(contents.manifests.get("npm", ""))
    if not isinstance(data, dict):
        return
    shown, real = _hooks(release.meta), _hooks(data)
    hidden = ["script %s" % k for k, v in sorted(real.items()) if shown.get(k) != v]
    hidden += ["dependency %s" % k for k in sorted(set(_depends(data)) - set(_depends(release.meta)))]
    if hidden:
        yield Finding("LS430", "high", "The archive declares scripts or dependencies the registry does not show", METADATA, 0, printable(", ".join(hidden)))


def _requirements(contents: _Contents) -> Dict[str, str]:
    text = contents.manifests.get("wheel", "").split("\n\n", 1)[0]
    return {re.sub(r"[-_.]+", "-", name.lower()): rest.strip() for name, rest in REQUIRES.findall(text) if not EXTRA_ONLY.search(rest)}


def examine(
    plan: Plan,
    files: Dict[str, bytes],
    failures: Optional[Dict[str, str]] = None,
    get: Callable[[str], dict] = registry.fetch,
    send: Callable[[dict], dict] = osv.post,
    now: Optional[datetime] = None,
):
    """Reads the downloaded archives. Returns findings, coverage and a summary of the package."""
    failures = failures or {}
    spec, release, previous = plan.spec, plan.release, plan.previous
    summary = {"ecosystem": spec.ecosystem, "name": spec.name, "version": spec.version, "published": "", "compared_with": "",
               "files_added": [], "files_removed": [], "files_changed": []}
    ecosystem = "npm" if spec.ecosystem == "npm" else "PyPI"
    if release is None:
        # Malware gets removed from registries; the advisory about it stays.
        coverage = Coverage(incomplete=True, online="registry looked up")
        findings = list(plan.findings)
        try:
            ids = osv.reported_malicious(spec.name, ecosystem, send)
            coverage.online += "; OSV asked about the name"
        except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, http.client.HTTPException) as error:
            ids = []
            coverage.online += "; OSV failed: %s" % printable(str(error))
        if ids:
            detail = "%s: %s" % (spec.name, ", ".join(ids[:4]))
            findings.append(Finding("LS413", "high", "This name has been reported as malicious", METADATA, 0, printable(detail)))
        return findings, coverage, summary
    summary["published"] = release.published.date().isoformat() if release.published else ""
    deadline = time.monotonic() + MAX_SECONDS
    now_read = _read(release, files, failures, deadline)
    coverage = now_read.coverage
    for reason in release.unread:
        # Someone's machine would install it, so a quiet result cannot cover it.
        coverage.skip("build not read", printable(reason, 200), incomplete=True)
    if not release.artifacts:
        coverage.incomplete = True
    findings = list(plan.findings)
    current = dict(now_read.findings)
    before = _read(previous, files, failures, deadline) if previous else None
    if before and before.altered:
        findings.append(Finding("LS420", "high", "Archive of the earlier version does not match the checksum the registry gives for it",
                                METADATA, 0, printable("%s: %s" % (previous.version, ", ".join(before.altered)))))
        coverage.skip("earlier version failed its checksum, no comparison", previous.version, incomplete=True)
        before = None
    kinds = before.kinds & now_read.kinds if before else set()
    if kinds:
        summary["compared_with"] = previous.version
        new = {k for k in now_read.files if k[0] in kinds}
        old = {k for k in before.files if k[0] in kinds}
        shown = lambda keys: sorted(printable(p, 200, secrets=False) for _, p in keys)
        summary["files_added"] = shown(new - old)
        summary["files_removed"] = shown(old - new)
        summary["files_changed"] = shown(k for k in new & old if now_read.files[k] != before.files[k])
        for kind in sorted(now_read.kinds - kinds):
            coverage.skip("kind of build the earlier version did not have, all of it counts as new", kind)
        for key, finding in current.items():
            if key[0] != "LS420" and key not in before.findings:
                current[key] = dataclasses.replace(finding, new=True)
    elif before:
        coverage.skip("earlier version could not be read, no comparison", previous.version)
    findings.extend(current.values())
    if spec.ecosystem == "npm":
        findings.extend(_mismatch(release, now_read))
        wanted = {}
        for name, specifier in _depends(release.meta).items():
            if specifier.startswith("npm:"):
                at = specifier.rfind("@")
                wanted[specifier[4:at] if at > 4 else specifier[4:]] = METADATA
            elif ":" not in specifier and "/" not in specifier:
                wanted[name] = METADATA
        findings.extend(registry.check(wanted, coverage, get, now=now))
    else:
        if before and "wheel" in kinds:
            added = sorted(set(_requirements(now_read)) - set(_requirements(before)))
            if added:
                findings.append(Finding("LS425", "low", "Dependencies added since %s" % printable(previous.version, 40), METADATA, 0, printable(", ".join(added))))
        coverage.online = "package metadata read"
    for item in osv.check({(spec.name, spec.version): METADATA}, coverage, send, ecosystem=ecosystem):
        title = "This version is reported as malicious" if item.rule == "LS413" else "This version has known vulnerabilities"
        findings.append(dataclasses.replace(item, title=title))
    return list(dict.fromkeys(findings)), coverage, summary


def investigate(
    target: str,
    against: str = "",
    fetch: Callable[[str, int], bytes] = download,
    get: Callable[[str], dict] = registry.fetch,
    send: Callable[[dict], dict] = osv.post,
    now: Optional[datetime] = None,
):
    """`fetch`, `get` and `send` do the requests; tests and hosts without sockets supply their own."""
    spec = parse(target)
    if against and not VERSION.match(against):
        raise BadSpec("not a valid version to compare against", "--against")
    try:
        metadata = json.loads(fetch(metadata_url(spec), MAX_METADATA))
        if not isinstance(metadata, dict):
            raise ValueError("unexpected answer")
    except registry.Missing:
        metadata = None
    except (OSError, ValueError, RecursionError, http.client.HTTPException) as error:
        coverage = Coverage(incomplete=True, online="registry lookup failed: %s" % printable(str(error)))
        coverage.skip("registry could not be reached", str(spec), incomplete=True)
        return [], coverage, {"ecosystem": spec.ecosystem, "name": spec.name, "version": spec.version}
    planned = plan(spec, metadata, against, now)
    files: Dict[str, bytes] = {}
    failures: Dict[str, str] = {}
    for url in planned.downloads():
        try:
            files[url] = fetch(url, MAX_ARTIFACT)
        except registry.Missing:
            failures[url] = "no longer available"
        except (OSError, ValueError, http.client.HTTPException) as error:
            failures[url] = printable(str(error))
    return examine(planned, files, failures, get, send, now)
