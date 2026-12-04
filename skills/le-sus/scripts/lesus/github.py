"""Reads a public GitHub repository at one commit, without git and without cloning.

Files are taken one by one from the commit's own listing, because GitHub's archives leave out
whatever the repository marks with `export-ignore`. They are held in memory under their exact
names and scanned like a folder; nothing is written, so no name can reach another file. Requests
are anonymous. As with packages, the steps take their bytes from the caller, so a host without
sockets can supply them.
"""
import concurrent.futures
import dataclasses
import hashlib
import http.client
import json
import re
import time
import urllib.error
import urllib.parse
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional

from . import osv, registry
from .model import FULL_TEXT, LOCKFILES, Coverage, Finding, printable
from .walker import SCRIPTLIKE, SKIPPED_DIRS, Memory, limit, too_large

PREFIXES = ("https://github.com/", "github:")
HOSTS = ("api.github.com", "raw.githubusercontent.com")
API = "https://api.github.com/"
RAW = "https://raw.githubusercontent.com/"
MAX_JSON = 30 * 1024 * 1024
MAX_FILES = 3000
MAX_BYTES = 60 * 1024 * 1024
# Kept back for files that something in the repository runs or points at.
FOLLOW_FILES = 300
FOLLOW_BYTES = 10 * 1024 * 1024
FOLLOW_ROUNDS = 10
MAX_FOLDERS = 2000
MAX_SECONDS = 180
PARALLEL = 8
NEW_DAYS = 30
HISTORY = 30
OWNER = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
REPOSITORY = re.compile(r"^(?!\.\.?$)[A-Za-z0-9._-]{1,100}$")
REF = re.compile(r"^(?!.*\.\.)[^\x00-\x20~^:?*\[\\#]{1,250}$")
SHA = re.compile(r"^[0-9a-f]{40}$")
LFS = b"version https://git-lfs.github.com/spec/"
# Read first when a repository is larger than the limits.
TRIGGERS = re.compile(r"(?:^|/)(?:\.[^/]+/|package\.json$|setup\.py$|makefile$|dockerfile$|[^/]*npmrc$|\.[^/]+$)", re.I)
TEXTUAL = SCRIPTLIKE + (".json", ".yml", ".yaml", ".toml", ".md", ".mdc", ".txt", ".ini", ".cfg")
METADATA = "repository metadata"


class BadSpec(ValueError):
    pass


class Unavailable(Exception):
    """The repository could not be read; the message is fit to show."""


@dataclasses.dataclass(frozen=True)
class Spec:
    owner: str
    repository: str
    ref: str = ""

    def __str__(self) -> str:
        return "github:%s/%s%s" % (self.owner, self.repository, "@" + self.ref if self.ref else "")


@dataclasses.dataclass(frozen=True)
class File:
    path: str
    url: str
    sha: str
    size: int


@dataclasses.dataclass
class Listing:
    spec: Spec
    files: List[File]
    held: Dict[str, File]  # fetched only when something runs or points at them
    folders: set  # dependency folders, so that the scan can say it left them out
    findings: List[Finding]
    coverage: Coverage
    summary: dict
    over: List[str] = dataclasses.field(default_factory=list)
    content: Dict[str, bytes] = dataclasses.field(default_factory=dict)
    followed: Dict[str, int] = dataclasses.field(default_factory=dict)  # path to size

    def fs(self) -> Memory:
        return Memory(self.content, self.folders)


def is_repository(target: str) -> bool:
    return target.startswith(PREFIXES)


def parse(target: str) -> Spec:
    """`https://github.com/owner/repo`, with `/tree/<branch or tag>` or `/commit/<sha>`, or `github:owner/repo@ref`."""
    if target.startswith("github:"):
        path, _, ref = target[len("github:") :].partition("@")
        parts = path.strip("/").split("/")
        if len(parts) != 2:
            raise BadSpec("write it as github:owner/repository")
    elif target.startswith("https://github.com/"):
        address = target[len("https://github.com/") :].split("#")[0].split("?")[0]
        parts = [urllib.parse.unquote(p) for p in address.strip("/").split("/")]
        ref = ""
        if len(parts) > 2:
            if parts[2] not in ("tree", "commit") or len(parts) < 4:
                raise BadSpec("link to the repository itself, a branch, a tag or a commit")
            ref = "/".join(parts[3:])
            parts = parts[:2]
        if len(parts) != 2:
            raise BadSpec("the link names no repository")
    else:
        raise BadSpec("start with https://github.com/ or github:")
    owner, name = parts
    if name.endswith(".git"):
        name = name[:-4]
    if not (OWNER.match(owner) and REPOSITORY.match(name)):
        raise BadSpec("not a valid repository name")
    if ref and not REF.match(ref):
        raise BadSpec("not a valid branch, tag or commit")
    return Spec(owner, name, ref)


def download(url: str, limit: int) -> bytes:
    return registry.read_url(url, HOSTS, limit)


def explain(error: Exception) -> str:
    if isinstance(error, registry.Missing):
        return "not found: the repository or reference is private, removed or misspelled"
    if isinstance(error, urllib.error.HTTPError):
        if error.code in (403, 429):
            return "GitHub refused the request, most likely because the anonymous hourly limit is used up. Try again later"
        if error.code == 409:
            return "the repository is empty"
    return printable(str(error))


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _days(value, now: datetime) -> Optional[int]:
    if not isinstance(value, str):
        return None
    try:
        return (now - datetime.fromisoformat(value[:19]).replace(tzinfo=timezone.utc)).days
    except ValueError:
        return None


def _safe(path: str) -> bool:
    try:
        path.encode("utf-8")
    except UnicodeError:
        return False
    parts = path.split("/")
    return "\\" not in path and "\x00" not in path and all(p not in ("", ".", "..") and p.lower() != ".git" for p in parts)


def survey(spec: Spec, get_json: Callable[[str], object], now: Optional[datetime] = None) -> Listing:
    """Asks GitHub what the repository holds and what is known about it. `get_json` raises as `download` does."""
    now = now or datetime.now(timezone.utc)
    base = "%srepos/%s/%s" % (API, spec.owner, spec.repository)
    try:
        about = _dict(get_json(base))
        ref = spec.ref or str(about.get("default_branch") or "HEAD")
        commit = _dict(get_json("%s/commits/%s" % (base, urllib.parse.quote(ref, safe=""))))
        sha = str(commit.get("sha") or "")
        root = str(_dict(_dict(commit.get("commit")).get("tree")).get("sha") or "")
        if not (SHA.match(sha) and SHA.match(root)):
            raise ValueError("unexpected answer about the commit")
        tree = _dict(get_json("%s/git/trees/%s?recursive=1" % (base, root)))
        if not isinstance(tree.get("tree"), list):
            raise ValueError("unexpected answer about the files")
    except (OSError, ValueError, RecursionError, http.client.HTTPException, registry.Missing) as error:
        raise Unavailable(explain(error)) from error
    coverage = Coverage(online="repository read from GitHub")
    findings: List[Finding] = []
    committed = _dict(_dict(commit.get("commit")).get("committer")).get("date")
    summary = {
        "name": "%s/%s" % (spec.owner, spec.repository), "ref": ref, "commit": sha, "committed": str(committed or "")[:10],
        "created": str(about.get("created_at") or "")[:10], "owner_created": "", "fork_of": "",
        "stars": about.get("stargazers_count") if isinstance(about.get("stargazers_count"), int) else 0,
        "files_listed": 0,
    }

    def note(rule: str, severity: str, title: str, detail: str = "") -> None:
        findings.append(Finding(rule, severity, title, METADATA, 0, printable(detail or summary["name"])))

    age = _days(about.get("created_at"), now)
    if age is not None and age < NEW_DAYS:
        note("LS801", "medium", "Repository is very new", "created %d day(s) ago" % age)
    if about.get("fork"):
        summary["fork_of"] = str(_dict(about.get("parent")).get("full_name") or "")
        note("LS803", "low", "This is a fork, not the original project", summary["fork_of"])
    if about.get("archived"):
        note("LS805", "info", "Repository is archived and no longer maintained")
    # Facts that are nice to have; losing them must not lose the scan.
    try:
        owner = _dict(get_json("%susers/%s" % (API, spec.owner)))
        summary["owner_created"] = str(owner.get("created_at") or "")[:10]
        age = _days(owner.get("created_at"), now)
        if age is not None and age < NEW_DAYS:
            note("LS802", "medium", "The owner's account is very new", "%s: created %d day(s) ago" % (spec.owner, age))
        history = get_json("%s/commits?sha=%s&per_page=%d" % (base, sha, HISTORY))
        if isinstance(history, list) and len(history) == 1:
            note("LS804", "low", "The whole history is a single commit")
    except (OSError, ValueError, RecursionError, http.client.HTTPException, registry.Missing) as error:
        coverage.skip("repository facts not read: %s" % explain(error), summary["name"])
    listing = Listing(spec, [], {}, set(), findings, coverage, summary)
    if tree.get("truncated"):
        coverage.skip("GitHub cut the file list short", summary["name"], incomplete=True)
    _sort(listing, tree["tree"], sha)
    return listing


def _sort(listing: Listing, entries: list, commit: str) -> None:
    coverage, spec = listing.coverage, listing.spec
    wanted: List[File] = []
    for entry in entries:
        entry = _dict(entry)
        path, kind, sha = str(entry.get("path") or ""), entry.get("type"), str(entry.get("sha") or "")
        if kind == "tree":
            continue
        listing.summary["files_listed"] += 1
        if not _safe(path):
            listing.findings.append(Finding("LS806", "high", "Repository holds a path that git itself refuses to check out", METADATA, 0, printable(path)))
            coverage.skip("unsafe path, not read", printable(path, 200, secrets=False), incomplete=True)
        elif kind == "commit":
            coverage.skip("submodule, not read", path, incomplete=True)
        elif entry.get("mode") == "120000":
            coverage.skip("symbolic link, not followed", path, incomplete=True)
        elif kind != "blob" or not SHA.match(sha):
            coverage.skip("unknown kind of entry", path, incomplete=True)
        else:
            size = entry.get("size") if isinstance(entry.get("size"), int) else 0
            url = "%s%s/%s/%s/%s" % (RAW, spec.owner, spec.repository, commit, urllib.parse.quote(path))
            item = File(path, url, sha, size)
            parts = path.split("/")
            skipped = next((i for i, part in enumerate(parts[:-1]) if part in SKIPPED_DIRS), None)
            if skipped is not None:
                folder = "/".join(parts[: skipped + 1])
                if folder in listing.folders or len(listing.folders) < MAX_FOLDERS:
                    listing.folders.add(folder)
                else:
                    coverage.skip("dependency or build folder, not analyzed", folder + "/", incomplete=True)
                listing.held[path] = item
            elif size > limit(path):
                coverage.skip(too_large(path), path, incomplete=True)
            else:
                wanted.append(item)
    # Large lockfiles go last: a few of them could otherwise use up the room for everything else.
    wanted.sort(key=lambda f: (f.size > FULL_TEXT and f.path.rsplit("/", 1)[-1].lower() in LOCKFILES, not TRIGGERS.search(f.path), f.size > 2 * 1024 * 1024, not f.path.lower().endswith(TEXTUAL), f.path.count("/"), f.path))
    total = 0
    for item in wanted:
        if len(listing.files) >= MAX_FILES or total + item.size > MAX_BYTES:
            # Still reachable if a trigger or an instruction names it.
            listing.held[item.path] = item
            listing.over.append(item.path)
        else:
            total += item.size
            listing.files.append(item)


def save(listing: Listing, item: File, data: bytes) -> None:
    """Keeps one downloaded file, after checking it is the one the commit names."""
    digest = hashlib.sha1(b"blob %d\x00" % len(data) + data).hexdigest()
    if digest != item.sha:
        listing.coverage.skip("content does not match the commit, not read", item.path, incomplete=True)
        return
    if data.startswith(LFS):
        listing.coverage.skip("stored in Git LFS, only the pointer was read", item.path, incomplete=True)
    listing.content[item.path] = data


def follow_up(listing: Listing) -> List[File]:
    """Held files that something read so far runs or points at. Ask again until the answer is empty."""
    from .cli import referenced

    fs = listing.fs()
    fetched = [p for p in listing.followed if p in listing.content]
    wanted: List[File] = []
    for path in dict.fromkeys(referenced(fs.root, fs, fetched)):
        item = listing.held.get(path)
        if item is None or path in listing.followed:
            continue
        if item.size > limit(path):
            listing.coverage.skip(too_large(path), path, incomplete=True)
        elif len(listing.followed) >= FOLLOW_FILES or sum(listing.followed.values()) + item.size > FOLLOW_BYTES:
            listing.coverage.skip("referenced file over the download limit, not read", path, incomplete=True)
            continue
        else:
            wanted.append(item)
        listing.followed[path] = item.size
    return wanted


def examine(listing: Listing, online: bool = False, get: Callable[[str], dict] = registry.fetch,
            send: Callable[[dict], dict] = osv.post):
    from .cli import investigate as scan

    fs = listing.fs()
    findings, coverage = scan(fs.root, online, get, send, fs)
    coverage.online = listing.coverage.online + ("; " + coverage.online if online else "")
    coverage.incomplete |= listing.coverage.incomplete
    for reason, paths in listing.coverage.skipped.items():
        coverage.skipped.setdefault(reason, []).extend(paths)
    for path in listing.over:
        if path not in listing.content:
            coverage.skip("over the download limit, not read", path, incomplete=True)
    return listing.findings + findings, coverage, listing.summary


def unread(spec: Spec, reason: str):
    coverage = Coverage(incomplete=True, online="GitHub asked")
    coverage.skip("repository could not be read: %s" % reason, str(spec), incomplete=True)
    return [], coverage, {"name": "%s/%s" % (spec.owner, spec.repository), "ref": spec.ref, "commit": ""}


def _collect(listing: Listing, files: List[File], fetch, deadline: float) -> None:
    with concurrent.futures.ThreadPoolExecutor(PARALLEL) as pool:
        for start in range(0, len(files), PARALLEL * 4):
            batch = files[start : start + PARALLEL * 4]
            if time.monotonic() > deadline:
                for item in files[start:]:
                    listing.coverage.skip("time limit reached, not downloaded", item.path, incomplete=True)
                return
            jobs = [(item, pool.submit(fetch, item.url, limit(item.path))) for item in batch]
            for item, job in jobs:
                try:
                    save(listing, item, job.result())
                except (OSError, ValueError, http.client.HTTPException, registry.Missing):
                    listing.coverage.skip("download failed", item.path, incomplete=True)


def investigate(
    target: str,
    online: bool = False,
    fetch: Callable[[str, int], bytes] = download,
    get: Callable[[str], dict] = registry.fetch,
    send: Callable[[dict], dict] = osv.post,
    now: Optional[datetime] = None,
):
    """Returns findings, coverage and a summary of the repository."""
    spec = parse(target)
    try:
        listing = survey(spec, lambda url: json.loads(fetch(url, MAX_JSON)), now)
    except Unavailable as error:
        return unread(spec, str(error))
    deadline = time.monotonic() + MAX_SECONDS
    _collect(listing, listing.files, fetch, deadline)
    for _ in range(FOLLOW_ROUNDS):
        wanted = follow_up(listing)
        if not wanted:
            break
        _collect(listing, wanted, fetch, deadline)
    else:
        listing.coverage.skip("chain of references too long, the rest not read", str(spec), incomplete=True)
    return examine(listing, online, get, send)
