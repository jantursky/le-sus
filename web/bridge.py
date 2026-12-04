"""Connects the browser demo to the scanner. Python has no sockets there, so the page does the requests."""
import json
import os
import posixpath
import re
import urllib.error
import urllib.parse

from lesus import cli, connections, github, lockfiles, osv, package, registry, report
from lesus.analyzers import dependencies, secrets
from lesus.cli import investigate
from lesus.model import KNOWN_SECRETS, LABELLED_SECRETS, MASK, Coverage, Source, printable
from lesus.walker import DISK, read_inside, walk

# The package or repository being checked, between planning the downloads and reading them.
_planned = None
_listing = None
_wanted_files = []

# Surroundings offered for a second opinion: how many findings, and lines on each side.
MOST_SNIPPETS = 12
AROUND = 10
# Further files that the ones with findings connect to, and how much of each.
MOST_RELATED = 6
HEAD_LINES = 60
# Files that are secrets as a whole; nothing around a finding in them is ever offered.
SECRET_FILE = re.compile(
    r"(?:^|/)(?:\.env[^/]*|[^/]*\.env|\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.htpasswd|\.pgpass|kubeconfig|id_[a-z0-9]+"
    r"|[^/]*\.(?:pem|key|p12|pfx|keystore|jks|kdbx|tfstate|tfvars)|[^/]*(?:credential|secret|service[_-]?account|token)s?[^/]*\.(?:json|ya?ml|toml|ini|cfg|conf|properties|py|js|ts|txt)"
    r"|credentials[^/]*)$", re.I)
# A line that speaks of a secret may spell one out in a form no pattern knows.
SPEAKS = re.compile(r"token|secret|passw|passphrase|api[_-]?key|private[_-]?key|credential|authorization", re.I)
QUOTED = re.compile(r"([\"'`])(?:(?!\1)[^\\\n]|\\.){6,}\1")
# Long unbroken runs may be a secret no pattern knows.
LONG_RUN = re.compile(r"[A-Za-z0-9+/=_-]{40,}")
# The package a guarded `require` loads, and the files that say where it comes from.
REQUIRED = re.compile(r"\brequire\s*\(\s*['\"]((?:@[\w.-]+/)?[\w.-]+)(?:/[^'\"]*)?['\"]")
MANIFESTS = ("package.json",) + dependencies.LOCKFILES


def _requests(http):
    """`http(method, url, body)` is synchronous and returns an object with `status` and `text`."""

    def ask(method, url, body=None):
        try:
            answer = http(method, url, body)
            return int(answer.status), str(answer.text)
        except Exception as error:  # a JavaScript failure is a network failure here
            raise OSError("request failed: %s" % type(error).__name__) from error

    def get(name):
        status, text = ask("GET", registry.BASE + urllib.parse.quote(name, safe="@"))
        if status == 404:
            raise registry.Missing(name)
        if status != 200:
            raise OSError("registry answered %d" % status)
        return json.loads(text)

    def send(payload):
        status, text = ask("POST", osv.URL, json.dumps(payload))
        if status != 200:
            raise OSError("OSV answered %d" % status)
        return json.loads(text)

    return get, send


def referenced(target):
    """Paths inside a folder target that triggers or agent instructions point at, as a JSON list.

    The page asks for these so that it can load them even from folders it otherwise leaves out.
    """
    wanted = cli.referenced(target) if os.path.isdir(target) else []
    return json.dumps(wanted[:2000])


def _wanted(findings):
    """The places worth showing: serious findings with a line, outside files that hold secrets."""
    secret = {f.path for f in findings if f.rule.startswith("LS2")}
    wanted = {}
    for item in report.ordered(findings):
        if len(wanted) == MOST_SNIPPETS:
            break
        if item.severity in ("high", "medium") and item.line and item.path not in secret and not SECRET_FILE.search(item.path):
            wanted.setdefault((item.path, item.line), item)
    return wanted


def _shown(text, first, last):
    """Numbered lines, with secrets and anything that might be one masked."""
    rows = text.split("\n")
    shown = []
    for number in range(max(first, 1), min(last, len(rows)) + 1):
        row = printable(rows[number - 1], 200)
        if SPEAKS.search(row):
            row = QUOTED.sub(lambda m: m.group(1) + MASK + m.group(1), row)
        shown.append("%d: %s" % (number, LONG_RUN.sub(MASK, row)))
    return shown


def _holds_secrets(path, text):
    """Judged on the content too: a file may not have been analyzed, or not under this name."""
    return "PRIVATE KEY" in text or bool(SECRET_FILE.search(path) or KNOWN_SECRETS.search(text) or next(secrets.analyze(Source(path, text)), None))


def _above(path):
    """The folders holding `path`, nearest first."""
    while path:
        path = posixpath.dirname(path)
        yield path
        if path == "/":
            return


def _dependency(name, path, manifests):
    """Where the project says the package comes from: its declaration and what the lockfiles list."""
    found = {"name": name, "declared": None, "lockfile": "none read"}
    folders = list(dict.fromkeys(_above(path)))
    for folder in folders:
        manifest = posixpath.join(folder, "package.json")
        source = manifests.get(manifest)
        if source is None or name not in dependencies.declared(source):
            continue
        number = source.text.count("\n", 0, max(source.text.find('"%s"' % name), 0)) + 1
        found["declared"] = {"path": printable(manifest, 400, secrets=False)}
        if not _holds_secrets(manifest, source.text):
            found["declared"].update(line=number, text=_shown(source.text, number, number)[0])
        break
    for folder in folders:
        locks = [manifests[p] for p in (posixpath.join(folder, n) for n in dependencies.LOCKFILES) if p in manifests]
        if locks:
            listed = any(entry[0] == name for lock in locks for entry in lockfiles.entries(lock))
            found["lockfile"] = "lists it" if listed else "does not list it"
            break
    return found


def _snippets(wanted, texts, manifests):
    snippets = []
    for (path, line), item in wanted.items():
        text = texts.get(path)
        if text is None or _holds_secrets(path, text):
            continue
        snippet = {"rule": item.rule, "path": printable(path, 400, secrets=False), "line": line,
                   "lines": _shown(text, line - AROUND, line + AROUND)}
        loaded = REQUIRED.search("\n".join(text.split("\n")[line - 1:line + 5])) if item.rule == "LS306" else None
        if loaded:
            try:
                snippet["dependency"] = _dependency(loaded.group(1), path, manifests)
            except (Exception, MemoryError):  # the lines are worth offering without it
                pass
        snippets.append(snippet)
    return snippets


def _related(sources, findings, wanted, coverage):
    """The files that connect to the ones with snippets, offered separately for the visitor to agree to.

    Held back are the files held back from snippets, and further any in which something looks like a
    secret at all. Links to a held file are not mentioned. If the scan did not get through every
    file, nothing is offered, since an unread file cannot be vouched for.
    """
    nothing = {"links": [], "files": []}
    if not wanted or any(reason.startswith(("time limit", "analysis failed", "scan limit")) for reason in coverage.skipped):
        return nothing
    try:
        return _gather(sources, findings, wanted)
    except (Exception, MemoryError):  # the report must survive whatever this meets
        return nothing


def _gather(sources, findings, wanted):
    # Most serious first, as `wanted` was filled.
    seeds = list(dict.fromkeys(path for path, _ in wanted))
    secret = {f.path for f in findings if f.rule.startswith("LS2")}
    links = connections.connect(sources, seeds)
    ends = {end for link in links for end in (link.origin, link.target)}
    texts = {}
    for source in sources():
        if source.path in ends or source.path in seeds:
            texts.setdefault(source.path, source.text)

    def held(path):
        text = texts.get(path)
        if text is None or path in secret or _holds_secrets(path, text):
            return True
        return path not in seeds and any(pattern.search(text) for pattern in LABELLED_SECRETS)

    withheld = {path for path in ends if held(path)}
    links = [link for link in links if link.origin not in withheld and link.target not in withheld]
    others, windows, reached = [], {}, set(seeds)
    pending = list(links)
    while pending and len(others) < MOST_RELATED:
        link = next((k for k in pending if (k.origin in reached) != (k.target in reached)), None)
        if link is None:
            break
        pending.remove(link)
        path = link.origin if link.target in reached else link.target
        reached.add(path)
        others.append(path)
        # A file that points here is shown where it points; one pointed at, from its beginning.
        windows[path] = (link.line - AROUND, link.line + AROUND) if path == link.origin else (1, HEAD_LINES)
    sent = set(others) | {path for path in seeds if not held(path)}
    name = lambda path: printable(path, 400, secrets=False)
    return {
        "links": [{"from": name(k.origin), "line": k.line, "to": name(k.target), "how": k.how}
                  for k in links if k.origin in sent and k.target in sent],
        "files": [{"path": name(p), "lines": _shown(texts[p], *windows[p])} for p in others],
    }


def surroundings(target, findings, fs=DISK):
    """Masked lines around the most serious findings, for a second opinion the visitor may ask for.

    Nothing is taken from a file with a secret finding, from a file that is a secret, or around private keys.
    """
    wanted = _wanted(findings)
    if not wanted:
        return []
    paths = {path for path, _ in wanted}
    texts, manifests = {}, {}
    for source in walk(target, Coverage(), [], fs):
        if source.path in paths:
            texts.setdefault(source.path, source.text)
        if source.name in MANIFESTS:
            manifests.setdefault(source.path, source)
    if fs.isdir(target):
        for path in paths - set(texts):
            for source in read_inside(target, path, Coverage(), [], fs):
                texts[path] = source.text
    return _snippets(wanted, texts, manifests)


def related(target, findings, coverage, fs=DISK):
    """What the files with serious findings connect to, within a folder, file or archive."""
    def sources():
        yield from walk(target, Coverage(), [], fs)
        if fs.isdir(target):
            # What triggers and instructions reach inside folders that are otherwise left out.
            seen = set()
            for path in cli.referenced(target, fs)[:200]:
                if path not in seen and path.startswith(("node_modules/", "venv/", ".venv/")):
                    seen.add(path)
                    yield from read_inside(target, path, Coverage(), [], fs)

    return _related(sources, findings, _wanted(findings), coverage)


def scan(target, online, http):
    """The report for `target` as a JSON string holding both formats."""
    get, send = _requests(http)
    findings, coverage = investigate(target, bool(online), get, send)
    shown = os.path.basename(target.rstrip("/"))
    return json.dumps({
        "report": json.loads(report.to_json(shown, findings, coverage)),
        "markdown": report.to_markdown(shown, findings, coverage),
        "context": surroundings(target, findings),
        "related": related(target, findings, coverage),
    })


def package_address(target):
    """Where the registry describes the package, or why the name cannot be checked."""
    try:
        return json.dumps({"url": package.metadata_url(package.parse(target))})
    except package.BadSpec as error:
        return json.dumps({"error": str(error)})


def package_plan(target, metadata):
    """`metadata` is the registry's answer as text, or None when it does not know the name."""
    global _planned
    try:
        data = None if metadata is None else json.loads(str(metadata))
        if data is not None and not isinstance(data, dict):
            raise ValueError("unexpected answer")
        _planned = package.plan(package.parse(target), data)
    except (ValueError, RecursionError) as error:
        return json.dumps({"error": str(error) if isinstance(error, package.BadSpec) else "The registry answer could not be read."})
    return json.dumps({"downloads": _planned.downloads()})


def package_examine(saved, failures, http):
    """`saved` is a JSON object of download address to file path; `failures` of address to reason."""
    global _planned
    planned, _planned = _planned, None
    files = {}
    for url, path in json.loads(saved).items():
        with open(path, "rb") as handle:
            files[url] = handle.read()
    get, send = _requests(http)
    findings, coverage, summary = package.examine(planned, files, json.loads(failures), get, send)
    shown = str(planned.spec)
    wanted = _wanted(findings)
    texts, manifests = {}, {}
    for source in package.sources(planned.release, files) if wanted else ():
        if any(source.path == path for path, _ in wanted):
            texts.setdefault(source.path, source.text)
        if source.name in MANIFESTS:
            manifests.setdefault(source.path, source)
    return json.dumps({
        "report": json.loads(report.to_json(shown, findings, coverage, summary)),
        "markdown": report.to_markdown(shown, findings, coverage, summary),
        "context": _snippets(wanted, texts, manifests),
        "related": _related(lambda: package.sources(planned.release, files), findings, wanted, coverage),
    })


def _answer(target, shown, findings, coverage, context, connected=None, **summary):
    return {
        "report": json.loads(report.to_json(shown, findings, coverage, **summary)),
        "markdown": report.to_markdown(shown, findings, coverage, **summary),
        "context": context,
        "related": connected or {"links": [], "files": []},
    }


def _downloads(files):
    """What the page has to fetch next; it answers by position."""
    global _wanted_files
    _wanted_files = files
    return json.dumps({"downloads": [item.url for item in files]})


def repository_survey(target, http):
    """Asks GitHub about the repository. Answers with downloads, a finished result, or an error."""
    global _listing
    try:
        spec = github.parse(target)
    except github.BadSpec as error:
        return json.dumps({"error": str(error)})

    def get_json(url):
        try:
            answer = http("GET", url, None)
            status, text = int(answer.status), str(answer.text)
        except Exception as error:  # a JavaScript failure is a network failure here
            raise OSError("request failed: %s" % type(error).__name__) from error
        if status == 404:
            raise registry.Missing(url)
        if status != 200:
            raise urllib.error.HTTPError(url, status, "GitHub answered %d" % status, None, None)
        return json.loads(text)

    try:
        _listing = github.survey(spec, get_json)
    except github.Unavailable as error:
        findings, coverage, summary = github.unread(spec, str(error))
        return json.dumps({"result": _answer(target, str(spec), findings, coverage, [], repository=summary)})
    return _downloads(_listing.files)


def repository_save(position, saved, failure):
    """One download, as a file at `saved`, or the reason it failed."""
    item = _wanted_files[int(position)]
    if saved:
        with open(saved, "rb") as handle:
            github.save(_listing, item, handle.read())
        os.remove(saved)
    else:
        _listing.coverage.skip(str(failure), item.path, incomplete=True)


def repository_follow():
    return _downloads(github.follow_up(_listing))


def repository_examine(target, http):
    """A public repository's dependency names are looked up too; they are public already."""
    global _listing
    listing, _listing = _listing, None
    get, send = _requests(http)
    findings, coverage, summary = github.examine(listing, True, get, send)
    fs = listing.fs()
    answer = _answer(target, str(listing.spec), findings, coverage, surroundings(fs.root, findings, fs),
                     connected=related(fs.root, findings, coverage, fs), repository=summary)
    return json.dumps(answer)
