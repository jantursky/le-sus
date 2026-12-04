"""Connects the browser demo to the scanner. Python has no sockets there, so the page does the requests."""
import json
import os
import re
import urllib.error
import urllib.parse

from lesus import cli, github, osv, package, registry, report
from lesus.cli import investigate
from lesus.model import MASK, Coverage, printable
from lesus.walker import DISK, read_inside, walk

# The package or repository being checked, between planning the downloads and reading them.
_planned = None
_listing = None
_wanted_files = []

# Surroundings offered for a second opinion: how many findings, and lines on each side.
MOST_SNIPPETS = 12
AROUND = 10
# Files that are secrets as a whole; nothing around a finding in them is ever offered.
SECRET_FILE = re.compile(r"(?:^|/)(?:\.env[^/]*|[^/]*\.env|\.npmrc|\.pypirc|\.netrc|id_[a-z0-9]+|[^/]*\.(?:pem|key|p12|pfx|keystore)|credentials[^/]*)$", re.I)
# Long unbroken runs may be a secret no pattern knows.
LONG_RUN = re.compile(r"[A-Za-z0-9+/=_-]{40,}")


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


def _snippets(wanted, texts):
    snippets = []
    for (path, line), item in wanted.items():
        text = texts.get(path)
        if text is None or "PRIVATE KEY" in text:
            continue
        rows = text.split("\n")
        first = max(line - AROUND, 1)
        shown = ["%d: %s" % (number, LONG_RUN.sub(MASK, printable(rows[number - 1], 200)))
                 for number in range(first, min(line + AROUND, len(rows)) + 1)]
        snippets.append({"rule": item.rule, "path": printable(path, 400, secrets=False), "line": line, "lines": shown})
    return snippets


def surroundings(target, findings, fs=DISK):
    """Masked lines around the most serious findings, for a second opinion the visitor may ask for.

    Nothing is taken from a file with a secret finding, from a file that is a secret, or around private keys.
    """
    wanted = _wanted(findings)
    if not wanted:
        return []
    paths = {path for path, _ in wanted}
    texts = {}
    for source in walk(target, Coverage(), [], fs):
        if source.path in paths:
            texts.setdefault(source.path, source.text)
    if fs.isdir(target):
        for path in paths - set(texts):
            for source in read_inside(target, path, Coverage(), [], fs):
                texts[path] = source.text
    return _snippets(wanted, texts)


def scan(target, online, http):
    """The report for `target` as a JSON string holding both formats."""
    get, send = _requests(http)
    findings, coverage = investigate(target, bool(online), get, send)
    shown = os.path.basename(target.rstrip("/"))
    return json.dumps({
        "report": json.loads(report.to_json(shown, findings, coverage)),
        "markdown": report.to_markdown(shown, findings, coverage),
        "context": surroundings(target, findings),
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
    texts = package.texts(planned.release, files, {path for path, _ in wanted}) if wanted else {}
    return json.dumps({
        "report": json.loads(report.to_json(shown, findings, coverage, summary)),
        "markdown": report.to_markdown(shown, findings, coverage, summary),
        "context": _snippets(wanted, texts),
    })


def _answer(target, shown, findings, coverage, context, **summary):
    return {
        "report": json.loads(report.to_json(shown, findings, coverage, **summary)),
        "markdown": report.to_markdown(shown, findings, coverage, **summary),
        "context": context,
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
    answer = _answer(target, str(listing.spec), findings, coverage, surroundings(fs.root, findings, fs), repository=summary)
    return json.dumps(answer)
