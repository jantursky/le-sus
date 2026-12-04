"""Connects the browser demo to the scanner. Python has no sockets there, so the page does the requests."""
import json
import os
import urllib.parse

from lesus import follow, osv, registry, report
from lesus.analyzers import agents
from lesus.cli import investigate
from lesus.model import Coverage
from lesus.walker import walk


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
    wanted = []
    if os.path.isdir(target):
        for source in walk(target, Coverage(), []):
            for path in follow.references(source):
                wanted.extend(path + ending for ending in follow.RESOLUTIONS)
            if agents.INSTRUCTIONS.search(source.path):
                wanted.extend(p for places in follow.mentions(source) for p in places)
    return json.dumps(wanted[:2000])


def scan(target, online, http):
    """The report for `target` as a JSON string holding both formats."""
    get, send = _requests(http)
    findings, coverage = investigate(target, bool(online), get, send)
    shown = os.path.basename(target.rstrip("/"))
    return json.dumps({
        "report": json.loads(report.to_json(shown, findings, coverage)),
        "markdown": report.to_markdown(shown, findings, coverage),
    })
