"""Runs the built demo in Chromium, or in the engine LE_SUS_BROWSER names (firefox, webkit). Only the page's own files and cdn.jsdelivr.net are real.

Every request that leaves the local server is printed, so the log of a run shows what went where.
"""
import functools
import hashlib
import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "web"))

import build  # noqa: E402

CACHE = os.path.join(HERE, ".cache")
CDN = "cdn.jsdelivr.net"
ENGINE = os.environ.get("LE_SUS_BROWSER") or "chromium"
# The runtime is large and the first load of it may come from the network.
SLOW = 120000
CORS = {"access-control-allow-origin": "*"}

expect.set_options(timeout=15000)


class Quiet(build.Handler):
    def log_message(self, *_):
        pass


def note(kind, method, url):
    print("[%s] %s %s" % (kind, method, url), file=sys.stderr, flush=True)


def events(message, text):
    """A streamed answer of the Messages API."""
    start = {"id": "msg_test", "type": "message", "role": "assistant", "model": message["model"], "content": [],
             "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}}
    sequence = [
        {"type": "message_start", "message": start},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None}, "usage": {"output_tokens": 9}},
        {"type": "message_stop"},
    ]
    return "".join("event: %s\ndata: %s\n\n" % (event["type"], json.dumps(event)) for event in sequence)


EXPLANATION = "Simulated explanation of the findings."
OPINION = {
    "summary": "Simulated summary.",
    "verdicts": [{"id": 0, "assessment": "cannot_tell", "reason": "Simulated reason.", "check": "Simulated check."}],
    "chain": {"conclusion": "cannot_tell", "explanation": "Simulated chain.", "steps": []},
}


class Demo(unittest.TestCase):
    """A fresh visitor for every test. The test fails on console errors, policy violations and stored data."""

    context_options = {}

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        out = os.path.join(cls.temp.name, "dist")
        build.build(out)
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=out))
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = "http://127.0.0.1:%d/" % cls.server.server_address[1]
        cls.playwright = sync_playwright().start()
        # A request that slips past the routes below cannot find its host.
        if ENGINE == "chromium":
            options = {"args": ["--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE %s" % CDN]}
        else:
            # The others take no such rules; a proxy that is not there stops the same requests.
            options = {"proxy": {"server": "http://127.0.0.1:9", "bypass": "127.0.0.1,%s" % CDN}}
        cls.browser = getattr(cls.playwright, ENGINE).launch(**options)

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.playwright.stop()
        cls.server.shutdown()
        cls.server.server_close()
        cls.temp.cleanup()

    def setUp(self):
        self.requests = []
        self.mocked = []
        self.unexpected = []
        self.errors = []
        self.context = self.browser.new_context(**self.context_options)
        self.context.route("**/*", self.route)
        self.context.add_init_script(
            "window.violations = [];"
            "document.addEventListener('securitypolicyviolation', (e) => violations.push(`${e.violatedDirective} ${e.blockedURI}`));"
        )
        self.page = self.context.new_page()
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("console", lambda message: message.type == "error" and self.errors.append(message.text))
        self.page.goto(self.url)

    def tearDown(self):
        try:
            stored = self.page.evaluate(
                "async () => ({ local: localStorage.length, session: sessionStorage.length, cookie: document.cookie,"
                " databases: (await indexedDB.databases()).length, caches: (await caches.keys()).length })"
            )
            self.assertEqual(stored, {"local": 0, "session": 0, "cookie": "", "databases": 0, "caches": 0})
            self.assertEqual(self.context.cookies(), [])
            self.assertEqual(self.page.evaluate("window.violations"), [])
            self.assertEqual(self.errors, [])
            self.assertEqual(self.unexpected, [])
        finally:
            self.context.close()

    def route(self, route):
        request = route.request
        # WebKit passes addresses of data already in the page through here; they reach no network.
        if request.url.startswith(("blob:", "data:")):
            return route.continue_()
        host = urlsplit(request.url).hostname
        self.requests.append(request.url)
        if host == "127.0.0.1":
            return route.continue_()
        if host == CDN:
            return self.library(route)
        answer = self.mock(request)
        if answer is None:
            note("blocked", request.method, request.url)
            self.unexpected.append(request.url)
            return route.abort()
        note("mocked", request.method, request.url)
        self.mocked.append(request.url)
        return route.fulfill(headers=dict(CORS, **{"content-type": answer[0]}), body=answer[1])

    def library(self, route):
        """Files from the CDN, kept on disk between runs."""
        url = route.request.url
        saved = os.path.join(CACHE, hashlib.sha256(url.encode()).hexdigest())
        if not os.path.exists(saved + ".type"):
            note("cdn", route.request.method, url)
            try:
                response = route.fetch()
            except Exception:  # one retry, then the run fails with the reason
                response = route.fetch()
            if not response.ok:
                self.unexpected.append("%s answered %d" % (url, response.status))
                return route.abort()
            os.makedirs(CACHE, exist_ok=True)
            with open(saved, "wb") as handle:
                handle.write(response.body())
            with open(saved + ".type", "w", encoding="utf-8") as handle:
                handle.write(response.headers.get("content-type", "application/octet-stream"))
        else:
            note("cached", route.request.method, url)
        with open(saved + ".type", encoding="utf-8") as handle:
            kind = handle.read()
        return route.fulfill(path=saved, content_type=kind, headers=CORS)

    def mock(self, request):
        """(content type, body) in place of the real service, or None for a request nobody expects."""
        parts = urlsplit(request.url)
        host, path = parts.hostname, parts.path
        if host == "registry.npmjs.org":
            name = path.lstrip("/")
            release = {"name": name, "version": "1.0.0", "dist": {}}
            packument = {"name": name, "dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": release},
                         "time": {"created": "2020-01-01T00:00:00Z", "1.0.0": "2020-01-01T00:00:00Z"}}
            return "application/json", json.dumps(packument)
        if host == "api.osv.dev":
            asked = json.loads(request.post_data or "{}").get("queries", [])
            return "application/json", json.dumps({"results": [{} for _ in asked]})
        if host == "api.github.com":
            if path == "/repos/example/demo":
                return "application/json", json.dumps(
                    {"full_name": "example/demo", "default_branch": "main", "created_at": "2020-01-01T00:00:00Z",
                     "stargazers_count": 1, "fork": False, "owner": {"login": "example"}, "size": 1})
            if path == "/users/example":
                return "application/json", json.dumps({"created_at": "2019-01-01T00:00:00Z"})
            if path == "/repos/example/demo/commits":
                return "application/json", "[]"
            if path.startswith("/repos/example/demo/commits/"):
                return "application/json", json.dumps({"sha": "a" * 40, "commit": {"committer": {"date": "2020-01-02T00:00:00Z"}, "tree": {"sha": "b" * 40}}})
            if path.startswith("/repos/example/demo/git/trees/"):
                return "application/json", json.dumps({"truncated": False, "tree": [{"path": "setup.js", "type": "blob", "mode": "100644", "size": 40, "sha": "c" * 40}]})
        if host == "raw.githubusercontent.com" and path.endswith("/setup.js"):
            return "text/plain", "fetch(u).then(r => r.text()).then(t => eval(t));\n"
        if host == "api.anthropic.com" and path == "/v1/messages":
            if request.method != "POST":
                return None
            sent = json.loads(request.post_data)
            wants_json = "format" in sent.get("output_config", {})
            return "text/event-stream", events(sent, json.dumps(OPINION) if wants_json else EXPLANATION)
        return None

    # Steps shared by the tests.

    def sample(self):
        self.page.click("#sample")
        self.report()

    def report(self):
        expect(self.page.locator("#results")).to_be_visible(timeout=SLOW)

    def folder(self, files, name="project"):
        root = os.path.join(tempfile.mkdtemp(dir=self.temp.name), name)
        for path, text in files.items():
            full = os.path.join(root, path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w", encoding="utf-8") as handle:
                handle.write(text)
        return root
