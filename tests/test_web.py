import json
import os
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


def answers(status, body):
    return lambda method, url, data: types.SimpleNamespace(status=status, text=json.dumps(body))


class Bridge(Case):
    def scan(self, online, http):
        return json.loads(bridge.scan(self.root, online, http))

    def test_offline_scan_makes_no_requests(self):
        self.write("a.js", "eval(atob('x'))")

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


if __name__ == "__main__":
    unittest.main()
