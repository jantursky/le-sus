import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from test_lesus import Case  # noqa: F401  (sets the import path)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, ".github"))
sys.path.insert(0, os.path.join(ROOT, "action"))

import release  # noqa: E402
import run as action  # noqa: E402
from lesus import cli, entry  # noqa: E402

LOADER = "fetch(u).then(r => r.text()).then(t => eval(t));\n"
VERSIONED = (release.CODE, ".claude-plugin/plugin.json", "guard/.claude-plugin/plugin.json", "skills/le-sus/SKILL.md", "server.json", "CHANGELOG.md")


def read(*path):
    with open(os.path.join(ROOT, *path), encoding="utf-8") as handle:
        return handle.read()


class Versions(unittest.TestCase):
    def copy(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for path in VERSIONED:
            target = os.path.join(folder.name, *path.split("/"))
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.copyfile(os.path.join(ROOT, *path.split("/")), target)
        return folder.name

    def change(self, root, path, old, new):
        full = os.path.join(root, *path.split("/"))
        with open(full, encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn(old, text)
        with open(full, "w", encoding="utf-8") as handle:
            handle.write(text.replace(old, new, 1))

    def test_every_declared_version_agrees(self):
        self.assertEqual(release.problems(ROOT), [])
        version = release.declared(ROOT)[release.CODE]
        self.assertEqual(release.problems(ROOT, "v" + version), [])

    def test_a_mismatch_anywhere_fails(self):
        version = release.declared(ROOT)[release.CODE]
        for path in VERSIONED[:-1]:
            with self.subTest(path=path):
                root = self.copy()
                self.change(root, path, version, "0.0.1")
                self.assertTrue(release.problems(root))

    def test_a_tag_must_match_and_have_notes(self):
        self.assertIn("the tag is 'v0.0.1'", " ".join(release.problems(ROOT, "v0.0.1")))
        root = self.copy()
        self.change(root, "CHANGELOG.md", "## [%s]" % release.declared(root)[release.CODE], "## [none]")
        self.assertIn("no section", " ".join(release.problems(root, "v" + release.declared(root)[release.CODE])))

    def test_notes_are_one_section(self):
        text = release.notes(ROOT, "1.8.0")
        self.assertIn("--installed", text)
        self.assertNotIn("## [", text)

    def test_a_candidate_changes_the_code_only(self):
        root = self.copy()
        before = release.declared(root)[release.CODE]
        self.assertEqual(release.candidate(root, 7), before + "rc7")
        self.assertEqual(release.declared(root)[release.CODE], before + "rc7")


class Listing(unittest.TestCase):
    def test_the_registry_entry_names_the_package(self):
        server = json.loads(read("server.json"))
        self.assertIn('name = "le-sus"', read("pyproject.toml"))
        self.assertEqual([p["identifier"] for p in server["packages"]], ["le-sus"])
        # The registry takes ownership of the package from this line of its description.
        self.assertIn("mcp-name: %s " % server["name"], read("PYPI.md"))
        self.assertLessEqual(len(server["description"]), 100)


class Commands(unittest.TestCase):
    def test_the_current_folder_is_not_imported_from(self):
        here = os.getcwd()
        with mock.patch.object(sys, "path", ["", ".", here, os.path.join(here, "."), ROOT + "-other"]), mock.patch.object(sys, "dont_write_bytecode", False):
            entry.isolate()
            self.assertEqual(sys.path, [ROOT + "-other"])

    def test_mcp_takes_nothing_else(self):
        for arguments in (["--mcp", "."], ["--mcp", "--online"], [".", "--mcp"]):
            with self.subTest(arguments=arguments), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as raised:
                    cli.main(arguments)
                self.assertEqual(raised.exception.code, 64)

    def test_mcp_serves(self):
        stdin = io.TextIOWrapper(io.BytesIO(b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n'))
        stdout = io.TextIOWrapper(io.BytesIO())
        with mock.patch.object(sys, "stdin", stdin), mock.patch.object(sys, "stdout", stdout):
            self.assertEqual(cli.main(["--mcp"]), 0)
        self.assertIn(b"investigate", stdout.buffer.getvalue())


class Action(Case):
    def scan(self, path, **inputs):
        output = os.path.join(self.temp, "output")
        environment = {"LE_SUS_PATH": path, "GITHUB_WORKSPACE": self.root, "RUNNER_TEMP": self.temp, "GITHUB_OUTPUT": output}
        environment.update(inputs)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = action.main(environment)
        with open(output, encoding="utf-8") as handle:
            written = dict(line.split("=", 1) for line in handle.read().splitlines())
        os.remove(output)
        self.assertEqual(written["exit-code"], str(code))
        if "sarif" not in written:
            return code, []
        with open(written["sarif"], encoding="utf-8") as handle:
            results = json.load(handle)["runs"][0]["results"]
        return code, [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results]

    def setUp(self):
        super().setUp()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = temp.name

    def test_paths_start_at_the_workspace(self):
        self.write("a folder/sub/setup.js", LOADER)
        code, paths = self.scan(os.path.join(self.root, "a folder"))
        self.assertEqual(code, 2)
        self.assertIn("a%20folder/sub/setup.js", paths)
        self.assertIn("a%20folder/sub/setup.js", self.scan(self.root)[1])
        self.assertIn("a%20folder/sub/setup.js", self.scan(os.path.join(self.root, "a folder", "sub", "setup.js"))[1])

    def test_a_quiet_folder_passes(self):
        self.write("index.js", "module.exports = 1;\n")
        self.assertEqual(self.scan(self.root)[0], 0)

    def test_wrong_inputs_do_not_pass(self):
        self.write("index.js", "module.exports = 1;\n")
        self.assertEqual(self.scan(os.path.join(self.root, "missing"))[0], 64)
        self.assertEqual(self.scan("npm:left-pad")[0], 64)
        self.assertEqual(self.scan(self.root, LE_SUS_FAIL_ON="never")[0], 64)

    def test_a_path_is_never_an_option(self):
        self.write("--version/index.js", "module.exports = 1;\n")
        here = os.getcwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, here)
        self.assertEqual(self.scan("--version")[0], 0)

    def test_inputs_reach_the_shell_only_through_the_environment(self):
        for line in read("action.yml").splitlines():
            if "${{ inputs." in line:
                self.assertRegex(line, r"^\s+(LE_SUS_\w+: |if: )")


if __name__ == "__main__":
    unittest.main()
