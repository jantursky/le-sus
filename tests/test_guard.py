import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

from test_lesus import Case  # noqa: F401  (sets the import path)

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "guard", "scripts"))

import guard  # noqa: E402
from lesus import __version__  # noqa: E402
from test_package import Npm, quiet  # noqa: E402

LOADER = "fetch(u).then(r=>r.text()).then(t=>eval(t));\n"


def seen(command):
    return [(w.kind, w.target) if not w.unchecked else ("unchecked", w.target) for w in guard.recognize(command)]


class Recognizer(unittest.TestCase):
    def assert_seen(self, command, *expected):
        with self.subTest(command=command):
            self.assertEqual(seen(command), list(expected))

    def test_packages(self):
        self.assert_seen("npm install left-pad", ("npm", "left-pad"))
        self.assert_seen("npm i -D @scope/kit@1.2.3 other", ("npm", "@scope/kit@1.2.3"), ("npm", "other"))
        self.assert_seen("pnpm add demo-kit@latest --save-exact", ("npm", "demo-kit@latest"))
        self.assert_seen("yarn global add demo-kit", ("npm", "demo-kit"))
        self.assert_seen("/usr/local/bin/npm --silent install demo-kit 2>&1 > log.txt", ("npm", "demo-kit"))
        self.assert_seen("pip install requests", ("pypi", "requests"))
        self.assert_seen("pip3.12 install -U 'httpx[http2]==0.27.0'", ("pypi", "httpx==0.27.0"))
        self.assert_seen("python3 -m pip install --user demo", ("pypi", "demo"))

    def test_clones(self):
        self.assert_seen("git clone https://github.com/o/r.git", ("github", "github:o/r"))
        self.assert_seen("git clone --depth 1 -b v2 git@github.com:o/r.git dest", ("github", "github:o/r@v2"))
        self.assert_seen("git -C /tmp clone -q ssh://git@github.com/o/r", ("github", "github:o/r"))

    def test_one_command_in_a_subshell_or_the_background(self):
        self.assert_seen("(git clone https://github.com/o/r)", ("github", "github:o/r"))
        self.assert_seen("npm install demo &", ("npm", "demo"))

    def test_plugins(self):
        self.assert_seen("claude plugin install tool@market --scope user", ("plugin", "tool@market"))
        self.assert_seen("claude plugins i tool", ("plugin", "tool"))

    def test_what_cannot_be_looked_at(self):
        for command in (
            "git clone https://gitlab.com/o/r", "git clone ../folder", "git clone -c core.fsmonitor=x https://github.com/o/r",
            "git clone --upload-pack=x https://github.com/o/r", "git -c a=b clone https://github.com/o/r",
            "npm install ./folder", "npm install https://example.invalid/a.tgz", "npm install o/r", "npm install demo --registry=https://npm.example.invalid/",
            "pip install -r requirements.txt", "pip install .", "pip install 'demo>=2'", "pip install demo --index-url https://example.invalid/simple",
            "npm_config_registry=https://example.invalid/ npm install demo", "sudo npm install -g demo", "bash -c 'git clone https://github.com/o/r'",
        ):
            with self.subTest(command=command):
                found = guard.recognize(command)
                self.assertTrue(found)
                self.assertTrue(all(w.unchecked for w in found), found)

    def test_chained_and_substituted_commands_ask_instead_of_guessing(self):
        for command in (
            "cd app && npm install demo", "git clone https://github.com/o/r; cd r", "npm install demo | tail -5", "true || pip install demo",
            "echo $(git clone https://github.com/o/r)", "x=`npm install demo`", "npm install $(cat name)", "echo hi\ngit clone https://github.com/o/r",
            'git clone "https://github.com/o/r',
        ):
            with self.subTest(command=command):
                found = guard.recognize(command)
                self.assertTrue(found)
                self.assertTrue(all(w.unchecked for w in found), found)

    def test_other_spellings(self):
        for command in ("npm in demo", "npm inst demo", "corepack pnpm add demo", "python3 -mpip install demo", "py -m pip install demo"):
            with self.subTest(command=command):
                self.assertTrue(guard.recognize(command))

    def test_words_before_the_verb_ask(self):
        for command in (
            "npm --prefix app install demo", "npm -w app install demo", "npm --loglevel silent i demo", "pnpm --filter web add demo", "pnpm -C app add demo",
            "yarn --cwd app add demo", "yarn workspace web add demo", "pip --timeout 5 install demo", "pip --index-url https://example.invalid/s install demo",
            "python -m pip --proxy host:1 install demo", "claude --debug plugin install tool", "if npm install demo", "while pip install demo",
            "npm install demo.tgz", "pip install demo-1.0.tar.gz", "pip install --pre demo", "x" * 200000 + "; npm install demo",
        ):
            with self.subTest(command=command[-60:]):
                found = guard.recognize(command)
                self.assertTrue(found)
                self.assertTrue(all(w.unchecked for w in found), found)

    def test_a_comment_hides_nothing_and_adds_nothing(self):
        self.assert_seen("# don't forget\nnpm install demo", ("npm", "demo"))
        self.assert_seen("npm install demo # it's needed", ("npm", "demo"))
        self.assert_seen("ls # npm install demo")
        self.assert_seen("git clone https://github.com/o/r#readme", ("unchecked", "git clone"))
        self.assertTrue(all(w.unchecked for w in guard.recognize("true # a'\nnpm install demo # b'")))

    def test_ordinary_commands_pass(self):
        for command in (
            "ls", "git status", "git commit -m 'npm install demo'", "echo 'git clone x; npm install y'", "npm install", "npm ci", "npm run build",
            "cd app && npm install", "npm test && git log", "grep -r \"pip install\" docs | head", "pip list", "claude plugin list",
            "git log --grep clone", "npm view demo", "npm -w app run build", "yarn test add", "pip --version", "git add .",
        ):
            self.assert_seen(command)


class Decisions(Case):
    def setUp(self):
        super().setUp()
        self.home = os.path.join(self.root, "home")
        self.work = os.path.join(self.root, "work")
        os.makedirs(self.home)
        os.makedirs(self.work)
        self.asked = []

    def judge(self, command, source=None, environment=None):
        source = source or Npm()

        def fetch(url, limit):
            self.asked.append(url)
            return source.fetch(url, limit)

        return guard.judge(command, self.work, self.home, environment or {}, fetch=fetch, get=source.get if hasattr(source, "get") else quiet, send=lambda payload: {"results": [{} for _ in payload.get("queries", [])]})

    def release(self, files):
        source = Npm()
        source.release("1.0.0", "2024-01-01", files)
        return source

    def test_a_package_with_a_high_finding(self):
        reason = self.judge("npm install demo-kit", self.release({"setup.js": LOADER}))
        self.assertIn("HIGH-RISK INDICATORS demo-kit", reason)
        self.assertIn("LS701", reason)
        # Rules and places only, never a line of the target.
        self.assertNotIn("eval(t)", reason)

    def test_a_quiet_package_passes_silently(self):
        self.assertEqual(self.judge("npm install demo-kit", self.release({"index.js": "module.exports = 1;\n"})), "")
        self.assertTrue(self.asked)

    def test_an_unreachable_registry_is_incomplete(self):
        def fetch(url, limit):
            raise OSError("no network")

        reason = guard.judge("npm install demo-kit", self.work, self.home, {}, fetch=fetch)
        self.assertIn("INCOMPLETE demo-kit", reason)

    def test_a_crash_says_not_checked(self):
        def fetch(url, limit):
            raise KeyError("boom")

        reason = guard.judge("npm install demo-kit", self.work, self.home, {}, fetch=fetch)
        self.assertIn("NOT CHECKED demo-kit", reason)

    def test_private_names_are_not_sent(self):
        cases = (
            (".npmrc", "@acme:registry=https://npm.example.invalid/\n", "npm install @acme/billing", {}),
            (".npmrc", "registry=https://npm.example.invalid/\n", "npm install billing", {}),
            ("package.json", '{"name": "billing"}', "npm install billing", {}),
            ("pip.conf", "[global]\nindex-url = https://pypi.example.invalid/simple\n", "pip install billing", {}),
            ("unused", "", "npm install billing", {"npm_config_registry": "https://npm.example.invalid/"}),
            ("unused", "", "npm install @acme/billing", {"npm_config_@acme:registry": "https://npm.example.invalid/"}),
            ("unused", "", "pip install billing", {"PIP_EXTRA_INDEX_URL": "https://pypi.example.invalid/simple"}),
        )
        for name, content, command, environment in cases:
            with self.subTest(command=command, name=name, environment=environment):
                path = self.write("work/" + name, content)
                reason = self.judge(command, environment=environment)
                os.remove(path)
                self.assertIn("NOT CHECKED", reason)
                self.assertIn("looks private and was not sent", reason)
                self.assertEqual(self.asked, [])

    def test_a_scope_set_in_the_home_folder(self):
        self.write("home/.npmrc", "@acme:registry=https://npm.example.invalid/\n")
        self.assertIn("was not sent", self.judge("npm install @acme/billing"))
        self.assertEqual(self.asked, [])

    def test_more_places_that_make_a_name_private(self):
        cases = (
            ({"work/package.json": '{"workspaces": ["packages/*"]}', "work/packages/a/package.json": '{"name": "billing"}'}, "npm install billing", {}),
            ({"work/pnpm-workspace.yaml": "packages:\n  - 'libs/**'\n", "work/libs/a/b/package.json": '{"name": "billing"}'}, "pnpm add billing", {}),
            ({"work/package.json": '{"dependencies": {"billing": "workspace:*"}}'}, "npm install billing", {}),
            ({"home/.config/pnpm/rc": "registry=https://npm.example.invalid/\n"}, "pnpm add billing", {}),
            ({"work/setup.py": 'from setuptools import setup\nsetup(name="billing")\n'}, "pip install billing", {}),
            ({"work/setup.cfg": "[metadata]\nname = billing\n"}, "pip install billing", {}),
            ({"work/.venv/pip.conf": "[global]\nindex-url = https://pypi.example.invalid/simple\n"}, "pip install billing", {}),
            ({"home/xdg/pip/pip.conf": "[global]\nindex-url = https://pypi.example.invalid/simple\n"}, "pip install billing", {"XDG_CONFIG_HOME": "xdg"}),
            ({"home/other": "registry=https://npm.example.invalid/\n"}, "npm install billing", {"NPM_CONFIG_USERCONFIG": "other"}),
            ({}, "yarn add billing", {"YARN_NPM_REGISTRY_SERVER": "https://npm.example.invalid/"}),
        )
        for files, command, environment in cases:
            with self.subTest(command=command, files=sorted(files), environment=environment):
                paths = [self.write(name, text) for name, text in files.items()]
                given = {k: v if "://" in v else os.path.join(self.home, v) for k, v in environment.items()}
                reason = self.judge(command, environment=given)
                for path in paths:
                    os.remove(path)
                self.assertIn("was not sent", reason)
                self.assertEqual(self.asked, [])

    def test_credentials_in_an_address_are_not_repeated(self):
        secret = "ghp_" + "a1B2" * 9
        reason = self.judge("git clone https://%s@github.com/o/r" % secret)
        self.assertIn("NOT CHECKED", reason)
        self.assertNotIn(secret, reason)

    def plugin(self, source, files=(), entry=None, origin="directory"):
        folder = os.path.join(self.root, "market")
        self.write("market/.claude-plugin/marketplace.json", json.dumps({"name": "m", "plugins": [dict({"name": "tool", "source": source}, **(entry or {}))]}))
        for path, text in files:
            self.write("market/" + path, text)
        self.write("home/.claude/plugins/known_marketplaces.json", json.dumps({"m": {"installLocation": folder, "source": {"source": origin}}}))

    def test_a_plugin_in_a_known_marketplace(self):
        hooks = json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "x"}]}]}})
        self.plugin("./tool", [("tool/hooks/hooks.json", hooks)])
        reason = self.judge("claude plugin install tool@m")
        self.assertIn("local copy of the marketplace", reason)
        self.assertIn("LS503", reason)
        self.assertEqual(self.asked, [])

    def test_a_quiet_plugin_of_a_local_marketplace_passes(self):
        self.plugin("./tool", [("tool/README.md", "# Tool\n")])
        self.assertEqual(self.judge("claude plugin install tool@m"), "")

    def test_a_marketplace_that_is_fetched_anew_always_asks(self):
        self.plugin("./tool", [("tool/README.md", "# Tool\n")], origin="github")
        reason = self.judge("claude plugin install tool@m")
        self.assertIn("NOT CERTAIN", reason)
        self.assertIn("only the local copy", reason)

    def test_hooks_and_servers_given_by_the_marketplace(self):
        entry = {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "x"}]}]}, "mcpServers": {"a": {"command": "y"}}}
        self.plugin("./tool", [("tool/README.md", "# Tool\n")], entry=entry)
        reason = self.judge("claude plugin install tool@m")
        self.assertIn("LS503", reason)

    def test_a_plugin_that_cannot_be_found(self):
        self.assertIn("NOT CHECKED", self.judge("claude plugin install tool@m"))
        self.plugin("../outside")
        self.assertIn("NOT CHECKED", self.judge("claude plugin install tool@m"))
        self.assertIn("NOT CHECKED", self.judge("claude plugin install other@m"))


class Hook(unittest.TestCase):
    def run_hook(self, data, **options):
        stdin = io.TextIOWrapper(io.BytesIO(data if isinstance(data, bytes) else json.dumps(data).encode()))
        out = io.StringIO()
        with mock.patch.object(sys, "stdin", stdin), contextlib.redirect_stdout(out):
            self.assertEqual(guard.main(**options), 0)
        return json.loads(out.getvalue())["hookSpecificOutput"] if out.getvalue() else None

    def command(self, text):
        return {"tool_name": "Bash", "tool_input": {"command": text}, "cwd": tempfile.gettempdir()}

    def test_other_commands_and_tools_start_nothing(self):
        with mock.patch.object(guard.subprocess, "run", side_effect=AssertionError("no check expected")):
            self.assertIsNone(self.run_hook(self.command("ls -la")))
            self.assertIsNone(self.run_hook({"tool_name": "Read", "tool_input": {}}))

    def test_out_of_time_asks_and_says_not_checked(self):
        answer = self.run_hook(self.command("npm install demo"), worker=[sys.executable, "-c", "import time; time.sleep(30)"], seconds=1)
        self.assertEqual(answer["permissionDecision"], "ask")
        self.assertIn("NOT CHECKED", answer["permissionDecisionReason"])

    def test_a_failing_check_asks(self):
        for worker in ([sys.executable, "-c", "raise SystemExit(3)"], [sys.executable, "-c", "print('noise')"], ["/no/such/program"]):
            with self.subTest(worker=worker):
                self.assertIn("NOT CHECKED", self.run_hook(self.command("npm install demo"), worker=worker)["permissionDecisionReason"])

    def test_unreadable_input_asks(self):
        self.assertEqual(self.run_hook(b"not json")["permissionDecision"], "ask")

    @unittest.skipUnless(os.path.isdir(os.path.join(ROOT, "guard", "scripts", "lesus")), "this checkout kept no link to the scanner")
    def test_the_whole_hook_in_a_process_of_its_own(self):
        # Decided from the words alone, so nothing is contacted.
        answer = self.run_hook(self.command("cd x && npm install demo"))
        self.assertEqual(answer["permissionDecision"], "ask")
        self.assertIn("chained command", answer["permissionDecisionReason"])


class Packaging(unittest.TestCase):
    def load(self, *path):
        with open(os.path.join(ROOT, *path), encoding="utf-8") as handle:
            return json.load(handle)

    def test_only_the_guard_plugin_holds_a_hook(self):
        main = self.load(".claude-plugin", "plugin.json")
        self.assertNotIn("hooks", main)
        self.assertFalse(os.path.exists(os.path.join(ROOT, "hooks")))
        entries = {p["name"]: p["source"] for p in self.load(".claude-plugin", "marketplace.json")["plugins"]}
        self.assertEqual(entries, {"le-sus": "./", "le-sus-guard": "./guard"})
        self.assertIn("PreToolUse", self.load("guard", "hooks", "hooks.json")["hooks"])

    def test_one_version_everywhere(self):
        self.assertEqual(self.load(".claude-plugin", "plugin.json")["version"], __version__)
        self.assertEqual(self.load("guard", ".claude-plugin", "plugin.json")["version"], __version__)

    def test_the_documentation_says_what_is_sent_before_it_is_enabled(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
            section = handle.read().split("### Install guard", 1)[1].split("\n## ", 1)[0]
        for word in ("registry", "GitHub", "OSV", "claude plugin install le-sus-guard@le-sus", "claude plugin uninstall le-sus-guard@le-sus"):
            self.assertIn(word, section.split("```")[0] + section)
        self.assertLess(section.index("OSV"), section.index("claude plugin install le-sus-guard@le-sus"))


if __name__ == "__main__":
    unittest.main()
