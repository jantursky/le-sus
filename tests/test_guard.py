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
            "pip install -r requirements.txt", "pip install .", "pip install 'demo~=2.1'", "pip install demo>=2", "pip install demo --index-url https://example.invalid/simple",
            "npm_config_registry=https://example.invalid/ npm install demo", "sudo npm install -g demo", "bash -c 'git clone https://github.com/o/r'",
        ):
            with self.subTest(command=command):
                found = guard.recognize(command)
                self.assertTrue(found)
                self.assertTrue(all(w.unchecked for w in found), found)

    def test_chained_and_substituted_commands_ask_instead_of_guessing(self):
        for command in (
            "cd app && npm install demo", "true || pip install demo", "npm test && npm install demo", "npm install demo && npm install other",
            "echo $(git clone https://github.com/o/r)", "x=`npm install demo`", "npm install $(cat name)",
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
        self.assert_seen("true # a'\nnpm install demo # b'", ("npm", "demo"))

    def test_ordinary_commands_pass(self):
        for command in (
            "ls", "git status", "git commit -m 'npm install demo'", "echo 'git clone x; npm install y'", "npm install", "npm ci", "npm run build",
            "cd app && npm install", "npm test && git log", "grep -r \"pip install\" docs | head", "pip list", "claude plugin list",
            "git log --grep clone", "npm view demo", "npm -w app run build", "yarn test add", "pip --version", "git add .",
        ):
            self.assert_seen(command)


class Chains(Case):
    def setUp(self):
        super().setUp()
        os.makedirs(os.path.join(self.root, "app", "sub dir"))

    def found(self, command, environment=None):
        return guard.recognize(command, self.root, os.path.join(self.root, "app"), environment or {})

    def test_harmless_steps_before_a_fetch(self):
        app = os.path.join(self.root, "app")
        for command, folder in (
            ("cd app && npm install demo", app), ("cd app; npm install demo", app), ("cd 'app/sub dir' && npm install demo", os.path.join(app, "sub dir")),
            ("mkdir -p new/deep && cd new/deep && npm install demo", os.path.join(self.root, "new", "deep")), ("cd ~ && npm install demo", app),
            ("echo start && cd app &&\n npm install demo", app), ("true && npm install demo", ""), ("echo 'a > b'; npm install demo", ""),
            ("npm install demo | tail -5", ""), ("npm install demo; cd app", ""), ("npm install demo && npm test", ""),
        ):
            with self.subTest(command=command):
                found = self.found(command)
                self.assertEqual([(w.target, w.unchecked, w.folder) for w in found], [("demo", "", folder)])

    def test_steps_that_may_change_what_is_fetched(self):
        for command in (
            "npm config set registry https://example.invalid && npm install demo", "cd $APP && npm install demo", "cd - && npm install demo",
            "cd missing; npm install demo", "cd app || npm install demo", "(cd app) && npm install demo", "cd app & npm install demo",
            "echo registry=x > .npmrc && npm install demo", "echo x>.npmrc; npm install demo", "printf -v PATH x; npm install demo",
            "export A=b && npm install demo", "./echo hi && npm install demo", "echo y | npm install demo", "cd app extra && npm install demo",
            "cd ~other && npm install demo", "mkdir -m 700 x && npm install demo",
        ):
            with self.subTest(command=command):
                found = self.found(command)
                self.assertTrue(found and all(w.unchecked for w in found), found)

    def test_a_search_path_for_folders(self):
        self.assertTrue(self.found("cd app && npm install demo", {"CDPATH": "/x"})[0].unchecked)
        self.assertFalse(self.found("cd ./app && npm install demo", {"CDPATH": "/x"})[0].unchecked)


class Ranges(unittest.TestCase):
    def test_what_is_a_range(self):
        for command, expected in (
            ("npm install demo@^1.3.0", ("npm", "demo", "^1.3.0")), ("npm i '@a/b@~2.1'", ("npm", "@a/b", "~2.1")),
            ("npm i demo@1", ("npm", "demo", "1")), ("npm i demo@1.2.x", ("npm", "demo", "1.2.x")),
            ("pip install 'demo>=2,<3'", ("pypi", "demo", ">=2,<3")), ("pip install \"demo[x]>1.0\"", ("pypi", "demo", ">1.0")),
        ):
            with self.subTest(command=command):
                self.assertEqual([(w.kind, w.target, w.bounds) for w in guard.recognize(command)], [expected])
        self.assertEqual(guard.recognize("npm i demo@1.2.3")[0].bounds, "")

    def test_what_a_range_allows(self):
        for bounds, yes, no in (
            ("^1.3.0", ("1.3.0", "1.9.9"), ("1.2.9", "2.0.0")), ("^0.2.3", ("0.2.9",), ("0.3.0",)), ("^0.0.3", ("0.0.3",), ("0.0.4",)),
            ("^0.0", ("0.0.9",), ("0.1.0",)), ("^0", ("0.9.0",), ("1.0.0",)), ("~1.2.3", ("1.2.9",), ("1.3.0", "1.2.2")),
            ("~1", ("1.9.0",), ("2.0.0",)), ("1.x", ("1.0.0",), ("2.0.0",)), ("1.2", ("1.2.7",), ("1.3.0",)),
        ):
            for version in yes:
                self.assertTrue(guard._within_npm(version, bounds), (version, bounds))
            for version in no:
                self.assertFalse(guard._within_npm(version, bounds), (version, bounds))
        self.assertTrue(guard._within_pip("2.0", ">=2,<3"))
        self.assertFalse(guard._within_pip("3.0.0", ">=2,<3"))
        self.assertFalse(guard._within_pip("2", ">2.0"))

    def test_the_version_an_install_would_take(self):
        def npm(latest):
            return lambda url, limit: json.dumps({"dist-tags": {"latest": latest}, "versions": {
                "1.0.0": {}, "1.1.0": {}, "1.2.0": {"deprecated": "no"}, "1.3.0-rc.1": {}, "2.0.0": {}}}).encode()

        wanted = guard.Wanted("npm", "demo", bounds="^1.0.0")
        self.assertEqual(guard.resolve(wanted, npm("1.0.0")), "1.0.0")
        self.assertEqual(guard.resolve(wanted, npm("2.0.0")), "1.1.0")
        self.assertEqual(guard.resolve(guard.Wanted("npm", "demo", bounds="^3.0.0"), npm("2.0.0")), "")
        releases = {"1.0": [{}], "2.0": [{}], "2.1": [{"yanked": True}], "2.2": [], "2.3rc1": [{}]}
        self.assertEqual(guard.resolve(guard.Wanted("pypi", "demo", bounds=">=1"), lambda u, l: json.dumps({"releases": releases}).encode()), "2.0")


class Runners(Case):
    def test_what_runners_and_other_installers_fetch(self):
        for command, expected in (
            ("npx some-tool --flag x", [("npm", "some-tool")]), ("npx -y some-tool@1.2.3", [("npm", "some-tool@1.2.3")]),
            ("npx -p one -p two cmd", [("npm", "one"), ("npm", "two")]), ("npm exec -- some-tool x", [("npm", "some-tool")]),
            ("npm x some-tool", [("npm", "some-tool")]), ("pnpm dlx some-tool", [("npm", "some-tool")]), ("yarn dlx some-tool", [("npm", "some-tool")]),
            ("bunx some-tool", [("npm", "some-tool")]), ("bun x some-tool", [("npm", "some-tool")]), ("bun add -d demo", [("npm", "demo")]),
            ("bun install demo", [("npm", "demo")]), ("uvx ruff check .", [("pypi", "ruff")]), ("uvx ruff@0.5.0", [("pypi", "ruff==0.5.0")]),
            ("uvx ruff@latest", [("pypi", "ruff")]), ("uvx --from httpie http x", [("pypi", "httpie")]),
            ("uvx --with rich tool", [("pypi", "tool"), ("pypi", "rich")]), ("uv add requests", [("pypi", "requests")]),
            ("uv pip install requests", [("pypi", "requests")]),
        ):
            with self.subTest(command=command):
                self.assertEqual(seen(command), expected)

    def test_what_fetches_nothing(self):
        for command in ("npx", "npx --no-install tsc", "bun run build", "bun test", "bun install", "uv sync", "uv run pytest", "uv pip list",
                        "pnpm exec tsc", "npm exec", "echo npx", "git commit -m 'bunx x'"):
            with self.subTest(command=command):
                self.assertEqual(seen(command), [])

    def test_what_cannot_be_looked_at(self):
        for command in ("npx -c 'x'", "npx --registry=https://example.invalid/ x", "uvx --index https://example.invalid/ x", "uv --directory a add x",
                        "uvx --from git+https://example.invalid/r x", "npx github:o/r", "echo $(npx x)", "bash -c 'npx x'"):
            with self.subTest(command=command):
                found = guard.recognize(command)
                self.assertTrue(found and all(w.unchecked for w in found), found)

    def test_a_program_of_the_project_is_not_looked_at(self):
        self.write("app/node_modules/.bin/tsc", "")
        self.write("app/node_modules/@a/tool/package.json", "{}")
        os.makedirs(os.path.join(self.root, "app", "src"))
        inside = os.path.join(self.root, "app", "src")
        for command in ("npx tsc -p .", "npx @a/tool", "npm exec tsc", "bunx tsc"):
            self.assertEqual(guard.recognize(command, inside), [], command)
        self.assertEqual(guard.recognize("cd app && npx tsc", self.root), [])
        for command, cwd in (("npx tsc@5", inside), ("npx tsc", self.root), ("pnpm dlx tsc", inside), ("npx -y other", inside)):
            self.assertTrue(guard.recognize(command, cwd), command)

        def fetch(url, limit):
            raise AssertionError("asked for " + url)

        self.assertEqual(guard.judge("npx tsc", inside, self.root, {}, fetch=fetch), "")


class Reviewed(Case):
    """Ways past the guard that a review found."""

    def test_options_after_the_program_of_npm_exec_are_npms_own(self):
        self.write("node_modules/.bin/tool", "")
        for command in ("npm exec tool --package=other", "npm x tool --package other"):
            self.assertEqual([w.target for w in guard.recognize(command, self.root)], ["other"], command)
        self.assertTrue(guard.recognize("npm exec tool --registry=https://example.invalid", self.root)[0].unchecked)
        self.assertEqual(guard.recognize("npm exec tool -- --anything", self.root), [])
        self.assertEqual(guard.recognize("npx tool --registry=x", self.root), [])

    def test_a_program_of_the_project_counts_only_where_the_folder_is_certain(self):
        self.write("node_modules/.bin/tool", "")
        for command in ("cd $DIR && npx tool", "pushd /x && npx tool", "rm -rf node_modules && npx tool", "false || cd /x; npx tool"):
            found = guard.recognize(command, self.root)
            self.assertTrue(found and all(w.unchecked for w in found), command)

    def test_refusing_and_agreeing_at_once(self):
        self.assertTrue(guard.recognize("npx --no --yes tool")[0].unchecked)

    def test_steps_that_set_variables_or_hide_a_command(self):
        for command in ("printf -vHOME /x && npm install demo", "printf x%n PATH && npm install demo", "echo \\ #; npm install demo"):
            self.assertTrue(guard.recognize(command, self.root), command)
        self.assertTrue(guard.recognize("printf -vHOME /x && npm install demo", self.root)[0].unchecked)

    def test_a_version_an_install_may_not_take_is_not_named(self):
        def npm(latest, versions):
            return lambda url, limit: json.dumps({"dist-tags": {"latest": latest}, "versions": versions}).encode()

        wanted = guard.Wanted("npm", "demo", bounds="^1")
        self.assertEqual(guard.resolve(wanted, npm("1.0.0", {"1.0.0": {"deprecated": "x"}, "1.9.9": {}})), "")
        self.assertEqual(guard.resolve(wanted, npm("1.9.9", {"1.0.0": {"deprecated": "x"}, "1.9.9": {"deprecated": "x"}})), "")
        self.assertEqual(guard.resolve(wanted, npm("2.0.0", {"1.0.0": {}, "1.9.9": {"deprecated": "x"}, "2.0.0": {}})), "1.0.0")
        for engines in ({"npm": ">=999"}, {"node": ">=20.999.0"}, {"node": ">20"}):
            self.assertEqual(guard.resolve(wanted, npm("1.0.0", {"1.0.0": {"engines": engines}, "1.9.9": {}})), "", engines)
        for needed, expected in ((">=999", ""), ("<0", ""), (">=18", "1.0.0"), ("^18.17.0 || >=20.5.0", "1.0.0"), (">=14.x", "1.0.0"), ("*", "1.0.0")):
            self.assertEqual(guard.resolve(wanted, npm("1.0.0", {"1.0.0": {"engines": {"node": needed}}})), expected, needed)

        def pip(releases):
            return lambda url, limit: json.dumps({"releases": releases}).encode()

        wanted = guard.Wanted("pypi", "demo", bounds=">=1")
        for other in ("2.0.post1", "2.0-1", "1!1.0", "3.0.post1"):
            self.assertEqual(guard.resolve(wanted, pip({"2.0": [{}], other: [{}]})), "", other)
        for other in ("1.0.post1", "3.0rc1", "3.0.dev2", "3.0b1"):
            self.assertEqual(guard.resolve(wanted, pip({"2.0": [{}], other: [{}]})), "2.0", other)
        self.assertEqual(guard.resolve(wanted, pip({"1.0": [{}], "2.0": [{"requires_python": ">=3.99"}]})), "")
        self.assertEqual(guard.resolve(wanted, pip({"2.0": [{"requires_python": ">=3.8, !=3.9.0, <4"}]})), "2.0")

    def test_a_member_of_a_uv_workspace_is_not_sent(self):
        self.write("pyproject.toml", '[tool.uv.workspace]\nmembers = ["packages/*"]\n')
        self.write("packages/inner/pyproject.toml", '[project]\nname = "acme-inner"\n')
        wanted = guard.Wanted("pypi", "acme_inner")
        self.assertTrue(guard.private(wanted, self.root, os.path.join(self.root, "home"), {}))
        self.assertEqual(guard.private(guard.Wanted("pypi", "other"), self.root, os.path.join(self.root, "home"), {}), "")
        for written in ("tool.uv.workspace = {members = ['packages/*']}\n", '[tool.uv]\nworkspace = { members = ["packages/*"] }\n',
                        '[tool.uv]\nworkspace.members = ["packages/*"]\n', '[tool.uv."workspace"]\nmembers = ["packages/*"]\n'):
            self.write("pyproject.toml", written)
            with self.subTest(written=written), self.assertRaises(OSError):
                guard.private(wanted, self.root, os.path.join(self.root, "home"), {})
        self.write("pyproject.toml", '[tool.uv.workspace]\nmembers = [\n  # [old]\n  "packages/*",\n]\n')
        self.assertTrue(guard.private(wanted, self.root, os.path.join(self.root, "home"), {}))
        self.write("pyproject.toml", "[tool.uv.sources]\nother = { workspace = true }\n")
        self.assertEqual(guard.private(wanted, self.root, os.path.join(self.root, "home"), {}), "")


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

    def test_a_quiet_range_passes_and_a_bad_one_is_named(self):
        self.assertEqual(self.judge("npm install 'demo-kit@^1.0.0'", self.release({"index.js": "module.exports = 1;\n"})), "")
        self.assertIn("demo-kit ^1.0.0 (resolved to 1.0.0)", self.judge("npm install demo-kit@^1.0.0", self.release({"setup.js": LOADER})))
        reason = self.judge("npm install demo-kit@^9", self.release({"index.js": "1;\n"}))
        self.assertIn("no published version satisfies", reason)

    def test_a_private_name_with_a_range_sends_nothing(self):
        self.write("work/.npmrc", "@acme:registry=https://npm.example.invalid/\n")
        self.assertIn("was not sent", self.judge("npm install '@acme/billing@^1'"))
        self.assertEqual(self.asked, [])

    def test_a_chain_uses_the_settings_of_the_folder_it_moves_to(self):
        self.write("work/app/.npmrc", "registry=https://npm.example.invalid/\n")
        self.assertIn("was not sent", self.judge("cd app && npm install billing"))
        self.assertEqual(self.asked, [])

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
