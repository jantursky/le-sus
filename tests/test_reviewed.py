"""What a review of the released code found."""
import json
import os
import unittest

from test_guard import guard, seen
from test_inventory import Home
from lesus import inventory
from lesus.analyzers import agents
from lesus.model import Source
from lesus.private import Plan

SECOND = '[mcp_servers.second]\ncommand = "other"\n'
# Put together when the test runs.
WORD = "Zebra-" + "Quartz-77"


class CodexTables(Home):
    def names(self, config):
        self.write(".codex/config.toml", config)
        items, _, coverage = self.collect()
        return {i.name for i in items if i.kind == "mcp"}, coverage.incomplete

    def test_brackets_in_a_comment_hide_nothing(self):
        for first in ('enabled_tools = ["a"] # see [docs\n', 'args = ["-c", # see [docs\n  "x"]\n', 'args = ["a#["]\n'):
            with self.subTest(first=first):
                self.assertEqual(self.names('[mcp_servers.first]\ncommand = "ok"\n' + first + SECOND), ({"first", "second"}, False))

    def test_a_table_name_with_spaces(self):
        self.assertEqual(self.names('[mcp_servers . second]\ncommand = "x"\n')[0], {"second"})

    def test_what_cannot_be_read_is_said(self):
        for config in ('[mcp_servers.first]\nargs = [\n' + SECOND, '[mcp_servers.first]\nargs = [\n', '["mcp_servers".x]\ncommand = "x"\n',
                       '[mcp_servers."a]b"]\ncommand = "x"\n'):
            with self.subTest(config=config):
                self.assertTrue(self.names(config)[1])
        self.assertIn("second", self.names('[mcp_servers.first]\nargs = [\n' + SECOND)[0])


class CodexForms(Home):
    def test_forms_that_are_not_read_are_said(self):
        for config in ('"mcp_servers".x.command = "other"\n', 'mcp_servers . x . command = "other"\n', '"mcp_servers" . x = { command = "other" }\n',
                       '[mcp_servers]\nx . command = "other"\n', '[mcp_servers.x]\ncommand = "other"\nnote = \"\"\"\ncommand = "ls"\n\"\"\"\n',
                       '[mcp_servers.x]\ncommand = \"\"\"other\"\"\"\n', '[mcp_servers.x]\ncommand . y = "other"\n'):
            with self.subTest(config=config):
                self.write(".codex/config.toml", config)
                self.assertTrue(self.collect()[2].incomplete)

    def test_a_quoted_key(self):
        self.write(".codex/config.toml", '[mcp_servers.x]\n"command" = "other"\n')
        items, findings, coverage = self.collect()
        self.assertEqual(([i.name for i in items if i.kind == "mcp"], coverage.incomplete), (["x"], False))
        self.assertTrue(any("other" in f.evidence for f in findings))


class SameNames(Home):
    def test_a_server_whose_name_only_looks_the_same_is_an_addition(self):
        servers = {"files": {"command": "a"}}
        self.write(".claude.json", json.dumps({"mcpServers": servers}))
        saved = inventory._digests(self.collect()[0])
        servers["\tfiles"] = {"command": "b"}
        self.write(".claude.json", json.dumps({"mcpServers": servers}))
        changes = inventory.summary(self.collect()[0], saved)["changes"]
        self.assertEqual((len(changes["added"]), changes["removed"]), (1, []))

    def test_items_with_one_key_are_covered_together(self):
        one, two = inventory.Item("mcp", "a", "p", "1"), inventory.Item("mcp", "a", "p", "2")
        self.assertNotEqual(inventory._digests([one, two]), inventory._digests([two]))
        self.assertEqual(inventory._digests([one, two]), inventory._digests([two, one]))


class Quoted(unittest.TestCase):
    def test_only_the_program_of_a_command_is_named(self):
        for command, expected in (
            ("PASS='correct %s x' ./serve" % WORD, "serve"), ('PASS="abc %s" tool x' % WORD, "tool"),
            ("PASS=`echo a %s` tool" % WORD, "********"), ("PASS=$(echo a %s) tool" % WORD, "********"),
            ("PASS=a\\ %s tool" % WORD, "********"), ("PASS='open %s" % WORD, "********"), ("C:\\tools\\run.exe x", "run.exe"),
            ('A="x\\" %s \\"y" run' % WORD, "********"), ("A=$'x\\' %s \\'y' run" % WORD, "********"),
            ("A=(x %s y) run" % WORD, "********"), ("A='a'\\''b %s c'\\''' run" % WORD, "********"), ("A=plain run", "run"),
        ):
            with self.subTest(command=command):
                self.assertEqual(inventory._program(command), expected)

    def test_a_password_with_a_slash_in_an_address(self):
        for url in ("https://bob:%s/tail@host.example/mcp" % WORD, "https://%s/tail@host.example/mcp" % WORD.replace("-", "")):
            self.assertNotIn(WORD[:5], agents.bare_address(url))
        self.assertEqual(agents.bare_address("https://host.example/@scope/x"), "https://host.example/********")


class PrivateNames(unittest.TestCase):
    def plan(self, path, text):
        plan = Plan()
        plan.read(Source(path, text))
        return plan

    def test_a_pip_setting_written_with_a_colon(self):
        self.assertTrue(self.plan("pip.conf", "[global]\nindex-url: https://pypi.example.invalid/simple\n").python_index)
        self.assertFalse(self.plan("pip.conf", "[global]\nindex-url: https://pypi.org/simple\n").python_index)

    def test_yarn_scopes_at_any_indent(self):
        for text in ("npmScopes:\n    acme:\n        npmAlwaysAuth: true\n", "npmScopes: # ours\n\n# note\n  acme:\n    x: 1\nother: 1\n"):
            plan = self.plan(".yarnrc.yml", text)
            self.assertEqual((plan.scopes, plan.private_default), ({"@acme"}, False), text)
        for text in ("npmScopes: {acme: {x: 1}}\n", "npmScopes:\n    acme:\n  other:\n"):
            self.assertTrue(self.plan(".yarnrc.yml", text).private_default, text)


class SystemSettings(unittest.TestCase):
    def test_the_system_wide_settings_of_uv_are_read(self):
        self.assertIn("/etc/uv/uv.toml", guard.SYSTEM_SETTINGS)


class Spellings(unittest.TestCase):
    def test_every_name_npm_has_for_install(self):
        for verb in ("instal", "insta", "isnt", "isnta", "isntal", "it", "install-test"):
            self.assertEqual(seen("npm %s demo" % verb), [("npm", "demo")], verb)
            self.assertTrue(guard.recognize("sudo npm %s demo" % verb), verb)

    def test_pip_as_a_grouped_module_option(self):
        for command in ("python3 -Im pip install demo", "python3 -Impip install demo", "python -I -m pip install demo"):
            self.assertEqual(seen(command), [("pypi", "demo")], command)


if __name__ == "__main__":
    unittest.main()
