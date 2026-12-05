import io
import json
import os
import subprocess
import sys
import unittest

from test_lesus import SCRIPTS, Case  # noqa: F401  (sets the import path)

from lesus import mcp

ENTRY = os.path.join(SCRIPTS, "le_sus_mcp.py")
ROOT = os.path.join(os.path.dirname(__file__), "..")


def request(method, params=None, ident=1):
    return json.dumps({"jsonrpc": "2.0", "id": ident, "method": method, "params": params or {}}).encode() + b"\n"


def stateless(method, params=None, version=mcp.STATELESS):
    meta = {mcp.VERSION_KEY: version, "io.modelcontextprotocol/clientCapabilities": {}}
    return request(method, dict(params or {}, _meta=meta))


class Server(Case):
    def call(self, **arguments):
        return mcp.handle(request("tools/call", {"name": "investigate", "arguments": arguments}))["result"]

    def test_handshake(self):
        result = mcp.handle(request("initialize", {"protocolVersion": "2025-06-18"}))["result"]
        self.assertEqual(result["protocolVersion"], "2025-06-18")
        self.assertEqual(mcp.handle(request("initialize", {"protocolVersion": "1999-01-01"}))["result"]["protocolVersion"], "2025-11-25")
        self.assertEqual(mcp.handle(request("ping"))["result"], {})
        self.assertEqual(mcp.handle(request("tools/list"))["result"]["tools"][0]["name"], "investigate")

    def test_stateless(self):
        discovered = mcp.handle(stateless("server/discover"))["result"]
        self.assertEqual((discovered["resultType"], discovered["supportedVersions"]), ("complete", ["2026-07-28"]))
        listed = mcp.handle(stateless("tools/list"))["result"]
        self.assertEqual(listed["cacheScope"], "public")
        self.assertEqual(mcp.handle(stateless("tools/list", version="1999-01-01"))["error"]["code"], -32022)

    def test_investigates(self):
        self.write("a.js", "ev" "al(at" "ob('x'))")
        result = self.call(target=self.root)
        self.assertFalse(result["isError"])
        self.assertIn("HIGH-RISK INDICATORS", result["content"][0]["text"])

    def test_bad_arguments_are_tool_errors(self):
        for arguments in ({}, {"target": 1}, {"target": "."}, {"target": self.root + "/missing"}, {"target": self.root, "online": "yes"}):
            with self.subTest(arguments=arguments):
                self.assertTrue(self.call(**arguments)["isError"])

    def test_protocol_errors(self):
        self.assertEqual(mcp.handle(request("nope"))["error"]["code"], -32601)
        self.assertEqual(mcp.handle(request("tools/call", {"name": "nope"}))["error"]["code"], -32602)
        self.assertEqual(mcp.handle(b"{\n")["error"]["code"], -32700)
        self.assertEqual(mcp.handle(b"[]\n")["error"]["code"], -32600)
        self.assertIsNone(mcp.handle(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n'))

    def test_oversized_message_does_not_stop_the_server(self):
        sink = io.BytesIO()
        mcp.serve(io.BytesIO(b"x" * (mcp.MAX_LINE * 2) + b"\n" + request("ping")), sink)
        replies = [json.loads(line) for line in sink.getvalue().splitlines()]
        self.assertEqual([("error" in r) for r in replies], [True, False])

    def test_isolated_process(self):
        self.write("json.py", "raise SystemExit(99)")
        call = request("tools/call", {"name": "investigate", "arguments": {"target": self.root}}, 2)
        result = subprocess.run([sys.executable, "-I", ENTRY], input=request("initialize") + call, capture_output=True, cwd=self.root, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([json.loads(line)["id"] for line in result.stdout.splitlines()], [1, 2])


class Manifests(unittest.TestCase):
    def load(self, name):
        with open(os.path.join(ROOT, ".claude-plugin", name), encoding="utf-8") as handle:
            return json.load(handle)

    def test_plugin_matches_the_code(self):
        plugin = self.load("plugin.json")
        self.assertEqual(plugin["version"], mcp.SERVER["version"])
        script = plugin["mcpServers"]["le-sus"]["args"][-1].replace("${CLAUDE_PLUGIN_ROOT}", ROOT)
        self.assertTrue(os.path.isfile(script))
        self.assertEqual(self.load("marketplace.json")["plugins"][0]["name"], plugin["name"])


if __name__ == "__main__":
    unittest.main()
