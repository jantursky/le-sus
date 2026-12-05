#!/usr/bin/env python3
"""Tries an installed package: both commands, the MCP server, and modules planted where it runs.

Usage: smoke.py FOLDER_OF_THE_INSTALLED_COMMANDS
"""
import json
import os
import subprocess
import sys
import tempfile

PLANTED = "open(__file__ + '.ran', 'w').close()\nraise SystemExit(99)\n"
NAMES = ("json.py", "argparse.py", "zipfile.py", "urllib.py")
# The command imports the package before any code of it runs, so a PYTHONPATH that names the
# current folder can still put another one there. Without such a variable nothing can.
PACKAGE = "lesus.py"
HELLO = b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n'


def main(bin_folder: str) -> int:
    def command(name):
        return os.path.join(os.path.abspath(bin_folder), name + (".exe" if os.name == "nt" else ""))

    with tempfile.TemporaryDirectory() as folder:
        def plant(name):
            with open(os.path.join(folder, name), "w") as handle:
                handle.write(PLANTED)

        for name in NAMES:
            plant(name)
        with open(os.path.join(folder, "setup.js"), "w") as handle:
            handle.write("fetch(u).then(r => r.text()).then(t => eval(t));\n")
        plain = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
        # An empty entry and a dot both stand for the folder the command runs in.
        for environment in (plain, dict(plain, PYTHONPATH=os.pathsep + ".")):
            if "PYTHONPATH" not in environment:
                plant(PACKAGE)
            elif os.path.exists(os.path.join(folder, PACKAGE)):
                os.remove(os.path.join(folder, PACKAGE))

            def run(arguments, **options):
                return subprocess.run(arguments, cwd=folder, env=environment, capture_output=True, timeout=120, **options)

            scan = run([command("le-sus"), ".", "--format", "json"])
            assert scan.returncode == 2, (scan.returncode, scan.stderr)
            assert "LS701" in {f["rule"] for f in json.loads(scan.stdout)["findings"]}
            for server in ([command("le-sus-mcp")], [command("le-sus"), "--mcp"]):
                reply = run(server, input=HELLO)
                assert reply.returncode == 0, (reply.returncode, reply.stderr)
                assert [t["name"] for t in json.loads(reply.stdout)["result"]["tools"]] == ["investigate"]
            ran = [n for n in os.listdir(folder) if n.endswith(".ran")]
            assert not ran, "planted modules were imported: %s" % ran
    print("installed commands: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
