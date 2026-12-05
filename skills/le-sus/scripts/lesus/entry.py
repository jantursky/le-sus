"""The commands of the installed package.

The scripts of a checkout are run with `python3 -I`. Installed commands do not get that flag, so the
current folder, and what PYTHONPATH names inside it, is taken off the import path before the scanner
loads anything else. This cannot undo what happened before: Python and the command's own script load
`sitecustomize`, `re` and this package first, so a PYTHONPATH that reaches into an untrusted folder
lets that folder run code.
"""
import os
import sys


def isolate() -> None:
    sys.dont_write_bytecode = True

    def real(path: str) -> str:
        return os.path.normcase(os.path.realpath(path))

    here = real(os.getcwd())
    inside = os.path.join(here, "")
    # Only what PYTHONPATH adds: an environment installed below the current folder must keep working.
    named = {real(p) for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if p}
    sys.path[:] = [p for p in sys.path if p and real(p) != here and not (real(p) in named and real(p).startswith(inside))]


def scan() -> int:
    isolate()
    from .cli import main

    return main()


def mcp() -> int:
    isolate()
    from .mcp import main

    return main()
