"""The commands of the installed package.

The scripts of a checkout are run with `python3 -I`. Installed commands do not get that flag, so a
path that stands for the current folder, as an empty entry of PYTHONPATH does, is dropped before the
scanner loads anything else. Only modules every interpreter has loaded by now are imported here.
This package itself is found before that: a PYTHONPATH naming a folder with another `lesus` in it
decides which one runs.
"""
import os
import sys


def isolate() -> None:
    sys.dont_write_bytecode = True
    here = os.path.normcase(os.path.realpath(os.getcwd()))
    sys.path[:] = [p for p in sys.path if p and os.path.normcase(os.path.realpath(p)) != here]


def scan() -> int:
    isolate()
    from .cli import main

    return main()


def mcp() -> int:
    isolate()
    from .mcp import main

    return main()
