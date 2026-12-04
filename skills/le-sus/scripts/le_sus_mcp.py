#!/usr/bin/env python3
"""Local MCP server over stdio. Run with `python3 -I` so nothing in a target can be imported."""
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lesus.mcp import serve  # noqa: E402

if __name__ == "__main__":
    serve(sys.stdin.buffer, sys.stdout.buffer)
