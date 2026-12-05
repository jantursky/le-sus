# Le Sus

Investigate a repository, folder, file, archive, published npm or PyPI package or public GitHub repository for malware and hidden behavior. Nothing in the target is run, installed or extracted. Standard library only, Python 3.9 or newer.

```sh
uvx le-sus path/to/target
uvx le-sus npm:left-pad
```

Or `pipx install le-sus`, then `le-sus`. Do not use `pipx run`, which can start a program planted in the folder you are in. Unset `PYTHONPATH` before looking at something untrusted: if it reaches into that folder, Python runs code from there before the scanner starts.

The exit code is 0 for no known indicators, 1 for needs review, 2 for high-risk indicators, 3 for an incomplete check and 64 for a mistake on the command line. No result means a target is safe.

The local MCP server over stdio has one read-only tool, `investigate`:

```sh
uvx le-sus --mcp
```

`le-sus-mcp` starts the same server after `pipx install le-sus`.

Full documentation, limits and the browser demo: <https://github.com/jantursky/le-sus>

<!-- mcp-name: io.github.jantursky/le-sus -->
