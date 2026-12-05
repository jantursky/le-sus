# Security

Report vulnerabilities privately through GitHub security advisories on this repository.

## Things to know

- Targets are hostile input. The scanner reads them into memory with size limits, follows no symbolic links, extracts nothing and escapes everything it quotes.
- PDF, Office and image readers parse crafted binary structures in plain Python with limits on sizes and chains. They render and execute nothing.
- Run it with `python3 -I` from outside the target.
- Escaping does not stop quoted text from trying to persuade a model. Agents must treat evidence as data.
- The MCP server reads any absolute path the calling agent names. Keep tool approval on if the agent also reads untrusted content.
- Checking a package by name contacts the registry and OSV with that name, and downloads its archives only from `registry.npmjs.org`, `pypi.org` and `files.pythonhosted.org`. Do not pass a private package name.
- Checking a GitHub link sends the repository name to `api.github.com` and downloads its files from `raw.githubusercontent.com`, anonymously. The files stay in memory and are never written to disk; the browser demo passes each download through its own in memory file system. The browser demo also looks up the repository's npm dependencies and its pinned Python, Rust and Go versions.
- `--online` discloses declared npm package names to the npm registry, and names with locked versions (npm, PyPI, crates.io, Go) to OSV. Names that look private are held back, but a private package that nothing in the project marks as such can be disclosed. `go.sum` and `requirements.txt` state no origin: an index or proxy configured only on a developer's machine is invisible to the scanner.
- Redaction of evidence is pattern based. Treat reports as sensitive.
- The browser demo's explanation sends the findings to Anthropic with your API key, which is never stored. The Anthropic SDK that handles the key is loaded from `cdn.jsdelivr.net` at a pinned version. Quoted target text can try to steer the explanation, so trust the verdict over it. Prefer a key with a spend limit and revoke it if unsure.
- Verification in the demo also sends up to 10 lines around serious findings, after consent and a preview. Files with secret findings, common secret files and files holding private keys are left out and long unbroken runs are masked, but a secret nothing recognises can still be among the lines. A second consent adds masked parts of up to 6 connected files, up to 60 lines each, and how they point at one another. There the rule is stricter: a connected file in which anything looks like a secret is left out whole, and nothing is offered if the scan did not get through every file. Quoted values on lines that speak of a token, key or password are masked. Answers placed in the downloaded report sit inside a code block. An opinion from a model never changes the scanner's verdict.
- Findings are set aside only by `--ignore`, `--baseline` and `--write-baseline` on the command line; the MCP server and the browser demo offer none of them. A baseline inside the target is refused, and an entry holds only while its file is unchanged. It does not notice changes in other files that give a finding a new meaning, or new facts from online checks that leave the quoted evidence the same, and a pipeline must keep the baseline and these options where a contributor to the target cannot edit them.
- A bypass of a rule is welcome as a regular issue. Do not attach live malware or real credentials.
