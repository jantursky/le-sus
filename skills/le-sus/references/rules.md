# Rules

| Rule | Severity | Matches |
| --- | --- | --- |
| LS101 | high, medium in right-to-left translations | Bidirectional control and Unicode tag characters. A direction mark is medium when its own line holds Hebrew, Arabic or similar letters and the file is a translation resource (`.po`, `.pot`, `.xlf`, `.resx`, `.strings` and the like, or JSON, YAML or properties in a locale folder, other than known manifest and configuration names). In such a file of a locale written from right to left (`he`, `ar`, `fa`, `ur`, `ckb` and the like) a mark in a translated string is medium too, letters or not; in a key, a name or the original text it needs such letters on the line. Code stays high, and so do tag characters |
| LS102 | medium | Zero-width and filler characters next to ASCII |
| LS103 | high in code and JSON, else medium | Content after 80 or more spaces or tabs |
| LS104 | medium | Content below 200 or more blank lines |
| LS105 | high, medium in prose and in comments | Download that is then run: piped or substituted into an interpreter, made executable, `certutil`, `bitsadmin`, `mshta`, PowerShell. In shell, PowerShell, Python and JavaScript files a command that lies wholly in the comments the file opens with, before anything else, is medium; later comments stay high, and so does the first line of a shell script when it holds quotes |
| LS106 | high | Decoding combined with `eval`, `Function` or `exec` |
| LS107 | high | Many `_0x...` identifiers |
| LS108 | medium | Encoded blob of 800 or more characters in code |
| LS109 | low | Runtime code or command execution |
| LS110 | medium | NUL bytes in a text file |
| LS111 | medium | Compiled or executable file |
| LS112 | high in code and JSON, else medium | Runs of variation selectors or private-use characters |
| LS113 | medium | Latin names mixed with Cyrillic or Greek look-alikes, in code and JSON |
| LS114 | medium | Image or font file that contains code; it is analyzed as a script |
| LS201 | high | Literal credential in an npmrc file |
| LS202 | medium | Non-default package registry |
| LS203 | medium | Token or private key |
| LS301 | high or medium | Install lifecycle script in `package.json`; high when it fetches or runs something. An address does not count only when the whole script is plain and the address is in a comment or an `echo` or `printf` line that passes nothing on |
| LS302 | high | Editor task that runs on folder open |
| LS303 | high or medium | Active git hook |
| LS304 | high | Git config entry that runs a command |
| LS305 | medium | Dev container lifecycle command |
| LS306 | medium | Build config requiring a package inside `try` |
| LS307 | low | `setup.py` |
| LS308 | medium | File that can start commands cannot be parsed |
| LS309 | high or low | husky git hook |
| LS310 | medium | `.envrc`, `.pnpmfile.cjs`, `binding.gyp`, `yarnPath` |
| LS311 | medium | Makefile that fetches or decodes; addresses in comment lines and in plain `echo` or `printf` recipe lines do not count |
| LS312 | medium | `pull_request_target` workflow, outside comments |
| LS313 | high, low for a plain shell name | npmrc setting that makes npm run a program or load a module |
| LS314 | medium | Script stored inside a git directory |
| LS315 | high or medium | Git takes configuration or hooks from elsewhere: `commondir`, `include`, symlinked hooks, modules or worktrees |
| LS316 | high or medium | Python `.pth` file line that runs at every start |
| LS317 | high | Workflow or composite action expands event text that outsiders write (titles, bodies, branch names, commit messages) inside a `run` step; expressions that only answer true or false are not counted |
| LS318 | low | Action from a third party used by tag or branch instead of a full commit (`actions/` and `github/` are not counted) |
| LS319 | medium | Workflow grants `permissions: write-all` |
| LS320 | high or low | Rust build script (`build.rs`, or the one `Cargo.toml` names); high when it fetches or decodes |
| LS321 | high or low | `//go:generate` command; high when it fetches, or runs a remote module at a branch or `latest` |
| LS322 | high or low | Ruby `extconf.rb`; high when it fetches or decodes |
| LS323 | high or low | Composer script on an install or update event; high when the command, or a file it names, fetches or decodes |
| LS324 | high or low | Python build backend shipped in the project (`backend-path`); high when its module fetches or decodes |
| LS401 | medium, low for a folder inside the target | npm dependency from git, URL or path; low for a folder inside the target whose `package.json` was read |
| LS402 | medium | Lockfile URL outside the public registry |
| LS403 | medium | `overrides` or `resolutions` pointing at another package or origin |
| LS404 | medium | pip, Pipfile or pyproject source outside PyPI |
| LS405 | medium | Cargo git, registry, patch, replace or source replacement |
| LS406 | medium | Additional Maven or Gradle repository or mirror |
| LS407 | high | package-lock entry whose public address is another package or version |
| LS408 | medium or low | `go.mod` replacement by another module or a folder outside the target; low for a folder inside it |
| LS410 | high | Online: package not on the public registry |
| LS411 | medium | Online: package younger than 30 days; its dependencies are checked too |
| LS412 | low | Online: published package has install scripts |
| LS413 | high | Online: OSV reports the locked version as malicious |
| LS414 | low | Online: OSV lists vulnerabilities for the locked version |
| LS415 | high | Online: locked version of a declared dependency is not on the public registry |
| LS420 | high | Package: archive does not match the registry checksum |
| LS421 | low | Package: version published less than 3 days ago |
| LS423 | medium, low with provenance | Package: published by an account that published none of the earlier versions |
| LS424 | medium | Package: install script added or changed since the release before |
| LS425 | low | Package: dependencies added since the release before |
| LS426 | medium | Package: build provenance missing although the release before had it |
| LS427 | medium if yanked, low if deprecated | Package: version withdrawn or deprecated |
| LS428 | low | Package: no source repository or home page |
| LS429 | low | Package: first release after more than a year |
| LS430 | high | Package: archive declares install scripts or dependencies the registry does not show |
| LS501 | info | Agent instruction file |
| LS502 | high | Instruction file that overrides or hides things from the user; a sentence that opens with "never" or "do not" right before the verb is not reported |
| LS503 | high | Agent hooks |
| LS504 | medium | MCP server definition |
| LS505 | medium | Unreadable agent configuration |
| LS506 | medium | Skill or command file with inline shell execution |
| LS507 | high or medium | Agent setting that runs a command |
| LS508 | high | Agent API endpoint override |
| LS509 | high | Agent settings that remove permission prompts |
| LS601 | medium | Automatic trigger pointing at a missing or unread file |
| LS701 | high | Content fetched from the network reaches code execution (JavaScript, TypeScript, Python) |
| LS702 | high | Code that names credential, key, browser or wallet data and can use the network |
| LS703 | low | Code that names such data without a network call |
| LS704 | high with network use, else medium | Persistence: scheduled tasks, services, login items, shell startup files, SSH keys |
| LS801 | medium | Repository created less than 30 days ago |
| LS802 | medium | Owner account created less than 30 days ago |
| LS803 | low | Repository is a fork |
| LS804 | low | History is a single commit |
| LS805 | info | Repository is archived |
| LS806 | high | Path that git itself refuses to check out |
| LS901 | medium | PDF contains a script; the script is analyzed |
| LS902 | high | PDF runs a script or starts a program on opening |
| LS903 | high | PDF launch action |
| LS904 | high or medium | Object, file or control inside a document; high for programs and objects updated on opening |
| LS905 | medium | PDF sends or imports data, opens another file, or links to code, local files or programs |
| LS906 | medium | PDF action name written with escapes |
| LS911 | medium | Office document with VBA macros; the source is unpacked and analyzed |
| LS912 | high | Macro that runs on its own and can run programs, use the network or builds names while running |
| LS913 | medium | Macro that can run programs or use the network |
| LS914 | high, medium or low | Document loads a template, object or other content from elsewhere |
| LS915 | high | DDE field, DDE link or formula that starts a program |
| LS916 | high | Excel 4 macro sheet |
| LS917 | medium | Protected document whose content cannot be read |
| LS921 | high | Program or archive appended to an image |
| LS922 | high or medium | Script appended to an image, or stored in its text fields |
| LS923 | medium or low | Text, encoded or unexplained data after the end of an image |
| LS924 | medium | Text in a document or image that tries to steer an AI assistant |

## Limits

A scan that runs longer than two minutes stops and is incomplete. The MCP report lists 20 findings per rule and counts the rest.

Workflows are read line by line, not as YAML: steps written with anchors, aliases or unusual flow syntax can be missed, and scripts passed to other inputs than `run` are not judged. Build hooks of Rust, Go, Ruby, PHP and Python are found by file name and manifest, and rated by words in the files they name; what those files import is not traced, and a Composer callback written as a class method is not followed to its file. `go generate` runs only when someone asks for it.

LS701 to LS704 are patterns within one file, not program analysis: values passed between files, renamed functions and built-up strings get past them. Files that agent instructions point at are read in folder targets only.

PDF, Office, RTF and image files are read up to 12 MiB, with unpacked parts up to 8 MiB each and 48 MiB in all. They are not rendered: text drawn with embedded fonts and text in old binary Office files is missed, compiled macro code is not compared with its source, and pixels are not examined.

npm, yarn and pnpm lockfiles are read up to 20 MiB; over 2 MiB they get the dependency and credential rules only, which coverage notes, and one that a trigger points into leaves the result incomplete. Other files over 2 MiB, nested archives, binaries, git history and dependency folders are not analyzed, except files that an automatic trigger names. Anything unread other than images, fonts and git history prevents a "no known indicators" verdict. A scan stops at 20,000 files or 200 MiB. Package targets (`npm:`, `pypi:`) read the published archives, up to 60 MiB each; for PyPI up to 4 builds and 80 MiB per release, sources and portable wheels first. Any build left unread makes the result incomplete. The comparison counts text files. Signals about publishers and install scripts come from npm only. Dependencies are looked up, not read.

Repository targets read one commit of a public GitHub repository: up to 3,000 files and 60 MiB, no history, no submodules, no Git LFS content, and dependency folders only where something runs or points at them. Files past the limit are still fetched, within 300 files and 10 MiB, when something runs or points at them.

`--online` checks for a project: up to 300 npm registry lookups, and up to 5,000 locked versions in OSV for each of npm, PyPI, crates.io and Go. Python pins are read from `requirements*.txt` (also in a `requirements/` folder), `poetry.lock` and `uv.lock`, up to 2 MiB each; ranges are not looked up. A Python name is not sent without proof of origin when the project names another index (in a Python configuration, a build or CI file, a command or an environment variable), includes requirements that are not read as such, or owns that name. A Go module is not sent when it shares a publisher with the project's own module path, takes part in a `go.mod` replacement, or the project sets `GOPRIVATE`, `GOPROXY`, `GONOPROXY`, `GONOSUMDB`, `GOINSECURE`, `GOSUMDB`, `GOAUTH` or `insteadOf`. A name that any lock file marks as private or local is not sent without proof for that exact version. When a file that could hold such a setting was not read (too large, a symbolic link, past a time or size limit), only pins that state the public index are sent. Every name held back leaves the result incomplete. Names that look private are never sent and leave the result incomplete: scopes with their own registry, locked entries without a public address (package-lock) or with a non-public one, and names shared with a local package unless a lockfile proves them public.

Evidence is redacted for common token shapes, credentials in addresses, labelled secrets and MCP environment values. A secret in an unusual shape can still appear.
