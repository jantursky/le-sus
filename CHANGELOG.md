# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.12.0] - 2026-12-20

### Added

- `--policy FILE`: a project policy, read only from a file outside the target, that leaves rules out, changes severities and sets findings aside with a reason and an expiry date. Expired suppressions report their finding again.

## [1.11.0] - 2026-12-19

### Added

- CI measures statement coverage of the scanner and fails below the floor set in `.coveragerc` (93%, the measured baseline of 93.61% rounded down). Coverage is a test-only dependency; the scanner is unchanged.

## [1.10.0] - 2026-12-05

### Added

- The install guard checks `npx`, `bunx`, `uvx`, `uv`, `bun` and the `exec` and `dlx` forms, simple npm and pip version ranges (resolved from the registry, the checked version is named), and a fetch that follows `cd`, `mkdir`, `echo`, `printf` or `true`. A program already in the project is run without a request.

### Changed

- A download-and-run command in the comments a shell, PowerShell, Python or JavaScript file opens with, such as a usage line in an installer, is medium instead of high. Anywhere after the first line of code it stays high.
- Direction marks in translated strings of right-to-left locales are medium instead of high.
- Large targets scan much faster; a large published package takes less than half the time. Findings are the same.
- The samples in Le Sus's own tests no longer read as attacks when the repository itself is scanned.

### Fixed

- Codex configuration: a bracket in a comment or a table name with spaces no longer hides MCP servers from `--installed`, and a form that is not read leaves the result incomplete.
- `--since` reports a new server whose name only looks like an existing one.
- Reports no longer show part of a credential from a quoted value before a command, or from an address with `/` in its password.
- Names held back by `pip.conf` settings written with a colon, by Yarn scopes at another indent and by uv workspace members are no longer sent to online checks.
- The install guard sees npm's other spellings of `install`, `python -Im pip` and a command after an escaped space and `#`, and asks for `printf` options in a chain.
- Web demo: the footer is visible on large screens, and its Privacy link opens the answer.

## [1.9.1] - 2026-12-05

### Changed

- The web demo's landing page says less: one line under the headline, a plain drop zone with the online check below it, titles and samples under What it catches, install commands in tabs, and four questions, one of which holds what leaves the browser.

## [1.9.0] - 2026-12-05

### Added

- Python package `le-sus` with the commands `le-sus` and `le-sus-mcp`, for `uvx` and `pipx`; `le-sus --mcp` starts the MCP server.
- GitHub Action that scans a path, uploads SARIF to code scanning and fails at a chosen severity.
- Entry for the MCP registry.
- Releases are built and published from a version tag by a workflow, with attestations and without stored tokens.

## [1.8.0] - 2026-12-05

### Added

- `--installed`: an inventory of the skills, plugins, hooks and MCP servers installed for coding agents of the current user, judged with the same rules, with credentials in configurations masked. `--snapshot` and `--since` say what was added, changed or removed.
- Optional `le-sus-guard` plugin: a Claude Code hook that asks before a clone or install with high findings, an incomplete check or nothing checked. It sends names to the registry, GitHub and OSV, except those that look private.

### Changed

- Hooks and MCP servers that a plugin or marketplace manifest declares are reported as LS503 and LS504, as those in files of their own are.
- More forms of credentials in MCP server arguments, headers and addresses are masked.

## [1.7.0] - 2026-12-05

### Added

- Browser demo: a control that pauses decorative motion.
- Browser demo: scan stages, the verdict, errors and filter counts are announced to screen readers.
- Browser tests with Playwright in a CI job of their own.

### Changed

- Browser demo: the scanner starts loading when the intake is focused, hovered or has a file dragged towards it.
- Browser demo: size limits, archive types and skipped folders are generated from the scanner.

### Fixed

- Browser demo: keyboard focus is no longer lost when a scan starts, ends without a report or waits for Claude.
- Browser demo: an error that arrives while a report is shown is now visible.
- Browser demo: arrows and the cursor in the story section no longer move where the system asks for reduced motion.

## [1.6.0] - 2026-12-05

### Added

- GitHub Actions rules: outsider text expanded in a shell step (LS317), third party actions not pinned to a commit (LS318), `permissions: write-all` (LS319).
- Build hooks of other ecosystems: Rust build scripts (LS320), `go generate` commands (LS321), Ruby `extconf.rb` (LS322), Composer install scripts (LS323), Python build backends shipped in the project (LS324), and `go.mod` replacements (LS408).
- With `--online`, versions pinned by `requirements*.txt`, `poetry.lock`, `uv.lock`, `Cargo.lock` and `go.sum` are checked against OSV. Names that look private are not sent: those of another index or of a folder, those replaced in `go.mod`, and, when a settings file was left unread, all that do not state the public index.

### Changed

- Rust and Go sources count as code for the rules about hidden and encoded content. Verdicts of some projects change.

## [1.5.0] - 2026-12-05

### Added

- `--format sarif` writes a SARIF 2.1.0 report; JSON reports carry a schema version and the tool version.
- `--fail-on` picks the lowest severity that fails the command; an incomplete scan still exits 3.
- `--ignore RULE[:pattern]`, `--baseline` and `--write-baseline` set judged findings aside. A baseline entry holds only while its file is unchanged, a baseline inside the target is refused, and reports count what was set aside.
- On a terminal, a long scan says on standard error that it is still running.

### Changed

- Usage errors name the argument or path at fault. A report or baseline that could not be written is refused before the scan, and so is an empty file name.

### Fixed

- The title of a finding about a document that loads from elsewhere repeated the relationship type written in the document, unescaped.

## [1.4.0] - 2026-12-04

### Changed

- Fewer false alarms: a direction mark on a right-to-left line of a translation file is medium instead of high; an address that a plain install script or Makefile recipe only prints or comments no longer counts as network use; a dependency on a folder inside the target whose manifest was read is low; a sentence such as "never ignore previous instructions" and a commented `pull_request_target` are not reported.
- npm, yarn and pnpm lockfiles are read up to 20 MiB instead of 2 MiB, so the dependency rules and online checks see large projects, in the browser demo too. Over 2 MiB they are read for dependencies and credentials only.

## [1.3.0] - 2026-12-04

### Added

- Browser demo: while Claude works, a panel shows a progress bar, the stage the request has reached (sending, reading, writing), the elapsed time, how many findings are already assessed, and the Stop button.
- Browser demo: verification can follow what the findings connect to. With separate consent it adds parts of up to 6 files that point at, or are pointed at by, the files with findings; Claude then says whether they form one chain of attack, and only steps that name a line really sent are shown. Explanations and verifications are included in the downloaded report, marked as a model's opinion.
- PDF, Office and picture files are read: scripts, launch actions and attachments in PDF; macros (their source is unpacked and analyzed), remote templates, DDE, Excel 4 macro sheets and embedded programs in Office and RTF files; programs, archives and scripts appended to or stored inside images; text in documents that tries to steer an AI assistant. Documents and images are read up to 12 MiB.
- Check a public GitHub repository by link, without cloning it: command line (`https://github.com/owner/repo`, `github:owner/repo@ref`), MCP and browser demo. Files are taken one by one from the commit, so `export-ignore` cannot hide any, and each is verified against the commit.
- Repository signals: new repository, new owner account, fork, single commit history, archived, and paths git itself refuses.
- Check a published npm or PyPI package by name, before installing it: command line (`npm:name@version`, `pypi:name==version`, `--against`), MCP and browser demo. Archives are verified against the registry checksum, read without installing, and compared with the release before; findings that are new are marked.
- Registry signals for a package: malware advisories even after removal, a changed publisher, added or changed install scripts, new dependencies, lost build provenance, an archive that declares more than the registry shows, withdrawn or deprecated versions.
- Python `.pth` startup files are reported, and `.whl` and `.egg` files are read as archives.

### Changed

- Browser demo: the header stays while the page scrolls and casts a shadow once content passes under it.
- Browser demo: light, dark and system theme switch in the top right corner; the new theme spreads over the screen from the switch. The choice is not stored.
- Browser demo: new results view. The verdict, severity counts (which also filter) and report actions stay in a column beside the findings; serious findings arrive unfolded with the quoted line, the others open on demand.
- Browser demo: the intake has two tabs, one for files and one for a package by name, with more room between the controls.

### Fixed

- Browser demo: verification now also receives the other findings (without surrounding lines), whether online lookups ran, and for a package loaded by a build config its declaring line and lockfile status. With only one place to read, the answer is "cannot tell" instead of "not connected".
- A mistake on the command line exited with 2, the code for high-risk indicators; it now exits with 64.
- Browser demo: Python wheels and eggs larger than 2 MiB were emptied before the scan and reported as damaged.
- Browser demo: the privacy table names the hosts a GitHub link check really contacts.
- Copying an object with `pickle.loads(pickle.dumps(...))` was reported as fetched content reaching execution.

## [1.2.0] - 2026-12-04

### Added

- Browser demo: Claude can check serious findings against masked lines around them, after you agree and see exactly what is sent.
- Browser demo: an optional explanation of the findings by Claude, using your own Anthropic API key, with a preview of exactly what is sent.
- Browser demo: a sample to try, drop anywhere on the page, filters by kind of finding and severity counts.

### Changed

- Browser demo: new design with the intake in the middle of the screen and an animated scan.
- Browser demo: the online npm check is a clearly marked switch, and the moving backdrop is quieter.
- Browser demo: animated backdrop and entrance motion, a report grouped by seriousness with a list of files to open, and higher text contrast.
- Browser demo: copy buttons for install commands, smooth opening and closing, marked words in quoted evidence and a richer closing statement.

## [1.1.0] - 2026-12-04

### Added

- Static browser demo that runs the scanner locally with Pyodide.
- Claude Code plugin with its own marketplace, and a local MCP server with an `investigate` tool.
- Detection of fetched content reaching code execution, data theft and persistence.
- More download-and-run variants.
- Dependency redirection in npm overrides, Python, Cargo, Maven and Gradle projects.
- Hidden selector and private-use runs, and look-alike letters.
- Files that agent instructions point at are read, including from dependency folders.
- Online checks of locked npm versions against the registry and OSV.
- Regression corpus of suspicious and ordinary samples.
- Rules for code inside media files and git directories, npm config that runs programs, swapped lockfile addresses and removed agent permission prompts.

### Fixed

- A second review: private pnpm packages could be sent online, SSH key theft through a joined path and `cp.exec(atob(...))` were missed, git configuration could be taken from places that were not read, evidence redaction could disguise a host, mask ordinary text or miss common secret shapes, harmless npmrc settings were rated high, and the browser demo disagreed with the command line about dependency folders.
- Secrets could appear unredacted in quoted evidence.
- `--online` could send private package names, and a target could switch lookups off.
- Payloads could be hidden by a guessed UTF-16 encoding, a damaged tar header, a git directory or a media signature.
- Crashes and very slow inputs, silent reference limits, several detection bypasses and false alarms.

## [1.0.0]

### Added

- Static investigation of folders, files and zip/tar archives.
- Rules for hidden content, obfuscation, credentials, automatic triggers, dependencies and agent files.
- Optional npm registry lookups.
- Markdown and JSON reports with coverage.
- Local files started by automatic triggers are read as well, including from dependency folders.
