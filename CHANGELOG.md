# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
