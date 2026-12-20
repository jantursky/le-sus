# Investigating the leads

## Follow what runs by itself

Start from every trigger: install scripts, editor tasks, git hooks and config, build configs, dev containers, agent hooks and MCP servers. For each one, read what it loads, then what that loads.

## Follow dependencies

A harmless-looking package can exist only to pull in another one. Be wary when:

- a package is days old, has no users, or its name does not match what it does;
- a dependency has no sensible reason to be there;
- a dependency is missing from the public registry while the project ships a registry credential;
- a build config swallows the error when a plugin fails to load.

To read a published package, do not install it. If the user agrees to the download, fetch the tarball anonymously into a new empty folder outside the target and run the scanner on the archive itself, without extracting it. Never send credentials found in the target.

## Read what the scanner cannot judge

- Entry points, auth code and anything that reads environment variables, home directories, browser profiles or wallets and then talks to the network.
- Instruction files for agents, read in full.
- Binaries, images and documents are not analyzed. Say so. A hash and file type are still useful.

## Check for exposure

Without running anything from the target, look for installed dependency folders, lockfiles, package manager logs and caches that show an install or build already happened. If it did, recommend rotating every secret reachable from that machine.

## False positives

Minified files, security tools, test fixtures and documentation about attacks match many patterns. Say why you dismiss a lead.

A policy (`--policy`) can set a finding aside with a reason and an expiry date. Its suppressions match the rule and a path pattern, not the file's content, so an edit to a suppressed file stays suppressed until the expiry date. Where a file must be judged again after any change, use a baseline instead.
