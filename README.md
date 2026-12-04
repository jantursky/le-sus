<p align="center">
  <img src=".github/assets/banner.svg" alt="Le Sus: repository auditor and agent skill" width="420">
</p>

# Le Sus

An [Agent Skill](https://agentskills.io/) that investigates a repository, folder, file or zip/tar archive before you trust it. Nothing in the target is run, installed or extracted.

It looks for:

- code that runs by itself: install scripts, editor tasks, git hooks, build configs, agent hooks;
- hidden content: reordering and invisible characters, code pushed off screen;
- obfuscation and download-and-run commands;
- planted or leaked credentials (always masked);
- dependency tricks, including a new package that pulls in one missing from the registry;
- instruction files that try to steer a coding agent.

Every finding names a file, and the report states what was not analyzed.

## Install

Clone the repository and copy `skills/le-sus` into your agent's skills directory, for example:

```sh
git clone https://github.com/jantursky/le-sus.git
cp -R le-sus/skills/le-sus ~/.agents/skills/
```

Then ask your agent:

> Use le-sus on `./take-home-task` before I install it.

## Command line

The scanner also works without an agent. It needs Python 3.9 or newer and nothing else.

```sh
python3 -I skills/le-sus/scripts/le_sus.py path/to/target
python3 -I skills/le-sus/scripts/le_sus.py project.zip --online --format json
```

`--online` sends the names of declared npm packages to the public registry.

| Exit code | Verdict |
| --- | --- |
| 0 | No known indicators |
| 1 | Needs review |
| 2 | High-risk indicators |
| 3 | Incomplete |
| 64 | Usage error |

## How it works

1. `scripts/lesus/walker.py` reads text into memory. It follows no links and writes nothing.
2. `scripts/lesus/analyzers/` match [the rules](skills/le-sus/references/rules.md).
3. `scripts/lesus/registry.py` does the optional registry lookups.
4. The agent follows [SKILL.md](skills/le-sus/SKILL.md) to read the leads and write the report.

## What it cannot do

This is an early version of static triage. Pattern matching can be evaded; loaders that fetch code at runtime, data theft and dependency redirection are only partly covered. Also, runtime behavior is not observed, and binaries, images, PDFs and Office files are not analyzed yet. A clean report does not mean a target is safe. For untrusted code you have to run, use a disposable sandbox with no credentials.

## Prior art

- [repo-trust-scan](https://github.com/jgaines/repo-trust-scan): an instructions-only skill for triaging repositories.
- [RepoCanary](https://github.com/chriszemmel/repocanary): a scanner focused on fake job interview malware.
- [Contagious Interview Shield](https://github.com/aldian/contagious-interview-shield): a scanner for the same family of campaigns.
- [SkillSpector](https://github.com/NVIDIA/SkillSpector): a security scanner for agent skills.

Le Sus aims at any local target, ships its checks as dependency-free scripts and reports coverage.

## License

[MIT](LICENSE)
