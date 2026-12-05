#!/usr/bin/env python3
"""Checks and texts of a release, used by the release workflow. Standard library only.

check [TAG]        fail unless every declared version, and the tag if given, is the same
notes              print the changelog section of the declared version
candidate NUMBER   turn the version into a release candidate, for TestPyPI only
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CODE = "skills/le-sus/scripts/lesus/__init__.py"
DECLARED = re.compile(r'^__version__ = "([^"]+)"', re.M)


def _text(root: str, path: str) -> str:
    with open(os.path.join(root, *path.split("/")), encoding="utf-8") as handle:
        return handle.read()


def declared(root: str = ROOT) -> dict:
    """Every place that states the version, and what it states."""
    found = {CODE: DECLARED.search(_text(root, CODE)).group(1)}
    for path in (".claude-plugin/plugin.json", "guard/.claude-plugin/plugin.json"):
        found[path] = json.loads(_text(root, path))["version"]
    skill = re.search(r'^  version: "([^"]+)"', _text(root, "skills/le-sus/SKILL.md"), re.M)
    found["skills/le-sus/SKILL.md"] = skill.group(1) if skill else ""
    server = json.loads(_text(root, "server.json"))
    found["server.json"] = server["version"]
    for number, package in enumerate(server["packages"]):
        found["server.json packages[%d]" % number] = package["version"]
    used = re.search(r"uses: jantursky/le-sus@v(\S+)", _text(root, "README.md"))
    found["README.md action example"] = used.group(1) if used else ""
    return found


def notes(root: str, version: str) -> str:
    section = re.search(r"^## \[%s\][^\n]*\n(.*?)(?=^## \[|\Z)" % re.escape(version), _text(root, "CHANGELOG.md"), re.M | re.S)
    return section.group(1).strip() if section else ""


def problems(root: str = ROOT, tag: str = "") -> list:
    found = declared(root)
    version = found[CODE]
    wrong = ["%s says %r, the code says %r" % (path, value, version) for path, value in found.items() if value != version]
    if tag and tag != "v" + version:
        wrong.append("the tag is %r, the code says %r" % (tag, version))
    if tag and not notes(root, version):
        wrong.append("CHANGELOG.md has no section for %s" % version)
    return wrong


def candidate(root: str, number: int) -> str:
    path = os.path.join(root, *CODE.split("/"))
    version = "%src%d" % (declared(root)[CODE], number)
    text = DECLARED.sub('__version__ = "%s"' % version, _text(root, CODE))
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    return version


def main(arguments: list) -> int:
    command, rest = (arguments[0], arguments[1:]) if arguments else ("", [])
    if command == "check" and len(rest) <= 1:
        wrong = problems(ROOT, rest[0] if rest else "")
        for line in wrong:
            print(line, file=sys.stderr)
        return 1 if wrong else 0
    if command == "notes" and not rest:
        text = notes(ROOT, declared(ROOT)[CODE])
        sys.stdout.buffer.write((text + "\n").encode("utf-8"))
        return 0 if text else 1
    if command == "candidate" and len(rest) == 1:
        print(candidate(ROOT, int(rest[0])))
        return 0
    print(__doc__, file=sys.stderr)
    return 64


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
