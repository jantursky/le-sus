"""Finds the local files that automatic triggers start."""
import posixpath
import re
from typing import Iterator, List, Tuple

from .analyzers.agents import SETTINGS
from .analyzers.common import load_json
from .analyzers.triggers import LIFECYCLE, backend, cargo_build, composer_scripts, is_task_file
from .model import Source

COMMAND_KEYS = ("command", "args", "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport")
ROOT_VARIABLES = re.compile(r"\$\{(?:workspaceFolder|CLAUDE_PROJECT_DIR|CLAUDE_PLUGIN_ROOT)\}/?|\$CLAUDE_PROJECT_DIR/?")
INTERPRETERS = {"node", "python", "python3", "bash", "sh", "zsh", "ruby", "pwsh", "powershell", "source", ".", "php", "@php"}
SCRIPT = re.compile(r"\.(?:js|cjs|mjs|ts|mts|cts|py|sh|ps1|bat|cmd|rb|php)$", re.I)
PHP_RUN = ("php", "@php")
MAX_HOOKS = 200
# What Node tries when a path has no extension, and what Python does for a module.
RESOLUTIONS = ("", ".js", ".cjs", ".mjs", ".json", "/index.js")
MODULES = ("", ".py", "/__init__.py")
SEPARATORS = re.compile(r"[\s;&|()<>\"']+")
MAX_REFERENCES = 100
MAX_MENTIONS = 2000
MENTION = re.compile(r"(?<![\w./<>{}$-])((?:\.{1,2}/)?(?:[\w.-]{1,80}/){0,8}[\w.-]{1,80}\.(?:md|mdc|txt|js|cjs|mjs|ts|mts|cts|py|sh|ps1|bat|cmd|rb))(?![\w/-])")


def _strings(value) -> Iterator[str]:
    """Every command string below a parsed configuration, args joined to their command."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, dict):
            parts: List[str] = []
            for key in COMMAND_KEYS:
                part = item.get(key)
                if isinstance(part, str):
                    parts.append(part)
                elif isinstance(part, list):
                    parts.extend(p for p in part if isinstance(p, str))
            if parts:
                yield " ".join(parts)
            stack.extend(v for v in item.values() if isinstance(v, (dict, list)))


def _commands(source: Source) -> Tuple[str, List[str]]:
    """The folder commands start in, and the commands."""
    folder = posixpath.dirname(source.path)
    if source.name == "package.json":
        data = load_json(source.text)
        scripts = data.get("scripts") if isinstance(data, dict) else None
        if isinstance(scripts, dict):
            return folder, [scripts[n] for n in LIFECYCLE if isinstance(scripts.get(n), str)]
    elif source.name == "composer.json":
        return folder, [command for _, command in composer_scripts(source)]
    elif is_task_file(source) or SETTINGS.search(source.path):
        if posixpath.basename(folder).startswith(".") or posixpath.basename(folder) == "hooks":
            folder = posixpath.dirname(folder)
        return folder, list(_strings(load_json(source.text)))
    return folder, []


def resolutions(origin: str) -> Tuple[str, ...]:
    """The endings a path named by `origin` may go by."""
    return MODULES if posixpath.basename(origin).lower() == "pyproject.toml" else RESOLUTIONS


def _named(source: Source) -> List[str]:
    """Build hooks that a manifest names outright rather than in a command."""
    folder = posixpath.dirname(source.path)
    script = cargo_build(source)
    if script:
        return [posixpath.normpath(posixpath.join(folder, script[1]))]
    own = backend(source)
    if own and own[2]:
        # The first folder is where it is expected; the others only widen what is searched.
        return [posixpath.normpath(posixpath.join(folder, own[1][0], own[2].replace(".", "/")))]
    return []


def _words(command: str) -> List[str]:
    return [w for w in SEPARATORS.split(ROOT_VARIABLES.sub("./", command)) if w]


def _paths(folder: str, command: str, composer: bool, found: List[str]) -> None:
    previous = ""
    for word in _words(command):
        if word.startswith("-"):
            continue
        is_path = word.startswith("./") or word.startswith("../")
        is_script = bool(SCRIPT.search(word)) and ("/" in word or previous in INTERPRETERS)
        if composer:
            # PHP takes a file of any name. Other paths in these commands are mostly folders and installed tools.
            is_script = is_script or previous in PHP_RUN and "." in word
            is_path = False
        if (is_path or is_script) and "://" not in word and "$" not in word and word not in (".", "./"):
            path = posixpath.normpath(posixpath.join(folder, word))
            if not (composer and "vendor" in path.split("/")) and path not in found and len(found) <= MAX_REFERENCES:
                found.append(path)
        previous = word


def hooks(source: Source) -> List[Tuple[str, str, str, List[str]]]:
    """Rule, event, command and files for build hooks whose own code lies elsewhere."""
    folder = posixpath.dirname(source.path)
    script = cargo_build(source)
    if script:
        return [("LS320", "", script[1], [posixpath.normpath(posixpath.join(folder, script[1]))])]
    own = backend(source)
    if own:
        module = own[2].replace(".", "/")
        return [("LS324", "", "", [posixpath.normpath(posixpath.join(folder, name, module)) for name in own[1]])]
    found = []
    for event, command in composer_scripts(source):
        files: List[str] = []
        _paths(folder, command, True, files)
        if files:
            found.append(("LS323", event, command, files))
            if len(found) == MAX_HOOKS:
                break
    return found


def references(source: Source) -> List[str]:
    """Paths, relative to the target, of local files the triggers in `source` run."""
    folder, commands = _commands(source)
    found: List[str] = _named(source)
    for command in commands:
        _paths(folder, command, source.name == "composer.json", found)
    return found


def mentions(source: Source) -> List[List[str]]:
    """Local files a text points at, each as the places it could mean."""
    folder = posixpath.dirname(source.path)
    found: List[List[str]] = []
    seen = set()
    for match in MENTION.finditer(ROOT_VARIABLES.sub("./", source.text)):
        word = match.group(1)
        if word in seen:
            continue
        seen.add(word)
        places = [posixpath.normpath(posixpath.join(folder, word)), posixpath.normpath(word)]
        found.append([p for p in dict.fromkeys(places) if p != source.path and not p.startswith(("../", "/"))])
        if len(found) > MAX_MENTIONS:
            break
    return found
