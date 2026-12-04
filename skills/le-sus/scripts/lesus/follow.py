"""Finds the local files that automatic triggers start."""
import posixpath
import re
from typing import Iterator, List, Tuple

from .analyzers.agents import SETTINGS
from .analyzers.common import load_json
from .analyzers.triggers import LIFECYCLE, is_task_file
from .model import Source

COMMAND_KEYS = ("command", "args", "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport")
ROOT_VARIABLES = re.compile(r"\$\{(?:workspaceFolder|CLAUDE_PROJECT_DIR|CLAUDE_PLUGIN_ROOT)\}/?|\$CLAUDE_PROJECT_DIR/?")
INTERPRETERS = {"node", "python", "python3", "bash", "sh", "zsh", "ruby", "pwsh", "powershell", "source", "."}
SCRIPT = re.compile(r"\.(?:js|cjs|mjs|ts|mts|cts|py|sh|ps1|bat|cmd|rb)$", re.I)
# What Node tries when a path has no extension.
RESOLUTIONS = ("", ".js", ".cjs", ".mjs", ".json", "/index.js")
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
    elif is_task_file(source) or SETTINGS.search(source.path):
        if posixpath.basename(folder).startswith(".") or posixpath.basename(folder) == "hooks":
            folder = posixpath.dirname(folder)
        return folder, list(_strings(load_json(source.text)))
    return folder, []


def references(source: Source) -> List[str]:
    """Paths, relative to the target, of local files the triggers in `source` run."""
    folder, commands = _commands(source)
    found: List[str] = []
    for command in commands:
        words = [w for w in SEPARATORS.split(ROOT_VARIABLES.sub("./", command)) if w]
        previous = ""
        for word in words:
            if word.startswith("-"):
                continue
            is_path = word.startswith("./") or word.startswith("../")
            is_script = bool(SCRIPT.search(word)) and ("/" in word or previous in INTERPRETERS)
            if (is_path or is_script) and "://" not in word and "$" not in word and word not in (".", "./"):
                path = posixpath.normpath(posixpath.join(folder, word))
                if path not in found and len(found) <= MAX_REFERENCES:
                    found.append(path)
            previous = word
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
