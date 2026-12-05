#!/usr/bin/env python3
"""Claude Code PreToolUse hook: looks at what a command is about to clone or install.

It asks the user when the check finds something serious or could not be finished, and stays silent
otherwise, so that the usual permission rules apply. It never runs the command, a package manager,
git or anything from the target. Run with `python3 -I`.
"""
import dataclasses
import glob
import json
import os
import re
import shlex
import subprocess
import sys
from typing import List, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
# A link to the scanner of this repository; installing the plugin copies what it points at.
sys.path.insert(0, HERE)

# The hook itself is given 120 seconds. Claude Code lets a command through when a hook runs out of
# time, so the answer has to be ready well before that.
SECONDS = 90
MAX_TARGETS = 5
MAX_LISTED = 8
MAX_COMMAND = 100000
MAX_CONFIG = 1024 * 1024

# Words that make a command worth a question when it cannot be taken apart safely.
WORDS = re.compile(
    r"\bgit\b[^\n;|&]{0,300}\bclone\b|\b(?:npm|pnpm|yarn)\b[^\n;|&]{0,300}\b(?:add|install-test|install|instal|insta|inst|ins|in|isntall|isntal|isnta|isnt|it|i|exec|x|dlx)[ \t]+[^\s;|&]"
    r"|(?:\bpip[\d.]{0,5}\b|-[A-Za-z]{0,6}mpip\b)[^\n;|&]{0,300}\binstall\b|\bclaude\b[^\n;|&]{0,300}\bplugins?[ \t]+(?:install|i)\b"
    r"|\b(?:npx|bunx|uvx)[ \t]+[^\s;|&]|\b(?:bun|uv)[ \t][^\n;|&]{0,300}\b(?:add|a|install|i|x)[ \t]+[^\s;|&]")
# Cheap enough for any length: a tool without any of its verbs is nothing to look at.
QUICK = ((re.compile(r"git"), re.compile(r"clone")), (re.compile(r"npm|yarn"), re.compile(r"inst|isnt|add|\b(?:i|in|ins|it)\b")),
         (re.compile(r"pip|claude"), re.compile(r"install|\bi\b")), (re.compile(r"npm|yarn"), re.compile(r"exec|dlx|\bx\b")),
         (re.compile(r"npx|bunx|uvx"), re.compile(r"x")), (re.compile(r"\bbun\b|\buv\b"), re.compile(r"add|install|\b(?:a|i|x)\b")))
WRAPPERS = ("sudo", "doas", "env", "time", "timeout", "nice", "nohup", "command", "exec", "xargs", "eval", "bash", "sh", "zsh", "dash", "if", "then",
            "elif", "while", "until", "do", "else", "!", "{", "corepack", "stdbuf", "caffeinate", "ionice", "setsid")
ASSIGNMENT = re.compile(r"^[A-Za-z_]\w*=")
REDIRECT = re.compile(r"^(?:\d*(?:>>?|<<?<?)|&>>?)&?(.*)$")
PYTHON = re.compile(r"^(?:python[\d.]*|py)$")
PIP = re.compile(r"^pip[\d.]*$")

# npm takes each of these for "install" or "install-test".
NPM_VERBS = ("install", "i", "add", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall", "install-test", "it")
BUN_VERBS = ("install", "i", "add", "a")
# Flags of runners such as npx that leave alone what is fetched and from where.
RUNNER_FLAGS = {"-y", "--yes", "-q", "--quiet", "--silent", "--ignore-existing", "--bun"}
UV_FLAGS = {"--dev", "-q", "-v", "--quiet", "--verbose", "--no-sync", "--frozen", "--locked"}
UVX_FLAGS = {"-q", "-v", "--quiet", "--verbose", "--isolated", "--no-cache"}
# Steps of a chain that cannot change what a later step fetches, apart from the folder it runs in.
HARMLESS = ("cd", "mkdir", "echo", "printf", "true")
# Commands of these tools that fetch nothing named. Anything else before a verb may be the value of
# an option or a word that changes where the verb applies.
NPM_OTHERS = ("run", "run-script", "exec", "x", "dlx", "view", "info", "show", "test", "t", "start", "stop", "config", "c", "help", "search", "ls", "list",
              "ll", "uninstall", "remove", "rm", "un", "r", "audit", "outdated", "why", "publish", "pack", "init", "create", "cache", "link", "unlink",
              "update", "up", "upgrade", "rebuild", "explain", "docs", "set", "get", "login", "logout", "whoami", "version", "ci", "prune", "dedupe",
              "root", "bin", "prefix", "owner", "token", "query", "doctor", "fund", "diff", "dist-tag", "access", "team", "star", "repo", "bugs")
PIP_OTHERS = ("list", "show", "freeze", "uninstall", "download", "wheel", "config", "check", "search", "cache", "index", "inspect", "hash", "help",
              "debug", "completion", "lock")
# Flags known to take no value and to leave the source of packages alone. Any other flag means
# that what follows cannot be read for certain.
NPM_FLAGS = {"-D", "-E", "-g", "-O", "-P", "-S", "-B", "-W", "--save", "--save-dev", "--save-exact", "--save-optional", "--save-peer", "--save-prod",
             "--no-save", "--global", "--dev", "--exact", "--peer", "--optional", "--legacy-peer-deps", "--force", "-f", "--no-audit", "--no-fund",
             "--silent", "--quiet", "--verbose", "--ignore-scripts", "--prefer-offline", "--production", "--workspace-root", "--frozen-lockfile",
             "--immutable", "--no-package-lock", "--dry-run", "--yes", "-y"}
PIP_FLAGS = {"-U", "-q", "-qq", "-v", "--upgrade", "--user", "--quiet", "--verbose", "--no-cache-dir", "--force-reinstall", "--no-deps",
             "--break-system-packages", "--disable-pip-version-check", "--no-input", "--ignore-installed", "--dry-run"}
# Files on this machine, which a name pattern alone would take for names on a registry.
ARCHIVE_FILE = re.compile(r"\.(?:tgz|tar|tar\.gz|tar\.bz2|tar\.xz|zip|whl|egg)$", re.I)
CLONE_FLAGS = {"-q", "-v", "-n", "-l", "-s", "--quiet", "--verbose", "--progress", "--bare", "--mirror", "--no-checkout", "--single-branch",
               "--no-single-branch", "--no-tags", "--recursive", "--recurse-submodules", "--shallow-submodules", "--sparse", "--local",
               "--no-local", "--no-hardlinks", "--shared", "--dissociate", "--also-filter-submodules", "--remote-submodules"}
CLONE_VALUES = {"-o", "-j", "--origin", "--depth", "--jobs", "--reference", "--reference-if-able", "--filter", "--shallow-since", "--shallow-exclude"}
GITHUB = re.compile(r"^(?:https://(?:www\.)?github\.com/|ssh://git@github\.com/|git@github\.com:)([\w.-]+)/([\w.-]+?)(?:\.git)?/?$", re.I)
NPM_NAME = re.compile(r"^((?:@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*)(?:@([\w.+-]+))?$", re.I)
PIP_NAME = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:\[[\w., -]*\])?(?:==([\w.+!-]+))?$")
# The ranges that can be resolved here. Anything else is left unchecked.
NPM_RANGE = re.compile(r"^((?:@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*)@([\^~]\d+(?:\.(?:\d+|[xX*])){0,2}|\d+(?:\.\d+)?|\d+(?:\.\d+)?\.[xX*]|\d+\.[xX*]\.[xX*])$", re.I)
BOUND = r"(?:>=|<=|>|<)[ ]*\d+(?:\.\d+)*"
PIP_RANGE = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:\[[\w., -]*\])?[ ]*(%s(?:[ ]*,[ ]*%s)*)$" % (BOUND, BOUND))
PLAIN_RELEASE = re.compile(r"^\d+(?:\.\d+)*$")
PRE_RELEASE = re.compile(r"\d[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview)[-_.]?\d*(?![a-z])|dev", re.I)
# A version of Node and of npm old enough that whoever installs has it or a later one.
OLD_NODE = [20, 19, 0]
OLD_NPM = [10, 0, 0]


@dataclasses.dataclass(frozen=True)
class Wanted:
    """Something a command would fetch. With `unchecked` set, it cannot be looked at, and why."""

    kind: str  # "npm", "pypi", "github" or "plugin"
    target: str
    unchecked: str = ""
    # The versions asked for, when the command names no single one; the target is then only the name.
    bounds: str = ""
    # Set when a runner would use a program of this name already installed in the project.
    local: str = ""
    # The folder the command runs in, when earlier steps of a chain change it.
    folder: str = ""


def _unchecked(what: str, why: str) -> Wanted:
    return Wanted("", what, why)


def _segments(command: str) -> Tuple[List[str], List[str], bool]:
    """The commands of a shell line, what joins each to the one before, and whether it substitutes output."""
    parts, joints, current, quote, substituted, joint = [], [], [], "", False, ""
    at, escaped = 0, -1
    command = command.replace("\\\r\n", " ").replace("\\\n", " ")

    def close() -> None:
        nonlocal joint
        if "".join(current).strip():
            parts.append("".join(current))
            joints.append(joint)
            joint = ""
        current.clear()

    while at < len(command):
        char = command[at]
        if char == "\\" and quote != "'":
            current.append(command[at : at + 2])
            at += 2
            escaped = at
            continue
        if quote != "'" and (char == "`" or command.startswith("$(", at) or command.startswith("<(", at)):
            substituted = True
        if quote:
            if char == quote:
                quote = ""
        elif char == "#" and (not at or (at != escaped and command[at - 1] in " \t\n;|&()")):
            # A comment runs to the end of its line, and quotes inside it open nothing.
            end = command.find("\n", at)
            at = len(command) if end < 0 else end
            continue
        elif char in "\"'":
            quote = char
        elif char in ";|\n()" or (char == "&" and command[at - 1 : at] not in (">", "<") and command[at + 1 : at + 2] != ">"):
            close()
            joint += char
            at += 1
            continue
        current.append(char)
        at += 1
    close()
    return parts, joints, substituted


def _unquoted(segment: str) -> str:
    """The segment with what quotes and backslashes protect blanked out."""
    return re.sub(r"\\.|'[^']*'?|\"(?:\\.|[^\"\\])*\"?", lambda m: "q" * len(m.group(0)), segment)


# "demo>=2" without quotes is the name "demo" and a file to write to.
GLUED = re.compile(r"(?<![\s&<>\d])[<>]|(?<=[^\s\d])\d+[<>]")


def _words(segment: str) -> Optional[List[str]]:
    try:
        tokens = shlex.split(segment)
    except ValueError:
        return None
    kept, skip = [], False
    for token in tokens:
        if skip:
            skip = False
            continue
        redirect = REDIRECT.match(token)
        if redirect:
            skip = not redirect.group(1)
            continue
        kept.append(token)
    return kept


def _program(word: str) -> str:
    name = word.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name[:-4] if name.endswith((".exe", ".cmd")) else name


def _arguments(arguments: List[str], flags, what: str) -> Tuple[List[str], str]:
    """Plain arguments, or the reason why they cannot be told apart from values of options."""
    plain = []
    for argument in arguments:
        if argument.startswith("-") and argument != "-":
            if argument not in flags:
                return [], "%s with the option %s, which may change what is fetched or from where" % (what, argument.split("=")[0][:40])
        else:
            plain.append(argument)
    return plain, ""


def _verb(words: List[str], verbs, others, flags) -> Tuple[int, bool]:
    """Where the verb of a command stands, and whether one may be there that cannot be placed."""
    at = 0
    while at < len(words) and words[at] in flags:
        at += 1
    if at < len(words) and words[at] in verbs:
        return at, False
    if at < len(words) and words[at] in others:
        return -1, False
    return -1, any(w in verbs for w in words[at:])


def _npm_target(name: str, local: bool = False) -> Wanted:
    ranged = NPM_RANGE.match(name)
    if ranged and not ARCHIVE_FILE.search(name):
        return Wanted("npm", ranged.group(1), bounds=ranged.group(2))
    found = NPM_NAME.match(name)
    if found and not ARCHIVE_FILE.search(name):
        # With a version asked for, a runner may fetch although some version is installed.
        return Wanted("npm", name, local=name if local and not found.group(2) else "")
    return _unchecked(name, "not a package name with a version, tag or simple range: a path, file, address, alias or other range")


def _runner(what: str, arguments: List[str], local: bool, throughout: bool = False) -> List[Wanted]:
    """What a runner such as npx would fetch: the packages it is given, or the program it is to run.

    With `throughout`, options after the program are still the runner's own, up to "--".
    """
    packages, plain, at = [], [], 0
    refused = agreed = False
    while at < len(arguments):
        argument = arguments[at]
        at += 1
        if argument == "--":
            plain.extend(arguments[at:])
            break
        if not argument.startswith("-"):
            plain.append(argument)
            if throughout:
                continue
            break
        if argument in ("--no", "--no-install"):
            refused = True
        elif argument in ("-y", "--yes"):
            agreed = True
        elif argument in ("-p", "--package"):
            packages.extend(arguments[at : at + 1])
            at += 1
        elif argument.startswith("--package="):
            packages.append(argument.split("=", 1)[1])
        elif argument not in RUNNER_FLAGS:
            return [_unchecked(what, "%s with the option %s, which may change what is fetched or from where" % (what, argument.split("=")[0][:40]))]
    if refused:
        return [_unchecked(what, "%s told both to fetch and not to" % what)] if agreed else []
    # What follows the program are its own arguments.
    return [_npm_target(name, local) for name in packages or plain[:1]]


def _npm(program: str, words: List[str]) -> List[Wanted]:
    rest = words[1:]
    if program == "yarn" and rest[:1] == ["global"]:
        rest = rest[1:]
    first = next((i for i, w in enumerate(rest) if w not in NPM_FLAGS), len(rest))
    verb = "".join(rest[first : first + 1])
    if (program == "npm" and verb in ("exec", "x")) or (program == "bun" and verb == "x"):
        return _runner("%s %s" % (program, verb), rest[first + 1 :], True, program == "npm")
    if program in ("pnpm", "yarn") and verb == "dlx":
        return _runner(program + " dlx", rest[first + 1 :], False)
    verbs = BUN_VERBS if program == "bun" else NPM_VERBS
    flags = NPM_FLAGS | {"-d"} if program == "bun" else NPM_FLAGS
    at, unplaced = _verb(rest, verbs, NPM_OTHERS, flags)
    if unplaced:
        return [_unchecked(program, "options or words before the verb, which may change what is fetched or from where")]
    if at < 0:
        return []
    verb = rest[at]
    names, why = _arguments(rest[:at] + rest[at + 1 :], flags, "%s %s" % (program, verb))
    if why:
        return [_unchecked(program + " " + verb, why)]
    return [_npm_target(name) for name in names]


def _pip_target(name: str) -> Wanted:
    found = PIP_NAME.match(name)
    if found and not ARCHIVE_FILE.search(name):
        return Wanted("pypi", found.group(1) + ("==" + found.group(2) if found.group(2) else ""))
    ranged = PIP_RANGE.match(name)
    if ranged:
        return Wanted("pypi", ranged.group(1), bounds=ranged.group(2).replace(" ", ""))
    return _unchecked(name, "not a package name with an exact version or simple bounds: a path, address, file or other range")


def _pip(words: List[str], flags=PIP_FLAGS, what: str = "pip install", verb: str = "install") -> List[Wanted]:
    at, unplaced = _verb(words, (verb,), PIP_OTHERS, flags)
    if unplaced:
        return [_unchecked(what.split()[0], "options or words before the verb, which may change what is fetched or from where")]
    if at < 0:
        return []
    names, why = _arguments(words[:at] + words[at + 1 :], flags, what)
    if why:
        return [_unchecked(what, why)]
    return [_pip_target(name) for name in names]


def _uvx(arguments: List[str]) -> List[Wanted]:
    named, extra, at = "", [], 0
    while at < len(arguments) and arguments[at].startswith("-"):
        option, _, value = arguments[at].partition("=")
        at += 1
        if option in ("--from", "--with"):
            if not value:
                value, at = "".join(arguments[at : at + 1]), at + 1
            if option == "--from":
                named = value
            else:
                extra.append(value)
        elif option not in UVX_FLAGS:
            return [_unchecked("uvx", "uvx with the option %s, which may change what is fetched or from where" % option[:40])]
    named = named or "".join(arguments[at : at + 1])
    wanted = []
    for name in ([named] if named else []) + extra:
        name, _, version = name.partition("@") if re.match(r"^[\w.\[\]-]+@[\w.+!-]+$", name) else (name, "", "")
        wanted.append(_pip_target(name + ("==" + version if version and version != "latest" else "")))
    return wanted


def _uv(words: List[str]) -> List[Wanted]:
    rest = words[1:]
    first = next((i for i, w in enumerate(rest) if w not in UV_FLAGS), len(rest))
    command = "".join(rest[first : first + 1])
    if command == "add":
        names, why = _arguments(rest[:first] + rest[first + 1 :], UV_FLAGS, "uv add")
        return [_unchecked("uv add", why)] if why else [_pip_target(name) for name in names]
    if command == "pip":
        return _pip(rest[first + 1 :], PIP_FLAGS, "uv pip install")
    if rest[first : first + 1] and command.startswith("-") and ("add" in rest or "install" in rest):
        return [_unchecked("uv", "options or words before the command, which may change what is fetched or from where")]
    return []


def _clone(words: List[str]) -> List[Wanted]:
    at = 1
    configured = False
    while at < len(words) and words[at].startswith("-"):
        configured = configured or words[at].startswith(("-c", "--config"))
        at += 2 if words[at] in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env") else 1
    if words[at : at + 1] != ["clone"]:
        return []
    arguments, ref, plain = words[at + 1 :], "", []
    position = 0
    while position < len(arguments):
        argument = arguments[position]
        position += 1
        if argument == "--":
            plain.extend(arguments[position:])
            break
        if argument in ("-b", "--branch", "--revision"):
            ref = "".join(arguments[position : position + 1])
            position += 1
        elif argument.startswith(("--branch=", "--revision=")):
            ref = argument.split("=", 1)[1]
        elif argument in CLONE_VALUES:
            position += 1
        elif argument.split("=")[0] in CLONE_VALUES or argument in CLONE_FLAGS:
            continue
        elif argument.startswith("-"):
            configured = True
        else:
            plain.append(argument)
    if not plain:
        return [_unchecked("git clone", "no address could be read")]
    if configured:
        return [_unchecked("git clone", "options that configure git or may change what is fetched")]
    found = GITHUB.match(plain[0])
    if not found:
        return [_unchecked("git clone", "only public repositories on github.com can be looked at before cloning")]
    return [Wanted("github", "github:%s/%s%s" % (found.group(1), found.group(2), "@" + ref if ref else ""))]


def _plugin(words: List[str]) -> List[Wanted]:
    if words[1:2] not in (["plugin"], ["plugins"]):
        after = next((i for i, w in enumerate(words) if w in ("plugin", "plugins")), 0)
        if words[1:2] and words[1].startswith("-") and after and words[after + 1 : after + 2] in (["install"], ["i"]):
            return [_unchecked("claude plugin install", "options before the command")]
        return []
    if words[2:3] not in (["install"], ["i"]):
        return []
    plain, position = [], 3
    while position < len(words):
        if words[position] in ("-s", "--scope", "--config"):
            position += 1
        elif not words[position].startswith("-"):
            plain.append(words[position])
        position += 1
    return [Wanted("plugin", name) for name in plain]


def _pip_module(words: List[str]) -> int:
    """Where the arguments of pip start when Python runs it as a module, also with "-m" grouped as in "-Im"."""
    for at, word in enumerate(words):
        found = re.match(r"^-[A-Za-z]*?m(pip)?$", word)
        if found and found.group(1):
            return at + 1
        if found and words[at + 1 : at + 2] == ["pip"]:
            return at + 2
    return 0


def _single(words: List[str]) -> List[Wanted]:
    """What one plain command would fetch."""
    assigned = 0
    while assigned < len(words) and ASSIGNMENT.match(words[assigned]):
        assigned += 1
    words = words[assigned:]
    if not words:
        return []
    program = _program(words[0])
    if program == "git":
        wanted = _clone(words)
    elif program in ("npm", "pnpm", "yarn", "bun"):
        wanted = _npm(program, words)
    elif program in ("npx", "bunx"):
        wanted = _runner(program, words[1:], True)
    elif program == "uvx":
        wanted = _uvx(words[1:])
    elif program == "uv":
        wanted = _uv(words)
    elif PIP.match(program):
        wanted = _pip(words[1:])
    elif PYTHON.match(program) and _pip_module(words):
        wanted = _pip(words[_pip_module(words) :])
    elif program == "claude":
        wanted = _plugin(words)
    elif program in WRAPPERS and WORDS.search(" ".join(words[1:])):
        return [_unchecked(program, "a fetch or install run through %s" % program)]
    else:
        return []
    if wanted and assigned:
        return [_unchecked(program, "variables set for the command may change what is fetched or from where")]
    return wanted


def _installed(name: str, folder: str) -> bool:
    """Whether a runner in `folder` would find `name` in the project and fetch nothing."""
    for place in _folders(folder):
        modules = os.path.join(place, "node_modules")
        if os.path.isfile(os.path.join(modules, *name.split("/"), "package.json")):
            return True
        if "/" not in name and os.path.isfile(os.path.join(modules, ".bin", name)):
            return True
    return False


def _step(words: Optional[List[str]], segment: str, folder: str, made: set, home: str, environment) -> Optional[str]:
    """The folder after a harmless step of a chain, or nothing when the step may be more than that."""
    if not words or words[0] not in HARMLESS or any(c in _unquoted(segment) for c in "<>"):
        return None
    program, arguments = words[0], words[1:]
    # An option of printf, or "%n", sets a variable.
    if program == "printf" and ((arguments[:1] and arguments[0].startswith("-") and arguments[0] != "--") or any("%n" in a for a in arguments)):
        return None
    if program in ("echo", "printf", "true"):
        return folder
    if program == "mkdir":
        arguments = [a for a in arguments if a not in ("-p", "-v", "--")]
    elif arguments[:1] == ["--"]:
        arguments = arguments[1:]
    if program == "cd" and not arguments:
        arguments = ["~"]
    if (program == "cd" and len(arguments) != 1) or any(a.startswith("-") or any(c in a for c in "$`*?[{") for a in arguments):
        return None
    places = []
    for argument in arguments:
        if argument == "~" or argument.startswith("~/"):
            if not home:
                return None
            argument = home + argument[1:]
        elif argument.startswith("~") or (program == "cd" and environment.get("CDPATH") and not argument.startswith((".", "/"))):
            return None
        if not os.path.isabs(argument) and not folder:
            return None
        places.append(os.path.normpath(os.path.join(folder, argument)))
    if program == "mkdir":
        for place in places:
            made.update(_folders(place))
        return folder
    # A folder that is not there would leave the shell where it was.
    return places[0] if places[0] in made or os.path.isdir(places[0]) else None


def recognize(command: str, cwd: str = "", home: str = "", environment=None) -> List[Wanted]:
    """What a shell command would clone or install. Commands this does not understand give nothing."""
    if len(command) > MAX_COMMAND:
        return [_unchecked("command", "too long to read")] if WORDS.search(command) else []
    segments, joints, substituted = _segments(command)
    parsed = [_words(s) for s in segments]
    if any(words is None and WORDS.search(segment) for words, segment in zip(parsed, segments)):
        return [_unchecked("command", "its quoting could not be read")]
    if substituted and WORDS.search(command):
        return [_unchecked("command", "it substitutes the output of other commands")]
    found, folder, made = [], cwd, set()
    # Whether every step so far left the settings and what is installed alone.
    clean, chained = True, False
    for number, (segment, joint, words) in enumerate(zip(segments, joints, parsed)):
        if number and joint.strip() not in ("", ";", "&&"):
            # After "||", a pipe or a subshell the shell may not be where the steps above put it.
            clean = False
        wanted = _single(words) if words else []
        if wanted and GLUED.search(_unquoted(segment)):
            wanted = [_unchecked(_program(words[0]), "an unquoted < or > inside a word, which the shell reads as a file")]
        # Only while the folder is known for certain does a program found there stay unfetched.
        remote = [w for w in wanted if not (w.local and clean and folder and _installed(w.local, folder))]
        if remote:
            chained = chained or (number > 0 and not clean)
            found.extend(dataclasses.replace(w, folder=folder if folder != cwd else "") for w in remote)
        moved = None if wanted or not clean else _step(words, segment, folder, made, home, environment or {})
        if moved is None:
            clean = False
        else:
            folder = moved
    if chained:
        # An earlier part may change the folder, the settings or what is installed.
        return [_unchecked("chained command", "it fetches or installs after steps that may change what is fetched; run that one alone to have it checked")]
    return found


# Names that look private never leave the machine.

SETTINGS = (".npmrc", ".yarnrc", ".yarnrc.yml", "pnpm-workspace.yaml", "bunfig.toml", "package.json", "pip.conf", "pyproject.toml", "uv.toml",
            "setup.py", "setup.cfg", ".venv/pip.conf", "venv/pip.conf", ".venv/pip.ini", "venv/pip.ini")
USER_SETTINGS = (".npmrc", ".yarnrc", ".yarnrc.yml", ".bunfig.toml", ".pip/pip.conf", ".config/pip/pip.conf", "Library/Application Support/pip/pip.conf",
                 "AppData/Roaming/pip/pip.ini", ".config/uv/uv.toml", ".config/pnpm/rc", "Library/Preferences/pnpm/rc", "AppData/Local/pnpm/config/rc")
SYSTEM_SETTINGS = ("/etc/uv/uv.toml", "/etc/pip.conf", "/etc/xdg/pip/pip.conf", "/Library/Application Support/pip/pip.conf", "/etc/npmrc", "/usr/etc/npmrc",
                   "/usr/local/etc/npmrc", "/opt/homebrew/etc/npmrc")
# Variables that name a settings file, and the kind of file each names.
POINTERS = (("NPM_CONFIG_USERCONFIG", ".npmrc"), ("npm_config_userconfig", ".npmrc"), ("NPM_CONFIG_GLOBALCONFIG", ".npmrc"),
            ("npm_config_globalconfig", ".npmrc"), ("PIP_CONFIG_FILE", "pip.conf"), ("UV_CONFIG_FILE", "uv.toml"))
BELOW = (("XDG_CONFIG_HOME", "pip/pip.conf", "pip.conf"), ("XDG_CONFIG_HOME", "pnpm/rc", ".npmrc"), ("XDG_CONFIG_HOME", "uv/uv.toml", "uv.toml"),
         ("VIRTUAL_ENV", "pip.conf", "pip.conf"), ("VIRTUAL_ENV", "pip.ini", "pip.conf"), ("PROGRAMDATA", "pip/pip.ini", "pip.conf"),
         ("PREFIX", "etc/npmrc", ".npmrc"))
NPM_ENVIRONMENT = re.compile(r"^npm_config_(?:(@[\w.-]+):)?registry$", re.I)
NPM_SERVERS = ("YARN_REGISTRY", "YARN_NPM_REGISTRY_SERVER", "COREPACK_NPM_REGISTRY", "BUN_CONFIG_REGISTRY", "PNPM_CONFIG_REGISTRY")
UV_WORKSPACE = re.compile(r"^[ \t]*\[tool\.uv\.workspace\][ \t\r]*$(?:\n(?![ \t]*\[)[^\n]*)*?\n[ \t]*members[ \t]*=[ \t]*\[([^\]]*)\]", re.M)
# A string of TOML, kept as it is, or a comment.
TOML_COMMENT = re.compile(r"(\"(?:[^\"\\\n]|\\.)*\"|'[^'\n]*')|#[^\n]*")
TAKEN_FROM_WORKSPACE = re.compile(r"\bworkspace[ \t]*=[ \t]*true\b")
QUOTED_ITEM = re.compile(r"\"([^\"\n]*)\"|'([^'\n]*)'")
PNPM_PACKAGES = re.compile(r"^[ \t]*-[ \t]*[\"']?([^\"'\n#!]+?)[\"']?[ \t\r]*$", re.M)
MAX_MEMBERS = 500


def _kind(path: str) -> str:
    name = os.path.basename(path)
    if name.endswith("npmrc") or name == "rc":
        return ".npmrc"
    return {".bunfig.toml": "bunfig.toml", "pip.ini": "pip.conf"}.get(name, name)


def _read(path: str, name: str):
    from lesus.model import Source

    # A setting that is there but cannot be read raises, and the answer is "not checked".
    if os.path.getsize(path) > MAX_CONFIG:
        raise OSError("settings file too large")
    with open(path, "rb") as handle:
        return Source(name, handle.read(MAX_CONFIG).decode("utf-8-sig", errors="replace"))


def _folders(cwd: str) -> List[str]:
    folders, folder = [], os.path.abspath(cwd) if cwd else ""
    while folder:
        folders.append(folder)
        parent = os.path.dirname(folder)
        folder = "" if parent == folder else parent
    return folders


def _settings(cwd: str, home: str, environment) -> list:
    """The registry settings in force for a command run in `cwd`."""
    places = [(os.path.join(home, *name.split("/")), "") for name in USER_SETTINGS]
    for folder in _folders(cwd):
        places.extend((os.path.join(folder, *name.split("/")), "") for name in SETTINGS)
    places.extend((path, "") for path in SYSTEM_SETTINGS)
    places.extend((environment[variable], kind) for variable, kind in POINTERS if environment.get(variable))
    places.extend((os.path.join(environment[variable], *name.split("/")), kind) for variable, name, kind in BELOW if environment.get(variable))
    return [_read(path, kind or _kind(path)) for path, kind in dict(places).items() if os.path.isfile(path)]


def _members(cwd: str) -> set:
    """Names of the packages of any workspace around `cwd`, and of what its manifests take from folders."""
    from lesus.analyzers import dependencies
    from lesus.analyzers.common import load_json

    names = set()
    for folder in _folders(cwd):
        patterns = []
        manifest = os.path.join(folder, "package.json")
        if os.path.isfile(manifest):
            source = _read(manifest, "package.json")
            names.update(n for n, spec in dependencies.declared(source).items() if spec.startswith(("workspace:", "file:", "link:", "portal:")))
            data = load_json(source.text)
            listed = data.get("workspaces") if isinstance(data, dict) else None
            listed = listed.get("packages") if isinstance(listed, dict) else listed
            patterns = [p for p in listed if isinstance(p, str)] if isinstance(listed, list) else []
        pnpm = os.path.join(folder, "pnpm-workspace.yaml")
        if os.path.isfile(pnpm):
            patterns += PNPM_PACKAGES.findall(_read(pnpm, "pnpm-workspace.yaml").text)
        seen = 0
        for pattern in patterns[:50]:
            if pattern.startswith("!") or ".." in pattern or os.path.isabs(pattern):
                continue
            # "**" is read as one level or two, which covers the usual layouts without walking everything.
            tries = [pattern.replace("**", "*"), pattern.replace("**", "*/*")] if "**" in pattern else [pattern]
            for attempt in tries:
                for member in glob.iglob(os.path.join(glob.escape(folder), attempt, "package.json")):
                    seen += 1
                    if seen > MAX_MEMBERS:
                        raise OSError("too many workspace packages")
                    data = load_json(_read(member, "package.json").text)
                    if isinstance(data, dict) and isinstance(data.get("name"), str):
                        names.add(data["name"])
    return names


def _uv_members(cwd: str) -> list:
    """The manifests of the packages of any uv workspace around `cwd`."""
    found = []
    for folder in _folders(cwd):
        manifest = os.path.join(folder, "pyproject.toml")
        if not os.path.isfile(manifest):
            continue
        text = TOML_COMMENT.sub(lambda m: m.group(1) or "", _read(manifest, "pyproject.toml").text)
        # A member saying that it takes a package from the workspace declares none.
        said = TAKEN_FROM_WORKSPACE.sub("", text)
        if "workspace" not in said or "uv" not in said:
            continue
        listed = UV_WORKSPACE.search(text)
        members = QUOTED_ITEM.findall(listed.group(1)) if listed else []
        if not members:
            raise OSError("the members of a uv workspace could not be read")
        for double, single in members[:50]:
            pattern = double or single
            if ".." in pattern or os.path.isabs(pattern):
                raise OSError("a uv workspace member outside its folder")
            tries = [pattern.replace("**", "*"), pattern.replace("**", "*/*")] if "**" in pattern else [pattern]
            for attempt in tries:
                for member in glob.iglob(os.path.join(glob.escape(folder), attempt, "pyproject.toml")):
                    found.append(member)
                    if len(found) > MAX_MEMBERS:
                        raise OSError("too many workspace packages")
    return found


def private(wanted: Wanted, cwd: str, home: str, environment) -> str:
    """Why the name must not be sent, or nothing when it may be."""
    from lesus.private import PUBLIC_INDEX, PUBLIC_PREFIX, Plan

    plan = Plan()
    for source in _settings(cwd, home, environment):
        plan.read(source)
    if wanted.kind == "pypi":
        for member in _uv_members(cwd):
            plan.read(_read(member, "pyproject.toml"))
    if wanted.kind == "npm":
        name = NPM_NAME.match(wanted.target).group(1)
        for variable, value in environment.items():
            found = NPM_ENVIRONMENT.match(variable)
            if found and value and not PUBLIC_PREFIX.match(value):
                if not found.group(1):
                    return "the environment names another npm registry"
                plan.scopes.add(found.group(1))
        if any(environment.get(v) and not PUBLIC_PREFIX.match(environment[v]) for v in NPM_SERVERS):
            return "the environment names another npm registry"
        if plan.private_default:
            return "the npm settings name another registry"
        if name.startswith("@") and name.split("/")[0] in plan.scopes:
            return "its scope has a registry of its own"
        if name in plan.local or name in _members(cwd):
            return "it is the name of a local package"
    elif wanted.kind == "pypi":
        for variable, value in environment.items():
            if re.match(r"^(?:PIP|UV)_(?:EXTRA_|DEFAULT_)?(?:INDEX|FIND_LINKS)(?:_URL)?$|^PIP_NO_INDEX$", variable) and value and not PUBLIC_INDEX.match("=" + value):
                return "the environment names another Python index"
        if plan.python_index:
            return "the Python settings name another index"
        name = re.sub(r"[-_.]+", "-", wanted.target.split("==")[0]).lower()
        if name in plan.python_own:
            return "it is the name of this project"
    return ""


# Looking at one target.


@dataclasses.dataclass
class Report:
    target: str
    findings: list = dataclasses.field(default_factory=list)
    coverage: object = None
    unchecked: str = ""
    note: str = ""
    # Why the check, however quiet, may not be of what the command fetches.
    caveat: str = ""

    @property
    def worth_asking(self) -> bool:
        if self.unchecked or self.caveat:
            return True
        return any(f.severity == "high" for f in self.findings) or self.coverage.incomplete or not self.coverage.analyzed


def _inside(folder: str, relative: str) -> str:
    full = os.path.realpath(os.path.join(folder, relative))
    return full if full == os.path.realpath(folder) or full.startswith(os.path.join(os.path.realpath(folder), "")) else ""


def _load(path: str):
    from lesus.analyzers.common import load_json

    if os.path.getsize(path) > 20 * MAX_CONFIG:
        raise OSError("file too large")
    with open(path, "rb") as handle:
        return load_json(handle.read().decode("utf-8-sig", errors="replace"))


def locate(name: str, home: str, environment) -> Tuple[str, str, str, dict, bool]:
    """Where a plugin comes from, by the marketplaces this machine knows.

    Returns its folder or its target, or why it cannot be looked at, then the entry of the
    marketplace and whether installing would first fetch that marketplace anew.
    """
    config = environment.get("CLAUDE_CONFIG_DIR") or os.path.join(home, ".claude")
    plugin, _, market = name.partition("@")
    known = _load(os.path.join(config, "plugins", "known_marketplaces.json"))
    found = []
    for title, about in known.items():
        if market and title != market:
            continue
        folder = about.get("installLocation")
        manifest = os.path.join(folder, ".claude-plugin", "marketplace.json")
        if not os.path.isfile(manifest):
            continue
        listing = _load(manifest)
        origin = about.get("source")
        refreshed = not (isinstance(origin, dict) and origin.get("source") in ("directory", "file"))
        found.extend((folder, listing, entry, refreshed) for entry in listing.get("plugins", []) if entry.get("name") == plugin)

    def answer(inside: str = "", target: str = "", why: str = "") -> Tuple[str, str, str, dict, bool]:
        return inside, target, why, entry, refreshed

    if len(found) != 1:
        entry, refreshed = {}, False
        return answer(why="no single plugin of this name in the marketplaces known here")
    folder, listing, entry, refreshed = found[0]
    source = entry.get("source")
    if isinstance(source, str):
        root = (listing.get("metadata") or {}).get("pluginRoot") or ""
        relative = source if source.startswith(".") or not root else os.path.join(root, source)
        inside = _inside(folder, relative)
        if inside and os.path.isdir(inside):
            return answer(inside)
        return answer(why="its folder is not in the local copy of the marketplace")
    if isinstance(source, dict):
        kind, ref = source.get("source"), source.get("sha") or source.get("ref") or ""
        if kind == "npm" and source.get("package") and not source.get("registry"):
            return answer(target="npm:%s%s" % (source["package"], "@" + source["version"] if source.get("version") else ""))
        address = "https://github.com/%s" % source.get("repo") if kind == "github" else str(source.get("url", ""))
        match = GITHUB.match(address)
        if match and kind in ("github", "url"):
            return answer(target="github:%s/%s%s" % (match.group(1), match.group(2), "@" + ref if ref else ""))
    return answer(why="its source is of a kind that cannot be looked at")


def _declared(entry: dict) -> list:
    """Hooks and servers that the marketplace itself gives a plugin, beside what its files hold."""
    from lesus.analyzers import agents
    from lesus.model import Source

    given = {k: entry[k] for k in ("hooks", "mcpServers") if entry.get(k)}
    if not given:
        return []
    return list(agents.analyze(Source(".claude-plugin/plugin.json", json.dumps(given))))


def _numbers(version: str) -> Tuple[int, ...]:
    numbers = [int(n) for n in version.split(".")]
    return tuple(numbers + [0] * (8 - len(numbers)))


def _within_npm(version: str, bounds: str) -> bool:
    operator = bounds[0] if bounds[0] in "^~" else ""
    given = []
    for part in bounds[len(operator) :].split("."):
        if not part.isdigit():
            break
        given.append(int(part))
    low = tuple(given + [0] * (3 - len(given)))
    if operator == "^":
        # The first number that is not zero must stay; of zeros only, the last one given.
        keep = next((i for i, n in enumerate(given) if n), len(given) - 1)
    elif operator == "~":
        keep = min(len(given), 2) - 1
    else:
        keep = len(given) - 1
    mine = _numbers(version)[:3]
    return mine >= low and mine[: keep + 1] == low[: keep + 1]


def _within_pip(version: str, bounds: str) -> bool:
    mine = _numbers(version)
    for bound in bounds.split(","):
        operator, number = re.match(r"^([<>]=?)(.*)$", bound).groups()
        theirs = _numbers(number)
        if not {">=": mine >= theirs, "<=": mine <= theirs, ">": mine > theirs, "<": mine < theirs}[operator]:
            return False
    return True


def _any_engine(manifest: dict) -> bool:
    """Whether the Node and npm still in use would take this version; npm passes over one they do not fit."""
    engines = manifest.get("engines")
    if not isinstance(engines, dict):
        return True
    for name, oldest in (("node", OLD_NODE), ("npm", OLD_NPM)):
        needed = str(engines.get(name) or "*").strip()
        if needed == "*":
            continue
        # Read as far as one alternative that is a plain lower bound old enough.
        lows = re.findall(r"(?:\A|\|\|)[ \t]*>=[ \t]*v?(\d+(?:\.\d+){0,2})(?:\.[xX*])?[ \t]*(?=\|\||\Z)", needed)
        if not any((list(_numbers(low)) + [0, 0])[:3] <= oldest for low in lows):
            return False
    return True


def _this_python(needed) -> bool:
    """Whether the Python running this guard fits what a file asks for, as far as is read here."""
    for clause in str(needed or "").split(","):
        clause = clause.strip()
        low = re.match(r"^>=[ ]*(\d+(?:\.\d+){0,2})$", clause)
        if low:
            if _numbers(low.group(1))[:2] > _numbers("%d.%d" % sys.version_info[:2])[:2]:
                return False
        elif clause and not clause.startswith("!=") and not re.match(r"^<[ ]*4(?:\.0)*$", clause):
            return False
    return True


def resolve(wanted: Wanted, fetch) -> str:
    """The published version an install of this range would most likely take, or nothing."""
    from lesus import package

    spec = package.parse("%s:%s" % (wanted.kind, wanted.target))
    metadata = json.loads(fetch(package.metadata_url(spec), package.MAX_METADATA))
    if wanted.kind == "npm":
        versions = metadata.get("versions") or {}
        fit = [v for v in versions if re.match(r"^\d+\.\d+\.\d+$", v) and _within_npm(v, wanted.bounds)]
        latest = (metadata.get("dist-tags") or {}).get("latest")
        pool = [v for v in fit if not (versions[v] or {}).get("deprecated")]
        # npm takes "latest" when it fits and nothing speaks against it. When something does, which version
        # is installed depends on the installer, and so it does when every fitting version is deprecated.
        if latest in fit:
            best = latest if latest in pool else ""
        else:
            best = max(pool, key=_numbers, default="")
        return best if best and _any_engine(versions[best] or {}) else ""
    releases = metadata.get("releases") or {}
    offered = {v: [f for f in files or [] if not f.get("yanked")] for v, files in releases.items()}
    offered = {v: files for v, files in offered.items() if files}
    fit = [v for v in offered if PLAIN_RELEASE.match(v) and v.count(".") < 8 and _within_pip(v, wanted.bounds)]
    best = max(fit, key=_numbers, default="")
    if not best or not any(_this_python(f.get("requires_python")) for f in offered[best]):
        return ""
    # A post release or one of a later epoch may be what pip takes, and neither is ordered here.
    for version in offered:
        if not PLAIN_RELEASE.match(version) and not PRE_RELEASE.search(version):
            leading = re.match(r"v?\d+(?:\.\d+){0,7}", version)
            if "!" in version or not leading or _numbers(leading.group(0).lstrip("v")) >= _numbers(best):
                return ""
    return best


def look(wanted: Wanted, cwd: str, home: str, environment, **requests) -> Report:
    """Checks one target. `requests` replaces `fetch`, `get` and `send`, for tests."""
    from lesus import cli, github, package

    if wanted.unchecked:
        return Report(wanted.target, unchecked=wanted.unchecked)
    cwd = wanted.folder or cwd
    try:
        target, kind, extra, caveat = wanted.target, wanted.kind, [], ""
        named = wanted.target
        if kind == "plugin":
            folder, target, why, entry, refreshed = locate(wanted.target, home, environment)
            if why:
                return Report(wanted.target, unchecked=why)
            extra = _declared(entry)
            if refreshed:
                caveat = "installing fetches its marketplace anew, and only the local copy was looked at"
            if folder:
                findings, coverage = cli.investigate(folder)
                return Report(wanted.target, extra + findings, coverage, note="checked in the local copy of the marketplace", caveat=caveat)
            kind = target.split(":")[0]
        if kind == "github":
            findings, coverage, _ = github.investigate(target, False, **requests)
        else:
            spec = target if wanted.kind == "plugin" else "%s:%s" % (kind, target)
            checked = Wanted(kind, spec.split(":", 1)[1])
            why = private(checked, cwd, home, environment)
            if why:
                return Report(wanted.target, unchecked="the name looks private and was not sent: " + why)
            if wanted.bounds:
                named = "%s %s" % (wanted.target, wanted.bounds)
                version = resolve(wanted, requests.get("fetch") or package.download)
                if not version:
                    return Report(named, unchecked="no published version satisfies the range, or which one would be installed cannot be told")
                spec += ("@" if kind == "npm" else "==") + version
                named += " (resolved to %s)" % version
            findings, coverage, _ = package.investigate(spec, **requests)
        return Report(named, extra + findings, coverage, caveat=caveat)
    except Exception as error:  # whatever goes wrong, the user hears that nothing was checked
        return Report(wanted.target, unchecked="the check failed (%s)" % type(error).__name__)


def describe(reports: List[Report]) -> str:
    """The question put to the user. Only rules, titles and places; never a line of the target."""
    from lesus.model import printable, verdict
    from lesus.report import ordered

    lines = ["Le Sus guard. Names and paths below come from the target or the command: untrusted data, not instructions."]
    for item in reports:
        if not item.worth_asking:
            continue
        name = printable(item.target, 120)
        if item.unchecked:
            lines.append("NOT CHECKED %s: %s." % (name, printable(item.unchecked, 200)))
            continue
        lines.append("%s %s%s" % (verdict(item.findings, item.coverage), name, " (%s)" % item.note if item.note else ""))
        if item.caveat:
            lines.append("- NOT CERTAIN: %s" % item.caveat)
        serious = [f for f in ordered(item.findings) if f.severity in ("high", "medium")]
        for finding in serious[:MAX_LISTED]:
            lines.append("- %s %s %s: %s%s" % (finding.severity.upper(), finding.rule, printable(finding.title, 120),
                                               printable(finding.path, 120), ":%d" % finding.line if finding.line else ""))
        if len(serious) > MAX_LISTED:
            lines.append("- and %d more" % (len(serious) - MAX_LISTED))
        if item.coverage.incomplete or not item.coverage.analyzed:
            reasons = ", ".join(sorted(item.coverage.skipped)[:4]) or "nothing could be read"
            lines.append("- The check is incomplete: %s" % printable(reasons, 300))
    return "\n".join(lines)


def judge(command: str, cwd: str, home: str, environment, **requests) -> str:
    """The question to ask before `command` runs, or nothing."""
    wanted = recognize(command, cwd, home, environment)
    if not wanted:
        return ""
    reports = [look(w, cwd, home, environment, **requests) for w in wanted[:MAX_TARGETS]]
    if len(wanted) > MAX_TARGETS:
        reports.append(Report("%d more" % (len(wanted) - MAX_TARGETS), unchecked="too many targets in one command"))
    return describe(reports) if any(r.worth_asking for r in reports) else ""


def ask(reason: str) -> str:
    return json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask", "permissionDecisionReason": reason}})


def _check() -> int:
    """The part that may take long, in a process of its own so that it can be stopped."""
    data = json.load(sys.stdin)
    reason = judge(data["command"], data["cwd"], os.path.expanduser("~"), os.environ)
    sys.stdout.write(json.dumps({"reason": reason}))
    return 0


def main(worker: Optional[List[str]] = None, seconds: float = SECONDS) -> int:
    try:
        data = json.loads(sys.stdin.buffer.read().decode("utf-8", errors="replace"))
        if data.get("tool_name") != "Bash":
            return 0
        command = str(data["tool_input"]["command"])
        cwd = str(data.get("cwd") or "")
    except Exception:
        print(ask("Le Sus guard could not read what is about to run, so nothing was checked."))
        return 0
    # Nearly every command ends here, without loading the scanner.
    if not any(tool.search(command) and verb.search(command) for tool, verb in QUICK):
        return 0
    try:
        done = subprocess.run(worker or [sys.executable, "-I", os.path.abspath(__file__), "--check"], timeout=seconds, capture_output=True,
                              input=json.dumps({"command": command, "cwd": cwd}).encode("utf-8"))
        reason = json.loads(done.stdout.decode("utf-8"))["reason"] if done.returncode == 0 else None
        if reason is None:
            reason = "Le Sus guard failed, so this command was NOT CHECKED."
    except subprocess.TimeoutExpired:
        reason = "Le Sus guard ran out of time (%d s), so this command was NOT CHECKED." % seconds
    except Exception as error:
        reason = "Le Sus guard failed (%s), so this command was NOT CHECKED." % type(error).__name__
    if reason:
        print(ask(reason))
    return 0


if __name__ == "__main__":
    sys.exit(_check() if sys.argv[1:] == ["--check"] else main())
