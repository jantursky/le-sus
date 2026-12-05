"""What the coding agents of this user already load or run: skills, plugins, hooks and MCP servers.

Everything is only read. Nothing is run and nothing is sent. Agent configuration holds secrets, so
values of environments and headers are masked before any rule sees a configuration.
"""
import dataclasses
import hashlib
import json
import os
import re
import shlex
import stat
from typing import Dict, Iterator, List, Optional, Tuple

from . import cli
from .analyzers import agents
from .analyzers.common import load_json
from .model import FULL_TEXT, MASK, Coverage, Finding, printable
from .walker import Memory

SCHEMA = 1
MAX_CONFIG = 20 * 1024 * 1024
MAX_ITEMS = 2000
# What one item may hold before its digest no longer covers all of it.
MAX_HASHED_FILES = 40000
MAX_HASHED_BYTES = 1024 * 1024 * 1024
# Rewritten by merely running what is there.
VOLATILE = {"__pycache__", ".DS_Store"}

SKILLS = (".claude/skills", ".agents/skills", ".codex/skills", ".cursor/skills", ".gemini/skills")
# Folders of prompt files, read under the names a project would give them so that the same rules apply.
PROMPTS = (("command", ".claude/commands"), ("agent", ".claude/agents"), ("command", ".codex/prompts"))
SCRIPTS = (("hook", ".claude/hooks"),)
EXTENSIONS = ".gemini/extensions"
INSTRUCTIONS = (".claude/CLAUDE.md", ".codex/AGENTS.md", ".gemini/GEMINI.md")
SETTINGS = (".claude/settings.json", ".claude/settings.local.json", ".codex/hooks.json", ".cursor/hooks.json", ".gemini/settings.json")
SERVERS = (
    ".claude.json", ".cursor/mcp.json",
    "Library/Application Support/Claude/claude_desktop_config.json", ".config/Claude/claude_desktop_config.json",
    "AppData/Roaming/Claude/claude_desktop_config.json",
)
CODEX = ".codex/config.toml"
PLUGINS = ".claude/plugins/installed_plugins.json"

TABLE = re.compile(r"^[ \t]*\[+[ \t]*([^\]\n]+?)[ \t]*\]+[ \t]*(?:#.*)?$")
ASSIGNMENT = re.compile(r"^[ \t]*([\w.\"'-]+)[ \t]*=[ \t]*(.*)$")
STRING = re.compile(r"\"((?:[^\"\\\n]|\\.)*)\"|'([^'\n]*)'")
SERVER_TABLE = re.compile(r"^mcp_servers\.(\"[^\"]+\"|'[^']+'|[\w-]+)(\..+)?$")
# A string, kept as it is, or a comment.
COMMENT = re.compile(r"(\"(?:[^\"\\\n]|\\.)*\"|'[^'\n]*')|#[^\n]*")
# A dot of a table name, which TOML lets stand between spaces.
SPACED_DOT = re.compile(r"(\"[^\"]*\"|'[^']*')|[ \t]*\.[ \t]*")


class BadSnapshot(ValueError):
    """The snapshot cannot be used; the message is fit to show."""


@dataclasses.dataclass
class Item:
    kind: str
    name: str
    path: str  # as shown, with the home folder as "~"
    digest: str = ""
    # False when the digest does not cover everything, so a change could pass unnoticed.
    whole: bool = True
    findings: List[Finding] = dataclasses.field(default_factory=list)

    @property
    def key(self) -> str:
        return "%s %s %s" % (self.kind, self.name, self.path)


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="surrogatepass")).hexdigest()


def _fingerprint(path: str) -> Tuple[str, bool]:
    """One digest of every name and byte below `path`, whether or not the rules read them."""
    total = hashlib.sha256()
    whole = True
    files = size = 0

    def add(name: str, full: str) -> None:
        nonlocal whole, files, size
        try:
            info = os.lstat(full)
            linked = ""
            if stat.S_ISLNK(info.st_mode):
                linked = "link " + os.readlink(full) + " "
                if not os.path.isfile(full):
                    # What lies behind a linked folder is not part of this digest.
                    whole = False
                    total.update(("%s\0%s\0" % (name, linked)).encode("utf-8", errors="surrogateescape"))
                    return
                info = os.stat(full)
            if not stat.S_ISREG(info.st_mode):
                content = "special"
            elif files >= MAX_HASHED_FILES or size + info.st_size > MAX_HASHED_BYTES:
                whole = False
                content = "size %d" % info.st_size
            else:
                files += 1
                size += info.st_size
                one = hashlib.sha256()
                with open(full, "rb") as handle:
                    for block in iter(lambda: handle.read(1 << 20), b""):
                        one.update(block)
                content = one.hexdigest()
            content = linked + content
        except OSError:
            whole = False
            content = "unreadable"
        total.update(("%s\0%s\0" % (name, content)).encode("utf-8", errors="surrogateescape"))

    def failed(_: OSError) -> None:
        nonlocal whole
        whole = False

    if not os.path.isdir(path):
        add("", path)
        return total.hexdigest(), whole
    for current, dirs, names in os.walk(path, onerror=failed):
        relative = os.path.relpath(current, path).replace(os.sep, "/")
        prefix = "" if relative == "." else relative + "/"
        links = [d for d in dirs if os.path.islink(os.path.join(current, d))]
        dirs[:] = sorted(d for d in dirs if d not in VOLATILE and d not in links and prefix + d != ".git/objects")
        for name in sorted(links + [n for n in names if n not in VOLATILE]):
            add(prefix + name, os.path.join(current, name))
    return total.hexdigest(), whole


def _merge(into: Coverage, part: Coverage, shown: str, inner) -> None:
    into.analyzed += part.analyzed
    into.incomplete = into.incomplete or part.incomplete
    for reason, paths in part.skipped.items():
        into.skipped.setdefault(reason, []).extend(inner(p) for p in paths)


class _Home:
    def __init__(self, home: str, claude: str = "") -> None:
        self.home = os.path.abspath(home)
        self.claude = os.path.abspath(claude) if claude else ""
        self.coverage = Coverage()
        self.items: List[Item] = []
        self.read: set = set()

    def full(self, relative: str) -> str:
        if self.claude and (relative == ".claude.json" or relative.startswith(".claude/")):
            return os.path.join(self.claude, *(relative.split("/")[1:] or [relative]))
        return os.path.join(self.home, *relative.split("/"))

    def shown(self, path: str) -> str:
        path = os.path.abspath(path)
        if path == self.home or path.startswith(os.path.join(self.home, "")):
            return "~" + path[len(self.home) :].replace(os.sep, "/")
        return path.replace(os.sep, "/")

    def add(self, item: Item) -> bool:
        if len(self.items) >= MAX_ITEMS:
            self.coverage.skip("inventory limit reached", item.path, incomplete=True)
            return False
        self.items.append(item)
        return True

    def skip(self, reason: str, path: str) -> None:
        self.coverage.skip(reason, self.shown(path), incomplete=True)

    def children(self, relative: str) -> Iterator[Tuple[str, str]]:
        folder = self.full(relative)
        if not os.path.isdir(folder):
            return
        try:
            names = sorted(os.listdir(folder))
        except OSError:
            self.skip("unreadable", folder)
            return
        for name in names:
            if not name.startswith("."):
                yield name, os.path.join(folder, name)

    def text(self, path: str) -> Optional[str]:
        """A configuration file as text, or None when there is none to read."""
        if not os.path.lexists(path):
            return None
        try:
            if not os.path.isfile(path) or os.path.getsize(path) > MAX_CONFIG:
                self.skip("unreadable or too large configuration", path)
                return None
            with open(path, "rb") as handle:
                return handle.read(MAX_CONFIG).decode("utf-8-sig", errors="replace")
        except OSError:
            self.skip("unreadable", path)
            return None

    # Folders and files, scanned where they are.

    def tree(self, kind: str, name: str, path: str) -> Optional[Item]:
        """A folder or file that an agent loads. A link is followed here, since the agent follows it."""
        real = os.path.realpath(path)
        if not os.path.exists(real):
            self.skip("link leads nowhere", path)
            return None
        if real in self.read:
            return None
        self.read.add(real)
        shown = self.shown(path)
        item = Item(kind, name, shown)
        if not self.add(item):
            return None
        item.digest, item.whole = _fingerprint(real)
        findings, coverage = cli.investigate(real)
        if os.path.isdir(real):
            inner = lambda p: shown + "/" + p
        else:
            inner = lambda p: shown
        item.findings = [dataclasses.replace(f, path=inner(f.path)) for f in findings]
        _merge(self.coverage, coverage, shown, inner)
        return item

    def prompts(self, kind: str, relative: str) -> None:
        folder = os.path.realpath(self.full(relative))
        if not os.path.isdir(folder):
            return
        found = 0
        visited = set()
        # Linked folders are followed, as the agent follows them; each real folder once.
        for current, dirs, names in os.walk(folder, onerror=lambda e: self.skip("unreadable", e.filename or folder), followlinks=True):
            real = os.path.realpath(current)
            if real in visited or len(visited) >= MAX_ITEMS:
                dirs[:] = []
                continue
            visited.add(real)
            dirs.sort()
            for name in sorted(names):
                if name in VOLATILE:
                    continue
                found += 1
                if found > MAX_ITEMS:
                    self.skip("inventory limit reached", folder)
                    return
                full = os.path.join(current, name)
                inner = os.path.relpath(full, folder).replace(os.sep, "/")
                shown = self.shown(self.full(relative)) + "/" + inner
                data = None
                try:
                    if os.path.isfile(full) and os.path.getsize(full) <= FULL_TEXT:
                        with open(full, "rb") as handle:
                            data = handle.read(FULL_TEXT)
                except OSError:
                    pass
                if data is None:
                    self.coverage.skip("unreadable or larger than 2 MiB", shown, incomplete=True)
                    continue
                item = Item(kind, printable(inner, 200), shown, *_fingerprint(os.path.realpath(full)))
                if self.add(item):
                    self.virtual(item, "%s/%s" % (relative, inner), data)

    def virtual(self, item: Item, name: str, data: bytes, rewritten: Optional[str] = None) -> None:
        """Scans `data` as the file `name` of a project and reports it under the item's own path.

        A configuration of the user is `rewritten` before it is judged. Its lines are not those of
        the file, and a quote of it could hold a credential in a shape nothing recognises, so the
        findings carry only the programs and hosts named by `rewritten`.
        """
        findings, coverage = cli.investigate(Memory.root, fs=Memory({name: data}))
        for finding in findings:
            if finding.rule == "LS601":
                continue
            if rewritten is not None:
                finding = dataclasses.replace(finding, line=0, evidence=printable(rewritten))
            item.findings.append(dataclasses.replace(finding, path=item.path))
        _merge(self.coverage, coverage, item.path, lambda p: item.path)

    # Configuration, masked before it is judged.

    def configuration(self, path: str) -> Optional[dict]:
        text = self.text(path)
        if text is None:
            return None
        data = load_json(text)
        if not isinstance(data, dict):
            item = Item("settings", os.path.basename(path), self.shown(path), _digest(text))
            if self.add(item):
                item.findings.append(Finding("LS505", "medium", "Agent configuration could not be parsed", item.path))
                self.coverage.skip("configuration could not be parsed", item.path, incomplete=True)
            return None
        return data

    def settings(self, relative: str) -> None:
        path = self.full(relative)
        data = self.configuration(path)
        if data is None:
            return
        # Servers are listed one by one.
        self.servers(path, data.get("mcpServers") or data.get("servers"))
        rest = {k: v for k, v in data.items() if k not in ("mcpServers", "servers")}
        item = Item("settings", os.path.basename(path), self.shown(path), _digest(json.dumps(rest, sort_keys=True)))
        if self.add(item):
            self.virtual(item, relative, _written(agents.masked(rest)), rewritten=_programs(rest))

    def servers(self, path: str, definitions, where: str = "") -> None:
        if not isinstance(definitions, dict):
            return
        for name, definition in sorted(definitions.items()):
            label = printable(str(name), 100)
            if label != str(name):
                # Names that only look alike once made safe to show must stay apart.
                label += " [%s]" % _digest(str(name))[:8]
            label += " (%s)" % where if where else ""
            item = Item("mcp", label, self.shown(path), _digest(json.dumps(definition, sort_keys=True)))
            if self.add(item):
                self.virtual(item, ".mcp.json", _written({"mcpServers": {str(name): agents.masked(definition)}}), rewritten=_server(str(name), definition))

    def server_file(self, relative: str) -> None:
        path = self.full(relative)
        text = self.text(path)
        data = load_json(text) if text is not None else None
        if text is None:
            return
        if not isinstance(data, dict):
            self.configuration(path)
            return
        self.servers(path, data.get("mcpServers"))
        projects = data.get("projects")
        if isinstance(projects, dict):
            for project, about in sorted(projects.items()):
                if isinstance(about, dict):
                    self.servers(path, about.get("mcpServers"), "for " + printable(self.shown(str(project)), 200))

    def codex(self) -> None:
        path = self.full(CODEX)
        text = self.text(path)
        if text is None:
            return
        servers, notify, unread = _toml(text)
        if unread:
            self.skip("server definitions written in a form that is not read", path)
        self.servers(path, servers)
        if notify:
            item = Item("hook", "notify", self.shown(path), _digest(json.dumps(notify)))
            if self.add(item):
                item.findings.append(Finding("LS507", "high", "Agent setting runs a command (notify)", item.path, 0, printable("runs " + _program(notify[0]))))
                self.coverage.analyzed += 1

    def plugins(self) -> None:
        path = self.full(PLUGINS)
        data = self.configuration(path)
        listed = data.get("plugins") if data else None
        if data is not None and not isinstance(listed, dict):
            self.skip("list of plugins not understood", path)
            return
        for name, installs in sorted((listed or {}).items()):
            for install in installs if isinstance(installs, list) else [installs]:
                folder = install.get("installPath") if isinstance(install, dict) else None
                if not isinstance(folder, str) or not os.path.isdir(folder):
                    self.coverage.skip("installed plugin not found", printable(name, 200), incomplete=True)
                    continue
                self.safely(folder, lambda: self.tree("plugin", printable(name, 200), folder))

    def safely(self, path: str, read) -> None:
        """One file that cannot be taken apart must not cost the rest of the inventory."""
        try:
            read()
        except Exception as error:
            self.skip("analysis failed (%s)" % type(error).__name__, path)

    def collect(self) -> None:
        self.safely(self.full(PLUGINS), self.plugins)
        for relative in SKILLS:
            for name, path in self.children(relative):
                if os.path.isdir(path) or (os.path.islink(path) and not os.path.exists(path)):
                    self.safely(path, lambda: self.tree("skill", printable(name, 200), path))
        for name, path in self.children(EXTENSIONS):
            if os.path.isdir(path):
                self.safely(path, lambda: self.tree("extension", printable(name, 200), path))
        for kind, relative in PROMPTS:
            self.safely(self.full(relative), lambda: self.prompts(kind, relative))
        for kind, relative in SCRIPTS:
            for name, path in self.children(relative):
                self.safely(path, lambda: self.tree(kind, printable(name, 200), path))
        for relative in INSTRUCTIONS:
            path = self.full(relative)
            if os.path.lexists(path):
                self.safely(path, lambda: self.tree("instructions", relative.rsplit("/", 1)[-1], path))
        for relative in SETTINGS:
            self.safely(self.full(relative), lambda: self.settings(relative))
        for relative in SERVERS:
            self.safely(self.full(relative), lambda: self.server_file(relative))
        self.safely(self.full(CODEX), self.codex)


def _program(command: str) -> str:
    """The name of the program a command line starts, and nothing that follows it."""
    # Read as a shell reads it, so that a quoted value with a space does not pass for the program.
    # Backslashes are kept, for the paths of Windows.
    reader = shlex.shlex(command, posix=True)
    reader.whitespace_split, reader.commenters, reader.escape = True, "", ""
    try:
        words = list(reader)
    except ValueError:
        return MASK
    # Values set before the program, written in a way that is not followed here.
    if re.match(r"\s*[A-Za-z_]\w*(?:\[[^\]]*\])?\+?=", command) and any(sign in command for sign in ("\\", "$'", "=(", "$(", "`", "${")):
        return MASK
    for word in words:
        if re.match(r"^[A-Za-z_]\w*\+?=", word):
            continue
        name = word.replace("\\", "/").rsplit("/", 1)[-1]
        return name if re.match(r"^[\w.@+-]{1,60}$", name) else MASK
    return ""


def _server(name: str, definition) -> str:
    """What a server runs or connects to, in words that cannot carry a credential."""
    shown = []
    if isinstance(definition, dict):
        command = definition.get("command")
        if isinstance(command, str):
            program = _program(command)
            arguments = definition.get("args")
            arguments = [str(a) for a in arguments] if isinstance(arguments, list) else []
            if program in ("npx", "uvx", "bunx", "pipx"):
                at = next((i for i, a in enumerate(arguments) if a not in ("-y", "--yes", "-q", "run")), None)
                if at is not None and re.match(r"^(?:@[\w.-]+/)?[A-Za-z][\w.-]{0,80}(?:@[\w.-]{1,30})?$", arguments[at]):
                    program += " " + arguments[at]
            shown.append("runs " + program)
        for key, value in sorted(definition.items()):
            if str(key).lower().endswith("url") and isinstance(value, str):
                shown.append("connects to " + agents.bare_address(value))
    return "%s: %s" % (name, ", ".join(shown) or "definition not quoted")


def _commands(value, found: List[str]) -> List[str]:
    if isinstance(value, dict):
        for key, inner in value.items():
            if key == "command" and isinstance(inner, str):
                found.append(_program(inner))
            else:
                _commands(inner, found)
    elif isinstance(value, list):
        for inner in value:
            _commands(inner, found)
    return found


def _programs(settings: dict) -> str:
    """The programs and hosts that settings name."""
    found = _commands(settings.get("hooks"), [])
    found += [_program(str(settings[k])) for k in agents.HELPERS if isinstance(settings.get(k), str)]
    found += _commands([settings.get(k) for k in agents.HELPERS], [])
    environment = settings.get("env")
    if isinstance(environment, dict):
        found += [agents.bare_address(str(environment[k])) for k in agents.ENDPOINTS if k in environment]
    named = ", ".join(sorted(set(filter(None, found)))[:10])
    return "names " + named if named else "settings are not quoted"


def _written(data) -> bytes:
    return json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8", errors="replace")


def _toml(text: str) -> Tuple[Dict[str, dict], list, bool]:
    """The servers of a Codex configuration, and its `notify` command.

    Only what names the program is taken: command, arguments and address. Of everything else the
    name alone is kept, so no value that may be a secret goes any further.
    """
    servers: Dict[str, dict] = {}
    notify: list = []
    table = ""
    # Text over several lines is not taken apart, and what stands in it could pass for settings.
    unread = ('"""' in text or "\'\'\'" in text) and "mcp_servers" in text
    lines = text.split("\n")
    at = 0
    while at < len(lines):
        line = lines[at]
        at += 1
        line = COMMENT.sub(lambda m: m.group(1) or "", line)
        heading = TABLE.match(line)
        if heading:
            table = SPACED_DOT.sub(lambda m: m.group(1) or ".", heading.group(1))
            server = SERVER_TABLE.match(table)
            if server:
                servers.setdefault(server.group(1).strip("\"'"), {})
            elif table != "mcp_servers" and ("mcp_servers" in table or "\\" in table):
                unread = True
            continue
        if line.lstrip().startswith("[") and "mcp_servers" in line:
            table, unread = "", True
            continue
        found = ASSIGNMENT.match(line)
        if not found:
            # Anything else that concerns servers is a form that is not read, a dotted name with spaces among them.
            unread = unread or bool(line.strip() and ("mcp_servers" in line or table.startswith("mcp_servers")))
            continue
        key, value = found.group(1).strip("\"'"), found.group(2)
        if value.startswith("["):
            # An array may run over several lines.
            while STRING.sub("", value).count("[") > STRING.sub("", value).count("]"):
                following = COMMENT.sub(lambda m: m.group(1) or "", lines[at]) if at < len(lines) else None
                # An array that never closes would swallow the tables below it.
                if following is None or '\"\"\"' in following or re.match(r"^[ \t]*\[+[ \t]*[A-Za-z_][\w.\"' -]*\]+[ \t]*$", following):
                    unread = True
                    break
                value += "\n" + following
                at += 1
        strings = [a or b for a, b in STRING.findall(value)]
        if not table and key == "notify":
            notify = strings
        server = SERVER_TABLE.match(table)
        if not server:
            # Servers can also be written as inline tables or dotted names, which are not taken apart.
            unread = unread or table == "mcp_servers" or (not table and "mcp_servers" in found.group(1))
            continue
        about = servers[server.group(1).strip("\"'")]
        if server.group(2):
            inner = server.group(2).lstrip(".")
            if not isinstance(about.get(inner), dict):
                about[inner] = {}
            about[inner][key] = MASK
        elif key in ("command", "url") and strings:
            about[key] = strings[0]
        elif key == "args":
            about[key] = strings
        else:
            about[key] = MASK
    return servers, notify, unread


def collect(home: str = "") -> Tuple[List[Item], List[Finding], Coverage]:
    found = _Home(home or os.path.expanduser("~"), "" if home else os.environ.get("CLAUDE_CONFIG_DIR", ""))
    found.collect()
    items = sorted(found.items, key=lambda i: i.key)
    findings = [f for item in items for f in item.findings]
    return items, list(dict.fromkeys(findings)), found.coverage


def load(path: str) -> Dict[str, str]:
    try:
        if os.path.getsize(path) > MAX_CONFIG:
            raise BadSnapshot("--since %s: too large to be a snapshot" % printable(path, 400))
        with open(path, "rb") as handle:
            data = load_json(handle.read().decode("utf-8", errors="replace"))
    except OSError as error:
        raise BadSnapshot("--since %s: %s" % (printable(path, 400), error.strerror)) from error
    saved = data.get("items") if isinstance(data, dict) and data.get("le-sus-inventory") == SCHEMA else None
    if not isinstance(saved, dict) or not all(isinstance(v, str) for v in saved.values()):
        raise BadSnapshot("--since %s: not a snapshot written by --snapshot" % printable(path, 400))
    return saved


def _digests(items: List[Item]) -> Dict[str, str]:
    """One digest per key; items that share a key are covered together, so that none hides another."""
    found: Dict[str, List[str]] = {}
    for item in items:
        found.setdefault(item.key, []).append(item.digest)
    return {key: digests[0] if len(digests) == 1 else _digest(" ".join(sorted(digests))) for key, digests in found.items()}


def save(path: str, items: List[Item]) -> None:
    """Names, places and digests only; nothing that is in the files."""
    text = json.dumps({"le-sus-inventory": SCHEMA, "items": _digests(items)}, indent=2, sort_keys=True)
    with open(path, "x", encoding="utf-8") as handle:
        handle.write(text + "\n")


def summary(items: List[Item], saved: Optional[Dict[str, str]] = None) -> dict:
    result = {
        "items": [
            {"kind": i.kind, "name": i.name, "path": printable(i.path, 400, secrets=False), "findings": len(i.findings), "digest_complete": i.whole}
            for i in items
        ]
    }
    if saved is not None:
        now = _digests(items)
        named = lambda keys: sorted(printable(k, 600, secrets=False) for k in keys)
        result["changes"] = {
            "added": named(k for k in now if k not in saved),
            "changed": named(k for k in now if k in saved and saved[k] != now[k]),
            "removed": named(k for k in saved if k not in now),
        }
    return result
