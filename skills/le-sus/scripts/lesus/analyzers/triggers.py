"""Things that run without being asked: on install, on open, on build."""
import posixpath
import re
from typing import Iterator, List, Optional, Tuple

from ..model import FULL_TEXT, Finding, Source, printable
from .common import finding, load_json, matches, says

LIFECYCLE = ("preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare")
RISKY = re.compile(r"curl|wget|https?://|\bnode\s+-e\b|\bpython3?\s+-c\b|base64|powershell|\|\s*(?:ba)?sh\b", re.I)
ADDRESS = re.compile(r"https?://", re.I)
# An address is set aside only in a script made of nothing but plain commands. Anything that can carry
# text elsewhere or make a shell (sh or cmd.exe) read it differently rules that out for the whole script.
UNCLEAR = re.compile(r"[\\$`^<>(){}%!]|[^\S \t\n]|[\x00-\x08\x0e-\x1f]|\balias\b")
# Each alternative stops at the next quote or line end, so matching stays linear.
TOKEN = re.compile(r"""(?P<quoted>"[^"'&|;#\n]*"|'[^"'&|;#\n]*')|(?P<comment>(?:(?<=[ \t\n])|\A)#[^\n]*)|(?P<end>&&|\|\||;|\n)|(?P<odd>["'&|])""")
PRINTS = re.compile(r"[ \t]*(?:echo|printf(?![ \t]+-v))(?=[ \t]|\Z)")
# Makefile settings under which a line is not simply handed to a shell on its own.
REWRITES = re.compile(r"\bdefine\b|\.ONESHELL|\.RECIPEPREFIX|\bSHELL\b|\.SHELLFLAGS")
# YAML ends lines in more ways than one.
BREAK = re.compile("(\r\n|[\r\n\x85  ])")
YAML_TOKEN = re.compile(r"""(?P<quoted>"[^"\\]*"|'[^']*')|(?P<comment>(?:(?<=[ \t])|\A)#.*)|(?P<odd>["'])""", re.S)
FOLDER_OPEN = re.compile(r"[\"']runOn[\"'][ \t]*:[ \t]*[\"']folderOpen[\"']")
GIT_COMMANDS = re.compile(
    r"^[ \t]*(?:\[[^\]\n]*\][ \t]*)?(?:fsmonitor|hooksPath|sshCommand|pager|askpass|editor|clean|smudge|process)[ \t]*="
    r"(?![ \t]*(?:true|false|git-lfs)\b)[^\n]*"
    r"|^[ \t]*(?:\[alias\][ \t]*)?[\w-]+[ \t]*=[ \t]*\"?![^\n]*",
    re.M | re.I,
)
CONTAINER = re.compile(r"\"(?:initialize|onCreate|updateContent|postCreate|postStart|postAttach)Command\"[ \t]*:[^\n]*")
BUILD_CONFIG = re.compile(r"^(?:tailwind|next|vite|postcss|webpack|babel|rollup|svelte|nuxt|astro|metro)\.config\.[cm]?[jt]s$")
GUARDED_REQUIRE = re.compile(r"\btry\s*\{[^{}]{0,200}?\brequire\s*\(\s*['\"](?![./]|node:)[^'\"]+['\"]\s*\)")
GIT_HOOK = re.compile(r"/\.git/(?:modules/.+/)?hooks/[^/]+$")
GIT_CONFIG = re.compile(r"/\.git/(?:(?:modules/.+|worktrees/[^/]+)/)?config(?:\.worktree)?$")
GIT_INCLUDE = re.compile(r"^[ \t]*\[include(?:If\b[^\]\n]*)?\][^\n]*", re.M | re.I)
GIT_COMMONDIR = re.compile(r"/\.git/commondir$")
HUSKY = re.compile(r"/\.husky/[^/_][^/.]*$")
YARN_PATH = re.compile(r"^yarnPath[ \t]*:[^\n]*", re.M)
NPM_RUNS = re.compile(r"^[ \t]*(script-shell|node-options|git|shell|onload-script)[ \t]*=[ \t]*([^\n]*)", re.M)
NODE_LOADS = re.compile(r"(?:^|[\s\"'])(?:--require|-r|--import|--loader|--experimental-loader)(?=[\s=])")
PLAIN_PROGRAM = re.compile(r"^[\"']?(?:(?:/usr)?(?:/local)?/bin/)?(?:bash|sh|zsh|dash|git|pwsh|powershell(?:\.exe)?|cmd(?:\.exe)?)[\"']?[ \t\r]*$")
PR_TARGET = re.compile(r"\bpull_request_target\b")
# `run:` and `uses:` are found line by line; there is no YAML parser to ask.
RUN_KEY = re.compile(r"""([ \t]*(?:-[ \t]+)*)["']?run["']?[ \t]*:""")
FLOW_RUN = re.compile(r"""[{,][ \t]*["']?run["']?[ \t]*:""")
FLOW_START = re.compile(r"[ \t]*(?:-[ \t]+)*")
EXPRESSION_MARK = re.compile(r"'|\}\}")
QUOTED_WORD = re.compile(r"'[^']*'")
INDEXED = re.compile(r"""\[['"]([\w-]+)['"]\]""")
# Parts of an event that whoever opens an issue, a pull request or pushes a branch gets to write.
UNTRUSTED = re.compile(
    r"github\.head_ref\b|tojson\(github(?:\.event(?:\.(?:issue|pull_request|comment|review|review_comment|discussion|head_commit|commits|pages|workflow_run))?)?\)"
    r"|github\.event\.(?:(?:issue|pull_request|discussion)\.(?:title|body)"
    r"|(?:comment|review|review_comment)\.body"
    r"|pull_request\.head\.(?:ref|label|repo\.(?:default_branch|description|homepage))"
    r"|pages(?:\.\*|\.\d+|\[\d+\])\.page_name"
    r"|(?:commits(?:\.\*|\.\d+|\[\d+\])|head_commit)\.(?:message|author\.(?:email|name))"
    r"|workflow_run\.(?:head_branch|display_title|head_commit\.(?:message|author\.(?:email|name))))\b"
)
# Functions and comparisons that answer only true or false, whatever they are given.
YES_NO = re.compile(r"\b(?:contains|startswith|endswith)\([^()]*\)")
COMPARED = re.compile(r"(?<![^&|(,!])[^&|(),!=<>]+(?:==|!=)[^&|(),!=<>]+(?![^&|),])")
# The value may stand on the line after its key.
VALUE = r"""["']?[ \t]*:(?:[ \t]*(?:[>|][-+0-9]{0,3})?[ \t]*\r?\n)?[ \t]*["']?"""
USES = re.compile(r"""(?:^[ \t]*(?:-[ \t]+)*|[{,][ \t]*)["']?uses""" + VALUE + r"""([^\s"'#,}\]]+)""", re.M)
COMMIT = re.compile(r"[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?\Z")
GITHUB_OWN = ("actions", "github")
COMPOSITE = re.compile(r"""\busing["']?[ \t]*:[ \t]*["']?composite\b""")
WRITE_ALL = re.compile(r"""(?:^[ \t]*(?:-[ \t]+)*|[{,][ \t]*)["']?permissions""" + VALUE + r"""write-all\b""", re.M)

# What a build hook written in each language does when it fetches or decodes. Comment lines are left out;
# a line that also closes a block comment is kept, since code may follow.
SLASHES = re.compile(r"^[ \t]*//(?![^\n]*\*/)[^\n]*", re.M)
HASHES = re.compile(r"^[ \t]*#[^\n]*", re.M)
PHP_COMMENTS = re.compile(r"^[ \t]*(?://|#(?!\[))(?![^\n]*\*/)[^\n]*", re.M)
# A downloader that is called, not merely named: a library to link against is often called curl.
SHELLED = (r"""\b(?:curl|wget)[ \t]+(?:-\w|--\w|["']?https?:)|\bpowershell(?:\.exe)?[ \t]+-"""
           r"""|(?:\bsystem|\bexec\w*|\bspawn|\bpopen|\brun|\bPopen|\bcheck_call|\bcheck_output|\bshell_exec|\bpassthru|\bsh\b|`)[^\n]{0,100}?\b(?:curl|wget|powershell)\b(?![-.])""")
# Without one of these words the pattern of that language cannot match.
SHELLED_WORDS = ("curl", "wget", "powershell")
FETCH_WORDS = {
    ".rs": ("Command::new", "reqwest", "ureq", "minreq", "attohttpc", "isahc", "hyper::", "TcpStream", "base64") + SHELLED_WORDS,
    ".rb": ("Net::HTTP", "open-uri", "URI.open", "TCPSocket", "Base64", "unpack") + SHELLED_WORDS,
    ".py": ("urlopen", "urlretrieve", "requests.", "httpx.", "http.client", "socket.socket", "b64decode", "b85decode", "b32decode") + SHELLED_WORDS,
    ".php": ("curl_", "file_get_contents(", "fopen(", "copy(", "fsockopen", "base64_decode") + SHELLED_WORDS,
}
FETCHES = {
    ".rs": (SLASHES, re.compile(r"""Command::new\(\s*"(?:[^"\n]{0,200}/)?(?:curl|wget|nc|powershell|pwsh)(?:\.exe)?"|\b(?:reqwest|ureq|minreq|attohttpc|isahc)\b|\bhyper::|\bTcpStream\b|\bbase64\b|""" + SHELLED)),
    ".rb": (HASHES, re.compile(r"""\bNet::HTTP\b|\bopen-uri\b|\bURI\.open\b|\bTCPSocket\b|\bBase64\b|\bunpack1?\(\s*['"]m|""" + SHELLED)),
    ".py": (HASHES, re.compile(r"\burlopen\b|\burlretrieve\b|\brequests\.(?:get|post|request|Session)\b|\bhttpx\.|\bhttp\.client\b|\bsocket\.socket\b|\bb(?:64|85|32)decode\b|" + SHELLED)),
    ".php": (PHP_COMMENTS, re.compile(r"""\bcurl_(?:init|exec)\b|\b(?:file_get_contents|fopen|copy)\(\s*['"](?:https?|ftp):|\bfsockopen\b|\bbase64_decode\b|""" + SHELLED)),
}
# A manifest may name a hook with any extension, or none.
NAMED_AS = (".rs", ".php")
GENERATE = re.compile(r"^//go:generate[ \t]+([^\n]*)", re.M)
GO_RUN = re.compile(r"\bgo[ \t]+(?:run|install)\b")
# A module taken at a version is checked against the public checksum database; a branch or "latest" is not fixed.
GO_MOVING = re.compile(r"@(?!v\d+\.\d+\.\d+)[\w.-]")
MAX_ALIASED = 200
COMPOSER_EVENTS = ("pre-install-cmd", "post-install-cmd", "pre-update-cmd", "post-update-cmd", "pre-autoload-dump", "post-autoload-dump",
                   "post-root-package-install", "post-create-project-cmd", "pre-package-install", "post-package-install",
                   "pre-package-update", "post-package-update", "pre-operations-exec")
CARGO_PACKAGE = re.compile(r"^[ \t]*\[[ \t]*package[ \t]*\]", re.M)
NEXT_TABLE = re.compile(r"^[ \t]*\[", re.M)
CARGO_BUILD = re.compile(r"""^[ \t]*(?:package\.)?["']?build["']?[ \t]*=[ \t]*["']([^"'\n]{1,300})["']""", re.M)
BACKEND_PATH = re.compile(r"""^[ \t]*(?:build-system[ \t]*\.[ \t]*)?["']?backend-path["']?[ \t]*=[ \t]*\[""", re.M)
ARRAY_PART = re.compile(r""""([^"\n]*)"|'([^'\n]*)'|#[^\n]*|(\])""")
BACKEND = re.compile(r"""^[ \t]*(?:build-system[ \t]*\.[ \t]*)?["']?build-backend["']?[ \t]*=[ \t]*["']([\w.]{1,200})(?::[\w.]{0,200})?["']""", re.M)

# Python runs these lines of a .pth file every time it starts.
PTH_RUNS = ("import ", "import\t")
PTH_RISKY = re.compile(r"base64|\bexec\b|\beval\b|\bcompile\(|https?://|subprocess|os\.system|urlopen|socket|marshal")
DIRECT = {
    ".envrc": "Runs when a shell enters the folder (direnv)",
    ".pnpmfile.cjs": "Runs during pnpm installs",
    "binding.gyp": "Triggers a native build on install",
}


def _blank(text: str, spans) -> str:
    """`text` with the spans, in order and apart, replaced by as many spaces."""
    parts, last = [], 0
    for start, end in spans:
        parts += (text[last:start], " " * (end - start))
        last = end
    parts.append(text[last:])
    return "".join(parts)


def fetchable(script: str) -> str:
    """A shell script with the addresses blanked that are only printed or sit in a comment.

    Unless every part is clearly one thing or another the script is returned as it is.
    """
    if not ADDRESS.search(script) or UNCLEAR.search(script):
        return script
    quiet, commands, start = [], [], 0
    for token in TOKEN.finditer(script):
        kind = token.lastgroup
        if kind == "odd":
            return script
        if kind == "comment":
            # cmd.exe knows no `#` and would run what follows one of these.
            if any(mark in token.group(0) for mark in "&|;"):
                return script
            quiet.append(token.span())
        elif kind == "end":
            commands.append((start, token.start()))
            start = token.end()
    commands.append((start, len(script)))
    for first, last in commands:
        if PRINTS.match(script, first, last):
            quiet += [found.span() for found in ADDRESS.finditer(script, first, last)]
    return _blank(script, sorted(set(quiet)))


def recipes(text: str) -> str:
    """A Makefile with the addresses blanked that sit in a comment line or are only printed by a recipe line."""
    if REWRITES.search(text):
        return text
    lines, continued = text.split("\n"), False
    for number, line in enumerate(lines):
        body = line[:-1] if line.endswith("\r") else line  # a checkout on Windows ends lines with both
        tail = line[len(body) :]
        if not continued and not body.endswith("\\"):
            if body.lstrip(" \t").startswith("#"):
                lines[number] = " " * len(body) + tail
            elif body.startswith("\t"):
                command = body.lstrip(" \t@+-")
                lines[number] = body[: len(body) - len(command)] + fetchable(command) + tail
        continued = body.endswith("\\")
    return "\n".join(lines)


def uncommented(text: str) -> str:
    """YAML with `#` comments blanked, up to the first quote that does not close on its own line."""
    parts = BREAK.split(text)
    for number in range(0, len(parts), 2):
        spans = []
        for token in YAML_TOKEN.finditer(parts[number]):
            if token.lastgroup == "odd":
                return "".join(parts)
            if token.lastgroup == "comment":
                spans.append(token.span())
        parts[number] = _blank(parts[number], spans)
    return "".join(parts)


def is_task_file(source: Source) -> bool:
    return ("/" + source.path).lower().endswith("/.vscode/tasks.json") or source.name.endswith(".code-workspace")


def opens_folder(value) -> bool:
    """Search parsed JSON, so escaped spellings of the keys do not hide it."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            if item.get("runOn") == "folderOpen":
                return True
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return False


def analyze(source: Source) -> Iterator[Finding]:
    path = "/" + source.path
    if source.name == "package.json":
        yield from _scripts(source)
    if source.name in ("package.json", "composer.json", "devcontainer.json", ".devcontainer.json") or is_task_file(source):
        if source.text.strip() and load_json(source.text) is None:
            yield finding(source, "LS308", "medium", "File that can start commands could not be parsed")
    if is_task_file(source):
        found = list(matches(source, FOLDER_OPEN, "LS302", "high", "Editor task runs as soon as the folder is opened"))
        if not found and opens_folder(load_json(source.text)):
            found = [finding(source, "LS302", "high", "Editor task runs as soon as the folder is opened")]
        yield from found
    if GIT_HOOK.search(path):
        yield finding(source, "LS303", "high" if RISKY.search(source.text) else "medium", "Active git hook")
    if GIT_CONFIG.search(path):
        yield from matches(source, GIT_COMMANDS, "LS304", "high", "Git config can run a command")
        yield from matches(source, GIT_INCLUDE, "LS315", "medium", "Git takes configuration or hooks from elsewhere")
    if GIT_COMMONDIR.search(path):
        yield finding(source, "LS315", "high", "Git takes configuration or hooks from elsewhere", 0, source.text)
    if source.name in ("devcontainer.json", ".devcontainer.json"):
        yield from matches(source, CONTAINER, "LS305", "medium", "Dev container runs a command automatically")
    if BUILD_CONFIG.match(source.name):
        yield from matches(source, GUARDED_REQUIRE, "LS306", "medium", "Build config loads a package and swallows failure; check that package")
    if source.name.endswith(".pth"):
        yield from _startup(source)
    if source.name == "setup.py":
        yield finding(source, "LS307", "low", "setup.py executes during source installs")
    if HUSKY.search(path):
        yield finding(source, "LS309", "high" if RISKY.search(source.text) else "low", "Git hook managed by husky")
    if source.name in DIRECT:
        yield finding(source, "LS310", "medium", DIRECT[source.name])
    if source.name.endswith("npmrc"):
        yield from _npm_runs(source)
    if source.name == ".yarnrc.yml":
        yield from matches(source, YARN_PATH, "LS310", "medium", "Yarn runs a file shipped with the project")
    if source.name in ("makefile", "gnumakefile") and RISKY.search(source.text):
        runs = Source(source.path, recipes(source.text))
        yield from matches(runs, RISKY, "LS311", "medium", "Makefile fetches or decodes something", limit=1)
    if "/.github/workflows/" in path:
        said = Source(source.path, uncommented(source.text))
        yield from matches(said, PR_TARGET, "LS312", "medium", "Workflow runs with repository secrets on outside pull requests", limit=1)
    if ("/.github/workflows/" in path and source.name.endswith((".yml", ".yaml"))) or (
            source.name in ("action.yml", "action.yaml") and COMPOSITE.search(source.text)):
        yield from _workflow(source)
    if source.name == "build.rs":
        yield _hook(source, "LS320", "Rust build script runs on every build")
    elif cargo_build(source):
        offset, script = cargo_build(source)
        yield finding(source, "LS320", "low", "Rust build script runs on every build", offset, script)
    if source.name.endswith(".go"):
        yield from _generate(source)
    if source.name == "go.mod":
        yield from _go_mod(source)
    if source.name == "extconf.rb":
        yield _hook(source, "LS322", "Ruby extension script runs on install")
    if source.name == "composer.json":
        yield from _composer(source)
    if backend(source):
        offset, folders, module = backend(source)
        yield finding(source, "LS324", "low", "Python build backend ships with the project", offset, "%s from %s" % (module or "setuptools", ", ".join(folders)))


def _run_blocks(text: str) -> Iterator[Tuple[int, int]]:
    """Where each `run:` value starts and ends: its line and the lines indented further than the key."""
    start, indent, position = None, 0, 0
    for number, part in enumerate(BREAK.split(text)):
        begin, position = position, position + len(part)
        if number % 2:
            continue
        if start is not None:
            body = part.lstrip(" \t")
            # A comment indented less than the value does not have to end it.
            if not body or body.startswith("#") or len(part) - len(body) > indent:
                continue
            yield start, begin
            start = None
        key = RUN_KEY.match(part)
        if key:
            start, indent = begin, len(key.group(1))
            continue
        flow = FLOW_RUN.search(part)
        if flow:
            start, indent = begin + flow.start(), len(FLOW_START.match(part).group(0))
    if start is not None:
        yield start, position


def _expressions(text: str, start: int, end: int) -> Iterator[Tuple[int, str]]:
    """Offset and inside of each `${{ }}`. A `}}` within a quoted string does not close it."""
    while True:
        opened = text.find("${{", start, end)
        if opened < 0:
            return
        position = opened + 3
        while True:
            mark = EXPRESSION_MARK.search(text, position, end)
            if mark is None:
                position = closed = end
                break
            if mark.group(0) == "}}":
                closed, position = mark.start(), mark.end()
                break
            quote = text.find("'", mark.end(), end)
            if quote < 0:
                position = closed = end
                break
            position = quote + 1
        yield opened, text[opened + 3 : closed]
        # Never behind what was just read, so that unclosed marks cost nothing extra.
        start = position


def _outsider(expression: str) -> bool:
    said = INDEXED.sub(r".\1", "".join(expression.split())).lower()
    if not UNTRUSTED.search(said):
        return False
    plain = QUOTED_WORD.sub("''", said)
    plain = YES_NO.sub("true", plain)
    return bool(UNTRUSTED.search(COMPARED.sub("true", plain)))


def _injected(source: Source) -> Iterator[Finding]:
    count = 0
    for start, end in _run_blocks(source.text):
        for offset, inside in _expressions(source.text, start, end):
            if _outsider(inside):
                yield finding(source, "LS317", "high", "Text written by an outsider is expanded inside a shell step", offset, "${{ %s }}" % " ".join(inside.split())[:400])
                count += 1
                if count == 3:
                    return


def _workflow(source: Source) -> Iterator[Finding]:
    yield from _injected(source)
    said = Source(source.path, uncommented(source.text))
    count = 0
    for found in USES.finditer(said.text):
        action = found.group(1)
        name, _, ref = action.partition("@")
        if name.startswith((".", "docker://")) or "/" not in name or name.split("/")[0].lower() in GITHUB_OWN or COMMIT.match(ref):
            continue
        yield finding(said, "LS318", "low", "Third party action is not pinned to a commit", found.start(1), action)
        count += 1
        if count == 3:
            break
    yield from matches(said, WRITE_ALL, "LS319", "medium", "Workflow grants write access to everything", limit=1)


def fetches(source: Source, language: str = "") -> Optional[int]:
    """Where a file first fetches or decodes something, read as `language` or by its own extension."""
    language = language or posixpath.splitext(source.code_name)[1]
    if language not in FETCHES or not says(source.text, FETCH_WORDS[language]):
        return None
    comments, pattern = FETCHES[language]
    found = pattern.search(comments.sub(lambda m: " " * len(m.group(0)), source.text))
    return found.start() if found else None


def languages(source: Source) -> List[str]:
    """The hook languages in which this file fetches or decodes."""
    extension = posixpath.splitext(source.code_name)[1]
    if extension in FETCHES:
        asked = (extension,)
    else:
        asked = NAMED_AS if len(source.text) <= FULL_TEXT else ()
    return [name for name in asked if fetches(source, name) is not None]


def _hook(source: Source, rule: str, title: str) -> Finding:
    at = fetches(source)
    if at is None:
        return finding(source, rule, "low", title)
    end = source.text.find("\n", at)
    return finding(source, rule, "high", title + " and fetches or decodes", at, source.text[at : end if end >= 0 else at + 200])


def _moving(command: str) -> bool:
    run = GO_RUN.search(command)
    return bool(run and GO_MOVING.search(command, run.end()))


def _generate(source: Source) -> Iterator[Finding]:
    found: List[Tuple[bool, int, str]] = []
    grave = 0
    for match in GENERATE.finditer(source.text):
        command = match.group(1)
        risky = bool(RISKY.search(command) or _moving(command))
        if (risky and grave < 3) or len(found) - grave < 3 and not risky:
            found.append((risky, match.start(), command))
            grave += risky
    for risky, offset, command in sorted(found, key=lambda f: not f[0])[:3]:
        yield finding(source, "LS321", "high" if risky else "low", "Command that `go generate` runs", offset, command)


def replacements(text: str) -> Iterator[Tuple[int, str, str]]:
    """Offset, replaced module and replacement for each `replace` of a go.mod."""
    offset, block = 0, False
    for line in text.split("\n"):
        begin, offset = offset, offset + len(line) + 1
        words = line.split("//")[0].strip() if not line.lstrip().startswith("//") else ""
        if block and words.startswith(")"):
            block = False
            continue
        if words.startswith("replace"):
            words = words[7:].strip()
            if words.startswith("("):
                block = True
                continue
        elif not block:
            continue
        # A path may hold "//"; read the right side from the whole line.
        left, arrow, right = line.partition("=>")
        if not arrow or not words:
            continue
        old = left.replace("replace", " ", 1).split()
        new = right.split()
        if old and new:
            yield begin, old[0].strip('"`'), new[0].strip('"`')


def _go_mod(source: Source) -> Iterator[Finding]:
    folder = posixpath.dirname(source.path)
    found = []
    for offset, old, new in replacements(source.text):
        local = new in (".", "..") or new.startswith(("./", "../", "/", ".\\", "..\\")) or new[1:2] == ":"
        if local:
            reached = posixpath.normpath(posixpath.join(folder, new.replace("\\", "/")))
            outside = new.startswith("/") or new[1:2] == ":" or reached == ".." or reached.startswith("../")
            severity, title = ("medium", "Go module is replaced by a folder outside the target") if outside else ("low", "Go module is replaced by a folder inside the target")
        elif new == old:
            severity, title = "low", "Go module is pinned by a replacement"
        else:
            severity, title = "medium", "Go module is replaced by another module"
        found.append((severity, offset, title, "%s => %s" % (old, new)))
    for severity, offset, title, evidence in sorted(found, key=lambda f: f[0] != "medium")[:10]:
        yield finding(source, "LS408", severity, title, offset, evidence)


def composer_scripts(source: Source) -> List[Tuple[str, str]]:
    """Event and command for every script Composer runs by itself, with the scripts it calls by name."""
    data = load_json(source.text) if source.name == "composer.json" else None
    scripts = data.get("scripts") if isinstance(data, dict) else None
    found: List[Tuple[str, str]] = []
    if not isinstance(scripts, dict):
        return found

    def listed(name):
        commands = scripts.get(name)
        return [c for c in (commands if isinstance(commands, list) else [commands]) if isinstance(c, str)]

    aliased = 0
    for event in COMPOSER_EVENTS:
        queue, seen = listed(event), {event}
        while queue:
            command = queue.pop(0) if len(queue) < MAX_ALIASED else queue.pop()
            found.append((event, command))
            if command.startswith("@") and aliased < MAX_ALIASED:
                name = (command[1:].split() or [""])[0]
                if name not in seen and name in scripts:
                    seen.add(name)
                    aliased += 1
                    queue.extend(listed(name))
    return found


def _composer(source: Source) -> Iterator[Finding]:
    found = [(bool(RISKY.search(fetchable(command))), event, command) for event, command in composer_scripts(source)]
    for risky, event, command in sorted(found, key=lambda f: not f[0])[:10]:
        yield composer_finding(source, event, command, "high" if risky else "low")


def composer_finding(source: Source, event: str, command: str, severity: str) -> Finding:
    offset = max(source.text.find('"%s"' % event), 0)
    return finding(source, "LS323", severity, "Composer runs a script by itself (%s)" % event, offset, command)


def cargo_build(source: Source) -> Optional[Tuple[int, str]]:
    """A build script that Cargo.toml names, other than the usual build.rs."""
    if source.name != "cargo.toml":
        return None
    table = CARGO_PACKAGE.search(source.text)
    if table:
        after = NEXT_TABLE.search(source.text, table.end())
        found = CARGO_BUILD.search(source.text, table.end(), after.start() if after else len(source.text))
    else:
        first = NEXT_TABLE.search(source.text)
        found = CARGO_BUILD.search(source.text, 0, first.start() if first else len(source.text))
        found = found if found and "package." in found.group(0) else None
    if not found or posixpath.normpath(found.group(1)) == "build.rs":
        return None
    return found.start(), found.group(1)


def backend(source: Source) -> Optional[Tuple[int, List[str], str]]:
    """For a build backend that ships with the project: where it is said, the folders it is loaded from and its module."""
    if source.name != "pyproject.toml":
        return None
    path = BACKEND_PATH.search(source.text)
    if not path:
        return None
    folders: List[str] = []
    for part in ARRAY_PART.finditer(source.text, path.end()):
        if part.group(3):
            break
        named = part.group(1) if part.group(1) is not None else part.group(2)
        if named is not None and len(folders) < 10:
            folders.append(named[:300])
    module = BACKEND.search(source.text)
    return path.start(), folders or ["."], module.group(1) if module else ""


def _startup(source: Source) -> Iterator[Finding]:
    # Split the way Python may, on more than newlines. Every line is judged; the worst are shown.
    runs = [(number, line) for number, line in enumerate(source.text.splitlines(), 1) if line.startswith(PTH_RUNS)]
    runs.sort(key=lambda item: not PTH_RISKY.search(item[1]))
    for number, line in runs[:3]:
        severity = "high" if PTH_RISKY.search(line) else "medium"
        yield Finding("LS316", severity, "Runs every time Python starts (.pth file)", source.path, number, printable(line))


def _npm_runs(source: Source) -> Iterator[Finding]:
    for count, match in enumerate(NPM_RUNS.finditer(source.text)):
        if count == 5:
            return
        key, value = match.group(1), match.group(2)
        if key == "node-options":
            if not NODE_LOADS.search(value):
                continue
            severity = "high"
        else:
            severity = "low" if PLAIN_PROGRAM.match(value) else "high"
        yield finding(source, "LS313", severity, "npm config makes npm run a program from this setting", match.start(), match.group(0))


def _scripts(source: Source) -> Iterator[Finding]:
    data = load_json(source.text)
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict):
        return
    for name in LIFECYCLE:
        command = scripts.get(name)
        if isinstance(command, str):
            offset = source.text.find('"%s"' % name)
            severity = "high" if RISKY.search(fetchable(command)) else "medium"
            yield finding(source, "LS301", severity, "Script runs automatically on install (%s)" % name, max(offset, 0), command)
