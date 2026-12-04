"""Things that run without being asked: on install, on open, on build."""
import re
from typing import Iterator

from ..model import Finding, Source, printable
from .common import finding, load_json, matches

LIFECYCLE = ("preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare")
RISKY = re.compile(r"curl|wget|https?://|\bnode\s+-e\b|\bpython3?\s+-c\b|base64|powershell|\|\s*(?:ba)?sh\b", re.I)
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
# Python runs these lines of a .pth file every time it starts.
PTH_RUNS = ("import ", "import\t")
PTH_RISKY = re.compile(r"base64|\bexec\b|\beval\b|\bcompile\(|https?://|subprocess|os\.system|urlopen|socket|marshal")
DIRECT = {
    ".envrc": "Runs when a shell enters the folder (direnv)",
    ".pnpmfile.cjs": "Runs during pnpm installs",
    "binding.gyp": "Triggers a native build on install",
}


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
    if source.name in ("package.json", "devcontainer.json", ".devcontainer.json") or is_task_file(source):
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
        yield from matches(source, RISKY, "LS311", "medium", "Makefile fetches or decodes something", limit=1)
    if "/.github/workflows/" in path:
        yield from matches(source, PR_TARGET, "LS312", "medium", "Workflow runs with repository secrets on outside pull requests", limit=1)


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
            severity = "high" if RISKY.search(command) else "medium"
            yield finding(source, "LS301", severity, "Script runs automatically on install (%s)" % name, max(offset, 0), command)
