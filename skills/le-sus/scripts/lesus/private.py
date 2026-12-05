"""Decides what online checks may name. Anything that looks private stays here."""
import posixpath
import re
from typing import Dict, List, Set, Tuple

from . import lockfiles
from .analyzers import dependencies, triggers
from .analyzers.common import load_json, says
from .model import Coverage, Source

PUBLIC_HOST = re.compile(r"^https://registry\.(?:npmjs\.org|yarnpkg\.com)/?$")
NPMRC_REGISTRY = re.compile(r"^[ \t]*(?:(@[\w.-]+):)?registry[ \t]*=[ \t]*[\"']?([^\s\"']+)", re.M)
YARNRC_DEFAULT = re.compile(r"^npmRegistryServer:[ \t]*[\"']?([^\s\"']+)", re.M)
YARNRC_SCOPES = re.compile(r"^[\"']?npmScopes[\"']?[ \t]*:([^\n]*)", re.M)
YARNRC_SCOPE = re.compile(r"[\"']?@?([\w.-]+)[\"']?[ \t]*:")
YARN1_REGISTRY = re.compile(r"^[ \t]*[\"']?(?:(@[\w.-]+):)?registry[\"']?[ \t]+[\"']([^\"'\s]+)", re.M)
# pnpm-workspace.yaml and bunfig.toml: a name or scope followed by an address.
NAMED_REGISTRY = re.compile(r"^[ \t]*[\"']?(@?[\w.-]+)[\"']?[ \t]*[:=][ \t]*(?:\{[^}\n]*?\burl[ \t]*=[ \t]*)?[\"']?(https?://[^\s\"'},]+)", re.M)
PUBLIC_PREFIX = re.compile(r"^https://registry\.(?:npmjs\.org|yarnpkg\.com)(?:/|$)")
SHOWN = 50
# Registry settings live in configuration, build and shell files. Prose only shows commands, and program
# sources mention these words without configuring the project, except where they set the environment.
PROSE = (".md", ".mdx", ".rst", ".html")
SOURCES = (".go", ".py", ".rs", ".rb", ".php", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
PYTHON_CONFIG = re.compile(r"(?:^|/)(?:(?:requirements|constraints)[\w.-]*\.(?:txt|in)|requirements/[^/]+\.(?:txt|in)|pip\.(?:conf|ini)|pyproject\.toml|pipfile|uv\.toml|poetry\.toml|setup\.cfg)$", re.I)
# Another index, said as a setting in a Python configuration.
PYTHON_OPTION = re.compile(r"^[ \t]*(?:-i|-f|--index[\w-]*|--default-index|--extra[\w-]*|--find[\w-]*|--no-index|(?:[\w-]+\.)*(?:extra-)?index-url[ \t]*[=:]|(?:extra_)?index_url[ \t]*[=:]|find-links[ \t]*[=:]|no-index[ \t]*[=:])([^\n]*)", re.M)
# The same on a command line in a build, CI or shell file.
PYTHON_COMMAND = re.compile(r"(?:--(?:extra-|default-)?index(?:-url)?|--extra-index|--find-links|\bpip[\d.]{0,5}[ \t]+config[ \t]+set[ \t]+[\w.-]{0,40}(?:index-url|find-links))(?![\w-])[ \t=]*([^\s]{0,300})")
PIP_INSTALL = re.compile(r"\bpip[\d.]{0,5}[ \t]+(?:install|download|wheel|sync|compile)\b[^\n]{0,500}")
SHORT_OPTION = re.compile(r"[ \t]-[if][ \t=]*([^\s-][^\s]{0,300})")
NO_INDEX = re.compile(r"(?<![\w-])--no-index\b")
PYTHON_ENVIRONMENT = re.compile(r"\b(?:PIP|UV)_(?:EXTRA_|DEFAULT_)?(?:INDEX|FIND_LINKS)(?:_URL)?\b|\bPIP_(?:NO_INDEX|CONFIG_FILE)\b|\bUV_CONFIG_FILE\b|\bPOETRY_(?:REPOSITORIES|HTTP_BASIC)|\bPDM_PYPI")
PUBLIC_INDEX = re.compile(r"[ \t=]*[\"']?https://pypi\.org/simple/?[\"']?(?:[ \t\r]+(?:#.*)?)?\Z")
INDEX_TABLE = re.compile(r"[ \t]*\[\[?[ \t]*(?:tool\.(?:poetry\.source|uv\.index|uv\.sources|pdm\.source|rye\.sources)|source|index)\b")
INLINE_INDEX = re.compile(r"^[ \t]*(?:tool\.(?:uv|pdm|poetry|rye)\.)?(?:index|source|sources)[ \t]*=[ \t]*\[", re.M)
TOOL_TABLE = re.compile(r"[ \t]*\[[ \t]*tool\.(?:uv|pdm|poetry|rye)\b")
TABLE_URL = re.compile(r"[ \t]*url[ \t]*=[ \t]*[\"']([^\"'\n]*)")
INCLUDE = re.compile(r"^[ \t]*(?:-r|-c|--requirement|--constraint)[ \t=]*([^\s#]{1,500})", re.M)
OWN_NAME = re.compile(r"^[ \t]*name[ \t]*=[ \t]*[\"']?([\w.-]{1,200})", re.M)
SETUP_NAME = re.compile(r"\bname[ \t]*=[ \t]*[\"']([\w.-]{1,200})[\"']")
GO_PRIVATE = re.compile(r"\bGO(?:PRIVATE|PROXY|NOPROXY|NOSUMDB|NOSUMCHECK|INSECURE|SUMDB|AUTH)\b|\binsteadOf\b")
GO_MODULE = re.compile(r"^module[ \t]+[\"']?([^\s\"']{1,500})", re.M)
SHARED_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org")
# Unread for one of these reasons, a file that could hold a setting may have held it.
UNREAD = ("larger than", "symbolic link", "unreadable", "special file", "analysis failed", "over the download limit", "download failed",
          "content does not match", "stored in git lfs", "encrypted or damaged", "damaged or unsupported", "data after", "unsafe path")
CUT_SHORT = ("time limit", "scan limit", "github cut the file list")
SETTINGS_NAME = re.compile(
    r"(?:^|/)(?:[^/]*\.(?:ya?ml|toml|cfg|ini|conf|env|sh|bash|zsh|ps1|bat|cmd|mk)|\.env[^/]*|\.envrc|[^/]*makefile|[^/]*dockerfile[^/]*|containerfile|justfile"
    r"|(?:requirements|constraints)[^/]*|go\.mod|\.?gitconfig|\.netrc|pipfile)$|(?:^|/)(?:requirements|\.github)/", re.I)


def _unsettled(coverage: Coverage) -> bool:
    """Whether something that may name another index or proxy was left unread."""
    for reason, paths in coverage.skipped.items():
        said = reason.lower()
        if said.startswith(CUT_SHORT):
            return True
        if said.startswith(UNREAD) or "download limit" in said:
            if any(SETTINGS_NAME.search(path) for path in paths):
                return True
    return False


def _on_command_line(text: str) -> bool:
    """Whether a command in a build or shell file points pip or a tool like it at another index."""
    if not says(text, ("index", "find-links", "pip")):
        return False
    if NO_INDEX.search(text):
        return True
    if any(not PUBLIC_INDEX.match(found.group(1)) for found in PYTHON_COMMAND.finditer(text)):
        return True
    return any(not PUBLIC_INDEX.match(short.group(1)) for run in PIP_INSTALL.finditer(text) for short in SHORT_OPTION.finditer(run.group(0)))


def _owner(module: str) -> str:
    """What a module path shares with the other modules of whoever publishes it."""
    parts = module.lower().split("/")
    return "/".join(parts[:2] if parts[0] in SHARED_HOSTS else parts[:1])


def _normal(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _yarn_scopes(said: str, below: str):
    """The scopes listed under "npmScopes", or nothing when they cannot be told."""
    if said.strip() and not said.strip().startswith("#"):
        return None
    scopes, indent = set(), 0
    for line in below.split("\n"):
        bare = line.strip()
        if not bare or bare.startswith("#"):
            continue
        depth = len(line) - len(line.lstrip(" \t"))
        if not depth:
            break
        indent = indent or depth
        if depth <= indent:
            found = YARNRC_SCOPE.match(bare)
            if not found or depth < indent:
                return None
            scopes.add("@" + found.group(1))
    return scopes


class Plan:
    """Collects names while the target is read; decides once everything has been seen."""

    def __init__(self) -> None:
        self.declared: Dict[str, str] = {}
        self.locked: List[Tuple[str, str, object, str]] = []
        self.local: Set[str] = set()
        self.scopes: Set[str] = set()
        self.private_default = False
        # Pins of the other ecosystems: ecosystem, name, version, stated origin, file.
        self.pins: List[Tuple[str, str, str, object, str]] = []
        self.python_index = False
        self.python_own: Set[str] = set()
        self.python_read: Set[str] = set()
        self.included: Set[str] = set()
        self.go_private = False
        self.go_own: Set[str] = set()
        self.go_redirected: Set[str] = set()

    def _read_others(self, source: Source) -> None:
        self.pins.extend(pin + (source.path,) for pin in lockfiles.others(source))
        ending = posixpath.splitext(source.code_name)[1]
        if ending in PROSE and not PYTHON_CONFIG.search(source.path):
            return
        if PYTHON_CONFIG.search(source.path):
            self._python_config(source)
        else:
            if says(source.text, ("PIP_", "UV_", "POETRY_", "PDM_PYPI")) and PYTHON_ENVIRONMENT.search(source.text):
                self.python_index = True
            if ending not in SOURCES:
                self.python_index |= _on_command_line(source.text)
        if source.name == "setup.py":
            self.python_own.update(_normal(n) for n in SETUP_NAME.findall(source.text)[:50])
        if ending not in SOURCES and says(source.text, ("GO", "insteadOf")) and GO_PRIVATE.search(source.text):
            self.go_private = True
        if source.name == "go.mod":
            self.go_own.update(_owner(module) for module in GO_MODULE.findall(source.text))
            for _, old, new in triggers.replacements(source.text):
                # What a project points elsewhere, and where to, is its own business.
                if new != old:
                    self.go_redirected.update((old, new))

    def _python_config(self, source: Source) -> None:
        self.python_read.add(source.path)
        text = lockfiles.joined(source.text)
        self.python_index |= any(not PUBLIC_INDEX.match(found.group(1)) for found in PYTHON_OPTION.finditer(text))
        self.python_index |= bool(PYTHON_ENVIRONMENT.search(text))
        toml = source.name in ("pyproject.toml", "uv.toml", "poetry.toml", "pipfile")
        if toml:
            listing, tool = False, source.name in ("uv.toml", "poetry.toml", "pipfile")
            for line in text.split("\n"):
                if line.lstrip().startswith("["):
                    listing, tool = bool(INDEX_TABLE.match(line)), bool(TOOL_TABLE.match(line)) or source.name == "uv.toml"
                elif listing:
                    url = TABLE_URL.match(line)
                    self.python_index |= bool(url) and not lockfiles.PYPI_INDEX.match(url.group(1))
                    self.python_index |= "git" in line.split("=")[0] or "index" in line.split("=")[0]
                if (tool or line.lstrip().startswith("tool.")) and INLINE_INDEX.match(line):
                    self.python_index = True
        elif source.name != "setup.cfg":
            folder = posixpath.dirname(source.path)
            for named in INCLUDE.findall(text)[:200]:
                self.included.add(named if "://" in named else posixpath.normpath(posixpath.join(folder, named)))
        if source.name in ("pyproject.toml", "setup.cfg"):
            self.python_own.update(_normal(n) for n in OWN_NAME.findall(text)[:200])

    def others(self, coverage: Coverage) -> Dict[str, Dict[Tuple[str, str], str]]:
        """Per ecosystem, the pinned versions that may be named, each with the file that pins it."""
        found: Dict[str, Dict[Tuple[str, str], str]] = {}
        withheld = set()
        pins = [(eco, _normal(name) if eco == "PyPI" else name, version, origin, path) for eco, name, version, origin, path in self.pins]
        denied = {(eco, name, version) for eco, name, version, origin, _ in pins if origin is False}
        # One entry that is private or local says what its name stands for here, at any version.
        names = {(eco, name) for eco, name, _, origin, _ in pins if origin is False or origin == lockfiles.LOCAL}
        unsettled = _unsettled(coverage)
        unread = sorted(self.included - self.python_read)
        for path in unread:
            coverage.skip("included requirements not read as requirements", path, incomplete=True)
        for ecosystem, name, version, origin, path in pins:
            if origin == lockfiles.LOCAL:
                continue
            if (ecosystem, name, version) in denied:
                allowed = False
            elif origin is True:
                allowed = True
            elif unsettled or (ecosystem, name) in names:
                allowed = False
            elif ecosystem == "PyPI":
                # A local label such as "+cpu" marks a build that PyPI does not accept.
                allowed = not (self.python_index or unread or name in self.python_own or "+" in version)
            elif ecosystem == "Go":
                allowed = not (self.go_private or "." not in name.split("/")[0] or _owner(name) in self.go_own or name in self.go_redirected)
            else:
                allowed = False
            if allowed:
                found.setdefault(ecosystem, {}).setdefault((name, version), path)
            else:
                withheld.add("%s@%s" % (name, version))
        for label in sorted(withheld):
            coverage.skip("locked version not sent to online checks, private or of unstated origin", label, incomplete=True)
        return found

    def read(self, source: Source) -> None:
        self._read_others(source)
        if source.name.endswith("npmrc"):
            for scope, url in NPMRC_REGISTRY.findall(source.text):
                self._registry(scope, url)
        elif source.name == ".yarnrc":
            for scope, url in YARN1_REGISTRY.findall(source.text):
                self._registry(scope, url)
        elif source.name in ("pnpm-workspace.yaml", "bunfig.toml"):
            for key, url in NAMED_REGISTRY.findall(source.text):
                self._registry("" if key in ("default", "registry", "url") else "@" + key.lstrip("@"), url)
        elif source.name == ".yarnrc.yml":
            server = YARNRC_DEFAULT.search(source.text)
            self.private_default |= bool(server and not PUBLIC_HOST.match(server.group(1)))
            for listed in YARNRC_SCOPES.finditer(source.text):
                scopes = _yarn_scopes(listed.group(1), source.text[listed.end() + 1 :])
                if scopes is None:
                    # Written in a way that is not read, so any name may belong elsewhere.
                    self.private_default = True
                else:
                    self.scopes.update(scopes)
        elif source.name == "package.json":
            data = load_json(source.text)
            if isinstance(data, dict) and isinstance(data.get("name"), str):
                self.local.add(data["name"])
            specs = dict(dependencies.declared(source))
            for name, spec in specs.items():
                if spec.startswith("npm:"):
                    self.declared.setdefault(dependencies.aliased(name, spec), source.path)
                # A version or tag has neither a protocol nor a path.
                elif ":" not in spec and "/" not in spec and not spec.startswith("."):
                    self.declared.setdefault(name, source.path)
            for name, spec in dependencies.redirects(source).items():
                if spec.startswith("npm:"):
                    self.declared.setdefault(dependencies.aliased(name, spec), source.path)
        for name, version, origin in lockfiles.entries(source):
            if isinstance(name, str):
                self.locked.append((name, version, origin, source.path))

    def _registry(self, scope: str, url: str) -> None:
        if not PUBLIC_PREFIX.match(url):
            if scope:
                self.scopes.add(scope)
            else:
                self.private_default = True

    def _scoped(self, name: str) -> bool:
        return name.startswith("@") and name.split("/")[0] in self.scopes

    def decide(self, coverage: Coverage) -> Tuple[Dict[str, str], Dict[Tuple[str, str], str]]:
        locked: Dict[Tuple[str, str], str] = {}
        public: Set[str] = set()
        private: Set[str] = set()
        # One entry with a private origin outweighs others that merely do not say.
        denied = {(name, str(version)) for name, version, origin, _ in self.locked if origin is False}
        for name, version, origin, path in self.locked:
            if origin is None and (name, str(version)) in denied:
                origin = False
            # An address on the public registry is proof; nothing in the target overrides it.
            allowed = origin is True or (origin is None and not (self.private_default or self._scoped(name) or name in self.local))
            if allowed and lockfiles.pinned(version):
                public.add(name)
                locked.setdefault((name, version), path)
            elif not allowed:
                private.add(name)
                if lockfiles.pinned(version):
                    coverage.skip("locked version not sent to online checks, private or of unstated origin", "%s@%s" % (name, version), incomplete=True)
        wanted: Dict[str, str] = {}
        for name, path in self.declared.items():
            if name in public:
                wanted[name] = path
            elif name in private or self._scoped(name) or self.private_default:
                coverage.skip("looks private, not sent to online checks", name, incomplete=True)
            elif name in self.local:
                coverage.skip("also the name of a local package, not sent to online checks", name, incomplete=True)
            else:
                wanted[name] = path
        return wanted, locked
