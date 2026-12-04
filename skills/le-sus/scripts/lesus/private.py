"""Decides what online checks may name. Anything that looks private stays here."""
import re
from typing import Dict, List, Set, Tuple

from . import lockfiles
from .analyzers import dependencies
from .analyzers.common import load_json
from .model import Coverage, Source

PUBLIC_HOST = re.compile(r"^https://registry\.(?:npmjs\.org|yarnpkg\.com)/?$")
NPMRC_REGISTRY = re.compile(r"^[ \t]*(?:(@[\w.-]+):)?registry[ \t]*=[ \t]*[\"']?([^\s\"']+)", re.M)
YARNRC_DEFAULT = re.compile(r"^npmRegistryServer:[ \t]*[\"']?([^\s\"']+)", re.M)
YARNRC_SCOPES = re.compile(r"^npmScopes:[ \t\r]*\n((?:[ \t]+[^\n]*\n?)+)", re.M)
YARNRC_SCOPE = re.compile(r"^  [\"']?@?([\w.-]+)[\"']?:", re.M)
YARN1_REGISTRY = re.compile(r"^[ \t]*[\"']?(?:(@[\w.-]+):)?registry[\"']?[ \t]+[\"']([^\"'\s]+)", re.M)
# pnpm-workspace.yaml and bunfig.toml: a name or scope followed by an address.
NAMED_REGISTRY = re.compile(r"^[ \t]*[\"']?(@?[\w.-]+)[\"']?[ \t]*[:=][ \t]*(?:\{[^}\n]*?\burl[ \t]*=[ \t]*)?[\"']?(https?://[^\s\"'},]+)", re.M)
PUBLIC_PREFIX = re.compile(r"^https://registry\.(?:npmjs\.org|yarnpkg\.com)(?:/|$)")
SHOWN = 50


class Plan:
    """Collects names while the target is read; decides once everything has been seen."""

    def __init__(self) -> None:
        self.declared: Dict[str, str] = {}
        self.locked: List[Tuple[str, str, object, str]] = []
        self.local: Set[str] = set()
        self.scopes: Set[str] = set()
        self.private_default = False

    def read(self, source: Source) -> None:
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
            for block in YARNRC_SCOPES.findall(source.text):
                self.scopes.update("@" + s for s in YARNRC_SCOPE.findall(block))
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
