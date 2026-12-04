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
LOCAL_SPECS = ("workspace:", "link:", "portal:", "file:", "patch:")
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
                if not PUBLIC_HOST.match(url):
                    if scope:
                        self.scopes.add(scope)
                    else:
                        self.private_default = True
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
                elif not spec.startswith(LOCAL_SPECS) and not dependencies.REMOTE.match(spec):
                    self.declared.setdefault(name, source.path)
            for name, spec in dependencies.redirects(source).items():
                if spec.startswith("npm:"):
                    self.declared.setdefault(dependencies.aliased(name, spec), source.path)
        for name, version, origin in lockfiles.entries(source):
            if isinstance(name, str):
                self.locked.append((name, version, origin, source.path))

    def _scoped(self, name: str) -> bool:
        return name.startswith("@") and name.split("/")[0] in self.scopes

    def decide(self, coverage: Coverage) -> Tuple[Dict[str, str], Dict[Tuple[str, str], str]]:
        locked: Dict[Tuple[str, str], str] = {}
        public: Set[str] = set()
        private: Set[str] = set()
        for name, version, origin, path in self.locked:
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
