"""How files point at one another, for a reader who needs more than the one file with a finding.

Pointers are found by pattern, so a link says that one file names another, not that it is used.
"""
import posixpath
import re
import time
from typing import Callable, Dict, Iterable, Iterator, List, NamedTuple, Sequence, Set, Tuple

from . import follow
from .analyzers.triggers import LIFECYCLE
from .model import Source

# Strongest first: what a pointer amounts to.
RUNS, LOADS, NAMES = "runs it automatically", "loads it", "names it"
STRENGTH = (RUNS, LOADS, NAMES)
SCRIPT_CODE = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
IMPORTED = re.compile(r"(?:\brequire\s*\(\s*|\bimport\s*\(\s*|\bfrom\s+|\bimport\s+)[\"'](\.{1,2}(?:/[^\"'\n]{0,200})?)[\"']")
# Names after "import", on one line or inside brackets over several.
LIST = r"(\([\w, \t\r\n]{0,600}|[\w, \t]{0,200})"
RELATIVE = re.compile(r"^[ \t]*from[ \t]+(\.{1,3})([\w.]{0,120})[ \t]+import[ \t]*" + LIST, re.M)
FROM = re.compile(r"^[ \t]*from[ \t]+([A-Za-z_][\w.]{0,120})[ \t]+import[ \t]*" + LIST, re.M)
PLAIN = re.compile(r"^[ \t]*import[ \t]+([A-Za-z_][\w. \t,]{0,200})", re.M)
COMMENT = ("//", "#", "*", "/*")
NODE = re.compile(r"(?:^|[\s;&|\"])(?:node|bun|deno run|sh|bash|python3?)[ \t]+(?:-[\w=-]+[ \t]+){0,5}([\w./-]{1,200})")
AS_WRITTEN = ("",)
NODE_ENDINGS = ("", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".json", "/index.js", "/index.jsx", "/index.ts", "/index.tsx")
PYTHON_ENDINGS = (".py", "/__init__.py")
MOST_PER_FILE = 100
MOST_POINTERS = 50000
# Longer names than this are not followed, and candidates stop being collected past this many characters.
LONGEST_PATH = 600
MOST_CHARACTERS = 8 * 1024 * 1024
MOST_LINKS = 40
MOST_SECONDS = 20


class Link(NamedTuple):
    origin: str
    line: int
    target: str
    how: str


Pointer = Tuple[int, str, List[str], Tuple[str, ...]]


def _near(folder: str, name: str) -> List[str]:
    path = posixpath.normpath(posixpath.join(folder, name))
    if path.startswith(("../", "/")) or path == "..":
        return []
    return [""] if path == "." else [path]


def _imported(text: str) -> List[str]:
    return [part.split()[0] for part in text.strip("( \t\r\n").split(",")[:40] if part.split()]


def _commented(text: str, offset: int) -> bool:
    start = text.rfind("\n", max(offset - 400, 0), offset) + 1
    return text[start : offset + 1].lstrip().startswith(COMMENT)


def _pointers(source: Source, roots: Sequence[str]) -> Iterator[Pointer]:
    """(offset, kind, the places it could mean, endings to try) for everything a file points at."""
    text = source.text
    folder = posixpath.dirname(source.path)
    scripts = max(text.find('"scripts"'), 0) if source.name == "package.json" else 0
    run = list(follow.references(source)[: follow.MAX_REFERENCES])
    if source.name == "package.json":
        for stage in LIFECYCLE:
            at = text.find('"%s"' % stage, scripts)
            if at >= 0:
                end = text.find("\n", at)
                for match in NODE.finditer(text[at : end if end >= 0 else at + 2000][:2000]):
                    run.extend(_near(folder, match.group(1)))
    for path in dict.fromkeys(run):
        base = posixpath.basename(path)
        offset = text.find(base, scripts)
        yield max(offset, 0), RUNS, [path], NODE_ENDINGS
    name = source.code_name
    if name.endswith(SCRIPT_CODE):
        for match in IMPORTED.finditer(text):
            if not _commented(text, match.start()):
                places = _near(folder, match.group(1))
                # TypeScript is imported under the name of what it compiles to.
                places += [p[:-3] for p in places if p.endswith(".js")]
                yield match.start(), LOADS, places, NODE_ENDINGS
    elif name.endswith(".py"):
        def module(offset: int, dotted: str, bases: Sequence[str]):
            relative = dotted.replace(".", "/")
            return offset, LOADS, [p for base in bases for p in _near(base, relative or ".")], PYTHON_ENDINGS

        for match in RELATIVE.finditer(text):
            base = posixpath.join(folder, *([".."] * (len(match.group(1)) - 1)))
            if match.group(2):
                yield module(match.start(), match.group(2), [base])
            for word in _imported(match.group(3)):
                yield module(match.start(), posixpath.join(match.group(2), word).replace("/", "."), [base])
        bases = [folder, *roots]
        for match in FROM.finditer(text):
            yield module(match.start(), match.group(1), bases)
            for word in _imported(match.group(2)):
                yield module(match.start(), match.group(1) + "." + word, bases)
        for match in PLAIN.finditer(text):
            for word in _imported(match.group(1)):
                yield module(match.start(), word, bases)
    for match in follow.MENTION.finditer(text):
        yield match.start(), NAMES, [p for base in (folder, *roots) for p in _near(base, match.group(1))], AS_WRITTEN


def _roots(path: str) -> List[str]:
    """Where a name written from the top may start: the target itself, one folder in, and "src"."""
    top = path.split("/", 1)[0] + "/" if "/" in path else ""
    return list(dict.fromkeys(["", "src", top.rstrip("/"), top + "src"]))


def connect(sources: Callable[[], Iterable[Source]], seeds: Sequence[str], depth: int = 2) -> List[Link]:
    """Links within `depth` steps of the seed files, in either direction.

    `seeds` come most important first. They take turns, so that one file naming many others
    cannot use up the room another needs.
    """
    deadline = time.monotonic() + MOST_SECONDS
    paths: Set[str] = set()
    found: List[Tuple[str, int, str, List[str], Tuple[str, ...]]] = []
    room = MOST_CHARACTERS
    for source in sources():
        if time.monotonic() > deadline:
            break
        if len(source.path) > LONGEST_PATH:
            continue
        paths.add(source.path)
        if len(found) >= MOST_POINTERS or room <= 0:
            continue
        mine: List[Pointer] = []
        counts: Dict[str, int] = {}
        for pointer in _pointers(source, _roots(source.path)):
            counts[pointer[1]] = counts.get(pointer[1], 0) + 1
            if counts[pointer[1]] <= MOST_PER_FILE:
                mine.append(pointer)
            elif pointer[1] == NAMES:
                break
        line, position = 1, 0
        for offset, how, places, endings in sorted(mine, key=lambda pointer: pointer[0]):
            line += source.text.count("\n", position, offset)
            position = offset
            places = [p for p in dict.fromkeys(places) if len(p) <= LONGEST_PATH]
            room -= sum(map(len, places))
            found.append((source.path, line, how, places, endings))
    best: Dict[Tuple[str, str], Link] = {}
    for origin, line, how, places, endings in found:
        # The top of the target is written as "", where "/index.js" means "index.js".
        target = next((name for p in places for e in endings for name in [p + e if p else e.lstrip("/")] if name in paths), "")
        if not target or target == origin:
            continue
        known = best.get((origin, target))
        if known is None or STRENGTH.index(how) < STRENGTH.index(known.how):
            best[(origin, target)] = Link(origin, line, target, how)
    touching: Dict[str, List[Link]] = {}
    for link in sorted(best.values(), key=lambda link: (STRENGTH.index(link.how), link.origin, link.line)):
        touching.setdefault(link.origin, []).append(link)
        touching.setdefault(link.target, []).append(link)
    chosen: List[Link] = []
    seen: Set[Link] = set()
    reached = set(seeds)
    front = list(seeds)
    for _ in range(depth):
        further: List[str] = []
        waiting = [iter(touching.get(path, [])) for path in front]
        while waiting and len(chosen) < MOST_LINKS:
            for queue in list(waiting):
                link = next((candidate for candidate in queue if candidate not in seen), None)
                if link is None:
                    waiting.remove(queue)
                    continue
                if len(chosen) == MOST_LINKS:
                    break
                seen.add(link)
                chosen.append(link)
                for end in (link.origin, link.target):
                    if end not in reached:
                        reached.add(end)
                        further.append(end)
        front = further
    return chosen
