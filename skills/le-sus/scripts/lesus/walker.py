"""Reads a file, folder or archive into memory without writing or following links."""
import bz2
import gzip
import hashlib
import io
import lzma
import os
import posixpath
import re
import stat
import tarfile
import zipfile
import zlib
from typing import Dict, Iterable, Iterator, List

from . import formats
from .model import FULL_TEXT, LOCKFILES, Coverage, Finding, Source

MAX_FILE = FULL_TEXT
MAX_LOCKFILE = 20 * 1024 * 1024
MAX_TOTAL = 200 * 1024 * 1024
MAX_FILES = 20000
MEDIA = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"wOFF", b"wOF2", b"\x00\x00\x01\x00", b"\x00\x01\x00\x00", b"OTTO", b"\x00\x00\x00\x01Bud1")
EXECUTABLE = (b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\x00asm")
COMPILED = (".pyc", ".pyo", ".exe", ".dll", ".so", ".dylib", ".node", ".wasm", ".class", ".jar", ".msi", ".msp", ".scr")
TEXT = (".rs", ".go", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".py", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".rb", ".php", ".vbs", ".vba", ".hta", ".svg",
        ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".md", ".mdx", ".txt", ".html", ".css", ".env", "npmrc")
SKIPPED_DIRS = {"node_modules", ".venv", "venv", "__pycache__", ".next", ".codegraph"}
# Python wheels and eggs are zip files under another name.
ZIPS = (".zip", ".whl", ".egg")
ARCHIVES = ZIPS + (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")
DAMAGED = (OSError, EOFError, ValueError, NotImplementedError, RuntimeError, RecursionError, zipfile.BadZipFile, tarfile.TarError,
           zlib.error, lzma.LZMAError)
# The most read for one tar member and the furthest position allowed inside a decompressed tar.
MAX_READ = formats.MAX_BINARY + MAX_FILE
MAX_STREAM = 1024 * 1024 * 1024
COMPRESSION = ((b"\x1f\x8b", gzip.open), (b"BZh", bz2.open), (b"\xfd7zXZ\x00", lzma.open))
# Strings that have no business inside an image or a font.
DRESSED = re.compile(rb"^#!/|\beval\(|\brequire\(['\"]|child_process|\bimport (?:os|subprocess)\b|process\.env|\bfetch\(")
SCRIPTLIKE = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".py", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".rb", ".php")
# What git itself keeps at the top of its directory.
GIT_OWN = re.compile(r"^(?:HEAD|config|description|index|packed-refs|shallow|gc\.log|gc\.pid|[A-Z_]+_HEAD|[A-Z_]+MSG|MERGE_\w+|AUTO_MERGE|sharedindex\.\w+|\w*\.lock|gitk\.cache|\.DS_Store)$")
GIT_HEAD = re.compile(rb"^(?:ref: |[0-9a-f]{40})")


def limit(name: str) -> int:
    """The largest file of this name that is read."""
    lower = name.lower()
    if lower.endswith(formats.LARGE):
        return formats.MAX_BINARY
    return MAX_LOCKFILE if _lockfile(lower) else MAX_FILE


def _lockfile(path: str) -> bool:
    return path.lower().replace("\\", "/").rsplit("/", 1)[-1] in LOCKFILES


def too_large(name: str) -> str:
    return "larger than %d MiB" % (limit(name) // 1024 // 1024)


class Disk:
    """Folders as the operating system has them."""

    join = staticmethod(os.path.join)

    @staticmethod
    def relpath(path: str, start: str) -> str:
        return os.path.relpath(path, start).replace(os.sep, "/")

    walk = staticmethod(os.walk)
    lstat = staticmethod(os.lstat)
    islink = staticmethod(os.path.islink)
    isdir = staticmethod(os.path.isdir)
    isfile = staticmethod(os.path.isfile)
    lexists = staticmethod(os.path.lexists)
    listdir = staticmethod(os.listdir)
    realpath = staticmethod(os.path.realpath)

    @staticmethod
    def open(path: str):
        return open(path, "rb")


class Memory:
    """A folder that exists only here, for files that must never be written under names someone else chose.

    Names are kept exactly, so two that differ only in spelling stay two on every machine.
    """

    # Always slash separated, so no name means something to the machine doing the reading.
    root = "/le-sus-memory"
    join = staticmethod(posixpath.join)
    relpath = staticmethod(posixpath.relpath)

    class _Info:
        def __init__(self, mode: int, size: int) -> None:
            self.st_mode, self.st_size = mode, size

    def __init__(self, files: Dict[str, bytes], folders: Iterable[str] = ()) -> None:
        self.files = files
        self.tree: Dict[str, tuple] = {"": (set(), set())}
        for folder in folders:
            self._folder(folder)
        for path in files:
            parent, _, name = path.rpartition("/")
            self._folder(parent)[1].add(name)

    def _folder(self, path: str) -> tuple:
        missing = []
        while path not in self.tree:
            missing.append(path)
            path = path.rpartition("/")[0]
        for child in reversed(missing):
            parent, _, name = child.rpartition("/")
            self.tree[parent][0].add(name)
            self.tree[child] = (set(), set())
        return self.tree[missing[0] if missing else path]

    def _key(self, path: str) -> str:
        path = posixpath.normpath(path)
        if path != self.root and not path.startswith(self.root + "/"):
            return ".."
        return path[len(self.root) :].strip("/")

    def walk(self, top: str, onerror=None):
        stack = [top]
        while stack:
            current = stack.pop()
            entry = self.tree.get(self._key(current))
            if entry is None:
                continue
            dirs, files = sorted(entry[0]), sorted(entry[1])
            yield current, dirs, files
            stack.extend(self.join(current, name) for name in reversed(dirs))

    def isfile(self, path: str) -> bool:
        return self._key(path) in self.files

    def isdir(self, path: str) -> bool:
        return self._key(path) in self.tree

    def lexists(self, path: str) -> bool:
        return self.isfile(path) or self.isdir(path)

    def islink(self, path: str) -> bool:
        return False

    def realpath(self, path: str) -> str:
        return posixpath.normpath(path)

    def listdir(self, path: str) -> List[str]:
        dirs, files = self.tree.get(self._key(path), (set(), set()))
        return sorted(dirs | files)

    def lstat(self, path: str):
        if self.isfile(path):
            return self._Info(stat.S_IFREG, len(self.files[self._key(path)]))
        if self.isdir(path):
            return self._Info(stat.S_IFDIR, 0)
        raise FileNotFoundError(path)

    def open(self, path: str):
        return io.BytesIO(self.files[self._key(path)])


DISK = Disk()


class Budget:
    def __init__(self, notes: List[Finding], fs=DISK) -> None:
        self.fs = fs
        self.notes = notes
        self.bytes = 0
        self.files = 0

    def take(self, size: int) -> bool:
        self.bytes += size
        self.files += 1
        return self.bytes <= MAX_TOTAL and self.files <= MAX_FILES


def walk(target: str, coverage: Coverage, notes: List[Finding], fs=DISK) -> Iterator[Source]:
    """Yield the text of a target. Observations made while reading go into `notes`."""
    budget = Budget(notes, fs)
    if fs.isdir(target):
        yield from _folder(target, coverage, budget)
    elif target.lower().endswith(ARCHIVES):
        yield from _archive(target, coverage, budget)
    else:
        # Keep a dot-folder parent, because some rules depend on it (.vscode/tasks.json).
        parent, name = os.path.split(os.path.abspath(target))
        folder = os.path.basename(parent)
        yield from _file(target, folder + "/" + name if folder.startswith(".") else name, coverage, budget)


def exists_inside(root: str, relative: str, fs=DISK) -> bool:
    full = fs.join(root, relative)
    return fs.isfile(full) and _within(root, full, fs)


def read_inside(root: str, relative: str, coverage: Coverage, notes: List[Finding], fs=DISK) -> Iterator[Source]:
    """Read one file of a folder target, even from a skipped directory, never leaving the folder."""
    full = fs.join(root, relative)
    if exists_inside(root, relative, fs):
        yield from _file(fs.realpath(full), relative, coverage, Budget(notes, fs))


def _within(root: str, path: str, fs=DISK) -> bool:
    base = fs.realpath(root)
    return fs.realpath(path).startswith(fs.join(base, ""))


def _encoding(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "utf-16"
    head = data[:4096]
    half = len(head) // 2
    if half >= 4:
        even, odd = head[0::2].count(0), head[1::2].count(0)
        if odd > half * 0.6 and even < half * 0.1:
            return "utf-16-le"
        if even > half * 0.6 and odd < half * 0.1:
            return "utf-16-be"
    return "utf-8-sig"


def _text(data: bytes, encoding: str) -> str:
    return data.decode(encoding, errors="replace").replace("\x00", " ")


def _remembering(sources: Iterable[Source], data: bytes, path: str, coverage: Coverage, notes: List[Finding]) -> Iterator[Source]:
    """Records, under every path that came out of these bytes, that it rests on them. Parts of documents and
    pictures have paths of their own, and no path is ever traced back to its file by its spelling."""
    content = hashlib.sha256(data).hexdigest()
    paths = {path: None}
    before = len(notes)
    for source in sources:
        paths[source.path] = None
        yield source
    paths.update((note.path, None) for note in notes[before:])
    for found in paths:
        coverage.remember(found, content)


def _decode(data: bytes, path: str, coverage: Coverage, notes: List[Finding]) -> Iterator[Source]:
    yield from _remembering(_decoded(data, path, coverage, notes), data, path, coverage, notes)


def _decoded(data: bytes, path: str, coverage: Coverage, notes: List[Finding]) -> Iterator[Source]:
    lower = path.lower()
    encoding = _encoding(data)
    if lower.endswith(COMPILED) or data.startswith(EXECUTABLE):
        notes.append(Finding("LS111", "medium", "Compiled or executable file that cannot be reviewed", path))
        coverage.skip("compiled or executable, not analyzed", path, incomplete=True)
        return
    found = formats.kind(data, path)
    # Whether the name says what the content is. Under any other name the file is also treated as before,
    # since a first line that imitates a format must not take a script out of the text analysis.
    own = bool(found) and lower.endswith(formats.NAMES[found])
    if found:
        yield from formats.inspect(found, data, path, coverage, notes)
        if own and (found in ("ooxml", "ole") or (found in ("pdf", "rtf") and b"\x00" in data)):
            return
    if len(data) > (MAX_LOCKFILE if _lockfile(path) else MAX_FILE):
        if own and found in ("pdf", "rtf"):
            coverage.skip("larger than 2 MiB, structure read but not the plain text", path, incomplete=found == "rtf")
        elif own and found == "image" and not DRESSED.search(data):
            coverage.skip("image or font, pixels not analyzed", path)
        else:
            coverage.skip("%s as text, not analyzed" % too_large(path if _lockfile(path) else ""), path, incomplete=True)
        return
    if (data.startswith(MEDIA) or (own and found == "image")) and not lower.endswith(TEXT) and DRESSED.search(data):
        notes.append(Finding("LS114", "medium", "Image or font file contains code", path))
        coverage.analyzed += 1
        # Analyze it as the script it can be run as.
        yield Source(path + "#as-code.js", _text(data, "utf-8"))
        return
    if encoding == "utf-8-sig" and b"\x00" in data:
        if lower.endswith(TEXT):
            notes.append(Finding("LS110", "medium", "NUL bytes in a text file", path))
        elif data.startswith(MEDIA) or (own and found == "image"):
            coverage.skip("image or font, pixels not analyzed", path)
            return
        else:
            coverage.skip("binary, not analyzed", path, incomplete=True)
            return
    if own and found == "image":
        # A picture without a single zero byte is still a picture.
        coverage.skip("image or font, pixels not analyzed", path)
        return
    if len(data) > MAX_FILE and _lockfile(path):
        coverage.skip("lockfile larger than 2 MiB, read for dependencies and credentials only", path)
    if not (own and found == "pdf"):
        coverage.analyzed += 1
    yield Source(path, _text(data, encoding))
    if encoding in ("utf-16-le", "utf-16-be"):
        # Guessed, not declared. Interpreters may read these bytes as UTF-8, so look both ways.
        notes.append(Finding("LS110", "medium", "NUL bytes in a text file", path))
        yield Source(path, _text(data, "utf-8"))


def _file(full: str, shown: str, coverage: Coverage, budget: Budget) -> Iterator[Source]:
    fs = budget.fs
    try:
        info = fs.lstat(full)
        if stat.S_ISLNK(info.st_mode):
            coverage.skip("symbolic link, not followed", shown, incomplete=True)
        elif not stat.S_ISREG(info.st_mode):
            coverage.skip("special file", shown, incomplete=True)
        elif info.st_size > limit(shown):
            coverage.skip(too_large(shown), shown, incomplete=True)
        elif not budget.take(info.st_size):
            coverage.skip("scan limit reached", shown, incomplete=True)
        else:
            with fs.open(full) as handle:
                yield from _decode(handle.read(limit(shown)), shown, coverage, budget.notes)
    except OSError:
        coverage.skip("unreadable", shown, incomplete=True)


def _folder(root: str, coverage: Coverage, budget: Budget) -> Iterator[Source]:
    fs = budget.fs

    def failed(error: OSError) -> None:
        coverage.skip("unreadable", fs.relpath(error.filename or root, root), incomplete=True)

    for current, dirs, files in fs.walk(root, onerror=failed):
        relative = fs.relpath(current, root)
        prefix = "" if relative == "." else relative + "/"
        if ".git" in dirs and (current == root or _has_head(fs.join(current, ".git"), fs)):
            dirs.remove(".git")
            yield from _git(fs.join(current, ".git"), prefix + ".git/", coverage, budget)
        if "HEAD" in files and "config" in files and "objects" in dirs and _has_head(current, fs):
            # A bare repository under any name: git honours its config and hooks too.
            yield from _git(current, prefix + "[bare]/.git/", coverage, budget, bare=True)
            yield from _planted(fs.join(current, "objects"), prefix + "objects/", coverage, budget)
            dirs[:] = [d for d in dirs if d not in ("objects", "hooks")]
            files = [f for f in files if f != "config"]
        for name in sorted(dirs):
            full = fs.join(current, name)
            if fs.islink(full):
                coverage.skip("symbolic link, not followed", prefix + name, incomplete=not _within(root, full, fs))
            elif name in SKIPPED_DIRS:
                coverage.skip("dependency or build folder, not analyzed", prefix + name + "/", incomplete=True)
        dirs[:] = sorted(d for d in dirs if d not in SKIPPED_DIRS)
        for name in sorted(files):
            full = fs.join(current, name)
            if fs.islink(full):
                coverage.skip("symbolic link, not followed", prefix + name, incomplete=not _within(root, full, fs))
            else:
                yield from _file(full, prefix + name, coverage, budget)


def _has_head(git: str, fs=DISK) -> bool:
    head = fs.join(git, "HEAD")
    try:
        if not stat.S_ISREG(fs.lstat(head).st_mode):
            return False
        with fs.open(head) as handle:
            return bool(GIT_HEAD.match(handle.read(100)))
    except OSError:
        return False


def _planted(folder: str, prefix: str, coverage: Coverage, budget: Budget, top: bool = False) -> Iterator[Source]:
    """Scripts have no reason to sit among git's own files, and code can load them from there."""
    fs = budget.fs
    if fs.islink(folder):
        return
    for current, dirs, files in fs.walk(folder):
        relative = fs.relpath(current, folder)
        shown = prefix + ("" if relative == "." else relative + "/")
        if top and relative == ".":
            # Hooks and modules are read on their own; ref and log names may look like file names.
            dirs[:] = [d for d in dirs if d not in ("hooks", "modules", "refs", "logs", "worktrees", "rr-cache")]
        for name in sorted(files):
            script = name.lower().endswith(SCRIPTLIKE + COMPILED)
            if script:
                budget.notes.append(Finding("LS314", "medium", "Script stored inside a git directory, where git keeps none", shown + name))
            # Unknown files at the top are read too, since code can load them without an extension.
            if script or (top and relative == "." and not GIT_OWN.match(name)):
                yield from _file(fs.join(current, name), shown + name, coverage, budget)


def _git(git: str, prefix: str, coverage: Coverage, budget: Budget, bare: bool = False) -> Iterator[Source]:
    """Only the parts of a git directory that can run commands."""
    fs = budget.fs
    if fs.islink(git) or fs.isfile(git):
        yield from _file(git, prefix.rstrip("/"), coverage, budget)
        return
    if not bare:
        yield from _planted(git, prefix, coverage, budget, top=True)
    stack = [(git, prefix)]
    while stack:
        folder, shown = stack.pop()
        for name in ("config", "config.worktree", "commondir"):
            # A linked worktree has a commondir of its own; only the top one is odd.
            path = fs.join(folder, name)
            if fs.lexists(path):
                yield from _file(path, shown + name, coverage, budget)
        for name in ("hooks", "modules", "worktrees"):
            if fs.islink(fs.join(folder, name)):
                budget.notes.append(Finding("LS315", "medium", "Git takes configuration or hooks from elsewhere", shown + name))
                coverage.skip("symbolic link, not followed", shown + name, incomplete=True)
        worktrees = fs.join(folder, "worktrees")
        if fs.isdir(worktrees) and not fs.islink(worktrees):
            try:
                linked = sorted(fs.listdir(worktrees))
            except OSError:
                coverage.skip("unreadable", shown + "worktrees/", incomplete=True)
                linked = []
            for name in linked:
                path = fs.join(worktrees, name, "config.worktree")
                if fs.lexists(path):
                    yield from _file(path, shown + "worktrees/" + name + "/config.worktree", coverage, budget)
        hooks = fs.join(folder, "hooks")
        if fs.isdir(hooks) and not fs.islink(hooks):
            try:
                names = sorted(fs.listdir(hooks))
            except OSError:
                coverage.skip("unreadable", shown + "hooks/", incomplete=True)
                names = []
            for name in names:
                if not name.endswith(".sample"):
                    yield from _file(fs.join(hooks, name), shown + "hooks/" + name, coverage, budget)
        modules = fs.join(folder, "modules")
        if fs.isdir(modules) and not fs.islink(modules):
            for current, dirs, files in fs.walk(modules):
                if "config" in files or "hooks" in dirs:
                    dirs[:] = []
                    stack.append((current, shown + fs.relpath(current, folder) + "/"))
    coverage.skip("git history and objects, not analyzed", prefix)


def _archive(target: str, coverage: Coverage, budget: Budget) -> Iterator[Source]:
    try:
        if target.lower().endswith(ZIPS):
            with zipfile.ZipFile(target) as archive:
                if formats.office.has_layout(archive.namelist()) and os.path.getsize(target) <= formats.MAX_BINARY:
                    with open(target, "rb") as handle:
                        data = handle.read()
                    name = os.path.basename(target)
                    yield from _remembering(formats.inspect("ooxml", data, name, coverage, budget.notes), data, name, coverage, budget.notes)
                for item in archive.infolist():
                    if not item.is_dir():
                        yield from _member(item.filename, item.file_size, lambda: archive.open(item), coverage, budget)
        else:
            yield from _tar(target, coverage, budget)
    except DAMAGED:
        coverage.skip("damaged or unsupported archive", os.path.basename(target), incomplete=True)


class _Bounded:
    """A decompressed stream that refuses the reads a hostile header can ask for."""

    def __init__(self, raw) -> None:
        self.raw = raw
        # Bytes read since the last member; some Python versions read big headers in pieces.
        self.used = 0
        # Raised only while the data of a lockfile is taken out; headers never get more.
        self.most = MAX_READ

    def read(self, size: int = -1) -> bytes:
        if size < 0 or self.used + size > self.most:
            raise OSError("archive asks for too much at once")
        self.used += size
        return self.raw.read(size)

    def seek(self, position: int, whence: int = 0) -> int:
        if whence != 0 or position > MAX_STREAM:
            raise OSError("archive is too large to walk")
        return self.raw.seek(position)

    def tell(self) -> int:
        return self.raw.tell()


def _tar(target: str, coverage: Coverage, budget: Budget) -> Iterator[Source]:
    with open(target, "rb") as handle:
        magic = handle.read(6)
    opener = next((o for m, o in COMPRESSION if magic.startswith(m)), open)
    with opener(target, "rb") as raw:
        stream = _Bounded(raw)
        with tarfile.open(fileobj=stream, mode="r:") as archive:
            for item in archive:
                stream.used = 0
                if item.isfile():
                    if _lockfile(item.name):
                        stream.most = MAX_LOCKFILE + MAX_FILE
                    yield from _member(item.name, item.size, lambda: archive.extractfile(item), coverage, budget)
                elif not item.isdir():
                    coverage.skip("link or special archive entry", item.name, incomplete=True)
                stream.used = 0
                stream.most = MAX_READ
            # tarfile stops quietly at a bad header; after a real end there is only padding.
            stream.seek(archive.offset)
            while True:
                stream.used = 0
                rest = stream.read(65536)
                if rest.strip(b"\x00"):
                    coverage.skip("data after a damaged archive header", os.path.basename(target), incomplete=True)
                if not rest or rest.strip(b"\x00"):
                    break
                if stream.tell() > archive.offset + MAX_READ:
                    coverage.skip("long padding at the end of the archive", os.path.basename(target), incomplete=True)
                    break


def _member(name, size, opener, coverage: Coverage, budget: Budget) -> Iterator[Source]:
    name = name.replace("\\", "/")
    while name.startswith("./"):
        name = name[2:]
    if name.startswith("/") or ".." in name.split("/"):
        coverage.skip("archive entry escapes its folder", name, incomplete=True)
    if size > limit(name):
        coverage.skip(too_large(name), name, incomplete=True)
    elif not budget.take(size):
        coverage.skip("scan limit reached", name, incomplete=True)
    elif name.lower().endswith(ARCHIVES):
        coverage.skip("nested archive, not analyzed", name, incomplete=True)
    else:
        try:
            with opener() as handle:
                data: bytes = handle.read(limit(name))
        except DAMAGED:
            coverage.skip("encrypted or damaged archive entry", name, incomplete=True)
            return
        yield from _decode(data, name, coverage, budget.notes)
