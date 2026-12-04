"""Reads a file, folder or archive into memory without writing or following links."""
import lzma
import os
import stat
import tarfile
import zipfile
import zlib
from typing import Iterator, List

from .model import Coverage, Finding, Source

MAX_FILE = 2 * 1024 * 1024
MAX_TOTAL = 200 * 1024 * 1024
MAX_FILES = 20000
MEDIA = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"wOFF", b"wOF2", b"\x00\x00\x01\x00", b"\x00\x01\x00\x00", b"OTTO", b"\x00\x00\x00\x01Bud1")
EXECUTABLE = (b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\x00asm")
COMPILED = (".pyc", ".pyo", ".exe", ".dll", ".so", ".dylib", ".node", ".wasm", ".class", ".jar")
TEXT = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".rb", ".php",
        ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".md", ".mdx", ".txt", ".html", ".css", ".env", "npmrc")
SKIPPED_DIRS = {"node_modules", ".venv", "venv", "__pycache__", ".next", ".codegraph"}
ARCHIVES = (".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")
DAMAGED = (OSError, EOFError, zipfile.BadZipFile, tarfile.TarError, zlib.error, lzma.LZMAError)


class Budget:
    def __init__(self, notes: List[Finding]) -> None:
        self.notes = notes
        self.bytes = 0
        self.files = 0

    def take(self, size: int) -> bool:
        self.bytes += size
        self.files += 1
        return self.bytes <= MAX_TOTAL and self.files <= MAX_FILES


def walk(target: str, coverage: Coverage, notes: List[Finding]) -> Iterator[Source]:
    """Yield the text of a target. Observations made while reading go into `notes`."""
    budget = Budget(notes)
    if os.path.isdir(target):
        yield from _folder(target, coverage, budget)
    elif target.lower().endswith(ARCHIVES):
        yield from _archive(target, coverage, budget)
    else:
        # Keep a dot-folder parent, because some rules depend on it (.vscode/tasks.json).
        parent, name = os.path.split(os.path.abspath(target))
        folder = os.path.basename(parent)
        yield from _file(target, folder + "/" + name if folder.startswith(".") else name, coverage, budget)


def exists_inside(root: str, relative: str) -> bool:
    full = os.path.join(root, relative)
    return os.path.isfile(full) and _within(root, full)


def read_inside(root: str, relative: str, coverage: Coverage, notes: List[Finding]) -> Iterator[Source]:
    """Read one file of a folder target, even from a skipped directory, never leaving the folder."""
    full = os.path.join(root, relative)
    if exists_inside(root, relative):
        yield from _file(os.path.realpath(full), relative, coverage, Budget(notes))


def _within(root: str, path: str) -> bool:
    base = os.path.realpath(root)
    return os.path.realpath(path).startswith(os.path.join(base, ""))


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


def _decode(data: bytes, path: str, coverage: Coverage, notes: List[Finding]) -> Iterator[Source]:
    lower = path.lower()
    encoding = _encoding(data)
    if lower.endswith(COMPILED) or data.startswith(EXECUTABLE):
        notes.append(Finding("LS111", "medium", "Compiled or executable file that cannot be reviewed", path))
        coverage.skip("compiled or executable, not analyzed", path, incomplete=True)
        return
    if encoding == "utf-8-sig" and b"\x00" in data:
        if lower.endswith(TEXT):
            notes.append(Finding("LS110", "medium", "NUL bytes in a text file", path))
        elif data.startswith(MEDIA):
            coverage.skip("image or font, not analyzed", path)
            return
        else:
            coverage.skip("binary, not analyzed", path, incomplete=True)
            return
    coverage.analyzed += 1
    yield Source(path, data.decode(encoding, errors="replace").replace("\x00", " "))


def _file(full: str, shown: str, coverage: Coverage, budget: Budget) -> Iterator[Source]:
    try:
        info = os.lstat(full)
        if stat.S_ISLNK(info.st_mode):
            coverage.skip("symbolic link, not followed", shown, incomplete=True)
        elif not stat.S_ISREG(info.st_mode):
            coverage.skip("special file", shown, incomplete=True)
        elif info.st_size > MAX_FILE:
            coverage.skip("larger than 2 MiB", shown, incomplete=True)
        elif not budget.take(info.st_size):
            coverage.skip("scan limit reached", shown, incomplete=True)
        else:
            with open(full, "rb") as handle:
                yield from _decode(handle.read(MAX_FILE), shown, coverage, budget.notes)
    except OSError:
        coverage.skip("unreadable", shown, incomplete=True)


def _folder(root: str, coverage: Coverage, budget: Budget) -> Iterator[Source]:
    def failed(error: OSError) -> None:
        coverage.skip("unreadable", os.path.relpath(error.filename or root, root), incomplete=True)

    for current, dirs, files in os.walk(root, onerror=failed):
        relative = os.path.relpath(current, root).replace(os.sep, "/")
        prefix = "" if relative == "." else relative + "/"
        if ".git" in dirs:
            dirs.remove(".git")
            yield from _git(os.path.join(current, ".git"), prefix + ".git/", coverage, budget)
        if "HEAD" in files and "config" in files and "objects" in dirs:
            # A bare repository under any name: git honours its config and hooks too.
            yield from _git(current, prefix + "[bare]/.git/", coverage, budget)
            dirs[:] = [d for d in dirs if d not in ("objects", "hooks")]
            files = [f for f in files if f != "config"]
        for name in sorted(dirs):
            full = os.path.join(current, name)
            if os.path.islink(full):
                coverage.skip("symbolic link, not followed", prefix + name, incomplete=not _within(root, full))
            elif name in SKIPPED_DIRS:
                coverage.skip("dependency or build folder, not analyzed", prefix + name + "/", incomplete=True)
        dirs[:] = sorted(d for d in dirs if d not in SKIPPED_DIRS)
        for name in sorted(files):
            full = os.path.join(current, name)
            if os.path.islink(full):
                coverage.skip("symbolic link, not followed", prefix + name, incomplete=not _within(root, full))
            else:
                yield from _file(full, prefix + name, coverage, budget)


def _git(git: str, prefix: str, coverage: Coverage, budget: Budget) -> Iterator[Source]:
    """Only the parts of a git directory that can run commands."""
    if os.path.islink(git) or os.path.isfile(git):
        yield from _file(git, prefix.rstrip("/"), coverage, budget)
        return
    stack = [(git, prefix)]
    while stack:
        folder, shown = stack.pop()
        config = os.path.join(folder, "config")
        if os.path.lexists(config):
            yield from _file(config, shown + "config", coverage, budget)
        hooks = os.path.join(folder, "hooks")
        if os.path.isdir(hooks) and not os.path.islink(hooks):
            for name in sorted(os.listdir(hooks)):
                if not name.endswith(".sample"):
                    yield from _file(os.path.join(hooks, name), shown + "hooks/" + name, coverage, budget)
        modules = os.path.join(folder, "modules")
        if os.path.isdir(modules) and not os.path.islink(modules):
            for current, dirs, files in os.walk(modules):
                if "config" in files or "hooks" in dirs:
                    dirs[:] = []
                    stack.append((current, shown + os.path.relpath(current, folder).replace(os.sep, "/") + "/"))
    coverage.skip("git history and objects, not analyzed", prefix)


def _archive(target: str, coverage: Coverage, budget: Budget) -> Iterator[Source]:
    try:
        if target.lower().endswith(".zip"):
            with zipfile.ZipFile(target) as archive:
                for item in archive.infolist():
                    if not item.is_dir():
                        yield from _member(item.filename, item.file_size, lambda: archive.open(item), coverage, budget)
        else:
            with tarfile.open(target) as archive:
                for item in archive:
                    if item.isfile():
                        yield from _member(item.name, item.size, lambda: archive.extractfile(item), coverage, budget)
                    elif not item.isdir():
                        coverage.skip("link or special archive entry", item.name, incomplete=True)
    except DAMAGED:
        coverage.skip("damaged or unsupported archive", os.path.basename(target), incomplete=True)


def _member(name, size, opener, coverage: Coverage, budget: Budget) -> Iterator[Source]:
    name = name.replace("\\", "/")
    if name.startswith("/") or ".." in name.split("/"):
        coverage.skip("archive entry escapes its folder", name, incomplete=True)
    if size > MAX_FILE:
        coverage.skip("larger than 2 MiB", name, incomplete=True)
    elif not budget.take(size):
        coverage.skip("scan limit reached", name, incomplete=True)
    elif name.lower().endswith(ARCHIVES):
        coverage.skip("nested archive, not analyzed", name, incomplete=True)
    else:
        try:
            with opener() as handle:
                data: bytes = handle.read(MAX_FILE)
        except DAMAGED + (RuntimeError, NotImplementedError):
            coverage.skip("encrypted or damaged archive entry", name, incomplete=True)
            return
        yield from _decode(data, name, coverage, budget.notes)
