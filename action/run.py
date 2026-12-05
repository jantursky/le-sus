"""The scan of the GitHub Action. Run with `python3 -I`; the inputs come from the environment.

Nothing in the scanned path is imported, installed or run.
"""
import json
import os
import sys
import tempfile
from urllib.parse import quote

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "skills", "le-sus", "scripts"))

from lesus import cli, walker  # noqa: E402
from lesus.model import printable  # noqa: E402

USAGE = 64


def _encode(parts) -> str:
    return "/".join(quote(p.encode("utf-8", errors="surrogateescape"), safe="") for p in parts)


def _below(path: str, workspace: str) -> list:
    """The parts of `path` under the workspace, or nothing when it is the workspace or lies elsewhere."""
    try:
        relative = os.path.relpath(path, workspace)
    except ValueError:  # another drive on Windows
        return []
    parts = relative.replace(os.sep, "/").split("/")
    return [] if parts[0] in (".", "..") else parts


def linked(target: str, workspace: str) -> bool:
    """Whether a link stands at the target or on the way to it from the workspace. A change to the
    repository could point such a link at something quiet, and the job would pass."""
    full = os.path.abspath(target)
    parts = _below(full, os.path.abspath(workspace))
    if not parts:
        return os.path.islink(full)
    at = os.path.abspath(workspace)
    for part in parts:
        at = os.path.join(at, part)
        if os.path.islink(at):
            return True
    return False


def relocate(report: dict, target: str, workspace: str) -> dict:
    """A code host reads paths from the root of the repository, the scanner from the scanned path.

    In a scanned folder the paths are put below it. A scanned file is itself the only thing the
    repository holds: what was found inside it, as in an archive, is reported on it and named in the
    message, so that a name chosen inside cannot point at another file of the repository.
    """
    target, workspace = os.path.realpath(target), os.path.realpath(workspace)
    folder = os.path.isdir(target)
    parts = _below(target, workspace)
    if not parts and not folder:
        parts = [os.path.basename(target)]
    start = _encode(parts)
    name = _encode([os.path.basename(target)])
    whole = target.lower().endswith(walker.ARCHIVES)
    for run in report["runs"]:
        for result in run["results"]:
            for location in result["locations"]:
                place = location["physicalLocation"]
                artifact = place["artifactLocation"]
                if result["properties"].get("unsafePath"):
                    continue
                if folder:
                    artifact["uri"] = (start + "/" if start else "") + artifact["uri"]
                    continue
                inner = artifact["uri"]
                artifact["uri"] = start
                if whole or not (inner == name or inner.endswith("/" + name)):
                    place.pop("region", None)
                    result["message"]["text"] = "In %s: %s" % (inner, result["message"]["text"])
    return report


def _set(environment, name: str, value: str) -> None:
    path = environment.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("%s=%s\n" % (name, value))


def main(environment=os.environ) -> int:
    target = environment.get("LE_SUS_PATH") or "."
    threshold = environment.get("LE_SUS_FAIL_ON") or "high"
    if not os.path.exists(target):
        print("le-sus: no such path: %s" % printable(target, 400), file=sys.stderr)
        _set(environment, "exit-code", str(USAGE))
        return USAGE
    workspace = environment.get("GITHUB_WORKSPACE") or os.getcwd()
    if linked(target, workspace):
        print("le-sus: the path leads through a link, name what it points at: %s" % printable(target, 400), file=sys.stderr)
        _set(environment, "exit-code", str(USAGE))
        return USAGE
    folder = tempfile.mkdtemp(prefix="le-sus-", dir=environment.get("RUNNER_TEMP") or None)
    report = os.path.join(folder, "le-sus.sarif")
    try:
        # "--" so that a path is never read as an option.
        code = cli.main(["--format", "sarif", "--output", report, "--fail-on=" + threshold, "--", target])
    except SystemExit as stop:
        code = stop.code if isinstance(stop.code, int) else USAGE
    if os.path.isfile(report):
        with open(report, encoding="utf-8") as handle:
            data = relocate(json.load(handle), target, workspace)
        with open(report, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
        _set(environment, "sarif", report)
        run = data["runs"][0]
        counts = {}
        for result in run["results"]:
            level = result["properties"]["severity"]
            counts[level] = counts.get(level, 0) + 1
        found = ", ".join("%d %s" % (counts[s], s) for s in ("high", "medium", "low", "info") if s in counts) or "no findings"
        print("le-sus: %s (%s)" % (run["properties"]["verdict"], found))
    _set(environment, "exit-code", str(code))
    return code


if __name__ == "__main__":
    # The job fails in a later step, after the report is uploaded.
    main()
