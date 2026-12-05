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

from lesus import cli  # noqa: E402
from lesus.model import printable  # noqa: E402

USAGE = 64


def prefix(target: str, workspace: str) -> str:
    """Where the paths of a report start, seen from the root of the repository, or nothing."""
    target = os.path.realpath(target)
    folder = target if os.path.isdir(target) else os.path.dirname(target)
    try:
        relative = os.path.relpath(folder, os.path.realpath(workspace))
    except ValueError:  # another drive on Windows
        return ""
    parts = relative.replace(os.sep, "/").split("/")
    return "" if parts[0] in (".", "..") else "".join(quote(p.encode("utf-8", errors="surrogateescape"), safe="") + "/" for p in parts)


def relocate(report: dict, start: str) -> dict:
    """A code host reads paths from the root of the repository, the scanner from the scanned path."""
    for run in report["runs"]:
        for result in run["results"]:
            for location in result["locations"]:
                artifact = location["physicalLocation"]["artifactLocation"]
                if not artifact["uri"].startswith("unsafe-path/"):
                    artifact["uri"] = start + artifact["uri"]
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
    folder = tempfile.mkdtemp(prefix="le-sus-", dir=environment.get("RUNNER_TEMP") or None)
    report = os.path.join(folder, "le-sus.sarif")
    try:
        # "--" so that a path is never read as an option.
        code = cli.main(["--format", "sarif", "--output", report, "--fail-on=" + threshold, "--", target])
    except SystemExit as stop:
        code = stop.code if isinstance(stop.code, int) else USAGE
    if os.path.isfile(report):
        with open(report, encoding="utf-8") as handle:
            data = relocate(json.load(handle), prefix(target, environment.get("GITHUB_WORKSPACE") or os.getcwd()))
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
