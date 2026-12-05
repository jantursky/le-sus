"""Times the analysis of published packages from local copies and writes what it found.

    python3 tests/measure.py CACHE OUT pypi:numpy@2.5.5 pypi:django@6.1.4 [--scripts DIR] [--profile]

The first run downloads into CACHE; later runs read only from it. Registry and advisory lookups are
answered with nothing, so two runs over the same cache give the same output. `--scripts` points at
the scripts folder of another version of the scanner, to compare. Not part of the test suite.
"""
import argparse
import cProfile
import dataclasses
import hashlib
import json
import os
import pstats
import sys
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "skills", "le-sus", "scripts")
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("cache")
    parser.add_argument("out")
    parser.add_argument("targets", nargs="+")
    parser.add_argument("--scripts", default=SCRIPTS)
    parser.add_argument("--profile", action="store_true")
    options = parser.parse_args()
    sys.path.insert(0, os.path.abspath(options.scripts))
    from lesus import cli, package

    # A busy machine must not cut a run short, or two runs would not cover the same files.
    cli.MAX_SECONDS = package.MAX_SECONDS = 10 ** 9

    os.makedirs(options.cache, exist_ok=True)
    os.makedirs(options.out, exist_ok=True)

    def cached(url: str, limit: int) -> bytes:
        path = os.path.join(options.cache, hashlib.sha256(url.encode()).hexdigest())
        if not os.path.exists(path):
            data = package.download(url, limit)
            with open(path, "wb") as handle:
                handle.write(data)
        with open(path, "rb") as handle:
            return handle.read()

    def nothing(*_):
        return {}

    for target in options.targets:
        spec = package.parse(target)
        metadata = json.loads(cached(package.metadata_url(spec), package.MAX_METADATA))
        planned = package.plan(spec, metadata, "", NOW)
        files = {url: cached(url, package.MAX_ARTIFACT) for url in planned.downloads()}
        profile = cProfile.Profile() if options.profile else None
        if profile:
            profile.enable()
        started, busy = time.monotonic(), time.process_time()
        findings, coverage, summary = package.examine(planned, files, {}, nothing, nothing, NOW)
        seconds, used = time.monotonic() - started, time.process_time() - busy
        if profile:
            profile.disable()
            pstats.Stats(profile).strip_dirs().sort_stats("tottime").print_stats(15)
        found = sorted((dataclasses.asdict(f) for f in findings), key=lambda f: json.dumps(f, sort_keys=True))
        covered = dataclasses.asdict(coverage)
        covered = {k: _stable(v) for k, v in covered.items()}
        name = target.replace(":", "-").replace("/", "-")
        with open(os.path.join(options.out, name + ".json"), "w", encoding="utf-8") as handle:
            json.dump({"findings": found, "coverage": covered, "summary": summary}, handle, indent=1, sort_keys=True)
        high = sum(f["severity"] == "high" for f in found)
        print("%s: %.1f s, %.1f s of CPU, %d findings, %d high" % (target, seconds, used, len(found), high), flush=True)
    return 0


def _stable(value):
    """Sets and lists filled in walking order, made comparable."""
    if isinstance(value, dict):
        return {k: _stable(v) for k, v in value.items()}
    if isinstance(value, (set, list)):
        return sorted((_stable(v) for v in value), key=repr)
    return value


if __name__ == "__main__":
    sys.exit(main())
