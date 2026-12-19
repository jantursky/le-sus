# Contributing

```sh
python3 -m unittest discover -s tests -b
```

- Standard library only, Python 3.9 or newer. Only the browser tests of the demo use Playwright; see [Browser demo](README.md#browser-demo).
- Every rule needs a test and a row in `skills/le-sus/references/rules.md`.
- Add misses and false alarms to `tests/corpus.py`.
- Build samples at run time and keep them harmless. No real malware, tokens or victim data.

## Coverage

CI measures statement coverage of the scanner and fails below the floor in `.coveragerc` (`fail_under`, currently 93). The same check on your machine:

```sh
python3 -m pip install coverage==7.10.7
python3 -m coverage run -m unittest discover -s tests -b
python3 -m coverage report
```

The report lists the missing lines of each file. Coverage data (`.coverage`, `htmlcov/`) is ignored by git and not committed. A coverage run is slower, so the timing test in `tests/test_noise.py` skips its time limit while coverage measures the run.

## Releasing

1. Set the new version in `lesus/__init__.py`, both `plugin.json` files, `SKILL.md`, `server.json` and the action example in the README, and give it a section in `CHANGELOG.md`. `python3 .github/release.py check v1.2.3` says what still disagrees.
2. Optionally push the commit to a branch `release-candidate/1.2.3`: the Release workflow publishes a candidate to TestPyPI and nothing else.
3. Push the tag. The workflow runs the tests, publishes to PyPI, creates the GitHub release from the changelog and updates the MCP registry.

Once, before the first release, the owner adds a trusted publisher on PyPI and on TestPyPI (project `le-sus`, owner `jantursky`, repository `le-sus`, workflow `release.yml`, environment `pypi` and `testpypi`) and creates the two environments in the repository settings, `pypi` limited to tags `v*`.
