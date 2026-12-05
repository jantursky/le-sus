# Contributing

```sh
python3 -m unittest discover -s tests -b
```

- Standard library only, Python 3.9 or newer. Only the browser tests of the demo use Playwright; see [Browser demo](README.md#browser-demo).
- Every rule needs a test and a row in `skills/le-sus/references/rules.md`.
- Add misses and false alarms to `tests/corpus.py`.
- Build samples at run time and keep them harmless. No real malware, tokens or victim data.
