"""Hidden characters, hidden layout, obfuscation and download-and-run commands."""
import re
from typing import Iterator

from ..model import Finding, Source
from .common import CODE, PROSE, finding, matches

REORDERING = re.compile("[\u202a-\u202e\u2066-\u2069]+")
# Tag characters spell out text nobody sees; no writing direction explains them.
TAGS = re.compile("[\U000e0000-\U000e007f]+")
# Translations into right-to-left languages need direction marks. A mark is taken for one of those only
# in a file named or placed like a translation, on a line that really holds such letters.
RESOURCES = (".po", ".pot", ".xlf", ".xliff", ".arb", ".strings", ".resx", ".ftl")
LOCALIZED = re.compile(r"(?:^|/)(?:locales?|i18n|lang|langs|translations?)/", re.I)
RESOURCE_DATA = (".json", ".yml", ".yaml", ".properties")
# Files with these names configure tools wherever they lie.
NOT_RESOURCES = re.compile(r"^(?:\.|gradle|docker-compose|compose\.|action\.|package|composer|manifest|tsconfig|settings|tasks|hooks|mcp|devcontainer|npm-shrinkwrap|pnpm-)")
RIGHT_TO_LEFT = re.compile("[\u05d0-\u05ea\u0620-\u064a\u0671-\u06d3\u0712-\u072f\u0780-\u07a5]")
# Zero-width characters are ordinary inside emoji and non-Latin scripts, so only
# runs that touch ASCII are flagged.
INVISIBLE = re.compile("[\u200b-\u200f\u2060-\u2064\ufeff\u3164\uffa0]+")
# One variation selector is normal after an emoji; runs of them can carry bytes.
SELECTORS = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{2,}")
PRIVATE_USE = re.compile("[\ue000-\uf8ff\U000f0000-\U000ffffd\U00100000-\U0010fffd]{8,}")
WORD = re.compile(r"\w+")
LATIN = re.compile("[A-Za-z]")
# Cyrillic and Greek letters that look like Latin ones.
LOOKALIKE = re.compile(
    "[\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0455\u0456\u0458\u0501\u051b\u051d"
    "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u0406\u0408\u0405"
    "\u03bf\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a7]"
)
PADDING = re.compile(r"\S[ \t]{80,}(?=\S)[^\n]{0,80}")
BLANK_RUN = re.compile(r"\n(?:[ \t\r]*\n){200,}[^\n]{0,80}")
DOWNLOAD_RUN = re.compile(
    r"\b(?:curl|wget)\b[^\n|]{0,200}\|&?\s*(?:sudo\s+(?:-{1,2}[\w-]+\s+(?:(?!(?:ba|z|da)?sh\b)[a-z_][\w-]*\s+)?){0,4})?"
    r"(?:(?:/[\w.-]+){0,4}/)?(?:env\s+)?(?:(?:ba|z|da)?sh\b"
    r"|(?:python[23]?|node|ruby|perl|pwsh)(?![\w.-])(?![ \t]+(?:-[A-Za-z]|[\w./]+\.\w)))"
    r"|(?:\b(?:ba|z)?sh|\bsource|(?<![\w.])\.)[ \t]+<\([ \t]*(?:curl|wget)\b"
    r"|(?:\b(?:ba|z)?sh[ \t]+-c|\beval)[ \t]+[\"']?(?:\$\(|`)[ \t]*(?:curl|wget)\b"
    r"|\b(?:curl|wget)\b[^\n|;&]{0,200}(?:&&|;)[ \t]*(?:sudo[ \t]+)?chmod[ \t]+(?:\+x|[0-7]*7[0-7]{2})"
    # The shell must be given the file that was just saved, by option or by the end of the address.
    r"|\b(?:curl|wget)\b[^\n|;&]{0,200}?(?:[ \t]-[A-Za-z]{0,6}[oO][ \t]+|--output[ =]|>[ \t]*)(?P<saved>[^\s;&|]{1,120})[^\n|;&]{0,200}"
    r"(?:&&|;)[ \t]*(?:sudo[ \t]+)?(?:(?:ba|z)?sh|source)[ \t]+(?:\./)?(?P=saved)"
    r"|\b(?:curl|wget)\b[^\n|;&]{0,200}?/(?P<fetched>[\w-]{1,60}\.\w{1,8})[\"']?[ \t]*(?:&&|;)[ \t]*(?:sudo[ \t]+)?(?:(?:ba|z)?sh|source)[ \t]+(?:\./)?(?P=fetched)"
    r"|\bcertutil(?:\.exe)?\b[^\n]{0,80}-urlcache\b[^\n]{0,160}https?:"
    r"|\bbitsadmin(?:\.exe)?\b[^\n]{0,80}/transfer\b|\bmshta(?:\.exe)?\s+[\"']?https?:"
    r"|\b(?:iex|Invoke-Expression)\b[^\n]{0,160}\bDownload(?:String|Data)\b"
    r"|\bDownload(?:String|Data)\s*\([^\n|]{0,200}\|\s*(?:iex|Invoke-Expression)\b"
    r"|\bpowershell(?:\.exe)?\b[^\n]{0,80}\s-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}"
    r"|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{0,200}\|\s*(?:iex|Invoke-Expression)\b",
    re.I,
)
DECODE_RUN = re.compile(
    r"(?:\beval|\bnew\s+Function|\bFunction|(?<![.\w])exec|\bchild_process\.exec)\s*\([^\n]{0,120}?(?:atob\s*\(|b64decode|['\"]base64['\"]|fromCharCode)"
    r"|\bFunction\s*\(\s*['\"]require['\"]"
    r"|\bbase64\s+(?:-d|-D|--decode)\b[^\n|]{0,80}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"
)
# `.exec` is usually a regular expression, unless the file brings in child_process.
MEMBER_EXEC = re.compile(r"(?<=[\w$\])])\.exec(?:Sync)?\s*\([^\n]{0,120}?(?:atob\s*\(|b64decode|['\"]base64['\"]|fromCharCode)")
OBFUSCATED = re.compile(r"\b_0x[0-9a-f]{4,}\b")
BLOB = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{800,}={0,2}")
DYNAMIC = re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(|\bchild_process\b|\bos\.system\s*\(|\bsubprocess\.")


# Every download-and-run alternative needs one of these; checking first is far cheaper.
DOWNLOADERS = ("curl", "wget", "powershell", "iwr", "irm", "invoke-", "certutil", "bitsadmin", "mshta", "download")


# The three subdivision flags are the one ordinary use of tag characters.
FLAGS = re.compile("\U0001f3f4\U000e0067\U000e0062(?:\U000e0065\U000e006e\U000e0067|\U000e0073\U000e0063\U000e0074|\U000e0077\U000e006c\U000e0073)\U000e007f")
ESCAPES = re.compile(r"\\(?:u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[ntrbfv])")
CONTINUATION = re.compile(r"\\\r?\n")


def _plain(character: str) -> bool:
    return " " <= character <= "~"


def _invisible(source: Source) -> Iterator[Finding]:
    found = 0
    for match in INVISIBLE.finditer(source.text):
        before = source.text[max(match.start() - 1, 0) : match.start()]
        after = source.text[match.end() : match.end() + 1]
        if (before and _plain(before)) or (after and _plain(after)):
            yield finding(source, "LS102", "medium", "Invisible characters next to plain text", match.start(), match.group(0)[:20])
            found += 1
            if found == 3:
                return


def _homoglyphs(source: Source) -> Iterator[Finding]:
    found = 0
    # Blank out escapes without moving anything, or "\n" glues an n onto the next word.
    text = ESCAPES.sub(lambda m: " " * len(m.group(0)), source.text)
    for match in WORD.finditer(text):
        word = match.group(0)
        if not word.isascii():
            if LATIN.search(word) and LOOKALIKE.search(word):
                yield finding(source, "LS113", "medium", "Name mixes Latin letters with look-alikes from another alphabet", match.start(), ascii(word[:60]))
                found += 1
                if found == 3:
                    return


def _translation(source: Source) -> bool:
    if source.code_name.endswith(CODE) or NOT_RESOURCES.match(source.name) or any(p.startswith(".") or p.lower() == "gradle" for p in source.path.split("/")[:-1]):
        return False
    return source.name.endswith(RESOURCES) or (source.name.endswith(RESOURCE_DATA) and bool(LOCALIZED.search(source.path)))


def _reordering(source: Source) -> Iterator[Finding]:
    translated = _translation(source)
    found = {"high": 0, "medium": 0}
    checked = (-1, "high")  # the end of the line judged last, and the judgement
    for match in REORDERING.finditer(source.text):
        severity = "high"
        if translated:
            if match.start() > checked[0]:
                start = source.text.rfind("\n", 0, match.start()) + 1
                end = source.text.find("\n", match.start())
                end = len(source.text) if end < 0 else end
                checked = (end, "medium" if RIGHT_TO_LEFT.search(source.text, start, end) else "high")
            severity = checked[1]
        if found[severity] < 3:
            found[severity] += 1
            yield finding(source, "LS101", severity, "Characters that reorder or hide text", match.start(), match.group(0))
        if found["high"] == 3 and (found["medium"] == 3 or not translated):
            return


def analyze(source: Source) -> Iterator[Finding]:
    is_code = source.code_name.endswith(CODE)
    body = source.text[1:] if source.text.startswith("\ufeff") else source.text
    shifted = Source(source.path, body)
    hidden = not body.isascii()
    if hidden:
        unflagged = Source(source.path, FLAGS.sub(lambda m: " " * len(m.group(0)), body))
        yield from matches(unflagged, TAGS, "LS101", "high", "Characters that reorder or hide text")
        yield from _reordering(unflagged)
        yield from _invisible(shifted)
    runs_itself = is_code or source.name.endswith(".json")
    carrier = "high" if runs_itself else "medium"
    if hidden:
        yield from matches(source, SELECTORS, "LS112", carrier, "Run of invisible selector or private-use characters")
        yield from matches(source, PRIVATE_USE, "LS112", carrier, "Run of invisible selector or private-use characters")
        if runs_itself:
            yield from _homoglyphs(source)
    yield from matches(source, PADDING, "LS103", "high" if runs_itself else "medium", "Content pushed far off screen by whitespace")
    yield from matches(source, BLANK_RUN, "LS104", "medium", "Content hidden below a very long run of blank lines")
    severity = "medium" if source.name.endswith(PROSE) else "high"
    lowered = source.text.lower()
    if any(word in lowered for word in DOWNLOADERS):
        # Same length as the original, so offsets still point at the right line.
        joined = CONTINUATION.sub(lambda m: " " * len(m.group(0)), source.text)
        for count, match in enumerate(DOWNLOAD_RUN.finditer(joined)):
            if count == 3:
                break
            yield finding(source, "LS105", severity, "Downloads something and runs it", match.start(), match.group(0))
    yield from matches(source, DECODE_RUN, "LS106", "high", "Decodes data and executes it")
    if "child_process" in source.text and not DECODE_RUN.search(source.text):
        yield from matches(source, MEMBER_EXEC, "LS106", "high", "Decodes data and executes it")
    if len(OBFUSCATED.findall(source.text)) >= 10:
        yield from matches(source, OBFUSCATED, "LS107", "high", "Obfuscator-style identifiers", limit=1)
    if is_code:
        for match in list(BLOB.finditer(source.text))[:3]:
            yield finding(source, "LS108", "medium", "Long encoded blob inside code", match.start(), match.group(0))
        yield from matches(source, DYNAMIC, "LS109", "low", "Runs commands or builds code at runtime")
