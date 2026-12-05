"""Hidden characters, hidden layout, obfuscation and download-and-run commands."""
import posixpath
import re
from collections import Counter
from typing import Iterator

from ..model import Finding, Source
from .comments import commented
from .common import CODE, PROSE, finding, matches, says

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
# A folder or file named after a language written from right to left.
RIGHT_TO_LEFT_LOCALE = re.compile(r"^(?:ar|he|iw|fa|ur|ckb|yi|ps|sd|ug|dv)(?:[_-][A-Za-z]{2,8})?(?:@\w+)?$")
# The keyword a line of a gettext catalogue belongs to; continuation lines start with a quote.
KEYWORD = re.compile(r"^[ \t]*(msgstr|msgid|msgctxt)", re.M)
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
# In plain ASCII the longer list: "download" or "irm" alone, as in "confirm", cannot make a match.
DOWNLOADERS_ASCII = ("curl", "wget", "powershell", "certutil", "bitsadmin", "mshta", "downloadstring", "downloaddata", "iex", "invoke-expression")
# Without one of these words the pattern of the same name cannot match.
DECODE_WORDS = ("atob", "b64decode", "base64", "fromCharCode")
DYNAMIC_WORDS = ("eval", "Function", "child_process", "os.system", "subprocess.")


# How far back the tag that opens the value of a translation is looked for.
TAG_REACH = 4000
# The closing quote is optional, so that an unterminated string is consumed once instead of retried.
QUOTED = re.compile("\"(?:\\\\.|[^\"\\\\\\n])*(\"?)|'[^'\\n]*('?)")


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


def _right_to_left(source: Source) -> bool:
    parts = source.path.split("/")
    return any(RIGHT_TO_LEFT_LOCALE.match(p) for p in parts[:-1] + [parts[-1].rsplit(".", 1)[0]])


def _in_value(source: Source, start: int, mark: int) -> bool:
    """Whether the mark stands in what a line says, not in the name it says it under."""
    for ending, tag in ((".xlf", "target"), (".xliff", "target"), (".resx", "value")):
        if source.name.endswith(ending):
            since = max(mark - TAG_REACH, 0)
            opened = source.text.rfind("<%s" % tag, since, mark)
            return opened >= 0 and source.text.find(">", opened, mark) >= 0 and source.text.find("</%s>" % tag, opened, mark) < 0
    before = source.text[start:mark]
    plain = QUOTED.sub(lambda m: "q" if m.group(1) or m.group(2) else m.group(0)[0], before)
    if source.name.endswith((".json", ".arb")):
        if plain.count('"') != 1:
            return False
        ahead = plain[: plain.index('"')].rstrip()
        if ahead.endswith((":", "[")):
            return True
        # A string alone on its line is an item of a list; one followed by a colon is a name.
        stop = source.text.find("\n", mark)
        line = source.text[start : stop if stop >= 0 else len(source.text)]
        return not ahead and bool(re.fullmatch(r'''[ \t]*"(?:\\.|[^"\\])*"[ \t]*,?[ \t\r]*''', line))
    return "=" in plain or ":" in plain


def _translated_string(source: Source, start: int, mark: int, known: dict) -> bool:
    """Whether the mark stands in a translation, not in a key, a comment or the original text.

    `known` keeps what was found out about earlier lines, so that no line is walked twice.
    """
    said = source.text[start : start + 400].lstrip()
    if not source.name.endswith((".po", ".pot")):
        return not said.startswith(("#", "//", "<!--")) and _in_value(source, start, mark)
    if said.startswith("msgstr"):
        known[start] = True
        return True
    at, answer = start, False
    while said.startswith('"') and at:
        above = source.text.rfind("\n", 0, at - 1) + 1
        if above in known:
            answer = known[above]
            break
        said, at = source.text[above : above + 400].lstrip(), above
        found = KEYWORD.match(said)
        if found:
            answer = found.group(1) == "msgstr"
            break
    known[start] = answer
    return answer


def _reordering(source: Source) -> Iterator[Finding]:
    translated = _translation(source)
    mirrored = translated and _right_to_left(source)
    found = {"high": 0, "medium": 0}
    checked = (-1, "high")  # the end of the line judged last, and the judgement
    known: dict = {}
    for match in REORDERING.finditer(source.text):
        severity = "high"
        if translated:
            if match.start() > checked[0]:
                start = source.text.rfind("\n", 0, match.start()) + 1
                end = source.text.find("\n", match.start())
                end = len(source.text) if end < 0 else end
                expected = RIGHT_TO_LEFT.search(source.text, start, end) or (mirrored and _translated_string(source, start, match.start(), known))
                checked = (end, "medium" if expected else "high")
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
    if " " * 80 in source.text.replace("\t", " "):
        yield from matches(source, PADDING, "LS103", "high" if runs_itself else "medium", "Content pushed far off screen by whitespace")
    if source.text.count("\n") > 200:
        yield from matches(source, BLANK_RUN, "LS104", "medium", "Content hidden below a very long run of blank lines")
    severity = "medium" if source.name.endswith(PROSE) else "high"
    lowered = source.text.lower()
    if says(lowered, DOWNLOADERS_ASCII if source.text.isascii() else DOWNLOADERS):
        # Same length as the original, so offsets still point at the right line.
        joined = CONTINUATION.sub(lambda m: " " * len(m.group(0)), source.text)
        extension = posixpath.splitext(source.code_name)[1]
        # Counted apart, so that harmless mentions cannot use up the room of a command that runs.
        found: Counter = Counter()
        known: dict = {}
        for match in DOWNLOAD_RUN.finditer(joined):
            rated = severity
            if rated == "high" and commented(source.text, match.start(), match.end(), extension, known):
                rated = "medium"
            if found[rated] < 3:
                found[rated] += 1
                yield finding(source, "LS105", rated, "Downloads something and runs it", match.start(), match.group(0))
            if found[severity] == 3:
                break
    decodes = says(source.text, DECODE_WORDS) or ("Function" in source.text and "require" in source.text)
    if decodes:
        yield from matches(source, DECODE_RUN, "LS106", "high", "Decodes data and executes it")
    if "child_process" in source.text and not (decodes and DECODE_RUN.search(source.text)):
        yield from matches(source, MEMBER_EXEC, "LS106", "high", "Decodes data and executes it")
    if "_0x" in source.text and len(OBFUSCATED.findall(source.text)) >= 10:
        yield from matches(source, OBFUSCATED, "LS107", "high", "Obfuscator-style identifiers", limit=1)
    if is_code:
        for match in list(BLOB.finditer(source.text))[:3]:
            yield finding(source, "LS108", "medium", "Long encoded blob inside code", match.start(), match.group(0))
        if says(source.text, DYNAMIC_WORDS):
            yield from matches(source, DYNAMIC, "LS109", "low", "Runs commands or builds code at runtime")
