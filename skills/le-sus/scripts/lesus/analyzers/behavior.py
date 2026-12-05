"""What code does with the network, private data and the machine it runs on."""
import re
from typing import Dict, Iterator, List, Optional, Pattern, Tuple

from ..model import Finding, Source
from .common import CODE, finding, may_say, says

JS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
PYTHON = (".py",)
# How many statements a fetched value stays under suspicion; names get reused.
REACH = 150
MAX_STATEMENT = 4000
SINK_WINDOW = 300

JS_FETCH = re.compile(
    r"(?<![\w$])(?:fetch|axios|got|needle|superagent)\s*(?:\.\s*(?:get|post|put|request)\s*)?\("
    r"|(?<![\w$])(?:https?|request)\s*\.\s*(?:get|post|request)\s*\(|(?<![\w$.])request\s*\(|\.responseText\b"
)
JS_SINK = re.compile(
    r"(?<![\w$.])(?:eval|Function|execSync)\s*\(|\bFunction\s*\.\s*constructor\s*\)?\s*\("
    r"|\bvm\s*\.\s*runIn\w*Context\s*\(|\bchild_process\s*\.\s*exec(?:Sync)?\s*\("
    r"|\b(?:globalThis|window|global)\s*\.\s*(?:eval|Function)\s*\(|\(\s*0\s*,\s*eval\s*\)\s*\("
)
# Without one of these words the patterns for fetching cannot match.
JS_FETCH_WORDS = ("fetch", "axios", "got", "needle", "superagent", "http", "request", ".responseText")
PY_FETCH_WORDS = ("urlopen", "requests", "httpx", ".recv")
# Loading what was just serialized in the same expression copies an object; nothing new comes in.
ROUND_TRIP = re.compile(r"\s*(?:pickle|marshal)\s*\.\s*dumps\s*\(")
# `exec` taken out of child_process is a sink under its bare name.
JS_EXEC_IMPORT = re.compile(r"\{[^{}\n]{0,200}\bexec\b[^{}\n]{0,200}\}\s*(?:=\s*require\s*\(|from\s+)\s*[\"'](?:node:)?child_process[\"']")
JS_SINK_WITH_EXEC = re.compile(JS_SINK.pattern + r"|(?<![\w$.])exec\s*\(")
PY_FETCH = re.compile(r"\burlopen\s*\(|\b(?:requests|httpx)\s*\.\s*(?:get|post|request)\s*\(|\.recv\s*\(")
PY_SINK = re.compile(
    r"(?<![\w.])(?:eval|exec)\s*\(|\bos\s*\.\s*(?:system|popen)\s*\(|\bpickle\s*\.\s*loads\s*\(|\bmarshal\s*\.\s*loads\s*\("
    r"|\bsubprocess\s*\.\s*\w+\s*\((?=[^\n]{0,300}\bshell\s*=\s*True)"
)

# A line goes on after an open bracket or comma, and before a leading dot or closing bracket.
STATEMENT = re.compile(r"(?:[^\n;]|(?<=[(\[,])\n|\n(?=[ \t]*[.)\]]))+")
SPACES = re.compile(r"[ \t]{2,}")
APPEND = re.compile(r"([A-Za-z_$][\w$]{0,60})\s*\+=\s*([A-Za-z_$][\w$]{0,60})")
NAME = re.compile(r"[A-Za-z_$][\w$]*")
# The closing quote is optional, so an unterminated string is consumed once instead of retried.
STRING = re.compile(r"\"(?:\\.|[^\"\\\n])*\"?|'(?:\\.|[^'\\\n])*'?")
ASSIGN = re.compile(r"^(?:[^=(]|\((?=\s*$)){0,200}?(?<![=!<>\-*/])=(?![=>])")
ALIAS = re.compile(r"\bas\s+([A-Za-z_]\w*)")
CALLBACK = re.compile(r"\(([^()]{0,100})\)\s*=>|\bfunction\b[^()]{0,60}\(([^()]{0,100})\)|(?<![\w$])([A-Za-z_$][\w$]{0,40})\s*=>")
KEYWORDS = {"const", "let", "var", "await", "async", "return", "export", "default", "new", "with", "for", "if", "in", "of"}


def _names(text: str) -> List[str]:
    """Identifiers outside string literals."""
    return [n for n in NAME.findall(STRING.sub("''", text)) if n not in KEYWORDS]


def _statements(text: str) -> Iterator[Tuple[int, str]]:
    """Offsets and statements. Long ones are cut into pieces rather than dropped."""
    for match in STATEMENT.finditer(text.replace("\r", " ")):
        whole = SPACES.sub(" ", match.group(0))
        for start in range(0, len(whole), MAX_STATEMENT):
            yield match.start(), whole[start : start + MAX_STATEMENT]


def loader(text: str, fetch: Pattern, sink: Pattern) -> Optional[Tuple[int, str]]:
    """Follow fetched values, statement by statement, into something that executes them.

    This is a lead, not a proof: no scopes, no calls between files.
    """
    tainted: Dict[str, int] = {}
    for index, (offset, statement) in enumerate(_statements(text)):
        fetched = fetch.search(statement)
        live = {n for n in _names(statement) if index - tainted.get(n, -REACH - 1) <= REACH}
        carries = bool(fetched or live)
        if carries:
            for callback in CALLBACK.finditer(statement):
                if fetched or ".then" in statement or ".on(" in statement:
                    for name in _names(next(g for g in callback.groups() if g is not None)):
                        tainted[name] = index
                        live.add(name)
        for call in list(sink.finditer(statement))[:20]:
            argument = statement[call.end() : call.end() + SINK_WINDOW]
            if call.group(0).endswith("(") and ".loads" in call.group(0).replace(" ", "") and ROUND_TRIP.match(argument):
                continue
            if fetch.search(argument) or live.intersection(_names(argument)):
                return offset + call.start(), statement
        for target, value in APPEND.findall(statement):
            if value in live:
                tainted[target] = index
                live.add(target)
        assign = ASSIGN.match(statement)
        if assign:
            targets = [n for n in _names(assign.group(0)) if n not in live or carries]
            value = statement[assign.end() :]
            if fetch.search(value) or live.intersection(_names(value)):
                for name in targets:
                    tainted[name] = index
            elif len(targets) == 1 and not assign.group(0).endswith("+="):
                tainted.pop(targets[0], None)
        if fetched:
            for name in ALIAS.findall(statement):
                tainted[name] = index
    return None


PRIVATE_DATA = re.compile(
    r"\.ssh[/\\]|\bid_(?:rsa|ed25519)\b|\.aws[/\\]credentials|\.git-credentials|\.kube[/\\]config"
    r"|\bLogin Data\b|\bLocal Extension Settings\b|\blogins\.json\b|\bkey4\.db\b|\blogin\.keychain\b"
    r"|\bwallet\.dat\b|\bnkbihfbeogaeaoehlefnkodbefgpgknn\b|\.config[/\\]solana"
    r"|JSON\.stringify\(\s*process\.env\s*\)|json\.dumps\(\s*(?:dict\(\s*)?os\.environ\b"
)
SENDS = re.compile(
    r"(?<![\w$])(?:fetch|axios)\s*(?:\.\s*(?:post|put|get)\s*)?\(|\b(?:requests|httpx)\s*\.\s*(?:post|put|get)\s*\(|\burlopen\s*\("
    r"|\bhttps?\s*\.\s*request\s*\(|\bXMLHttpRequest\b|\bcurl\b|\bwget\b|\bInvoke-(?:WebRequest|RestMethod)\b"
    r"|\bsocket\s*\.\s*socket\s*\(|\bnet\s*\.\s*connect\s*\(|discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot",
    re.I,
)
# Commands that install persistence by themselves.
PERSIST_COMMAND = re.compile(
    r"\bschtasks(?:\.exe)?\b[^\n]{0,80}/create\b|\bcrontab\s+-(?![lr]\b)|\|\s*crontab\b"
    r"|\bsystemctl\s+(?:--user\s+)?enable\b|\blaunchctl\s+(?:load|bootstrap)\b"
    r"|>>\s*[\"']?(?:(?:~|\$HOME|\$\{HOME\})/)?(?:[^\s\"'|;&]{0,80}/)?(?:\.(?:bashrc|zshrc|bash_profile|zprofile|profile)|authorized_keys)\b",
    re.I,
)
# Places that persist only when something is written to them.
PERSIST_PLACE = re.compile(
    r"\bLaunch(?:Agents|Daemons)\b|/etc/cron|\.config/systemd/user|CurrentVersion\\{1,4}Run\b|Start Menu\\{1,4}Programs\\{1,4}Startup"
    r"|\.bashrc\b|\.zshrc\b|\.bash_profile\b|\bauthorized_keys\b",
    re.I,
)
WRITES = re.compile(
    r"\b(?:writeFile|appendFile|copyFile|createWriteStream)(?:Sync)?\s*\(|(?<!stdout)(?<!stderr)\.write(?:_text|_bytes|lines)?\s*\(|\bshutil\.(?:copy\w*|move)\s*\("
    r"|\bopen\s*\([^\n]{0,120}[\"'][aw]b?\+?[\"']|\bSetValueEx\b|\breg(?:\.exe)?\s+add\b|\b(?:cp|mv|tee)\s+|\b(?:Set|Add)-Content\b|\bNew-ItemProperty\b"
)


# Without one of these words the pattern of the same name cannot match.
PRIVATE_DATA_WORDS = (".ssh", "id_rsa", "id_ed25519", "credentials", ".git-", ".kube", "Login Data", "Local Extension Settings", "logins.json",
                      "key4.db", "login.keychain", "wallet.dat", "nkbihfbeogaeaoehlefnkodbefgpgknn", "solana", "process.env", "os.environ")
PERSIST_COMMAND_WORDS = ("schtasks", "crontab", "systemctl", "launchctl", ">>")
PERSIST_PLACE_WORDS = ("launch", "/etc/cron", "systemd", "currentversion", "startup", "bashrc", "zshrc", "bash_profile", "authorized_keys")


# Passing a key to ssh uses it; it does not read it.
SSH_USE = re.compile(
    r"(?:^|[;&|]|\$\()[ \t]*(?:sudo[ \t]+)?(?:(?:ssh|sftp)[ \t](?:[^\n;&|]{0,150}[ \t])?-i[ \t]*|ssh-add[ \t]+|ssh-keygen[ \t][^\n;&|]{0,100}-f[ \t]*)"
    r"[\"']?[^\s\"';&|]{0,80}\Z",
    re.M,
)
# How close a write has to be to a place for the place to be what is written.
NEAR = 400
MAX_PLACES = 50


def _private(text: str):
    for count, match in enumerate(PRIVATE_DATA.finditer(text)):
        if count == MAX_PLACES:
            return match
        line = max(text.rfind("\n", 0, match.start()) + 1, match.start() - 300)
        if not SSH_USE.search(text[line : match.start()]):
            return match
    return None


def _written(text: str):
    for count, match in enumerate(PERSIST_PLACE.finditer(text)):
        if count == MAX_PLACES or WRITES.search(text, max(match.start() - NEAR, 0), match.end() + NEAR):
            return match
    return None


def analyze(source: Source) -> Iterator[Finding]:
    name = source.code_name
    if not name.endswith(CODE):
        return
    text = source.text
    engines = []
    if name.endswith(JS):
        engines.append((JS_FETCH, JS_FETCH_WORDS, "child_process"))
    if name.endswith(PYTHON):
        engines.append((PY_FETCH, PY_FETCH_WORDS, ""))
    for fetch, words, importing in engines:
        hit = None
        if says(text, words) and fetch.search(text):
            sink = PY_SINK
            if fetch is JS_FETCH:
                sink = JS_SINK_WITH_EXEC if importing in text and JS_EXEC_IMPORT.search(text) else JS_SINK
            hit = loader(text, fetch, sink)
        if hit:
            yield finding(source, "LS701", "high", "Content fetched from the network reaches code execution", hit[0], hit[1].strip())
    private = _private(text) if says(text, PRIVATE_DATA_WORDS) else None
    persist = PERSIST_COMMAND.search(text) if may_say(text, PERSIST_COMMAND_WORDS) else None
    if not persist and may_say(text, PERSIST_PLACE_WORDS) and WRITES.search(text):
        persist = _written(text)
    sends = SENDS.search(text) if private or persist else None
    if private:
        if sends:
            detail = "%s ... %s" % (private.group(0), sends.group(0))
            yield finding(source, "LS702", "high", "Reads private data and can send it over the network", private.start(), detail)
        else:
            yield finding(source, "LS703", "low", "Refers to credentials, keys, browser or wallet data", private.start(), private.group(0))
    if persist:
        severity = "high" if sends else "medium"
        yield finding(source, "LS704", severity, "Installs something that survives a restart or new shell", persist.start(), persist.group(0))
