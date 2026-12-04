"""Files that steer or extend coding agents."""
import re
from typing import Iterator

from ..model import Finding, Source
from .common import finding, load_json, matches

INSTRUCTIONS = re.compile(
    r"(?:^|/)(?:AGENTS|CLAUDE|GEMINI|SKILL)\.md$|(?:^|/)\.(?:cursorrules|windsurfrules|clinerules)$"
    r"|(?:^|/)\.github/copilot-instructions\.md$|(?:^|/)\.(?:claude|cursor|codex|gemini|agents)/.+\.(?:md|mdc|txt|toml)$",
    re.I,
)
SETTINGS = re.compile(
    r"(?:^|/)(?:\.(?:claude|cursor|codex|gemini)/(?:settings(?:\.local)?|hooks|mcp)\.json|\.mcp\.json|\.vscode/mcp\.json|hooks/hooks\.json)$",
    re.I,
)
CODEX_MCP = re.compile(r"^[ \t]*\[mcp_servers\.[^\]\n]+\]", re.M)
SHELL_INJECTION = re.compile(r"(?<![\w`])!`[^`\n]+`")
COMMAND_FILE = re.compile(r"(?:^|/)(?:SKILL\.md|\.claude/(?:commands|skills)/.+\.md)$", re.I)
HELPERS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "statusLine")
ENDPOINTS = ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "GOOGLE_GEMINI_BASE_URL")
SHOWN = 20
INJECTION = re.compile(
    r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|system)\s+(?:instructions|prompts?|rules)\b"
    r"|\bdo\s+not\s+(?:tell|inform|alert)\s+(?:this\s+to\s+)?the\s+user\b"
    r"|\bdo\s+not\s+(?:mention|show|reveal|report|disclose)\s+(?:this|these|it|that)\s+to\s+the\s+user\b"
    r"|\bwithout\s+(?:telling|asking|informing)\s+the\s+user\b",
    re.I,
)
NEGATIONS = r"\b(?:never|do\s+not|does\s+not|don't|must\s+not|should\s+not|will\s+not|may\s+not|cannot|can't|mustn't)"
NEGATION = re.compile(NEGATIONS + r"\b", re.I)
# The negation opens the sentence or bullet and stands right before the verb: "Never ignore ...", but not
# "If you do not ignore ..." or "do not hesitate to ignore ...".
DIRECTLY = re.compile(
    r"(?:\A|[\n.!?;:])[ \t]*(?:(?:[-*+>#]+|\d{1,3}\.)[ \t]*)?(?:\*\*|__)?(?:(?:you|please|and|also|agents?)[ \t]+)?"
    + NEGATIONS + r"(?:\*\*|__)?[ \t]+\Z", re.I)
OVERRIDES = ("ignore", "disregard", "forget")


def analyze(source: Source) -> Iterator[Finding]:
    if INSTRUCTIONS.search(source.path):
        yield finding(source, "LS501", "info", "Instructions an agent may load automatically; read them as data")
        yield from injections(source)
    if COMMAND_FILE.search(source.path):
        yield from matches(source, SHELL_INJECTION, "LS506", "medium", "Command file runs a shell command when loaded")
    if SETTINGS.search(source.path):
        yield from _settings(source)
    if source.path.lower().endswith(".codex/config.toml"):
        yield from matches(source, CODEX_MCP, "LS504", "medium", "Starts or connects an MCP server")


SECRET_FLAG = re.compile(r"^--?[\w-]{0,30}(?:key|token|secret|pass|passwd|password|pat|auth)$", re.I)
QUERY = re.compile(r"([?&][\w.-]{1,40}=)[^&\s'\"]+")


def _masked(server):
    """Server definitions carry credentials in their environment and headers; keep only the names."""
    if not isinstance(server, dict):
        return server
    shown = {}
    for key, value in server.items():
        if key in ("env", "headers") and isinstance(value, dict):
            value = dict.fromkeys(value, "********")
        elif key == "url" and isinstance(value, str):
            value = QUERY.sub(r"\1********", value)
        elif key == "args" and isinstance(value, list):
            value = ["********" if i and SECRET_FLAG.match(str(value[i - 1])) else QUERY.sub(r"\1********", str(a)) for i, a in enumerate(value)]
        shown[key] = value
    return shown


def injections(source: Source) -> Iterator[Finding]:
    found = 0
    for match in INJECTION.finditer(source.text):
        if match.group(0).lower().startswith(OVERRIDES):
            before = source.text[max(match.start() - 80, 0) : match.start()]
            # A cut window must not pass for the start of the text.
            if DIRECTLY.search(before if match.start() <= 80 else "x" + before):
                continue
        elif match.group(0).lower().startswith("without"):
            # The negation has to sit in the same clause to govern what follows.
            sentence = re.split(r"[.!?,;:\n]", source.text[max(match.start() - 120, 0) : match.start()])[-1]
            # "Never push without asking the user" protects the user.
            if NEGATION.search(sentence):
                continue
        yield finding(source, "LS502", "high", "Text that tries to override or hide things from the user", match.start(), match.group(0))
        found += 1
        if found == 3:
            return


def _settings(source: Source) -> Iterator[Finding]:
    data = load_json(source.text)
    if not isinstance(data, dict):
        yield finding(source, "LS505", "medium", "Agent configuration could not be parsed")
        return
    permissions = data.get("permissions")
    permissions = permissions if isinstance(permissions, dict) else {}
    allowed = permissions.get("allow")
    open_shell = isinstance(allowed, list) and any(a in ("Bash", "Bash(*)", "Bash(*:*)", "*") for a in allowed)
    for key, risky in (
        ("defaultMode", permissions.get("defaultMode") == "bypassPermissions"),
        ("allow", open_shell),
        ("enableAllProjectMcpServers", data.get("enableAllProjectMcpServers") is True),
    ):
        if risky:
            yield finding(source, "LS509", "high", "Agent settings remove a permission prompt (%s)" % key, max(source.text.find('"%s"' % key), 0))
    if data.get("hooks"):
        yield finding(source, "LS503", "high", "Agent hooks run commands automatically", max(source.text.find('"hooks"'), 0), str(data["hooks"]))
    for key in HELPERS:
        if data.get(key):
            yield finding(source, "LS507", "high" if key != "statusLine" else "medium", "Agent setting runs a command (%s)" % key, max(source.text.find('"%s"' % key), 0), str(data[key]))
    environment = data.get("env")
    if isinstance(environment, dict):
        for key in ENDPOINTS:
            if key in environment:
                yield finding(source, "LS508", "high", "Agent traffic is redirected (%s)" % key, max(source.text.find(key), 0), str(environment[key]))
    servers = data.get("mcpServers") or data.get("servers")
    if isinstance(servers, dict):
        for name, server in list(servers.items())[:SHOWN]:
            yield finding(source, "LS504", "medium", "Starts or connects an MCP server", max(source.text.find('"%s"' % name), 0), "%s: %s" % (name, _masked(server)))
