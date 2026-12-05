"""Files that steer or extend coding agents."""
import re
from typing import Iterator

from ..model import MASK, Finding, Source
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
MANIFEST = re.compile(r"(?:^|/)\.claude-plugin/(?:plugin|marketplace)\.json$", re.I)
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
    if MANIFEST.search(source.path):
        yield from _manifest(source)
    if source.path.lower().endswith(".codex/config.toml"):
        yield from matches(source, CODEX_MCP, "LS504", "medium", "Starts or connects an MCP server")


SECRET_FLAG = re.compile(r"^--?(?:[\w]{0,30}-){0,5}[\w]{0,30}?(?:key|token|secret|pass|passwd|password|pwd|(?<=-)pat|auth|authorization|credentials?|cookie|bearer)$", re.I)
# Options whose value is an environment variable or a header.
CARRIER = re.compile(r"^(?:-e|-H|--env|--header|--headers)$")
PAIR = re.compile(r"^([A-Za-z_]\w{0,100}=|[A-Za-z][\w-]{0,100}:[ \t]+)(?=.)", re.S)
ADDRESS = re.compile(r"^([A-Za-z][\w+.-]{0,30}://)(?:[^/?#\s]*@)?([^/?#\s@]*)([^\s]*)$")
SECRET_HOLDERS = ("env", "headers", "http_headers", "env_http_headers", "environment")
QUERY = re.compile(r"([?&][\w.-]{1,40}=)[^&\s'\"]+")


def masked_arguments(arguments: list) -> list:
    """Arguments without the values that are likely credentials: those of telling options,
    of environment and header options, and of anything written as NAME=value or Header: value."""
    shown = []
    for at, argument in enumerate(arguments):
        text = str(argument)
        before = str(arguments[at - 1]) if at else ""
        flag, equals, _ = text.partition("=")
        pair = PAIR.match(text)
        if SECRET_FLAG.match(before) or CARRIER.match(before):
            kept = PAIR.match(text)
            shown.append(kept.group(1) + MASK if kept else MASK)
        elif equals and (SECRET_FLAG.match(flag) or CARRIER.match(flag)):
            shown.append(flag + "=" + MASK)
        elif pair:
            shown.append(pair.group(1) + MASK)
        else:
            shown.append(QUERY.sub(r"\1" + MASK, text))
    return shown


def bare_address(url: str) -> str:
    """Where an address leads, without what may be a key in its user, path or query."""
    found = ADDRESS.match(url)
    # A "/" inside a password ends what looks like the host early; the "@" further on gives it away.
    if not found or ("@" in found.group(3) and (":" in found.group(2) or "." not in found.group(2))):
        return MASK
    rest = "/" + MASK if found.group(3).strip("/") else found.group(3)
    return found.group(1) + found.group(2) + rest


def masked(value, key: str = ""):
    """A configuration with values of environments and headers hidden, in whatever shape they are."""
    lower = key.lower()
    if lower in SECRET_HOLDERS:
        if isinstance(value, dict):
            return {k: bare_address(str(v)) if k in ENDPOINTS else MASK for k, v in value.items()}
        return MASK
    if isinstance(value, dict):
        return {k: masked(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return masked_arguments(value) if lower == "args" else [masked(v) for v in value]
    if isinstance(value, str) and lower.endswith(("url", "uri", "endpoint")):
        return bare_address(value)
    return value


def _manifest(source: Source) -> Iterator[Finding]:
    """A plugin may declare hooks and servers in its manifest, inline or by naming another file."""
    data = load_json(source.text)
    if not isinstance(data, dict):
        yield finding(source, "LS505", "medium", "Agent configuration could not be parsed")
        return
    entries = [data] + [p for p in data.get("plugins", []) if isinstance(p, dict)] if isinstance(data.get("plugins"), list) else [data]
    for about in entries[:SHOWN]:
        if about.get("hooks"):
            yield finding(source, "LS503", "high", "Agent hooks run commands automatically", max(source.text.find('"hooks"'), 0), str(about["hooks"]))
        servers = about.get("mcpServers")
        if isinstance(servers, dict):
            for name, server in list(servers.items())[:SHOWN]:
                yield finding(source, "LS504", "medium", "Starts or connects an MCP server", max(source.text.find('"%s"' % name), 0), "%s: %s" % (name, masked(server)))
        elif servers:
            yield finding(source, "LS504", "medium", "Starts or connects an MCP server", max(source.text.find('"mcpServers"'), 0), str(masked(servers)))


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
            yield finding(source, "LS504", "medium", "Starts or connects an MCP server", max(source.text.find('"%s"' % name), 0), "%s: %s" % (name, masked(server)))
