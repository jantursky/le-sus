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
NEGATION = re.compile(r"\b(?:never|not|no|nothing|don't|cannot|can't|must\s?n't)\b", re.I)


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


def _masked(server):
    """Server definitions carry credentials in their environment and headers; keep only the names."""
    if not isinstance(server, dict):
        return server
    return {k: (dict.fromkeys(v, "********") if k in ("env", "headers") and isinstance(v, dict) else v) for k, v in server.items()}


def injections(source: Source) -> Iterator[Finding]:
    found = 0
    for match in INJECTION.finditer(source.text):
        if match.group(0).lower().startswith("without"):
            sentence = re.split(r"[.!?\n]", source.text[max(match.start() - 120, 0) : match.start()])[-1]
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
