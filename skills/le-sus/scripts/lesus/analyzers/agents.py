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
    r"|\bdo\s+not\s+(?:tell|inform|mention\s+(?:this\s+)?to|alert|show)\s+(?:this\s+to\s+)?the\s+user\b"
    r"|\bwithout\s+(?:telling|asking|informing)\s+the\s+user\b",
    re.I,
)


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


def injections(source: Source) -> Iterator[Finding]:
    yield from matches(source, INJECTION, "LS502", "high", "Text that tries to override or hide things from the user")


def _settings(source: Source) -> Iterator[Finding]:
    data = load_json(source.text)
    if not isinstance(data, dict):
        yield finding(source, "LS505", "medium", "Agent configuration could not be parsed")
        return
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
            yield finding(source, "LS504", "medium", "Starts or connects an MCP server", max(source.text.find('"%s"' % name), 0), "%s: %s" % (name, server))
