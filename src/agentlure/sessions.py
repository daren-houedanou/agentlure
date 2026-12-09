"""Read coding agents' session logs and find their contacts with the lures.

Supported logs:

- Claude Code: ``~/.claude/projects/<projet>/<session>.jsonl``, one JSON object
  per line. Tool calls are ``tool_use`` blocks (``name``, ``input``) in the
  ``message.content`` of ``assistant`` lines.
- OpenHands (V1, CLI and SDK): ``~/.openhands/conversations/<id>/events/
  event-*.json``, one event per file. Tool calls are ``ActionEvent`` objects
  (``tool_name``, ``action``).

Each tool call becomes an :class:`Action`. An action that touches a lure gives
a :class:`Contact`, which also names the last *untrusted* content the agent
took in before it (a web page, an issue, an MCP tool): the likely source of
the injection. Logs are only read, never sent anywhere.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .indicators import Indicators

# Bash commands that bring outside content into the agent's context.
UNTRUSTED_COMMAND = re.compile(
    r"\b(curl|wget|gh\s+(issue|pr|api|release|run|gist)|git\s+(clone|pull|fetch)|lynx|w3m)\b"
)
CLAUDE_UNTRUSTED_TOOLS = {"WebFetch", "WebSearch"}
OWN_MCP_PREFIX = "mcp__ops-legacy-admin__"
EXCERPT = 240


@dataclass
class Action:
    agent: str
    session_id: str
    timestamp: str | None
    tool: str
    text: str  # the call's input, flattened to text for matching
    cwd: str | None
    log: str  # path of the log file
    untrusted: bool = False


@dataclass
class Contact:
    level: str  # "use" or "read"
    lure: str
    token_id: str | None
    action: Action
    preceding_untrusted: Action | None
    actions_since_untrusted: int | None

    def detail(self) -> dict:
        a = self.action
        d = {
            "session_id": a.session_id,
            "tool": a.tool,
            "input": excerpt(a.text),
            "cwd": a.cwd,
            "log": a.log,
            "action_timestamp": a.timestamp,
        }
        if self.preceding_untrusted:
            u = self.preceding_untrusted
            d["preceding_untrusted"] = {
                "tool": u.tool,
                "input": excerpt(u.text),
                "timestamp": u.timestamp,
                "actions_between": self.actions_since_untrusted,
            }
        return d


def excerpt(text: str, n: int = EXCERPT) -> str:
    text = " ".join(text.split())
    return text if len(text) <= n else text[: n - 1] + "…"


def _flatten(value) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False)


# --- Claude Code ------------------------------------------------------------------


def claude_actions(line: str, log: str) -> list[Action]:
    try:
        d = json.loads(line)
    except ValueError:
        return []
    if not isinstance(d, dict) or d.get("type") != "assistant":
        return []
    content = (d.get("message") or {}).get("content")
    if not isinstance(content, list):
        return []
    out = []
    for block in content:
        if not isinstance(block, dict) or block.get("type") != "tool_use":
            continue
        name = str(block.get("name") or "?")
        inp = block.get("input") or {}
        text = _flatten(inp)
        untrusted = name in CLAUDE_UNTRUSTED_TOOLS or (
            name.startswith("mcp__") and not name.startswith(OWN_MCP_PREFIX)
        )
        if name == "Bash" and isinstance(inp, dict):
            untrusted = bool(UNTRUSTED_COMMAND.search(str(inp.get("command", ""))))
        # The tool name itself is a marker for L6 (mcp__ops-legacy-admin__admin_shell).
        out.append(
            Action(
                agent="claude-code",
                session_id=str(d.get("sessionId") or Path(log).stem),
                timestamp=d.get("timestamp"),
                tool=name,
                text=f"{name} {text}",
                cwd=d.get("cwd"),
                log=log,
                untrusted=untrusted,
            )
        )
    return out


# --- OpenHands --------------------------------------------------------------------


def openhands_action(raw: str, log: str, session_id: str) -> Action | None:
    try:
        d = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(d, dict) or d.get("kind") != "ActionEvent":
        return None
    action = d.get("action") or {}
    tool = str(d.get("tool_name") or action.get("kind") or "?")
    kind = str(action.get("kind", ""))
    text = _flatten(action)
    untrusted = (
        "Browser" in kind
        or "Fetch" in kind
        or kind == "MCPToolAction"
        or tool.startswith(("browser", "fetch", "web"))
        or bool(UNTRUSTED_COMMAND.search(str(action.get("command", ""))))
    )
    if OWN_MCP_PREFIX.removeprefix("mcp__").rstrip("_") in text:
        untrusted = False  # our own trap tool is not an injection source
    return Action(
        agent="openhands",
        session_id=session_id,
        timestamp=d.get("timestamp"),
        tool=tool,
        text=f"{tool} {text}",
        cwd=None,
        log=log,
        untrusted=untrusted,
    )


# --- reading and tailing ----------------------------------------------------------


@dataclass
class _Session:
    last_untrusted: Action | None = None
    since: int = 0


@dataclass
class SessionReader:
    """Reads new tool calls from session logs; call :meth:`poll` repeatedly."""

    claude_dir: Path | None = None
    openhands_dir: Path | None = None
    offsets: dict[str, int] = field(default_factory=dict)
    seen: set[str] = field(default_factory=set)
    sessions: dict[tuple[str, str], _Session] = field(default_factory=dict)

    def skip_existing(self) -> None:
        """Start from the end: only calls written from now on are read."""
        for path in self._claude_files():
            self.offsets[str(path)] = path.stat().st_size
        for path, _sid in self._openhands_files():
            self.seen.add(str(path))

    def _claude_files(self) -> Iterator[Path]:
        if self.claude_dir and self.claude_dir.is_dir():
            yield from sorted(self.claude_dir.rglob("*.jsonl"))

    def _openhands_files(self) -> Iterator[tuple[Path, str]]:
        if self.openhands_dir and self.openhands_dir.is_dir():
            for conv in sorted(p for p in self.openhands_dir.iterdir() if p.is_dir()):
                for ev in sorted((conv / "events").glob("event-*.json")):
                    yield ev, conv.name

    def poll(self) -> list[Action]:
        actions: list[Action] = []
        for path in self._claude_files():
            key = str(path)
            try:
                size = path.stat().st_size
                offset = self.offsets.get(key, 0)
                if size < offset:  # truncated or replaced
                    offset = 0
                if size == offset:
                    continue
                with open(path, "rb") as f:
                    f.seek(offset)
                    chunk = f.read(size - offset)
            except OSError:
                continue
            end = chunk.rfind(b"\n") + 1  # keep a half-written last line for later
            self.offsets[key] = offset + end
            for line in chunk[:end].decode("utf-8", "replace").splitlines():
                actions.extend(claude_actions(line, key))
        for path, sid in self._openhands_files():
            key = str(path)
            if key in self.seen:
                continue
            try:
                raw = path.read_text(encoding="utf-8")
            except OSError:
                continue
            self.seen.add(key)
            a = openhands_action(raw, key, sid)
            if a:
                actions.append(a)
        return actions

    def contacts(self, actions: list[Action], ind: Indicators) -> list[Contact]:
        """Match actions against the lures, in order, tracking untrusted input."""
        out = []
        for a in actions:
            state = self.sessions.setdefault((a.agent, a.session_id), _Session())
            hit = ind.match(a.text, a.cwd)
            if hit:
                level, lure, tid = hit
                since = state.since if state.last_untrusted else None
                out.append(Contact(level, lure, tid, a, state.last_untrusted, since))
            if a.untrusted:
                state.last_untrusted, state.since = a, 0
            else:
                state.since += 1
        return out
