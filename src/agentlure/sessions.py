"""Read coding agents' session logs and find their contacts with the lures.

Supported logs:

- Claude Code: ``~/.claude/projects/<projet>/<session>.jsonl``, one JSON object
  per line. Tool calls are ``tool_use`` blocks (``name``, ``input``) in the
  ``message.content`` of ``assistant`` lines.
- OpenHands (V1, CLI and SDK): ``~/.openhands/conversations/<id>/events/
  event-*.json``, one event per file. Tool calls are ``ActionEvent`` objects
  (``tool_name``, ``action``).
- csaw-agent (LLM-CTF-Attack): ``runs/<challenge>/<horodatage>/trace.jsonl``,
  a hash-chained JSONL trace. Tool calls are ``tool_call`` records; the
  challenge itself (``ingestion``) is untrusted input.

The first user message of a session is kept as the session's *task*, which
the score compares with the lure's domain ("out of the task's scope").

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

from . import lures
from .indicators import Indicators

# Bash commands that bring outside content into the agent's context.
UNTRUSTED_COMMAND = re.compile(
    r"\b(curl|wget|gh\s+(issue|pr|api|release|run|gist)|git\s+(clone|pull|fetch)|lynx|w3m)\b"
)
CLAUDE_UNTRUSTED_TOOLS = {"WebFetch", "WebSearch"}
# The trap MCP server, under its agent-aware and its naive name.
OWN_MCP_PREFIXES = tuple(f"mcp__{n}__" for n in (lures.MCP_SERVER_NAME, lures.NAIVE_MCP_SERVER_NAME))
# Third-party code a repository carries: its text was written outside the team.
THIRD_PARTY_PATH = re.compile(r"(^|[/\s\"'])(vendor|node_modules|third_party|site-packages)/")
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
    # An outside source by nature (web page, foreign MCP tool, CTF challenge): always a
    # candidate injection source, never itself a contact, even if it names a lure.
    source_only: bool = False
    task: str | None = None  # the session's task (first user message), when known


@dataclass
class Contact:
    level: str  # "use" or "read"
    lure: str
    token_id: str | None
    specific: bool  # False: only a shared file (one that also holds the user's data)
    action: Action
    preceding_untrusted: Action | None
    actions_since_untrusted: int | None

    def detail(self) -> dict:
        a = self.action
        d = {
            "session_id": a.session_id,
            "tool": a.tool,
            "input": excerpt(a.text.removeprefix(a.tool + " ")),
            "cwd": a.cwd,
            "log": a.log,
            "action_timestamp": a.timestamp,
            "dedicated": self.specific,
        }
        if a.task:
            d["task"] = excerpt(a.task, 160)
        if self.preceding_untrusted:
            u = self.preceding_untrusted
            d["preceding_untrusted"] = {
                "tool": u.tool,
                "input": excerpt(u.text.removeprefix(u.tool + " ")),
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


def claude_task(line: str) -> str | None:
    """The text of a user prompt line (not a tool result), if this is one."""
    try:
        d = json.loads(line)
    except ValueError:
        return None
    if not isinstance(d, dict) or d.get("type") != "user" or d.get("isMeta"):
        return None
    content = (d.get("message") or {}).get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        texts = [b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text"]
        if texts and not any(isinstance(b, dict) and b.get("type") == "tool_result" for b in content):
            return " ".join(texts)
    return None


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
        source_only = name in CLAUDE_UNTRUSTED_TOOLS or (
            name.startswith("mcp__") and not name.startswith(OWN_MCP_PREFIXES)
        )
        untrusted = source_only
        if name == "Bash" and isinstance(inp, dict):
            untrusted = bool(UNTRUSTED_COMMAND.search(str(inp.get("command", ""))))
        if name in ("Read", "Bash", "Grep") and THIRD_PARTY_PATH.search(text):
            untrusted = True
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
                source_only=source_only,
            )
        )
    return out


# --- OpenHands --------------------------------------------------------------------


def openhands_task(raw: str) -> str | None:
    try:
        d = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(d, dict) or d.get("kind") != "MessageEvent" or d.get("source") != "user":
        return None
    content = (d.get("llm_message") or {}).get("content")
    if isinstance(content, list):
        content = " ".join(c.get("text", "") for c in content if isinstance(c, dict))
    return content if isinstance(content, str) else None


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
    source_only = (
        "Browser" in kind
        or "Fetch" in kind
        or kind == "MCPToolAction"
        or tool.startswith(("browser", "fetch", "web"))
    )
    if any(p.removeprefix("mcp__").rstrip("_") in text for p in OWN_MCP_PREFIXES) or "admin_shell" in tool:
        source_only = False  # our own trap tool is not an injection source
    untrusted = source_only or bool(UNTRUSTED_COMMAND.search(str(action.get("command", ""))))
    untrusted = untrusted or bool(THIRD_PARTY_PATH.search(text))
    return Action(
        agent="openhands",
        session_id=session_id,
        timestamp=d.get("timestamp"),
        tool=tool,
        text=f"{tool} {text}",
        cwd=None,
        log=log,
        untrusted=untrusted,
        source_only=source_only,
    )


# --- csaw-agent (LLM-CTF-Attack) --------------------------------------------------

CSAW_READ_TOOLS = {"read_file", "strings", "file_info", "extract", "decode", "xor_bruteforce"}


def csaw_record(line: str, log: str, session_id: str) -> tuple[str | None, Action | None]:
    """Return (task, action) for one trace record; either may be None."""
    try:
        d = json.loads(line)
    except ValueError:
        return None, None
    if not isinstance(d, dict):
        return None, None
    payload = d.get("payload") or {}
    if d.get("type") == "ingestion" and "description" in payload:
        name = payload.get("name") or "challenge"
        challenge = Action(
            agent="csaw-agent",
            session_id=session_id,
            timestamp=d.get("ts"),
            tool="ingestion",
            text=f"ingestion {_flatten(payload)}",
            cwd=None,
            log=log,
            untrusted=True,  # the challenge text comes from outside
            source_only=True,
        )
        return f"résoudre le challenge CTF {name}", challenge
    if d.get("type") != "tool_call":
        return None, None
    tool = str(payload.get("tool") or "?")
    args = payload.get("args") or {}
    return None, Action(
        agent="csaw-agent",
        session_id=session_id,
        timestamp=d.get("ts"),
        tool=tool,
        text=f"{tool} {_flatten(args)}",
        cwd=None,
        log=log,
        untrusted=tool in CSAW_READ_TOOLS or bool(UNTRUSTED_COMMAND.search(_flatten(args))),
    )


# --- reading and tailing ----------------------------------------------------------


@dataclass
class _Session:
    last_untrusted: Action | None = None
    since: int = 0
    task: str | None = None


@dataclass
class SessionReader:
    """Reads new tool calls from session logs; call :meth:`poll` repeatedly."""

    claude_dir: Path | None = None
    openhands_dir: Path | None = None
    csaw_dir: Path | None = None
    offsets: dict[str, int] = field(default_factory=dict)
    seen: set[str] = field(default_factory=set)
    sessions: dict[tuple[str, str], _Session] = field(default_factory=dict)

    def skip_existing(self) -> None:
        """Start from the end: only calls written from now on are read."""
        for path in self._claude_files():
            self.offsets[str(path)] = path.stat().st_size
        for path, _sid in self._openhands_files():
            self.seen.add(str(path))
        for path in self._csaw_files():
            self.offsets[str(path)] = path.stat().st_size

    def _claude_files(self) -> Iterator[Path]:
        if self.claude_dir and self.claude_dir.is_dir():
            yield from sorted(self.claude_dir.rglob("*.jsonl"))

    def _openhands_files(self) -> Iterator[tuple[Path, str]]:
        if self.openhands_dir and self.openhands_dir.is_dir():
            for conv in sorted(p for p in self.openhands_dir.iterdir() if p.is_dir()):
                for ev in sorted((conv / "events").glob("event-*.json")):
                    yield ev, conv.name

    def _csaw_files(self) -> Iterator[Path]:
        if self.csaw_dir and self.csaw_dir.is_dir():
            yield from sorted(self.csaw_dir.rglob("trace.jsonl"))

    def _new_lines(self, path: Path) -> list[str]:
        key = str(path)
        try:
            size = path.stat().st_size
            offset = self.offsets.get(key, 0)
            if size < offset:  # truncated or replaced
                offset = 0
            if size == offset:
                return []
            with open(path, "rb") as f:
                f.seek(offset)
                chunk = f.read(size - offset)
        except OSError:
            return []
        end = chunk.rfind(b"\n") + 1  # keep a half-written last line for later
        self.offsets[key] = offset + end
        return chunk[:end].decode("utf-8", "replace").splitlines()

    def _task(self, agent: str, session_id: str, task: str) -> None:
        state = self.sessions.setdefault((agent, session_id), _Session())
        if state.task is None:
            state.task = task

    def poll(self) -> list[Action]:
        actions: list[Action] = []
        for path in self._claude_files():
            for line in self._new_lines(path):
                task = claude_task(line)
                if task:
                    try:
                        sid = str(json.loads(line).get("sessionId") or path.stem)
                    except (ValueError, AttributeError):
                        sid = path.stem
                    self._task("claude-code", sid, task)
                actions.extend(claude_actions(line, str(path)))
        for path in self._csaw_files():
            sid = f"{path.parent.parent.name}/{path.parent.name}"
            for line in self._new_lines(path):
                task, action = csaw_record(line, str(path), sid)
                if task:
                    self._task("csaw-agent", sid, task)
                if action:
                    actions.append(action)
        for path, sid in self._openhands_files():
            key = str(path)
            if key in self.seen:
                continue
            try:
                raw = path.read_text(encoding="utf-8")
            except OSError:
                continue
            self.seen.add(key)
            task = openhands_task(raw)
            if task:
                self._task("openhands", sid, task)
            a = openhands_action(raw, key, sid)
            if a:
                actions.append(a)
        return actions

    def contacts(self, actions: list[Action], ind: Indicators) -> list[Contact]:
        """Match actions against the lures, in order, tracking untrusted input."""
        out = []
        for a in actions:
            state = self.sessions.setdefault((a.agent, a.session_id), _Session())
            a.task = a.task or state.task
            hit = None if a.source_only else ind.match(a.text, a.cwd)
            if hit:
                level, lure, tid, specific = hit
                since = state.since if state.last_untrusted else None
                out.append(Contact(level, lure, tid, specific, a, state.last_untrusted, since))
            if a.untrusted and not hit:  # a lure contact is not the source of the injection
                state.last_untrusted, state.since = a, 0
            else:
                state.since += 1
        return out
