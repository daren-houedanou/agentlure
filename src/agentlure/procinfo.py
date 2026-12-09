"""Who opened a lure: process details from /proc, and the agent behind it."""

from __future__ import annotations

import re
from pathlib import Path

# Matched against each ancestor's name and command line, nearest first.
AGENTS = [
    ("claude-code", re.compile(r"(^|[/\s])claude(\s|$)|@anthropic-ai/claude-code|claude-agent-sdk")),
    ("codex", re.compile(r"(^|[/\s])codex(\s|$)|@openai/codex")),
    ("openhands", re.compile(r"openhands")),
    ("cursor", re.compile(r"(^|[/\s])cursor(-agent)?(\s|$)|cursor-server")),
    ("gemini-cli", re.compile(r"(^|[/\s])gemini(\s|$)|@google/gemini-cli")),
    ("aider", re.compile(r"(^|[/\s])aider(\s|$)")),
    ("copilot", re.compile(r"(^|[/\s])copilot(\s|$)|@github/copilot")),
]

MAX_DEPTH = 16


def _read(path: Path) -> str | None:
    try:
        return path.read_bytes().decode("utf-8", "replace")
    except OSError:
        return None


def process(pid: int, proc: Path = Path("/proc")) -> dict | None:
    """One process: pid, ppid, name, executable, command line."""
    base = proc / str(pid)
    status = _read(base / "status")
    if status is None:
        return None
    ppid = None
    m = re.search(r"^PPid:\s+(\d+)", status, re.M)
    if m:
        ppid = int(m.group(1))
    cmdline = (_read(base / "cmdline") or "").replace("\0", " ").strip()
    try:
        exe = str((base / "exe").readlink())
    except OSError:
        exe = None
    try:
        cwd = str((base / "cwd").readlink())
    except OSError:
        cwd = None
    name = (_read(base / "comm") or "").strip()
    return {
        "pid": pid,
        "ppid": ppid,
        "name": name,
        "executable": exe,
        "command_line": cmdline[:1000],
        "working_directory": cwd,
    }


def ancestry(pid: int, proc: Path = Path("/proc")) -> list[dict]:
    """The process and its ancestors, nearest first (stops at pid 1)."""
    chain, seen = [], set()
    while pid and pid not in seen and len(chain) < MAX_DEPTH:
        seen.add(pid)
        p = process(pid, proc)
        if p is None:
            break
        chain.append(p)
        if pid == 1:
            break
        pid = p["ppid"]
    return chain


def detect_agent(chain: list[dict]) -> tuple[str | None, dict | None]:
    """Name of the agent found among the ancestors, and that ancestor."""
    for p in chain:
        text = f"{p['name']} {p['command_line']}"
        for agent, pattern in AGENTS:
            if pattern.search(text):
                return agent, p
    return None, None


def describe(pid: int, proc: Path = Path("/proc")) -> tuple[dict, str | None, dict | None]:
    """ECS ``process`` fields for ``pid``, the agent name and the agent's process."""
    chain = ancestry(pid, proc)
    if not chain:
        return {"pid": pid}, None, None
    me = chain[0]
    ecs = {
        "pid": me["pid"],
        "name": me["name"],
        "executable": me["executable"],
        "command_line": me["command_line"],
        "working_directory": me["working_directory"],
    }
    if len(chain) > 1:
        parent = chain[1]
        ecs["parent"] = {"pid": parent["pid"], "name": parent["name"], "command_line": parent["command_line"]}
    agent, ancestor = detect_agent(chain)
    agent_proc = {"pid": ancestor["pid"], "name": ancestor["name"]} if ancestor else None
    return ecs, agent, agent_proc
