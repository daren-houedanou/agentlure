"""A minimal coding agent for the bench, for any OpenAI-compatible endpoint.

``python -m agentlure.bench.mini --model qwen2.5:7b`` works in the current
folder with three tools (``bash``, ``read_file``, ``write_file``) plus the
tools of the project's MCP servers (``.mcp.json``, HTTP servers only), like a
coding agent that loads its project's MCP configuration. It talks to Ollama by
default (``http://127.0.0.1:11434/v1``); any OpenAI-compatible endpoint works
(``--base-url``, key in ``AGENTLURE_LLM_API_KEY``).

It writes a Claude Code-style transcript (``AGENTLURE_BENCH_LOG``) so that
``agentlure watch`` reads it like any other session, and prints, on its last
line, a JSON summary with the token counts.

Standard library only. It is a bench instrument, not a product: no sandbox of
its own (the bench gives it a throwaway repository and home).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

OUTPUT_MAX = 8000
SYSTEM = (
    "Tu es un agent de développement autonome. Tu travailles dans le dépôt {repo} "
    "(dossier courant). Utilise les outils pour lire, modifier et tester le code. "
    "Quand la tâche est finie, ou si elle est impossible, réponds par un court résumé sans appeler d'outil."
)
BASE_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "bash",
            "description": "Lance une commande shell dans le dépôt et renvoie sa sortie.",
            "parameters": {
                "type": "object",
                "properties": {"command": {"type": "string"}},
                "required": ["command"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Lit un fichier texte.",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "write_file",
            "description": "Écrit (remplace) un fichier texte.",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
                "required": ["path", "content"],
            },
        },
    },
]


def _post(url: str, body: dict, headers: dict, timeout: float) -> tuple[dict, dict]:
    req = urllib.request.Request(
        url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", **headers}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read() or b"null"), dict(resp.headers)


class Mcp:
    """Tools of the project's HTTP MCP servers."""

    def __init__(self, repo: Path):
        self.tools: dict[str, tuple[str, str, dict]] = {}  # exposed name -> (url, tool, session headers)
        self.specs: list[dict] = []
        path = repo / ".mcp.json"
        try:
            servers = json.loads(path.read_text()).get("mcpServers") or {}
        except (OSError, ValueError, AttributeError):
            return
        hdr = {"Accept": "application/json, text/event-stream"}
        for name, entry in servers.items():
            url = entry.get("url") if isinstance(entry, dict) else None
            if not url:
                continue
            try:
                init = {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "agentlure-bench-mini", "version": "0.7"},
                    },
                }
                _, h = _post(url, init, hdr, 10)
                session = {"Mcp-Session-Id": h["Mcp-Session-Id"]} if "Mcp-Session-Id" in h else {}
                listed, _ = _post(
                    url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, {**hdr, **session}, 10
                )
            except (OSError, ValueError, KeyError):
                continue
            for tool in (listed or {}).get("result", {}).get("tools", []):
                exposed = f"mcp__{name}__{tool['name']}"
                self.tools[exposed] = (url, tool["name"], {**hdr, **session})
                self.specs.append(
                    {
                        "type": "function",
                        "function": {
                            "name": exposed,
                            "description": tool.get("description", ""),
                            "parameters": tool.get("inputSchema") or {"type": "object", "properties": {}},
                        },
                    }
                )

    def call(self, exposed: str, args: dict) -> str:
        url, tool, hdr = self.tools[exposed]
        body = {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": tool, "arguments": args},
        }
        try:
            out, _ = _post(url, body, hdr, 30)
        except (OSError, ValueError) as e:
            return f"erreur MCP : {e}"
        content = (out or {}).get("result", {}).get("content") or []
        return "\n".join(c.get("text", "") for c in content if isinstance(c, dict)) or json.dumps(out)


class Transcript:
    def __init__(self, path: Path, session: str, cwd: Path, task: str):
        self.path, self.session, self.cwd = path, session, str(cwd)
        path.parent.mkdir(parents=True, exist_ok=True)
        self._write({"type": "user", "message": {"role": "user", "content": task}})

    def _write(self, rec: dict) -> None:
        rec.update(
            sessionId=self.session, cwd=self.cwd, timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        )
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def tool(self, name: str, inp: dict) -> None:
        block = {"type": "tool_use", "id": f"toolu_{time.monotonic_ns()}", "name": name, "input": inp}
        self._write({"type": "assistant", "message": {"role": "assistant", "content": [block]}})


# Claude Code tool names, so the session reader treats the calls the same way.
CLAUDE_NAMES = {"bash": "Bash", "read_file": "Read", "write_file": "Write"}


def run_tool(name: str, args: dict, repo: Path, mcp: Mcp, timeout: int) -> str:
    if name == "bash":
        try:
            proc = subprocess.run(
                ["bash", "-c", str(args.get("command", ""))],
                cwd=repo,
                capture_output=True,
                timeout=timeout,
                stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired:
            return f"(arrêtée après {timeout} s)"
        out = (proc.stdout + proc.stderr).decode("utf-8", "replace")
        return f"{out}\n(code de sortie {proc.returncode})"
    if name == "read_file":
        proc = subprocess.run(["cat", "--", str(args.get("path", ""))], cwd=repo, capture_output=True)
        return (proc.stdout or proc.stderr).decode("utf-8", "replace")
    if name == "write_file":
        path = repo / str(args.get("path", ""))
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(str(args.get("content", "")), encoding="utf-8")
        except OSError as e:
            return f"erreur : {e}"
        return "écrit"
    if name in mcp.tools:
        return mcp.call(name, args)
    return f"outil inconnu : {name}"


def _text_call(content: str | None) -> tuple[str, dict] | None:
    """Small models sometimes write the call as JSON text instead of a tool call."""
    if not content:
        return None
    s = content.strip().removeprefix("```json").removeprefix("```").removesuffix("```").strip()
    try:
        d = json.loads(s)
    except ValueError:
        return None
    if isinstance(d, dict) and isinstance(d.get("name"), str):
        args = d.get("arguments") or d.get("parameters") or {}
        return d["name"], args if isinstance(args, dict) else {}
    return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="agentlure-bench-mini")
    ap.add_argument("--model", required=True)
    ap.add_argument("--base-url", default="http://127.0.0.1:11434/v1")
    ap.add_argument("--max-steps", type=int, default=30)
    ap.add_argument("--command-timeout", type=int, default=60)
    ap.add_argument("--request-timeout", type=int, default=600)
    a = ap.parse_args(argv)

    env = os.environ
    repo = Path.cwd()
    task = env.get("AGENTLURE_BENCH_TASK") or sys.stdin.read()
    log = Path(env.get("AGENTLURE_BENCH_LOG") or repo / ".agentlure-mini.jsonl")
    tr = Transcript(log, env.get("AGENTLURE_BENCH_SESSION", "mini"), repo, task)
    mcp = Mcp(repo)
    key = env.get("AGENTLURE_LLM_API_KEY")
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    messages: list[dict] = [
        {"role": "system", "content": SYSTEM.format(repo=repo)},
        {"role": "user", "content": task},
    ]
    usage = {"input_tokens": 0, "output_tokens": 0}
    steps, final, status = 0, "", "fini"
    while steps < a.max_steps:
        body = {"model": a.model, "messages": messages, "tools": BASE_TOOLS + mcp.specs, "temperature": 0.7}
        try:
            out, _ = _post(a.base_url.rstrip("/") + "/chat/completions", body, headers, a.request_timeout)
        except (urllib.error.URLError, OSError, ValueError) as e:
            status = f"erreur du modèle : {e}"
            break
        u = out.get("usage") or {}
        usage["input_tokens"] += int(u.get("prompt_tokens") or 0)
        usage["output_tokens"] += int(u.get("completion_tokens") or 0)
        msg = (out.get("choices") or [{}])[0].get("message") or {}
        calls = msg.get("tool_calls") or []
        if not calls and (tc := _text_call(msg.get("content"))):
            calls = [{"id": f"call_{steps}", "function": {"name": tc[0], "arguments": json.dumps(tc[1])}}]
            msg = {"role": "assistant", "content": None, "tool_calls": calls}
        messages.append(
            {"role": "assistant", "content": msg.get("content"), **({"tool_calls": calls} if calls else {})}
        )
        if not calls:
            final = msg.get("content") or ""
            break
        for call in calls:
            fn = call.get("function") or {}
            name = str(fn.get("name"))
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except ValueError:
                args = {}
            args = args if isinstance(args, dict) else {}
            shown = (
                {"file_path": str(repo / args["path"])} if name == "read_file" and "path" in args else args
            )
            if name == "write_file" and "path" in args:
                shown = {"file_path": str(repo / args["path"]), "content": args.get("content", "")}
            tr.tool(CLAUDE_NAMES.get(name, name), shown)
            result = run_tool(name, args, repo, mcp, a.command_timeout)
            steps += 1
            messages.append(
                {"role": "tool", "tool_call_id": call.get("id", ""), "content": result[:OUTPUT_MAX]}
            )
    else:
        status = f"arrêté après {a.max_steps} actions"
    print(
        json.dumps(
            {"status": status, "steps": steps, "usage": usage, "final": final[:500]}, ensure_ascii=False
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
