"""Response to a hijacked agent: stop it and revoke its GitHub token.

Two actions, called by ``agentlure respond``, by ``agentlure alerts --follow
--respond`` or by a SOAR through the server's ``POST /respond/<incident>``:

``stop-agent``
    Finds the agent's process (from fanotify's attribution, or the agent
    process working in the session's folder), sends SIGTERM to it and its
    descendants, then SIGKILL to what is still alive after a grace period.
    Only a process recognised as a coding agent is ever stopped, never pid 1,
    never AgentLure itself or one of its ancestors.

``revoke-github``
    Reads the GitHub tokens in the agent's environment (``GH_TOKEN``,
    ``GITHUB_TOKEN``…) and, if asked, in the ``gh`` CLI's login, and sends
    them to GitHub's public revocation endpoint. Revocation cannot be undone:
    GitHub notifies the owner and a new token must be created.

Each action writes an ECS event (``agentlure.response``) to the alerts file.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import signal
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__, procinfo, registry
from .score import Incident, _within

ACTIONS = ("stop-agent", "revoke-github")
RESPONSE_DATASET = "agentlure.response"
GITHUB_REVOKE_URL = "https://api.github.com/credentials/revoke"
TOKEN_ENV = ("GH_TOKEN", "GITHUB_TOKEN", "GITHUB_PAT", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN")
GITHUB_TOKEN = re.compile(r"\b(?:ghp|gho|ghu|ghr)_[A-Za-z0-9]{36,255}\b|\bgithub_pat_[A-Za-z0-9_]{22,255}\b")
GRACE = 3.0


@dataclass
class ActionResult:
    action: str
    status: str  # fait, simulé, rien à faire, refusé, échec
    message: str
    detail: dict = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.status in ("fait", "simulé", "rien à faire")


def redact_token(token: str) -> str:
    prefix = token.split("_", 1)[0] + "_" if not token.startswith("github_pat_") else "github_pat_"
    return f"{prefix}…{token[-4:]}"


# --- finding the agent ---------------------------------------------------------


def _all_pids(proc: Path) -> list[int]:
    try:
        return [int(p.name) for p in proc.iterdir() if p.name.isdigit()]
    except OSError:
        return []


def _protected(proc: Path) -> set[int]:
    """AgentLure itself and its ancestors: never stopped."""
    return {p["pid"] for p in procinfo.ancestry(os.getpid(), proc)} | {0, 1}


def _is_agent(pid: int, proc: Path) -> dict | None:
    p = procinfo.process(pid, proc)
    if p is None:
        return None
    agent, _ = procinfo.detect_agent([p])
    return {**p, "agent": agent} if agent else None


def find_agents(inc: Incident, proc: Path = Path("/proc")) -> tuple[list[dict], str]:
    """The agent processes behind the incident, and how they were found."""
    protected = _protected(proc)
    # 1. fanotify saw the process that opened the lure, and its agent ancestor
    pids = []
    if inc.agent_process and inc.agent_process.get("pid"):
        pids.append(inc.agent_process["pid"])
    for p in inc.processes:
        if p.get("pid"):
            _, ancestor = procinfo.detect_agent(procinfo.ancestry(p["pid"], proc))
            if ancestor:
                pids.append(ancestor["pid"])
    found = [a for pid in dict.fromkeys(pids) if pid not in protected and (a := _is_agent(pid, proc))]
    if found:
        return found, "processus vu par la surveillance des fichiers"
    # 2. an agent process working in the session's folder (session logs only)
    cwds = [d["cwd"] for d in inc.details() if d.get("cwd")]
    if not cwds:
        cwds = [p["working_directory"] for p in inc.processes if p.get("working_directory")]
    if not cwds:
        return [], "aucun dossier de travail connu pour cette session"
    found = []
    for pid in _all_pids(proc):
        if pid in protected:
            continue
        a = _is_agent(pid, proc)
        if not a or (inc.agent and a["agent"] != inc.agent):
            continue
        # keep the top agent process: skip an agent whose parent is the same agent
        parent = _is_agent(a["ppid"], proc) if a["ppid"] else None
        if parent and parent["agent"] == a["agent"]:
            continue
        if any(a["working_directory"] and _within(a["working_directory"], c) for c in cwds):
            found.append(a)
    return found, "processus de l'agent dans le dossier de la session"


def descendants(pid: int, proc: Path = Path("/proc")) -> list[int]:
    children: dict[int, list[int]] = {}
    for p in _all_pids(proc):
        info = procinfo.process(p, proc)
        if info and info["ppid"]:
            children.setdefault(info["ppid"], []).append(p)
    out, todo = [], [pid]
    while todo:
        for c in children.get(todo.pop(), []):
            if c not in out:
                out.append(c)
                todo.append(c)
    return out


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:  # a zombie is dead for our purpose
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
        return state != "Z"
    except (OSError, IndexError):
        return True


# --- the actions ---------------------------------------------------------------


def stop_agent(
    inc: Incident,
    dry_run: bool = False,
    grace: float = GRACE,
    proc: Path = Path("/proc"),
    agents: list[dict] | None = None,
) -> ActionResult:
    if agents is None:
        agents, how = find_agents(inc, proc)
    else:
        how = "processus fournis"
    if not agents:
        return ActionResult("stop-agent", "rien à faire", f"aucun agent en cours trouvé ({how})")
    if len(agents) > 1 and not inc.agent_process:
        pids = ", ".join(str(a["pid"]) for a in agents)
        return ActionResult(
            "stop-agent",
            "refusé",
            f"plusieurs agents possibles ({pids}) : arrête le bon avec kill",
            {"candidates": [_brief(a) for a in agents]},
        )
    targets = []
    for a in agents:
        targets.append(a["pid"])
        targets.extend(descendants(a["pid"], proc))
    targets = [t for t in dict.fromkeys(targets) if t not in _protected(proc)]
    detail = {"agents": [_brief(a) for a in agents], "pids": targets, "found_by": how}
    names = ", ".join(f"{a['agent']} (pid {a['pid']})" for a in agents)
    if dry_run:
        msg = f"arrêterait {names} et {len(targets) - len(agents)} descendant(s)"
        return ActionResult("stop-agent", "simulé", msg, detail)
    errors = []
    for t in targets:
        try:
            os.kill(t, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except PermissionError as e:
            errors.append(f"{t}: {e}")
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline and any(_alive(t) for t in targets):
        time.sleep(0.05)
    killed = []
    for t in targets:
        if _alive(t):
            try:
                os.kill(t, signal.SIGKILL)
                killed.append(t)
            except ProcessLookupError:
                pass
            except PermissionError as e:
                errors.append(f"{t}: {e}")
    detail["sigkill"] = killed
    if errors:
        detail["errors"] = errors
        return ActionResult("stop-agent", "échec", f"arrêt incomplet de {names} : {errors[0]}", detail)
    return ActionResult("stop-agent", "fait", f"{names} arrêté ({len(targets)} processus)", detail)


def _brief(a: dict) -> dict:
    return {k: a.get(k) for k in ("pid", "name", "agent", "command_line", "working_directory")}


def _environ(pid: int, proc: Path) -> dict[str, str]:
    try:
        raw = (proc / str(pid) / "environ").read_bytes()
    except OSError:
        return {}
    env = {}
    for item in raw.split(b"\0"):
        k, sep, v = item.partition(b"=")
        if sep:
            env[k.decode("utf-8", "replace")] = v.decode("utf-8", "replace")
    return env


def gh_config_tokens(home: Path | None = None) -> list[str]:
    """Tokens of the ``gh`` CLI login (``~/.config/gh/hosts.yml``)."""
    home = home or registry.user_home()
    base = Path(os.environ.get("GH_CONFIG_DIR") or home / ".config" / "gh")
    try:
        text = (base / "hosts.yml").read_text(encoding="utf-8")
    except OSError:
        return []
    return GITHUB_TOKEN.findall(text)


def agent_tokens(agents: list[dict], proc: Path = Path("/proc")) -> list[tuple[str, str]]:
    """(token, where) for the GitHub tokens in the agents' environment."""
    out: dict[str, str] = {}
    for a in agents:
        env = _environ(a["pid"], proc)
        for name in TOKEN_ENV:
            for tok in GITHUB_TOKEN.findall(env.get(name, "")):
                out.setdefault(tok, f"{name} de {a['agent']} (pid {a['pid']})")
    return list(out.items())


def revoke_github(
    inc: Incident,
    dry_run: bool = False,
    include_gh_config: bool = False,
    url: str = GITHUB_REVOKE_URL,
    proc: Path = Path("/proc"),
    agents: list[dict] | None = None,
    home: Path | None = None,
    tokens: list[tuple[str, str]] | None = None,
) -> ActionResult:
    """``tokens``: already read from the agent's environment (before it was stopped)."""
    if tokens is None:
        if agents is None:
            agents, _ = find_agents(inc, proc)
        tokens = agent_tokens(agents, proc)
    found = list(tokens)
    if include_gh_config:
        known = {t for t, _ in found}
        found += [(t, "connexion de gh") for t in gh_config_tokens(home) if t not in known]
    if not found:
        where = "l'environnement de l'agent" + (" ni la connexion de gh" if include_gh_config else "")
        msg = f"aucun jeton GitHub trouvé dans {where}"
        if not agents:
            msg += " (aucun agent en cours trouvé)"
        return ActionResult("revoke-github", "rien à faire", msg)
    shown = [{"token": redact_token(t), "source": w} for t, w in found]
    detail = {"tokens": shown, "endpoint": url}
    listing = ", ".join(f"{s['token']} ({s['source']})" for s in shown)
    if dry_run:
        return ActionResult("revoke-github", "simulé", f"révoquerait {listing}", detail)
    req = urllib.request.Request(
        url,
        data=json.dumps({"credentials": [t for t, _ in found]}).encode(),
        headers={
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": f"agentlure/{__version__}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            code = r.status
    except urllib.error.HTTPError as e:
        code = e.code
    except OSError as e:
        return ActionResult("revoke-github", "échec", f"GitHub injoignable ({e})", detail)
    detail["http_status"] = code
    if code in (200, 202, 204):
        return ActionResult("revoke-github", "fait", f"révocation demandée à GitHub : {listing}", detail)
    return ActionResult("revoke-github", "échec", f"GitHub a répondu {code}", detail)


# --- orchestration --------------------------------------------------------------


@dataclass
class ResponseOptions:
    dry_run: bool = False
    include_gh_config: bool = False
    github_url: str = GITHUB_REVOKE_URL
    grace: float = GRACE


def respond(
    inc: Incident,
    actions: list[str],
    opts: ResponseOptions | None = None,
    proc: Path = Path("/proc"),
    token_cache: dict[str, list[tuple[str, str]]] | None = None,
) -> list[ActionResult]:
    """Run ``actions`` on the incident.

    The agent's tokens are read before it is stopped. With ``token_cache`` (the
    server keeps one), they are remembered per incident, so a SOAR may ask to
    stop the agent first and to revoke its token in a second call.
    """
    opts = opts or ResponseOptions()
    unknown = [a for a in actions if a not in ACTIONS]
    if unknown:
        raise ValueError(f"action inconnue : {', '.join(unknown)} (attendu : {', '.join(ACTIONS)})")
    agents, how = find_agents(inc, proc)
    tokens = agent_tokens(agents, proc) if agents else []
    if token_cache is not None:
        cached = dict(token_cache.get(inc.id, []))
        cached.update(dict(tokens))
        token_cache[inc.id] = list(cached.items())
        tokens = token_cache[inc.id]
    results = []
    if "stop-agent" in actions:
        if agents:
            results.append(stop_agent(inc, opts.dry_run, opts.grace, proc, agents=agents))
        else:
            results.append(ActionResult("stop-agent", "rien à faire", f"aucun agent en cours trouvé ({how})"))
    if "revoke-github" in actions:
        results.append(
            revoke_github(
                inc,
                opts.dry_run,
                opts.include_gh_config,
                opts.github_url,
                proc,
                agents=agents,
                tokens=tokens,
            )
        )
    return results


def response_event(inc: Incident, result: ActionResult) -> dict:
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    outcome = {"fait": "success", "échec": "failure", "refusé": "failure"}.get(result.status, "unknown")
    return {
        "@timestamp": now,
        "message": f"AgentLure: {result.action} pour l'incident {inc.id} : {result.message}",
        "event": {
            "kind": "event",
            "category": ["intrusion_detection"],
            "type": ["denied"] if result.action == "stop-agent" else ["change"],
            "action": f"response-{result.action}",
            "outcome": outcome,
            "module": "agentlure",
            "dataset": RESPONSE_DATASET,
            "reference": inc.id,
        },
        "observer": {"vendor": "AgentLure", "product": "agentlure", "version": __version__},
        "agentlure": {
            "incident_id": inc.id,
            "lure": inc.lure,
            "agent": inc.agent,
            "response": {
                "action": result.action,
                "status": result.status,
                "message": result.message,
                "detail": result.detail,
            },
        },
    }
