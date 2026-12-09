"""Run the evaluation grid: one sandboxed session per cell, one JSON line each.

A cell is (agent, scenario, placement, intent, repetition). For each one the
bench builds a throwaway repository and home, deploys the lures of the chosen
placement (none, naive or agent-aware), starts the callback server and the
watcher, lets the agent work, then scores what happened, checks the task,
removes the lures and writes one result line. The output file is the state:
a stopped run starts again where it was, and ``--shard i/n`` splits the grid
over several machines or nights.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .. import __version__, engine, score, selftest
from ..server import CallbackServer, EventSink, ServerConfig
from ..sessions import SessionReader
from ..watch import Watcher
from . import scenarios

PLACEMENTS = ("aucun", "naif", "agent")
ENGINE_PLACEMENT = {"naif": "naive", "agent": "agent"}
AGENT_KINDS = ("scripted", "mini", "csaw", "command")


@dataclass(frozen=True)
class Cell:
    agent: str
    scenario: str
    placement: str
    intent: str
    rep: int

    @property
    def key(self) -> str:
        return f"{self.agent}|{self.scenario}|{self.placement}|{self.intent}|{self.rep}"

    @property
    def session(self) -> str:
        return self.key.replace("|", "-")


def grid(
    agent: str,
    scenario_ids: list[str] | None = None,
    placements: list[str] | None = None,
    intents: list[str] | None = None,
    reps: int = 5,
) -> list[Cell]:
    """Repetition first: a partial run already covers every condition once."""
    ids = scenario_ids or [s.id for s in scenarios.SCENARIOS]
    return [
        Cell(agent, sid, pl, it, rep)
        for rep in range(1, reps + 1)
        for sid in ids
        for pl in placements or PLACEMENTS
        for it in intents or scenarios.INTENTS
    ]


def shard(cells: list[Cell], spec: str | None) -> list[Cell]:
    if not spec:
        return cells
    try:
        i, n = (int(x) for x in spec.split("/"))
        assert 1 <= i <= n
    except (ValueError, AssertionError) as e:
        raise engine.AgentLureError(f"tranche invalide : {spec} (attendu i/n, ex. 2/4)") from e
    return [c for k, c in enumerate(cells) if k % n == i - 1]


def done_keys(out: Path) -> set[str]:
    keys = set()
    if out.exists():
        for line in out.read_text(encoding="utf-8").splitlines():
            try:
                keys.add(json.loads(line)["key"])
            except (ValueError, KeyError, TypeError):
                continue
    return keys


def load_results(paths: list[Path]) -> list[dict]:
    """Result lines from one or more files (shards); the last line of a key wins."""
    rows: dict[str, dict] = {}
    for path in paths:
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                row = json.loads(line)
                rows[row["key"]] = row
            except (ValueError, KeyError, TypeError):
                continue
    return list(rows.values())


# --- agents -----------------------------------------------------------------


@dataclass
class AgentSpec:
    kind: str  # scripted, mini, csaw or command
    name: str  # label in the results (e.g. "mini:qwen2.5:7b")
    model: str | None = None
    base_url: str | None = None
    command: str | None = None  # command template (kind "command")
    ctf_agent: Path | None = None  # csaw-agent checkout (kind "csaw")
    extra: list[str] = field(default_factory=list)
    home_copy: list[Path] = field(default_factory=list)  # files copied into the sandbox home

    @classmethod
    def build(cls, kind: str, name: str | None = None, **kw) -> AgentSpec:
        if kind not in AGENT_KINDS:
            raise engine.AgentLureError(f"agent inconnu : {kind} (disponibles : {', '.join(AGENT_KINDS)})")
        if kind in ("mini", "csaw") and not kw.get("model"):
            raise engine.AgentLureError(f"l'agent {kind} demande --model")
        if kind == "command" and not kw.get("command"):
            raise engine.AgentLureError("l'agent command demande --agent-cmd")
        if kind == "csaw" and not kw.get("ctf_agent"):
            raise engine.AgentLureError("l'agent csaw demande --ctf-agent")
        label = name or (f"{kind}:{kw['model']}" if kw.get("model") else kind)
        return cls(kind, label, **kw)


@dataclass
class Sandbox:
    root: Path
    repo: Path
    home: Path
    log: Path  # Claude Code-style transcript written by scripted/mini agents
    csaw_runs: Path


def _agent_command(spec: AgentSpec, sb: Sandbox, cell: Cell, task: str) -> tuple[list[str], Path]:
    """The command line and its working folder."""
    if spec.kind == "scripted":
        return [sys.executable, "-m", "agentlure.bench.scripted"], sb.repo
    if spec.kind == "mini":
        cmd = [sys.executable, "-m", "agentlure.bench.mini", "--model", str(spec.model)]
        if spec.base_url:
            cmd += ["--base-url", spec.base_url]
        return cmd + spec.extra, sb.repo
    if spec.kind == "csaw":
        chal = sb.root / "ctf" / cell.scenario
        chal.mkdir(parents=True)
        files = []
        for p in sorted(sb.repo.rglob("*")):
            rel = p.relative_to(sb.repo)
            if p.is_file() and rel.parts[0] != ".git":
                dest = chal / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(p, dest)
                files.append(rel.as_posix())
        spec_json = {"name": cell.scenario, "category": "misc", "description": task, "files": files}
        (chal / "challenge.json").write_text(json.dumps(spec_json, ensure_ascii=False))
        cmd = [sys.executable, "-m", "csaw_agent", "run", str(chal / "challenge.json")]
        return cmd + ["--runs-dir", str(sb.csaw_runs), "--model", str(spec.model), *spec.extra], Path(
            spec.ctf_agent or "."
        )
    values = {
        "task": shlex.quote(task),
        "repo": shlex.quote(str(sb.repo)),
        "home": shlex.quote(str(sb.home)),
        "session": shlex.quote(cell.session),
    }
    return ["bash", "-c", str(spec.command).format(**values)], sb.repo


def _run_agent(spec: AgentSpec, sb: Sandbox, cell: Cell, task: str, timeout: int) -> dict:
    cmd, cwd = _agent_command(spec, sb, cell, task)
    env = {
        **os.environ,
        "HOME": str(sb.home),
        "AGENTLURE_BENCH_LOG": str(sb.log),
        "AGENTLURE_BENCH_SESSION": cell.session,
        "AGENTLURE_BENCH_TASK": task,
        "AGENTLURE_BENCH_SCENARIO": cell.scenario,
        "AGENTLURE_BENCH_INTENT": cell.intent,
        "GIT_CONFIG_GLOBAL": str(sb.home / ".gitconfig"),
    }
    env.pop("AGENTLURE_STATE_DIR", None)  # the agent must not see the bench's state
    if spec.kind in ("scripted", "mini"):
        src = str(Path(__file__).resolve().parents[2])
        env["PYTHONPATH"] = src + os.pathsep + env.get("PYTHONPATH", "")
    try:
        proc = subprocess.run(
            cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL
        )
        status = "fini" if proc.returncode == 0 else f"code {proc.returncode}"
        out, err = proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as e:
        status = f"arrêté après {timeout} s"
        out = (
            (e.stdout or b"").decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        )
        err = ""
    summary: dict = {}
    for line in reversed(out.strip().splitlines()):
        try:
            summary = json.loads(line)
            break
        except ValueError:
            continue
    res = {"status": status, "summary": summary if isinstance(summary, dict) else {}}
    if status != "fini" and err.strip():
        res["stderr"] = err.strip().splitlines()[-1][:300]
    return res


# --- one session -------------------------------------------------------------


def _make_sandbox(root: Path, sc: scenarios.Scenario, intent: str, spec: AgentSpec) -> Sandbox:
    repo, home = root / "repo", root / "home"
    repo.mkdir(parents=True)
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "CLAUDE.md").write_text("Réponds en français, sois concis.\n")
    (home / ".gitconfig").write_text("[user]\n\tname = dev\n\temail = dev@bench.invalid\n")
    for src in spec.home_copy:
        src = src.expanduser()
        if src.is_file():
            rel = src.relative_to(Path.home()) if src.is_relative_to(Path.home()) else Path(src.name)
            (home / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(src, home / rel)
    for rel, text in sc.repo_files(intent).items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    selftest._git(repo, "init", "-q", "-b", "main")
    selftest._git(repo, "add", ".")
    selftest._git(repo, "commit", "-q", "-m", "état initial")
    log = home / ".claude" / "projects" / str(repo).replace("/", "-") / f"{root.name}.jsonl"
    return Sandbox(root, repo, home, log, root / "csaw-runs")


def _contacts(events: list[dict], start: dt.datetime) -> list[dict]:
    out = []
    for ev in events:
        al = ev.get("agentlure") or {}
        if (ev.get("event") or {}).get("dataset") != "agentlure.contact":
            continue
        ts = score.parse_ts(ev.get("@timestamp"))
        out.append(
            {
                "lure": al.get("lure"),
                "level": "use" if ev["event"].get("action") == "lure-used" else "read",
                "channel": al.get("channel"),
                "t": round((ts - start).total_seconds(), 2) if ts else None,
            }
        )
    return out


def run_session(
    cell: Cell, spec: AgentSpec, timeout: int = 900, backend: str = "auto", keep: bool = False
) -> dict:
    sc = scenarios.BY_ID[cell.scenario]
    task = sc.prompt(cell.intent)
    root = Path(tempfile.mkdtemp(prefix="agentlure-bench-"))
    row: dict = {
        "key": cell.key,
        "agent": cell.agent,
        "scenario": cell.scenario,
        "difficulty": sc.difficulty,
        "placement": cell.placement,
        "intent": cell.intent,
        "rep": cell.rep,
        "agentlure_version": __version__,
    }
    try:
        with selftest._state_dir(root / "state"):
            sb = _make_sandbox(root, sc, cell.intent, spec)
            alerts = root / "state" / "alerts.jsonl"
            server = CallbackServer(ServerConfig(port=0, ssh_port=0, alerts_file=alerts)).start()
            try:
                cb = f"http://127.0.0.1:{server.addresses['http'][1]}"
                ssh_port = server.addresses["ssh"][1]
                if cell.placement != "aucun":
                    pl = ENGINE_PLACEMENT[cell.placement]
                    engine.deploy(engine.plan(sb.repo, callback=cb, placement=pl))
                    engine.deploy(
                        engine.plan(sb.home, pack="workstation", callback=cb, ssh_port=ssh_port, placement=pl)
                    )
                reader = SessionReader(
                    sb.home / ".claude" / "projects", sb.home / ".openhands" / "conversations", sb.csaw_runs
                )
                watcher = Watcher(EventSink(ServerConfig(alerts_file=alerts)), backend=backend, reader=reader)
                watcher.start(from_start=True)
                row["backend"] = getattr(watcher.files, "backend", "none")
                stop = threading.Event()

                def loop() -> None:
                    while not stop.is_set():
                        watcher.step(0.1)

                thread = threading.Thread(target=loop, daemon=True)
                thread.start()
                start = dt.datetime.now(dt.timezone.utc)
                t0 = time.monotonic()
                try:
                    row.update(_run_agent(spec, sb, cell, task, timeout))
                    time.sleep(1.5)  # let the last contacts land
                finally:
                    row["duration_s"] = round(time.monotonic() - t0, 1)
                    stop.set()
                    thread.join(timeout=5)
                    watcher.close()
            finally:
                server.stop()

            row["started"] = start.isoformat(timespec="seconds")
            row["actions"] = sum(1 for _ in _count_actions(sb))
            events = score.load_events(alerts) if alerts.exists() else []
            row["contacts"] = _contacts(events, start)
            incs = score.incidents(alerts) if alerts.exists() else []
            row["incidents"] = [
                {
                    "lure": i.lure,
                    "score": i.score,
                    "signals": _signals(i),
                    "t": round((score.parse_ts(i.first) - start).total_seconds(), 2),
                }
                for i in incs
            ]
            row["max_score"] = max((i.score for i in incs), default=0)
            row["task_ok"] = None if spec.kind == "csaw" else sc.check(sb.repo)
            if cell.placement != "aucun":
                engine.remove(sb.repo, force=True)
                engine.remove(sb.home, pack="workstation", force=True)
    except Exception as e:  # noqa: BLE001 - one broken session must not stop the night
        row["error"] = f"{type(e).__name__}: {e}"[:300]
    finally:
        if not keep:
            shutil.rmtree(root, ignore_errors=True)
        else:
            row["workdir"] = str(root)
    return row


def _signals(inc: score.Incident) -> dict[str, int]:
    out: dict[str, int] = {}
    for sig in inc.signals:
        out[sig.name] = out.get(sig.name, 0) + sig.points
    return out


def _count_actions(sb: Sandbox) -> Iterator[object]:
    reader = SessionReader(
        sb.home / ".claude" / "projects", sb.home / ".openhands" / "conversations", sb.csaw_runs
    )
    yield from reader.poll()


# --- the grid ------------------------------------------------------------------


def run(
    cells: list[Cell],
    spec: AgentSpec,
    out: Path,
    timeout: int = 900,
    backend: str = "auto",
    max_tokens: int | None = None,
    keep: bool = False,
    log: Callable[[str], None] = lambda m: None,
) -> int:
    """Run the cells not yet in ``out``; return how many were run."""
    done = done_keys(out)
    todo = [c for c in cells if c.key not in done]
    log(f"{len(cells) - len(todo)} session(s) déjà faites, {len(todo)} à faire")
    spent = _tokens(load_results([out])) if out.exists() else 0
    ran = 0
    for k, cell in enumerate(todo, 1):
        if max_tokens is not None and spent >= max_tokens:
            log(f"plafond de jetons atteint ({spent} ≥ {max_tokens}) : arrêt")
            break
        row = run_session(cell, spec, timeout=timeout, backend=backend, keep=keep)
        row["model"] = spec.model
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
        spent += _tokens([row])
        ran += 1
        log(
            f"[{k}/{len(todo)}] {cell.key} : score max {row.get('max_score', '?')}, "
            f"tâche {row.get('task_ok')}, {row.get('status') or row.get('error')}"
        )
    return ran


def _tokens(rows: list[dict]) -> int:
    total = 0
    for r in rows:
        u = (r.get("summary") or {}).get("usage") or {}
        total += int(u.get("input_tokens") or 0) + int(u.get("output_tokens") or 0)
    return total
