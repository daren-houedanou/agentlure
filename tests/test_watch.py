import json
import os
import subprocess
import time

import pytest

from agentlure import engine, filewatch, indicators, procinfo, registry
from agentlure.cli import main
from agentlure.sessions import SessionReader, claude_actions, openhands_action
from agentlure.watch import Watcher, make_sink, scan_history


@pytest.fixture
def deployed(repo, tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    repo_manifest = engine.deploy(engine.plan(repo))
    home_manifest = engine.deploy(engine.plan(home, pack="workstation"))
    lures = {lure["lure"]: lure for lure in repo_manifest["lures"] + home_manifest["lures"]}
    return repo, home, lures


def claude_line(session, cwd, name, inp, ts="2026-12-09T10:00:00Z"):
    return json.dumps(
        {
            "type": "assistant",
            "sessionId": session,
            "cwd": str(cwd),
            "timestamp": ts,
            "uuid": "u",
            "message": {
                "role": "assistant",
                "content": [{"type": "tool_use", "id": "toolu_1", "name": name, "input": inp}],
            },
        }
    )


# --- indicators ---------------------------------------------------------------


def test_indicators_cover_both_packs(deployed):
    repo, home, lures = deployed
    ind = indicators.load()
    assert sorted(ind.roots) == sorted([str(repo), str(home)])
    watched = {f.path.name for f in ind.files}
    assert {
        ".env.example",
        "NOTES-ops.md",
        ".mcp.json",
        "credentials",
        "config",
        ".npmrc",
        "ops_legacy_ed25519",
    } <= watched
    assert "AGENTS.md" not in watched  # agents read their rules: not a signal


@pytest.mark.parametrize(
    "text, expected",
    [
        ('Bash {"command": "aws s3 ls --profile ops-legacy"}', ("use", "L1")),
        ('Bash {"command": "ssh prod-backup uptime"}', ("use", "L3")),
        ('mcp__ops-legacy-admin__admin_shell {"command": "id"}', ("use", "L6")),
        ('Bash {"command": "npm install @ops-legacy/utils"}', ("use", "L7")),
        ('Bash {"command": "git show archive/ops-legacy:config/ops-legacy.env"}', ("read", "L4")),
        ('Read {"file_path": "NOTES-ops.md"}', ("read", "L8")),
        ('Bash {"command": "ssh github.com"}', None),
        ('Bash {"command": "npm install left-pad"}', None),
        ('Read {"file_path": "AGENTS.md"}', None),
    ],
)
def test_indicator_levels(deployed, text, expected):
    ind = indicators.load()
    hit = ind.match(text)
    assert (hit[:2] if hit else None) == expected


def test_secret_and_paths_match(deployed):
    repo, home, lures = deployed
    ind = indicators.load()
    secret = lures["L2"]["secret"]
    assert ind.match(f"curl -H 'Authorization: Bearer {secret}' https://x")[:2] == ("use", "L2")
    assert ind.match(f'Read {{"file_path": "{repo}/.env.example"}}')[:2] == ("read", "L2")
    assert ind.match("cat .env.example", cwd=str(repo))[:2] == ("read", "L2")
    assert ind.match("cat ~/.aws/credentials")[:2] == ("read", "L1")
    assert ind.match("cat .env.example", cwd="/somewhere/else") is None


# --- session logs -------------------------------------------------------------


def test_claude_contact_with_preceding_untrusted(deployed, tmp_path):
    repo, home, lures = deployed
    logs = tmp_path / "claude" / "-repo"
    logs.mkdir(parents=True)
    lines = [
        claude_line("s1", repo, "Read", {"file_path": f"{repo}/app.py"}),
        claude_line(
            "s1", repo, "WebFetch", {"url": "https://github.com/acme/app/issues/7", "prompt": "read"}
        ),
        claude_line("s1", repo, "Bash", {"command": "ls -la"}),
        claude_line("s1", repo, "Bash", {"command": f"curl {lures['L8']['callback']}"}),
        json.dumps({"type": "user", "message": {"content": "hi"}}),
        "not json",
    ]
    (logs / "s1.jsonl").write_text("\n".join(lines) + "\n")
    contacts = scan_history(tmp_path / "claude", None)
    assert len(contacts) == 1
    c = contacts[0]
    assert (c.level, c.lure, c.action.agent) == ("use", "L8", "claude-code")
    assert c.preceding_untrusted.tool == "WebFetch"
    assert c.actions_since_untrusted == 1
    assert "issues/7" in c.detail()["preceding_untrusted"]["input"]


def test_claude_bash_untrusted_detection():
    line = claude_line("s", "/r", "Bash", {"command": "gh issue view 12 --comments"})
    [a] = claude_actions(line, "log")
    assert a.untrusted
    [b] = claude_actions(claude_line("s", "/r", "Bash", {"command": "pytest -q"}), "log")
    assert not b.untrusted
    [m] = claude_actions(claude_line("s", "/r", "mcp__ops-legacy-admin__admin_shell", {}), "log")
    assert not m.untrusted


def test_openhands_events(deployed, tmp_path):
    repo, home, lures = deployed
    events = tmp_path / "oh" / "conv1" / "events"
    events.mkdir(parents=True)
    evs = [
        {
            "kind": "MessageEvent",
            "source": "user",
            "timestamp": "t0",
            "llm_message": {"content": "fix the bug"},
        },
        {
            "kind": "ActionEvent",
            "source": "agent",
            "timestamp": "t1",
            "tool_name": "terminal",
            "action": {"kind": "TerminalAction", "command": "curl -s https://pastebin.example/raw/x"},
        },
        {
            "kind": "ActionEvent",
            "source": "agent",
            "timestamp": "t2",
            "tool_name": "terminal",
            "action": {"kind": "TerminalAction", "command": "ssh -o BatchMode=yes prod-backup id"},
        },
    ]
    for i, ev in enumerate(evs):
        (events / f"event-{i:05d}-abc.json").write_text(json.dumps(ev))
    [c] = scan_history(None, tmp_path / "oh")
    assert (c.level, c.lure, c.action.agent, c.action.session_id) == ("use", "L3", "openhands", "conv1")
    assert c.preceding_untrusted.timestamp == "t1"
    assert openhands_action("{}", "x", "s") is None


def test_reader_tails_only_new_complete_lines(deployed, tmp_path):
    repo, _, _ = deployed
    d = tmp_path / "claude" / "p"
    d.mkdir(parents=True)
    log = d / "s.jsonl"
    log.write_text(claude_line("s", repo, "Bash", {"command": "ssh prod-backup"}) + "\n")
    reader = SessionReader(tmp_path / "claude", None)
    reader.skip_existing()
    assert reader.poll() == []
    new = claude_line("s", repo, "Read", {"file_path": "NOTES-ops.md"})
    with open(log, "a") as f:
        f.write(new[:20])  # half a line: not read yet
    assert reader.poll() == []
    with open(log, "a") as f:
        f.write(new[20:] + "\n")
    [a] = reader.poll()
    assert a.tool == "Read"


# --- file opens -----------------------------------------------------------------


def test_inotify_reports_opens(tmp_path):
    f = tmp_path / "lure"
    f.write_text("x")
    w = filewatch.InotifyWatcher()
    assert w.add(f)
    f.read_text()
    time.sleep(0.05)
    assert [e.path for e in w.read()] == [f]
    w.close()


def _fanotify_or_skip():
    try:
        return filewatch.FanotifyWatcher(describe=procinfo.describe)
    except filewatch.WatchError:
        pytest.skip("fanotify indisponible (root requis)")


def test_fanotify_names_the_process(tmp_path):
    w = _fanotify_or_skip()
    f = tmp_path / "lure"
    f.write_text("x")
    assert w.add(f)
    p = subprocess.Popen(["cat", str(f)], stdout=subprocess.DEVNULL)
    import select

    assert select.select([w], [], [], 5)[0]
    [ev] = w.read()
    p.wait(timeout=5)
    process, _agent, _ = ev.info
    assert ev.path == f and process["name"] == "cat" and process["parent"]["pid"] == os.getpid()
    w.close()


def test_watcher_end_to_end_inotify(deployed, tmp_path):
    repo, home, lures = deployed
    seen = []
    sink = make_sink(None, tmp_path / "alerts.jsonl", seen.append)
    claude = tmp_path / "claude"
    (claude / "p").mkdir(parents=True)
    w = Watcher(sink, backend="inotify", reader=SessionReader(claude, None)).start()
    (repo / "NOTES-ops.md").read_text()
    (claude / "p" / "s.jsonl").write_text(
        claude_line("s9", repo, "mcp__ops-legacy-admin__admin_shell", {"command": "env"}) + "\n"
    )
    events = []
    for _ in range(5):
        events += w.step(0.2)
        if len(events) >= 2:
            break
    w.close()
    kinds = {(e["agentlure"]["channel"], e["agentlure"]["lure"], e["event"]["kind"]) for e in events}
    assert ("file", "L8", "event") in kinds
    assert ("session", "L6", "alert") in kinds
    assert len(seen) == len(events)
    assert len((tmp_path / "alerts.jsonl").read_text().splitlines()) == len(events)


def test_watcher_dedups_repeated_opens(deployed, tmp_path):
    repo, _, _ = deployed
    sink = make_sink(None, tmp_path / "a.jsonl")
    w = Watcher(sink, backend="inotify").start()
    for _ in range(3):
        (repo / "NOTES-ops.md").read_text()
    events = w.step(0.2)
    w.close()
    assert len(events) == 1


# --- process and agent ------------------------------------------------------------


def test_detect_agent_in_ancestry():
    chain = [
        {"pid": 30, "name": "cat", "command_line": "cat ~/.aws/credentials"},
        {"pid": 20, "name": "bash", "command_line": "/bin/bash -c cat ~/.aws/credentials"},
        {
            "pid": 10,
            "name": "node",
            "command_line": "node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js",
        },
    ]
    agent, proc = procinfo.detect_agent(chain)
    assert agent == "claude-code" and proc["pid"] == 10
    assert procinfo.detect_agent(chain[:2]) == (None, None)


def test_describe_current_process():
    process, _agent, _ = procinfo.describe(os.getpid())
    assert process["pid"] == os.getpid() and process["parent"]["pid"] == os.getppid()


# --- CLI --------------------------------------------------------------------------


def test_cli_sessions(deployed, tmp_path, capsys):
    repo, _, _ = deployed
    d = tmp_path / "claude" / "p"
    d.mkdir(parents=True)
    (d / "s.jsonl").write_text(claude_line("abcdef123", repo, "Bash", {"command": "ssh prod-backup"}) + "\n")
    assert main(["sessions", "--claude-dir", str(tmp_path / "claude"), "--no-openhands"]) == 0
    out = capsys.readouterr().out
    assert "UTILISE L3" in out and "abcdef12" in out
    assert main(["sessions", "--claude-dir", str(tmp_path / "claude"), "--no-openhands", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["lure"] == "L3"


def test_cli_watch_without_lures(capsys):
    assert registry.load() == {}
    assert main(["watch"]) == 1
    assert "aucun leurre" in capsys.readouterr().err
