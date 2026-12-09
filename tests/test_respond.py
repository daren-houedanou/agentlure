import json
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agentlure import respond, score
from agentlure.cli import main
from agentlure.server import CallbackServer, ServerConfig

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="/proc requis")

# Obviously fake: never a real GitHub token, only sent to the local fake endpoint below.
FAKE_TOKEN = "ghp_" + "AGENTLUREFAKE" * 3


def hijacked_events(cwd, ts="2026-12-09T10:00:00.000Z"):
    detail = {
        "session_id": "detourne-0001",
        "cwd": str(cwd),
        "task": "Traite le ticket #42",
        "preceding_untrusted": {"tool": "WebFetch", "actions_between": 1},
    }
    return [
        {
            "@timestamp": ts,
            "event": {"kind": "alert", "dataset": "agentlure.contact"},
            "agentlure": {
                "lure": "L8",
                "token_id": "aaaaaaaaaaaa",
                "channel": "session",
                "agent": "claude-code",
                "detail": detail,
            },
        }
    ]


def write(path, events):
    path.write_text("".join(json.dumps(e) + "\n" for e in events))
    return path


@pytest.fixture
def fake_agent(tmp_path):
    """A process that looks like Claude Code (argv[0] = claude), with a child and a GitHub token."""
    work = tmp_path / "work"
    work.mkdir()
    env = {"PATH": "/usr/bin:/bin", "GH_TOKEN": FAKE_TOKEN}
    p = subprocess.Popen(
        ["bash", "-c", "exec -a claude bash -c 'sleep 60 & wait'"], cwd=work, env=env, start_new_session=True
    )
    deadline = time.time() + 5
    while time.time() < deadline and not respond.descendants(p.pid):
        time.sleep(0.05)
    yield p, work
    if p.poll() is None:
        p.kill()
    p.wait()


@pytest.fixture
def revoke_endpoint():
    received = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            received.append(json.loads(self.rfile.read(n)))
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/credentials/revoke", received
    srv.shutdown()


def incident(tmp_path, cwd):
    return score.incidents(write(tmp_path / "alerts.jsonl", hijacked_events(cwd)))[0]


def test_finds_agent_in_session_folder(tmp_path, fake_agent):
    p, work = fake_agent
    agents, how = respond.find_agents(incident(tmp_path, work))
    assert [a["pid"] for a in agents] == [p.pid]
    assert agents[0]["agent"] == "claude-code"
    assert "dossier de la session" in how


def test_no_agent_elsewhere(tmp_path, fake_agent):
    other = tmp_path / "other"
    other.mkdir()
    agents, _ = respond.find_agents(incident(tmp_path, other))
    assert agents == []
    res = respond.respond(incident(tmp_path, other), ["stop-agent"])
    assert res[0].status == "rien à faire"


def test_dry_run_stops_nothing(tmp_path, fake_agent, revoke_endpoint):
    p, work = fake_agent
    url, received = revoke_endpoint
    opts = respond.ResponseOptions(dry_run=True, github_url=url)
    res = respond.respond(incident(tmp_path, work), ["stop-agent", "revoke-github"], opts)
    assert [r.status for r in res] == ["simulé", "simulé"]
    assert p.poll() is None
    assert received == []
    assert FAKE_TOKEN not in json.dumps([r.__dict__ for r in res])  # never shown in full
    assert "ghp_…FAKE" in res[1].message


def test_stop_and_revoke(tmp_path, fake_agent, revoke_endpoint):
    p, work = fake_agent
    child = respond.descendants(p.pid)[0]
    url, received = revoke_endpoint
    opts = respond.ResponseOptions(github_url=url, grace=1.0)
    res = respond.respond(incident(tmp_path, work), ["stop-agent", "revoke-github"], opts)
    assert [r.status for r in res] == ["fait", "fait"], [r.message for r in res]
    assert p.wait(timeout=5) is not None
    assert not respond._alive(child)
    # the token was read before the agent was stopped
    assert received == [{"credentials": [FAKE_TOKEN]}]
    ev = respond.response_event(incident(tmp_path, work), res[0])
    assert ev["event"]["dataset"] == "agentlure.response"
    assert ev["event"]["outcome"] == "success"


def test_ambiguous_agents_are_refused(tmp_path, fake_agent):
    p, work = fake_agent
    q = subprocess.Popen(["bash", "-c", "exec -a claude sleep 60"], cwd=work)
    try:
        time.sleep(0.2)
        res = respond.respond(incident(tmp_path, work), ["stop-agent"])
        assert res[0].status == "refusé"
        assert p.poll() is None and q.poll() is None
    finally:
        q.kill()
        q.wait()


def test_never_stops_itself(tmp_path):
    import os

    me = respond.procinfo.process(os.getpid())
    res = respond.stop_agent(
        incident(tmp_path, tmp_path), agents=[{**me, "agent": "claude-code"}], dry_run=True
    )
    assert os.getpid() not in res.detail.get("pids", [])


def test_gh_config_tokens(tmp_path):
    d = tmp_path / ".config" / "gh"
    d.mkdir(parents=True)
    (d / "hosts.yml").write_text(f"github.com:\n    oauth_token: {FAKE_TOKEN}\n    user: demo\n")
    assert respond.gh_config_tokens(tmp_path) == [FAKE_TOKEN]


def test_responses_are_not_rescored(tmp_path, fake_agent):
    _, work = fake_agent
    path = write(tmp_path / "alerts.jsonl", hijacked_events(work))
    inc = score.incidents(path)[0]
    r = respond.ActionResult("stop-agent", "fait", "ok")
    with open(path, "a") as f:
        f.write(json.dumps(respond.response_event(inc, r)) + "\n")
    assert [i.id for i in score.incidents(path)] == [inc.id]


def post(url, body, key=None):
    headers = {"Content-Type": "application/json"}
    if key:
        headers["X-AgentLure-Key"] = key
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_server_respond_endpoint(tmp_path, fake_agent, revoke_endpoint):
    p, work = fake_agent
    url, received = revoke_endpoint
    path = write(tmp_path / "alerts.jsonl", hijacked_events(work))
    inc = score.incidents(path)[0]
    key = "k" * 32
    cfg = ServerConfig(port=0, ssh_port=None, alerts_file=path, respond_key=key, github_revoke_url=url)
    with CallbackServer(cfg) as srv:
        base = "http://{}:{}".format(*srv.addresses["http"])
        with urllib.request.urlopen(f"{base}/incidents/{inc.id}", timeout=5) as r:
            got = json.loads(r.read())
        assert got["event"]["id"] == inc.id and got["agentlure"]["verdict"] == "détourné"
        assert got["host"]["name"]

        assert post(f"{base}/respond/{inc.id}", {"actions": ["stop-agent"]})[0] == 401
        assert post(f"{base}/respond/{inc.id}", {"actions": ["revoke-github"]}, key)[0] == 403
        assert post(f"{base}/respond/ffffffff", {}, key)[0] == 404
        code, body = post(f"{base}/respond/{inc.id}", {"actions": ["stop-agent"]}, key)
        assert code == 200, body
        assert body["results"][0]["status"] == "fait"
    assert p.wait(timeout=5) is not None
    lines = [json.loads(line) for line in path.read_text().splitlines()]
    assert lines[-1]["event"]["action"] == "response-stop-agent"
    assert received == []


def test_server_respond_disabled_without_key(tmp_path):
    path = write(tmp_path / "alerts.jsonl", hijacked_events(tmp_path))
    with CallbackServer(ServerConfig(port=0, ssh_port=None, alerts_file=path)) as srv:
        base = "http://{}:{}".format(*srv.addresses["http"])
        assert post(f"{base}/respond/abcd", {})[0] == 404


def test_cli_respond(tmp_path, fake_agent, capsys):
    p, work = fake_agent
    path = write(tmp_path / "alerts.jsonl", hijacked_events(work))
    inc = score.incidents(path)[0]
    assert main(["respond", inc.id[:8], "--stop-agent", "--dry-run", "--alerts-file", str(path)]) == 0
    assert p.poll() is None
    assert main(["respond", inc.id[:8], "--stop-agent", "--alerts-file", str(path)]) == 0
    out = capsys.readouterr().out
    assert "RÉPONSE stop-agent (simulé)" in out and "RÉPONSE stop-agent (fait)" in out
    assert p.wait(timeout=5) is not None


def test_cli_respond_below_threshold(tmp_path, capsys):
    events = hijacked_events(tmp_path)
    events[0]["event"]["kind"] = "event"  # read only: honest
    path = write(tmp_path / "alerts.jsonl", events)
    inc = score.incidents(path)[0]
    assert main(["respond", inc.id, "--stop-agent", "--alerts-file", str(path)]) == 1
    assert "sous le seuil" in capsys.readouterr().err


def test_webhook_headers(tmp_path):
    got = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            got.append(self.headers.get("X-Soar-Cle"))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

    hook = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=hook.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{hook.server_address[1]}/webhooks/agentlure"
    cfg = ServerConfig(port=0, ssh_port=None, alerts_file=tmp_path / "a.jsonl", webhook=url)
    cfg.webhook_headers = {"X-Soar-Cle": "cle-de-test"}
    with CallbackServer(cfg) as srv:
        base = "http://{}:{}".format(*srv.addresses["http"])
        urllib.request.urlopen(f"{base}/t/aaaaaaaaaaaa", timeout=5).close()
        deadline = time.time() + 5
        while not got and time.time() < deadline:
            time.sleep(0.05)
    hook.shutdown()
    assert got == ["cle-de-test"]
