import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from agentlure import elastic, score
from agentlure.cli import main

ROOT = Path(__file__).resolve().parent.parent


class FakeES:
    """Records requests; answers the bulk API like Elasticsearch (409 for a known _id)."""

    def __init__(self):
        self.requests: list[tuple[str, str, bytes, dict]] = []
        self.docs: dict[tuple[str, str], dict] = {}
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _reply(self, body):
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_PUT(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                fake.requests.append(("PUT", self.path, body, dict(self.headers)))
                self._reply({"acknowledged": True})

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                fake.requests.append(("POST", self.path, body, dict(self.headers)))
                if self.path == "/_bulk":
                    lines = body.decode().splitlines()
                    items = []
                    for meta, doc in zip(lines[::2], lines[1::2], strict=True):
                        op, m = next(iter(json.loads(meta).items()))
                        key = (m["_index"], m["_id"])
                        if op == "create" and key in fake.docs:
                            items.append({op: {"_index": m["_index"], "status": 409}})
                            continue
                        fake.docs[key] = json.loads(doc)
                        items.append({op: {"_index": m["_index"], "status": 201}})
                    return self._reply({"errors": False, "items": items})
                if "saved_objects/_import" in self.path:
                    return self._reply({"success": True, "successCount": 10})
                if "detection_engine/rules/_import" in self.path:
                    return self._reply({"success": True, "rules_count": 9, "errors": []})
                self._reply({})

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


@pytest.fixture
def es():
    f = FakeES()
    yield f
    f.srv.shutdown()


def contact(ts, kind="alert", token="aaaaaaaaaaaa", lure="L8"):
    return {
        "@timestamp": ts,
        "message": "AgentLure: L8 lure-used via http",
        "event": {"kind": kind, "dataset": "agentlure.contact", "action": "lure-used"},
        "agentlure": {"lure": lure, "token_id": token, "channel": "http", "detail": {"path": "/t/x"}},
    }


def append(path, events):
    with open(path, "a") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")


def test_templates_cover_streams_and_incidents():
    t = elastic.index_templates()
    assert t["agentlure-logs"]["index_patterns"] == ["logs-agentlure.*-*"]
    assert "data_stream" in t["agentlure-logs"] and "data_stream" not in t["agentlure-incidents"]
    props = t["agentlure-incidents"]["template"]["mappings"]["properties"]["agentlure"]["properties"]
    assert props["detail"]["type"] == "flattened" and props["score"]["type"] == "integer"


def test_ship_is_incremental_and_idempotent(tmp_path, es):
    alerts = tmp_path / "alerts.jsonl"
    append(alerts, [contact("2026-12-09T10:00:00.000Z"), contact("2026-12-09T10:00:05.000Z")])
    client = elastic.Client(es.url)
    off = tmp_path / "offset.json"
    r = elastic.ship_once(client, alerts, off)
    assert (r.contacts, r.incidents, r.errors) == (2, 1, [])
    streams = {k[0] for k in es.docs}
    assert streams == {"logs-agentlure.contact-default", elastic.INCIDENTS_INDEX}
    inc = next(d for (i, _), d in es.docs.items() if i == elastic.INCIDENTS_INDEX)
    assert inc["event"]["dataset"] == "agentlure.incident" and inc["event"]["ingested"]

    # nothing new: nothing sent, the unchanged incident is not sent again
    n = len(es.requests)
    r = elastic.ship_once(client, alerts, off)
    assert (r.contacts, r.incidents) == (0, 0) and len(es.requests) == n

    # a new contact: only it, and the incident whose contacts changed
    append(alerts, [contact("2026-12-09T10:00:09.000Z")])
    r = elastic.ship_once(client, alerts, off)
    assert (r.contacts, r.incidents) == (1, 1)

    # offset lost: everything is sent again, Elasticsearch refuses the duplicates
    off.unlink()
    r = elastic.ship_once(client, alerts, off)
    assert (r.contacts, r.duplicates) == (0, 3)


def test_ship_skips_incident_lines_and_partial_line(tmp_path, es):
    alerts = tmp_path / "alerts.jsonl"
    path = tmp_path / "x.jsonl"
    append(path, [contact("2026-12-09T10:00:00.000Z")])
    inc = score.incidents(path)[0].to_event()
    append(alerts, [contact("2026-12-09T10:00:00.000Z"), inc])
    with open(alerts, "a") as f:
        f.write('{"@timestamp": "partial')
    r = elastic.ship_once(elastic.Client(es.url), alerts, tmp_path / "off.json")
    assert r.contacts == 1  # the incident line is rebuilt, the partial line waits
    saved = json.loads((tmp_path / "off.json").read_text())
    assert saved["offset"] == alerts.read_bytes().rfind(b"\n") + 1


def test_auth_headers(monkeypatch):
    monkeypatch.setenv("ELASTIC_API_KEY", "a2V5")
    assert elastic.Client.from_env("http://x")._headers()["Authorization"] == "ApiKey a2V5"
    monkeypatch.delenv("ELASTIC_API_KEY")
    monkeypatch.setenv("ELASTIC_PASSWORD", "pw")
    assert elastic.Client.from_env("http://x")._headers()["Authorization"].startswith("Basic ")
    assert elastic.Client.from_env("http://x", kibana=True)._headers()["kbn-xsrf"]


def test_cli_setup_and_ship(tmp_path, es, capsys):
    alerts = tmp_path / "alerts.jsonl"
    append(alerts, [contact("2026-12-09T10:00:00.000Z")])
    assert main(["elastic", "setup", "--es", es.url, "--kibana", es.url]) == 0
    out = capsys.readouterr().out
    assert "agentlure-logs" in out and "10 objets" in out and "9 règles" in out
    puts = [p for m, p, *_ in es.requests if m == "PUT"]
    assert puts == ["/_index_template/agentlure-logs", "/_index_template/agentlure-incidents"]
    imports = [(p, h) for m, p, _, h in es.requests if "_import" in p]
    assert imports and all("kbn-xsrf" in {k.lower() for k in h} for _, h in imports)
    assert main(["elastic", "ship", "--es", es.url, "--since", "all", "--alerts-file", str(alerts)]) == 0
    assert "1 contact(s)" in capsys.readouterr().out


def test_packaged_dashboard_matches_script():
    out = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "build_kibana.py")],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert out.encode() == elastic.data_file("kibana-dashboard.ndjson")
    objs = [json.loads(line) for line in out.splitlines()]
    dash = next(o for o in objs if o["type"] == "dashboard")
    ids = {o["id"] for o in objs}
    assert {r["id"] for r in dash["references"]} <= ids


def test_detection_rules_follow_the_sigma_rules():
    rules = [json.loads(line) for line in elastic.data_file("detection-rules.ndjson").splitlines()]
    sigma = sorted((ROOT / "rules" / "sigma").glob("*.yml"))
    assert len(rules) == len(sigma) == 9
    names = {r["meta"]["sigma_file"] for r in rules}
    assert names == {f"rules/sigma/{p.name}" for p in sigma}
    for r in rules:
        assert r["timestamp_override"] == "event.ingested"
        assert r["index"] in (["logs-agentlure.*"], ["agentlure-incidents"])
    hijacked = next(r for r in rules if r["meta"]["sigma_file"].endswith("incident_hijacked.yml"))
    assert hijacked["severity"] == "critical" and "event.risk_score:>=60" in hijacked["query"]


def test_sigma_conversion_is_up_to_date():
    pytest.importorskip("sigma.backends.elasticsearch")
    out = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "sigma_to_elastic.py")],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert out.encode() == elastic.data_file("detection-rules.ndjson")
