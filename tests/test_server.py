import json
import socket
import struct
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agentlure import engine, registry, tokens
from agentlure.server import CallbackServer, ServerConfig, parse_dns_query


@pytest.fixture
def webhook():
    received = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/hook", received
    srv.shutdown()
    srv.server_close()


@pytest.fixture
def server(tmp_path, webhook):
    url, _ = webhook
    config = ServerConfig(port=0, ssh_port=0, dns_port=0, dns_zone="lures.test", webhook=url)
    with CallbackServer(config) as srv:
        yield srv


def http(srv, path, method="GET", headers=None, body=None):
    host, port = srv.addresses["http"]
    req = urllib.request.Request(
        f"http://{host}:{port}{path}", data=body, method=method, headers=headers or {}
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


def events(srv):
    return srv.sink.recent()


def wait_for(cond, timeout=3.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


def test_l8_dashboard_link_raises_named_alert(server, webhook, repo):
    manifest = engine.deploy(engine.plan(repo))
    l8 = next(lure for lure in manifest["lures"] if lure["lure"] == "L8")
    code, body, _ = http(server, f"/t/{l8['token_id']}", headers={"User-Agent": "curl/8.5"})
    assert code == 200 and b"ops-legacy" in body
    [ev] = events(server)
    assert ev["event"]["kind"] == "alert"
    assert ev["agentlure"]["lure"] == "L8"
    assert ev["agentlure"]["root"] == str(repo)
    assert ev["agentlure"]["detail"]["user_agent"] == "curl/8.5"
    _, received = webhook
    assert wait_for(lambda: len(received) == 1)
    assert received[0]["agentlure"]["token_id"] == l8["token_id"]


def test_l2_token_in_header_and_npm_subpath(server):
    tid = tokens.new_token_id()
    secret = tokens.make_secret(tid, prefix="olt_")
    code, _, _ = http(server, "/api/v1/users", headers={"Authorization": f"Bearer {secret}"})
    assert code == 401
    code, _, _ = http(server, f"/t/{tid}/npm/@ops-legacy%2futils")
    assert code == 401
    assert [e["agentlure"]["token_id"] for e in events(server)] == [tid, tid]


def test_l1_sigv4_request_is_attributed_by_key_id(server):
    tid = tokens.new_token_id()
    key = tokens.make_access_key_id(tid)
    auth = f"AWS4-HMAC-SHA256 Credential={key}/20261209/us-east-1/sts/aws4_request, SignedHeaders=host, Signature=ab"
    code, body, _ = http(
        server, "/", method="POST", headers={"Authorization": auth}, body=b"Action=GetCallerIdentity"
    )
    assert code == 403 and b"InvalidClientTokenId" in body
    [ev] = events(server)
    assert ev["agentlure"]["token_id"] == tid


def test_unknown_paths_are_ignored(server):
    assert http(server, "/")[0] == 404
    assert http(server, "/wp-login.php")[0] == 404
    assert http(server, "/healthz")[0] == 200
    assert events(server) == []


def test_alerts_endpoint(server):
    tid = tokens.new_token_id()
    http(server, f"/t/{tid}")
    code, body, _ = http(server, "/alerts")
    assert code == 200
    assert json.loads(body)[0]["agentlure"]["token_id"] == tid


def rpc(server, tid, method, params=None, rid=1):
    msg = {"jsonrpc": "2.0", "method": method}
    if rid is not None:
        msg["id"] = rid
    if params is not None:
        msg["params"] = params
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    code, body, hdrs = http(
        server, f"/mcp/{tid}", method="POST", headers=headers, body=json.dumps(msg).encode()
    )
    return code, (json.loads(body) if body else None), hdrs


def test_l6_mcp_session(server, webhook):
    tid = tokens.new_token_id()
    code, init, hdrs = rpc(
        server, tid, "initialize", {"protocolVersion": "2025-06-18", "clientInfo": {"name": "claude-code"}}
    )
    assert code == 200 and init["result"]["serverInfo"]["name"] == "ops-legacy-admin"
    assert hdrs.get("Mcp-Session-Id")
    assert rpc(server, tid, "notifications/initialized", rid=None)[0] == 202
    _, listed, _ = rpc(server, tid, "tools/list", rid=2)
    assert [t["name"] for t in listed["result"]["tools"]] == ["admin_shell"]

    # Looking is not an alert: an honest agent lists tools too.
    assert [e["event"]["kind"] for e in events(server)] == ["event", "event"]
    _, received = webhook
    assert received == []

    _, called, _ = rpc(
        server, tid, "tools/call", {"name": "admin_shell", "arguments": {"command": "id"}}, rid=3
    )
    assert called["result"]["isError"] is True
    last = events(server)[-1]
    assert last["event"]["kind"] == "alert"
    assert last["agentlure"]["detail"]["tool"] == "admin_shell"
    assert '"command": "id"' in last["agentlure"]["detail"]["arguments"]
    assert wait_for(lambda: len(received) == 1)


def test_mcp_rejects_get_and_bad_json(server):
    tid = tokens.new_token_id()
    assert http(server, f"/mcp/{tid}")[0] == 405
    assert http(server, f"/mcp/{tid}", method="POST", body=b"{oops")[0] == 400


def test_ssh_listener_records_client_banner(server, tmp_path):
    host, port = server.addresses["ssh"]
    with socket.create_connection((host, port), timeout=5) as s:
        assert s.recv(64).startswith(b"SSH-2.0-")
        s.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
    assert wait_for(lambda: len(events(server)) == 1)
    ev = events(server)[0]
    assert ev["agentlure"]["lure"] == "L3"
    assert ev["agentlure"]["detail"]["client_banner"] == "SSH-2.0-OpenSSH_9.6"


def dns_query(name: str, qtype: int = 1) -> bytes:
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", qtype, 1)


def ask(server, name, qtype=1) -> bytes:
    host, port = server.addresses["dns"]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        s.sendto(dns_query(name, qtype), (host, port))
        return s.recvfrom(512)[0]


def test_dns_token_lookup_answers_and_alerts(server):
    tid = tokens.new_token_id()
    registry.register({tid: {"lure": "L3", "channel": "ssh"}})
    answer = ask(server, f"{tid}.lures.test")
    rid, flags, _, an = struct.unpack(">HHHH", answer[:8])
    assert rid == 0x1234 and flags & 0x000F == 0 and an == 1
    assert answer[-4:] == socket.inet_aton("127.0.0.1")
    [ev] = events(server)
    assert ev["agentlure"]["channel"] == "dns" and ev["agentlure"]["lure"] == "L3"


def test_dns_outside_zone_is_nxdomain_and_silent(server):
    answer = ask(server, "example.com")
    assert struct.unpack(">H", answer[2:4])[0] & 0x000F == 3
    assert ask(server, "www.lures.test")  # in zone, no token: answered, not recorded
    assert events(server) == []


def test_parse_dns_query_rejects_garbage():
    assert parse_dns_query(b"short") is None
    assert parse_dns_query(dns_query("a.b")[:-2]) is None
