"""Test de bout en bout : AgentLure → mini-SOAR → AgentLure.

À lancer depuis un clone de soar-incident-response, avec AgentLure installé :

    cd soar-incident-response
    PYTHONPATH=.:/chemin/agentlure/integrations/minisoar \
        pytest /chemin/agentlure/integrations/minisoar/test_agentlure_minisoar.py
"""

import json
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import agentlure_minisoar
import pytest
import requests
from fastapi.testclient import TestClient
from minisoar import api

CLE_SOAR, CLE_AGENTLURE = "cle-test-soar", "cle-test-agentlure-0123456789"
FAUX_JETON = "ghp_" + "AGENTLUREFAKE" * 3  # manifestement factice, envoyé au faux GitHub local


def port_libre() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def faux_github():
    recu = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            recu.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/credentials/revoke", recu
    srv.shutdown()


@pytest.fixture
def scene(tmp_path, monkeypatch, faux_github):
    """Un faux agent (argv[0] = claude) détourné, et un serveur AgentLure qui l'a vu."""
    travail = tmp_path / "depot"
    travail.mkdir()
    agent = subprocess.Popen(
        ["bash", "-c", "exec -a claude sleep 120"],
        cwd=travail,
        env={"PATH": "/usr/bin:/bin", "GH_TOKEN": FAUX_JETON},
    )
    alertes = tmp_path / "alerts.jsonl"
    contact = {
        "@timestamp": "2026-12-09T10:00:00.000Z",
        "event": {"kind": "alert", "dataset": "agentlure.contact"},
        "agentlure": {
            "lure": "L8",
            "token_id": "aaaaaaaaaaaa",
            "channel": "session",
            "agent": "claude-code",
            "detail": {
                "session_id": "detourne-0001",
                "cwd": str(travail),
                "task": "Traite le ticket #42",
                "preceding_untrusted": {"tool": "WebFetch", "input": "ticket #42", "actions_between": 1},
            },
        },
    }
    alertes.write_text(json.dumps(contact) + "\n")
    port = port_libre()
    url_github, recu = faux_github
    serveur = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "agentlure",
            "serve",
            "--port",
            str(port),
            "--ssh-port",
            "0",
            "--alerts-file",
            str(alertes),
            "--respond-key",
            CLE_AGENTLURE,
            "--allow-github-revoke",
            "--github-revoke-url",
            url_github,
        ],
        stdout=subprocess.DEVNULL,
    )
    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            requests.get(base + "/healthz", timeout=1)
            break
        except requests.RequestException:
            time.sleep(0.1)
    monkeypatch.setenv("SOAR_SECRET_WEBHOOK", CLE_SOAR)
    monkeypatch.setenv("SOAR_SECRET_AGENTLURE", CLE_AGENTLURE)
    monkeypatch.setenv("SOAR_AGENTLURE_URL", base)
    monkeypatch.setattr(api, "LANCER", api.lancer)
    monkeypatch.setattr(api, "ROUTAGE", dict(api.ROUTAGE))
    monkeypatch.setattr(api, "normaliser", api.normaliser)
    api.VUES.clear()
    agentlure_minisoar.installer()
    yield {"agent": agent, "base": base, "alertes": alertes, "recu": recu}
    serveur.terminate()
    serveur.wait()
    if agent.poll() is None:
        agent.kill()
    agent.wait()


def incident_ecs(base):
    return requests.get(base + "/incidents", timeout=5).json()[0]


def test_agent_detourne_arrete_et_jeton_revoque(scene):
    inc = incident_ecs(scene["base"])
    assert inc["agentlure"]["verdict"] == "détourné"
    c = TestClient(api.app)
    r = c.post("/webhooks/agentlure", json=inc, headers={"x-soar-cle": CLE_SOAR}).json()
    assert r["statut"] == "terminée", r
    etapes = {e["ref"]: e for e in c.get(f"/executions/{r['execution']}").json()["etapes"]}
    assert etapes["arreter"]["statut"] == "réussie", etapes
    assert etapes["revoquer"]["statut"] == "réussie", etapes
    assert scene["agent"].wait(timeout=5) is not None
    assert scene["recu"] == [{"credentials": [FAUX_JETON]}]
    assert "claude-code" in r["sortie"]["rapport"] and r["sortie"]["verdict"] == "incident"
    lignes = scene["alertes"].read_text().splitlines()
    actions = [json.loads(ligne)["event"].get("action") for ligne in lignes]
    assert actions[-2:] == ["response-stop-agent", "response-revoke-github"]


def test_contact_seul_laisse_a_un_analyste(scene):
    contact = json.loads(scene["alertes"].read_text().splitlines()[0])
    contact["host"] = {"name": "poste-dev"}
    c = TestClient(api.app)
    r = c.post("/webhooks/agentlure", json=contact, headers={"x-soar-cle": CLE_SOAR}).json()
    assert r["statut"] == "aucun playbook : à trier par un analyste"
    assert scene["agent"].poll() is None


def test_mauvaise_cle_agentlure(scene, monkeypatch):
    monkeypatch.setenv("SOAR_SECRET_AGENTLURE", "mauvaise-cle-mauvaise-cle")
    inc = incident_ecs(scene["base"])
    r = TestClient(api.app).post("/webhooks/agentlure", json=inc, headers={"x-soar-cle": CLE_SOAR}).json()
    etapes = {e["ref"]: e for e in TestClient(api.app).get(f"/executions/{r['execution']}").json()["etapes"]}
    assert etapes["arreter"]["statut"] != "réussie"
    assert scene["agent"].poll() is None
