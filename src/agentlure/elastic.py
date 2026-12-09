"""Elastic: ``agentlure elastic setup`` and ``agentlure elastic ship``.

The alerts file already holds ECS events. ``ship`` sends them to
Elasticsearch with the bulk API:

- contacts and responses go to data streams ``logs-agentlure.contact-default``
  and ``logs-agentlure.response-default`` (``_id`` = hash of the line, so a
  second send changes nothing);
- incidents are scored again at each pass and written to the
  ``agentlure-incidents`` index, one document per incident (``_id`` = its
  id): its score can still rise while contacts arrive.

``setup`` installs the index templates (ECS mappings from Elasticsearch's own
``ecs@mappings``, plus AgentLure's fields) and, with ``--kibana``, imports
the data view and the dashboard.

Only the standard library: an API key (``ELASTIC_API_KEY``) or a user and
password (``ELASTIC_USER`` / ``ELASTIC_PASSWORD``), and a CA file for TLS.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
import ssl
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

from . import __version__, engine, registry, score

INCIDENTS_INDEX = "agentlure-incidents"
NAMESPACE = "default"
BATCH = 500

KEYWORD = {"type": "keyword", "ignore_above": 1024}
AGENTLURE_MAPPING = {
    "properties": {
        "lure": KEYWORD,
        "token_id": KEYWORD,
        "channel": KEYWORD,
        "channels": KEYWORD,
        "known": {"type": "boolean"},
        "pack": KEYWORD,
        "root": KEYWORD,
        "agent": KEYWORD,
        "verdict": KEYWORD,
        "score": {"type": "integer"},
        "threshold": {"type": "integer"},
        "contacts": {"type": "integer"},
        "sessions": KEYWORD,
        "incident_id": KEYWORD,
        "signals": {
            "properties": {"name": KEYWORD, "points": {"type": "integer"}, "reason": {"type": "text"}}
        },
        "detail": {"type": "flattened"},
        "preceding_untrusted": {"type": "flattened"},
        "agent_process": {"type": "flattened"},
        "response": {
            "properties": {
                "action": KEYWORD,
                "status": KEYWORD,
                "message": {"type": "text"},
                "detail": {"type": "flattened"},
            }
        },
    }
}


def index_templates() -> dict[str, dict]:
    """Templates for the data streams (contacts, responses) and the incidents index."""
    composed = ["logs@mappings", "logs@settings", "logs@custom", "ecs@mappings"]
    meta = {"managed_by": "agentlure", "version": __version__}
    return {
        "agentlure-logs": {
            "index_patterns": ["logs-agentlure.*-*"],
            "data_stream": {},
            "priority": 200,
            "composed_of": composed,
            "ignore_missing_component_templates": ["logs@custom"],
            "template": {"mappings": {"properties": {"agentlure": AGENTLURE_MAPPING}}},
            "_meta": meta,
        },
        "agentlure-incidents": {
            "index_patterns": [f"{INCIDENTS_INDEX}*"],
            "priority": 200,
            "composed_of": ["ecs@mappings"],
            "template": {
                "settings": {"number_of_replicas": 0},
                "mappings": {
                    "properties": {"@timestamp": {"type": "date"}, "agentlure": AGENTLURE_MAPPING},
                },
            },
            "_meta": meta,
        },
    }


# --- HTTP client -----------------------------------------------------------------


class ElasticError(engine.AgentLureError):
    pass


@dataclass
class Client:
    url: str
    api_key: str | None = None
    user: str | None = None
    password: str | None = None
    ca_cert: str | None = None
    kibana: bool = False
    timeout: float = 30.0
    _ctx: ssl.SSLContext | None = field(default=None, repr=False)

    @classmethod
    def from_env(cls, url: str, ca_cert: str | None = None, kibana: bool = False) -> Client:
        return cls(
            url=url.rstrip("/"),
            api_key=os.environ.get("ELASTIC_API_KEY") or None,
            user=os.environ.get("ELASTIC_USER")
            or ("elastic" if os.environ.get("ELASTIC_PASSWORD") else None),
            password=os.environ.get("ELASTIC_PASSWORD") or None,
            ca_cert=ca_cert,
            kibana=kibana,
        )

    def _headers(self, ctype: str | None = "application/json") -> dict:
        h = {"User-Agent": f"agentlure/{__version__}"}
        if ctype:
            h["Content-Type"] = ctype
        if self.api_key:
            h["Authorization"] = f"ApiKey {self.api_key}"
        elif self.user and self.password:
            h["Authorization"] = "Basic " + base64.b64encode(f"{self.user}:{self.password}".encode()).decode()
        if self.kibana:
            h["kbn-xsrf"] = "agentlure"
        return h

    def request(self, method: str, path: str, body=None, ctype: str | None = "application/json"):
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode()
        elif isinstance(body, str):
            data = body.encode()
        else:
            data = body
        req = urllib.request.Request(self.url + path, data=data, headers=self._headers(ctype), method=method)
        if self.ca_cert and self._ctx is None:
            self._ctx = ssl.create_default_context(cafile=self.ca_cert)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self._ctx) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            text = e.read().decode("utf-8", "replace")[:500]
            raise ElasticError(f"{method} {path} : HTTP {e.code} {text}") from e
        except OSError as e:
            raise ElasticError(f"{self.url} injoignable : {e}") from e
        return json.loads(raw) if raw else {}


# --- setup -------------------------------------------------------------------------


def setup(es: Client) -> list[str]:
    done = []
    for name, body in index_templates().items():
        es.request("PUT", f"/_index_template/{name}", body)
        done.append(f"modèle d'index {name}")
    return done


def data_file(name: str) -> bytes:
    return resources.files("agentlure").joinpath(f"data/{name}").read_bytes()


def _multipart(kb: Client, path: str, payload: bytes) -> dict:
    boundary = uuid.uuid4().hex
    body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="file"; filename="agentlure.ndjson"\r\n'
        "Content-Type: application/ndjson\r\n\r\n"
    ).encode()
    body += payload + f"\r\n--{boundary}--\r\n".encode()
    return kb.request("POST", path, body, ctype=f"multipart/form-data; boundary={boundary}")


def kibana_import(kb: Client, space: str | None = None) -> list[str]:
    """Data views and the « AgentLure » dashboard."""
    prefix = f"/s/{space}" if space else ""
    res = _multipart(
        kb, f"{prefix}/api/saved_objects/_import?overwrite=true", data_file("kibana-dashboard.ndjson")
    )
    if not res.get("success"):
        errors = [f"{e.get('type')} {e.get('id')}: {e.get('error')}" for e in res.get("errors", [])]
        raise ElasticError("import Kibana en échec : " + "; ".join(errors)[:800])
    return [f"Kibana : {res.get('successCount')} objets importés (tableau de bord « AgentLure »)"]


def rules_import(kb: Client, space: str | None = None) -> list[str]:
    """The detection rules converted from rules/sigma (Elastic Security)."""
    prefix = f"/s/{space}" if space else ""
    res = _multipart(
        kb, f"{prefix}/api/detection_engine/rules/_import?overwrite=true", data_file("detection-rules.ndjson")
    )
    if res.get("errors"):
        errors = [f"{e.get('rule_id')}: {e.get('error', {}).get('message')}" for e in res["errors"]]
        raise ElasticError("import des règles en échec : " + "; ".join(errors)[:800])
    return [f"Elastic Security : {res.get('rules_count')} règles de détection importées et actives"]


# --- ship --------------------------------------------------------------------------


def _offset_file() -> Path:
    return registry.state_dir() / "elastic-offset.json"


def _load_state(path: Path, alerts: Path) -> dict:
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        data = {}
    try:
        st = alerts.stat()
    except OSError:
        return {"offset": 0, "incidents": {}}
    # the file was replaced or truncated: start again (``_id`` prevents duplicates)
    if data.get("inode") != st.st_ino or data.get("offset", 0) > st.st_size:
        return {"offset": 0, "incidents": data.get("incidents", {})}
    return {"offset": int(data.get("offset", 0)), "incidents": data.get("incidents", {})}


def _save_state(path: Path, alerts: Path, offset: int, incidents: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        inode = alerts.stat().st_ino
    except OSError:
        inode = None
    state = {"file": str(alerts), "inode": inode, "offset": offset, "incidents": incidents}
    path.write_text(json.dumps(state))


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def data_stream(event: dict) -> str | None:
    dataset = event.get("event", {}).get("dataset") or ""
    if dataset == score.INCIDENT_DATASET or not dataset.startswith("agentlure."):
        return None  # incidents are rebuilt from the contacts
    return f"logs-{dataset}-{NAMESPACE}"


def _bulk(es: Client, lines: list[str]) -> tuple[int, int, list[str]]:
    """Send NDJSON bulk lines; returns (created, already there, errors)."""
    res = es.request("POST", "/_bulk", "\n".join(lines) + "\n", ctype="application/x-ndjson")
    created = dup = 0
    errors = []
    for item in res.get("items", []):
        op = next(iter(item.values()))
        status = op.get("status", 0)
        if status in (200, 201):
            created += 1
        elif status == 409:
            dup += 1
        else:
            errors.append(f"{op.get('_index')} : {json.dumps(op.get('error'))[:300]}")
    return created, dup, errors


@dataclass
class ShipResult:
    contacts: int = 0
    duplicates: int = 0
    incidents: int = 0
    errors: list[str] = field(default_factory=list)


def ship_once(
    es: Client,
    alerts: Path,
    offset_file: Path | None = None,
    threshold: int = score.DEFAULT_THRESHOLD,
    since: dt.datetime | None = None,
) -> ShipResult:
    """Send new contacts and responses, then the incidents whose score or contacts changed.

    ``event.ingested`` is set to the time of sending: the detection rules use it,
    so a contact or an incident sent late is still seen once.
    """
    offset_file = offset_file or _offset_file()
    out = ShipResult()
    state = _load_state(offset_file, alerts)
    start = state["offset"]
    try:
        with open(alerts, "rb") as f:
            f.seek(start)
            chunk = f.read()
    except FileNotFoundError:
        return out
    end = start + chunk.rfind(b"\n") + 1  # only whole lines
    lines = chunk[: end - start].decode("utf-8", "replace").splitlines()
    pending: list[str] = []
    now = _now()
    for line in lines:
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        ds = data_stream(ev) if isinstance(ev, dict) else None
        if not ds:
            continue
        doc_id = hashlib.sha256(line.encode()).hexdigest()[:20]
        ev.setdefault("event", {})["ingested"] = now
        pending += [json.dumps({"create": {"_index": ds, "_id": doc_id}}), json.dumps(ev, ensure_ascii=False)]
    for i in range(0, len(pending), 2 * BATCH):
        c, d, errs = _bulk(es, pending[i : i + 2 * BATCH])
        out.contacts += c
        out.duplicates += d
        out.errors += errs
    if out.errors:
        return out  # keep the offset: the next pass sends again
    # incidents: rescored from all the contacts in the window, sent when they change
    known = state["incidents"]
    body, changed = [], {}
    for inc in score.incidents(alerts, since):
        sig = f"{inc.score}/{len(inc.events)}"
        if known.get(inc.id) == sig:
            continue
        doc = inc.to_event(threshold)
        doc["event"]["ingested"] = now
        body += [
            json.dumps({"index": {"_index": INCIDENTS_INDEX, "_id": inc.id}}),
            json.dumps(doc, ensure_ascii=False),
        ]
        changed[inc.id] = sig
    for i in range(0, len(body), 2 * BATCH):
        c, _, errs = _bulk(es, body[i : i + 2 * BATCH])
        out.incidents += c
        out.errors += errs
    if not out.errors:
        known.update(changed)
    _save_state(offset_file, alerts, end if end > start else start, known)
    return out


def ship_follow(es: Client, alerts: Path, interval: float, threshold: int, since, log) -> None:
    while True:
        r = ship_once(es, alerts, threshold=threshold, since=since)
        if r.contacts or r.errors:
            log(r)
        time.sleep(interval)
