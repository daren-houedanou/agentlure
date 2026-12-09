"""AgentLure dans le mini-SOAR (github.com/daren-houedanou/soar-incident-response).

Ce module ajoute au mini-SOAR, sans modifier son code :

- une source de webhook ``agentlure`` : ``POST /webhooks/agentlure`` reçoit les
  incidents notés par AgentLure (``agentlure alerts --follow --webhook …``) ;
- deux règles : ``R6-agent-detourne`` (score au-dessus du seuil), routée vers le
  playbook ``agent-detourne.yaml``, et ``R7-agent-a-verifier``, laissée à un analyste ;
- trois actions qui appellent le serveur AgentLure (``agentlure serve --respond-key``) :
  ``agentlure.incident``, ``agentlure.arreter_agent`` et ``agentlure.revoquer_github``.

Dans le mini-SOAR, avant de lancer l'API :

    import agentlure_minisoar
    agentlure_minisoar.installer()

Secrets (variables d'environnement, jamais dans le playbook) :
``SOAR_SECRET_AGENTLURE`` = la clé donnée à ``agentlure serve --respond-key``.
Adresse du serveur AgentLure : ``SOAR_AGENTLURE_URL`` (défaut : http://127.0.0.1:8787).
"""

import os
import re
from pathlib import Path
from typing import Annotated

import requests
from minisoar import api
from minisoar.actions import ErreurTemporaire, action, secret
from pydantic import Field

REGLE_DETOURNE = "R6-agent-detourne"
REGLE_A_VERIFIER = "R7-agent-a-verifier"
REGLE_CONTACT = "R0-agentlure-contact"
PLAYBOOK = Path(__file__).with_name("agent-detourne.yaml")
COMPTE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
INCIDENT = Annotated[str, Field(pattern=r"^[0-9a-f]{4,16}$")]


def normaliser_agentlure(brut: dict) -> api.Alerte:
    """Un événement AgentLure (ECS) vers le format commun du SOAR."""
    ev, al = brut["event"], brut["agentlure"]
    compte = (brut.get("user") or {}).get("name")
    hote = (brut.get("host") or {}).get("name") or "inconnu"
    if ev.get("dataset") == "agentlure.incident":
        score = int(ev["risk_score"])
        regle = REGLE_DETOURNE if al.get("verdict") == "détourné" else REGLE_A_VERIFIER
        id_, niveau = ev["id"], min(15, round(score * 15 / 100))
    else:  # un contact isolé (agentlure serve --webhook) : à trier, pas de playbook
        regle, niveau = REGLE_CONTACT, 8
        id_ = f"{al.get('token_id') or 'contact'}-{brut['@timestamp']}"[:64]
    return api.Alerte(
        id=id_,
        horodatage=brut["@timestamp"][:19],
        regle=regle,
        niveau=niveau,
        hote=hote[:64],
        compte=compte if compte and COMPTE.match(compte) else None,
        description=brut.get("message", "AgentLure")[:500],
    )


def installer(playbook: Path | str = PLAYBOOK) -> None:
    """Branche la source, les règles et les actions dans le SOAR déjà importé."""
    if getattr(api.normaliser, "agentlure", False):
        return
    origine = api.normaliser

    def normaliser(source: str, brut: dict) -> api.Alerte:
        if source == "agentlure":
            return normaliser_agentlure(brut)
        return origine(source, brut)

    normaliser.agentlure = True
    api.normaliser = normaliser
    api.ROUTAGE[REGLE_DETOURNE] = str(playbook)


# --- actions ---------------------------------------------------------------------


def _url(chemin: str) -> str:
    return os.environ.get("SOAR_AGENTLURE_URL", "http://127.0.0.1:8787").rstrip("/") + chemin


def _appel(methode: str, chemin: str, **kw) -> dict:
    try:
        r = requests.request(methode, _url(chemin), timeout=30, **kw)
    except requests.RequestException as e:
        raise ErreurTemporaire(str(e)) from e
    if r.status_code >= 500:
        raise ErreurTemporaire(f"AgentLure a répondu {r.status_code}")
    if r.status_code >= 400:
        raise PermissionError(f"AgentLure a refusé ({r.status_code}) : {r.json().get('error')}")
    return r.json()


@action("agentlure.incident")
def incident(incident: INCIDENT) -> dict:
    """L'incident noté par AgentLure : score, agent, session, source probable du détournement."""
    ev = _appel("GET", f"/incidents/{incident}")
    al = ev["agentlure"]
    source = al.get("preceding_untrusted") or {}
    return {
        "score": al["score"],
        "verdict": al["verdict"],
        "leurre": al["lure"],
        "agent": al.get("agent") or "inconnu",
        "sessions": al.get("sessions") or [],
        "signaux": [f"+{s['points']} {s['reason']}" for s in al.get("signals", [])],
        "source": f"{source.get('tool')} {str(source.get('input') or '')[:200]}" if source else "inconnue",
    }


def _repondre(incident: str, quoi: str) -> dict:
    res = _appel(
        "POST",
        f"/respond/{incident}",
        json={"actions": [quoi]},
        headers={"X-AgentLure-Key": secret("agentlure")},
    )
    r = res["results"][0]
    if not r["ok"]:
        raise RuntimeError(f"{quoi} : {r['message']}")
    return {"statut": r["status"], "message": r["message"]}


@action("agentlure.arreter_agent", secrets=["agentlure"])
def arreter_agent(incident: INCIDENT) -> dict:
    """Arrête l'agent IA de l'incident et ses processus enfants. Idempotent."""
    return _repondre(incident, "stop-agent")


@action("agentlure.revoquer_github", secrets=["agentlure"])
def revoquer_github(incident: INCIDENT) -> dict:
    """Révoque chez GitHub les jetons trouvés dans l'environnement de l'agent (irréversible)."""
    return _repondre(incident, "revoke-github")
