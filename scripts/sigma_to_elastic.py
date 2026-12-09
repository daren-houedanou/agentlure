"""Convert rules/sigma/*.yml into Elastic Security detection rules (NDJSON).

    pip install pysigma pysigma-backend-elasticsearch
    python scripts/sigma_to_elastic.py > src/agentlure/data/detection-rules.ndjson

pySigma gives the Lucene query; the rule around it is built here (pySigma's
own SIEM output downloads MITRE ATT&CK data from the network at each run).
Import the file in Kibana: Security > Rules > Import, or
``agentlure elastic setup --kibana URL --rules``.
"""

import json
import sys
from pathlib import Path

from sigma.backends.elasticsearch import LuceneBackend
from sigma.collection import SigmaCollection

ROOT = Path(__file__).resolve().parent.parent
INDEX = {
    "incident": ["agentlure-incidents"],
    "contact": ["logs-agentlure.*"],
    "response": ["logs-agentlure.*"],
}
SEVERITY = {"informational": ("low", 10), "low": ("low", 21), "medium": ("medium", 47), "high": ("high", 73)}
SEVERITY["critical"] = ("critical", 99)
TACTICS = {
    "credential_access": ("TA0006", "Credential Access"),
    "execution": ("TA0002", "Execution"),
    "lateral_movement": ("TA0008", "Lateral Movement"),
    "discovery": ("TA0007", "Discovery"),
    "initial_access": ("TA0001", "Initial Access"),
}
TECHNIQUES = {
    "t1552": "Unsecured Credentials",
    "t1059": "Command and Scripting Interpreter",
    "t1021": "Remote Services",
    "t1083": "File and Directory Discovery",
    "t1566": "Phishing",
}
SUBTECHNIQUES = {"t1552.001": "Credentials In Files", "t1021.004": "SSH"}


def threat(tags: list[str]) -> list[dict]:
    tactics = [t.split(".", 1)[1] for t in tags if t.startswith("attack.") and t[7:] in TACTICS]
    techs = [t.split(".", 1)[1] for t in tags if t.startswith("attack.t")]
    out = []
    for tac in tactics:
        tid, name = TACTICS[tac]
        entry = {
            "framework": "MITRE ATT&CK",
            "tactic": {"id": tid, "name": name, "reference": f"https://attack.mitre.org/tactics/{tid}/"},
            "technique": [],
        }
        for tech in techs:
            base = tech.split(".")[0]
            t = {
                "id": base.upper(),
                "name": TECHNIQUES[base],
                "reference": f"https://attack.mitre.org/techniques/{base.upper()}/",
            }
            if "." in tech:
                sub = tech.upper()
                t["subtechnique"] = [
                    {
                        "id": sub,
                        "name": SUBTECHNIQUES[tech],
                        "reference": f"https://attack.mitre.org/techniques/{sub.replace('.', '/')}/",
                    }
                ]
            entry["technique"].append(t)
        out.append(entry)
    return out


def build() -> list[dict]:
    backend = LuceneBackend()
    rules = []
    for path in sorted((ROOT / "rules" / "sigma").glob("*.yml")):
        coll = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
        (rule,) = coll.rules
        (query,) = backend.convert(coll)
        service = rule.logsource.service
        severity, risk = SEVERITY[rule.level.name.lower()]
        tags = [str(t) for t in rule.tags]
        rules.append(
            {
                "rule_id": str(rule.id),
                "name": rule.title,
                "description": rule.description,
                "type": "query",
                "language": "lucene",
                "query": query,
                "index": INDEX[service],
                "severity": severity,
                "risk_score": risk,
                "interval": "1m",
                "from": "now-6m",
                "timestamp_override": "event.ingested",
                "enabled": True,
                "author": ["AgentLure"],
                "license": "MIT",
                "references": list(rule.references),
                "false_positives": list(rule.falsepositives),
                "tags": ["AgentLure", "Sigma", *tags],
                "threat": threat(tags),
                "max_signals": 100,
                "version": 1,
                "meta": {"from": "sigma", "sigma_file": f"rules/sigma/{path.name}"},
            }
        )
    return rules


def main() -> None:
    for r in build():
        sys.stdout.write(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
