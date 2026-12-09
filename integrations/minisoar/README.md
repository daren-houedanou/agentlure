# AgentLure dans le mini-SOAR

Ce dossier branche AgentLure dans [soar-incident-response](https://github.com/daren-houedanou/soar-incident-response) :

- `agentlure_minisoar.py` ajoute la source de webhook `agentlure`, les règles R6 et R7, et trois actions ;
- `agent-detourne.yaml` est le playbook qui relit l'incident, arrête l'agent et révoque son jeton GitHub ;
- `test_agentlure_minisoar.py` teste la chaîne de bout en bout.

Mode d'emploi : [docs/reponse.md](../../docs/reponse.md#avec-ton-mini-soar).

```bash
cd soar-incident-response
PYTHONPATH=.:/chemin/agentlure/integrations/minisoar \
    pytest /chemin/agentlure/integrations/minisoar/test_agentlure_minisoar.py
```
