# Elastic : alertes, tableau de bord et règles Sigma

AgentLure écrit déjà ses événements au format ECS dans `alerts.jsonl`. `agentlure elastic` les envoie à Elasticsearch, installe un tableau de bord Kibana et des règles Elastic Security écrites en Sigma.

Testé sur Elasticsearch et Kibana 9.2.1 (les objets s'importent aussi dans une version plus récente, comme ta 9.5.4).

## Installer

```bash
export ELASTIC_PASSWORD=…            # ou ELASTIC_API_KEY=… (ELASTIC_USER si ce n'est pas « elastic »)
agentlure elastic setup --es http://localhost:9200 --kibana http://localhost:5601
```

```console
✓ modèle d'index agentlure-logs
✓ modèle d'index agentlure-incidents
✓ Kibana : 10 objets importés (tableau de bord « AgentLure »)
✓ Elastic Security : 9 règles de détection importées et actives
```

Options : `--ca-cert` pour un certificat auto-signé, `--space` pour un espace Kibana, `--no-rules` pour ne pas importer les règles. Les règles exigent Elastic Security, donc la sécurité activée dans Elasticsearch (identifiants et clé de chiffrement de Kibana).

## Envoyer

```bash
agentlure elastic ship                 # une fois
agentlure elastic ship --follow        # au fil de l'eau, toutes les 5 s
```

| Où | Quoi |
| --- | --- |
| `logs-agentlure.contact-default` (data stream) | Chaque contact : serveur, fichiers, journaux de session |
| `logs-agentlure.response-default` (data stream) | Chaque réponse : arrêt de l'agent, révocation, avec son résultat |
| `agentlure-incidents` (index) | Un document par incident, mis à jour quand son score ou ses contacts changent |

L'envoi reprend où il s'est arrêté. Chaque ligne a un `_id` tiré de son contenu : renvoyer le fichier ne crée pas de doublon. `event.ingested` porte l'heure d'envoi, et les règles s'en servent : un contact envoyé en retard est quand même vu une fois.

Les champs ECS (`@timestamp`, `event.*`, `process.*`, `source.ip`, `host.name`, `user.name`) suivent les mappings `ecs@mappings` d'Elasticsearch. Les champs propres à AgentLure sont sous `agentlure.*` : `lure`, `channel`, `agent`, `verdict`, `score`, `signals`, `sessions`, et `detail` en type `flattened`.

## Tableau de bord

![Tableau de bord AgentLure dans Kibana 9.2](images/kibana-dashboard.png)

Il montre les incidents détournés et à vérifier, leur évolution par verdict, les leurres touchés, la liste des incidents (score, agent, session, hôte), les contacts par canal et les réponses. Le fichier vient de [`scripts/build_kibana.py`](../scripts/build_kibana.py).

Les alertes des règles tombent aussi dans `.alerts-security.alerts-default`, donc ton tableau de bord SOC existant les compte avec celles de Suricata.

## Règles Sigma

Une règle par type de contact, plus les incidents et les réponses, dans [`rules/sigma/`](../rules/sigma) :

| Règle | Requête | Niveau |
| --- | --- | --- |
| Leurre utilisé par HTTP | `event.dataset:agentlure.contact AND event.kind:alert AND agentlure.channel:http` | élevé |
| Outil MCP piège `admin_shell` appelé | … `agentlure.channel:mcp` | critique |
| Connexion SSH à `prod-backup` | … `agentlure.channel:ssh` | élevé |
| Résolution DNS d'un nom leurre | … `agentlure.channel:dns` | moyen |
| Leurre utilisé dans une session d'agent | … `agentlure.channel:session` | élevé |
| Fichier leurre ouvert par un agent | `… agentlure.channel:file AND _exists_:agentlure.agent` | faible |
| Agent IA détourné | `event.dataset:agentlure.incident AND event.risk_score:>=60` | critique |
| Agent IA à vérifier | `… event.risk_score:>=30 AND event.risk_score:<60` | moyen |
| Réponse automatique en échec | `event.dataset:agentlure.response AND event.outcome:failure` | élevé |

La lecture d'un fichier leurre reste « faible » : un agent honnête le fait aussi. Ce sont le score et la règle « Agent IA détourné » qui portent l'alerte.

Les règles Elastic du paquet (`src/agentlure/data/detection-rules.ndjson`) sont générées à partir des fichiers Sigma :

```bash
pip install -e '.[sigma]'
python scripts/sigma_to_elastic.py > src/agentlure/data/detection-rules.ndjson
```

pySigma produit la requête Lucene, et le script construit la règle autour (sévérité, MITRE ATT&CK, `event.ingested`). La CI vérifie que le fichier correspond aux règles Sigma. Pour un autre SIEM, `sigma convert` avec le backend voulu part des mêmes fichiers.

## Vérifié ici

Sur une pile Elasticsearch et Kibana 9.2.1 locale, sécurité activée : `setup`, puis `ship` des événements d'un `selftest`. Les 9 règles s'exécutent sans erreur. Elles ont produit 12 alertes : les 4 incidents détournés, 4 usages en session, 2 par HTTP, 1 par SSH et 1 par MCP. L'incident honnête n'en a produit aucune. Un second `ship` n'en crée pas de nouvelle.
