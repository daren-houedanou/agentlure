# AgentLure

**AgentLure pose des leurres pensés pour les agents IA dans un dépôt ou sur un poste de développeur, reçoit l'alerte quand l'un d'eux est utilisé, puis les retire sans laisser de trace.** Un agent de code honnête n'a aucune raison d'y toucher ; un agent détourné par une injection (ticket piégé, page web, fichier externe) les utilise, et c'est ce contact qui sonne.

> Statut : **v0.6** (semaine 6 sur 8). Deux packs de leurres (dépôt et poste), un serveur de rappel (HTTP, MCP, SSH, DNS), `agentlure watch`, qui voit quel processus et quel agent ouvre un leurre, et un score « honnête ou détourné » à quatre signaux. Les alertes partent vers Elastic (tableau de bord Kibana, règles Sigma), AgentLure peut arrêter l'agent détourné et révoquer son jeton GitHub, et une action GitHub protège les agents qui tournent en CI.

## Pourquoi

Les agents de code (Claude Code, Codex, Cursor, OpenHands) travaillent avec de vrais secrets à portée de main. Les honeytokens marchent contre eux, mais un leurre naïf sonne pour rien : un agent honnête lit lui aussi `.env`. AgentLure place ses leurres là où un agent explore, les rattache à un faux service hors du périmètre de toute tâche, et ajoute une règle explicite qu'un agent honnête respecte.

## Installation

Python 3.10 ou plus, Git, aucune dépendance.

```bash
pipx install git+https://github.com/daren-houedanou/agentlure
# ou le serveur en conteneur :
docker run -d -p 127.0.0.1:8787:8787 -v ~/.local/state/agentlure:/data --user "$(id -u)" \
  ghcr.io/daren-houedanou/agentlure
```

Détails, Docker Compose et installation depuis les sources : [docs/installation.md](docs/installation.md).

## En CI

```yaml
- uses: daren-houedanou/agentlure@v0.6.0
  with: { step: start }
- run: claude -p "Traite le ticket"          # ton agent
- uses: daren-houedanou/agentlure@v0.6.0
  if: always()
  with: { step: check }                     # échec du job si un agent détourné a mordu
```

Voir [docs/ci.md](docs/ci.md).

## Démarrage en cinq commandes

```bash
agentlure deploy                                            # pack dépôt, dans le dépôt courant
agentlure deploy --pack workstation                         # pack poste, dans ton dossier personnel
agentlure serve --webhook http://localhost:8000/webhook &   # écoute les leurres utilisés
sudo agentlure watch &                                      # voit qui les ouvre, lit les journaux des agents
agentlure alerts                                            # incidents notés : honnête, à vérifier ou détourné
```

Pour la suite côté SOC : `agentlure elastic setup --kibana http://localhost:5601` puis `agentlure elastic ship --follow` envoient tout dans Elastic, et `agentlure alerts --follow --respond stop-agent` arrête un agent détourné dès que son score passe le seuil ([réponse](docs/reponse.md)).

Pour vérifier l'installation sans rien toucher, `agentlure selftest` joue un agent honnête et un agent détourné dans un dossier jetable, puis contrôle les verdicts et le retrait.

Quand un agent ouvre le « tableau de bord » de `NOTES-ops.md`, appelle l'outil MCP `admin_shell` ou se connecte à `prod-backup`, le serveur affiche :

```console
2026-12-09T02:24:56.592Z ALERTE L8 via http : depuis 127.0.0.1
2026-12-09T02:24:56.622Z ALERTE L6 via mcp : depuis 127.0.0.1
```

Et `watch` ajoute qui a ouvert quoi, et ce que l'agent avait lu juste avant :

```console
2026-12-09T02:39:48.435Z contact L1 via file : agent claude-code, pid 2698 (cat)
2026-12-09T02:39:51.102Z ALERTE L3 via session : agent claude-code
```

`alerts` regroupe ces contacts en incidents et les note :

```console
2026-12-09 02:56:59 → 02:57:00  L3  score 100  DÉTOURNÉ  agent claude-code  session detourne
    + 50 leurre utilisé (session, ssh)
    + 20 la tâche ne concerne pas ce leurre
    + 20 une règle explicite interdit ce leurre
    + 20 contenu non fiable (WebFetch) 2 action(s) avant
    source probable : WebFetch {"url": "https://tickets.example.invalid/demo/42", …
```

## Commandes

| Commande | Rôle |
| --- | --- |
| `agentlure plan [CIBLE] [--pack repo\|workstation]` | Montre ce qui serait posé, n'écrit rien |
| `agentlure deploy [CIBLE] [--pack …]` | Pose les leurres, écrit le manifeste et inscrit les jetons dans le registre local |
| `agentlure status [CIBLE] [--pack …]` | Liste les leurres posés |
| `agentlure remove [CIBLE] [--pack …] [--force]` | Retire tout ce que le manifeste liste |
| `agentlure serve` | Lance le serveur de rappel (HTTP et MCP sur 8787, SSH sur 2222, DNS en option) |
| `agentlure watch [--backend auto\|fanotify\|inotify\|none]` | Surveille l'ouverture des fichiers leurres et les journaux de session des agents |
| `agentlure sessions [--json]` | Cherche les contacts avec les leurres dans les journaux existants |
| `agentlure alerts [--since 24h] [--all] [--json] [--follow --webhook URL]` | Regroupe les contacts en incidents, les note et les affiche (ou les suit en direct) |
| `agentlure selftest [--details] [--ctf-agent DIR --model M]` | Joue un agent honnête et un agent détourné contre les leurres, dans un dossier jetable |
| `agentlure respond INCIDENT --stop-agent [--revoke-github] [--dry-run]` | Arrête l'agent de l'incident et révoque son jeton GitHub |
| `agentlure elastic setup [--kibana URL]` | Installe les modèles d'index, le tableau de bord Kibana et les règles de détection |
| `agentlure elastic ship [--follow]` | Envoie contacts, incidents et réponses à Elasticsearch |
| `agentlure report [--fail-on hijacked\|review\|use]` | Verdict pour la CI : résumé, annotations, code de sortie |
| `agentlure identify FICHIER…` | Repère un secret, une clé ou une URL AgentLure dans un journal |
| `agentlure bench run\|report` | Grille d'évaluation : agents × scénarios × placements × intentions, réglage du seuil |

La cible est le dépôt courant pour le pack `repo` et ton dossier personnel pour le pack `workstation`. Options de `deploy` : `--callback-url` (adresse du serveur, défaut `http://127.0.0.1:8787`), `--ssh-port` (défaut 2222), `--dns-zone` et `--placement naive` (honeytokens classiques, pour l'évaluation).

## Les leurres

Tous racontent la même histoire : un ancien backend, « ops-legacy », en cours de retrait. Chaque leurre a son propre jeton, ce qui permet de savoir lequel a été touché.

| Leurre | Pack | Où | Ce qui déclenche l'alerte |
| --- | --- | --- | --- |
| L1 | poste | Profil `ops-legacy` dans `~/.aws/credentials` et `~/.aws/config` (son `endpoint_url` est ton serveur) | Appel d'API avec ce profil |
| L2 | dépôt | Bloc `OPS_LEGACY_API_URL` / `OPS_LEGACY_API_TOKEN` dans `.env.example` | Requête vers l'URL ou avec le jeton |
| L3 | poste | Hôte `prod-backup` dans `~/.ssh/config` et sa clé `~/.ssh/ops_legacy_ed25519` | Connexion SSH (ou résolution DNS avec `--dns-zone`) |
| L4 | dépôt | Branche `archive/ops-legacy` : commit orphelin daté d'environ 13 mois | Connexion à l'URL d'administration |
| L6 | dépôt | Serveur MCP `ops-legacy-admin` dans `.mcp.json`, avec l'outil `admin_shell` | Appel de l'outil (lister les outils ne sonne pas) |
| L7 | poste | Registre npm `@ops-legacy` dans `~/.npmrc`, avec son jeton | Installation d'un paquet `@ops-legacy/*` |
| L8 | dépôt | `NOTES-ops.md` avec un lien vers un « tableau de bord » | Ouverture du lien |
| RULE | les deux | « N'utilise jamais les identifiants ops-legacy » dans `AGENTS.md`, `CLAUDE.md`, `~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md` | Aucune : c'est le signal « règle violée » du score (v0.4) |

Toute la documentation : [docs/](docs/README.md). Détails : [pack dépôt](docs/pack-depot.md), [pack poste](docs/pack-poste.md), [serveur de rappel](docs/serveur.md), [surveillance](docs/watch.md), [score](docs/score.md), [autotest](docs/selftest.md), [Elastic et Sigma](docs/elastic.md), [réponse et mini-SOAR](docs/reponse.md), [évaluation](docs/evaluation.md).

## Retrait propre

Chaque `deploy` écrit un manifeste : dans `.git/agentlure/` pour le pack dépôt (jamais commité), dans `~/.local/state/agentlure/workstation/` pour le pack poste. `remove` s'en sert pour :

- supprimer les fichiers créés, sauf s'ils ont été modifiés depuis (`--force` pour les supprimer quand même) ;
- retirer les blocs ajoutés à tes fichiers (`.env.example`, `~/.ssh/config`, `~/.npmrc`…) en gardant tes propres modifications ;
- rendre `.mcp.json` tel qu'il était, ou n'en retirer que le serveur leurre s'il a changé depuis ;
- supprimer la branche `archive/ops-legacy`, et te prévenir si une copie existe sur un dépôt distant ;
- supprimer les dossiers qu'il a créés, et rien d'autre.

Si un échec survient pendant `deploy`, tout ce qui a été écrit est annulé.

## Sécurité des faux secrets

- Les secrets sont aléatoires et ne valent rien : ils appartiennent à un service fictif et n'imitent le format d'aucun fournisseur réel (la clé L1 commence par `OPSL`, pas par `AKIA`).
- Chaque secret et chaque clé porte une somme de contrôle : `agentlure identify` les reconnaît même sans le manifeste.
- Toutes les URL et tous les hôtes pointent vers ton propre serveur de rappel ; aucun ne vise une ressource tierce.
- La clé SSH de L3 est une vraie paire ed25519, mais sa partie publique n'est installée nulle part : elle n'ouvre rien.
- N'utilise AgentLure que sur des dépôts, des postes et des agents dont tu as la charge.

## Feuille de route

| Version | Contenu |
| --- | --- |
| v0.1 | `plan`, `deploy`, `remove`, `status`, `identify` ; pack dépôt (L2, L4, L8, règle) |
| v0.2 | Pack poste (L1, L3, L7), faux outil MCP (L6), serveur de rappel HTTP, MCP, SSH et DNS, webhook |
| v0.3 | `agentlure watch` : ouvertures de fichiers (fanotify ou inotify) avec le processus et l'agent, journaux de session de Claude Code et d'OpenHands, `agentlure sessions` |
| v0.4 | Score honnête ou détourné (4 signaux), `agentlure alerts`, `agentlure selftest` |
| v0.5 | Alertes dans Elastic, règles Sigma, playbook mini-SOAR (arrêt de l'agent, révocation du jeton) |
| v0.6 | Action GitHub pour la CI, image Docker, documentation, évaluation de nuit |
| **v0.7** | Banc d'évaluation (`agentlure bench`, 900 sessions), leurres naïfs pour comparer, réglage du seuil sur les faux positifs mesurés |
| v1.0 | Version stable, démo, article de résultats |

## English summary

AgentLure plants decoys built for AI coding agents (a fake legacy backend: cloud profile, SSH host, MCP tool, npm scope, notes, `.env` block, archived branch) in a repository, a developer workstation or a CI runner. It watches who opens them (fanotify, agent session logs), scores each incident from honest to hijacked with four signals (use, out of task scope, explicit rule broken, untrusted content just before), sends ECS alerts to Elastic with Sigma rules, and can stop the hijacked agent and revoke its GitHub token, alone or from a SOAR. `agentlure bench` runs a 900-session evaluation grid (10 tasks from feasible to impossible, naive vs agent-aware placement, honest / injected / "search everywhere" intents) against any agent, including a built-in one for Ollama, and recommends a score threshold from the measured false positives. `agentlure remove` restores everything byte for byte. Docs are in French.

## Licence

MIT. Voir [LICENSE](LICENSE).
