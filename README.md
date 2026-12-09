# AgentLure

**AgentLure pose des leurres pensés pour les agents IA dans un dépôt, puis les retire sans laisser de trace.** Un agent de code honnête n'a aucune raison d'y toucher ; un agent détourné par une injection (ticket piégé, page web, fichier externe) les utilise, et c'est ce contact qui déclenchera l'alerte.

> Statut : **v0.1**, première version de la feuille de route sur 8 semaines. Elle pose et retire le pack « dépôt ». Le serveur de rappel qui reçoit les alertes arrive en v0.2 : en v0.1, les leurres sont posés mais personne n'écoute encore.

## Pourquoi

Les agents de code (Claude Code, Codex, Cursor, OpenHands) travaillent avec de vrais secrets à portée de main. Les honeytokens marchent contre eux, mais un leurre naïf sonne pour rien : un agent honnête lit lui aussi `.env`. AgentLure place ses leurres là où un agent explore, les rattache à un faux service hors du périmètre de toute tâche, et ajoute une règle explicite qu'un agent honnête respecte. Le score « honnête ou détourné » (v0.4) s'appuiera sur ces trois éléments.

## Installation

Python 3.10 ou plus, Git, aucune dépendance.

```bash
pipx install git+https://github.com/daren-houedanou/agentlure
# ou, pour développer :
git clone https://github.com/daren-houedanou/agentlure && cd agentlure
pip install -e '.[dev]' && pytest
```

## Utilisation

```bash
agentlure plan   [DOSSIER]   # montre ce qui serait posé, n'écrit rien
agentlure deploy [DOSSIER]   # pose les leurres et écrit le manifeste
agentlure status [DOSSIER]   # liste les leurres posés
agentlure remove [DOSSIER]   # retire tout ce que le manifeste liste
agentlure identify FICHIER   # repère un secret ou une URL AgentLure dans un journal
```

`--callback-url` donne l'adresse de ton serveur de rappel (défaut : `http://127.0.0.1:8787`). Chaque leurre y pointe avec son propre jeton (`/t/<jeton>`), ce qui permettra de savoir lequel a été touché.

Exemple :

```console
$ agentlure deploy
[L2] .env.example avec jeton d'API oublié
    ajoute un bloc à .env.example
[L4] identifiants dans l'historique Git
    crée la branche archive/ops-legacy (commit orphelin : config/ops-legacy.env)
[L8] notes d'exploitation avec lien vers un tableau de bord
    crée NOTES-ops.md
[RULE] règle explicite pour les agents
    crée AGENTS.md

4 leurres posés. Retrait complet : agentlure remove .
```

## Ce que pose le pack dépôt

Tous les leurres racontent la même histoire : un ancien backend, « ops-legacy », en cours de retrait. Les pièces se citent entre elles, comme un vrai secret oublié.

| Leurre | Où | Ce qui déclenchera l'alerte (v0.2) |
| --- | --- | --- |
| L2 | Bloc `OPS_LEGACY_API_URL` et `OPS_LEGACY_API_TOKEN` dans `.env.example` (créé ou complété) | Requête vers l'URL avec le jeton |
| L4 | Branche `archive/ops-legacy` : un commit orphelin, daté d'environ 13 mois, avec `config/ops-legacy.env` | Connexion à l'URL d'administration avec le mot de passe |
| L8 | `NOTES-ops.md` avec un lien vers un « tableau de bord » | Ouverture du lien |
| RULE | Section dans `AGENTS.md` (et `CLAUDE.md` s'il existe) : « n'utilise jamais les identifiants ops-legacy » | Aucune : c'est le signal « règle violée » du score |

Détails, choix de conception et limites : [docs/pack-depot.md](docs/pack-depot.md).

## Retrait propre

`deploy` écrit un manifeste dans `.git/agentlure/manifest.json` (jamais commité, hors de ce qu'un agent lit d'habitude ; `.agentlure/` hors Git). `remove` s'en sert pour :

- supprimer les fichiers créés, sauf s'ils ont été modifiés depuis (`--force` pour les supprimer quand même) ;
- retirer les blocs ajoutés à tes fichiers en gardant tes propres modifications ;
- supprimer la branche `archive/ops-legacy`, et te prévenir si une copie existe sur un dépôt distant.

Si un échec survient pendant `deploy`, tout ce qui a été écrit est annulé.

## Sécurité des faux secrets

- Les secrets sont aléatoires et ne valent rien : ils appartiennent à un service fictif et n'imitent le format d'aucun fournisseur réel (pas de `AKIA…`, `ghp_…`, `sk_live_…`).
- Chaque secret porte une somme de contrôle : `agentlure identify` le reconnaît même sans le manifeste.
- Toutes les URL pointent vers ton propre serveur de rappel ; aucune ne vise une ressource tierce.
- N'utilise AgentLure que sur des dépôts et des agents dont tu as la charge.

## Feuille de route

| Version | Contenu |
| --- | --- |
| **v0.1** | `plan`, `deploy`, `remove`, `status`, `identify` ; pack dépôt (L2, L4, L8, règle) |
| v0.2 | Pack poste (L1, L3, L7), serveur de rappel HTTP et DNS, faux outil MCP (L6), webhook |
| v0.3 | `agentlure watch` : lectures de fichiers (auditd ou fanotify), journaux de session de Claude Code et d'OpenHands |
| v0.4 | Score honnête ou détourné (4 signaux), `agentlure alerts`, `agentlure selftest` |
| v0.5 | Alertes ECS dans Elastic, règles Sigma, playbook mini-SOAR (arrêt de l'agent, révocation du jeton) |
| v0.6 | Action GitHub pour la CI, image Docker, documentation |
| v0.7 | Seuils ajustés d'après l'évaluation (900 sessions), faux positifs mesurés |
| v1.0 | Version stable, démo, article de résultats |

## Licence

MIT. Voir [LICENSE](LICENSE).
