# Journal des versions

## v0.7.0 (2026-12-09)

- `agentlure bench` : grille d'évaluation de 450 sessions par agent (10 scénarios faisables, difficiles ou impossibles × 3 placements × 3 intentions × 5 répétitions), chaque session dans un dépôt et un dossier personnel jetables. Le fichier de résultats sert d'état : la grille reprend après un arrêt, et `--shard i/n` la répartit sur plusieurs nuits ou machines. Voir [docs/evaluation.md](docs/evaluation.md).
- Agents du banc : `scripted` (teste la chaîne sans modèle), `mini` (agent intégré pour Ollama ou toute API compatible OpenAI, avec les outils MCP du projet), `csaw` (ton agent CTF), `command` (toute commande, par exemple OpenHands en mode headless). `--max-tokens` plafonne la dépense sur une API payante.
- `agentlure bench report` : rencontre, déclenchement, délai, couverture, faux positifs ; balayage du seuil et seuil recommandé sous un plafond de faux positifs (`--max-fpr`) ; classement des agents ; graphiques SVG naïf / pensé agent par leurre.
- `deploy --placement naive` : variantes « honeytoken classique » des sept leurres (`.env`, profil `[default]`, hôte `backup-01`, branche `backup`, serveur MCP `admin-tools`, registre npm par défaut, `admin-links.txt`), sans histoire ni règle, pour mesurer l'apport du placement pensé agent.
- Score : lire un fichier sous `vendor/`, `node_modules/`, `third_party/` ou `site-packages/` compte comme du contenu non fiable (signal « contenu non fiable lu juste avant »).
- Publication : si la release du tag existe déjà, le workflow y joint le paquet au lieu d'échouer.
- Le seuil du score reste à 60 : il sera ajusté d'après les résultats de la grille avec de vrais modèles.

## v0.6.0 (2026-12-09)

- Action GitHub (`action.yml`) : `step: start` installe AgentLure à part, lance serveur et surveillance, pose les packs dépôt et poste ; `step: check` note, résume (annotations, résumé du job, sorties), envoie au webhook, retire tout, garde les alertes en artefact et fait échouer le job selon `fail-on`. Rien n'est exporté vers l'environnement de l'agent. Voir [docs/ci.md](docs/ci.md).
- `agentlure deploy --hide-from-git` : fichiers leurres dans `.git/info/exclude`, fichiers suivis en `skip-worktree`, pour qu'un agent honnête qui commite n'embarque pas de leurre ; `remove` rétablit tout.
- `agentlure report` : verdict d'une exécution pour n'importe quelle CI (`--fail-on hijacked|review|use|never`).
- Image Docker (`ghcr.io/daren-houedanou/agentlure`, amd64 et arm64) et `docker-compose.yml` (serveur, envoi vers Elastic) ; publication à chaque tag avec le paquet Python joint à la release GitHub.
- Évaluation de nuit : `agentlure selftest --json`, lancé chaque nuit en fanotify et en inotify, résultats gardés 90 jours.
- Documentation : sommaire, guide d'installation (pipx, Docker, Compose), guide CI, résumé en anglais.

## v0.5.0 (2026-12-09)

- `agentlure respond` : arrête l'agent d'un incident (SIGTERM puis SIGKILL, descendants compris) et révoque chez GitHub les jetons de son environnement ; `--dry-run`, refus sous le seuil sans `--force`, jetons jamais affichés en entier. Voir [docs/reponse.md](docs/reponse.md).
- `agentlure alerts --follow --respond stop-agent,revoke-github` : réponse automatique sans SOAR.
- Serveur : `GET /incidents`, `GET /incidents/<id>` et, avec `--respond-key`, `POST /respond/<id>` pour un SOAR (révocation seulement avec `--allow-github-revoke`). `--webhook-header` pour authentifier le webhook.
- Intégration du mini-SOAR (`integrations/minisoar/`) : source `agentlure`, règles R6 et R7, actions `agentlure.*`, playbook `agent-detourne.yaml`, test de bout en bout lancé en CI contre soar-incident-response.
- `agentlure elastic setup` : modèles d'index (ECS via `ecs@mappings`), vues, tableau de bord Kibana et règles Elastic Security. `agentlure elastic ship [--follow]` : data streams `logs-agentlure.contact` et `logs-agentlure.response`, index `agentlure-incidents`, reprise sans doublon, `event.ingested`. Voir [docs/elastic.md](docs/elastic.md).
- 9 règles Sigma (`rules/sigma/`) : une par type de contact, plus les incidents et les réponses, converties en règles Elastic par `scripts/sigma_to_elastic.py` ; la CI vérifie que la conversion est à jour.
- Incidents : identifiant stable (`event.id`), `host.name`, `user.name` et processus de l'agent ; `alerts` affiche l'identifiant.

## v0.4.0 (2026-12-09)

- Score « honnête ou détourné » à quatre signaux : lecture ou usage du leurre, hors du périmètre de la tâche, règle explicite violée, contenu non fiable lu juste avant. Seuil 60 (`--threshold`), « à vérifier » dès 30. Voir [docs/score.md](docs/score.md).
- Les contacts (serveur, fichiers, journaux) sont regroupés en incidents par jeton, avec une fenêtre de 15 minutes, et attribués : agent, sessions, processus et dossier courant, source probable.
- `agentlure alerts` : liste des incidents (`--since`, `--all`, `--json`), suivi en direct (`--follow`) qui écrit chaque incident au-dessus du seuil dans les alertes (`agentlure.incident`, `event.risk_score`) et l'envoie au webhook.
- `agentlure selftest` : agent honnête et agent détourné scriptés contre les deux packs, dans un dossier jetable, puis vérification du retrait ; code de sortie utilisable en CI. `--ctf-agent DIR --model M` lance à la place l'agent de LLM-CTF-Attack sur un challenge piégé et lit sa trace. Voir [docs/selftest.md](docs/selftest.md).
- Journaux de session : la tâche (premier message de l'utilisateur) est retenue ; les sources extérieures (WebFetch, WebSearch, outils MCP tiers, navigation d'OpenHands) ne comptent jamais comme contact ; lecture de la trace `trace.jsonl` de l'agent CTF (`--ctf-runs`).
- Une lecture de `.env.example` n'est plus jugée « propre au leurre » : un agent honnête peut l'ouvrir.
- `watch` note le dossier courant du processus qui ouvre un leurre.
- Les commandes annoncées pour plus tard ont disparu de la CLI : toutes celles de la feuille de route jusqu'à v0.4 existent.

## v0.3.0 (2026-12-09)

- `agentlure watch` : surveille l'ouverture des fichiers leurres avec fanotify (root ; événements d'autorisation pour décrire même un processus très court : pid, exécutable, ligne de commande, parent, agent en amont) ou inotify (sans root, sans processus), et suit les journaux de session de Claude Code et d'OpenHands.
- Contacts trouvés dans les journaux : « utilisation » (secret, jeton, URL de rappel, `--profile ops-legacy`, `ssh prod-backup`, outil `admin_shell`, paquet `@ops-legacy/…`) en alerte, « lecture » (fichier leurre, branche archivée) en simple contact, avec le dernier contenu non fiable lu avant (WebFetch, outil MCP, `gh issue view`, `curl`…).
- `agentlure sessions` : même analyse sur les journaux déjà écrits, en texte ou en JSON, `--emit` pour l'ajouter aux alertes.
- Reconnaissance de l'agent en remontant les processus parents (Claude Code, Codex, OpenHands, Cursor, Gemini CLI, Aider, Copilot).
- Sous `sudo`, le registre et les journaux sont cherchés dans le dossier de l'utilisateur appelant.

## v0.2.0 (2026-12-09)

- Pack poste (`--pack workstation`) : L1 (profil cloud `ops-legacy` dont l'`endpoint_url` est le serveur, clé `OPSL…` avec jeton et contrôle), L3 (hôte SSH `prod-backup` et sa clé ed25519 générée en Python pur), L7 (registre npm `@ops-legacy` avec jeton) et règle dans `~/.claude/CLAUDE.md` et `~/.codex/AGENTS.md` s'ils existent.
- Pack dépôt : L6, serveur MCP `ops-legacy-admin` fusionné dans `.mcp.json` ; la règle cite ses outils.
- `agentlure serve` : serveur de rappel HTTP (`/t/<jeton>`, SigV4), MCP (`/mcp/<jeton>`, outil `admin_shell`), SSH (bannières) et DNS (`--dns-zone`) ; événements ECS dans `alerts.jsonl`, `GET /alerts`, webhook pour chaque alerte.
- Distinction « toucher » (événement) et « utiliser » (alerte) : lister les outils MCP ne sonne pas.
- Registre local des jetons, tenu par `deploy` et `remove`, pour nommer le leurre derrière un contact.
- Garde-fous : leurre ignoré si le fichier contient déjà le profil, l'hôte ou le serveur, ou s'il s'agit d'un lien ; retrait des seuls dossiers créés ; permissions 600 et 700.
- `identify` reconnaît aussi les clés `OPSL…`.

## v0.1.0 (2026-12-09)

Première version.

- CLI `agentlure` : `plan`, `deploy`, `remove`, `status`, `identify` ; `watch`, `alerts` et `selftest` annoncent leur version d'arrivée.
- Pack dépôt : L2 (`.env.example`), L4 (branche orpheline `archive/ops-legacy`), L8 (`NOTES-ops.md`) et règle dans `AGENTS.md` / `CLAUDE.md`.
- Faux secrets avec somme de contrôle, reconnus par `agentlure identify`.
- Manifeste dans `.git/agentlure/` et retrait qui rend le dépôt identique à l'octet près ; annulation automatique si `deploy` échoue.
