# Journal des versions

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
