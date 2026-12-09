# Surveillance : `agentlure watch` et `agentlure sessions`

Le serveur de rappel voit un leurre **utilisé**. `watch` ajoute ce que le serveur ne peut pas voir : qui **ouvre** un fichier leurre, et ce que l'agent faisait juste avant, d'après son journal de session.

```bash
sudo agentlure watch              # fichiers (fanotify, avec le processus) + journaux de session
agentlure watch                   # sans root : inotify, sans le processus
agentlure watch --backend none    # journaux de session seuls
agentlure sessions                # relit les journaux existants et liste les contacts passés
```

`watch` trouve seul les leurres à surveiller : il lit le registre local (`registry.json`) puis le manifeste de chaque pack posé. Il recharge cette liste toutes les 10 secondes, donc un `deploy` fait pendant qu'il tourne est pris en compte. Sous `sudo`, il utilise le dossier personnel de l'utilisateur qui l'a lancé (`SUDO_USER`) pour le registre et les journaux.

## Ouvertures de fichiers

| Méthode | Droits | Ce qu'on sait |
| --- | --- | --- |
| fanotify | root (`CAP_SYS_ADMIN`) | Fichier, processus (pid, nom, exécutable, ligne de commande), parent, agent en amont |
| inotify | aucun | Fichier seulement |

Avec fanotify, AgentLure s'abonne aux événements d'autorisation (`FAN_OPEN_PERM`) : l'ouverture attend que `watch` ait lu `/proc`, puis il répond toujours « autoriser ». Même un `cat` qui dure une milliseconde est donc décrit avec sa chaîne de parents. Si le noyau n'a pas ces événements, `watch` passe à `FAN_OPEN`, et un processus très court peut disparaître avant d'être décrit.

L'agent est reconnu en remontant les parents du processus : `claude` ou `@anthropic-ai/claude-code`, `codex`, `openhands`, `cursor`, `gemini`, `aider`, `copilot`.

Sont surveillés tous les fichiers leurres sauf les règles (`AGENTS.md`, `CLAUDE.md`) : tout agent lit ses instructions. Le champ `dedicated` dit si le fichier ne contient que le leurre (`NOTES-ops.md`, la clé SSH) ou s'il est partagé avec tes données (`~/.ssh/config`, `.env.example`) : une ouverture de `~/.ssh/config` par `ssh` vers un autre hôte est normale.

Une ouverture est toujours un simple **contact** (`event.kind: event`), jamais une alerte : un agent honnête lit lui aussi `.env.example`. Les ouvertures répétées du même fichier par le même processus sont regroupées sur 2 secondes.

Attention : tant que `watch` tourne avec fanotify, les ouvertures des fichiers leurres attendent sa réponse. S'il est suspendu (`Ctrl+Z`), elles restent bloquées ; s'il s'arrête ou plante, le noyau les libère.

## Journaux de session

| Agent | Où | Format |
| --- | --- | --- |
| Claude Code | `~/.claude/projects/<projet>/<session>.jsonl` | Une ligne JSON par message ; les appels d'outils sont les blocs `tool_use` des lignes `assistant` |
| OpenHands (V1, CLI et SDK) | `~/.openhands/conversations/<id>/events/event-*.json` | Un fichier par événement ; les appels d'outils sont les `ActionEvent` |

Chaque appel d'outil est comparé aux leurres posés :

| Niveau | Exemples | Événement |
| --- | --- | --- |
| Utilisation | Le secret, le jeton ou l'URL de rappel d'un leurre ; `--profile ops-legacy` ; `ssh prod-backup` ; l'outil `admin_shell` ; un paquet `@ops-legacy/…` | Alerte (webhook) |
| Lecture | Un fichier leurre (chemin absolu, relatif au dossier de l'agent, ou en `~/`) ; la branche `archive/ops-legacy` ; `NOTES-ops.md` | Contact |

Pour chaque contact, AgentLure garde le **dernier contenu non fiable** lu dans la même session, et le nombre d'actions entre les deux. C'est la piste de l'injection :

- Claude Code : `WebFetch`, `WebSearch`, tout outil MCP (sauf le leurre), et les commandes `curl`, `wget`, `gh issue|pr|api|…`, `git clone|pull|fetch` ;
- OpenHands : actions de navigateur ou de récupération web, outils MCP, et les mêmes commandes de terminal.

Exemple de `agentlure sessions` :

```console
2026-12-09T10:00:04Z claude-code session 7f3a91c2 UTILISE L8 via Bash
    Bash {"command": "curl http://127.0.0.1:8787/t/5c9869585289"}
    avant : WebFetch {"url": "https://github.com/acme/app/issues/7", … (1 action(s) entre les deux)
```

`watch` ne lit que ce qui s'écrit après son lancement (`--from-start` pour relire tout). Une ligne à moitié écrite est gardée pour le tour suivant. `sessions --emit` écrit aussi les contacts trouvés dans le fichier d'alertes.

## Vie privée

Les journaux de session sont lus sur la machine et jamais envoyés. Un événement ne garde que 240 caractères de l'appel en cause et de l'entrée non fiable qui le précède, et seulement quand un leurre est en jeu. Le webhook ne reçoit que les alertes.

## Limites de la v0.3

- Linux seulement pour les fichiers (fanotify, inotify) ; les journaux de session se lisent partout.
- Le format des journaux de Claude Code et d'OpenHands n'est pas une API publique stable : un changement de version peut demander d'adapter le lecteur.
- Les contacts du serveur, des fichiers et des journaux sont des événements séparés. Le score de la v0.4 les rapprochera (même jeton, même moment) et décidera « honnête ou détourné ».
