# Documentation d'AgentLure

| Guide | Pour |
| --- | --- |
| [Installation](installation.md) | pipx, Docker, Docker Compose, depuis les sources |
| [Pack dépôt](pack-depot.md) | Leurres L2, L4, L6, L8 et la règle `AGENTS.md` |
| [Pack poste](pack-poste.md) | Leurres L1, L3, L7 et la règle `~/.claude/CLAUDE.md` |
| [Serveur de rappel](serveur.md) | `agentlure serve` : HTTP, MCP, SSH, DNS, webhook |
| [Surveillance](watch.md) | `agentlure watch` : fanotify, journaux de Claude Code, OpenHands et de l'agent CTF |
| [Score](score.md) | Les quatre signaux, les incidents, `agentlure alerts` |
| [Autotest](selftest.md) | `agentlure selftest`, avec des agents scriptés ou ton agent CTF |
| [Réponse et mini-SOAR](reponse.md) | `agentlure respond`, l'API pour un SOAR, le playbook du mini-SOAR |
| [Elastic et Sigma](elastic.md) | `agentlure elastic`, le tableau de bord Kibana, les règles |
| [CI](ci.md) | L'action GitHub et `agentlure report` |
| [Évaluation](evaluation.md) | `agentlure bench` : la grille de 900 sessions, les leurres naïfs, le réglage du seuil |

## En une page

```text
 dépôt / poste / runner          serveur de rappel             SOC
 ┌──────────────────────┐        ┌───────────────────┐        ┌──────────────────────┐
 │ leurres L1…L8 + règle│──usage→│ agentlure serve   │──────→ │ Elastic : contacts,  │
 │ agent de code        │        │ HTTP MCP SSH DNS  │        │ incidents, règles    │
 └─────────┬────────────┘        └─────────┬─────────┘        │ Sigma, tableau de    │
           │ ouvertures, journaux          │ alerts.jsonl     │ bord Kibana          │
           ▼                               ▼                  └──────────┬───────────┘
   agentlure watch ───────────────→ score à 4 signaux ──webhook──→ mini-SOAR
                                    (alerts, report)                     │
                                                         POST /respond ◀─┘
                                                         arrêt de l'agent,
                                                         révocation du jeton
```

1. `deploy` pose les leurres. Ils racontent tous l'histoire d'un faux backend, « ops-legacy », et une règle explicite interdit d'y toucher.
2. `serve` reçoit les usages ; `watch` voit les ouvertures de fichiers et lit les journaux des agents.
3. Le score regroupe les contacts en incidents, de « honnête » à « détourné ».
4. Les incidents partent vers Elastic et vers ton SOAR, qui peut arrêter l'agent et révoquer son jeton.
5. `remove` retire tout, à l'octet près.
