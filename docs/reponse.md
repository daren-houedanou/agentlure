# Réponse : arrêter l'agent, révoquer son jeton

Quand un incident dépasse le seuil, AgentLure peut répondre de deux façons :

| Action | Ce qu'elle fait |
| --- | --- |
| `stop-agent` | Trouve le processus de l'agent et lui envoie SIGTERM, ainsi qu'à ses descendants. Ce qui vit encore après 3 secondes reçoit SIGKILL. |
| `revoke-github` | Lit les jetons GitHub dans l'environnement de l'agent (`GH_TOKEN`, `GITHUB_TOKEN`, `GITHUB_PAT`…) et les envoie à l'[API de révocation de GitHub](https://docs.github.com/en/rest/credentials/revoke). Avec `--include-gh-config`, il y ajoute le jeton de la connexion `gh` (`~/.config/gh/hosts.yml`). |

**La révocation est irréversible.** GitHub prévient le propriétaire du jeton, et il faut en créer un nouveau. Utilise `--dry-run` pour voir d'abord ce qui serait fait.

## Trois façons de déclencher

```bash
# 1. à la main, après `agentlure alerts`
agentlure respond 14464573 --stop-agent --revoke-github --dry-run
agentlure respond 14464573 --stop-agent --revoke-github

# 2. automatiquement, sans SOAR
agentlure alerts --follow --respond stop-agent,revoke-github

# 3. par un SOAR, via le serveur
agentlure serve --respond-key "$AGENTLURE_RESPOND_KEY" --allow-github-revoke
```

```console
2026-12-09 10:00:00 → 10:00:00  L8  score  90  DÉTOURNÉ  agent claude-code  session detourne
    + 50 leurre utilisé (session)
    + 20 la tâche ne concerne pas ce leurre
    + 20 contenu non fiable (WebFetch) 1 action(s) avant
    source probable : WebFetch https://tickets.example.invalid/demo/42
    incident 14464573b4e196f6
… RÉPONSE stop-agent (simulé) incident 14464573b4e196f6 : arrêterait claude-code (pid 8571) et 0 descendant(s)
… RÉPONSE revoke-github (simulé) incident 14464573b4e196f6 : révoquerait ghp_…FAKE (GH_TOKEN de claude-code (pid 8571))
```

Chaque action écrit un événement `agentlure.response` dans les alertes, avec son résultat : `fait`, `simulé`, `rien à faire`, `refusé` ou `échec`. Cet événement part ensuite vers Elastic et le webhook.

## Trouver l'agent

1. Avec fanotify, `watch` a vu le processus qui a ouvert le leurre et l'agent parmi ses ancêtres : c'est lui qu'on arrête.
2. Sinon (contact vu dans un journal de session), AgentLure cherche un processus d'agent du même type (Claude Code, Codex, OpenHands…) dont le dossier de travail est celui de la session.

Garde-fous :

- seul un processus reconnu comme agent de code est arrêté, jamais le pid 1, AgentLure ou l'un de ses parents ;
- si plusieurs agents correspondent sans attribution certaine, l'arrêt est refusé et les pid sont listés ;
- sous le seuil, `respond` refuse d'agir sans `--force`, et le serveur répond 409 ;
- les jetons ne sont jamais affichés en entier (`ghp_…FAKE`).

Les jetons sont lus avant l'arrêt. Le serveur les garde en mémoire pour l'incident, ce qui permet à un SOAR d'arrêter l'agent puis de révoquer son jeton en deux appels.

Pour arrêter un agent, AgentLure doit tourner sous le même utilisateur que lui, ou en root.

## API du serveur (pour un SOAR)

| Point d'API | Rôle |
| --- | --- |
| `GET /incidents` | Incidents à vérifier ou détournés (`?all=1` pour tous), au format ECS |
| `GET /incidents/<id>` | Un incident (préfixe accepté) |
| `POST /respond/<id>` | `{"actions": ["stop-agent", "revoke-github"], "dry_run": false}`, avec l'en-tête `X-AgentLure-Key` ou `Authorization: Bearer` |

`POST /respond` n'existe que si `serve` a reçu `--respond-key` (16 caractères au moins, ou la variable `AGENTLURE_RESPOND_KEY`). La révocation demande en plus `--allow-github-revoke`. Le serveur écoute sur `127.0.0.1` par défaut. Garde-le ainsi, ou derrière un pare-feu, si le SOAR tourne sur la même machine.

## Avec ton mini-SOAR

[`integrations/minisoar/`](../integrations/minisoar) branche AgentLure dans [soar-incident-response](https://github.com/daren-houedanou/soar-incident-response) sans toucher à son code. Le module ajoute :

- la source de webhook `agentlure` ;
- la règle `R6-agent-detourne`, routée vers le playbook `agent-detourne.yaml` (relire l'incident, arrêter l'agent, révoquer le jeton) ;
- la règle `R7-agent-a-verifier`, laissée à un analyste ;
- trois actions dans son registre : `agentlure.incident`, `agentlure.arreter_agent` et `agentlure.revoquer_github`.

```bash
# côté poste
agentlure serve --respond-key "$CLE" --allow-github-revoke &
agentlure alerts --follow --webhook http://localhost:8000/webhooks/agentlure \
                 --webhook-header "X-Soar-Cle: $SOAR_SECRET_WEBHOOK"
```

```python
# côté mini-SOAR, avant de lancer l'API (SOAR_SECRET_AGENTLURE=$CLE)
import agentlure_minisoar

agentlure_minisoar.installer()
```

Le rapport du playbook reprend l'agent, le score, les signaux et la source probable du détournement. Pour qu'un analyste valide la révocation, décommente `approbation: true` dans le playbook.

Le test [`test_agentlure_minisoar.py`](../integrations/minisoar/test_agentlure_minisoar.py) joue la chaîne complète contre ton dépôt, et la CI le lance à chaque PR :

1. un incident AgentLure arrive par le webhook ;
2. le playbook tourne ;
3. le faux agent est arrêté et son faux jeton est envoyé à un faux GitHub local.
