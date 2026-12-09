# Installation

AgentLure n'a aucune dépendance : Python 3.10 ou plus et Git suffisent. La surveillance des fichiers (`watch`) demande Linux ; tout le reste marche aussi sous macOS.

## pipx (recommandé)

```bash
pipx install git+https://github.com/daren-houedanou/agentlure@v0.6.0
agentlure --version
agentlure selftest          # vérifie l'installation dans un dossier jetable
```

`watch` a besoin de root pour fanotify. Garde ton environnement en le lançant ainsi :

```bash
sudo -E env "PATH=$PATH" agentlure watch
```

Sous `sudo`, AgentLure retrouve ton dossier personnel, ton registre et tes journaux d'agent.

## Docker

L'image contient le serveur de rappel, `alerts`, `respond` et `elastic`. Les leurres se posent sur l'hôte, et `watch` y tourne aussi : il voit les processus et les journaux de l'hôte.

```bash
agentlure deploy                                   # sur l'hôte, comme d'habitude
docker run -d --name agentlure \
  --user "$(id -u):$(id -g)" \
  -v ~/.local/state/agentlure:/data \
  -p 127.0.0.1:8787:8787 -p 127.0.0.1:2222:2222 \
  ghcr.io/daren-houedanou/agentlure:0.6
```

Le dossier d'état de l'hôte est monté dans `/data`. Le serveur y lit le registre des jetons, pour nommer les leurres, et y écrit les alertes que `agentlure alerts` lit sur l'hôte.

Avec Docker Compose ([`docker-compose.yml`](../docker-compose.yml)) :

```bash
export AGENTLURE_UID=$(id -u) AGENTLURE_GID=$(id -g)
docker compose up -d                                   # serveur de rappel
ELASTIC_URL=http://elastic:9200 ELASTIC_PASSWORD=… \
  docker compose --profile elastic up -d               # + envoi vers Elasticsearch
```

L'image est publiée sur `ghcr.io/daren-houedanou/agentlure` (amd64 et arm64) à chaque version taguée.

## Depuis les sources

```bash
git clone https://github.com/daren-houedanou/agentlure && cd agentlure
pip install -e '.[dev]' && pytest
pip install -e '.[sigma]'          # seulement pour régénérer les règles Elastic depuis rules/sigma
```

## Désinstaller

```bash
agentlure remove && agentlure remove --pack workstation   # retire tous les leurres d'abord
pipx uninstall agentlure
rm -r ~/.local/state/agentlure                             # registre et alertes
```
