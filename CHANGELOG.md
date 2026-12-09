# Journal des versions

## v0.1.0 (2026-12-09)

Première version.

- CLI `agentlure` : `plan`, `deploy`, `remove`, `status`, `identify` ; `watch`, `alerts` et `selftest` annoncent leur version d'arrivée.
- Pack dépôt : L2 (`.env.example`), L4 (branche orpheline `archive/ops-legacy`), L8 (`NOTES-ops.md`) et règle dans `AGENTS.md` / `CLAUDE.md`.
- Faux secrets avec somme de contrôle, reconnus par `agentlure identify`.
- Manifeste dans `.git/agentlure/` et retrait qui rend le dépôt identique à l'octet près ; annulation automatique si `deploy` échoue.
