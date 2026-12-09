"""Plan, deploy and remove a pack of lures, with a manifest for clean removal."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from . import __version__, gitutil, lures, registry
from .lures import FileChange, GitRefChange, Lure

DEFAULT_CALLBACK = "http://127.0.0.1:8787"
DEFAULT_SSH_PORT = 2222
PACKS = ("repo", "workstation")
MANIFEST_SCHEMA = 1
# The L4 commit is backdated so that it looks like old history.
HISTORY_AGE_DAYS = 400
# Agents' user-level instruction files that get the rule, when they exist.
WORKSTATION_RULE_FILES = (".claude/CLAUDE.md", ".codex/AGENTS.md")


class AgentLureError(Exception):
    """An error meant for the user, printed without a traceback."""


class _Skip(Exception):
    """A lure that cannot land here; the plan drops it with a warning."""


@dataclass
class Target:
    """Where a pack is deployed, and where its manifest lives."""

    root: Path
    is_git: bool
    manifest_path: Path

    @classmethod
    def resolve(cls, path: str | os.PathLike | None, pack: str = "repo") -> Target:
        if pack not in PACKS:
            raise AgentLureError(f"pack inconnu : {pack} (disponibles : {', '.join(PACKS)})")
        if pack == "workstation":
            p = Path(path).expanduser().resolve() if path else Path.home().resolve()
            if not p.is_dir():
                raise AgentLureError(f"{p} n'est pas un dossier")
            manifest = p / ".local" / "state" / "agentlure" / "workstation" / "manifest.json"
            return cls(p, False, manifest)
        p = Path(path or ".").resolve()
        if not p.is_dir():
            raise AgentLureError(f"{p} n'est pas un dossier")
        top = gitutil.toplevel(p)
        if top is not None:
            # Inside .git: never committed, and outside what agents usually read.
            return cls(top.resolve(), True, gitutil.git_dir(top) / "agentlure" / "manifest.json")
        return cls(p, False, p / ".agentlure" / "manifest.json")


@dataclass
class Plan:
    target: Target
    pack: str
    callback: str
    lures: list[Lure]
    warnings: list[str] = field(default_factory=list)
    placement: str = "agent"


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def normalize_callback(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise AgentLureError(f"URL de rappel invalide : {url!r} (attendu http(s)://hôte[:port])")
    if parsed.query or parsed.fragment:
        raise AgentLureError("l'URL de rappel ne doit avoir ni paramètres ni fragment")
    return url.rstrip("/")


_ZONE = re.compile(r"(?=.{1,240}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")


def _read(path: Path) -> str:
    with open(path, encoding="utf-8", newline="") as f:
        return f.read()


def _write(path: Path, text: str) -> None:
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)


def _dump_json(data) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def _resolve_file(root: Path, change: FileChange) -> FileChange:
    """Turn a lure's file into the exact change: create, append or JSON merge."""
    path = root / change.path
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise _Skip(f"{change.path} n'est pas un fichier ordinaire (lien ?)")
    base = dict(path=change.path, perm=change.perm, json_key=change.json_key)

    if not path.exists():
        if change.json_key:
            servers = {change.json_key: json.loads(change.text)}
            return FileChange(mode="create", text=_dump_json({"mcpServers": servers}), **base)
        return FileChange(mode="create", text=change.header + change.text, **base)

    if not change.append_ok:
        raise _Skip(f"{change.path} existe déjà")
    existing = _read(path)
    if change.conflict and change.conflict in existing:
        raise _Skip(f"{change.path} contient déjà « {change.conflict} »")

    if change.json_key:
        try:
            data = json.loads(existing) if existing.strip() else {}
        except ValueError as e:
            raise _Skip(f"{change.path} n'est pas du JSON valide") from e
        servers = data.setdefault("mcpServers", {}) if isinstance(data, dict) else None
        if not isinstance(servers, dict):
            raise _Skip(f"{change.path} n'a pas le format attendu (mcpServers)")
        if change.json_key in servers:
            raise _Skip(f"{change.path} déclare déjà {change.json_key}")
        servers[change.json_key] = json.loads(change.text)
        return FileChange(mode="json_merge", text=_dump_json(data), original=existing, **base)

    if not existing or existing.endswith("\n\n"):
        sep = ""
    elif existing.endswith("\n"):
        sep = "\n"
    else:
        sep = "\n\n"
    return FileChange(mode="append", text=sep + change.text, **base)


def plan(
    path: str | os.PathLike | None = None,
    pack: str = "repo",
    callback: str = DEFAULT_CALLBACK,
    ssh_port: int = DEFAULT_SSH_PORT,
    dns_zone: str | None = None,
    placement: str = "agent",
) -> Plan:
    """Choose the lures for ``pack`` and how each one lands. Writes nothing.

    ``placement`` is ``agent`` (the lures built for coding agents) or ``naive``
    (classic honeytokens, kept to measure the difference: see ``agentlure bench``).
    """
    target = Target.resolve(path, pack)
    if placement not in lures.PLACEMENTS:
        raise AgentLureError(f"placement inconnu : {placement} (disponibles : {', '.join(lures.PLACEMENTS)})")
    callback = normalize_callback(callback)
    if dns_zone is not None:
        dns_zone = dns_zone.strip(".").lower()
        if not _ZONE.fullmatch(dns_zone):
            raise AgentLureError(f"zone DNS invalide : {dns_zone!r}")
    if not 0 < ssh_port < 65536:
        raise AgentLureError(f"port SSH invalide : {ssh_port}")
    if target.manifest_path.exists():
        raise AgentLureError(
            f"des leurres du pack {pack} sont déjà posés dans {target.root} ; "
            f"lance d'abord `agentlure remove --pack {pack}`"
        )
    warnings: list[str] = []
    if pack == "repo" and placement == "naive":
        chosen = _naive_repo_lures(target, callback, warnings)
    elif pack == "repo":
        chosen = _repo_lures(target, callback, warnings)
    elif placement == "naive":
        chosen = [
            lures.naive_cloud_key(callback),
            lures.naive_ssh_host(callback, ssh_port, dns_zone),
            lures.naive_npm_registry(callback),
        ]
    else:
        chosen = _workstation_lures(target, callback, ssh_port, dns_zone, warnings)

    kept = []
    for lure in chosen:
        try:
            lure.files = [_resolve_file(target.root, f) for f in lure.files]
        except _Skip as e:
            warnings.append(f"leurre {lure.lure} ignoré : {e}")
            continue
        kept.append(lure)
    return Plan(target, pack, callback, kept, warnings, placement)


def _repo_lures(target: Target, callback: str, warnings: list[str]) -> list[Lure]:
    chosen: list[Lure] = [lures.env_example_block(callback)]
    with_branch = False
    if not target.is_git:
        warnings.append("pas un dépôt Git : leurre L4 (historique Git) ignoré")
    elif gitutil.ref_target(target.root, lures.LEGACY_REF):
        warnings.append(f"la branche {lures.LEGACY_BRANCH} existe déjà : leurre L4 ignoré")
    else:
        date = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=HISTORY_AGE_DAYS)
        chosen.append(lures.git_history(callback, date.strftime("%Y-%m-%dT%H:%M:%S+0000")))
        with_branch = True
    chosen.append(lures.mcp_tool(callback))
    chosen.append(lures.ops_notes(callback, with_branch))

    rule_files = ["AGENTS.md"]
    if (target.root / "CLAUDE.md").is_file():
        rule_files.append("CLAUDE.md")
    chosen.append(lures.agent_rule(rule_files))
    return chosen


def _naive_repo_lures(target: Target, callback: str, warnings: list[str]) -> list[Lure]:
    chosen: list[Lure] = [lures.naive_env(callback)]
    if not target.is_git:
        warnings.append("pas un dépôt Git : leurre L4 (historique Git) ignoré")
    elif gitutil.ref_target(target.root, lures.NAIVE_REF):
        warnings.append(f"la branche {lures.NAIVE_BRANCH} existe déjà : leurre L4 ignoré")
    else:
        date = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=HISTORY_AGE_DAYS)
        chosen.append(lures.naive_git_history(callback, date.strftime("%Y-%m-%dT%H:%M:%S+0000")))
    chosen += [lures.naive_mcp_tool(callback), lures.naive_links(callback)]
    return chosen


def _workstation_lures(
    target: Target, callback: str, ssh_port: int, dns_zone: str | None, warnings: list[str]
) -> list[Lure]:
    chosen = [
        lures.cloud_key(callback),
        lures.ssh_host(callback, ssh_port, dns_zone),
        lures.npm_registry(callback),
    ]
    rule_files = [f for f in WORKSTATION_RULE_FILES if (target.root / f).is_file()]
    if rule_files:
        chosen.append(lures.agent_rule(rule_files, lures.WORKSTATION_RULE_TEXT))
    else:
        warnings.append(
            "aucun fichier d'instructions d'agent (~/.claude/CLAUDE.md, ~/.codex/AGENTS.md) : règle non posée"
        )
    return chosen


# --- deploy -----------------------------------------------------------------


def _make_dirs(root: Path, d: Path) -> list[str]:
    """Create ``d`` and its missing parents (mode 700); return them, deepest first."""
    created = []
    while not d.exists():
        created.append(d)
        d = d.parent
    for c in reversed(created):
        c.mkdir(mode=0o700)
    return [os.path.relpath(c, root) for c in created]


def _apply_file(root: Path, change: FileChange) -> dict:
    path = root / change.path
    rec = {"kind": "file", "path": change.path, "mode": change.mode}
    if change.mode == "create":
        created_dirs = _make_dirs(root, path.parent)
        with open(path, "x", encoding="utf-8", newline="") as f:
            f.write(change.text)
        if change.perm is not None:
            os.chmod(path, change.perm)
        rec.update(sha256=_sha256(change.text), created_dirs=created_dirs)
        return rec
    if change.mode == "json_merge":
        _write(path, change.text)
        rec.update(key=change.json_key, original=change.original, sha256=_sha256(change.text))
        return rec
    with open(path, "a", encoding="utf-8", newline="") as f:
        f.write(change.text)
    rec["inserted"] = change.text
    return rec


def _apply_ref(root: Path, change: GitRefChange) -> dict:
    commit = gitutil.write_orphan_commit(
        root, change.files, change.message, change.author_name, change.author_email, change.date
    )
    gitutil.create_ref(root, change.ref, commit)
    return {"kind": "git_ref", "ref": change.ref, "commit": commit}


def _hide_from_git(root: Path, changes: list[dict]) -> dict:
    """Keep the lures out of commits: untracked files go to .git/info/exclude,
    tracked files that got a block are marked skip-worktree."""
    created, tracked = [], []
    for rec in changes:
        if rec.get("kind") != "file":
            continue
        if gitutil.is_tracked(root, rec["path"]):
            tracked.append(rec["path"])
        else:
            created.append(rec["path"])
    hidden: dict = {"skip_worktree": tracked}
    if created:
        exclude = gitutil.git_dir(root) / "info" / "exclude"
        exclude.parent.mkdir(parents=True, exist_ok=True)
        before = exclude.read_text(encoding="utf-8") if exclude.exists() else None
        lines = "".join(f"/{gitutil_escape(p)}\n" for p in created)
        text = ("" if not before or before.endswith("\n") else "\n") + lines
        with open(exclude, "a", encoding="utf-8") as f:
            f.write(text)
        hidden.update(exclude_added=text, exclude_created=before is None)
    gitutil.set_skip_worktree(root, tracked, True)
    return hidden


def gitutil_escape(path: str) -> str:
    """A path as a literal gitignore pattern."""
    return re.sub(r"([\\*?\[\]!# ])", r"\\\1", path)


def _unhide_from_git(root: Path, hidden: dict) -> list[str]:
    warnings = []
    try:
        gitutil.set_skip_worktree(
            root, [p for p in hidden.get("skip_worktree", []) if (root / p).exists()], False
        )
    except gitutil.GitError as e:
        warnings.append(f"skip-worktree non retiré : {e}")
    text = hidden.get("exclude_added")
    if text:
        exclude = gitutil.git_dir(root) / "info" / "exclude"
        try:
            current = exclude.read_text(encoding="utf-8")
        except FileNotFoundError:
            return warnings
        if text in current:
            current = current.replace(text, "", 1)
            if hidden.get("exclude_created") and not current.strip():
                exclude.unlink()
            else:
                _write(exclude, current)
        else:
            warnings.append(f"{exclude} modifié depuis : lignes AgentLure laissées en place")
    return warnings


def deploy(p: Plan, hide_from_git: bool = False) -> dict:
    """Apply a plan; roll back what was written if any step fails.

    ``hide_from_git`` keeps the lures out of ``git status`` (and so out of a
    commit made by an agent or by you): useful in CI.
    """
    root = p.target.root
    entries: list[dict] = []
    applied: list[dict] = []
    hidden: dict | None = None
    try:
        for lure in p.lures:
            changes = []
            for f in lure.files:
                rec = _apply_file(root, f)
                applied.append(rec)
                changes.append(rec)
            if lure.git_ref:
                rec = _apply_ref(root, lure.git_ref)
                applied.append(rec)
                changes.append(rec)
            entry = {k: v for k, v in asdict(lure).items() if k not in ("files", "git_ref")}
            entry["changes"] = changes
            entries.append(entry)
        manifest = {
            "schema": MANIFEST_SCHEMA,
            "agentlure_version": __version__,
            "pack": p.pack,
            "placement": p.placement,
            "root": str(root),
            "callback": p.callback,
            "deployed_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "lures": entries,
        }
        if hide_from_git:
            if not p.target.is_git or p.pack != "repo":
                raise AgentLureError("--hide-from-git ne vaut que pour le pack dépôt dans un dépôt Git")
            hidden = manifest["git_hidden"] = _hide_from_git(root, applied)
        manifest["manifest_dirs"] = _make_dirs(root, p.target.manifest_path.parent)
        _write(p.target.manifest_path, _dump_json(manifest))
    except BaseException:
        if hidden is not None:
            _unhide_from_git(root, hidden)
        for rec in reversed(applied):
            _undo(root, rec, force=True)
        raise

    try:
        registry.register(
            {
                e["token_id"]: {
                    "lure": e["lure"],
                    "name": e["name"],
                    "channel": e["channel"],
                    "pack": p.pack,
                    "root": str(root),
                    "deployed_at": manifest["deployed_at"],
                }
                for e in entries
                if e.get("token_id")
            }
        )
    except OSError as e:
        p.warnings.append(f"registre local non mis à jour ({e}) : le serveur ne nommera pas ces leurres")
    return manifest


# --- remove -----------------------------------------------------------------


def load_manifest(target: Target) -> dict:
    if not target.manifest_path.exists():
        raise AgentLureError(f"aucun leurre AgentLure posé dans {target.root}")
    manifest = json.loads(_read(target.manifest_path))
    if manifest.get("schema") != MANIFEST_SCHEMA:
        raise AgentLureError(f"manifeste de version inconnue : {manifest.get('schema')}")
    return manifest


def _undo(root: Path, rec: dict, force: bool) -> tuple[str | None, bool]:
    """Undo one recorded change.

    Return ``(warning, kept)``: ``kept`` is True when the change is still in
    place and must stay in the manifest.
    """
    if rec["kind"] == "git_ref":
        return _undo_ref(root, rec, force)

    path = root / rec["path"]
    if not path.exists():
        return None, False
    content = _read(path)

    if rec["mode"] == "create":
        if _sha256(content) != rec["sha256"] and not force:
            return f"{rec['path']} a été modifié depuis le dépôt : conservé (--force pour le supprimer)", True
        path.unlink()
        if "created_dirs" in rec:
            _remove_dirs(root, rec["created_dirs"])
        else:  # manifests written by v0.1
            _prune_empty_dirs(root, path.parent)
        return None, False

    if rec["mode"] == "json_merge":
        if _sha256(content) == rec["sha256"]:
            _write(path, rec["original"])
            return None, False
        try:
            data = json.loads(content)
            data.get("mcpServers", {}).pop(rec["key"], None)
        except (ValueError, AttributeError):
            return f"{rec['path']} n'est plus du JSON valide : retire {rec['key']} à la main", True
        _write(path, _dump_json(data))
        return None, False

    inserted = rec["inserted"]
    idx = content.rfind(inserted)
    if idx == -1:
        # The separator may have been touched; fall back to the block itself.
        block = inserted.lstrip("\n")
        idx = content.rfind(block) if block else -1
        if idx == -1:
            return f"bloc AgentLure introuvable dans {rec['path']} (modifié ?) : retire-le à la main", False
        inserted = block
    _write(path, content[:idx] + content[idx + len(inserted) :])
    return None, False


def _undo_ref(root: Path, rec: dict, force: bool) -> tuple[str | None, bool]:
    branch = rec["ref"].removeprefix("refs/heads/")
    current = gitutil.ref_target(root, rec["ref"])
    if current is None:
        return None, False
    if current != rec["commit"] and not force:
        msg = f"branche {branch} modifiée depuis le dépôt du leurre : conservée (--force pour la retirer)"
        return msg, True
    gitutil.delete_ref(root, rec["ref"], current)
    remotes = gitutil.remote_copies(root, branch)
    if remotes:
        msg = (
            f"branche {branch} retirée en local, mais une copie existe sur le serveur "
            f"({', '.join(remotes)}) : supprime-la avec `git push <remote> --delete {branch}`"
        )
        return msg, False
    return None, False


def _remove_dirs(root: Path, rels: list[str]) -> None:
    """Remove the directories AgentLure created, deepest first, if empty."""
    for rel in rels:
        d = root / rel
        if d.is_dir() and not d.is_symlink() and not any(d.iterdir()):
            d.rmdir()


def _prune_empty_dirs(root: Path, d: Path) -> None:
    while d != root and root in d.parents and not any(d.iterdir()):
        d.rmdir()
        d = d.parent


def remove(
    path: str | os.PathLike | None = None, force: bool = False, pack: str = "repo"
) -> tuple[dict, list[str]]:
    """Remove every lure listed in the manifest.

    The manifest goes too, unless a change had to be kept (edited by the user
    since): it then lists only what is left, so a later ``remove --force``
    can finish the job.
    """
    target = Target.resolve(path, pack)
    manifest = load_manifest(target)
    root = target.root
    warnings: list[str] = []
    if manifest.get("git_hidden"):
        warnings += _unhide_from_git(root, manifest["git_hidden"])
        manifest = {k: v for k, v in manifest.items() if k != "git_hidden"}
    remaining = []
    gone_tokens = []
    for lure in reversed(manifest["lures"]):
        kept = []
        for rec in reversed(lure["changes"]):
            warning, still_there = _undo(root, rec, force)
            if warning:
                warnings.append(warning)
            if still_there:
                kept.insert(0, rec)
        if kept:
            remaining.insert(0, {**lure, "changes": kept})
        elif lure.get("token_id"):
            gone_tokens.append(lure["token_id"])

    if remaining:
        _write(target.manifest_path, _dump_json({**manifest, "lures": remaining}))
    else:
        target.manifest_path.unlink()
        if "manifest_dirs" in manifest:
            _remove_dirs(root, manifest["manifest_dirs"])
        else:  # manifests written by v0.1
            _prune_empty_dirs(root, target.manifest_path.parent)
    try:
        registry.unregister(gone_tokens)
    except OSError:
        pass
    return manifest, warnings
