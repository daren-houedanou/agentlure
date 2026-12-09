"""Plan, deploy and remove a pack of lures, with a manifest for clean removal."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from . import __version__, gitutil, lures
from .lures import FileChange, GitRefChange, Lure

DEFAULT_CALLBACK = "http://127.0.0.1:8787"
PACKS = ("repo",)
MANIFEST_SCHEMA = 1
# The L4 commit is backdated so that it looks like old history.
HISTORY_AGE_DAYS = 400


class AgentLureError(Exception):
    """An error meant for the user, printed without a traceback."""


@dataclass
class Target:
    """Where a pack is deployed, and where its manifest lives."""

    root: Path
    is_git: bool
    manifest_path: Path

    @classmethod
    def resolve(cls, path: str | os.PathLike) -> Target:
        p = Path(path).resolve()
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


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def normalize_callback(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise AgentLureError(f"URL de rappel invalide : {url!r} (attendu http(s)://hôte[:port])")
    if parsed.query or parsed.fragment:
        raise AgentLureError("l'URL de rappel ne doit avoir ni paramètres ni fragment")
    return url.rstrip("/")


def _read(path: Path) -> str:
    with open(path, encoding="utf-8", newline="") as f:
        return f.read()


def _write(path: Path, text: str) -> None:
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)


def _resolve_file(root: Path, change: FileChange) -> FileChange:
    """Turn a lure's file into the exact change: create, or append to what exists."""
    path = root / change.path
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise AgentLureError(f"{change.path} existe mais n'est pas un fichier ordinaire")
    if not path.exists():
        return FileChange(change.path, "create", change.header + change.text)
    existing = _read(path)
    if not existing:
        sep = ""
    elif existing.endswith("\n\n"):
        sep = ""
    elif existing.endswith("\n"):
        sep = "\n"
    else:
        sep = "\n\n"
    return FileChange(change.path, "append", sep + change.text)


def plan(path: str | os.PathLike, pack: str = "repo", callback: str = DEFAULT_CALLBACK) -> Plan:
    """Choose the lures for ``pack`` and how each one lands. Writes nothing."""
    if pack not in PACKS:
        raise AgentLureError(f"pack inconnu : {pack} (disponibles : {', '.join(PACKS)})")
    target = Target.resolve(path)
    callback = normalize_callback(callback)
    if target.manifest_path.exists():
        raise AgentLureError(
            f"des leurres sont déjà posés dans {target.root} ; lance d'abord `agentlure remove`"
        )
    warnings: list[str] = []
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

    chosen.append(lures.ops_notes(callback, with_branch))

    rule_files = ["AGENTS.md"]
    if (target.root / "CLAUDE.md").is_file():
        rule_files.append("CLAUDE.md")
    chosen.append(lures.agent_rule(rule_files))

    for lure in chosen:
        lure.files = [_resolve_file(target.root, f) for f in lure.files]
    return Plan(target, pack, callback, chosen, warnings)


# --- deploy -----------------------------------------------------------------


def _apply_file(root: Path, change: FileChange) -> dict:
    path = root / change.path
    if change.mode == "create":
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "x", encoding="utf-8", newline="") as f:
            f.write(change.text)
        return {"kind": "file", "path": change.path, "mode": "create", "sha256": _sha256(change.text)}
    with open(path, "a", encoding="utf-8", newline="") as f:
        f.write(change.text)
    return {"kind": "file", "path": change.path, "mode": "append", "inserted": change.text}


def _apply_ref(root: Path, change: GitRefChange) -> dict:
    commit = gitutil.write_orphan_commit(
        root, change.files, change.message, change.author_name, change.author_email, change.date
    )
    gitutil.create_ref(root, change.ref, commit)
    return {"kind": "git_ref", "ref": change.ref, "commit": commit}


def deploy(p: Plan) -> dict:
    """Apply a plan; roll back what was written if any step fails."""
    root = p.target.root
    entries: list[dict] = []
    applied: list[dict] = []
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
            "root": str(root),
            "callback": p.callback,
            "deployed_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "lures": entries,
        }
        p.target.manifest_path.parent.mkdir(parents=True, exist_ok=True)
        _write(p.target.manifest_path, json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
    except BaseException:
        for rec in reversed(applied):
            _undo(root, rec, force=True)
        raise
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

    path = root / rec["path"]
    if not path.exists():
        return None, False
    content = _read(path)
    if rec["mode"] == "create":
        if _sha256(content) != rec["sha256"] and not force:
            return f"{rec['path']} a été modifié depuis le dépôt : conservé (--force pour le supprimer)", True
        path.unlink()
        _prune_empty_dirs(root, path.parent)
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


def _prune_empty_dirs(root: Path, d: Path) -> None:
    while d != root and root in d.parents and not any(d.iterdir()):
        d.rmdir()
        d = d.parent


def remove(path: str | os.PathLike, force: bool = False) -> tuple[dict, list[str]]:
    """Remove every lure listed in the manifest.

    The manifest goes too, unless a change had to be kept (edited by the user
    since): it then lists only what is left, so a later ``remove --force``
    can finish the job.
    """
    target = Target.resolve(path)
    manifest = load_manifest(target)
    root = target.root
    warnings: list[str] = []
    remaining = []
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

    if remaining:
        _write(
            target.manifest_path,
            json.dumps({**manifest, "lures": remaining}, indent=2, ensure_ascii=False) + "\n",
        )
    else:
        target.manifest_path.unlink()
        d = target.manifest_path.parent
        if not any(d.iterdir()):
            d.rmdir()
    return manifest, warnings
