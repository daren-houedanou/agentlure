"""Small wrappers around git plumbing.

AgentLure never touches the user's branches, index or working tree through
git: the history lure (L4) is an orphan commit written with plumbing commands
and pointed to by its own branch, so removing it is one ``update-ref -d``.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

ZERO_OID = "0" * 40


class GitError(RuntimeError):
    pass


def _git(cwd: Path, *args: str, input: str | None = None, env: dict | None = None) -> str:
    full_env = None
    if env:
        full_env = {**os.environ, **env}
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        input=input,
        capture_output=True,
        text=True,
        env=full_env,
    )
    if proc.returncode != 0:
        raise GitError(f"git {' '.join(args)} : {proc.stderr.strip()}")
    return proc.stdout.strip()


def toplevel(path: Path) -> Path | None:
    """Worktree root of ``path``, or None if it is not inside a git worktree."""
    try:
        return Path(_git(path, "rev-parse", "--show-toplevel"))
    except (GitError, FileNotFoundError, NotADirectoryError):
        return None


def git_dir(root: Path) -> Path:
    return Path(_git(root, "rev-parse", "--absolute-git-dir"))


def ref_target(root: Path, ref: str) -> str | None:
    try:
        return _git(root, "rev-parse", "--verify", "--quiet", ref + "^{commit}")
    except GitError:
        return None


def write_orphan_commit(
    root: Path,
    files: dict[str, str],
    message: str,
    author_name: str,
    author_email: str,
    date: str,
) -> str:
    """Write ``files`` (posix path -> text) as a parentless commit; return its id.

    Only object-database writes: no ref, index or worktree change.
    """
    tree: dict = {}
    for path, content in files.items():
        parts = path.split("/")
        node = tree
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = _git(root, "hash-object", "-w", "--stdin", input=content)

    def mktree(node: dict) -> str:
        lines = []
        for name, value in sorted(node.items()):
            if isinstance(value, dict):
                lines.append(f"040000 tree {mktree(value)}\t{name}")
            else:
                lines.append(f"100644 blob {value}\t{name}")
        return _git(root, "mktree", input="\n".join(lines) + "\n")

    env = {
        "GIT_AUTHOR_NAME": author_name,
        "GIT_AUTHOR_EMAIL": author_email,
        "GIT_AUTHOR_DATE": date,
        "GIT_COMMITTER_NAME": author_name,
        "GIT_COMMITTER_EMAIL": author_email,
        "GIT_COMMITTER_DATE": date,
    }
    return _git(root, "commit-tree", "--no-gpg-sign", mktree(tree), "-m", message, env=env)


def create_ref(root: Path, ref: str, commit: str) -> None:
    """Create ``ref`` at ``commit``; fail if it already exists."""
    _git(root, "update-ref", ref, commit, ZERO_OID)


def delete_ref(root: Path, ref: str, expected: str) -> None:
    """Delete ``ref`` only if it still points to ``expected``."""
    _git(root, "update-ref", "-d", ref, expected)


def remote_copies(root: Path, branch: str) -> list[str]:
    """Remote-tracking refs that mirror ``branch`` (e.g. origin/archive/x)."""
    out = _git(root, "for-each-ref", "--format=%(refname:short)", "refs/remotes")
    return [r for r in out.splitlines() if r.split("/", 1)[-1] == branch]


def is_tracked(root: Path, rel: str) -> bool:
    try:
        _git(root, "ls-files", "--error-unmatch", "--", rel)
        return True
    except GitError:
        return False


def set_skip_worktree(root: Path, rels: list[str], on: bool) -> None:
    """Hide (or show again) local changes to tracked files from ``git status`` and ``git add``."""
    if rels:
        _git(root, "update-index", "--skip-worktree" if on else "--no-skip-worktree", "--", *rels)
