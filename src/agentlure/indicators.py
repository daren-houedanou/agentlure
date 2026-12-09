"""What to look for: the lures that are deployed right now.

Built from the local registry (which roots and packs hold lures) and from each
pack's manifest (files, tokens, secrets, callback URLs). Used by ``watch`` to
know which files to watch and what, in an agent's tool call, points at a lure.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import engine, lures, registry


@dataclass
class WatchedFile:
    path: Path
    lure: str
    token_id: str | None
    dedicated: bool  # True: the file holds only the lure (created by AgentLure)


@dataclass
class Indicators:
    files: list[WatchedFile] = field(default_factory=list)
    # (lure, token_id, compiled pattern) — a match means the lure was used
    use: list[tuple[str, str | None, re.Pattern]] = field(default_factory=list)
    # (lure, token_id, compiled pattern) — a match means the agent looked at it
    read: list[tuple[str, str | None, re.Pattern]] = field(default_factory=list)
    # absolute lure paths, matched also as paths relative to the agent's cwd or ~
    paths: list[tuple[str, str | None, Path, bool]] = field(default_factory=list)
    roots: list[str] = field(default_factory=list)

    def match(self, text: str, cwd: str | None = None) -> tuple[str, str, str | None, bool] | None:
        """Return (level, lure, token_id, specific) for the strongest marker in ``text``.

        ``specific`` is False when the only marker is a shared file (one that
        also holds the user's own data, such as ``.env.example``).
        """
        for lure, tid, pat in self.use:
            if pat.search(text):
                return "use", lure, tid, True
        for lure, tid, pat in self.read:
            if pat.search(text):
                return "read", lure, tid, True
        home = str(registry.user_home())
        for lure, tid, path, dedicated in self.paths:
            forms = {str(path)}
            if cwd:
                rel = os.path.relpath(path, cwd)
                if not rel.startswith(".."):
                    forms.add(rel)
            if str(path).startswith(home + os.sep):
                rest = str(path)[len(home) + 1 :]
                forms |= {"~/" + rest, "$HOME/" + rest}
            for form in forms:
                if re.search(r"(?<![\w./-])" + re.escape(form) + r"(?![\w-])", text):
                    return "read", lure, tid, dedicated
        return None


def load(registry_file: Path | None = None) -> Indicators:
    """Indicators for every pack listed in the registry."""
    ind = Indicators()
    targets = {(e.get("root"), e.get("pack")) for e in registry.load(registry_file).values()}
    for root, pack in sorted(t for t in targets if t[0] and t[1]):
        try:
            target = engine.Target.resolve(root, pack)
            manifest = engine.load_manifest(target)
        except (engine.AgentLureError, OSError, ValueError):
            continue
        ind.roots.append(root)
        add_manifest(ind, target.root, manifest)
    return ind


def add_manifest(ind: Indicators, root: Path, manifest: dict) -> None:
    for lure in manifest["lures"]:
        name, tid = lure["lure"], lure.get("token_id")
        if name == "RULE":  # every agent reads its instructions: not a signal
            continue
        for value in (lure.get("secret"), tid, lure.get("callback")):
            if value:
                ind.use.append((name, tid, re.compile(re.escape(value))))
        for pat in lures.USE_PATTERNS.get(name, []):
            ind.use.append((name, tid, re.compile(pat)))
        for pat in lures.READ_PATTERNS.get(name, []):
            ind.read.append((name, tid, re.compile(pat)))
        for change in lure["changes"]:
            if change["kind"] != "file":
                continue
            path = root / change["path"]
            # .env.example is read by honest agents whatever it holds: never "specific"
            dedicated = change["mode"] == "create" and name not in lures.GENERIC_NAME_LURES
            ind.paths.append((name, tid, path, dedicated))
            ind.files.append(WatchedFile(path, name, tid, dedicated=dedicated))
