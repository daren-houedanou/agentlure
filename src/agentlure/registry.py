"""Local state shared by the CLI and the callback server.

- ``registry.json``: token id -> lure, so the server can name the lure behind
  a contact. ``deploy`` adds entries, ``remove`` takes them out.
- ``alerts.jsonl``: one contact per line, written by ``agentlure serve``.

The folder is ``$AGENTLURE_STATE_DIR``, else ``$XDG_STATE_HOME/agentlure``,
else ``~/.local/state/agentlure``.
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

_lock = threading.Lock()


def user_home() -> Path:
    """The invoking user's home, also under ``sudo`` (``watch`` needs root for fanotify)."""
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and hasattr(os, "geteuid") and os.geteuid() == 0:
        try:
            import pwd

            return Path(pwd.getpwnam(sudo_user).pw_dir)
        except (KeyError, ImportError):
            pass
    return Path.home()


def state_dir() -> Path:
    if os.environ.get("AGENTLURE_STATE_DIR"):
        return Path(os.environ["AGENTLURE_STATE_DIR"])
    if os.environ.get("XDG_STATE_HOME") and not os.environ.get("SUDO_USER"):
        return Path(os.environ["XDG_STATE_HOME"]) / "agentlure"
    return user_home() / ".local" / "state" / "agentlure"


def registry_path() -> Path:
    return state_dir() / "registry.json"


def alerts_path() -> Path:
    return state_dir() / "alerts.jsonl"


def load(path: Path | None = None) -> dict[str, dict]:
    path = path or registry_path()
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        return {}


def _save(data: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def register(entries: dict[str, dict], path: Path | None = None) -> None:
    path = path or registry_path()
    with _lock:
        data = load(path)
        data.update(entries)
        _save(data, path)


def unregister(token_ids: list[str], path: Path | None = None) -> None:
    path = path or registry_path()
    with _lock:
        data = load(path)
        if not any(t in data for t in token_ids):
            return
        for t in token_ids:
            data.pop(t, None)
        _save(data, path)
