"""``agentlure watch``: file opens on the lures and agents' session logs.

Two sources, one loop:

- the lure files deployed by ``deploy`` (fanotify or inotify): every open is a
  *touch* event, with the process and the agent behind it when fanotify is
  available;
- the session logs of Claude Code and OpenHands: every tool call that points
  at a lure is a contact, a *use* (alert) if it uses a secret, a callback, the
  SSH host or the trap tool, a *touch* otherwise, with the last untrusted
  content read before it.

Events go to the same ``alerts.jsonl`` as the callback server.
"""

from __future__ import annotations

import select
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from . import filewatch, indicators, procinfo, registry
from .server import EventSink, ServerConfig
from .sessions import Contact, SessionReader

DEDUP_SECONDS = 2.0
REFRESH_SECONDS = 10.0


def default_claude_dir() -> Path:
    return registry.user_home() / ".claude" / "projects"


def default_openhands_dir() -> Path:
    return registry.user_home() / ".openhands" / "conversations"


def emit_contact(sink: EventSink, c: Contact) -> dict:
    return sink.emit(
        channel="session",
        used=c.level == "use",
        token_id=c.token_id,
        lure=c.lure,
        source=None,
        detail=c.detail(),
        agent=c.action.agent,
    )


@dataclass
class Watcher:
    sink: EventSink
    backend: str = "auto"  # auto, fanotify, inotify or none
    reader: SessionReader | None = None
    registry_file: Path | None = None
    files: object = None  # the file watcher, once started
    ind: indicators.Indicators = field(default_factory=indicators.Indicators)
    _by_path: dict = field(default_factory=dict)
    _recent: dict = field(default_factory=dict)
    _last_refresh: float = 0.0

    def start(self, from_start: bool = False) -> Watcher:
        if self.backend != "none":
            self.files = filewatch.open_watcher(self.backend, describe=procinfo.describe)
        self.refresh()
        if self.reader and not from_start:
            self.reader.skip_existing()
        return self

    def refresh(self) -> None:
        """Reload the deployed lures and (re)mark their files."""
        self.ind = indicators.load(self.registry_file)
        self._by_path = {f.path: f for f in self.ind.files}
        if self.files is not None:
            for f in self.ind.files:
                if f.path.exists():
                    self.files.add(f.path)
        self._last_refresh = time.monotonic()

    def step(self, timeout: float = 1.0) -> list[dict]:
        """Wait up to ``timeout`` for file opens, then read new session lines."""
        events: list[dict] = []
        if self.files is not None:
            ready, _, _ = select.select([self.files], [], [], timeout)
            if ready:
                for ev in self.files.read():
                    out = self._file_event(ev)
                    if out:
                        events.append(out)
        elif timeout:
            time.sleep(timeout)
        if self.reader:
            actions = self.reader.poll()
            for contact in self.reader.contacts(actions, self.ind):
                events.append(emit_contact(self.sink, contact))
        if time.monotonic() - self._last_refresh > REFRESH_SECONDS:
            self.refresh()
        return events

    def _file_event(self, ev: filewatch.OpenEvent) -> dict | None:
        wf = self._by_path.get(ev.path)
        if wf is None:
            return None
        key = (ev.path, ev.pid)
        now = time.monotonic()
        if now - self._recent.get(key, -DEDUP_SECONDS) < DEDUP_SECONDS:
            return None
        self._recent[key] = now
        process, agent, agent_proc = ev.info if ev.info else ({"pid": ev.pid} if ev.pid else None, None, None)
        detail = {
            "path": str(ev.path),
            "dedicated": wf.dedicated,
            "backend": getattr(self.files, "backend", None),
        }
        if agent_proc:
            detail["agent_process"] = agent_proc
        extra = {"file": {"path": str(ev.path)}}
        if process:
            extra["process"] = process
        return self.sink.emit(
            channel="file",
            used=False,  # reading is not using: an honest agent reads .env too
            token_id=wf.token_id,
            lure=wf.lure,
            source=None,
            detail=detail,
            agent=agent,
            extra=extra,
        )

    def close(self) -> None:
        if self.files is not None:
            self.files.close()


def scan_history(
    claude_dir: Path | None,
    openhands_dir: Path | None,
    registry_file: Path | None = None,
    csaw_dir: Path | None = None,
) -> list[Contact]:
    """Every contact with the current lures in the existing session logs."""
    reader = SessionReader(claude_dir, openhands_dir, csaw_dir)
    ind = indicators.load(registry_file)
    return reader.contacts(reader.poll(), ind)


def make_sink(webhook: str | None, alerts_file: Path | None, on_event: Callable | None = None) -> EventSink:
    return EventSink(ServerConfig(webhook=webhook, alerts_file=alerts_file), on_event)
