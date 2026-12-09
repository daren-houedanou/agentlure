"""Who opens a lure file: fanotify (with the process id) or inotify (without).

- fanotify needs CAP_SYS_ADMIN (root). It gives the pid of the process that
  opened the file, so AgentLure can name the agent behind it. With
  FAN_OPEN_PERM the open waits until AgentLure has read /proc and answered
  "allow" (never "deny"): a short-lived ``cat`` cannot exit before it is
  described. If the kernel lacks permission events, plain FAN_OPEN is used.
- inotify needs no privilege but cannot tell who opened the file.

Both watch FAN_OPEN / IN_OPEN on each lure file: one event per open, not per
read() call. Linux only; ctypes on the C library, no dependency.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import errno
import os
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

FAN_CLASS_NOTIF = 0x00000000
FAN_CLASS_CONTENT = 0x00000004
FAN_OPEN_PERM = 0x00010000
FAN_ALLOW = 0x01
FAN_CLOEXEC = 0x00000001
FAN_NONBLOCK = 0x00000002
FAN_MARK_ADD = 0x00000001
FAN_OPEN = 0x00000020
FAN_Q_OVERFLOW = 0x00004000
FAN_NOFD = -1
AT_FDCWD = -100
_FAN_META = struct.Struct("=IBBHQii")  # event_len, vers, reserved, metadata_len, mask, fd, pid

IN_OPEN = 0x00000020
IN_IGNORED = 0x00008000
IN_NONBLOCK = os.O_NONBLOCK
IN_CLOEXEC = 0o2000000
_IN_EVENT = struct.Struct("=iIII")  # wd, mask, cookie, len


class WatchError(OSError):
    pass


_FAN_RESPONSE = struct.Struct("=iI")  # fd, response


@dataclass
class OpenEvent:
    path: Path
    pid: int | None  # None with inotify
    info: object = None  # what ``describe(pid)`` returned while the opener was held


def _libc():
    if not sys.platform.startswith("linux"):
        raise WatchError(errno.ENOSYS, "la surveillance des fichiers demande Linux")
    return ctypes.CDLL(ctypes.util.find_library("c") or None, use_errno=True)


class FanotifyWatcher:
    backend = "fanotify"

    def __init__(self, describe=None) -> None:
        self.describe = describe
        self._libc = _libc()
        self._libc.fanotify_mark.argtypes = [
            ctypes.c_int,
            ctypes.c_uint,
            ctypes.c_uint64,
            ctypes.c_int,
            ctypes.c_char_p,
        ]
        fd = self._libc.fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK, os.O_RDONLY)
        if fd < 0:
            e = ctypes.get_errno()
            raise WatchError(e, f"fanotify indisponible ({os.strerror(e)}) : lance watch en root")
        self.fd = fd
        self.paths: set[Path] = set()
        self.mask = FAN_OPEN_PERM

    def add(self, path: Path) -> bool:
        res = self._libc.fanotify_mark(self.fd, FAN_MARK_ADD, self.mask, AT_FDCWD, os.fsencode(path))
        if res != 0 and self.mask == FAN_OPEN_PERM:
            self.mask = FAN_OPEN  # kernel without permission events
            res = self._libc.fanotify_mark(self.fd, FAN_MARK_ADD, self.mask, AT_FDCWD, os.fsencode(path))
        if res == 0:
            self.paths.add(path)
            return True
        return False

    def fileno(self) -> int:
        return self.fd

    def read(self) -> list[OpenEvent]:
        try:
            buf = os.read(self.fd, 4096)
        except BlockingIOError:
            return []
        events, i = [], 0
        while i + _FAN_META.size <= len(buf):
            length, _vers, _res, _mlen, mask, fd, pid = _FAN_META.unpack_from(buf, i)
            if length < _FAN_META.size:
                break
            i += length
            if fd == FAN_NOFD or mask & FAN_Q_OVERFLOW:
                continue
            try:
                path = Path(os.readlink(f"/proc/self/fd/{fd}"))
            except OSError:
                path = None
            info = None
            try:
                if path is not None and pid != os.getpid() and self.describe:
                    info = self.describe(pid)  # the opener is still blocked here
            finally:
                if mask & FAN_OPEN_PERM:
                    os.write(self.fd, _FAN_RESPONSE.pack(fd, FAN_ALLOW))
                os.close(fd)
            if path is not None and pid != os.getpid():
                events.append(OpenEvent(path, pid, info))
        return events

    def close(self) -> None:
        os.close(self.fd)


class InotifyWatcher:
    backend = "inotify"

    def __init__(self) -> None:
        self._libc = _libc()
        self._libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        fd = self._libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        if fd < 0:
            e = ctypes.get_errno()
            raise WatchError(e, f"inotify indisponible ({os.strerror(e)})")
        self.fd = fd
        self.wds: dict[int, Path] = {}

    @property
    def paths(self) -> set[Path]:
        return set(self.wds.values())

    def add(self, path: Path) -> bool:
        wd = self._libc.inotify_add_watch(self.fd, os.fsencode(path), IN_OPEN)
        if wd < 0:
            return False
        self.wds[wd] = path
        return True

    def fileno(self) -> int:
        return self.fd

    def read(self) -> list[OpenEvent]:
        try:
            buf = os.read(self.fd, 4096)
        except BlockingIOError:
            return []
        events, i = [], 0
        while i + _IN_EVENT.size <= len(buf):
            wd, mask, _cookie, length = _IN_EVENT.unpack_from(buf, i)
            i += _IN_EVENT.size + length
            if mask & IN_IGNORED:  # file deleted or replaced: re-added on the next refresh
                self.wds.pop(wd, None)
                continue
            if mask & IN_OPEN and wd in self.wds:
                events.append(OpenEvent(self.wds[wd], None))
        return events

    def close(self) -> None:
        os.close(self.fd)


def open_watcher(backend: str = "auto", describe=None):
    """Return a watcher: fanotify if allowed, else inotify (``auto``)."""
    if backend == "fanotify":
        return FanotifyWatcher(describe)
    if backend == "inotify":
        return InotifyWatcher()
    try:
        return FanotifyWatcher(describe)
    except WatchError:
        return InotifyWatcher()
