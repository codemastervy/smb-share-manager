"""Folders and selections as one .zip download, made while it is being sent.

Nothing is written to disk and nothing is compressed (family media doesn't shrink, and the
NAS has better things to do). Folders are walked with openat(O_NOFOLLOW) like everywhere
else: symlinks, devices and unfinished uploads are left out. A file that can't be read is
left out too and named in a text file inside the archive, so a gap is never silent.
"""

from __future__ import annotations

import os
import stat
import time
import zipfile
from collections.abc import Iterator
from typing import IO, cast

from ssm import validators as v
from ssm.files import _DIR_FLAGS, COPY_TEMP_PREFIX, FileOps, _suffixed

SKIPPED_NOTE = "NOT INCLUDED.txt"
_CHUNK = 1024 * 1024
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class _Buffer:
    """Write-only, unseekable target: zipfile then writes sizes after each file."""

    def __init__(self) -> None:
        self._parts: list[bytes] = []

    def write(self, data: bytes) -> int:
        self._parts.append(bytes(data))
        return len(data)

    def flush(self) -> None:
        pass

    def take(self) -> bytes:
        out = b"".join(self._parts)
        self._parts.clear()
        return out


def _info(name: str, mtime: float, is_dir: bool = False) -> zipfile.ZipInfo:
    year, *rest = time.localtime(mtime)[:6]
    when = (year, *rest) if 1980 <= year <= 2107 else (1980, 1, 1, 0, 0, 0)
    info = zipfile.ZipInfo(name + "/" if is_dir else name, when)  # type: ignore[arg-type]
    info.external_attr = (0o40755 << 16 | 0x10) if is_dir else 0o100644 << 16
    return info


def zip_stream(ops: FileOps, paths: list[str]) -> Iterator[bytes]:
    """The archive in pieces. Every path must have been checked by the caller."""
    buf = _Buffer()
    skipped: list[str] = []
    used: set[str] = set()
    target = cast(IO[bytes], buf)  # all zipfile needs is write() and flush()
    with zipfile.ZipFile(target, "w", zipfile.ZIP_STORED, allowZip64=True) as zf:
        for path in paths:
            name = os.path.basename(path)
            unique, n = name, 0
            while unique.casefold() in used:  # same name from two folders
                n += 1
                unique = _suffixed(name, n)
            used.add(unique.casefold())
            root, parts = ops.split(path)
            if not parts:  # a whole share (the portal): its folder is the volume root here
                fd = ops.open_dir(path)
                try:
                    yield from _folder(zf, buf, fd, unique, skipped)
                finally:
                    os.close(fd)
                continue
            pfd = ops._open_dir(root, parts[:-1])
            try:
                yield from _entry(zf, buf, pfd, name, unique, skipped)
            finally:
                os.close(pfd)
        if skipped:
            note = "These could not be read and are not in this archive:\n\n" + "\n".join(skipped)
            zf.writestr(_info(SKIPPED_NOTE, time.time()), note + "\n")
    yield buf.take()


def _entry(
    zf: zipfile.ZipFile, buf: _Buffer, dfd: int, name: str, arc: str, skipped: list[str]
) -> Iterator[bytes]:
    if name.startswith((v.UPLOAD_TEMP_PREFIX, COPY_TEMP_PREFIX)):
        return
    try:
        st = os.lstat(name, dir_fd=dfd)
        if stat.S_ISDIR(st.st_mode):
            fd = os.open(name, _DIR_FLAGS, dir_fd=dfd)
        elif stat.S_ISREG(st.st_mode):
            fd = os.open(name, _FILE_FLAGS, dir_fd=dfd)
        else:
            return
    except OSError:
        skipped.append(arc)
        return
    if stat.S_ISDIR(st.st_mode):
        try:
            yield from _folder(zf, buf, fd, arc, skipped)
        finally:
            os.close(fd)
        return
    with os.fdopen(fd, "rb") as f:
        os.set_blocking(fd, True)
        try:
            with zf.open(_info(arc, st.st_mtime), "w", force_zip64=True) as out:
                while chunk := f.read(_CHUNK):
                    out.write(chunk)
                    yield buf.take()
        except OSError:
            skipped.append(arc + " (only the first part)")
    yield buf.take()


def _folder(
    zf: zipfile.ZipFile, buf: _Buffer, fd: int, arc: str, skipped: list[str]
) -> Iterator[bytes]:
    zf.writestr(_info(arc, os.fstat(fd).st_mtime, is_dir=True), b"")
    try:
        names = sorted(os.listdir(fd))
    except OSError:
        skipped.append(arc)
        return
    for n in names:
        yield from _entry(zf, buf, fd, n, f"{arc}/{n}", skipped)
