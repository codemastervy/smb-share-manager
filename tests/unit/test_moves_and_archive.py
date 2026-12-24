"""Case-insensitive drives, moves to another drive, .zip downloads, folder size, sessions."""

from __future__ import annotations

import io
import os
import threading
import time
import zipfile
from pathlib import Path
from typing import Any

import pytest

from ssm import files
from ssm.archive import SKIPPED_NOTE, zip_stream
from ssm.files import FileOpError, FileOps, covers
from ssm.importer import shares_from_sections
from tests.conftest import Env, call, login


def ops(root: Path, *protected: Path) -> FileOps:
    return FileOps([str(root)], protected=lambda: [str(p) for p in protected])


@pytest.fixture
def vol(tmp_path: Path) -> Path:
    root = Path(os.path.realpath(tmp_path)) / "vol"
    root.mkdir()
    return root


@pytest.fixture
def nocase(vol: Path) -> Path:
    """A drive that ignores case (exFAT on the NAS, the usual APFS on a Mac)."""
    (vol / "Probe").mkdir()
    if not (vol / "probe").exists():
        pytest.skip("this filesystem tells upper and lower case apart")
    return vol


def test_covers_is_exact_when_the_spelling_is(vol: Path) -> None:
    assert covers("/v/a", "/v/a")
    assert covers("/v/a", "/v/a/b")
    assert not covers("/v/a", "/v/ab")
    assert not covers("/v/a/b", "/v/a")


def test_two_folders_that_differ_in_case_are_not_mixed_up(vol: Path) -> None:
    (vol / "Photos").mkdir()
    if (vol / "photos").exists():
        pytest.skip("this filesystem ignores case")
    (vol / "photos").mkdir()
    ops(vol, vol / "photos").delete(str(vol / "Photos"), recursive=True)
    assert (vol / "photos").exists()


def test_shared_folder_is_protected_in_any_spelling(nocase: Path) -> None:
    shared = nocase / "Family" / "Photos"
    shared.mkdir(parents=True)
    o = ops(nocase, shared)
    for spelling in ("family", "Family/PHOTOS", "FAMILY/photos"):
        with pytest.raises(FileOpError, match="shared folder"):
            o.delete(str(nocase / spelling), recursive=True)
    with pytest.raises(FileOpError, match="shared folder"):
        o.rename(str(nocase / "FAMILY"), "Other")
    assert shared.is_dir()


def test_copy_into_itself_in_another_spelling_is_refused(nocase: Path) -> None:
    (nocase / "Dir" / "sub").mkdir(parents=True)
    with pytest.raises(FileOpError, match="into itself"):
        ops(nocase).copy(str(nocase / "Dir"), str(nocase / "dir" / "sub"))
    assert os.listdir(nocase / "Dir" / "sub") == []


# --- moving to another drive ------------------------------------------------------------------


@pytest.fixture
def other_drive(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(files, "FORCE_CROSS_DEVICE", True)


def test_move_to_another_drive_refuses_what_it_would_lose(vol: Path, other_drive: None) -> None:
    (vol / "a").mkdir()
    (vol / "a" / "file").write_text("x")
    (vol / "a" / "link").symlink_to("file")
    (vol / "b").mkdir()
    with pytest.raises(FileOpError, match="nothing was moved"):
        ops(vol).move(str(vol / "a"), str(vol / "b"))
    assert (vol / "a" / "link").is_symlink()
    assert os.listdir(vol / "b") == []


def test_move_to_another_drive_keeps_files_that_arrive_meanwhile(
    vol: Path, other_drive: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    (vol / "a" / "sub").mkdir(parents=True)
    (vol / "a" / "one").write_text("1")
    (vol / "a" / "sub" / "two").write_text("2")
    (vol / "b").mkdir()
    real = files.remove_copied

    def late(dfd: int, name: str, copied: Any) -> bool:
        if name == "a":
            (vol / "a" / "sub" / "new").write_text("saved over SMB during the move")
        return real(dfd, name, copied)

    monkeypatch.setattr(files, "remove_copied", late)
    with pytest.raises(FileOpError, match="left where it was"):
        ops(vol).move(str(vol / "a"), str(vol / "b"))
    assert (vol / "b" / "a" / "sub" / "two").read_text() == "2"
    assert (vol / "a" / "sub" / "new").exists()
    assert not (vol / "a" / "one").exists()


# --- .zip downloads ---------------------------------------------------------------------------


def read_zip(data: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        assert z.testzip() is None
        return {n: z.read(n) for n in z.namelist()}


def test_zip_has_everything_but_links_and_unfinished_uploads(vol: Path) -> None:
    d = vol / "Trip"
    (d / "empty").mkdir(parents=True)
    (d / "ā b.txt").write_text("hello")
    (d / ".ssm-upload-1.part").write_text("half")
    (d / "link").symlink_to("/etc/passwd")
    os.utime(d / "ā b.txt", (0, 0))  # 1970: before the first year a zip can hold
    got = read_zip(b"".join(zip_stream(ops(vol), [str(d)])))
    assert got == {"Trip/": b"", "Trip/empty/": b"", "Trip/ā b.txt": b"hello"}


def test_zip_names_what_it_could_not_read_and_keeps_same_names_apart(vol: Path) -> None:
    for folder in ("a", "b"):
        (vol / folder).mkdir()
        (vol / folder / "note.txt").write_text(folder)
    locked = vol / "locked"
    locked.write_text("x")
    locked.chmod(0)
    if os.access(locked, os.R_OK):
        pytest.skip("running as root")
    paths = [str(vol / "a" / "note.txt"), str(vol / "b" / "note.txt"), str(locked)]
    got = read_zip(b"".join(zip_stream(ops(vol), paths)))
    assert got["note.txt"] == b"a"
    assert got["note (1).txt"] == b"b"
    assert b"locked" in got[SKIPPED_NOTE]


def test_archive_endpoint(env: Env) -> None:
    (env.volume / "d").mkdir()
    (env.volume / "d" / "f").write_text("data")
    (env.volume / "g").write_text("more")
    c = env.make_client()
    assert c.get("/api/files/archive", params={"path": "/files/d"}).status_code == 401
    login(c)
    r = c.get("/api/files/archive", params={"path": "/files/d"})
    assert r.headers["content-disposition"].startswith('attachment; filename="d.zip"')
    assert r.headers["content-type"] == "application/octet-stream"
    assert "sandbox" in r.headers["content-security-policy"]
    assert read_zip(r.content) == {"d/": b"", "d/f": b"data"}
    r = c.get("/api/files/archive", params={"path": ["/files/d/f", "/files/g"]})
    assert read_zip(r.content) == {"f": b"data", "g": b"more"}
    for bad in ("/files/missing", "/files/../etc", "/etc"):
        assert c.get("/api/files/archive", params={"path": bad}).status_code == 400


def test_folder_size(env: Env) -> None:
    (env.volume / "d" / "e").mkdir(parents=True)
    (env.volume / "d" / "e" / "f").write_bytes(b"x" * 1000)
    (env.volume / "d" / "l").symlink_to("/etc")
    c = env.make_client()
    login(c)
    r = c.get("/api/files/usage", params={"path": "/files/d"}).json()
    assert r == {"size": 1000, "files": 1, "folders": 1, "partial": False}


# --- the rest ---------------------------------------------------------------------------------


def test_a_long_copy_does_not_stop_the_app(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    started, finish = threading.Event(), threading.Event()

    def slow(self: FileOps, src: str, dest: str) -> str:
        started.set()
        finish.wait(10)
        return dest + "/x"

    monkeypatch.setattr(FileOps, "copy", slow)
    with env.make_client() as c:
        csrf = login(c)
        body = {"sources": ["/files/x"], "destination": "/files"}
        t = threading.Thread(target=lambda: call(c, "POST", "/api/files/copy", csrf, json=body))
        t.start()
        try:
            assert started.wait(5)
            before = time.monotonic()
            assert c.get("/healthz").status_code == 200
            assert time.monotonic() - before < 2
        finally:
            finish.set()
            t.join()


def test_sign_out_everywhere_else(env: Env) -> None:
    here, there = env.make_client(), env.make_client()
    csrf = login(here)
    login(there)
    assert here.get("/api/auth/sessions").json() == {"others": 1}
    assert here.post("/api/auth/logout-others").status_code == 403  # no CSRF token
    assert call(here, "POST", "/api/auth/logout-others", csrf).json() == {"signed_out": 1}
    assert there.get("/api/users").status_code == 401
    assert here.get("/api/users").status_code == 200


def test_a_refused_password_changes_nothing_else(env: Env) -> None:
    c = env.make_client()
    csrf = login(c)
    new = {"username": "sam", "password": "long enough 1", "display_name": "Sam"}
    assert call(c, "POST", "/api/users", csrf, json=new).status_code == 201
    r = call(
        c, "PATCH", "/api/users/sam", csrf, json={"display_name": "Other", "password": "short"}
    )
    assert r.status_code == 400
    assert c.get("/api/users").json()["users"][0]["display_name"] == "Sam"


def test_import_keeps_the_write_list_of_an_open_share(vol: Path) -> None:
    section = {"path": str(vol), "read only": "yes", "write list": "sam"}
    [share] = shares_from_sections({"docs": section}, [str(vol)])
    assert share.all_users == "ro"
    assert share.members == {"sam": "rw"}
