"""Statistics databases are mode 0600 once opened, on a new file and on one left at 0644 (issue #5364)."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

import pfb_unbound as P

_OS_UMASK = os.umask
PRIVATE = "0600"
WORLD = "0644"


class _UmaskCalled(BaseException):
    """Raised when os.umask runs during a statistics-database open.

    The open catches Exception and retries, so this has to be a BaseException to be seen.
    """


@dataclass(frozen=True)
class _Counter:
    read: str
    seed: str
    bump: str
    seeded: int
    bumped: int


_COUNTER = {
    P.DB_RESOLVER: _Counter(
        read="SELECT totalqueries FROM resolver WHERE row = 0",
        seed="UPDATE resolver SET totalqueries = 41 WHERE row = 0",
        bump="UPDATE resolver SET totalqueries = totalqueries + 1 WHERE row = 0",
        seeded=41,
        bumped=42,
    ),
    P.DB_DNSBL: _Counter(
        read="SELECT counter FROM dnsbl WHERE groupname = 'Upstream'",
        seed="UPDATE dnsbl SET counter = 41 WHERE groupname = 'Upstream'",
        bump="UPDATE dnsbl SET counter = counter + 1 WHERE groupname = 'Upstream'",
        seeded=41,
        bumped=42,
    ),
}


class _Stats:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.holders: list[sqlite3.Connection] = []

    def path(self, db: int) -> Path:
        name = "pfb_py_resolver.sqlite" if db == P.DB_RESOLVER else "pfb_py_dnsbl.sqlite"
        return self.root / name


def _files(path: Path) -> tuple[Path, Path, Path]:
    return path, path.with_name(path.name + "-wal"), path.with_name(path.name + "-shm")


def _mode(path: Path) -> str:
    return f"{path.stat().st_mode & 0o777:04o}"


def _require_files(path: Path) -> tuple[Path, Path, Path]:
    files = _files(path)
    missing = [item.name for item in files if not item.is_file()]
    assert not missing, f"expected the open database's files to exist, missing {', '.join(missing)}"
    return files


def _assert_modes(path: Path, expected: str) -> None:
    files = _require_files(path)
    actual = ", ".join(f"{item.name}={_mode(item)}" for item in files)
    wanted = ", ".join(f"{item.name}={expected}" for item in files)
    assert actual == wanted, f"expected mode {expected} ({wanted}), actual {actual}"


def _current_umask() -> int:
    current = _OS_UMASK(0o022)
    _OS_UMASK(current)
    return current


def _assert_umask_unchanged() -> None:
    actual = _current_umask()
    assert actual == 0o022, f"expected umask 0022, actual {actual:04o}"


@pytest.fixture(autouse=True)
def _umask_022() -> Iterator[None]:
    previous = _OS_UMASK(0o022)
    try:
        yield
    finally:
        _OS_UMASK(previous)


@pytest.fixture
def stats(tmp_path: Path) -> Iterator[_Stats]:
    box = _Stats(tmp_path)
    P.pfb.update(
        pfb_py_resolver=str(box.path(P.DB_RESOLVER)),
        pfb_py_dnsbl=str(box.path(P.DB_DNSBL)),
        sqlite3_resolver_con=True,
        sqlite3_dnsbl_con=True,
        db_worker=False,
    )
    try:
        yield box
    finally:
        for holder in box.holders:
            holder.close()
        for db in (P.DB_RESOLVER, P.DB_DNSBL):
            P._db_close(db)


def _world_readable(box: _Stats, db: int) -> dict[Path, int]:
    """Leave a 0644 database, with its counter and live journal files, from an earlier connection."""
    path = box.path(db)
    counter = _COUNTER[db]
    opened = P.pfb_db_validate(db)
    assert opened is True, f"expected the first open of {path.name} to succeed, actual {opened}"

    def seed(con: Any) -> None:
        con.execute(counter.seed)

    wrote = P._db_run(db, seed)
    assert wrote is True, f"expected the counter row to be written, actual {wrote}"
    holder = sqlite3.connect(path)
    box.holders.append(holder)
    holder.execute("PRAGMA journal_mode=WAL")
    before = holder.execute(counter.read).fetchone()
    assert before == (counter.seeded,), f"expected counter {(counter.seeded,)} before the next open, actual {before!r}"
    P._db_close(db)
    files = _require_files(path)
    inodes: dict[Path, int] = {}
    for item in files:
        os.chmod(item, 0o644)
        actual = _mode(item)
        assert actual == WORLD, f"{item.name}: expected mode {WORLD} before the next open, actual {actual}"
        inodes[item] = item.stat().st_ino
    return inodes


def _open_without_calling_umask(monkeypatch: pytest.MonkeyPatch, db: int) -> None:
    def refuse(mask: int) -> int:
        raise _UmaskCalled(f"expected os.umask not to be called, actual mask {mask:04o}")

    with monkeypatch.context() as patch:
        patch.setattr(os, "umask", refuse)
        opened = P.pfb_db_validate(db)
    assert opened is True, f"expected the database to open, actual {opened}"


@pytest.mark.parametrize("db", (P.DB_RESOLVER, P.DB_DNSBL), ids=("resolver", "dnsbl"))
def test_a_new_database_and_its_journal_files_are_private(stats: _Stats, db: int) -> None:
    """A new statistics database and its live -wal and -shm files are mode 0600."""
    opened = P.pfb_db_validate(db)
    assert opened is True, f"expected a new {stats.path(db).name} to open, actual {opened}"
    _assert_modes(stats.path(db), PRIVATE)
    _assert_umask_unchanged()


@pytest.mark.parametrize("db", (P.DB_RESOLVER, P.DB_DNSBL), ids=("resolver", "dnsbl"))
def test_an_existing_database_and_its_journal_files_become_private_in_place(stats: _Stats, db: int) -> None:
    """A 0644 database and its live -wal and -shm files become 0600 in place.

    The same files stay, the counter row stays, and a later write through _db_run lands.
    The process umask stays as it was.
    """
    path = stats.path(db)
    counter = _COUNTER[db]
    inodes = _world_readable(stats, db)
    opened = P.pfb_db_validate(db)
    assert opened is True, f"expected the next open of {path.name} to succeed, actual {opened}"
    _assert_modes(path, PRIVATE)
    changed = [
        f"{item.name}: expected inode {inode}, actual {item.stat().st_ino}"
        for item, inode in inodes.items()
        if item.stat().st_ino != inode
    ]
    assert not changed, "; ".join(changed)
    kept = P._db_conns[db].execute(counter.read).fetchone()
    assert kept == (counter.seeded,), f"expected counter {(counter.seeded,)} kept, actual {kept!r}"

    def bump(con: Any) -> None:
        con.execute(counter.bump)

    wrote = P._db_run(db, bump)
    assert wrote is True, f"expected a later write to succeed, actual {wrote}"
    seen = P._db_conns[db].execute(counter.read).fetchone()
    assert seen == (counter.bumped,), f"expected counter {(counter.bumped,)} after the write, actual {seen!r}"
    _assert_umask_unchanged()


@pytest.mark.parametrize("db", (P.DB_RESOLVER, P.DB_DNSBL), ids=("resolver", "dnsbl"))
def test_opening_a_database_does_not_call_os_umask(stats: _Stats, db: int, monkeypatch: pytest.MonkeyPatch) -> None:
    """Opening a new or existing statistics database does not call os.umask."""
    monkeypatch.setattr(P.time, "sleep", lambda *_args, **_kwargs: None)
    _open_without_calling_umask(monkeypatch, db)
    P._db_close(db)
    holder = sqlite3.connect(stats.path(db))
    stats.holders.append(holder)
    holder.execute("PRAGMA journal_mode=WAL")
    os.chmod(stats.path(db), 0o644)
    _open_without_calling_umask(monkeypatch, db)


@pytest.mark.parametrize("db", (P.DB_RESOLVER, P.DB_DNSBL), ids=("resolver", "dnsbl"))
def test_a_database_replaced_after_corruption_is_private(
    stats: _Stats, db: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A statistics database replaced after it cannot be read is mode 0600, as are its journal files."""
    # The open retries a broken file before replacing it. That wait is not part of this check.
    monkeypatch.setattr(P.time, "sleep", lambda *_args, **_kwargs: None)
    path = stats.path(db)
    path.write_bytes(b"not a sqlite database")
    replaced = P._validate_db_with_recovery(db)
    assert replaced is True, f"expected {path.name} to be replaced and opened, actual {replaced}"
    _assert_modes(path, PRIVATE)
    _assert_umask_unchanged()
