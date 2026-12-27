"""The module's open and write path beside a journal of a transaction that was cut off.

PHP leaves such a database to the module. The module has to undo the transaction, or go on beside a journal that
SQLite does not read, without losing a count.
"""

from __future__ import annotations

import sqlite3
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

import pfb_unbound as P

SEED = {
    P.DB_RESOLVER: "CREATE TABLE resolver (row integer, totalqueries integer, queries integer);"
    "INSERT INTO resolver VALUES (0, 41, 0);",
    P.DB_DNSBL: "CREATE TABLE dnsbl ( groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER );"
    "INSERT INTO dnsbl VALUES ('Upstream', '', 0, 41);"
    "CREATE TABLE dnsbl_group_epochs (owner TEXT, origin TEXT, epoch TEXT NOT NULL, PRIMARY KEY(owner,origin));"
    "INSERT INTO dnsbl_group_epochs VALUES ('Upstream', 'builtin', 'e');"
    "CREATE TABLE dns_metric_totals (owner TEXT, origin TEXT, groupname TEXT, count INTEGER,"
    " PRIMARY KEY(owner,origin,groupname));",
}
READ = {
    P.DB_RESOLVER: "SELECT totalqueries FROM resolver WHERE row = 0",
    P.DB_DNSBL: "SELECT counter FROM dnsbl WHERE groupname = 'Upstream'",
}
MARK = {P.DB_RESOLVER: "UPDATE resolver SET totalqueries = 999", P.DB_DNSBL: "UPDATE dnsbl SET counter = 999"}
FILL = {
    P.DB_RESOLVER: "INSERT INTO resolver VALUES (1, 1, hex(randomblob(200)))",
    P.DB_DNSBL: "INSERT INTO dnsbl VALUES (hex(randomblob(200)), '', 0, 0)",
}
STOPPED = """
import os, signal, sqlite3, sys
con = sqlite3.connect(sys.argv[1], isolation_level=None)
con.execute("PRAGMA cache_size = " + sys.argv[2])
con.execute("BEGIN IMMEDIATE")
con.execute(sys.argv[3])
for _ in range(int(sys.argv[4])):
    con.execute(sys.argv[5])
os.kill(os.getpid(), signal.SIGKILL)
"""


def _journal(path: Path) -> Path:
    return path.with_name(path.name + "-journal")


def _cut_off(path: Path, db: int, kind: str) -> None:
    """A process is stopped within a transaction; 'hot' has written parts of it into the database."""
    if kind == "empty":
        _journal(path).touch()
        return
    cache, rows = ("2", "3000") if kind == "hot" else ("2000", "0")
    subprocess.run([sys.executable, "-c", STOPPED, str(path), cache, MARK[db], rows, FILL[db]], check=False)
    assert (_journal(path).read_bytes()[0] != 0) == (kind == "hot"), "fixture: the first byte of the journal"


@pytest.fixture(params=[P.DB_RESOLVER, P.DB_DNSBL], ids=["resolver", "dnsbl"])
def database(
    request: pytest.FixtureRequest, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[tuple[int, Path]]:
    db: int = request.param
    path = tmp_path / "stats.sqlite"
    for key in ("pfb_py_resolver", "pfb_py_dnsbl"):
        monkeypatch.setitem(P.pfb, key, str(path))
    for key in ("sqlite3_resolver_con", "sqlite3_dnsbl_con"):
        monkeypatch.setitem(P.pfb, key, True)
    monkeypatch.setattr(P, "_db_conns", {})
    yield db, path
    P._db_close(db)


def _make(path: Path, db: int, mode: str) -> None:
    con = sqlite3.connect(path)
    con.executescript(SEED[db])
    con.execute(f"PRAGMA journal_mode = {mode}")
    con.close()


def _count_once(db: int) -> tuple[int, str]:
    assert P._validate_db_with_recovery(db), "the module must open its database"
    if db == P.DB_RESOLVER:
        assert P._db_flush_resolver(1)
    else:
        assert P._db_flush_dnsbl({("Upstream", "Upstream", "builtin", "e"): 1})
    con = P._db_conns[db]
    return con.execute(READ[db]).fetchone()[0], con.execute("PRAGMA integrity_check").fetchone()[0]


@pytest.mark.parametrize("kind", ["hot", "zeroed", "empty"])
def test_the_module_undoes_a_transaction_that_was_cut_off_and_counts_on(database: tuple[int, Path], kind: str) -> None:
    db, path = database
    _make(path, db, "DELETE")
    _cut_off(path, db, kind)
    inode = path.stat().st_ino

    assert _count_once(db) == (42, "ok")

    assert path.stat().st_ino == inode, "the module must keep its database"
    assert not _journal(path).exists()


@pytest.mark.parametrize("kind", ["hot", "zeroed", "empty"])
def test_the_module_counts_on_beside_a_journal_of_a_wal_database(database: tuple[int, Path], kind: str) -> None:
    """Only a journal SQLite reads goes away. The others stay beside a database that does not use one."""
    db, path = database
    _make(path, db, "DELETE")
    _cut_off(path, db, kind)
    journal = _journal(path).read_bytes()
    _journal(path).unlink()
    path.unlink()
    _make(path, db, "WAL")
    _journal(path).write_bytes(journal)
    inode = path.stat().st_ino

    assert _count_once(db) == (42, "ok")

    assert path.stat().st_ino == inode, "the module must keep its database"
    assert _journal(path).exists() == (kind != "hot")


def test_a_connection_that_is_open_in_wal_mode_does_not_look_at_a_journal(database: tuple[int, Path]) -> None:
    """The known limit: such a journal goes when the module opens its database again, and until then it counts on."""
    db, path = database
    _make(path, db, "DELETE")
    _cut_off(path, db, "hot")
    journal = _journal(path).read_bytes()
    _journal(path).unlink()
    path.unlink()
    _make(path, db, "DELETE")
    assert _count_once(db) == (42, "ok")
    _journal(path).write_bytes(journal)

    assert _count_once(db) == (43, "ok")

    assert _journal(path).read_bytes() == journal
