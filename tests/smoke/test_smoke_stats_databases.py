"""The DNSBL statistics databases in /var/unbound: PHP and the DNSBL module both make, use and repair them.

The module runs as the user unbound and must be able to write every database and its -wal and -shm files, whichever
side made them. All slow VM I/O is in the module fixture, which records what it saw; each test judges one part of it.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM, _StubDnsServer

pytestmark = pytest.mark.smoke

ROOT = "/var/unbound"
GROUPS = f"{ROOT}/pfb_py_dnsbl.sqlite"
RESOLVER = f"{ROOT}/pfb_py_resolver.sqlite"
DATABASES = (GROUPS, RESOLVER)
LISTING = f"stat -f '%Su:%Sg %Mp%Lp %l %HT %N' {ROOT}/pfb_py_*.sqlite* {ROOT}/.pfbstats_* 2>/dev/null"
PACKAGE = "<?php require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc'); pfb_global();"
STOP = (
    "/usr/bin/killall unbound; for i in $(jot 60); do pgrep -x unbound >/dev/null || break; sleep 1; done;"
    "pgrep -x unbound && echo 'STILL RUNNING'"
)
REMOVE = f"rm -rf {ROOT}/pfb_py_*.sqlite* {ROOT}/.pfbstats_*"

# Opens both databases, writes to them and lists their files while they are open.
OPEN_BOTH = f"""{PACKAGE}
$a = pfb_open_sqlite(1, 'smoke'); $b = pfb_open_sqlite(6, 'smoke');
echo 'OPENED=', var_export($a instanceof SQLite3, true), ' ', var_export($b instanceof SQLite3, true), "\\n";
if ($a) {{ $a->exec("INSERT INTO dnsbl VALUES ('smoke', '', 0, 0); DELETE FROM dnsbl WHERE groupname = 'smoke'"); }}
if ($b) {{ $b->exec("INSERT INTO lastclear VALUES (9, '', ''); DELETE FROM lastclear WHERE row = 9"); }}
passthru("{LISTING}");
pfb_close_sqlite($a); pfb_close_sqlite($b);
"""

# Makes the database when it is missing, together with other processes, and adds one row.
ONE_OF_MANY = f"""{PACKAGE}
touch('/tmp/pfb_ready.' . getmypid());
while (!file_exists('/tmp/pfb_start')) {{ usleep(1000); }}
$a = pfb_open_sqlite(1, 'smoke');
echo $a && $a->exec("INSERT INTO dnsbl VALUES ('many', '', 0, 1)") ? "added\\n" : "FAILED\\n";
pfb_close_sqlite($a);
"""

# Reads in a transaction until it is told to stop.
HOLD = f"""{PACKAGE}
$a = pfb_open_sqlite(1, 'smoke');
$a->exec('BEGIN'); $a->querySingle('SELECT count(*) FROM dnsbl');
touch('/tmp/pfb_held');
for ($i = 0; $i < 1200 && file_exists('/tmp/pfb_held'); $i++) {{ usleep(100000); }}
$a->exec('COMMIT'); pfb_close_sqlite($a);
"""

# A transaction that is cut off, made in a copy: only its journal is put beside the module's database.
CUT_OFF = f"""<?php
$copy = '/root/pfb_copy'; $journal = '{GROUPS}-journal';
$d = new SQLite3('{GROUPS}'); $d->busyTimeout(9000); $d->exec('PRAGMA wal_checkpoint(TRUNCATE)'); $d->close();
copy('{GROUPS}', $copy); $d = new SQLite3($copy); $d->querySingle('PRAGMA journal_mode = DELETE'); $d->close();
$code = '$d = new SQLite3($argv[1]); $d->exec("PRAGMA cache_size = 2; BEGIN IMMEDIATE");'
  . ' $d->exec("UPDATE dnsbl SET counter = 9999"); for ($i = 0; $i < 3000; $i++) {{'
  . ' $d->exec("INSERT INTO dnsbl VALUES (hex(randomblob(200)), 1, 0, 0)"); }} posix_kill(getmypid(), 9);';
exec('/usr/local/bin/php -r ' . escapeshellarg($code) . " $copy 2>/dev/null");
copy("$copy-journal", $journal); chown($journal, 'unbound'); chgrp($journal, 'unbound');
echo 'journal=', ord(file_get_contents($journal, FALSE, NULL, 0, 1)) ? 'read by SQLite' : 'not read', "\\n";
array_map('unlink', glob("$copy*"));
"""


def _sh(vm: SmokeVM, script: str, *, timeout: float = 180.0) -> str:
    vm.ssh(f"cat > /tmp/pfb_step.sh <<'PFBSTEP'\n{script}\nPFBSTEP\nchmod 755 /tmp/pfb_step.sh")
    done = vm.ssh("/bin/sh /tmp/pfb_step.sh 2>&1", timeout=timeout)
    return f"{done.stdout}rc={done.returncode}"


@pytest.fixture(scope="module")
def seen(smoke_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[dict[str, str]]:  # noqa: ARG001
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    vm = smoke_vm
    out: dict[str, str] = {}
    listed = h.unique_domain("stats")

    def record(name: str, step: Callable[[], str]) -> None:
        try:
            out[name] = step()
        except Exception as exc:  # noqa: BLE001 -- each part is judged by its own test
            out[name] = f"RAISED {type(exc).__name__}: {exc}"
        print(f"\n[stats-db] ===== {name} =====\n{out[name]}", flush=True)

    def php(code: str) -> str:
        return _sh(vm, f"cat > /tmp/pfb_step.php <<'PFBPHP'\n{code}\nPFBPHP\n/usr/local/bin/php /tmp/pfb_step.php")

    def sql(path: str, query: str) -> str:
        got = php(
            f"<?php $d = new SQLite3('{path}', SQLITE3_OPEN_READONLY); $d->busyTimeout(5000);"
            f'echo "VALUE=", json_encode($d->querySingle("{query}")), "\\n";'
        )
        match = re.search(r"VALUE=(.*)\n", got)
        return match.group(1) if match else got

    def blocked() -> int:
        value = sql(GROUPS, "SELECT SUM(counter) FROM dnsbl WHERE groupname = 'DNSBL_smokestats'")
        return int(value) if value.isdigit() else -1

    def queries() -> int:
        value = sql(RESOLVER, "SELECT totalqueries FROM resolver WHERE row = 0")
        return int(value) if value.isdigit() else -1

    def counts(times: str = "") -> str:
        """One more query of the listed name reaches the group's blocks and the Resolver's queries."""
        before = (blocked(), queries())
        after = before

        def counted() -> bool:
            nonlocal after
            h.dns_probe(vm, listed, "A")
            after = (blocked(), queries())
            return all(new > max(old, 0) for new, old in zip(after, before, strict=True))

        try:
            h.wait_until(counted, timeout=90.0, interval=4.0)
        except RuntimeError:
            pass  # the numbers below say which one stood still
        blocks, total = (new > max(old, 0) for new, old in zip(after, before, strict=True))
        return f"\n{times}blocks={blocks} queries={total} ({before} -> {after})"

    def start() -> None:
        done = h.php_eval(vm, "require_once('unbound.inc'); services_unbound_configure(false); echo 'PHP-OK';")
        assert "PHP-OK" in done.stdout, done.stdout + done.stderr
        h.wait_unbound_ready(vm)

    def update() -> None:
        h.reload(vm, "updatednsbl")  # writes the group's row and the authority the module counts under
        h.wait_until(lambda: h.resolves_to(h.dns_probe(vm, listed, "A"), h.NULL_IP4), timeout=240.0, interval=4.0)

    def php_first() -> str:
        made = _sh(vm, f"{STOP}; {REMOVE}") + php(OPEN_BOTH)
        update()
        start()
        return f"{made}\n{counts()}\n{_sh(vm, LISTING)}"

    def module_first() -> str:
        made = _sh(vm, f"{STOP}; {REMOVE}")
        start()
        for _ in range(3):
            h.dns_probe(vm, h.unique_domain("other"), "A")
        made += _sh(vm, LISTING) + "\n--- PHP opens them\n" + php(OPEN_BOTH)
        update()
        return f"{made}\n{counts()}\n{_sh(vm, LISTING)}"

    def held() -> str:
        _sh(
            vm,
            f"rm -f /tmp/pfb_held; cat > /tmp/pfb_hold.php <<'PFBPHP'\n{HOLD}\nPFBPHP\n"
            "/usr/sbin/daemon -f /usr/local/bin/php /tmp/pfb_hold.php;"
            "for i in $(jot 60); do [ -e /tmp/pfb_held ] && break; sleep 1; done",
        )
        try:
            return counts("held: ") + _sh(vm, f"pgrep -f pfb_hold.php >/dev/null && echo still-held; {LISTING}")
        finally:
            _sh(vm, "rm -f /tmp/pfb_held")

    def interrupted(*, start_first: bool) -> str:
        """PHP stopped after it named the empty file; the file has another name as well."""
        made = _sh(
            vm,
            f"{STOP}; {REMOVE}; rm -f {ROOT}/pfb_smoke_left.*; umask 077;"
            f"for d in {' '.join(DATABASES)}; do f={ROOT}/pfb_smoke_left.${{d##*_}}; true > $f; ln $f $d; done;"
            f"{LISTING}",
        )
        if start_first:
            start()
        opened = php(OPEN_BOTH)
        left = _sh(vm, f"stat -f 'left=%Su %z %l' {ROOT}/pfb_smoke_left.*; rm -f {ROOT}/pfb_smoke_left.*")
        update()
        start()
        return f"{made}\n--- opened\n{opened}\n{left}\n{counts()}\n{_sh(vm, LISTING)}"

    def modules_empty_file() -> str:
        """The module has just made its database and has written nothing yet: PHP uses that file."""
        made = _sh(
            vm,
            f"{STOP}; {REMOVE}; umask 077; for d in {' '.join(DATABASES)}; do true > $d; chown unbound:unbound $d;"
            "stat -f 'before=%i %N' $d; done",
        )
        opened = php(OPEN_BOTH)
        after = _sh(vm, f"for d in {' '.join(DATABASES)}; do stat -f 'after=%i %N' $d; done")
        return f"{made}\n--- opened\n{opened}\n{after}"

    def roots_database() -> str:
        """An earlier version that opened the last clear times first left the Resolver's database to root."""
        made = _sh(vm, f"{STOP}; {REMOVE}") + php(
            f"<?php umask(0077); $d = new SQLite3('{RESOLVER}'); $d->exec('PRAGMA journal_mode = WAL');"
            '$d->exec("CREATE TABLE lastclear (row INTEGER, lastipclear TEXT, lastdnsblclear TEXT);'
            " INSERT INTO lastclear VALUES (0, 'earlier', 'earlier')\");"
        )
        made += _sh(vm, f"mkdir -p {RESOLVER}.invalid/inside; {LISTING}")  # a folder with the name of the kept file
        opened = php(OPEN_BOTH)
        start()
        update()
        return f"{made}\n--- opened\n{opened}\n{counts()}\n{_sh(vm, LISTING)}"

    def roots_wal() -> str:
        """What a stopped PHP process of an earlier version left: the database is unbound's, its -wal is root's."""
        made = _sh(vm, STOP) + php(
            f"<?php $d = new SQLite3('{GROUPS}'); $d->querySingle('PRAGMA journal_mode = WAL');"
            f"$d->exec(\"INSERT INTO dnsbl VALUES ('from-the-wal', '', 0, 3)\"); copy('{GROUPS}-wal', '/tmp/pfb_wal');"
            f"copy('{GROUPS}', '/tmp/pfb_db'); unset($d);"
        )
        made += _sh(
            vm,
            f"cat /tmp/pfb_db > {GROUPS}; rm -f {GROUPS}-wal {GROUPS}-shm;"
            f"(umask 077; cat /tmp/pfb_wal > {GROUPS}-wal); {LISTING}",
        )
        opened = php(OPEN_BOTH)
        rows = sql(GROUPS, "SELECT counter FROM dnsbl WHERE groupname = 'from-the-wal'")
        start()
        update()
        return f"{made}\n--- opened\n{opened}\nfrom-the-wal={rows}\n{counts()}\n{_sh(vm, LISTING)}"

    def many() -> str:
        made = _sh(
            vm,
            f"{STOP}; {REMOVE}; rm -f /tmp/pfb_start /tmp/pfb_many.* /tmp/pfb_ready.*;"
            f"cat > /tmp/pfb_many.php <<'PFBPHP'\n{ONE_OF_MANY}\nPFBPHP\n"
            "for i in $(jot 8); do /usr/local/bin/php /tmp/pfb_many.php > /tmp/pfb_many.$i 2>&1 & done;"
            "for i in $(jot 60); do [ $(ls /tmp/pfb_ready.* | wc -l) -eq 8 ] && break; sleep 1; done;"
            "touch /tmp/pfb_start; wait; cat /tmp/pfb_many.[0-9]*; rm -f /tmp/pfb_start /tmp/pfb_many.*",
        )
        rows = sql(GROUPS, "SELECT count(*) FROM dnsbl WHERE groupname = 'many'")
        return f"{made}\nrows={rows}\n{_sh(vm, LISTING)}"

    def link_at_the_name() -> str:
        made = _sh(vm, f"{STOP}; {REMOVE}; rm -rf /var/tmp/pfb_elsewhere") + _sh(
            vm, f"for d in {' '.join(DATABASES)}; do ln -s /var/tmp/pfb_elsewhere $d; done"
        )
        opened = php(OPEN_BOTH)
        target = _sh(vm, "ls -l /var/tmp/pfb_elsewhere 2>/dev/null || echo no-file-there; rm -f /var/tmp/pfb_elsewhere")
        return f"{made}\n--- opened\n{opened}\n{target}"

    def damaged() -> str:
        made = _sh(
            vm,
            f"{STOP}; {REMOVE}; for d in {' '.join(DATABASES)}; do jot -b damaged 900 > $d; chown unbound:unbound $d;"
            f"chmod 600 $d; done; {LISTING}",
        )
        opened = php(OPEN_BOTH)
        kept = _sh(vm, f"grep -c damaged {GROUPS}.invalid {RESOLVER}.invalid")
        start()
        update()
        return f"{made}\n--- opened\n{opened}\n{kept}\n{counts()}\n{_sh(vm, LISTING)}"

    def damaged_module_first() -> str:
        """The module replaces a database it cannot read when it starts."""
        made = _sh(
            vm,
            f"{STOP}; {REMOVE}; for d in {' '.join(DATABASES)}; do jot -b damaged 900 > $d; chown unbound:unbound $d;"
            f"chmod 600 $d; done; {LISTING}",
        )
        start()
        made += _sh(vm, f"{LISTING}; grep -c damaged {GROUPS} {RESOLVER}")
        update()
        return f"{made}\n{counts()}\n{_sh(vm, LISTING)}"

    def due_list() -> str:
        """An Update cannot open the groups' database: a list that is due comes with the next Update."""
        new = h.unique_domain("statsnew")  # asked once, at the end: Unbound keeps what it has answered
        update()
        loaded = "cat /var/unbound/pfb_py_count"
        before = _sh(vm, loaded)
        made = php(CUT_OFF)
        h.write_local_feed(vm, "stats_databases.txt", f"{listed}\n{new}\n")
        h.force_dnsbl_refetch(vm, "smokestats")
        # What a check starts for a waiting Update; a whole check would look at the feed's own schedule as well.
        trigger = (h.PHP_BIN, h.PFB_CLI, "pfb_trigger", "scope=dnsbl", "force=false", "trigger=cron")
        held = vm.ssh(*trigger, timeout=300.0)
        made += f"\nheld rc={held.returncode} {_sh(vm, f'{loaded}; cat /var/unbound/pfb_dnsbl.reload; ls {GROUPS}*')}"
        start()  # the module undoes the transaction when it opens its database
        made += f"\n--- the next Update\n{_sh(vm, f'ls {GROUPS}*')}"
        vm.ssh(*trigger, timeout=300.0)
        try:
            h.wait_until(lambda: _sh(vm, loaded) != before, timeout=60.0, interval=3.0)
        except RuntimeError:
            pass  # the answer below says it
        answer = h.dns_probe(vm, new, "A")
        log = _sh(vm, "grep -E 'smokestats|DNSBL Statistics|Rebuilding' /var/log/pfblockerng/pfblockerng.log | tail -5")
        return f"{made}\nbefore={before}\nblocked={h.resolves_to(answer, h.NULL_IP4)} {answer.records}\n{log}"

    def clear() -> str:
        before = blocked()
        done = php(  # the widget makes the row
            f"{PACKAGE} $a = pfb_open_sqlite(6, 'smoke');"
            "$a->exec(\"INSERT INTO lastclear VALUES (0, 'Unknown', 'Unknown')\"); pfb_close_sqlite($a);"
            "pfBlockerNG_clearsqlite('cleardnsbl'); echo 'cleared';"
        )
        after = blocked()
        when = sql(RESOLVER, "SELECT lastdnsblclear FROM lastclear WHERE row = 0")
        return f"{done}\nbefore={before} after={after} when={when}\n{counts()}"

    h.deploy(vm)
    h.use_system_dns_upstream(vm)
    feed = h.write_local_feed(vm, "stats_databases.txt", f"{listed}\n")
    h.inject(vm, h.DnsblCase(aliasname="smokestats", feed_url=feed, header="smokestats", mode=h.DnsblMode.NULL))
    update()
    try:
        record("serving", lambda: counts() + "\n" + _sh(vm, LISTING))
        record("PHP first", php_first)
        record("held by PHP", held)
        record("module first", module_first)
        record("clear", clear)
        record("due list", due_list)
        record("interrupted", lambda: interrupted(start_first=False))
        record("interrupted, module started", lambda: interrupted(start_first=True))
        record("module's empty file", modules_empty_file)
        record("root's database", roots_database)
        record("root's -wal", roots_wal)
        record("many at once", many)
        record("damaged", damaged)
        record("damaged, module first", damaged_module_first)
        record("link at the name", link_at_the_name)
        record("error.log", lambda: _sh(vm, "grep DNSBL_SQL /var/log/pfblockerng/error.log | tail -40"))
        yield out
    finally:
        _sh(vm, f"{STOP}; {REMOVE}; rm -f {ROOT}/pfb_smoke_left.* /tmp/pfb_step.* /tmp/pfb_hold.php /tmp/pfb_many.php")
        start()


def _files(text: str) -> dict[str, str]:
    """name -> 'owner:group mode links type' of the last listing in text."""
    rows = re.findall(rf"^(\S+ \d{{4,5}} \d+ .+?) {ROOT}/(\S+)$", text, re.MULTILINE)
    return {name: state for state, name in rows}


def _opened(text: str) -> str:
    return text.split("OPENED=", 1)[1] if "OPENED=" in text else ""


@pytest.mark.parametrize(
    "name",
    (
        "serving",
        "PHP first",
        "module first",
        "held by PHP",
        "clear",
        "interrupted",
        "interrupted, module started",
        "root's database",
        "root's -wal",
        "damaged",
        "damaged, module first",
    ),
)
def test_the_module_counts_blocks_and_queries(seen: dict[str, str], name: str) -> None:
    assert "blocks=True queries=True" in seen[name], seen[name]


@pytest.mark.parametrize(
    "name", ("PHP first", "module first", "interrupted", "interrupted, module started", "root's database", "damaged")
)
def test_every_file_of_an_open_database_is_unbounds(seen: dict[str, str], name: str) -> None:
    opened = _opened(seen[name])
    assert opened.startswith("true true\n"), seen[name]
    files = _files(opened.split("\nrc=", 1)[0])
    for database in ("pfb_py_dnsbl.sqlite", "pfb_py_resolver.sqlite"):
        for suffix in ("", "-wal", "-shm"):
            assert files.get(database + suffix) == "unbound:unbound 0600 1 Regular File", (
                f"{database}{suffix}: {seen[name]}"
            )
    assert not [file for file in files if file.startswith(".pfbstats_")], seen[name]


def test_the_module_counts_while_php_reads(seen: dict[str, str]) -> None:
    assert "held: blocks=True" in seen["held by PHP"] and "still-held" in seen["held by PHP"], seen["held by PHP"]


@pytest.mark.parametrize("name", ("interrupted", "interrupted, module started"))
def test_the_empty_file_is_replaced_and_keeps_its_owner(seen: dict[str, str], name: str) -> None:
    assert seen[name].count("left=root 0 1\n") == 2, seen[name]


def test_a_database_of_root_is_kept_beside_the_new_one(seen: dict[str, str]) -> None:
    kept = _files(_opened(seen["root's database"]).split("\nrc=", 1)[0]).get("pfb_py_resolver.sqlite.invalid", "")
    assert kept.startswith("root:") and kept.endswith(" 0600 1 Regular File"), seen["root's database"]


def test_an_empty_file_of_the_module_is_used(seen: dict[str, str]) -> None:
    got = seen["module's empty file"]
    before = re.findall(r"before=(\d+ \S+)", got)
    assert "OPENED=true true\n" in got and len(before) == 2 and before == re.findall(r"after=(\d+ \S+)", got), got


def test_what_the_wal_holds_stays(seen: dict[str, str]) -> None:
    assert "from-the-wal=3\n" in seen["root's -wal"], seen["root's -wal"]


def test_processes_that_make_the_database_together_all_write_to_it(seen: dict[str, str]) -> None:
    got = seen["many at once"]
    assert got.count("added\n") == 8 and "rows=8\n" in got, got
    assert _files(got)["pfb_py_dnsbl.sqlite"].startswith("unbound:unbound 0600 1 "), got


def test_a_database_that_cannot_be_read_is_kept_beside_the_new_one(seen: dict[str, str]) -> None:
    for database in DATABASES:
        assert re.search(rf"{re.escape(database)}\.invalid:[1-9]", seen["damaged"]), seen["damaged"]


def test_clear_resets_the_counter_and_records_the_time(seen: dict[str, str]) -> None:
    assert re.search(r'before=[1-9]\d* after=0 when="\d{4}-', seen["clear"]), seen["clear"]


def test_a_due_list_waits_for_the_next_update_only(seen: dict[str, str]) -> None:
    got = seen["due list"]
    assert "RAISED" not in got and "journal=read by SQLite" in got, got
    held, _, after = got.partition("--- the next Update\n")
    assert "held rc=1" in held and "accounting" in held and f"{GROUPS}-journal" in held, got
    assert f"{GROUPS}-journal" not in after, got
    assert "blocked=True" in after and "Downloading update" in after and "Rebuilding" not in after, got


def test_a_link_at_the_name_makes_no_file_elsewhere(seen: dict[str, str]) -> None:
    got = seen["link at the name"]
    assert "OPENED=false false\n" in got and "no-file-there\n" in got, got
