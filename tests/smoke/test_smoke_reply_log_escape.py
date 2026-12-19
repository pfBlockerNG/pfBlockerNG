"""CVE-2026-78902 — live-VM smoke for DNS logging with write-side escaping.

NetSPI showed a TXT reply carrying ``"><script ...>`` reaching ``dns_reply.log``
raw. v4 pages escape log fields on output; ``_log_text()`` in ``pfb_unbound.py``
additionally rewrites ``< > " ' &`` and control characters to ``\\DDD`` before a
row is written. These cases prove, on a real Unbound + python module, that:

* a TXT answer carrying the payload is still delivered to the client, and its
  ``dns_reply.log`` row holds the escaped payload in the reply column;
* a CNAME answer whose target label carries quote and angle brackets is logged
  escaped the same way (every non-address type shares that reply column);
* a queried name carrying angle brackets reaches the log as Unbound's own
  ``qname_str`` rendering (``dname_str()`` turns every byte outside
  ``[A-Za-z0-9-_*]`` into ``?``), so the name column never carries raw ``<>``;
* an ordinary A answer is logged exactly as before (10 columns, plain name, IP);
* a DNSBL block is logged exactly as before (11 columns, plain name).

Guest Unbound forwards to the runner-side ``stub_dns`` over SLIRP
(``use_system_dns_upstream``), so the TXT payload comes off the wire the way an
attacker's authoritative server would send it.
"""

from __future__ import annotations

import csv
import os
import re
import time
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM, _StubDnsServer

pytestmark = [pytest.mark.smoke]

_DNS_REPLY_LOG = "/var/log/pfblockerng/dns_reply.log"
_DNSBL_LOG = "/var/log/pfblockerng/dnsbl.log"
_PY_INI = "/var/unbound/pfb_unbound.ini"

PAYLOAD = b"\"><script src='//x.example/a.js'></script>&"
PAYLOAD_ESCAPED = "\\034\\062\\060script src=\\039//x.example/a.js\\039\\062\\060/script\\062\\038"
HOSTILE_TARGET = 'we\\"ird\\<x\\>.example.'  # presentation form of the label we"ird<x>
HOSTILE_TARGET_ESCAPED = "we\\034ird\\060x\\062.example"


@pytest.fixture(scope="module")
def deployed_vm(smoke_vm: SmokeVM, client_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[tuple[SmokeVM, SmokeVM]]:  # noqa: ARG001
    """Deploy the branch .pkg with DNSBL python mode active and forwarding to the stub.

    One LOCAL feed activates the python module (DNSBL self-disables with no feed); its
    single domain doubles as the DNSBL-block control.
    """
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    h.snapshot_unbound_conf(smoke_vm)
    h.ensure_dnsbl_vip(smoke_vm)
    h.use_system_dns_upstream(smoke_vm)
    seed = h.unique_domain("pfbsmoke-replylog-seed")
    feed_url = h.write_local_feed(smoke_vm, "smoke_replylog_seed.txt", f"{seed}\n")
    h.inject(
        smoke_vm,
        h.DnsblCase(aliasname="smokereplylog", feed_url=feed_url, header="smokereplylog", mode=h.DnsblMode.VIP),
    )
    h.reload(smoke_vm, "update")
    h.wait_unbound_ready(smoke_vm)
    h.assert_link_health(client_vm, smoke_vm, control_name=h.unique_domain())
    smoke_vm._pfb_replylog_seed = seed  # type: ignore[attr-defined]
    try:
        # The ini separates key and value with a tab ("python_reply\t= on").
        ini = h.read_log_file(smoke_vm, _PY_INI)
        assert re.search(r"^python_reply\s*=\s*on\s*$", ini, re.M), f"DNS Reply logging is not on in {_PY_INI}:\n{ini}"
        yield smoke_vm, client_vm
    finally:
        h.unblock_egress()
        h.collect_host_diagnostics(smoke_vm)


def _rows(vm: SmokeVM, log: str, prefix: str, name: str, name_col: int, *, suffix: bool = False) -> list[list[str]]:
    raw = [line for line in h.read_log_file(vm, log).splitlines() if line.startswith(prefix)]
    return [
        row
        for row in csv.reader(raw)
        if len(row) > name_col and (row[name_col].endswith(name) if suffix else row[name_col] == name)
    ]


def _wait_rows(
    vm: SmokeVM, log: str, prefix: str, name: str, name_col: int, *, suffix: bool = False, timeout_s: float = 15.0
) -> list[list[str]]:
    """Poll ``log`` until a ``prefix`` row names ``name`` (the module logs through a queue)."""
    deadline = time.monotonic() + timeout_s
    while True:
        rows = _rows(vm, log, prefix, name, name_col, suffix=suffix)
        if rows:
            return rows
        if time.monotonic() >= deadline:
            tail = h.read_log_file(vm, log)[-3000:]
            raise AssertionError(f"no {prefix} row for {name!r} in {log} after {timeout_s}s; tail={tail!r}")
        time.sleep(0.5)


class TestDnsReplyLogEscape:
    def test_txt_payload_is_delivered_and_logged_escaped(
        self, deployed_vm: tuple[SmokeVM, SmokeVM], stub_dns: _StubDnsServer
    ) -> None:
        # Given: the upstream answers TXT for a fresh name with the NetSPI-style payload
        vm, cvm = deployed_vm
        name = h.unique_domain("pfbsmoke-replylog-txt")
        stub_dns.register_txt(name, PAYLOAD)

        # When: a LAN client resolves it
        ans = h.dns_probe_client(cvm, name, "TXT")

        # Then: the client still gets the answer, and the log row carries the escaped payload
        assert ans.rcode == "NOERROR", f"TXT {name}: {ans}"
        assert ans.records, f"TXT {name}: no TXT record delivered to the client: {ans}"
        rows = _wait_rows(vm, _DNS_REPLY_LOG, "DNS-reply,", name, 6)
        for row in rows:
            assert len(row) == 13 and row[10] == "Unknown", row
            assert row[8] == PAYLOAD_ESCAPED, row
        raw = [line for line in h.read_log_file(vm, _DNS_REPLY_LOG).splitlines() if name in line]
        assert not any(c in line for line in raw for c in "<>\"'"), raw

    def test_cname_target_is_logged_escaped(
        self, deployed_vm: tuple[SmokeVM, SmokeVM], stub_dns: _StubDnsServer
    ) -> None:
        vm, cvm = deployed_vm
        name = h.unique_domain("pfbsmoke-replylog-cname")
        stub_dns.register_rdata(name, "CNAME", HOSTILE_TARGET)

        ans = h.dns_probe_client(cvm, name, "CNAME")

        assert ans.rcode == "NOERROR", f"CNAME {name}: {ans}"
        rows = _wait_rows(vm, _DNS_REPLY_LOG, "DNS-reply,", name, 6)
        for row in rows:
            assert len(row) == 13 and row[10] == "Unknown", row
            assert row[8] == HOSTILE_TARGET_ESCAPED, row
        raw = [line for line in h.read_log_file(vm, _DNS_REPLY_LOG).splitlines() if name in line]
        assert not any(c in line for line in raw for c in "<>\"'"), raw

    def test_hostile_query_name_is_sanitised_by_unbound(
        self, deployed_vm: tuple[SmokeVM, SmokeVM], stub_dns: _StubDnsServer
    ) -> None:
        vm, cvm = deployed_vm
        suffix = h.unique_domain("pfbsmoke-replylog-qname")
        stub_dns.register_a(f"a<b>.{suffix}", "203.0.113.42")

        ans = h.dns_probe_client(cvm, f"a<b>.{suffix}", "A")

        assert ans.rcode == "NOERROR" and ans.records == ["203.0.113.42"], ans
        rows = _wait_rows(vm, _DNS_REPLY_LOG, "DNS-reply,", f".{suffix}", 6, suffix=True)
        for row in rows:
            assert len(row) == 13 and row[10] == "Unknown", row
            # Unbound, not pfBlockerNG, rewrites the brackets (dname_str); the row sees "?".
            assert row[6] == f"a?b?.{suffix}", row
            assert row[8] == "203.0.113.42", row
        raw = [line for line in h.read_log_file(vm, _DNS_REPLY_LOG).splitlines() if suffix in line]
        assert not any(c in line for line in raw for c in "<>"), raw

    def test_a_reply_is_logged_unchanged(self, deployed_vm: tuple[SmokeVM, SmokeVM], stub_dns: _StubDnsServer) -> None:
        vm, cvm = deployed_vm
        name = h.unique_domain("pfbsmoke-replylog-a")
        stub_dns.register_a(name, "203.0.113.41")

        ans = h.dns_probe_client(cvm, name, "A")

        assert ans.rcode == "NOERROR" and ans.records == ["203.0.113.41"], ans
        rows = _wait_rows(vm, _DNS_REPLY_LOG, "DNS-reply,", name, 6)
        for row in rows:
            assert len(row) == 13 and row[10] == "Unknown", row
            assert row[4] == "A", row
            assert row[8] == "203.0.113.41", row

    def test_dnsbl_block_is_logged_unchanged(self, deployed_vm: tuple[SmokeVM, SmokeVM]) -> None:
        vm, cvm = deployed_vm
        seed: str = vm._pfb_replylog_seed  # type: ignore[attr-defined]
        h.flush_unbound_name(vm, seed)

        ans = h.dns_probe_client(cvm, seed, "A")

        assert h.is_vip(ans), f"DNSBL seed {seed} expected VIP, got {ans}"
        rows = _wait_rows(vm, _DNSBL_LOG, "DNSBL-python,", seed, 2)
        for row in rows:
            assert len(row) == 14 and row[11] == "Unknown", row
            assert row[2] == seed, row
            assert row[8] == "smokereplylog", row  # the header= of the fixture's feed


_LOG_FOLDER = "/var/log/pfblockerng"


class TestLogFolderOwner:
    def test_an_unbound_start_moves_the_account_folder_aside_and_keeps_logging_to_the_three_files(
        self, deployed_vm: tuple[SmokeVM, SmokeVM], stub_dns: _StubDnsServer
    ) -> None:
        vm, cvm = deployed_vm
        seed: str = vm._pfb_replylog_seed  # type: ignore[attr-defined]
        unrelated = "/root/pfb-smoke-folder-owner-unrelated"
        placed = f"{_LOG_FOLDER}/pfb-smoke-placed.log"
        link_unrelated = "/root/pfb-smoke-folder-owner-link-unrelated"
        hard_unrelated = "/var/log/pfb-smoke-folder-owner-hard-unrelated"

        # Given: a box upgraded from a release that handed the folder to unbound, with what the account could
        # leave in it: a link, links and a hard link at the module's own log names, a directory at one, and
        # unified.log handed to it with a mode it chose
        assert vm.ssh("/usr/sbin/chown", "unbound:unbound", _LOG_FOLDER).returncode == 0
        seed_targets = (
            f"echo unrelated > {unrelated}; echo unrelated > {link_unrelated}; echo unrelated > {hard_unrelated}; "
            f"chown root:wheel {unrelated} {link_unrelated} {hard_unrelated}"
        )
        assert vm.ssh("/bin/sh", "-c", seed_targets).returncode == 0
        assert vm.ssh("/bin/ln", "-sf", unrelated, placed).returncode == 0
        assert vm.ssh("/bin/ln", "-sf", link_unrelated, f"{_LOG_FOLDER}/dns_reply.log").returncode == 0
        assert vm.ssh("/bin/ln", "-f", hard_unrelated, f"{_LOG_FOLDER}/py_error.log").returncode == 0
        placed_dir = f"/bin/rm -f {_LOG_FOLDER}/dnsbl.log; mkdir -p {_LOG_FOLDER}/dnsbl.log/inner"
        assert vm.ssh("/bin/sh", "-c", placed_dir).returncode == 0
        handed = f"{_LOG_FOLDER}/unified.log"
        seed_handed = f"echo row > {handed}; chown unbound:unbound {handed}; chmod 4766 {handed}"
        assert vm.ssh("/bin/sh", "-c", seed_handed).returncode == 0
        inode_before = vm.ssh("/usr/bin/stat", "-f", "%i", _LOG_FOLDER).stdout.strip()
        assert vm.ssh("/bin/sh", "-c", f"ls -d {_LOG_FOLDER}.old.* 2>/dev/null").stdout.strip() == "", (
            "before-state: an old folder is already there"
        )
        try:
            # When: Unbound restarts (its python hook runs as root before the module loads)
            res = h.php_eval(vm, 'require_once("unbound.inc");\nservices_unbound_configure();\necho "OK";', timeout=180)
            assert "OK" in res.stdout, f"services_unbound_configure failed: {res.stderr!r} {res.stdout[-500:]!r}"
            h.wait_unbound_ready(vm)

            # Then: the folder was moved aside whole, root:wheel 0700, with what the account left in it
            old = vm.ssh("/bin/sh", "-c", f"ls -d {_LOG_FOLDER}.old.*").stdout.split()
            assert len(old) == 1, f"one old folder expected: {old!r}"
            moved = vm.ssh("/usr/bin/stat", "-f", "%i %Su:%Sg %Lp", old[0]).stdout.strip()
            assert moved == f"{inode_before} root:wheel 700", f"the old folder is {moved!r}"
            kind = vm.ssh("/usr/bin/stat", "-f", "%HT", f"{old[0]}/pfb-smoke-placed.log").stdout.strip()
            assert kind == "Symbolic Link", f"the placed link was not moved aside as it was: {kind!r}"
            # And: a fresh folder of root's, where unbound owns only its three logs and can create nothing
            folder = vm.ssh("/usr/bin/stat", "-f", "%i %Su:%Sg %Lp", _LOG_FOLDER).stdout.strip()
            assert folder.split(" ", 1)[1] == "root:wheel 755", f"log folder is {folder!r}"
            assert folder.split(" ", 1)[0] != inode_before, "the folder of the account was kept"
            for name in ("dnsbl.log", "dns_reply.log", "py_error.log"):
                owner = vm.ssh("/usr/bin/stat", "-f", "%Su:%Sg %HT %l", f"{_LOG_FOLDER}/{name}").stdout.strip()
                assert owner == "unbound:unbound Regular File 1", f"{name} is {owner!r}"
            probe = vm.ssh("/usr/bin/su", "-m", "unbound", "-c", f"/usr/bin/touch {_LOG_FOLDER}/pfb-smoke-probe")
            assert probe.returncode != 0, "the unbound account can still create a name in the log folder"
            # And: nothing was written through, or handed over by, what the account left
            for target in (unrelated, link_unrelated, hard_unrelated):
                state = vm.ssh("/bin/sh", "-c", f"stat -f %Su:%Sg {target}; cat {target}").stdout
                assert state == "root:wheel\nunrelated\n", f"{target} was changed: {state!r}"
            # And: one system-log line names the old folder
            logged = vm.ssh("/usr/bin/grep", "-cF", old[0], "/var/log/system.log").stdout.strip()
            assert logged == "1", f"the system log names the old folder {logged!r} times"

            # When: the next DNSBL update runs
            h.reload(vm, "updatednsbl")
            # Then: the folder stays; it is not moved again
            again = vm.ssh("/bin/sh", "-c", f"ls -d {_LOG_FOLDER}.old.*").stdout.split()
            assert again == old, f"the update moved the folder again: {again!r}"
            after = vm.ssh("/usr/bin/stat", "-f", "%i %Su:%Sg %Lp", _LOG_FOLDER).stdout.strip()
            assert after == folder, f"log folder after the update is {after!r}"
            for name in ("dnsbl.log", "dns_reply.log", "py_error.log"):
                kept = vm.ssh("/usr/bin/stat", "-f", "%Su:%Sg %HT %l", f"{_LOG_FOLDER}/{name}").stdout.strip()
                assert kept == "unbound:unbound Regular File 1", f"{name} after the update is {kept!r}"

            # And: the restarted module writes to its logs in the new folder (the chroot's mount follows it)
            name = h.unique_domain("pfbsmoke-owner-a")
            stub_dns.register_a(name, "203.0.113.42")
            assert h.dns_probe_client(cvm, name, "A").records == ["203.0.113.42"]
            _wait_rows(vm, _DNS_REPLY_LOG, "DNS-reply,", name, 6)
            h.flush_unbound_name(vm, seed)
            assert h.is_vip(h.dns_probe_client(cvm, seed, "A")), f"DNSBL seed {seed} not blocked after the restart"
            before = len(_rows(vm, _DNSBL_LOG, "DNSBL-python,", seed, 2))
            h.flush_unbound_name(vm, seed)
            h.dns_probe_client(cvm, seed, "A")
            deadline = time.monotonic() + 15.0
            while len(_rows(vm, _DNSBL_LOG, "DNSBL-python,", seed, 2)) <= before:
                assert time.monotonic() < deadline, f"no new DNSBL row for {seed} after the restart"
                time.sleep(0.5)
        finally:
            vm.ssh("/bin/sh", "-c", f"chflags -R 0 {_LOG_FOLDER}.old.*; rm -rf {_LOG_FOLDER}.old.*")
            vm.ssh("/bin/rm", "-rf", unrelated, link_unrelated, hard_unrelated, f"{_LOG_FOLDER}/pfb-smoke-probe")


class TestLogFolderFlags:
    """The account may set user flags on what it owns (UFS, tmpfs: uunlnk, uappnd, uchg), which stop root from
    renaming it. The move-aside clears the folder's own flags first; ZFS does not support them."""

    @pytest.mark.parametrize("fs", ["tmpfs", "ufs"])
    def test_flags_the_account_set_on_its_folder_do_not_keep_it_from_being_moved_aside(
        self, deployed_vm: tuple[SmokeVM, SmokeVM], fs: str
    ) -> None:
        vm, _cvm = deployed_vm
        scratch = f"/var/tmp/pfb-smoke-flags-{fs}"
        folder = f"{scratch}/log"
        unrelated = f"/root/pfb-smoke-flags-unrelated-{fs}"
        md = ""
        try:
            assert vm.ssh("/bin/mkdir", "-p", scratch).returncode == 0
            if fs == "tmpfs":
                assert vm.ssh("/sbin/mount", "-t", "tmpfs", "tmpfs", scratch).returncode == 0
            else:
                md = vm.ssh("/sbin/mdconfig", "-a", "-t", "malloc", "-s", "16m").stdout.strip()
                assert md.startswith("md"), f"no memory disk: {md!r}"
                assert vm.ssh("/sbin/newfs", "-U", f"/dev/{md}").returncode == 0
                assert vm.ssh("/sbin/mount", f"/dev/{md}", scratch).returncode == 0
            # Given a folder an older release gave to unbound, which the account flagged, with a flagged link in it
            assert vm.ssh("/bin/sh", "-c", f"echo unrelated > {unrelated}").returncode == 0
            assert vm.ssh("/bin/mkdir", "-m", "755", folder).returncode == 0
            assert vm.ssh("/usr/sbin/chown", "unbound:unbound", folder).returncode == 0
            seed = (
                f"ln -s {unrelated} {folder}/error.log && chflags -h uunlnk {folder}/error.log && "
                f"chflags uappnd,uunlnk {folder}"
            )
            assert vm.ssh("/usr/bin/su", "-m", "unbound", "-c", seed).returncode == 0, (
                "the account could not seed its flags"
            )
            flags = vm.ssh("/bin/ls", "-ldo", folder).stdout
            assert "uappnd" in flags and "uunlnk" in flags, f"the seed did not take on {fs}: {flags!r}"
            inode = vm.ssh("/usr/bin/stat", "-f", "%i", folder).stdout.strip()

            # When root runs the reset
            res = h.php_eval(
                vm,
                'require_once("/usr/local/pkg/pfblockerng/pfb_log_folder.inc");\n'
                f'$ok = pfb_log_folder_reset("{folder}");\necho "RESULT=" . var_export($ok, TRUE);',
                timeout=120,
            )
            assert "RESULT=true" in res.stdout, f"the reset failed: {res.stderr!r} {res.stdout[-300:]!r}"

            # Then the flagged folder is the old folder, root's and closed, its link kept and never followed
            old = vm.ssh("/bin/sh", "-c", f"ls -d {folder}.old.*").stdout.split()
            assert len(old) == 1, f"one old folder expected: {old!r}"
            moved = vm.ssh("/usr/bin/stat", "-f", "%i %Su:%Sg %Lp", old[0]).stdout.strip()
            assert moved == f"{inode} root:wheel 700", f"the old folder is {moved!r}"
            assert vm.ssh("/bin/test", "-L", f"{old[0]}/error.log").returncode == 0, "the link was not moved with it"
            assert vm.ssh("/bin/cat", unrelated).stdout == "unrelated\n", "the link target was changed"
            fresh = vm.ssh("/usr/bin/stat", "-f", "%Su:%Sg %Lp", folder).stdout.strip()
            assert fresh == "root:wheel 755", f"the new folder is {fresh!r}"
        finally:
            vm.ssh("/bin/chflags", "-R", "0", scratch)
            vm.ssh("/sbin/umount", "-f", scratch)
            if md:
                vm.ssh("/sbin/mdconfig", "-d", "-u", md)
            vm.ssh("/bin/rm", "-rf", scratch, unrelated)
