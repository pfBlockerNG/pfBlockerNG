"""/var/unbound and the installed files in it belong to root, and DNSBL, pfB-DNS and the Resolver work.

The folder is root:unbound with mode 1775. The user unbound, whom the DNSBL module and pfB-DNS run as, keeps its counts,
markers and databases there. All slow VM I/O is in the module fixture, which records what it
saw; each test judges one part of it.

reboot marker (destructive: reboots the shared session VM, and changes its RAM-disk setting).
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM, _StubDnsServer
from .test_smoke_dns_proxy import PROXY_LOG, PROXY_PID_FILE, _force_stop_proxy, _proxy_log, _set_proxy_toggle

pytestmark = pytest.mark.reboot

ROOT = "/var/unbound"
CONF = f"{ROOT}/unbound.conf"
NO_SCRIPT_HOOK = f"{ROOT}/_include.inc"  # pfSense runs it when the Resolver names no script
HOOKS = (f"{ROOT}/pfb_unbound_include.inc", f"{ROOT}/pfb_upstream_observer_include.inc")
# The files unbound.conf includes by name
INCLUDED = tuple(
    f"{ROOT}/{name}.conf"
    for name in ("access_lists", "host_entries", "dhcpleases_entries", "domainoverrides", "remotecontrol")
)
# What stays root's with DNSBL and pfB-DNS off
ALWAYS = (CONF, *INCLUDED, NO_SCRIPT_HOOK, *HOOKS)
SHIPPED = tuple(
    f"{ROOT}/{name}"
    for name in (
        "dnsbl_psl",
        "pfb_dnsbl_regex_rules.py",
        "pfb_unbound.py",
        "pfb_py_hsts.txt",
        "pfb_python.sh",
        "pfb_upstream_observer.py",
    )
)
WHILE_ON = (*ALWAYS, *SHIPPED)
# What the module, running as Unbound's user, writes there
MODULE_FILES = ("pfb_py_count", "pfb_py_module.applied", "pfb_py_dnsbl.sqlite", "pfb_py_resolver.sqlite")

# As unbound: these files are read-only (rename, write and remove), and so is the mode of the folder.
READ_ONLY = """
for f in {files}; do
  [ -f "$f" ] || echo "MISSING $f"
  cp "$f" "$f.copy" && mv -f "$f.copy" "$f" 2>/dev/null && echo "RENAMED $f"
  rm -f "$f.copy"
  ( echo '#' >> "$f" ) 2>/dev/null && echo "WROTE $f"
  cp "$f" "$f.keep"; rm -f "$f" 2>/dev/null; [ -e "$f" ] || echo "REMOVED $f"
  [ -e "$f" ] || mv "$f.keep" "$f"
  rm -f "$f.keep"
done
chmod 0777 {root} 2>/dev/null && echo "CHANGED {root}"
echo check-ended
"""

# As unbound: its own files.
OWN_FILES = f"""
set -e
echo a > {ROOT}/pfb_own; echo b > {ROOT}/pfb_own.tmp; mv -f {ROOT}/pfb_own.tmp {ROOT}/pfb_own
[ "$(cat {ROOT}/pfb_own)" = b ]; rm {ROOT}/pfb_own
cp {ROOT}/root.key {ROOT}/root.key.1-2; mv -f {ROOT}/root.key.1-2 {ROOT}/root.key
echo own-files-ok
"""

# An older version's folder: it and every file in it are unbound's
OLD_OWNERS = (
    f"cd {ROOT} && chown unbound:unbound . && chmod 0755 ."
    " && find . -maxdepth 1 -type f -exec chown unbound:unbound {} +"
)


def _sh(vm: SmokeVM, script: str, *, user: str = "root", timeout: float = 120.0) -> str:
    """The output of script, run by /bin/sh as user."""
    vm.ssh(f"cat > /tmp/pfb_step.sh <<'PFBSTEP'\n{script}\nPFBSTEP\nchmod 755 /tmp/pfb_step.sh")
    command = "/bin/sh /tmp/pfb_step.sh" if user == "root" else f"/usr/bin/su -m {user} -c '/bin/sh /tmp/pfb_step.sh'"
    done = vm.ssh(f"{command} 2>&1", timeout=timeout)
    return f"{done.stdout}rc={done.returncode}"


def _php(vm: SmokeVM, code: str, *, timeout: float = 180.0) -> str:
    done = h.php_eval(vm, code + "\necho 'PHP-OK';", timeout=timeout)
    return done.stdout[-1500:] + done.stderr[-500:]


@pytest.fixture(scope="module")
def seen(smoke_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[dict[str, str]]:  # noqa: ARG001
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    vm = smoke_vm
    out: dict[str, str] = {}

    def record(name: str, step: Callable[[], str]) -> None:
        try:
            out[name] = step()
        except Exception as exc:  # noqa: BLE001 -- each part is judged by its own test
            out[name] = f"RAISED {type(exc).__name__}: {exc}"
        print(f"\n[unbound-dir] ===== {name} =====\n{out[name]}", flush=True)

    first = h.unique_domain("folder")
    second = h.unique_domain("folder2")

    def serving(domain: str = first) -> str:
        h.wait_unbound_ready(vm)
        h.wait_until(lambda: h.resolves_to(h.dns_probe(vm, domain, "A"), h.NULL_IP4), timeout=240.0, interval=5.0)
        return "serving"

    def read_only(files: tuple[str, ...] = WHILE_ON) -> str:
        return _sh(vm, READ_ONLY.replace("{files}", " ".join(files)).replace("{root}", ROOT), user="unbound")

    def listing() -> str:
        return _sh(
            vm,
            f"stat -f '%Su:%Sg %Mp%Lp %N' {ROOT}; stat -f '%Su %N' {ROOT}/* {ROOT}/.[a-z]*; ls -la {ROOT}",
        )

    def write_feed(*names: str) -> str:
        return h.write_local_feed(vm, "folder_owner.txt", "".join(f"{name}\n" for name in names))

    def update(kind: str = "update") -> str:
        write_feed(first)  # its folder is on the RAM disk too, which each boot empties
        h.reload(vm, kind)
        return serving()

    def restart() -> str:
        php = _php(vm, "require_once('unbound.inc'); services_unbound_configure(false);")
        return f"{php}\n{serving()}"

    def reboot(*, ramdisk: bool | None = None) -> str:
        if ramdisk is not None:
            h.set_ramdisk(vm, ramdisk)
            if ramdisk:
                h.reload(vm, "update")  # registers the boot's restore and writes its archive
        h.reboot_vm(vm)
        return serving()

    def swap() -> str:
        """A new list entry reaches the running module, which writes its count and its marker."""
        before = _sh(vm, f"cat {ROOT}/pfb_py_count; cat {ROOT}/pfb_py_reload.applied 2>/dev/null || echo 0")
        write_feed(first, second)
        h.force_dnsbl_refetch(vm, "smokefolder")
        h.reload(vm, "update")
        after = _sh(
            vm, f"cat {ROOT}/pfb_py_count {ROOT}/pfb_py_reload.applied; echo sentinel; cat {ROOT}/pfb_py_reload"
        )
        return f"before={before}\nafter={after}\n{serving(second)}"

    def databases() -> str:
        """PHP makes the databases first, as root; the module must count in them."""
        made = _php(
            vm,
            "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc'); pfb_global();"
            "foreach (glob('/var/unbound/pfb_py_*.sqlite*') as $f) { unlink($f); }"
            "foreach ([1, 2, 6] as $t) { pfb_close_sqlite(pfb_open_sqlite($t, 'smoke')); }"
            "foreach (glob('/var/unbound/pfb_py_*.sqlite*') as $f) {"
            " echo posix_getpwuid(fileowner($f))['name'], ' ', basename($f), \"\\n\"; }",
        )
        h.reload(vm, "update")  # writes the group's row, which the module counts in
        restart()
        query = (
            "$d = new SQLite3('/var/unbound/pfb_py_dnsbl.sqlite', SQLITE3_OPEN_READONLY); $d->busyTimeout(5000);"
            'echo \'COUNTER=\', (int) $d->querySingle("SELECT SUM(counter) FROM dnsbl"), "\\n";'
        )

        def counted() -> bool:
            h.dns_probe(vm, first, "A")
            return "COUNTER=0\n" not in _php(vm, query)

        h.wait_until(counted, timeout=120.0, interval=5.0)
        return made + _php(vm, query) + _sh(vm, f"ls -l {ROOT}/*.sqlite*")

    def pfb_dns(on: bool) -> str:
        _set_proxy_toggle(vm, on)
        served = update("updatednsbl")
        state = _sh(vm, f"cat {PROXY_PID_FILE}; echo; cat {ROOT}/pfb_dns_ready; grep -n python-script {CONF}")
        return f"{state}\n{served}"

    def dnsbl(on: bool) -> str:
        h.set_dnsbl_enabled(vm, on)
        write_feed(first)
        h.reload(vm, "update")
        h.wait_unbound_ready(vm)
        return _sh(vm, f"ls -la {ROOT}; mount | grep {ROOT}; echo python-script lines:; grep -c python-script {CONF}")

    def one_file_cannot_be_written() -> str:
        """The pass goes on and says so; the next one writes the file."""
        path = f"{ROOT}/pfb_py_hsts.txt"
        try:
            locked = _sh(vm, f"echo '#' >> {path}; chflags schg {path}; ls -lo {path}")
            served = update("updatednsbl")
            told = _sh(vm, "grep -c 'folder could not all be written' /var/log/pfblockerng/pfblockerng.log")
        finally:
            _sh(vm, f"chflags noschg {path}")
        again = update("updatednsbl")
        same = _sh(vm, f"cmp /usr/local/pkg/pfblockerng/pfb_py_hsts.txt {path} && echo same")
        return f"{locked}\n{served}\ntold={told}\n{again}\n{same}"

    def undeploy() -> str:
        h.undeploy(vm)
        return _sh(vm, f"pkg info -x pfBlockerNG; ls -la {ROOT}")

    def reboot_without_the_package() -> str:
        h.reboot_vm(vm)
        return "back"

    h.deploy(vm)
    h.use_system_dns_upstream(vm)
    feed = write_feed(first)
    h.inject(vm, h.DnsblCase(aliasname="smokefolder", feed_url=feed, header="smokefolder", mode=h.DnsblMode.NULL))
    record("serving", update)
    record("folder", listing)
    record("read-only", read_only)
    record("swap", swap)
    record("databases", databases)
    record("folder with databases", listing)
    # What an earlier version leaves. The upgrade's install runs the stage.
    record(
        "upgrade",
        lambda: (
            _sh(
                vm,
                f"{OLD_OWNERS}; rm -f {NO_SCRIPT_HOOK};"
                f"/usr/local/pkg/pfblockerng/pfblockerng.sh dnsbl_cache stage; ls -la {ROOT}",
            )
            + restart()
        ),
    )
    record("update after the upgrade", update)
    record("folder after the upgrade", listing)
    record("read-only after the upgrade", read_only)
    record(
        "dnssec",
        lambda: (
            _php(vm, "config_set_path('unbound/dnssec', ''); write_config('smoke: dnssec');")
            + _sh(vm, f"rm -f {ROOT}/root.key; echo gone")
            + restart()
        ),
    )
    record("root.key", lambda: _sh(vm, f"ls -l {ROOT}/root.key; grep -c DNSKEY {ROOT}/root.key"))
    record("own files", lambda: _sh(vm, OWN_FILES, user="unbound"))
    record("control keys gone", lambda: _sh(vm, f"rm -f {ROOT}/unbound_control.* {ROOT}/unbound_server.*; echo gone"))
    record("control keys", lambda: restart() + _sh(vm, f"ls -l {ROOT}/unbound_control.key {ROOT}/unbound_server.key"))
    record(
        "config test",
        lambda: _php(
            vm,
            "require_once('unbound.inc'); $o = []; $c = config_get_path('unbound');"
            "$r = test_unbound_config($c, $o); echo 'BAD=' . var_export($r, true) . ' ' . implode(' | ', $o)"
            f" . ' left=' . var_export(is_dir('{ROOT}/test'), true) . \"\\n\";",
        ),
    )
    record(
        "kea",
        lambda: (
            _php(
                vm,
                "require_once('services.inc'); config_set_path('dhcpbackend', 'kea');"
                "config_set_path('unbound/regdhcp', ''); config_set_path('unbound/regdhcpstatic', '');"
                "config_set_path('kea/dnsreg', ''); write_config('smoke: kea'); services_dhcpd_configure();",
            )
            + restart()
            + _sh(
                vm,
                f"grep -n leases {CONF}; rm -rf {ROOT}/leases; /bin/sh /conf/kea4_scripts.d/kea2unbound.sh lease4_add;"
                f"stat -f 'kea-made=%Su' {ROOT}/leases;"
                f"ls -la {ROOT}/leases; n=$(ls {ROOT}/leases | wc -l);"
                "/usr/local/pkg/pfblockerng/pfblockerng.sh dnsbl_cache stage;"
                f"stat -f 'leases-owner=%Su' {ROOT}/leases;"
                f'[ "$n" -eq "$(ls {ROOT}/leases | wc -l)" ] && echo "leases-kept $n"',
            )
        ),
    )
    # Files that start over: pfSense writes all of its files again in the next pass
    for name, change in (
        ("conf empty", f": > {CONF}"),
        ("second name", f"ln {ROOT}/access_lists.conf {ROOT}/.second"),
        ("no access list", f"rm {ROOT}/access_lists.conf"),
    ):
        record(
            name,
            lambda change=change: (  # type: ignore[misc]
                _sh(vm, f"{change}; ls {ROOT}/*.conf")
                + update("updatednsbl")
                + _sh(
                    vm,
                    f"rm -f {ROOT}/.second; grep -c '^server:' {CONF}; grep -c access-c {ROOT}/access_lists.conf",
                )
            ),
        )
    record("file cannot be written", one_file_cannot_be_written)
    record(
        "group of a new file",  # /root is root:wheel, and a new file there gets the folder's group
        lambda: (
            _php(
                vm,
                "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');"
                "pfb_unbound_py_atomic_write('/root/pfb_group', 'x');",
            )
            + _sh(vm, "touch /root/pfb_group2; stat -f '%Su:%Sg %Mp%Lp %N' /root/pfb_group*; rm /root/pfb_group*")
        ),
    )
    record("reboot", reboot)
    record("folder after the reboot", listing)
    record("read-only after the reboot", read_only)
    record("pfB-DNS on", lambda: pfb_dns(True))
    record("read-only with pfB-DNS on", read_only)
    record("pfB-DNS reboot", reboot)
    record("folder with pfB-DNS on", listing)
    record("RAM-disk reboot", lambda: reboot(ramdisk=True))
    record("pfB-DNS access list on the RAM disk", lambda: _sh(vm, f"grep 'acl: ' {PROXY_LOG}"))
    record("mounts", lambda: _sh(vm, "mount | grep -E ' /var |/var/unbound'"))
    record("folder on the RAM disk", listing)
    record("read-only on the RAM disk", read_only)
    record("pfB-DNS off", lambda: pfb_dns(False))
    record("second RAM-disk reboot", reboot)
    record("update on the RAM disk", update)
    record("disk reboot", lambda: reboot(ramdisk=False))
    record("DNSBL off", lambda: dnsbl(False))
    record("read-only with DNSBL off", lambda: read_only(ALWAYS))
    record("folder with DNSBL off", listing)
    record("DNSBL on again", lambda: dnsbl(True) + serving())
    record("read-only with DNSBL on again", read_only)
    record("logs", lambda: _sh(vm, "grep -iE 'permission|not permitted|could not|cannot|fatal' /var/log/resolver.log"))
    record("proxy log", lambda: _proxy_log(vm, 40))
    record("undeploy", undeploy)
    record(
        "Resolver without the package",
        lambda: (
            _php(vm, "require_once('unbound.inc'); services_unbound_configure(false);")
            + (h.wait_unbound_ready(vm) or " resolver-ready")
        ),
    )
    record("reboot without the package", reboot_without_the_package)
    try:
        yield out
    finally:
        _force_stop_proxy(vm)
        h.deploy(vm)  # the module's baseline reset needs the package


READ_ONLY_STEPS = (
    "read-only",
    "read-only after the upgrade",
    "read-only after the reboot",
    "read-only with pfB-DNS on",
    "read-only on the RAM disk",
    "read-only with DNSBL off",
    "read-only with DNSBL on again",
)
SERVING = (
    "serving",
    "swap",
    "upgrade",
    "update after the upgrade",
    "dnssec",
    "control keys",
    "conf empty",
    "second name",
    "no access list",
    "reboot",
    "pfB-DNS on",
    "pfB-DNS reboot",
    "RAM-disk reboot",
    "pfB-DNS off",
    "second RAM-disk reboot",
    "update on the RAM disk",
    "disk reboot",
    "DNSBL on again",
)
FOLDERS = (
    "folder",
    "folder after the upgrade",
    "folder after the reboot",
    "folder with pfB-DNS on",
    "folder on the RAM disk",
    "folder with DNSBL off",
)


@pytest.mark.parametrize("name", READ_ONLY_STEPS)
def test_the_installed_files_are_read_only_for_unbound(seen: dict[str, str], name: str) -> None:
    got = seen[name]
    assert "check-ended" in got, got
    for verb in ("RENAMED", "WROTE", "REMOVED", "CHANGED", "MISSING"):
        assert verb not in got, got


@pytest.mark.parametrize("name", SERVING)
def test_the_resolver_and_dnsbl_serve(seen: dict[str, str], name: str) -> None:
    assert "RAISED" not in seen[name] and "serving" in seen[name], seen[name]


@pytest.mark.parametrize("name", FOLDERS)
def test_the_folder_is_roots(seen: dict[str, str], name: str) -> None:
    assert f"root:unbound 1775 {ROOT}\n" in seen[name], seen[name]
    for path in ALWAYS:
        assert f"root {path}\n" in seen[name], f"{path}: {seen[name]}"


@pytest.mark.parametrize("name", ("folder with databases", "folder after the upgrade", "folder after the reboot"))
def test_the_module_still_owns_what_it_writes(seen: dict[str, str], name: str) -> None:
    for file in MODULE_FILES:
        assert f"unbound {ROOT}/{file}\n" in seen[name], f"{file}: {seen[name]}"


def test_a_new_list_reaches_the_module_and_its_count_and_marker_come_back(seen: dict[str, str]) -> None:
    counts = re.search(r"before=(\d+)\n(\d+)\nrc=0\nafter=(\d+)\n(\d+)\nsentinel\n(\d+)\n", seen["swap"])
    assert counts, seen["swap"]
    before, before_gen, after, after_gen, sentinel = map(int, counts.groups())
    assert after == before + 1 and after_gen > before_gen and after_gen == sentinel, seen["swap"]


def test_the_module_counts_in_databases_that_php_made(seen: dict[str, str]) -> None:
    got = seen["databases"]
    assert "RAISED" not in got and re.search(r"COUNTER=[1-9]", got), got
    assert re.search(r"^root ", got, re.MULTILINE) is None, got


def test_pfb_dns_ran_and_unbound_loaded_its_observer(seen: dict[str, str]) -> None:
    assert re.search(r"^(\d+)\n+\1\n.*pfb_upstream_observer\.py", seen["pfB-DNS on"]), seen["pfB-DNS on"]


@pytest.mark.parametrize("name", ("conf empty", "second name", "no access list"))
def test_pfsense_writes_its_files_again(seen: dict[str, str], name: str) -> None:
    assert re.search(r"serving[1-9]\d*\n[1-9]\d*\nrc=0", seen[name]), seen[name]


def test_a_file_that_cannot_be_written_is_logged_and_written_by_the_next_pass(seen: dict[str, str]) -> None:
    got = seen["file cannot be written"]
    assert "schg" in got and re.search(r"told=[1-9]", got) and got.endswith("same\nrc=0"), got


def test_a_new_file_has_the_group_unbound(seen: dict[str, str]) -> None:
    got = seen["group of a new file"]
    assert "root:unbound 0640 /root/pfb_group\n" in got and "root:wheel 0644 /root/pfb_group2\n" in got, got


def test_pfb_dns_reads_the_access_list_only_once_it_is_written(seen: dict[str, str]) -> None:
    # The boot of a RAM disk starts pfB-DNS before pfSense writes unbound.conf
    got = seen["pfB-DNS access list on the RAM disk"]
    assert "loaded 0 entries" not in got and re.search(r"acl: loaded [1-9]", got), got


def test_dnsbl_off_leaves_no_module_in_the_resolver(seen: dict[str, str]) -> None:
    got = seen["DNSBL off"]
    assert "RAISED" not in got and got.endswith("python-script lines:\n0\nrc=1"), got
    assert f"on {ROOT}/usr/local/lib " not in got and f"on {ROOT}/usr/local/bin " not in got, got


def test_the_names_kea_registers_stay(seen: dict[str, str]) -> None:
    assert "serving" in seen["kea"] and "leases-owner=root\n" in seen["kea"], seen["kea"]
    # Kea's script makes the folder itself, as root
    assert "kea-made=root\n" in seen["kea"] and re.search(r"leases-kept +[1-9]", seen["kea"]), seen["kea"]


def test_the_ram_disk_was_a_ram_disk(seen: dict[str, str]) -> None:
    assert " /var " in seen["mounts"] and "tmpfs" in seen["mounts"], seen["mounts"]


def test_the_removal_takes_the_installed_files(seen: dict[str, str]) -> None:
    got = seen["undeploy"]
    for path in (*HOOKS, *SHIPPED):
        assert path.rsplit("/", 1)[1] not in got, got
    assert " _include.inc" in got, got


def test_unbound_updates_its_own_files(seen: dict[str, str]) -> None:
    assert "own-files-ok" in seen["own files"], seen["own files"]


def test_the_trust_anchor_is_made_again(seen: dict[str, str]) -> None:
    assert re.search(r" unbound +unbound .*root\.key", seen["root.key"]) and "rc=0" in seen["root.key"], seen[
        "root.key"
    ]


def test_control_keys_are_made_again(seen: dict[str, str]) -> None:
    assert "unbound_control.key" in seen["control keys"] and "rc=0" in seen["control keys"], seen["control keys"]


def test_pfsense_config_test_passes_and_cleans_up(seen: dict[str, str]) -> None:
    assert "BAD=0 " in seen["config test"] and "left=false" in seen["config test"], seen["config test"]


def test_the_resolver_works_without_the_package(seen: dict[str, str]) -> None:
    assert "resolver-ready" in seen["Resolver without the package"], seen["Resolver without the package"]
    assert seen["reboot without the package"] == "back"
