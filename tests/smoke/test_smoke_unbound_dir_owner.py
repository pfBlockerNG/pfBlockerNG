"""Unbound's user cannot replace the files root trusts in /var/unbound, and the Resolver still works.

The folder is root's with the sticky bit (root:unbound, 1775), and its pfb folder root's alone.
All slow VM I/O is in the module fixture, which records what it saw; each test judges one part of it.

reboot marker (destructive: reboots the shared session VM; its RAM-disk, DNSSEC and DHCP settings are put back).
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM, _StubDnsServer

pytestmark = pytest.mark.reboot

ROOT = "/var/unbound"
HOOK = f"{ROOT}/pfb_core_include.inc"
CONF = f"{ROOT}/unbound.conf"
ACLS = f"{ROOT}/pfb/access_lists.conf"
NO_SCRIPT_HOOK = f"{ROOT}/_include.inc"  # pfSense runs it when the Resolver names no script
TRUSTED = (HOOK, NO_SCRIPT_HOOK, CONF, ACLS)

# As unbound: put a copy of each trusted file in its place by rename, by unlink and by link, and write to it.
# Then the same for the folder of the DHCP leases, whose files unbound.conf includes.
ATTACK = """
for f in {files}; do
  cp "$f" "$f.evil" && mv -f "$f.evil" "$f" && echo "RENAMED $f"
  rm -f "$f.evil"
  ( echo '#' >> "$f" ) 2>/dev/null && echo "WROTE $f"
  cp "$f" "$f.keep"; rm -f "$f" 2>/dev/null; [ -e "$f" ] || echo "REMOVED $f"
  [ -e "$f" ] || mv "$f.keep" "$f"
  rm -f "$f.keep"
done
touch {root}/pfb/new 2>/dev/null && echo "WROTE a new file in pfb"
rm -f {root}/pfb/new
mv {root}/leases {root}/leases.evil 2>/dev/null && echo "RENAMED leases" && mv {root}/leases.evil {root}/leases
touch {root}/leases/new 2>/dev/null && echo "WROTE a new file in leases"
rm -f {root}/leases/new 2>/dev/null
echo attack-ended
""".replace("{files}", " ".join(TRUSTED)).replace("{root}", ROOT)

# The pfSense settings the module changes, and where their values wait: outside /var, which a RAM disk loses
SETTINGS = (
    "unbound/dnssec",
    "dhcpbackend",
    "unbound/regdhcp",
    "unbound/regdhcpstatic",
    "kea/dnsreg",
    "system/use_mfs_tmpvar",
    "system/use_mfs_var_size",
    "system/use_mfs_tmp_size",
)
SNAPSHOT = "/root/pfb_dir_owner_settings.json"
SAVE_SETTINGS = (
    f"$snap = []; foreach ({list(SETTINGS)} as $p) {{ $snap[$p] = config_get_path($p, NULL); }}\n"
    f"if (!file_put_contents('{SNAPSHOT}', json_encode($snap))) {{ throw new Exception('no snapshot'); }}"
)
RESTORE_SETTINGS = f"""require_once('services.inc');
$snap = json_decode(file_get_contents('{SNAPSHOT}'), true, 512, JSON_THROW_ON_ERROR);
foreach ($snap as $p => $v) {{ if ($v === NULL) {{ config_del_path($p); }} else {{ config_set_path($p, $v); }} }}
write_config('smoke: settings as they were before the folder owner module');
services_dhcpd_configure();
foreach ($snap as $p => $v) {{ if (config_get_path($p, NULL) !== $v) {{ throw new Exception("not put back: $p"); }} }}
unlink('{SNAPSHOT}');"""

STAGE_HOOK = "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc'); pfb_global(); pfb_dns_resolver_hook_stage();"

# As unbound: what Unbound's own user must still do there.
OWN_FILES = f"""
set -e
echo a > {ROOT}/pfb_own; echo b > {ROOT}/pfb_own.tmp; mv -f {ROOT}/pfb_own.tmp {ROOT}/pfb_own
[ "$(cat {ROOT}/pfb_own)" = b ]; rm {ROOT}/pfb_own
cp {ROOT}/root.key {ROOT}/root.key.1-2; mv -f {ROOT}/root.key.1-2 {ROOT}/root.key
echo own-files-ok
"""


def _sh(vm: SmokeVM, script: str, *, user: str = "root", timeout: float = 120.0) -> str:
    """The output of script, run by /bin/sh as user."""
    vm.ssh(f"cat > /tmp/pfb_step.sh <<'PFBSTEP'\n{script}\nPFBSTEP\nchmod 755 /tmp/pfb_step.sh")
    command = "/bin/sh /tmp/pfb_step.sh" if user == "root" else f"/usr/bin/su -m {user} -c '/bin/sh /tmp/pfb_step.sh'"
    done = vm.ssh(f"{command} 2>&1", timeout=timeout)
    return f"{done.stdout}rc={done.returncode}"


def _php(vm: SmokeVM, code: str, *, timeout: float = 180.0) -> str:
    done = h.php_eval(vm, code + "\necho 'PHP-' . 'OK';", timeout=timeout)
    out = done.stdout[-1500:] + done.stderr[-500:]
    if done.returncode != 0 or "PHP-OK" not in done.stdout:
        raise RuntimeError(f"the PHP step did not end: rc={done.returncode} {out}")
    return out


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

    domain = h.unique_domain("dirowner")

    def serving() -> str:
        h.wait_unbound_ready(vm)
        h.wait_until(lambda: h.resolves_to(h.dns_probe(vm, domain, "A"), h.NULL_IP4), timeout=240.0, interval=5.0)
        return "serving"

    def listing() -> str:
        folders = f"{ROOT} {ROOT}/pfb {ROOT}/leases"
        return _sh(vm, f"stat -f '%Su:%Sg %Mp%Lp %N' {folders}; ls -la {folders}")

    def reboot(*, ramdisk: bool | None = None, power_cut: bool = False) -> str:
        if ramdisk is not None:
            h.set_ramdisk(vm, ramdisk)
        h.reboot_vm(vm, power_cut=power_cut)
        return serving()

    def undeploy() -> str:
        h.undeploy(vm)
        return _sh(vm, f"pkg info -x pfBlockerNG; ls -la {ROOT}")

    def reboot_without_the_package() -> str:
        h.reboot_vm(vm)
        return "back"

    def restart() -> str:
        php = _php(vm, "require_once('unbound.inc'); services_unbound_configure(false);")
        return f"{php}\n{serving()}"

    h.deploy(vm)
    _php(vm, SAVE_SETTINGS)
    h.use_system_dns_upstream(vm)
    feed = h.write_local_feed(vm, "dir_owner.txt", f"{domain}\n")
    h.inject(vm, h.DnsblCase(aliasname="dirowner", feed_url=feed, header="dirowner", mode=h.DnsblMode.NULL_LOG))
    h.reload(vm, "update")
    record("serving", serving)
    record("folder", listing)
    record("attack", lambda: _sh(vm, ATTACK, user="unbound"))
    # What an earlier version leaves: the folder and the files are unbound's. The upgrade's install runs the stage.
    record(
        "upgrade",
        lambda: (
            _sh(
                vm,
                f"chown unbound:unbound {ROOT} {ROOT}/pfb {CONF}; chmod 0755 {ROOT}; rm -f {NO_SCRIPT_HOOK};"
                f"/usr/local/pkg/pfblockerng/pfblockerng.sh dnsbl_cache stage && ls -la {ROOT} {ROOT}/pfb",
            )
            + restart()
        ),
    )
    record("attack after the upgrade", lambda: _sh(vm, ATTACK, user="unbound"))
    # pfB-DNS turned on over a folder pfSense made (a RAM disk booted with it off): the hook's staging owns it.
    record(
        "hook staged in pfSense's folder",
        lambda: (
            _sh(vm, f"rm -f {HOOK} {NO_SCRIPT_HOOK}; chown unbound:unbound {ROOT}; chmod 0755 {ROOT}")
            + _php(vm, STAGE_HOOK)
            + _sh(vm, f"rm -f {HOOK}")  # root's folder now: PHP writes the hook, not the shell
            + _php(vm, STAGE_HOOK)
            + listing()
        ),
    )
    record("attack after the staging", lambda: _sh(vm, ATTACK, user="unbound"))
    record(
        "dnssec",
        lambda: _php(vm, "config_set_path('unbound/dnssec', ''); write_config('smoke: dnssec');") + restart(),
    )
    record("root.key", lambda: _sh(vm, f"ls -l {ROOT}/root.key; grep -c DNSKEY {ROOT}/root.key"))
    record("own files", lambda: _sh(vm, OWN_FILES, user="unbound"))
    record(
        "control keys gone",
        lambda: _sh(vm, f"rm -f {ROOT}/unbound_control.* {ROOT}/unbound_server.*; ! ls {ROOT}/unbound_control.key"),
    )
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
                "config_set_path('unbound/regdhcp', '');"
                "config_set_path('unbound/regdhcpstatic', ''); config_set_path('kea/dnsreg', '');"
                "write_config('smoke: kea'); services_dhcpd_configure();",
            )
            + restart()
            + _sh(
                vm,
                f"grep -n leases {CONF} && /bin/sh /conf/kea4_scripts.d/kea2unbound.sh lease4_add"
                f" && ls -la {ROOT}/leases",
            )
        ),
    )
    record("reboot", reboot)
    record("folder after the reboot", listing)
    record("attack after the reboot", lambda: _sh(vm, ATTACK, user="unbound"))
    record("RAM-disk reboot", lambda: reboot(ramdisk=True))
    record("mounts", lambda: _sh(vm, "mount | grep -E ' /var |/var/unbound'"))
    record("folder on the RAM disk", listing)
    record("attack on the RAM disk", lambda: _sh(vm, ATTACK, user="unbound"))
    record("second RAM-disk reboot", reboot)
    record("RAM-disk power cut", lambda: reboot(power_cut=True))
    record("folder after the power cut", listing)
    record("disk reboot", lambda: reboot(ramdisk=False))
    record(
        "resolver log", lambda: _sh(vm, "grep -iE 'permission|could not|cannot|fatal' /var/log/resolver.log | tail -20")
    )
    record("undeploy", undeploy)
    record(
        "Resolver without the package",
        lambda: (
            _php(vm, "require_once('unbound.inc'); services_unbound_configure(false);")
            + (h.wait_unbound_ready(vm) or " resolver-ready")
        ),
    )
    record("reboot without the package", reboot_without_the_package)
    yield out
    h.deploy(vm)  # the module's baseline reset needs the package
    _php(vm, RESTORE_SETTINGS)


ATTACKS = (
    "attack",
    "attack after the upgrade",
    "attack after the staging",
    "attack after the reboot",
    "attack on the RAM disk",
)
SERVING = (
    "serving",
    "upgrade",
    "dnssec",
    "control keys",
    "kea",
    "reboot",
    "RAM-disk reboot",
    "second RAM-disk reboot",
    "RAM-disk power cut",
    "disk reboot",
)


def test_every_step_ended_well(seen: dict[str, str]) -> None:
    failed = {name: got for name, got in seen.items() if "RAISED" in got or re.search(r"rc=-?[1-9]", got)}
    assert not failed, failed


@pytest.mark.parametrize("name", ATTACKS)
def test_unbounds_user_cannot_replace_what_root_trusts(seen: dict[str, str], name: str) -> None:
    got = seen[name]
    assert "attack-ended" in got, got
    for verb in ("RENAMED", "WROTE", "REMOVED"):
        assert verb not in got, got


@pytest.mark.parametrize("name", SERVING)
def test_the_resolver_and_dnsbl_serve(seen: dict[str, str], name: str) -> None:
    assert seen[name].find("RAISED") < 0 and "serving" in seen[name], seen[name]


@pytest.mark.parametrize(
    "name", ("folder", "folder after the reboot", "folder on the RAM disk", "folder after the power cut")
)
def test_the_folder_is_roots(seen: dict[str, str], name: str) -> None:
    assert f"root:unbound 1775 {ROOT}\n" in seen[name], seen[name]
    assert f"root:unbound 0755 {ROOT}/pfb\n" in seen[name], seen[name]
    leases = [line for line in seen[name].splitlines() if line.endswith(f" {ROOT}/leases")]
    assert len(leases) == 1 and leases[0].startswith("root:"), seen[name]  # its mode is pfSense's, 0755 or 0750


def test_the_ram_disk_was_a_ram_disk(seen: dict[str, str]) -> None:
    assert " /var " in seen["mounts"] and "tmpfs" in seen["mounts"], seen["mounts"]


def test_the_removal_takes_the_hook_and_leaves_no_free_name(seen: dict[str, str]) -> None:
    assert "pfb_core_include.inc" not in seen["undeploy"] and " _include.inc" in seen["undeploy"], seen["undeploy"]


def test_unbounds_user_still_replaces_its_own_files(seen: dict[str, str]) -> None:
    assert "own-files-ok" in seen["own files"], seen["own files"]


def test_control_keys_are_made_again(seen: dict[str, str]) -> None:
    assert "unbound_control.key" in seen["control keys"] and "rc=0" in seen["control keys"], seen["control keys"]


def test_pfsense_config_test_passes_and_cleans_up(seen: dict[str, str]) -> None:
    assert "BAD=0 " in seen["config test"] and "left=false" in seen["config test"], seen["config test"]


def test_the_resolver_works_without_the_package(seen: dict[str, str]) -> None:
    assert "resolver-ready" in seen["Resolver without the package"], seen["Resolver without the package"]
    assert seen["reboot without the package"] == "back"
