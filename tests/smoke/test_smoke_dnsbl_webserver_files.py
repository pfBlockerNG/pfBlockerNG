"""The DNSBL web server runs from its files in /var/etc and comes back after a boot, which empties that folder.

All slow VM I/O is in the module fixture, which records what it saw; each test judges one part of it.

reboot marker (destructive: reboots the shared session VM, and changes its RAM-disk setting).
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM, _StubDnsServer

pytestmark = pytest.mark.reboot

CONF = "/var/etc/pfb_dnsbl_lighty.conf"
CERT = "/var/etc/dnsbl_cert.pem"
OLD_FILES = ("/var/unbound/pfb_dnsbl_lighty.conf", "/var/unbound/dnsbl_cert.pem")
VIP = h.DEFAULT_DNSBL_VIP4

# The files, the running server, its page over HTTPS, and whether it serves the certificate of the file
STATE = f"""
stat -f '%Su:%Sg %Mp%Lp %N' {CONF} {CERT}
ls {" ".join(OLD_FILES)} 2>/dev/null
pgrep -fl 'lighttpd_pfb -f {CONF}'
echo "page=$(curl -sk -o /dev/null -w '%{{http_code}}' --max-time 10 https://{VIP}/)"
served=$(openssl s_client -connect {VIP}:443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256)
[ -n "$served" ] && [ "$served" = "$(openssl x509 -in {CERT} -noout -fingerprint -sha256)" ] && echo certificate-served
su -m unbound -c "cat /etc/passwd" >/dev/null 2>&1 && echo reads-as-unbound
for f in {CONF} {CERT}; do su -m unbound -c "cat $f" >/dev/null 2>&1 && echo "READ $f"; done
echo state-ended
"""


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
        print(f"\n[web-server] ===== {name} =====\n{out[name]}", flush=True)

    domain = h.unique_domain("webfiles")

    def state() -> str:
        h.wait_unbound_ready(vm)
        h.wait_until(lambda: h.is_vip(h.dns_probe(vm, domain, "A")), timeout=240.0, interval=5.0)
        got = ""

        def answers() -> bool:
            """A boot starts the server twice (the package's sync, then its rc script): wait for the page."""
            nonlocal got
            got = vm.ssh(STATE, timeout=60.0).stdout
            return "page=200\n" in got

        try:
            h.wait_until(answers, timeout=120.0, interval=3.0)
        except RuntimeError as exc:
            got = f"{got}{exc}"
        return got

    def config_writes() -> str:
        """The descriptions of the saved configurations the DNSBL web server's setup makes, newest first."""
        return vm.ssh("grep -h -A2 '<revision>' /conf/config.xml; ls /conf/backup | grep -c xml").stdout

    def reboot(*, ramdisk: bool | None = None) -> str:
        if ramdisk is not None:
            h.set_ramdisk(vm, ramdisk)
            h.reload(vm, "update")
        before = config_writes()
        h.reboot_vm(vm)
        after = state()
        saved = vm.ssh(
            "grep -h -A3 '<revision>' /conf/config.xml /conf/backup/*.xml | grep -c 'saving DNSBL changes'"
        ).stdout.strip()
        return f"{after}saved={saved}\nbefore:\n{before}\nafter:\n{config_writes()}"

    def update() -> str:
        h.reload(vm, "update")
        return state()

    def removal() -> str:
        h.undeploy(vm)
        return vm.ssh(f"ls {CONF} {CERT} 2>&1; pgrep -x lighttpd_pfb; echo removal-ended").stdout

    def held() -> str:
        """The list stops asking for the VIP, but no Update has replaced the one in use when the firewall reboots."""
        h.inject(vm, h.DnsblCase(aliasname="smokeweb", feed_url=feed, header="smokeweb", mode=h.DnsblMode.NULL))
        return reboot()

    def released() -> str:
        h.reload(vm, "update")
        h.wait_until(lambda: h.is_null_ip(h.dns_probe(vm, domain, "A")), timeout=240.0, interval=5.0)
        return vm.ssh(f"ls {CONF} {CERT} 2>&1; pgrep -x lighttpd_pfb; echo released-ended").stdout

    # What an earlier version left: the installation removes both. deploy() installs nothing over the same version.
    h.undeploy(vm)
    vm.ssh(f"touch {' '.join(OLD_FILES)}")
    h.deploy(vm)
    h.ensure_dnsbl_vip(vm)
    h.use_system_dns_upstream(vm)
    feed = h.write_local_feed(vm, "web_files.txt", f"{domain}\n")
    h.inject(vm, h.DnsblCase(aliasname="smokeweb", feed_url=feed, header="smokeweb", mode=h.DnsblMode.VIP))
    record("update", update)
    record("first boot", reboot)
    record("second boot", reboot)
    record("RAM-disk boot", lambda: reboot(ramdisk=True))
    record("disk boot", lambda: reboot(ramdisk=False))
    record("boot before the Update", held)
    record("Update after it", released)
    record("removal", removal)
    yield out
    h.deploy(vm)  # the module's baseline reset needs the package


@pytest.mark.parametrize(
    "name",
    (
        "update",
        "first boot",
        "second boot",
        "RAM-disk boot",
        "disk boot",
        "boot before the Update",
    ),
)
def test_the_web_server_serves_from_its_files(seen: dict[str, str], name: str) -> None:
    got = seen[name]
    assert "reads-as-unbound\n" in got and "state-ended" in got, got
    for path in (CONF, CERT):
        assert any(line.startswith("root:") and line.endswith(f" 0600 {path}") for line in got.splitlines()), got
        assert f"READ {path}" not in got, got
    for path in OLD_FILES:
        assert f"{path}\n" not in got, got
    assert f"lighttpd_pfb -f {CONF}" in got and "page=200\n" in got and "certificate-served\n" in got, got


def test_a_boot_saves_no_configuration_for_the_web_server(seen: dict[str, str]) -> None:
    first, second = (seen[name].split("saved=")[-1].split("\n")[0] for name in ("first boot", "second boot"))
    assert first.isdigit() and first == second, f"{first} -> {second}\n{seen['second boot']}"


def test_the_update_that_replaces_the_lists_takes_the_web_server_down(seen: dict[str, str]) -> None:
    got = seen["Update after it"]
    assert got.count("No such file") == 2 and got.strip().endswith("released-ended"), got
    assert not any(line.isdigit() for line in got.splitlines()), got


def test_the_removal_takes_the_files_and_the_server(seen: dict[str, str]) -> None:
    got = seen["removal"]
    assert got.count("No such file") == 2 and got.strip().endswith("removal-ended"), got
    assert not any(line.isdigit() for line in got.splitlines()), got
