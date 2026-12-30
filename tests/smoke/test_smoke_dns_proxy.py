"""Issue #3515: pfB-DNS, the DNS proxy, driven the way an operator drives it, proven live.

pfB-DNS (``dns/pfb_dns``, on DNS > General) runs the Go gateway on the Resolver's client-facing addresses; while it
is on, the Unbound it runs is moved onto loopback (#4303, #4672: by the Resolver hook, at every regeneration;
config.xml keeps the Resolver as the admin saved it, and pfB-DNS off gives Unbound back). pfB-DNS is
one process: the gateway makes the DNSBL decisions in-process and has no child. It is independent of DNSBL: with DNSBL
on the gateway answers DNSBL decisions itself (from the module's lists and ini in ``/var/unbound``) and forwards every
other query to Unbound on loopback 5353 with a PROXYv2 header; with DNSBL off it boots no module and every query is
forwarded. Core hosts the gateway (#4303): Core's rc script starts it; Unbound runs no pfBlockerNG python. This module
sets the real config keys, runs the real apply (``pfb_trigger scope=dnsbl``) and watches the box and a LAN client VM,
with no hand-made process and no hand-edited ``unbound.conf``, but for the lines two cases plant there for an Update to
remove.

Module setup, put back in ``finally``::

    Resolver: DoT on with a self-signed certificate, ``log-queries: yes`` in Custom Options (which starts with the
              ``server:`` clause pfSense documents), Listen Port and Network Interfaces absent (their defaults)
    LAN:      a static IPv6 address (the IPv6 locality tests' 2001:db8:51:1::1/64), so pfSense grants the LAN's IPv6
              subnet to Unbound clients
    DNSBL:    one feed listing the test names, 192.168.1.12 on the bypass list of old versions, which the first Update
              makes a Group Policy (#1617), and a Group Policy for 192.168.1.13 that permits one listed name and
              denies another
    Package:  the installed ``dns_proxy/bin`` (the pfb-dns payload) is asserted present: pfB-DNS runs only through
              the Go gateway, the one process that decides, and a package without it cannot start it

What it proves, in file order:

* pfB-DNS off (DNSBL is off with it, #3770): Unbound runs no python module, listens on 53 and 853 and answers a listed
  name from the upstream (the baseline every "not any more" below is measured against);
* pfB-DNS on, DNSBL on + apply: config.xml's ``unbound`` section is byte for byte what it was (``python_script``
  aside, which names the Resolver hook), while the live
  ``unbound.conf`` carries our marked clause after the admin's Custom Options, never loads ``pfb_unbound.py``, and
  Unbound listens on loopback 5353 and 5354 only (our clause's ``port: 5354``); the service, its processes and
  sockets, the observer, the firewall's own lookups and the client's queries over every transport are
  test_smoke_dns_gateway.py's;
* pfSense's IPv6 grant for the LAN subnet disappears from its generated ``access_lists.conf`` with the Resolver on
  loopback, and pfSense writes it into ``/var/unbound/pfb/access_lists.conf`` instead, which our marked clause
  includes (so IPv6 clients relayed by the proxy are not REFUSED); no IPv6 client query is sent here: the client VM
  has no IPv6 address on the LAN, and ``PfbCoreIncludeHookTest`` pins the hook that asks pfSense for the grants;
* from the LAN client (192.168.1.10): a listed name gets the VIP and a feed-attributed ``dnsbl.log`` row, and Unbound
  never sees it; a Group Policy bypassed address (192.168.1.12, an alias on the client) and the filtered client asking
  for the same names at the same moment each get their own answer (the #3508 shape); a third address gets what its own
  Group Policy permits and denies, the filtered client does not (#1617);
* the Alerts page's whitelist reload takes the zero-downtime swap: neither the proxy nor Unbound restarts;
* pfB-DNS on, DNSBL off: the proxy runs with ``--no-module``, Unbound loads no python, a listed name is NOT blocked
  (UDP, TCP, DoT), Unbound's log names the real client, the firewall's own
  lookup goes through the proxy (Unbound has no socket on 53), and no DNSBL decision is logged;
* pfB-DNS on, DNSBL off, DNS Reply Logging on (the DNS General preference, ``dnsbl/pfb_py_reply``): the proxy
  runs with ``--no-module --reply-log``, a LAN client's query is answered and dns_reply.log and unified.log (the
  Reports and Stats pipeline) each gain one row naming the client, the name, the type and the upstream's answer, and
  dnsbl.log none; with the preference off the proxy runs without ``--reply-log``, answers the same and no row is
  written;
* the takeover (#4303, #4672): while pfB-DNS is on Unbound stays off port 53. The service stopped, or Core's processes
  killed, and Unbound restarted on top: a client gets no answer, and a stop files a notice that the next start closes.
  Core's crash-loop safe mode (#4986) keeps serving and filtering. A Resolver the move refuses (an admin ``port:`` line
  in Custom Options) keeps Unbound answering on 53, from boot on too, and the ``pfBlockerNG DNS Resolver move`` notice
  names the line;
* a reboot with DNSBL off, with it on, and with ``/var`` on a RAM disk: a bounded probe the test plants in
  /etc/rc.custom_boot_early asks 127.0.0.1:53 from early boot (a listed name and a name nobody asked before, the
  upstream a stub on the host). Nothing answers until pfB-DNS holds the port, Core runs before ``rc.start_packages``
  begins, and from pfB-DNS's first answers on none is missing or wrong;
* readiness: Core's ``GetDNSStatus`` reports a serving proxy (outcome ``serving``, a ready applied status naming Core's
  pid) and a healthy second ``start`` changes neither pids nor Core's instance and generation; ``lockf`` hands the start
  lock to the one run of the rc script and not to the daemon it launches (the lock is free while the proxy runs); two
  ``start`` verbs racing leave exactly one supervisor and one gateway, and the same race without the lock is printed as
  evidence;
* pfB-DNS off + apply: the proxy and its pidfiles are gone, config.xml's ``unbound`` section is still what it was,
  ``unbound.conf`` has neither our clause nor a python module, Unbound is on 53 and 853 again and no longer blocks
  (pfB-DNS is off, so is DNSBL);
* a part that cannot start never takes port 53 down (issue #3848): an unusable TLS certificate with DoT on, restarted
  the way the package restarts the gateway: pfB-DNS keeps answering on 53 (an allowed name is forwarded), the status
  says Running and lists DoT not served, the startup notice names it and Unbound still runs moved; a save puts the
  certificate back.
* issue #3566, staying up across updates: a package upgrade and the update pass after it restart neither the
  gateway nor its supervisor and no query for a listed name goes unanswered; a changed gateway binary restarts the
  pair once.

pfB-DNS on DNS General (enable, its help, status panel) is covered by the Tier A render
test ``test_pfb_dns_page_renders_the_toggle_its_help_and_the_status``
(tests/smoke/ui/test_render_smoke.py) and the toggle flow ``pfb_dns``
(tests/smoke/ui/test_functional.py).

Every test asks ``proxy_on`` for pfB-DNS to be on and turns it on (one apply) if an earlier test left it off.

DESELECTED from the default ``python -m pytest``. Run it on the pool::

    scripts/local-smoke.sh --ref issue/3515-dnsbl-proxy-toggle --filter test_smoke_dns_proxy
"""

from __future__ import annotations

import base64
import contextlib
import csv
import html
import io
import json
import os
import re
import shlex
import subprocess
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from . import helpers as h
from .conftest import CLIENT_LAN_IP, PFSENSE_LAN_IP, STUB_DNS_A, SmokeVM, _StubDnsServer
from .test_repo_install import (
    NETGATE_REPO_NAME,
    OURS_REPO_NAME,
    PKG_NAME,
    REPO_CONF,
    UPGRADE_REPO_DIR,
    build_guest_repo,
    read_compact_version,
    repo_priority,
    reversion_pkg,
    write_repo_conf,
)

pytestmark = [pytest.mark.smoke, pytest.mark.timeout(180)]

PROXY_PID_FILE = "/var/run/pfb_core.pid"  # the gateway: Core hosts it (#4303), the Outpost writes Core's pid
OUTPOST_PID_FILE = "/var/run/pfb_outpost.pid"  # daemon -p: the Outpost, which runs Core
DAEMON_PID_FILE = "/var/run/pfb_core_daemon.pid"  # its supervisor (daemon -P)
# the package's pfb-dns binaries, one directory per architecture
PAYLOAD_DIR = "/usr/local/pkg/pfblockerng/core/bin"
PROXY_LOG = h.PFB_DNS_PROXY_LOG
PROXY_RC = "/usr/local/etc/rc.d/pfb_core.sh"
SERVICE = "pfb_core"
CONFIG_XML = "/cf/conf/config.xml"
RESOLVER_LOG = "/var/log/resolver.log"
DNSBL_LOG = f"{h.CORE_LOGDIR}/dnsbl.log"
# on the guest: survives a dead test process and the reboot test (pfSense CE 2.9 empties /tmp at boot, CE 2.8 does not)
SNAPSHOT_FILE = "/var/tmp/pfb3515_cfg_snapshot.json"
CERT_GUEST = "/tmp/pfb3515_cert.pem"
CERT_CLIENT = "/tmp/pfb3515_ca.pem"

CFG_PFB_DNS = "installedpackages/pfblockerngdns/config/0"  # pfB-DNS section: node-local, but its enable syncs
CFG_PROXY = f"{CFG_PFB_DNS}/pfb_dns"
# pfB-DNS's own listener settings: the interface lists, whose emptiness (pfb_dns_interface first) marks them unseeded,
# and what the first turn-on seeds from the Resolver beside them.
LISTENER_LISTS = ("pfb_dns_interface", "pfb_dns_dot_interface", "pfb_dns_doh_interface", "pfb_dns_doq_interface")
LISTENER_KEYS = (*LISTENER_LISTS, "pfb_dns_dot", "pfb_dns_dot_port", "pfb_dns_sslcertref", "pfb_dns_name")
CFG_DNSBL = f"{h.CFG_DNSBL_SETTINGS}/pfb_dnsbl"
CFG_GROUP_POLICY = f"{h.CFG_DNSBL_SETTINGS}/pfb_gp"
CFG_GROUP_POLICY_LIST = f"{h.CFG_DNSBL_SETTINGS}/pfb_gp_bypass_list"
CFG_CLIENT_POLICIES = f"{h.CFG_DNSBL_SETTINGS}/pfb_client_policies"
CFG_FORWARDING = "unbound/forwarding"  # present ('') while the Resolver forwards to the System DNS server
OBSERVER_SCRIPT = "pfb_upstream_observer.py"  # an older version's Unbound python-script (#4303 removed it)

UPSTREAM_PORT = "5353"  # Unbound's loopback port for the proxy's PROXYv2 stream
PROXY_LINE = f"proxy-protocol-port: {UPSTREAM_PORT}"
MARKER = "# pfBlockerNG DNS proxy"  # first line of the block the toggle appends to Custom Options
MARKER_END = "# end pfBlockerNG DNS proxy"
CUSTOM_OPTIONS = "server:\nlog-queries: yes\n"
UNBOUND_EDNS_LINE = re.compile(r"^\s*edns-buffer-size:\s*(\d+)\s*$", re.MULTILINE)
# The keys pfB-DNS's move changes in the Unbound it runs (never in config.xml, #4303; the Listen Port is not among
# them), and the keys it leaves alone.
MOVED_KEYS = ("active_interface", "enablessl", "custom_options")
RESOLVER_KEYS = (*MOVED_KEYS, "port", "sslcertref", "tlsport")
ACCESS_LISTS = "/var/unbound/access_lists.conf"  # pfSense's generated auto-added `access-control` rows
LAN_V6_ADDR = h.IPV6_LOCAL_ADDR  # the address the module gives the LAN, so pfSense grants its /64 to clients
LAN_V6_ROW = f"access-control: {h.IPV6_LOCAL_SUBNET} allow"
DNS_PORTS = (53, 853, 5353, 5354)
CERT_NAME = "pfsense-3515.pfb.localdomain"
FEED_HEADER = "smoke3515"
POLICY_GROUP = "smoke3515kids"
FEED_FILE = "smoke_3515_dns_proxy.txt"
BYPASSED_ALIAS_IP = "192.168.1.12"  # a second LAN address on the client; on the bypass list
POLICY_ALIAS_IP = "192.168.1.13"  # a third one, with a Group Policy of its own
DONE = "PFB3515-DONE"

# What a python-module Unbound carries in unbound.conf (module-config + the python clause). Since #3770 DNSBL runs only
# in the pfB-DNS decider: with pfB-DNS off, unbound.conf has neither (a moved Resolver carries the observer).
MODULE_LINE = re.compile(r'^\s*module-config:\s*"\s*python\b', re.MULTILINE)
SCRIPT_LINE = re.compile(r"^\s*python-script\s*:", re.MULTILINE)
# python anywhere on the module-config line, wherever it stands in the chain, with or without a script line
PYTHON_IN_CHAIN = re.compile(r"^\s*module-config:.*\bpython\b", re.MULTILINE)
LAN_INTERFACE_DESCRIPTION = "LAN"  # the smoke box's LAN description, as the reply log's listener_interface names it


def _assert_no_python_module(conf: str, when: str) -> None:
    assert not PYTHON_IN_CHAIN.search(conf) and not SCRIPT_LINE.search(conf), (
        f"{when}: unbound.conf loads a python module:\n{conf}"
    )


# Everything the module touches outside pfBlockerNG's own reset, snapshotted whole and put back verbatim.
SNAPSHOT_PATHS = (
    *(f"unbound/{key}" for key in RESOLVER_KEYS),
    "cert",
    CFG_PROXY,
    CFG_DNSBL,
    CFG_GROUP_POLICY,
    CFG_GROUP_POLICY_LIST,
    CFG_CLIENT_POLICIES,
    f"{h.CFG_DNSBL_SETTINGS}/pfb_py_reply",
    *(h.dns_config_path(key) for key in LISTENER_KEYS),
)


def _say(message: str) -> None:
    print(f"[3515] {message}", flush=True)


@dataclass(frozen=True)
class Listener:
    command: str
    pid: int
    proto: str
    local: str

    @property
    def host(self) -> str:
        return self.local.rsplit(":", 1)[0]

    @property
    def port(self) -> int | None:
        """The port; None for a wildcard socket, which sockstat lists as `*:*`."""
        port = self.local.rsplit(":", 1)[1]
        return int(port) if port.isdigit() else None


@dataclass(frozen=True)
class State:
    """What the box shows at one moment; every field is read from the box, none from what the test did."""

    conf: str  # unbound.conf
    access_lists: str  # the generated access_lists.conf
    resolver: dict[str, str | None]  # config.xml unbound/<key>: the element's text, None when the element is absent
    unbound: str  # config.xml's `unbound` section but python_script, serialized: what pfSense regenerates Unbound from
    hook: str | None  # config.xml unbound/python_script: 'pfb_core' names the Resolver hook (#4303)
    listeners: list[Listener]
    ps: list[str]  # "pid user args" of the gateway: Core while it hosts pfB-DNS (#4303), its whole command line
    proxy_pid: int | None  # Core's pid while it hosts pfB-DNS, else None
    daemon_pid: int | None  # its supervisor's, likewise
    unbound_pid: int
    service: str  # 'running' | 'stopped' | 'missing': pfB-DNS runs (Core, from a script that carries the gateway)

    @property
    def moved(self) -> bool:
        """Unbound runs moved for pfB-DNS: the live unbound.conf carries our marked clause (config.xml never does)."""
        return MARKER in self.conf

    def unbound_dns(self) -> set[tuple[str, str]]:
        """(proto, local address) of the Unbound sockets on a DNS port: control sockets stay out of it."""
        return {(s.proto, s.local) for s in self.listeners if s.command == "unbound" and s.port in DNS_PORTS}

    def proxy_sockets(self) -> set[tuple[str, str]]:
        return {(s.proto, s.local) for s in self.listeners if self.proxy_pid and s.pid == self.proxy_pid}

    def ps_line(self, pid: int | None) -> str:
        return next((line for line in self.ps if pid is not None and line.split()[0] == str(pid)), "")


@dataclass(frozen=True)
class Names:
    blocked: str  # listed; the plain-query tests
    whitelisted: str  # listed; the whitelist-reload test
    group_policy: tuple[str, ...]  # listed; one per Group Policy round
    permitted: str  # listed; the Group Policy of 192.168.1.13 permits it
    denied: str  # listed only in a group of that policy
    opened: str  # listed, also for the policy; the user's Custom Source on Permit has it
    policy_listed: str  # listed; only the client of the policy asks for it
    firewall: str  # listed; only the firewall's own lookups ask for it
    dnsbl_off_client: str  # listed; only the DNSBL-off test asks for it, from the client
    dnsbl_off_firewall: str  # listed; only the DNSBL-off test asks for it, from the firewall
    boot_probe: str  # listed; only the early-boot probe asks for it


@dataclass(frozen=True)
class Rig:
    vm: SmokeVM
    client: SmokeVM
    names: Names
    before: State  # the Resolver with the toggle off (DNSBL is off with it): Unbound plain on 53 and 853
    baseline: dict[str, h.DnsAnswer]  # what the client got from that Resolver


# --------------------------------------------------------------------------- #
# Guest plumbing
# --------------------------------------------------------------------------- #


def _sh(vm: SmokeVM, script: str, *, timeout: float = 120.0) -> subprocess.CompletedProcess[str]:
    """Run a POSIX sh script on the guest, fed on stdin (the guest's login shell is tcsh)."""
    return subprocess.run(
        vm.ssh_argv("/bin/sh"), input=script, capture_output=True, text=True, timeout=timeout, check=False
    )


def _discard_own_feed_cache(vm: SmokeVM) -> None:
    """Remove the derived files of this module's own feed (`.orig`, the parsed lists, markers) and nothing else."""
    result = _sh(vm, f"rm -f {h.PFB_COREDBDIR}/dnsbl/{h.feed_stem(vm, 'dnsbl', FEED_HEADER)}.*")
    if result.returncode != 0:
        raise RuntimeError(f"discarding the {FEED_HEADER} feed cache failed: rc={result.returncode} {result.stderr!r}")


def _php_ok(vm: SmokeVM, snippet: str, what: str, *, timeout: float = 180.0) -> str:
    result = h.php_eval(vm, snippet + f"\necho {h._php_str(DONE)};", timeout=timeout)
    if result.returncode != 0 or DONE not in result.stdout:
        raise RuntimeError(f"{what} failed: rc={result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}")
    return result.stdout


def _snapshot_config(vm: SmokeVM) -> None:
    paths = ", ".join(h._php_str(p) for p in SNAPSHOT_PATHS)
    _php_ok(
        vm,
        f"$snap = array();\n"
        f"foreach (array({paths}) as $p) {{\n"
        "  $v = config_get_path($p, NULL);\n"
        "  $snap[$p] = array('present' => $v !== NULL, 'value' => $v);\n"
        "}\n"
        f"file_put_contents({h._php_str(SNAPSHOT_FILE)}, json_encode($snap));\n"
        f"chmod({h._php_str(SNAPSHOT_FILE)}, 0600);",
        "config snapshot",
    )


def _restore_config(vm: SmokeVM) -> None:
    # A redeploy's apply may still run (#4303): a restore written under it gives the apply a Resolver it did not move.
    # An apply that never ends still gets the restore, so that later modules start from the baseline; its error follows.
    try:
        h.wait_no_active_pfb_task(vm, timeout=180.0)
    finally:
        _php_ok(
            vm,
            f"$snap = json_decode(file_get_contents({h._php_str(SNAPSHOT_FILE)}), true);\n"
            "foreach ($snap as $p => $e) {\n"
            "  if ($e['present']) { config_set_path($p, $e['value']); } else { config_del_path($p); }\n"
            "}\n"
            "write_config('pfBlockerNG smoke: restore the config after the #3515 DNS proxy smoke');",
            "config restore",
        )


def _create_cert(vm: SmokeVM) -> str:
    """A self-signed server certificate in the config (the way pfb_create_dnsbl_cert() makes one); returns its refid."""
    out = h.php_eval(
        vm,
        "require_once('certs.inc');\n"
        "$cert = array();\n"
        "$cert['refid'] = uniqid();\n"
        "$cert['descr'] = 'pfBlockerNG 3515 DNS proxy smoke';\n"
        "$dn = array('organizationName' => 'pfBlockerNG 3515 smoke',"
        f" 'commonName' => {h._php_str(CERT_NAME)}, 'subjectAltName' => {h._php_str('DNS:' + CERT_NAME)});\n"
        "$old = error_reporting(0);\n"
        "$made = cert_create($cert, null, 2048, 398, $dn, 'self-signed', 'sha256');\n"
        "error_reporting($old);\n"
        "if (!$made) { echo '<<<FAILED>>>'; } else {\n"
        "  $all = config_get_path('cert', array());\n"
        "  $all[] = $cert;\n"
        "  config_set_path('cert', $all);\n"
        "  write_config('pfBlockerNG smoke: DoT certificate for the #3515 DNS proxy smoke');\n"
        f"  file_put_contents({h._php_str(CERT_GUEST)}, base64_decode($cert['crt']));\n"
        "  echo '<<<REFID>>>' . $cert['refid'] . '<<<END>>>';\n"
        "}",
        timeout=180.0,
    )
    match = re.search(r"<<<REFID>>>(\w+)<<<END>>>", out.stdout)
    if out.returncode != 0 or match is None:
        raise RuntimeError(f"cert_create failed: rc={out.returncode}\nstdout:\n{out.stdout}\nstderr:\n{out.stderr}")
    return match.group(1)


def _configure_resolver(vm: SmokeVM, refid: str) -> None:
    """Save the Resolver page the way an operator with DoT does: port and interfaces at their defaults, DoT on,
    queries logged, Custom Options in the `server:` form pfSense documents; then let Unbound pick it up. pfB-DNS's
    interface lists are emptied, so that its turn-on seeds its listener settings, certificate included, from this
    Resolver."""
    _php_ok(
        vm,
        "$u = config_get_path('unbound', array());\n"
        "unset($u['port'], $u['active_interface']);\n"
        "$u['enablessl'] = 'yes';\n"
        f"$u['sslcertref'] = {h._php_str(refid)};\n"
        f"$u['custom_options'] = {h._php_str(base64.b64encode(CUSTOM_OPTIONS.encode()).decode())};\n"
        "config_set_path('unbound', $u);\n"
        # pfB-DNS seeds its listener settings from the Resolver at the first turn-on, while pfb_dns_interface is empty:
        # a value an earlier rig left would keep the turn-on from taking this Resolver's certificate and interfaces
        f"$d = config_get_path({h._php_str(CFG_PFB_DNS)}, array());\n"
        f"foreach (array({', '.join(h._php_str(key) for key in LISTENER_LISTS)}) as $k) {{ $d[$k] = ''; }}\n"
        f"$d['pfb_dns_name'] = {h._php_str(CERT_NAME)};\n"
        f"config_set_path({h._php_str(CFG_PFB_DNS)}, $d);\n"
        f"config_del_path({h._php_str(h.dns_config_path('pfb_dns_dot'))});\n"
        f"config_del_path({h._php_str(h.dns_config_path('pfb_dns_dot_port'))});\n"
        "write_config('pfBlockerNG smoke: Resolver DoT and log-queries for the #3515 smoke');\n"
        "services_unbound_configure();",
        "Resolver settings",
    )
    h.wait_unbound_ready(vm)


def _configure_group_policy(vm: SmokeVM, names: Names) -> None:
    """The client's alias address as the one bypassed address, and a Group Policy for its third one, which permits and
    denies a name with the Custom Sources of a DNSBL group that only it uses."""
    own = h.policy_group_php(POLICY_GROUP, [("Permit", [names.permitted]), ("Deny", [names.denied])])
    bypass = h._b64_textarea([BYPASSED_ALIAS_IP])
    _php_ok(
        vm,
        f"$d = config_get_path({h._php_str(h.CFG_DNSBL_SETTINGS)}, array());\n"
        "$d['pfb_gp'] = 'on';\n"
        f"$d['pfb_gp_bypass_list'] = {h._php_str(bypass)};\n"
        f"config_set_path({h._php_str(h.CFG_DNSBL_SETTINGS)}, $d);\n"
        "write_config('pfBlockerNG smoke: Group Policy bypass list for the #3515 smoke');\n"
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n"
        # As the page's administrator: PfbConfig::write() refuses a caller without a web session
        "if (!function_exists('isAllowedPage')) { function isAllowedPage($page) { return TRUE; } }\n"
        f"$no = pfb_policy_user_group_save(['name' => 'Kids', 'networks' => '{POLICY_ALIAS_IP}']);\n"
        f"{own}"
        "$group = array_column(pfb_core_policy_clients_settings()['userGroups'], 'id', 'name')['Kids'] ?? '';\n"
        "$post = ['name' => 'Kids', 'enabled' => 'on', 'userGroups' => [$group], 'top1mCount' => '1000',\n"
        "    'logging' => 'disabled_log'] + array_fill_keys(array_keys(pfb_policy_features()), 'fallthrough');\n"
        f"$post += ['dnsblGroups' => ['{FEED_HEADER}', '{POLICY_GROUP}']];\n"
        "$no = array_merge($no, pfb_policy_save($post));\n"
        "if ($no) { throw new Exception(implode('; ', $no)); }",
        "Group Policy settings",
    )


def _set_proxy_toggle(vm: SmokeVM, on: bool) -> None:
    """The pfB-DNS form's save, minus the page: the registered toggle token, 'on' or the empty Off token."""
    _php_ok(
        vm,
        f"config_set_path({h._php_str(CFG_PROXY)}, {h._php_str('on' if on else '')});\n"
        f"write_config('pfBlockerNG smoke: pfB-DNS toggle {'on' if on else 'off'}');",
        "pfB-DNS toggle",
    )


def _set_dnsbl(vm: SmokeVM, on: bool) -> None:
    """The DNSBL tab's enable checkbox, minus the page: the registered toggle token, 'on' or the empty Off token."""
    _php_ok(
        vm,
        f"config_set_path({h._php_str(CFG_DNSBL)}, {h._php_str('on' if on else '')});\n"
        f"write_config('pfBlockerNG smoke: DNSBL {'on' if on else 'off'} for the #3515 smoke');",
        "DNSBL toggle",
    )


def _config_xml(vm: SmokeVM) -> ET.Element:
    result = vm.ssh("cat", CONFIG_XML)
    if result.returncode != 0:
        raise RuntimeError(f"cannot read {CONFIG_XML}: rc={result.returncode} {result.stderr!r}")
    return ET.fromstring(result.stdout)


def _xml_text(root: ET.Element, path: str) -> str | None:
    element = root.find(path)
    return None if element is None else (element.text or "")


def _listeners(vm: SmokeVM, *, connected: bool = False) -> list[Listener]:
    """Every socket `sockstat -46lw` shows: USER COMMAND PID FD PROTO LOCAL FOREIGN.

    FreeBSD 16 cuts a long local address at 21 columns unless `-w` widens the columns. It also brackets an IPv6 local
    address (``[::1]:53``); the listener keeps it bare (``::1:53``), as IPv4 does.

    `connected` adds the connected sockets (`-46w`): `nc -u -l` connect()s to its first sender, and `-l` then skips it
    though it still holds the port.
    """
    flags = "-46w" if connected else "-46lw"
    rows = (line.split() for line in vm.ssh(f"sockstat {flags}").stdout.splitlines()[1:])
    return [
        Listener(row[1], int(row[2]), row[4], re.sub(r"^\[(.+)\]:", r"\1:", row[5]))
        for row in rows
        if len(row) >= 6 and row[2].isdigit()
    ]


def _pid_file(vm: SmokeVM, path: str) -> int | None:
    result = vm.ssh("cat", path)
    text = result.stdout.strip()
    return int(text) if result.returncode == 0 and text.isdigit() else None


def _service_status(vm: SmokeVM) -> str:
    """Status > Services' verdict on the package service: the XML's own status command decides."""
    out = h.php_eval(
        vm,
        "require_once('service-utils.inc');\n"
        "$verdict = 'missing';\n"
        # a removed package has no include, and no service either
        "if (is_readable('/usr/local/pkg/pfblockerng/pfblockerng.inc')) {\n"
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n"
        "foreach (get_services() as $s) {\n"
        f"  if (($s['name'] ?? '') === {h._php_str(SERVICE)}) {{\n"
        # Core hosts pfB-DNS (#4303): it runs while Core's gateway has its ready file
        "    $verdict = get_service_status($s) && pfb_dns_proxy_running() ? 'running' : 'stopped';\n"
        "  }\n"
        "}\n"
        "}\n"
        "echo '<<<SVC>>>' . $verdict . '<<<END>>>';",
    )
    match = re.search(r"<<<SVC>>>(\w+)<<<END>>>", out.stdout)
    if out.returncode != 0 or match is None:
        raise RuntimeError(f"service status failed: rc={out.returncode}\nstdout:\n{out.stdout}\nstderr:\n{out.stderr}")
    return match.group(1)


def _applied(vm: SmokeVM) -> dict | None:
    """pfB-DNS's applied status as pfb_dns_proxy_applied_status() reads it (#4303: Core configures pfB-DNS from its
    settings, so the status, not a command line, says what it serves); None while Core does not serve it."""
    if _pid_file(vm, PROXY_PID_FILE) is None:
        return None
    out = h.php_eval(
        vm,
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n"
        "$s = pfb_dns_proxy_running() ? pfb_dns_proxy_applied_status() : NULL;\n"
        "echo '<<<DNS>>>' . json_encode($s) . '<<<END>>>';",
    )
    match = re.search(r"<<<DNS>>>(.*?)<<<END>>>", out.stdout, re.DOTALL)
    if out.returncode != 0 or match is None:
        raise RuntimeError(f"pfB-DNS state failed: rc={out.returncode}\nstdout:\n{out.stdout}\nstderr:\n{out.stderr}")
    return json.loads(match.group(1))


def _gateway_command(vm: SmokeVM) -> str:
    """'pfb-core' while Core serves pfB-DNS, '' when it does not: the ps line's label."""
    return "pfb-core" if _applied(vm) is not None else ""


def _capture(vm: SmokeVM) -> State:
    root = _config_xml(vm)
    section = root.find("unbound")
    hook = _xml_text(root, "unbound/python_script")
    if section is not None:
        if (script := section.find("python_script")) is not None:
            section.remove(script)
        ET.indent(section)  # the removal leaves its whitespace behind: an empty slot the apply wrote is no change
    # Core hosts pfB-DNS (#4303): its pids are the gateway's while Core runs from a script that carries the gateway
    core_pid = _pid_file(vm, PROXY_PID_FILE)
    argv = _gateway_command(vm)
    gateway = argv != ""
    proxy_pid, daemon_pid = (core_pid, _pid_file(vm, DAEMON_PID_FILE)) if gateway else (None, None)
    ps = []
    if proxy_pid is not None:
        user = vm.ssh(f"ps -o user= -p {proxy_pid}").stdout.strip()
        ps.append(f"{proxy_pid} {user} {argv}")
    return State(
        conf=vm.ssh("cat", h.UNBOUND_CONF).stdout,
        access_lists=vm.ssh("cat", ACCESS_LISTS).stdout,
        resolver={key: _xml_text(root, f"unbound/{key}") for key in RESOLVER_KEYS},
        unbound="" if section is None else ET.tostring(section, encoding="unicode"),
        hook=hook,
        listeners=_listeners(vm),
        ps=ps,
        proxy_pid=proxy_pid,
        daemon_pid=daemon_pid,
        unbound_pid=h.unbound_pid(vm),
        service=_service_status(vm),
    )


def _proxy_log(vm: SmokeVM, lines: int = 60) -> str:
    return vm.ssh(f"tail -n {lines} {PROXY_LOG} 2>&1").stdout


def _force_stop_proxy(vm: SmokeVM, *, core_back: bool = True) -> None:
    """Best-effort cleanup for a run that died with the proxy up: the service stop, then the pids, then the files.

    Core hosts the proxy (#4303), so this stops Core; with `core_back` its rc script starts it again (serving pfB-DNS
    while the Resolver is moved) and its API is awaited: Core runs every Update, so no later apply runs without it.
    """
    _sh(
        vm,
        f"[ -x {PROXY_RC} ] && {PROXY_RC} stop\n"
        f"for f in {DAEMON_PID_FILE} {OUTPOST_PID_FILE} {PROXY_PID_FILE}; do\n"
        "  [ -f $f ] && kill -KILL $(cat $f) 2>/dev/null\n"
        "done\n"
        # a supervisor no pidfile names (a lost start race) would respawn the child
        "pkill -KILL -f 'daemon: pfb_cor[e]'\n"
        "pkill -KILL -f 'core/bin/pfb-outpost --socke[t]'\n"
        "pkill -KILL -f 'core/bin/pfb-core --link-f[d]'\n"
        f"rm -f {DAEMON_PID_FILE} {OUTPOST_PID_FILE} {PROXY_PID_FILE}\n",
    )
    if core_back:
        started = _sh(vm, f"{PROXY_RC} start")
        assert started.returncode == 0, (
            f"{PROXY_RC} start: rc={started.returncode} {started.stdout!r} {started.stderr!r}"
        )
        h.wait_core_api(vm)


def _require_payload(vm: SmokeVM) -> None:
    """The installed package ships its pfb-core: pfB-DNS has no other front end, so nothing below can
    run without it (a package without it fails here, not with a proxy that never becomes ready)."""
    result = _sh(vm, f"ls {PAYLOAD_DIR}/pfb-core")
    assert result.returncode == 0 and result.stdout.strip(), f"the package installed no pfb-core under {PAYLOAD_DIR}"


# --------------------------------------------------------------------------- #
# Queries and the logs that show who asked
# --------------------------------------------------------------------------- #


def _query(
    client: SmokeVM,
    name: str,
    *,
    tcp: bool = False,
    dot: bool = False,
    source: str | None = None,
    server: str = PFSENSE_LAN_IP,
    patience: int = 5,
) -> tuple[h.DnsAnswer, str]:
    """dig from the LAN client at pfSense's LAN IP; returns the parsed answer and dig's full output."""
    args = ["dig", "+tries=1", f"+time={patience}"]
    if source:
        args += ["-b", source]
    if tcp:
        args.append("+tcp")
    if dot:
        # +tls-ca makes dig verify the server against the Resolver's own certificate, not just talk TLS.
        args += ["+tls", f"+tls-ca={CERT_CLIENT}", f"+tls-hostname={CERT_NAME}"]
    args += ["A", name, f"@{server}"]
    result = client.ssh(shlex.join(args) + " 2>&1", timeout=35.0 + patience)
    return h._parse_dig(result.stdout, "A"), result.stdout


def _unbound_clients(vm: SmokeVM, name: str) -> list[str]:
    """The client address Unbound's query log names, for each logged query of `name`."""
    lines = vm.ssh("grep", "-F", "--", name, RESOLVER_LOG).stdout.splitlines()
    pattern = re.compile(rf"info:\s+(\S+)\s+{re.escape(name)}\.?\s+\S+\s+IN\b")
    return [m.group(1) for m in (pattern.search(line) for line in lines) if m]


def _wait_unbound_logged(vm: SmokeVM, name: str) -> list[str]:
    try:
        h.wait_until(lambda: bool(_unbound_clients(vm, name)), timeout=30.0, interval=2.0)
    except RuntimeError as exc:
        grep = vm.ssh(f"grep -F -- {shlex.quote(name)} {RESOLVER_LOG} 2>&1; tail -n 15 {RESOLVER_LOG} 2>&1").stdout
        logging = vm.ssh(f"grep -E 'log-|logfile|use-syslog|verbosity|proxy' {h.UNBOUND_CONF}").stdout
        raise RuntimeError(
            f"{exc}\n{RESOLVER_LOG} has no query line for {name}.\nmatching and last lines:\n{grep}\n"
            f"logging conf:\n{logging}"
        ) from exc
    return _unbound_clients(vm, name)


def _dnsbl_rows(vm: SmokeVM, name: str) -> list[list[str]]:
    """DNSBL rows retain the query type before the appended original-client transport."""
    return [row for row in csv.reader(io.StringIO(h.read_log_file(vm, DNSBL_LOG))) if row[2:3] == [name]]


def _wait_dnsbl_row(vm: SmokeVM, name: str) -> None:
    try:
        h.wait_until(lambda: bool(_dnsbl_rows(vm, name)), timeout=30.0)
    except RuntimeError as exc:
        raise RuntimeError(f"{exc}\ndnsbl.log gained no row for {name}:\n{_proxy_log(vm)}") from exc


def _assert_answered_by_upstream(rig: Rig, name: str, answer: h.DnsAnswer, raw: str, how: str) -> None:
    assert h.resolves_to(answer, STUB_DNS_A), f"{how}: {name} expected the upstream's {STUB_DNS_A}, got {answer}\n{raw}"
    clients = _wait_unbound_logged(rig.vm, name)
    assert clients == [CLIENT_LAN_IP], (
        f"{how}: Unbound's query log for {name} should name the client {CLIENT_LAN_IP} (PROXYv2), got {clients}"
    )


# --------------------------------------------------------------------------- #
# The toggle, applied the way the Settings page applies it
# --------------------------------------------------------------------------- #


def _diagnostics(vm: SmokeVM) -> str:
    state = _capture(vm)
    return (
        f"proxy log:\n{_proxy_log(vm)}\n"
        f"ps: {state.ps}\nservice: {state.service}\nUnbound moved: {state.moved}\n"
        f"resolver keys: {state.resolver}\n"
        f"unbound sockets: {sorted(state.unbound_dns())}\nproxy sockets: {sorted(state.proxy_sockets())}\n"
        f"pfblockerng.log tail:\n{vm.ssh(f'tail -n 40 {h.PFB_LOG} 2>&1').stdout}"
    )


def _serve_saved_dns(vm: SmokeVM) -> None:
    """What the DNS > General save does once config.xml holds its settings (#4798): the Update has no pfB-DNS step.

    The Resolver VIPs, advertisements and hook, Core's rc script and the certificate file follow config.xml, and Core is
    told.
    """
    _php_ok(
        vm,
        STATUS_BOOTSTRAP
        + " pfb_dns_listen_vips_upkeep(); pfb_dns_resolver_hook_write(); pfb_global();\n"
        + "if (pfb_dns_proxy_unbound_serves() || pfb_dns_proxy_standalone_serves())\n"
        + "{ pfb_dns_proxy_ensure_running(); }\n"
        + "else { pfb_core_service(); pfb_core_settings_changed(NULL, TRUE); }",
        "pfB-DNS's service step",
    )


def _apply(vm: SmokeVM) -> None:
    """A DNS > General save's apply: pfB-DNS's service step, then the Update (scope=dnsbl); then wait for Unbound."""
    _serve_saved_dns(vm)
    h.reload(vm, "updatednsbl")


def _unbound_conf_report(vm: SmokeVM) -> str:
    """Why Unbound would not start: its own config check, and the lines around the error."""
    # from Unbound's directory: the check opens a relative python-script from the working directory, as Unbound's chdir
    # makes it do
    check = vm.ssh(f"cd /var/unbound && /usr/local/sbin/unbound-checkconf {h.UNBOUND_CONF} 2>&1").stdout
    numbered = vm.ssh(f"cat -n {h.UNBOUND_CONF} | sed -n '85,130p'").stdout
    return f"unbound-checkconf:\n{check}\nunbound.conf lines 85-130:\n{numbered}"


def _wait_proxy_serves(rig: Rig) -> None:
    """Poll until the LAN client gets the VIP for a listed name: the proxy booted its module and loaded the feed."""

    def serves() -> bool:
        answer, _ = _query(rig.client, rig.names.blocked)
        return h.is_null_ip(answer)

    try:
        h.wait_until(serves, timeout=240.0, interval=3.0)
    except RuntimeError as exc:
        raise RuntimeError(f"{exc}\n{_diagnostics(rig.vm)}") from exc


def _toggle_on(rig: Rig) -> None:
    _set_proxy_toggle(rig.vm, True)
    try:
        _apply(rig.vm)
    except RuntimeError as exc:
        raise RuntimeError(f"{exc}\n{_unbound_conf_report(rig.vm)}") from exc
    _wait_proxy_serves(rig)


def _is_on(state: State) -> bool:
    return state.service == "running" and state.moved


# --------------------------------------------------------------------------- #
# The fixtures
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module")
def rig(smoke_vm: SmokeVM, client_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[Rig]:
    """Deploy the package, a DNSBL feed, DoT and Group Policy; apply once with the toggle off; undo it in `finally`."""
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    vm = smoke_vm
    h.deploy(vm)
    h.use_system_dns_upstream(vm)  # Unbound forwards to the stub upstream; nothing needs the internet
    h.assert_link_health(client_vm, vm, control_name=h.unique_domain())
    names = Names(
        blocked=h.unique_domain("blocked"),
        whitelisted=h.unique_domain("whitelisted"),
        group_policy=tuple(h.unique_domain("gp") for _ in range(3)),
        permitted=h.unique_domain("permitted"),
        denied=h.unique_domain("denied"),
        opened=h.unique_domain("opened"),
        policy_listed=h.unique_domain("policylisted"),
        firewall=h.unique_domain("firewall"),
        dnsbl_off_client=h.unique_domain("dnsbloff"),
        dnsbl_off_firewall=h.unique_domain("dnsbloff-fw"),
        boot_probe=h.unique_domain("bootprobe-listed"),
    )
    listed = (
        names.blocked,
        names.whitelisted,
        names.firewall,
        names.dnsbl_off_client,
        names.dnsbl_off_firewall,
        names.boot_probe,
        *names.group_policy,
        names.permitted,
        names.opened,
        names.policy_listed,
    )
    feed_url = h.write_local_feed(vm, FEED_FILE, "".join(f"{name}\n" for name in listed))
    _snapshot_config(vm)
    lan_v6_prior: dict[str, str] | None = None
    try:
        _require_payload(vm)
        lan_v6_prior = h.set_interface_ipv6(vm, h.IPV6_LOCAL_IFACE, LAN_V6_ADDR, h.IPV6_LOCAL_BITS)
        refid = _create_cert(vm)
        pem = _sh(vm, f"cat {CERT_GUEST}").stdout
        trusted = subprocess.run(
            client_vm.ssh_argv("tee", CERT_CLIENT), input=pem, capture_output=True, text=True, timeout=30, check=False
        )
        assert trusted.returncode == 0, f"copying the certificate to the client failed: {trusted.stderr!r}"
        _configure_resolver(vm, refid)
        h.inject(
            vm, h.DnsblCase(aliasname=FEED_HEADER, feed_url=feed_url, header=FEED_HEADER, whitelist=[names.opened])
        )
        # inject turns pfB-DNS on with DNSBL; this module starts from pfB-DNS off and toggles it itself
        _set_proxy_toggle(vm, False)
        # A package delete drops the manifest, so the next apply reuses a cached `.orig` of the module that ran
        # before and ignores the feed offered now: start from this module's own cache, then force the re-read.
        _discard_own_feed_cache(vm)
        h.force_dnsbl_refetch(vm, FEED_HEADER)
        h.reload(vm, "update")
        _configure_group_policy(vm, names)
        _apply(vm)  # toggle off: DNSBL is off with it (#3770), Unbound runs plain
        before = _capture(vm)
        baseline = {
            "blocked": _query(client_vm, names.blocked)[0],
            "allowed": _query(client_vm, h.unique_domain("baseline"))[0],
            "blocked_dot": _query(client_vm, names.blocked, dot=True)[0],
        }
        # An invalid setup fails here at once, not as a 240 s `_wait_proxy_serves` timeout in every toggle test.
        assert h.resolves_to(baseline["blocked"], STUB_DNS_A), (
            f"baseline: {names.blocked} should get the upstream's {STUB_DNS_A} with pfB-DNS off: {baseline['blocked']}"
        )
        yield Rig(vm, client_vm, names, before, baseline)
    finally:
        try:
            try:
                # config.xml first: while pfB-DNS is stored on, every regeneration moves Unbound (#4672)
                try:
                    _restore_config(vm)
                finally:
                    try:
                        _force_stop_proxy(vm)
                    finally:
                        _say("proxy log:\n" + _proxy_log(vm, 80))
            finally:  # the Resolver runs as restored even when the restore's wait failed; its error follows
                _php_ok(vm, "services_unbound_configure();", "services_unbound_configure (restore)")
                h.wait_unbound_ready(vm)
            on53 = {s.local for s in _listeners(vm) if s.command == "unbound" and s.port == 53}
            assert on53, f"Unbound is not back on port 53 after the restore: {_listeners(vm)}"
        finally:
            if lan_v6_prior is not None:
                h.restore_interface_ipv6(vm, h.IPV6_LOCAL_IFACE, lan_v6_prior)
            _sh(vm, f"rm -f {SNAPSHOT_FILE} {CERT_GUEST}")
            client_vm.ssh(f"rm -f {CERT_CLIENT}")
            h.collect_host_diagnostics(vm)


@pytest.fixture
def proxy_on(rig: Rig) -> State:
    """The box with the toggle on (applied now if an earlier test left it off), as it is when the test starts."""
    state = _capture(rig.vm)
    if not _is_on(state):
        _toggle_on(rig)
        state = _capture(rig.vm)
    return state


# --------------------------------------------------------------------------- #
# Before the toggle: the baseline every "not any more" is measured against
# --------------------------------------------------------------------------- #


def test_before_the_toggle_unbound_runs_plain_on_53_and_853_and_blocks_nothing(rig: Rig) -> None:
    """With the toggle off, DNSBL is off too (#3770): the Resolver is untouched and Unbound runs no python module.

    Given the Resolver at its defaults with DoT on, DNSBL configured on, and the toggle off,
    Then unbound.conf has no python module and no clause of ours, Unbound listens on 53 and 853 (not 5353), the
      Resolver keys are as the admin saved them, and no proxy runs; the client's blocked / allowed / DoT queries all
      get the upstream's answer: a listed name is not blocked.
    """
    before = rig.before
    _assert_no_python_module(before.conf, "toggle off")
    _say(f"Unbound DNS sockets, toggle off: {sorted(before.unbound_dns())}")
    ports = {int(local.rsplit(":", 1)[1]) for _, local in before.unbound_dns()}
    assert {53, 853} <= ports and 5353 not in ports, f"Unbound DNS sockets: {sorted(before.unbound_dns())}"
    assert before.resolver["port"] is None and before.resolver["active_interface"] is None, before.resolver
    assert before.resolver["enablessl"] == "yes" and before.resolver["sslcertref"], before.resolver
    assert not before.moved and before.ps == [] and before.proxy_pid is None and before.service == "stopped", before
    assert h.resolves_to(rig.baseline["blocked"], STUB_DNS_A), f"baseline blocked name: {rig.baseline['blocked']}"
    assert h.resolves_to(rig.baseline["allowed"], STUB_DNS_A), f"baseline allowed name: {rig.baseline['allowed']}"
    assert h.resolves_to(rig.baseline["blocked_dot"], STUB_DNS_A), (
        f"baseline blocked name over DoT: {rig.baseline['blocked_dot']}"
    )


# --------------------------------------------------------------------------- #
# Toggle on + apply: what the box looks like
# --------------------------------------------------------------------------- #


def _lines(text: str) -> list[str]:
    """The stripped lines of a config text (pfSense writes its access-control rows with a trailing space)."""
    return [line.strip() for line in text.splitlines()]


def test_toggle_on_moves_the_running_resolver_and_leaves_config_xml_as_the_admin_saved_it(
    rig: Rig, proxy_on: State
) -> None:
    """pfB-DNS moves the Resolver in the Unbound it runs, never in config.xml (#4303).

    Given the Resolver with port and active_interface absent, DoT on, and Custom Options starting `server:`,
    When the toggle is on and applied and pfB-DNS serves,
    Then config.xml's whole `unbound` section is byte for byte what it was before the toggle (active_interface,
      enablessl, custom_options and the Listen Port among it) but python_script, which names the Resolver hook;
      And the live unbound.conf carries the admin's Custom Options first and our marked `server:` clause last
      (loopback 5353 listeners, the PROXYv2 port, and the include of the grants pfSense writes for pfB-DNS), and
      Unbound advertises the EDNS size it did before the move.
    """
    state, before = proxy_on, rig.before
    assert state.unbound == before.unbound, (
        f"config.xml's unbound section changed with the toggle:\n{state.unbound}\nbefore:\n{before.unbound}"
    )
    assert state.hook == "pfb_core", f"python_script {state.hook!r}: the Resolver hook is not named"
    assert state.resolver == before.resolver, f"Resolver keys:\n{state.resolver}\nbefore:\n{before.resolver}"
    lines = _lines(state.conf)
    assert MARKER in lines and MARKER_END in lines, f"our clause is not in unbound.conf:\n{state.conf}"
    start, end = lines.index(MARKER), lines.index(MARKER_END)
    own = CUSTOM_OPTIONS.splitlines()
    assert lines[start - len(own) - 1 : start] == [*own, "server:"], (
        f"the admin's Custom Options then `server:` do not open our clause:\n{state.conf}"
    )
    # what the next takeover compares with (#4672): a regeneration is needed only when it changed
    assert lines[start + 1].startswith("# takeover {"), f"unbound.conf:\n{state.conf}"
    assert lines[start + 2 : start + 6] == [
        "port: 5354",
        f"interface: 127.0.0.1@{UPSTREAM_PORT}",
        f"interface: ::1@{UPSTREAM_PORT}",
        PROXY_LINE,
    ], f"unbound.conf:\n{state.conf}"
    assert lines[start + 6 : end] == [f"include: {PFB_ACCESS_LISTS}"], f"unbound.conf:\n{state.conf}"
    # pfSense's automatic size, which the hook takes over pfB-DNS's interfaces (the LAN, a 1500-byte link like every
    # one the Resolver had): the size Unbound advertised before the move (its last edns-buffer-size line), not 16316
    natives, moved = UNBOUND_EDNS_LINE.findall(before.conf), UNBOUND_EDNS_LINE.findall(state.conf)
    assert natives, f"before the move unbound.conf named no edns-buffer-size: {before.conf}"
    assert moved[-1:] == natives[-1:], f"unbound.conf:\n{state.conf}"


def test_toggle_on_leaves_unbound_on_loopback_5353_and_5354_only(rig: Rig, proxy_on: State) -> None:
    """Unbound moves off the Resolver's port onto loopback 5354 (plain) and 5353 (PROXYv2); the clause did it.

    Then unbound.conf has `port: 5354` in our marked clause and never `python-script: pfb_unbound.py` (nor the
      upstream observer #4303 removed); the Unbound DNS sockets are
      exactly loopback 5353 and 5354, IPv4 and IPv6, UDP and TCP, none on 53, 853 or any LAN address (loopback 53
      is the proxy's); And the running Unbound reports proxy-protocol-port 5353.
    """
    assert "pfb_unbound.py" not in proxy_on.conf, f"unbound.conf still loads pfb_unbound.py:\n{proxy_on.conf}"
    assert re.search(r"^port:\s*5354\s*$", proxy_on.conf, re.MULTILINE), (
        f"no `port: 5354` in unbound.conf:\n{proxy_on.conf}"
    )
    sockets = proxy_on.unbound_dns()
    _say(f"Unbound DNS sockets, toggle on: {sorted(sockets)}")
    wanted = {
        (f"{transport}{family}", f"{host}:{port}")
        for transport in ("udp", "tcp")
        for family, host in (("4", "127.0.0.1"), ("6", "::1"))
        for port in (5354, int(UPSTREAM_PORT))
    }
    assert wanted <= sockets, f"missing Unbound sockets: {sorted(wanted - sockets)}; has {sorted(sockets)}"
    stray = {(proto, local) for proto, local in sockets if not re.fullmatch(r"(127\.0\.0\.1|::1):(5353|5354)", local)}
    assert not stray, f"Unbound listens beyond loopback 5353 and 5354: {sorted(stray)} (all: {sorted(sockets)})"
    option = rig.vm.ssh(f"/usr/local/sbin/unbound-control -c {h.UNBOUND_CONF} get_option proxy-protocol-port 2>&1")
    assert option.stdout.strip() == UPSTREAM_PORT, f"unbound-control get_option proxy-protocol-port: {option.stdout!r}"


def _firewall_lookup(vm: SmokeVM, name: str) -> str:
    """What the firewall's OWN resolver (gethostbyname, i.e. /etc/resolv.conf) answers for `name`."""
    out = _php_ok(vm, f"echo 'FW=' . gethostbyname({h._php_str(name + '.')}) . ';';", "firewall lookup")
    match = re.search(r"FW=([^;]*);", out)
    assert match, f"no answer line in the firewall lookup output: {out!r}"
    return match.group(1)


PFB_ACCESS_LISTS = "/var/unbound/pfb/access_lists.conf"  # pfSense's rows for the interfaces pfB-DNS serves (#4303)


def test_the_lans_ipv6_grant_moves_from_pfsenses_access_list_into_the_one_pfsense_writes_for_pfb_dns(
    rig: Rig, proxy_on: State
) -> None:
    """With the Resolver on loopback pfSense stops granting the LAN's IPv6 subnet in its own access list; the list it
    writes for the interfaces pfB-DNS serves grants it instead (issue #4303).

    Given the LAN has a global IPv6 address (module setup), so pfSense grants its /64 with the Resolver on the LAN,
    When the toggle is on and applied,
    Then pfSense's generated access_lists.conf no longer has that row (the premise: without the other list IPv6
      clients relayed by the proxy would be REFUSED), pfB-DNS's marked clause in unbound.conf includes
      /var/unbound/pfb/access_lists.conf and carries no row of its own, and that file has the row.
    """
    assert LAN_V6_ROW in _lines(rig.before.access_lists), (
        f"premise: access_lists.conf with the toggle off:\n{rig.before.access_lists}"
    )
    assert LAN_V6_ROW not in _lines(proxy_on.access_lists), (
        f"access_lists.conf with the toggle on:\n{proxy_on.access_lists}"
    )
    conf = _lines(proxy_on.conf)
    clause = conf[conf.index(MARKER) : conf.index(MARKER_END)] if MARKER in conf and MARKER_END in conf else []
    assert f"include: {PFB_ACCESS_LISTS}" in clause, f"our clause does not include {PFB_ACCESS_LISTS}:\n{proxy_on.conf}"
    assert not [line for line in clause if line.startswith("access-control:")], f"our clause grants:\n{clause}"
    granted = _lines(rig.vm.ssh("cat", PFB_ACCESS_LISTS).stdout)
    assert LAN_V6_ROW in granted, f"{PFB_ACCESS_LISTS} does not grant the LAN's /64:\n{granted}"


# --------------------------------------------------------------------------- #
# Toggle on: queries from the LAN client
# --------------------------------------------------------------------------- #


def test_listed_name_gets_the_vip_and_a_feed_attributed_log_row(rig: Rig, proxy_on: State) -> None:
    """A listed name is answered by the proxy: VIP, a feed-attributed dnsbl.log row, no query at Unbound.

    Given a feed listing `blocked` and no dnsbl.log row for it yet,
    When the LAN client asks the proxy over UDP,
    Then it gets the DNSBL VIP and dnsbl.log gains a row naming the feed and the client,
      And Unbound's query log, which has an allowed query asked after it, gains no line for the listed name
      (the baseline queries asked before the toggle are in that log already: only new lines count).
    """
    rows_before = len(_dnsbl_rows(rig.vm, rig.names.blocked))
    unbound_lines_before = _unbound_clients(rig.vm, rig.names.blocked)
    answer, raw = _query(rig.client, rig.names.blocked)
    assert h.is_null_ip(answer), f"{rig.names.blocked}: expected {h.NULL_IP4}, got {answer}\n{raw}"
    try:
        h.wait_until(lambda: len(_dnsbl_rows(rig.vm, rig.names.blocked)) > rows_before, timeout=30.0)
    except RuntimeError as exc:
        raise RuntimeError(f"{exc}\ndnsbl.log gained no row for {rig.names.blocked}:\n{_proxy_log(rig.vm)}") from exc
    new_rows = _dnsbl_rows(rig.vm, rig.names.blocked)[rows_before:]
    assert {row[3] for row in new_rows} == {CLIENT_LAN_IP}, f"dnsbl.log client: expected {CLIENT_LAN_IP}: {new_rows}"
    assert {row[8] for row in new_rows} == {FEED_HEADER}, f"dnsbl.log feed: expected {FEED_HEADER}: {new_rows}"
    # Barrier: Unbound logs the allowed query after any earlier arrival of the listed one would have been logged.
    after = h.unique_domain("after")
    _assert_answered_by_upstream(rig, after, *_query(rig.client, after), how="UDP barrier")
    unbound_lines_after = _unbound_clients(rig.vm, rig.names.blocked)
    assert unbound_lines_after == unbound_lines_before, (
        f"Unbound logged {rig.names.blocked} for this query: {unbound_lines_before} -> {unbound_lines_after}"
    )


@contextlib.contextmanager
def _client_alias(client: SmokeVM, address: str) -> Iterator[None]:
    """`address` as a second LAN address of the client, so the proxy sees a second client."""
    rows = client.ssh("ip -o -4 addr show").stdout.splitlines()
    interface = next((row.split()[1] for row in rows if f" {CLIENT_LAN_IP}/" in row), None)
    assert interface, f"no client interface carries {CLIENT_LAN_IP}: {rows}"
    added = client.ssh(f"ip addr add {address}/24 dev {interface}")
    assert added.returncode == 0, f"cannot add {address} to {interface} on the client: {added.stderr!r}"
    try:
        yield
    finally:
        client.ssh(f"ip addr del {address}/24 dev {interface}")


def test_group_policy_bypassed_and_filtered_clients_asking_at_once_each_get_their_own_answer(
    rig: Rig, proxy_on: State
) -> None:
    """Issue #3508 through the live proxy: a Group Policy bypassed address and a filtered client share names.

    Given 192.168.1.12 on the Group Policy bypass list and 192.168.1.10 filtered, three listed names,
    When both clients ask for the same name at the same moment (the order they start in alternates per round),
    Then the filtered client always gets the VIP and the bypassed one always gets the upstream's answer;
      And dnsbl.log has rows for the filtered client only, and Unbound's log names the bypassed address only.
    """
    names = rig.names.group_policy
    with _client_alias(rig.client, BYPASSED_ALIAS_IP):
        for round_number, name in enumerate(names):
            jobs = [("bypassed", BYPASSED_ALIAS_IP), ("filtered", None)]
            if round_number % 2:
                jobs.reverse()
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = {label: pool.submit(_query, rig.client, name, source=source) for label, source in jobs}
                answers = {label: future.result() for label, future in futures.items()}
            filtered, filtered_raw = answers["filtered"]
            bypassed, bypassed_raw = answers["bypassed"]
            assert h.is_null_ip(filtered), f"{name}: filtered client expected the VIP, got {filtered}\n{filtered_raw}"
            assert h.resolves_to(bypassed, STUB_DNS_A), (
                f"{name}: bypassed client expected the upstream's {STUB_DNS_A}, got {bypassed}\n{bypassed_raw}"
            )
    for name in names:
        _wait_dnsbl_row(rig.vm, name)
        assert {row[3] for row in _dnsbl_rows(rig.vm, name)} == {CLIENT_LAN_IP}, _dnsbl_rows(rig.vm, name)
        assert _wait_unbound_logged(rig.vm, name) == [BYPASSED_ALIAS_IP], _unbound_clients(rig.vm, name)


def test_each_client_gets_what_its_own_group_policy_decides(rig: Rig, proxy_on: State) -> None:
    """Issue #1617: a listed name, and one that only a policy's group has, asked by a client under it and by another.

    Given a Group Policy for 192.168.1.13 that permits the listed name and denies the other,
    Then that client gets the upstream's address for the first and a block for the second, the other the reverse;
      And both get the address of a name that a feed group of the policy lists and the user's Custom Source permits;
      And dnsbl.log names the policy in its client's row and in no other.
    """
    names = rig.names
    policy = h._php_read_scalar(
        rig.vm,
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');",
        "array_column(pfb_core_policy_clients_settings()['policies'], 'id', 'name')['Kids']",
    )
    with _client_alias(rig.client, POLICY_ALIAS_IP):
        for name, source, blocked in (
            (names.permitted, POLICY_ALIAS_IP, False),
            (names.permitted, None, True),
            # issue #6096: the policy's own feed group lists it, and the user's whitelist in Baseline is stronger
            (names.opened, POLICY_ALIAS_IP, False),
            (names.opened, None, False),
            (names.policy_listed, POLICY_ALIAS_IP, True),
            (names.denied, None, False),
            (names.denied, POLICY_ALIAS_IP, True),  # blocked last: a stray row lands first
        ):
            answer, raw = _query(rig.client, name, source=source)
            as_decided = h.is_null_ip(answer) if blocked else h.resolves_to(answer, STUB_DNS_A)
            assert as_decided, f"{name} for {source or CLIENT_LAN_IP}, blocked {blocked}: got {answer}\n{raw}"
    for name, client, decided in (
        (names.permitted, CLIENT_LAN_IP, []),
        (names.policy_listed, POLICY_ALIAS_IP, [policy]),
        (names.denied, POLICY_ALIAS_IP, [policy]),
    ):
        _wait_dnsbl_row(rig.vm, name)
        rows = _dnsbl_rows(rig.vm, name)
        assert {row[3] for row in rows} == {client} and all(row[14:] == decided for row in rows), rows


def test_the_bypass_list_of_old_versions_is_a_group_policy_after_the_update(rig: Rig, proxy_on: State) -> None:
    """Issue #1617: once Core serves the policy that the list became, the list is empty and the policy is the first."""

    def state() -> dict:
        out = h._php_read_scalar(
            rig.vm,
            "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n$c = pfb_core_policy_clients_settings();",
            "json_encode(['list' => PfbConfig::read('dnsbl/pfb_gp_bypass_list'), 'policy' => $c['policies'][0],"
            " 'groups' => array_column($c['userGroups'], 'networks', 'id')])",
        )
        return json.loads(out)

    h.wait_until(
        lambda: base64.b64decode(state()["list"]).strip() == b"",
        timeout=60.0,
        interval=3.0,
        what="Core empties the bypass list once it serves the policy",
    )
    now = state()
    policy = now["policy"]
    assert policy["bypassAll"] and policy["enabled"], policy
    assert now["groups"][policy["userGroups"][0]["group"]] == [{"network": BYPASSED_ALIAS_IP}], now


# --------------------------------------------------------------------------- #
# Toggle on: the Alerts page's whitelist reload
# --------------------------------------------------------------------------- #


@pytest.mark.timeout(600)
def test_alerts_whitelist_apply_swaps_the_data_without_restarting_anything(rig: Rig, proxy_on: State) -> None:
    """Whitelisting a listed name the way the Alerts page does is a data swap: nothing restarts.

    Given a listed name the client gets the VIP for, and the proxy and Unbound pids,
    When it is added to the user's Custom Source on Permit and an apply Update runs,
    Then pfB-DNS reports the new generation, the proxy, its supervisor and Unbound keep their pids, and the client now
      gets the upstream's answer for the name.
    """
    vm, name = rig.vm, rig.names.whitelisted
    answer, raw = _query(rig.client, name)
    assert h.is_null_ip(answer), f"{name}: expected the VIP before the whitelist, got {answer}\n{raw}"
    pids = (proxy_on.proxy_pid, proxy_on.daemon_pid, h.unbound_pid(vm))
    applied = h.pfb_dns_applied(vm)
    try:
        h.set_source_text(vm, "dnsbl", "User_DNSBL_Whitelist", [rig.names.opened, name])
        h.apply_update(vm)
        h.wait_pfb_dns_swap(vm, since=applied)
        after = (_pid_file(vm, PROXY_PID_FILE), _pid_file(vm, DAEMON_PID_FILE), h.unbound_pid(vm))
        assert after == pids, f"pids (proxy, supervisor, unbound) changed across the swap: {pids} -> {after}"
        allowed, raw = _query(rig.client, name)
        assert h.resolves_to(allowed, STUB_DNS_A), f"{name} after the whitelist: {allowed}\n{raw}"
    finally:
        h.set_source_text(vm, "dnsbl", "User_DNSBL_Whitelist", [rig.names.opened])


# --------------------------------------------------------------------------- #
# pfB-DNS on, DNSBL off: the proxy only forwards
# --------------------------------------------------------------------------- #


def _wait_forwards(rig: Rig, name: str) -> None:
    """Poll until the LAN client gets the upstream's answer for a LISTED name: the proxy forwards and blocks nothing."""

    def forwards() -> bool:
        answer, _ = _query(rig.client, name)
        return h.resolves_to(answer, STUB_DNS_A)

    try:
        h.wait_until(forwards, timeout=240.0, interval=3.0)
    except RuntimeError as exc:
        raise RuntimeError(f"{exc}\n{_diagnostics(rig.vm)}") from exc


@contextlib.contextmanager
def _dnsbl_off(rig: Rig) -> Iterator[State]:
    """pfB-DNS stays on and DNSBL goes off (applied); DNSBL is turned back on and applied afterwards."""
    _set_dnsbl(rig.vm, False)
    try:
        _apply(rig.vm)
        _wait_forwards(rig, rig.names.dnsbl_off_client)
        yield _capture(rig.vm)
    finally:
        _set_dnsbl(rig.vm, True)
        _apply(rig.vm)
        _wait_proxy_serves(rig)


def test_pfb_dns_without_dnsbl_forwards_everything_and_blocks_nothing(rig: Rig, proxy_on: State) -> None:
    """pfB-DNS on + DNSBL off: the proxy takes the client port, boots no module and forwards every query.

    Given pfB-DNS on and DNSBL turned off and applied (the Resolver stays moved: pfB-DNS does not follow DNSBL),
    Then the proxy runs with `--no-module`; unbound.conf loads no python module (no pfb_unbound.py, no upstream
      observer: #4303); Unbound has no socket on 53, so the firewall's resolv.conf entry 127.0.0.1 is answered by the
      proxy;
      And a LISTED name is not blocked: the client gets the upstream's answer over UDP, TCP and DoT, Unbound's query
      log names the real client, and no DNSBL decision reaches dnsbl.log;
      And the firewall's own lookup of another listed name gets the upstream's answer, logged by Unbound as 127.0.0.1.
    """
    vm, client, names = rig.vm, rig.client, rig.names
    with _dnsbl_off(rig) as state:
        assert _is_on(state), f"pfB-DNS is not fronting the Resolver with DNSBL off: {state}"
        modes = _modes(vm)
        assert modes is not None and modes[0], f"pfB-DNS applied (no_module, reply_log) {modes!r}"
        _assert_no_python_module(state.conf, "pfB-DNS on, DNSBL off")
        on53 = sorted(local for _, local in state.unbound_dns() if local.endswith(":53"))
        assert not on53, f"Unbound still listens on 53: {on53}"

        for how, tcp, dot in (("UDP", False, False), ("TCP", True, False), ("DoT", False, True)):
            answer, raw = _query(client, names.dnsbl_off_client, tcp=tcp, dot=dot)
            assert h.resolves_to(answer, STUB_DNS_A), (
                f"{how}: listed {names.dnsbl_off_client} was blocked: {answer}\n{raw}"
            )
        clients = _wait_unbound_logged(vm, names.dnsbl_off_client)
        assert set(clients) == {CLIENT_LAN_IP}, f"Unbound's query log names {clients}, not the client {CLIENT_LAN_IP}"
        assert _dnsbl_rows(vm, names.dnsbl_off_client) == [], "DNSBL is off: dnsbl.log must gain no row"

        _php_ok(vm, "require_once('system.inc');\nsystem_resolvconf_generate();", "system_resolvconf_generate")
        resolv = vm.ssh("cat /etc/resolv.conf").stdout
        assert re.search(r"^nameserver\s+127\.0\.0\.1\s*$", resolv, re.MULTILINE), f"/etc/resolv.conf:\n{resolv}"
        firewall_answer = _firewall_lookup(vm, names.dnsbl_off_firewall)
        assert firewall_answer == STUB_DNS_A, (
            f"the firewall's lookup of the listed {names.dnsbl_off_firewall}: {firewall_answer!r}"
        )
        firewall_clients = _wait_unbound_logged(vm, names.dnsbl_off_firewall)
        assert set(firewall_clients) == {"127.0.0.1"}, f"Unbound's query log names {firewall_clients}, not 127.0.0.1"
        assert _dnsbl_rows(vm, names.dnsbl_off_firewall) == [], "DNSBL is off: dnsbl.log must gain no row"


# --------------------------------------------------------------------------- #
# DNS Reply Logging with DNSBL off: the one preference both DNS modes read, as the proxy's --reply-log
# --------------------------------------------------------------------------- #

CFG_REPLY_LOG = (
    f"{h.CFG_DNSBL_SETTINGS}/pfb_py_reply"  # the DNS General DNS Reply Logging: 'on', or the empty Off token
)
REPLY_LOG = f"{h.CORE_LOGDIR}/dns_reply.log"
UNIFIED_LOG = h.UNIFIED_LOG  # Core's copy of dns_reply.log rows: Reports and Stats read it


def _put_reply_logging(vm: SmokeVM, value: str | None) -> None:
    """The DNS General save of DNS Reply Logging, minus the page: 'on' or the empty Off token; None puts back an
    absent key."""
    path = h._php_str(CFG_REPLY_LOG)
    op = f"config_del_path({path});" if value is None else f"config_set_path({path}, {h._php_str(value)});"
    _php_ok(vm, f"{op}\nwrite_config('pfBlockerNG smoke: DNS Reply Logging');", "DNS Reply Logging preference")


def _modes(vm: SmokeVM) -> tuple[bool, bool] | None:
    """(no_module, reply_log) as pfB-DNS applies them, None while Core does not serve it."""
    status = _applied(vm)
    return None if status is None else (bool(status.get("no_module")), bool(status.get("reply_log")))


@contextlib.contextmanager
def _reply_logging(rig: Rig, on: bool) -> Iterator[tuple[bool, bool] | None]:
    """DNS Reply Logging set and applied (Core reconfigures pfB-DNS from its settings), yielding pfB-DNS's applied
    (no_module, reply_log); the preference as it was (absent stays absent) is put back and applied afterwards."""
    present, prior = h.config_get_state(rig.vm, CFG_REPLY_LOG)
    _put_reply_logging(rig.vm, "on" if on else "")
    try:
        _apply(rig.vm)
        try:
            h.wait_until(lambda: (_modes(rig.vm) or (False, False))[1] == on, timeout=90.0, interval=3.0)
        except RuntimeError as exc:
            raise RuntimeError(f"{exc}\nmodes: {_modes(rig.vm)!r}\n{_diagnostics(rig.vm)}") from exc
        yield _modes(rig.vm)
    finally:
        _put_reply_logging(rig.vm, prior if present else None)
        _apply(rig.vm)


def _reply_rows(vm: SmokeVM, name: str, path: str = REPLY_LOG) -> list[list[str]]:
    """The DNS-reply rows of `name` in dns_reply.log (or unified.log, same thirteen columns): DNS-reply, timestamp,
    type, orig_type, final_type, ttl, name, client, answer, geoip, transport, listener_ip, listener_interface."""
    rows = csv.reader(io.StringIO(h.read_log_file(vm, path)))
    return [row for row in rows if row[:1] == ["DNS-reply"] and row[6:7] == [name]]


def test_pfb_dns_without_dnsbl_logs_replies_for_the_client_only_while_dns_reply_logging_is_on(
    rig: Rig, proxy_on: State
) -> None:
    """pfB-DNS on + DNSBL off: DNS Reply Logging on gives Reports and Stats the client's replies; off writes nothing.

    Given pfB-DNS on and DNSBL off and applied, and DNS Reply Logging switched on and applied,
    Then pfB-DNS applies no DNSBL module and reply logging; a LAN client's query for a name nobody asked before is
      answered by the upstream, and dns_reply.log gains one row (type reply, A, A, a TTL, the name, the CLIENT's
      address, the upstream's answer) which Core copies into unified.log, the log of the Unified
      view; dnsbl.log gains none;
    When DNS Reply Logging is switched off and applied,
    Then pfB-DNS applies no reply logging, a second new name is answered the same way, and neither log has a row
      for it (checked after the answer and Unbound's own query log both name the query: the proxy had finished with it).
    """
    vm, client = rig.vm, rig.client
    logged, silent = h.unique_domain("replylog-on"), h.unique_domain("replylog-off")
    with _dnsbl_off(rig):
        with _reply_logging(rig, True) as modes:
            assert modes == (True, True), f"pfB-DNS applied (no_module, reply_log) {modes!r}"
            answer, raw = _query(client, logged)
            assert h.resolves_to(answer, STUB_DNS_A), f"{logged} was not answered by the upstream: {answer}\n{raw}"
            try:
                h.wait_until(lambda: bool(_reply_rows(vm, logged)), timeout=30.0)
            except RuntimeError as exc:
                raise RuntimeError(f"{exc}\ndns_reply.log gained no row for {logged}:\n{_proxy_log(vm)}") from exc
            [row] = _reply_rows(vm, logged)
            assert len(row) == 13 and row[10] == "UDP", row
            assert row[11:13] == [PFSENSE_LAN_IP, LAN_INTERFACE_DESCRIPTION], row
            assert row[2:5] == ["reply", "A", "A"] and row[5].isdigit(), f"row: {row}"
            assert row[6:9] == [logged, CLIENT_LAN_IP, STUB_DNS_A], f"row: {row}"
            try:
                h.wait_until(lambda: bool(_reply_rows(vm, logged, UNIFIED_LOG)), timeout=30.0)
            except RuntimeError as exc:
                raise RuntimeError(f"{exc}\nunified.log (Reports, Stats) gained no row for {logged}") from exc
            assert _reply_rows(vm, logged, UNIFIED_LOG) == [row], "unified.log keeps the row as it was written"
            assert _dnsbl_rows(vm, logged) == [], "DNSBL is off: dnsbl.log must gain no row"
        with _reply_logging(rig, False) as modes:
            assert modes == (True, False), f"pfB-DNS applied (no_module, reply_log) {modes!r}"
            answer, raw = _query(client, silent)
            assert h.resolves_to(answer, STUB_DNS_A), f"{silent} was not answered by the upstream: {answer}\n{raw}"
            assert set(_wait_unbound_logged(vm, silent)) == {CLIENT_LAN_IP}
            # Restarting with logging on and observing its later row drains the earlier silent query.
            with _reply_logging(rig, True):
                barrier = h.unique_domain("replylog-drain")
                answer, raw = _query(client, barrier)
                assert h.resolves_to(answer, STUB_DNS_A), f"logging barrier: {answer}\n{raw}"
                h.wait_until(lambda: bool(_reply_rows(vm, barrier, UNIFIED_LOG)), timeout=30.0)
                assert _reply_rows(vm, silent) == [], "DNS Reply Logging off: dns_reply.log must gain no row"
                assert _reply_rows(vm, silent, UNIFIED_LOG) == [], "nor may unified.log gain a row"
                assert _dnsbl_rows(vm, silent) == [], "DNSBL is off: dnsbl.log must gain no row"


# --------------------------------------------------------------------------- #
# The takeover: Unbound stays off port 53 while pfB-DNS is on (#4303, #4672)
# --------------------------------------------------------------------------- #

RESOLVER_NOTICE_ID = "pfBlockerNG DNS Resolver move"  # pfb_dns_resolver_move_notice(): a move that was refused
STOPPED_NOTICE_ID = "pfBlockerNG pfB-DNS stopped"  # PFB_DNS_STOPPED_NOTICE: the admin stopped the service
REFUSED_LINE = "port: 53"  # any `port:` line of the admin's refuses the move; this one keeps Unbound on 53
# the supervisor, the Outpost and Core at once: none of them gets to act on the others' end
KILL_ALL = (
    "pkill -KILL -f 'daemon: pfb_cor[e]'; pkill -KILL -f 'core/bin/pfb-outpost --socke[t]'; "
    "pkill -KILL -f 'core/bin/pfb-core --link-f[d]'"
)


def _restart_unbound_as_status_services_does(vm: SmokeVM) -> None:
    before = h.unbound_pid(vm)
    _php_ok(
        vm,
        "require_once('service-utils.inc'); require_once('services.inc'); service_control_restart('unbound', []);",
        "restart Unbound",
    )
    h.wait_unbound_ready(vm)
    assert h.unbound_pid(vm) != before, "premise: Unbound did not restart"


def _assert_port_53_is_silent(rig: Rig, proxy_on: State, when: str) -> None:
    """No pfB-DNS, Unbound moved on loopback as before, config.xml as the admin saved it, and no answer to a client."""
    state = _capture(rig.vm)
    assert state.proxy_pid is None and state.service == "stopped", f"{when}: pfB-DNS runs: {state.service} {state.ps}"
    assert state.moved, f"{when}: unbound.conf lost our clause:\n{state.conf}"
    assert state.unbound_dns() == proxy_on.unbound_dns(), (
        f"{when}: Unbound sockets {sorted(state.unbound_dns())}, while pfB-DNS served {sorted(proxy_on.unbound_dns())}"
    )
    assert state.unbound == proxy_on.unbound, f"{when}: config.xml changed:\n{state.unbound}"
    for name in (rig.names.blocked, h.unique_domain("silent")):
        answer, raw = _query(rig.client, name)
        assert answer == h.DnsAnswer("UNKNOWN", []), f"{when}: port 53 answered {name}: {answer}\n{raw}"


def _start_core_again(rig: Rig, proxy_on: State) -> None:
    vm = rig.vm
    started = _sh(vm, f"{PROXY_RC} start", timeout=180.0)
    assert started.returncode == 0, f"rc start failed: {started.stdout!r} {started.stderr!r}"
    h.wait_core_api(vm)
    _wait_proxy_serves(rig)
    taken = _capture(vm)
    assert _is_on(taken), f"Core's start did not serve port 53 again:\n{_diagnostics(vm)}"
    assert taken.unbound == proxy_on.unbound, f"Core's start changed config.xml:\n{taken.unbound}"


@pytest.mark.timeout(600)
def test_a_stopped_service_leaves_port_53_silent_with_a_notice_until_it_starts_again(rig: Rig, proxy_on: State) -> None:
    """The admin stops the service while pfB-DNS is on: no answer rather than an unfiltered one, and a notice (#4672).

    Given pfB-DNS serving (Unbound runs moved, config.xml as the admin saved it) and no notice about a stop,
    When the pfb_core service is stopped, and then Unbound is restarted from Status > Services,
    Then each time Unbound is on loopback only, a client's query gets no answer, and one notice says that pfB-DNS is
      stopped;
    When the service is started again,
    Then pfB-DNS serves and filters again, and the notice is gone.
    """
    vm = rig.vm
    assert _is_on(proxy_on), f"pfB-DNS is not serving with Unbound moved: {proxy_on}"
    assert _startup_notices(vm, STOPPED_NOTICE_ID) == [], "before: a notice about a stop"
    stopped = _sh(vm, f"{PROXY_RC} stop", timeout=180.0)
    assert stopped.returncode == 0, f"rc stop failed: {stopped.stdout!r} {stopped.stderr!r}"
    try:
        _assert_port_53_is_silent(rig, proxy_on, "after the stop")
        assert len(_startup_notices(vm, STOPPED_NOTICE_ID)) == 1, _startup_notices(vm, STOPPED_NOTICE_ID)
        _restart_unbound_as_status_services_does(vm)
        _assert_port_53_is_silent(rig, proxy_on, "after Unbound's restart")
    finally:
        _start_core_again(rig, proxy_on)
    assert _startup_notices(vm, STOPPED_NOTICE_ID) == [], "the notice outlived the start"


@pytest.mark.timeout(600)
def test_with_the_outpost_dead_a_restarted_unbound_stays_on_loopback(rig: Rig, proxy_on: State) -> None:
    """pfB-DNS is on and everything of Core's is dead: an Unbound restart resolves no blocked name (#4672).

    Given pfB-DNS serving,
    When the supervisor, the Outpost and Core are killed, and Unbound is restarted from Status > Services,
    Then Unbound is on loopback only and a client's query gets no answer;
    When the service is started,
    Then pfB-DNS serves and filters again.
    """
    vm = rig.vm
    assert _is_on(proxy_on), f"pfB-DNS is not serving with Unbound moved: {proxy_on}"
    try:
        _sh(vm, KILL_ALL)
        left = _sh(vm, "pgrep -fl 'pfb-outpost|pfb-core' | grep -v pgrep").stdout
        assert left == "", f"premise: Core's processes are dead: {left}"
        _restart_unbound_as_status_services_does(vm)
        _assert_port_53_is_silent(rig, proxy_on, "with the Outpost dead")
    finally:
        _start_core_again(rig, proxy_on)


@pytest.mark.timeout(600)
def test_a_query_sent_while_core_is_gone_is_answered_and_filtered(rig: Rig, proxy_on: State) -> None:
    """Core dies while pfB-DNS serves: its port stays with pfB-DNS, and the next Core answers what waited (#4986).

    Given pfB-DNS serving,
    When Core is killed, a client asks once for a listed name, and the Outpost, held still until that query waits in
    the socket, starts the next Core,
    Then the Outpost still holds port 53, that one query gets the VIP, and Unbound ran moved throughout.
    """
    vm = rig.vm
    assert _is_on(proxy_on), f"pfB-DNS is not serving with Unbound moved: {proxy_on}"
    pid, outpost = _pid_file(vm, PROXY_PID_FILE), _pid_file(vm, OUTPOST_PID_FILE)
    assert pid is not None and outpost is not None, f"Core {pid}, its Outpost {outpost}"
    with ThreadPoolExecutor(1) as pool:
        try:
            # a stopped Outpost reaps no Core: the dead one stays a zombie, which holds no socket
            held = _sh(
                vm,
                f"kill -STOP {outpost}; kill -KILL {pid}; until ps -o stat= -p {pid} | grep -q Z; do sleep 0.1; done; "
                "sockstat -46lw | grep -E '[:.]53 '",
            )
            asked = pool.submit(_query, rig.client, rig.names.blocked, patience=120)
            waits = "netstat -an -p udp | awk '$2 > 0 && $4 ~ /[.]53$/' | grep -q ."
            h.wait_until(lambda: _sh(vm, waits).returncode == 0, timeout=60.0, interval=0.5, what="the query to wait")
        finally:
            _sh(vm, f"kill -CONT {outpost}")
        answer, raw = asked.result()
    assert held.returncode == 0 and "pfb-outpos" in held.stdout, f"port 53 right after Core's exit: {held.stdout!r}"
    assert "unbound" not in held.stdout, f"Unbound took port 53:\n{held.stdout}"
    assert h.is_null_ip(answer), f"the query sent while no Core served: {answer}\n{raw}"
    after = _capture(vm)
    assert after.moved and after.proxy_pid != pid, f"after Core's exit: {after}"
    _wait_proxy_serves(rig)


SAFE_MODE_NOTICE_ID = "pfBlockerNG Core safe mode"


@pytest.mark.timeout(900)
def test_in_crash_loop_safe_mode_pfb_dns_keeps_serving_and_filtering(rig: Rig, proxy_on: State) -> None:
    """Core's safe mode keeps DNS filtered: the Outpost runs Core for pfB-DNS alone (#4986).

    Given pfB-DNS serving,
    When Core is killed until its crash budget is spent,
    Then the safe-mode notice is filed, the listed name is blocked again and an allowed one resolves, with Unbound moved
      throughout: each time the port comes back, pfB-DNS answers it;
    When safe mode is reset,
    Then Core runs with every part, pfB-DNS serves and the notice is gone.
    """
    vm = rig.vm
    reset = f"{PHP_BIN} -f /usr/local/pkg/pfblockerng/pfblockerng.inc core_reset"
    assert _is_on(proxy_on), f"pfB-DNS is not serving with Unbound moved: {proxy_on}"
    assert _sh(vm, reset, timeout=180.0).returncode == 0  # the exits of earlier tests are not this one's
    h.wait_core_api(vm)
    _wait_proxy_serves(rig)
    try:
        for exits in range(1, 6):
            pid = _pid_file(vm, PROXY_PID_FILE)
            assert pid is not None, f"exit {exits}: no Core to kill"
            assert _sh(vm, f"kill -KILL {pid}").returncode == 0, f"exit {exits}: Core {pid} could not be killed"

            def another_core(killed: int = pid) -> bool:
                return _pid_file(vm, PROXY_PID_FILE) not in (None, killed)

            h.wait_until(another_core, timeout=90.0, interval=1.0, what=f"Core started again after exit {exits}")
            assert _capture(vm).moved, f"exit {exits} gave Unbound port 53 back"
        h.wait_until(
            lambda: len(_startup_notices(vm, SAFE_MODE_NOTICE_ID)) == 1, timeout=60.0, what="the safe-mode notice"
        )
        _wait_proxy_serves(rig)
        command = _sh(vm, f"ps -o command= -p $(cat {PROXY_PID_FILE})").stdout
        assert " --dns-only" in command, f"Core does not run for DNS alone: {command!r}"
        allowed, raw = _query(rig.client, h.unique_domain("safemode"))
        assert h.resolves_to(allowed, STUB_DNS_A), f"an allowed name in safe mode: {allowed}\n{raw}"
    finally:
        ended = _sh(vm, reset, timeout=180.0)
        assert ended.returncode == 0, f"core_reset failed: {ended.stdout!r} {ended.stderr!r}"
        h.wait_core_api(vm)
        _wait_proxy_serves(rig)
    assert _startup_notices(vm, SAFE_MODE_NOTICE_ID) == [], "the reset left the safe-mode notice"


DNSBL_SNAPSHOT_NOTICE_ID = "pfBlockerNG DNSBL snapshot"
DNSBL_SNAPSHOT = f"{h.CORE_STATE_DIR}/dnsbl.snapshot"


@pytest.mark.timeout(900)
def test_a_damaged_dnsbl_gives_way_to_the_previous_one_and_then_to_servfail(rig: Rig, proxy_on: State) -> None:
    """A DNSBL that does not load is never an unfiltered answer (#4986).

    Given pfB-DNS serving, and a second Update, which keeps the DNSBL snapshot before its own,
    When the current snapshot is damaged and Core starts again,
    Then the listed name is still blocked, an allowed one resolves, and one notice names the previous snapshot;
    When the previous one is damaged too and Core starts again,
    Then a client gets SERVFAIL, the firewall itself still resolves, and the notice says so;
    When an Update runs,
    Then pfB-DNS serves and filters again, and the notice is gone.
    """
    vm = rig.vm
    assert _is_on(proxy_on), f"pfB-DNS is not serving with Unbound moved: {proxy_on}"
    h.apply_update(vm)
    _wait_proxy_serves(rig)
    kept = _sh(vm, f"ls {DNSBL_SNAPSHOT} {DNSBL_SNAPSHOT}.previous")
    assert kept.returncode == 0, f"before: no snapshot, or none before it: {kept.stderr}"
    assert _startup_notices(vm, DNSBL_SNAPSHOT_NOTICE_ID) == [], "before: a notice about the snapshot"

    def restart_with_damaged(path: str, says: str) -> None:
        restarted = _sh(vm, f"{PROXY_RC} stop && echo damaged > {path} && {PROXY_RC} start", timeout=240.0)
        assert restarted.returncode == 0, f"restart: {restarted.stdout!r} {restarted.stderr!r}"
        h.wait_core_api(vm)

        def told() -> bool:
            notices = _startup_notices(vm, DNSBL_SNAPSHOT_NOTICE_ID)
            return len(notices) == 1 and says in str(notices[0])

        h.wait_until(told, timeout=90.0, interval=2.0, what=f"a notice that says {says!r}")

    try:
        restart_with_damaged(DNSBL_SNAPSHOT, "previous DNSBL snapshot")
        _wait_proxy_serves(rig)
        allowed, raw = _query(rig.client, h.unique_domain("previous"))
        assert h.resolves_to(allowed, STUB_DNS_A), f"an allowed name with the previous snapshot: {allowed}\n{raw}"

        restart_with_damaged(f"{DNSBL_SNAPSHOT}.previous", "SERVFAIL")
        for name in (rig.names.blocked, h.unique_domain("refused")):
            refused, raw = _query(rig.client, name)
            assert refused.rcode == "SERVFAIL", f"{name} with no snapshot that loads: {refused}\n{raw}"
        own = _firewall_lookup(vm, h.unique_domain("firewall-refused"))
        assert own == STUB_DNS_A, f"the firewall's own lookup with no snapshot that loads: {own}"
    finally:
        h.apply_update(vm)
        _wait_proxy_serves(rig)
    h.wait_until(
        lambda: _startup_notices(vm, DNSBL_SNAPSHOT_NOTICE_ID) == [],
        timeout=60.0,
        what="the notice to close after the Update",
    )


def _assert_the_refused_resolver_answers(rig: Rig, custom_options: str) -> None:
    """One notice names the refused `port:` line, and Unbound answers on 53 as config.xml has it."""
    vm = rig.vm

    def refusal() -> list[str]:
        return [text for text in _startup_notices(vm, RESOLVER_NOTICE_ID) if '"port:"' in text]

    try:
        h.wait_until(lambda: bool(refusal()), timeout=120.0, interval=3.0)
    except RuntimeError as exc:
        raise RuntimeError(
            f"{exc}\nno notice names the refused `port:` line: {_startup_notices(vm, RESOLVER_NOTICE_ID)}\n"
            f"{_diagnostics(vm)}"
        ) from exc
    state = _capture(vm)
    diagnostics = _diagnostics(vm)
    assert len(refusal()) == 1, f"the same refusal is filed more than once: {refusal()}"
    assert state.resolver["custom_options"] == custom_options, (
        f"config.xml's Custom Options are not the admin's: {state.resolver['custom_options']!r}\n{diagnostics}"
    )
    assert not state.moved, f"Unbound runs moved although the move was refused:\n{state.conf}"
    assert state.unbound_dns() == rig.before.unbound_dns(), (
        f"Unbound sockets {sorted(state.unbound_dns())}, before the toggle {sorted(rig.before.unbound_dns())}\n"
        f"{diagnostics}"
    )
    answer, raw = _query(rig.client, rig.names.blocked)
    assert h.resolves_to(answer, STUB_DNS_A), f"port 53 with the move refused: expected Unbound's answer\n{raw}"


@pytest.mark.timeout(1500)
def test_a_resolver_that_cannot_be_moved_keeps_port_53_also_at_boot_and_the_notice_says_why(
    rig: Rig, proxy_on: State
) -> None:
    """A move the Resolver's settings refuse leaves Unbound answering on its port and names the reason (#4303, #4672).

    Given pfB-DNS serving, then the admin's Custom Options gaining a `port: 53` line (every `port:` line of the
      admin's refuses the move: it would take a port pfB-DNS gives Unbound),
    When the gateway is restarted the way the package does, and then when the firewall reboots,
    Then config.xml holds the Custom Options as the admin saved them, unbound.conf has no clause of ours, Unbound
      listens where it did before the toggle and answers the client's listed name with the upstream's address, and
      the `pfBlockerNG DNS Resolver move` notice names the `port:` line; in the boot Unbound answers from before the
      package stage to the end.
    """
    vm = rig.vm
    refused = CUSTOM_OPTIONS + REFUSED_LINE + "\n"
    encoded = base64.b64encode(refused.encode()).decode()
    assert _is_on(proxy_on), f"pfB-DNS is not serving with Unbound moved: {proxy_on}"
    _close_startup_notices(vm, RESOLVER_NOTICE_ID)
    try:
        _php_ok(
            vm,
            f"config_set_path('unbound/custom_options', {h._php_str(encoded)});\n"
            "write_config('pfBlockerNG smoke: a port: line in the Resolver Custom Options');",
            "Custom Options with a port: line",
        )
        _restart_gateway(vm)
        h.wait_unbound_ready(vm)
        _assert_the_refused_resolver_answers(rig, encoded)
        _close_startup_notices(vm, RESOLVER_NOTICE_ID)
        log, boot, _ = _reboot_under_probe(rig)
        _judge_refused_boot(log, boot=boot, upstream_address=STUB_DNS_A)
        _assert_the_refused_resolver_answers(rig, encoded)
    finally:
        try:
            _php_ok(
                vm,
                f"config_set_path('unbound/custom_options', {h._php_str(proxy_on.resolver['custom_options'] or '')});\n"
                "write_config('pfBlockerNG smoke: the Resolver Custom Options put back');",
                "Custom Options put back",
            )
            _force_stop_proxy(vm)  # with the restored config.xml its start moves Unbound
            _wait_proxy_serves(rig)
        finally:
            _close_startup_notices(vm, RESOLVER_NOTICE_ID)


# The reboot. The test's own SSH session only exists once the boot is over, so the interval that matters (Unbound
# started, packages not yet) is asked about by a probe planted in the one early hook pfSense offers.
EARLY_HOOK = "/etc/rc.custom_boot_early"  # pfSense-rc runs it before rc.bootup: before Unbound and before the packages
PROBE_DIR = "/conf/pfb3515_boot_probe.d"  # /conf is on disk: a RAM-backed /var does not survive the reboot
PROBE_LOG = f"{PROBE_DIR}/log"
PROBE_ORIG = f"{PROBE_DIR}/hook.orig"  # the hook as it was, bytes and mode (PROBE_NO_HOOK exists if it was absent)
PROBE_NO_HOOK = f"{PROBE_DIR}/hook.absent"
PROBE_PROCESS = "pfb3515_boot_probe[.]d/probe[.]sh"  # for pgrep/pkill -f; the brackets keep it off its own command
PACKAGES_RUNNING = "/tmp/.rc.start_packages.running"  # exists while pfSense's rc.start_packages runs
PROBE_DEADLINE = 300  # s from the hook: the probe exits by then whatever happens
PROBE_SERVED = 10  # rounds port 53 answers after the package stage before the probe ends: the "after" of the takeover
PROBE_REAP_CAP = (
    30  # s: a SIGKILLed probe is gone as soon as pgrep says so; only a process stuck in the kernel outlasts it
)
BOOT_ID_SLACK = 5  # s: the probe's kern.boottime may differ this much from the one read later
_PROBE_TEMPLATE = r"""#!/bin/sh
# Issue #3515 smoke probe, test-only: /etc/rc.custom_boot_early starts it detached. From early boot it asks port 53
# on 127.0.0.1 (silent until pfB-DNS serves, #4672) for a LISTED name and a never-asked ALLOWED name twice a second
# and logs what answers, until the package stage is over (rc.start_packages has returned, Core's own rc start it
# launched has exited and the boot is complete) and the listed name was answered SERVED rounds since, or DEADLINE s
# have passed: it always exits.
DIR=/conf/pfb3515_boot_probe.d
LOG=$DIR/log
DEADLINE=@DEADLINE@
SERVED=@SERVED@
LISTED=${PROBE_LISTED:?}
STEM=${PROBE_STEM:?}
# kern.boottime is "{ sec = N, usec = M } <date>": the first number is N (a greedy "sec = " would catch usec)
BOOT=$(/sbin/sysctl -n kern.boottime | /usr/bin/sed 's/^[^0-9]*\([0-9]*\).*/\1/')
START=$(/bin/date +%s)
n=0 pkg=0 last='' served=0
# rc.start_packages creates RUNNING before any package and removes it as its last act, after it has started every other
# package rc script in the background (`<script> start &`); the proxy's rc script is one of them, and its repeated start
# is the one thing in that stage that can replace the proxy. The package stage is over when RUNNING is gone and that
# start is not running.
# shortcut: a start forked but not yet exec'd still shows as a bare `/bin/sh`, so one sample can miss it; the proxy pids
# the test compares after the probe's end still show a proxy that start replaced
RUNNING=@PACKAGES_RUNNING@
STAGE_RC='@PROXY_START@'
# is_platform_booting() holds while this file exists: rc.bootup removes it when the boot is complete
BOOTING=/var/run/booting
# RUNNING can exist for less than one sampling round, so it is a link to SEEN, which does not exist yet:
# rc.start_packages finds no RUNNING, creates SEEN through the link, and removes the link only
SEEN=$DIR/stage_seen
/bin/rm -f "$SEEN"
/bin/ln -sf "$SEEN" "$RUNNING"
# pkg: 0 the package stage has not begun, 1 it has, 2 it is over and the boot is complete
stage() {
	if [ "$pkg" -eq 0 ] && [ -e "$SEEN" ]; then pkg=1; fi
	if [ "$pkg" -eq 1 ] && [ ! -e "$RUNNING" ] && [ ! -e "$BOOTING" ] \
		&& ! /bin/pgrep -f "$STAGE_RC" >/dev/null; then pkg=2; fi
}
say() { printf '@@ %s boot=%s %s\n' "$(/bin/date +%s)" "$BOOT" "$*" >>"$LOG"; }
# RCODE:addresses of the A answer, NONE:- when nothing answered in 3 s
ask() {
	/usr/bin/timeout 3 /usr/local/bin/drill "$1" A @127.0.0.1 2>/dev/null | /usr/bin/awk '
		/rcode:/ { sub(/.*rcode: */, ""); sub(/,.*/, ""); rc = $0 }
		/^;; ANSWER SECTION/ { ans = 1; next }
		ans && (NF == 0 || /^;;/) { ans = 0 }
		ans && $4 == "A" { a = a (a == "" ? "" : ",") $5 }
		END { print (rc == "" ? "NONE" : rc) ":" (a == "" ? "-" : a) }'
}
# pfB-DNS (Core, $p) holds 127.0.0.1:53: sockstat columns are USER COMMAND PID FD PROTO LOCAL FOREIGN
held='$3 == p && $6 == "127.0.0.1:53" { f = 1 } END { exit !f }'
say "start pid=$$ deadline=$DEADLINE"
while true; do
	now=$(/bin/date +%s)
	if [ $((now - START)) -ge "$DEADLINE" ]; then say "end reason=deadline"; exit 0; fi
	n=$((n + 1))
	a=$STEM-$n.com
	l=$(ask "$LISTED")
	r=$(ask "$a")
	# sampled after the answers: the state row logged before this query row is what the proxy and the package stage
	# were by the time the query had been answered
	ub=$(/bin/pgrep -x unbound | /usr/bin/head -n 1)
	px=$(/bin/cat @PROXY_PID@ 2>/dev/null)
	# a pid file of the boot before names no Core of this one
	[ "$(/bin/ps -o comm= -p "${px:-0}" 2>/dev/null)" = pfb-core ] || px=
	dm=$(/bin/cat @DAEMON_PID@ 2>/dev/null)
	up=0
	if [ -n "$px" ] && /usr/bin/sockstat -4l -p 53 | /usr/bin/awk -v p="$px" "$held"; then up=1; fi
	stage
	cur="unbound=$ub proxy=$px daemon=$dm listening=$up pkg=$pkg"
	if [ "$cur" != "$last" ]; then
		age=
		[ -n "$ub" ] && age=$(/bin/ps -o etimes= -p "$ub" | /usr/bin/tr -d ' ')
		say "state $cur unbound_age=$age"
		last=$cur
	fi
	say "query n=$n allowed=$a listed=$l answer=$r"
	if [ "$pkg" -eq 2 ] && [ "$l" != NONE:- ]; then served=$((served + 1)); fi
	if [ "$served" -ge "$SERVED" ]; then say "end reason=served"; exit 0; fi
	/bin/sleep 0.5
done
"""
PROBE_SCRIPT = (
    _PROBE_TEMPLATE.replace("@DEADLINE@", str(PROBE_DEADLINE))
    .replace("@SERVED@", str(PROBE_SERVED))
    .replace("@PACKAGES_RUNNING@", PACKAGES_RUNNING)
    .replace("@PROXY_PID@", PROXY_PID_FILE)
    .replace("@DAEMON_PID@", DAEMON_PID_FILE)
    .replace("@PROXY_START@", f"{PROXY_RC.replace('.', '[.]')} start")
)

# packages_started stays empty on CE 2.9, whose syslog drops INFO
BOOT_TIMELINE_PHP = r"""
$boot = 0;
if (preg_match('/sec = (\d+)/', (string) shell_exec('/sbin/sysctl -n kern.boottime'), $m)) { $boot = (int) $m[1]; }
$epochs = function (string $re) use ($boot) {
    $found = array();
    foreach (@file('/var/log/system.log', FILE_IGNORE_NEW_LINES) ?: array() as $line) {
        if (preg_match($re, $line, $m) && ($t = strtotime($m[1])) !== false && $t >= $boot) { $found[] = $t; }
    }
    return $found;
};
$when = '/^(\w{3}\s+\d+\s+[\d:]{8})\s';
echo '<<<TL>>>' . json_encode(array(
    'boot' => $boot,
    'sync_unbound_done' => $epochs($when . '.*sync unbound done/'),
    'packages_started' => $epochs($when . '.*Restarting\/Starting all packages/'),
)) . '<<<END>>>';
"""


def _boot_timeline(vm: SmokeVM) -> tuple[int, dict[str, list[int]]]:
    """This boot's kern.boottime second, and the epoch seconds of the events in its system log."""
    out = h.php_eval(vm, BOOT_TIMELINE_PHP)
    match = re.search(r"<<<TL>>>(.*?)<<<END>>>", out.stdout, re.DOTALL)
    if out.returncode != 0 or match is None:
        raise RuntimeError(f"boot timeline failed: rc={out.returncode}\nstdout:\n{out.stdout}\nstderr:\n{out.stderr}")
    events = json.loads(match.group(1))
    return events.pop("boot"), events


def _plant_probe_script(listed: str, stem: str) -> str:
    """POSIX sh for the guest: snapshot the hook (bytes and mode), put the probe in /conf, prepend its launcher."""
    launcher = (
        f"/usr/sbin/daemon -f /usr/bin/env PROBE_LISTED={shlex.quote(listed)} PROBE_STEM={shlex.quote(stem)} "
        f"/bin/sh {PROBE_DIR}/probe.sh"
    )
    return (
        "set -e\n"
        "for tool in /usr/local/bin/drill /usr/bin/timeout /usr/bin/sockstat /bin/pgrep /usr/sbin/daemon; do\n"
        '    [ -x "$tool" ] || { echo "missing $tool"; exit 1; }\n'
        "done\n"
        f"mkdir -p {PROBE_DIR}\n"
        f"if [ -e {EARLY_HOOK} ]; then cp -p {EARLY_HOOK} {PROBE_ORIG}; else true > {PROBE_NO_HOOK}; fi\n"
        f"cat > {PROBE_DIR}/probe.sh <<'PROBE_EOF'\n{PROBE_SCRIPT}PROBE_EOF\n"
        f"chmod 755 {PROBE_DIR}/probe.sh\n"
        f"{{ printf '%s\\n' '#!/bin/sh' {shlex.quote(launcher)}; [ ! -e {PROBE_ORIG} ] || cat {PROBE_ORIG}; }}"
        f" > {EARLY_HOOK}\n"
        f"chmod 755 {EARLY_HOOK}\n"
    )


def _unplant_probe_script() -> str:
    """POSIX sh for the guest: kill the probe, put the hook back byte for byte, delete the probe's files."""
    return (
        "rc=0\n"
        f"pkill -KILL -f '{PROBE_PROCESS}'\n"
        "n=0\n"
        f"while pgrep -f '{PROBE_PROCESS}' >/dev/null; do\n"
        "    n=$((n + 1))\n"
        f'    if [ "$n" -gt {PROBE_REAP_CAP * 5} ]; then\n'
        f"        echo 'STUCK/ENVIRONMENT: the probe is still running {PROBE_REAP_CAP} s after SIGKILL'; rc=1; break\n"
        "    fi\n"
        f"    pkill -KILL -f '{PROBE_PROCESS}'\n"
        "    sleep 0.2\n"
        "done\n"
        f"if [ -e {PROBE_NO_HOOK} ]; then\n"
        f"    rm -f {EARLY_HOOK}\n"
        f"    [ ! -e {EARLY_HOOK} ] || {{ echo 'hook not removed'; rc=1; }}\n"
        f"elif [ -e {PROBE_ORIG} ]; then\n"
        f"    cp -p {PROBE_ORIG} {EARLY_HOOK} && cmp -s {PROBE_ORIG} {EARLY_HOOK} \\\n"
        f"        && [ \"$(stat -f '%p %u %g' {PROBE_ORIG})\" = \"$(stat -f '%p %u %g' {EARLY_HOOK})\" ] \\\n"
        "        || { echo 'hook not restored'; rc=1; }\n"
        "fi\n"
        f"[ ! -L {PACKAGES_RUNNING} ] || rm -f {PACKAGES_RUNNING}\n"  # the probe's link; pfSense's own marker stays
        f"rm -rf {PROBE_DIR}\n"
        "exit $rc\n"
    )


@contextlib.contextmanager
def _early_boot_probe(vm: SmokeVM, *, listed: str, stem: str) -> Iterator[None]:
    """Plant the probe in /etc/rc.custom_boot_early; `finally` kills it and puts the hook back as it was."""
    try:
        planted = _sh(vm, _plant_probe_script(listed, stem))
        assert planted.returncode == 0, (
            f"planting the early-boot probe: rc={planted.returncode} {planted.stdout}{planted.stderr}"
        )
        yield
    finally:
        removed = _sh(vm, _unplant_probe_script())
        if "STUCK/ENVIRONMENT" in removed.stdout:
            raise RuntimeError(f"{removed.stdout.strip()} (removing the early-boot probe: rc={removed.returncode})")
        assert removed.returncode == 0, (
            f"removing the early-boot probe: rc={removed.returncode} {removed.stdout}{removed.stderr}"
        )


def _probe_log(vm: SmokeVM) -> str:
    return vm.ssh("cat", PROBE_LOG).stdout


def _probe_over(vm: SmokeVM) -> bool:
    """The probe logged `end`, or is gone without having logged it: either way nothing is left to wait for."""
    if re.search(r"^@@ \d+ boot=\d+ end\b", _probe_log(vm), re.MULTILINE):
        return True
    return vm.ssh(f"pgrep -f '{PROBE_PROCESS}'").returncode == 1  # pgrep's 1 is no process; ssh's own failure is 255


def _wait_probe_end(vm: SmokeVM) -> None:
    """Wait for the probe to log `end` as its last act, or to be gone; the judge reads what it wrote either way.

    The probe is bounded by PROBE_DEADLINE; this wait's own cap, a minute past it, only salvages a stuck poll.
    """
    try:
        h.wait_until(lambda: _probe_over(vm), timeout=PROBE_DEADLINE + 60.0, interval=3.0)
    except RuntimeError as exc:
        raise RuntimeError(f"{exc}\nthe early-boot probe did not end:\n{_probe_log(vm)[-4000:]}") from exc


# One probe record: (epoch, the kern.boottime second the probe read, kind, key=value fields).
#   start   pid, deadline
#   state   unbound/proxy/daemon pids, listening (pfB-DNS, in Core, holds 127.0.0.1:53), pkg (0 the package stage has
#           not begun, 1 rc.start_packages began, 2 it is over), unbound_age (ps etimes of Unbound); written on every
#           change, sampled after the answers of the query row that follows it
#   query   n, allowed (the fresh name), listed and answer (RCODE:addresses for the listed and the fresh name)
#   end     reason
ProbeRow = tuple[int, int, str, dict[str, str]]


def _probe_rows(log: str) -> list[ProbeRow]:
    rows: list[ProbeRow] = []
    for line in log.splitlines():
        match = re.fullmatch(r"@@ (\d+) boot=(\d+) (\w+)\s*(.*)", line)
        if match:
            fields = {k: v for k, _, v in (word.partition("=") for word in match[4].split())}
            rows.append((int(match[1]), int(match[2]), match[3], fields))
    return rows


def _answered(answer: str, address: str) -> bool:
    """`RCODE:addr,addr` is a NOERROR answer carrying `address`."""
    rcode, _, addresses = answer.partition(":")
    return rcode == "NOERROR" and address in addresses.split(",")


def _digest(rows: list[ProbeRow]) -> str:
    """The rows as logged, minus the query rows that repeat the answers of the query before them."""
    kept: list[str] = []
    previous: tuple[str | None, str | None] | None = None
    for epoch, boot, kind, fields in rows:
        shape = (fields.get("listed"), fields.get("answer"))
        if kind == "query":
            if shape == previous:
                continue
            previous = shape
        kept.append(f"@@ {epoch} boot={boot} {kind} " + " ".join(f"{k}={v}" for k, v in fields.items()))
    return "\n".join(kept)


@dataclass(frozen=True)
class BootProbe:
    """What the early probe established about one boot (epoch seconds)."""

    core: int  # the first sample that found Core running
    packages_seen: int  # the first sample that found rc.start_packages begun
    listening: int  # the first sample that found pfB-DNS (Core) on 127.0.0.1:53
    served: int  # the first record with both names answered as pfB-DNS should
    served_name: str  # its fresh name
    unbound_start: int | None  # first sight of Unbound minus its age; None when ps gave no age
    pids: tuple[str, str]  # Core, supervisor: the same in every sample from `listening` to the end


@dataclass(frozen=True)
class ProbeLog:
    """The probe's rows, its query and its state rows, each row's place in the log (by id), and the digest to report."""

    rows: list[ProbeRow]
    queries: list[ProbeRow]
    states: list[ProbeRow]
    position: dict[int, int]
    digest: str


def _probe_log_of_this_boot(log: str, boot: int) -> ProbeLog:
    """The probe's log, once it is sure that the probe ran in this boot and ended by itself."""
    rows = _probe_rows(log)
    assert rows and rows[0][2] == "start", f"the early-boot probe never started; its log:\n{log}"
    digest = _digest(rows)
    assert all(abs(row[1] - boot) <= BOOT_ID_SLACK for row in rows), (
        f"records of another boot (this one began at {boot}):\n{digest}"
    )
    assert rows[-1][2] == "end", f"STUCK/ENVIRONMENT: the early-boot probe did not finish (it was killed?):\n{digest}"
    return ProbeLog(
        rows=rows,
        queries=[row for row in rows if row[2] == "query"],
        states=[row for row in rows if row[2] == "state"],
        position={id(row): at for at, row in enumerate(rows)},
        digest=digest,
    )


def _judge_boot_probe(log: str, *, boot: int, listed_address: str, upstream_address: str) -> BootProbe:
    """Raise AssertionError unless port 53 answered nothing until pfB-DNS held it, Core ran before the package stage,
    and from pfB-DNS's first answers to the end every query was answered as it should be, by the same processes.

    Order is the order of the probe's own log, which one process wrote in sequence; each `state` row is sampled after
    the answers of the `query` row that follows it, so a `state` row that shows the package stage begun (or pfB-DNS
    listening) comes before every answer that may have been given after it. No epoch and no other clock decides an
    order.
    """
    probe = _probe_log_of_this_boot(log, boot)
    rows, queries, states, position, digest = probe.rows, probe.queries, probe.states, probe.position, probe.digest

    heard = next((i for i, row in enumerate(states) if row[3].get("listening") == "1"), None)
    early = [
        row
        for row in queries
        if (heard is None or position[id(row)] < position[id(states[heard])])
        and any(row[3].get(key) != "NONE:-" for key in ("listed", "answer"))
    ]
    assert not early, (
        f"port 53 answered {len(early)} time(s) before pfB-DNS held it: something else answers unfiltered, first "
        f"{early[0]}:\n{digest}"
    )
    assert heard is not None, f"the probe never saw pfB-DNS on 127.0.0.1:53:\n{digest}"
    takeover = states[heard]

    began = next((row for row in states if row[3].get("pkg") in ("1", "2")), None)
    assert began is not None, (
        f"the probe never saw rc.start_packages begin (it ended: {rows[-1][3].get('reason')}):\n{digest}"
    )
    core = next((row for row in states if row[3].get("proxy")), None)
    assert core is not None and position[id(core)] < position[id(began)], (
        f"Core was not running before rc.start_packages began (seen begun at boot+{began[0] - boot} s):\n{digest}"
    )

    later = [row for row in queries if position[id(row)] > position[id(takeover)]]

    def unfiltered(row: ProbeRow) -> bool:
        """The listed name got an address that is not pfB-DNS's."""
        answer = row[3]["listed"]
        return answer.startswith("NOERROR:") and not _answered(answer, listed_address)

    leaked = [row for row in later if unfiltered(row)]
    assert not leaked, (
        f"pfB-DNS held port 53 and the listed name got something other than {listed_address} {len(leaked)} time(s), "
        f"first {leaked[0]}:\n{digest}"
    )

    def good(row: ProbeRow) -> bool:
        return _answered(row[3]["listed"], listed_address) and _answered(row[3]["answer"], upstream_address)

    served = next((row for row in later if good(row)), None)
    assert served is not None, f"pfB-DNS held port 53 but never answered both names:\n{digest}"
    relapsed = [row for row in later[later.index(served) :] if not good(row)]
    assert not relapsed, (
        f"once pfB-DNS answered both names, {len(relapsed)} later answer(s) were missing or wrong, first "
        f"{relapsed[0]}:\n{digest}"
    )
    pair = (takeover[3].get("proxy", ""), takeover[3].get("daemon", ""))
    disturbed = [
        row
        for row in states[heard:]
        if (row[3].get("proxy"), row[3].get("daemon"), row[3].get("listening")) != (*pair, "1")
    ]
    assert not disturbed, (
        f"pfB-DNS (Core, supervisor) {pair} was listening, then the probe saw {len(disturbed)} other state(s) "
        f"before it ended (query rows that repeat the answers before them are left out):\n{digest}"
    )
    assert rows[-1][3].get("reason") == "served", (
        f"STUCK/ENVIRONMENT: the probe hit its {PROBE_DEADLINE} s deadline before the package stage was over "
        f"(rc.start_packages returned, Core's own rc start exited and the boot completed) and port 53 had answered "
        f"{PROBE_SERVED} rounds:\n{digest}"
    )
    unbound = next((row for row in states if row[3].get("unbound")), None)
    age = "" if unbound is None else unbound[3].get("unbound_age", "")
    return BootProbe(
        core=core[0],
        packages_seen=began[0],
        listening=takeover[0],
        served=served[0],
        served_name=served[3]["allowed"],
        unbound_start=unbound[0] - int(age) if unbound is not None and age.isdigit() else None,
        pids=pair,
    )


def _judge_refused_boot(log: str, *, boot: int, upstream_address: str) -> None:
    """Raise AssertionError unless Unbound answered port 53 from before the package stage on, but for one query."""
    probe = _probe_log_of_this_boot(log, boot)
    queries, states, position, digest = probe.queries, probe.states, probe.position, probe.digest

    def answered(row: ProbeRow) -> bool:
        return all(_answered(row[3].get(key, ""), upstream_address) for key in ("listed", "answer"))

    first = next((row for row in queries if answered(row)), None)
    assert first is not None, f"none of {len(queries)} probe queries was answered:\n{digest}"
    began = next((row for row in states if row[3].get("pkg") in ("1", "2")), None)
    assert began is not None and position[id(first)] < position[id(began)], (
        f"Unbound did not answer before rc.start_packages began:\n{digest}"
    )
    silent = [row for row in queries[queries.index(first) :] if not answered(row)]
    # the first takeover asked for binds the port beside Unbound until it is refused, which can cost one query
    assert len(silent) <= 1, (
        f"{len(silent)} quer(ies) unanswered after Unbound's first answer, first {silent[0]}:\n{digest}"
    )


def _boot_report(boot: int, probe: BootProbe, events: dict[str, list[int]]) -> str:
    """Each event on its own line, as seconds since kern.boottime; an interval only where both ends were observed."""

    def at(epoch: int | None) -> str:
        return "unknown" if epoch is None else f"boot+{epoch - boot} s"

    silence = "unknown" if probe.unbound_start is None else f"{probe.served - probe.unbound_start} s"
    return (
        f"Unbound process start (probe: first sight of its pid minus ps etimes): {at(probe.unbound_start)}\n"
        f"Core first seen running: {at(probe.core)}\n"
        f"sync unbound done, system.log: {[at(e) for e in events['sync_unbound_done']]}\n"
        f"rc.start_packages begins, system.log: {[at(e) for e in events['packages_started']]}\n"
        f"rc.start_packages marker first seen by the probe: {at(probe.packages_seen)}\n"
        f"pfB-DNS listening on 127.0.0.1:53 (probe: first sample that found it): {at(probe.listening)}\n"
        f"first answers on 127.0.0.1:53, pfB-DNS's (probe asks twice a second): {at(probe.served)}\n"
        f"Unbound process start to first answers, the silence on port 53: {silence}\n"
        f"pfB-DNS pids (Core, supervisor) from its first listening to the end of the probe: {probe.pids}"
    )


def _reboot_under_probe(rig: Rig) -> tuple[str, int, dict[str, list[int]]]:
    """Reboot with the early probe planted: its log, the boot's second and the boot's events."""
    vm = rig.vm
    stem = h.unique_domain("bootprobe").removesuffix(".com")  # the probe asks <stem>-<n>.com, a new name every time
    with _early_boot_probe(vm, listed=rig.names.boot_probe, stem=stem):
        h.reboot_vm(vm)
        _wait_probe_end(vm)
        log = _probe_log(vm)
    return log, *_boot_timeline(vm)


@contextlib.contextmanager
def _ramdisk_var(rig: Rig) -> Iterator[None]:
    """`/var` on a RAM disk from the next boot on, and the feed's source put back in it at each boot.

    A real feed's server outlives the reboot, so the local file that stands in for it does too (issue #5002 is what an
    Update does without it). On the way out `/var` is on disk again, which takes a reboot.
    """
    vm = rig.vm
    feed = f"{h.PFB_DBDIR}/{FEED_FILE}"
    kept = f"/conf/{FEED_FILE}"
    command = h._php_str(f"/bin/mkdir -p {h.PFB_DBDIR}; /bin/cp {kept} {feed}")
    assert _sh(vm, f"cp {feed} {kept}").returncode == 0, "keeping a copy of the feed's source"
    _php_ok(
        vm,
        f"$c = (array) config_get_path('system/earlyshellcmd', []); $c[] = {command};\n"
        "config_set_path('system/earlyshellcmd', $c); write_config('pfBlockerNG smoke: feed source at boot');",
        "feed source at boot",
    )
    h.set_ramdisk(vm, True)
    try:
        yield
    finally:
        h.set_ramdisk(vm, False)
        _php_ok(
            vm,
            "config_set_path('system/earlyshellcmd', array_values(array_diff((array) config_get_path("
            f"'system/earlyshellcmd', []), [{command}]))); write_config('pfBlockerNG smoke: no feed source');",
            "feed source at boot, off",
        )
        h.reboot_vm(vm)
        _sh(vm, f"mkdir -p {h.PFB_DBDIR}; cp {kept} {feed}; rm -f {kept}")
        h.wait_core_api(vm)
        _apply(vm)
        _wait_proxy_serves(rig)


@pytest.mark.timeout(1800)
@pytest.mark.parametrize(
    ("dnsbl_on", "ramdisk"),
    [(False, False), (True, False), (True, True)],
    ids=["dnsbl-off", "dnsbl-on", "ramdisk"],
)
def test_after_a_reboot_port_53_is_silent_until_pfb_dns_serves(
    rig: Rig, proxy_on: State, stub_dns: _StubDnsServer, dnsbl_on: bool, ramdisk: bool
) -> None:
    """No query gets an unfiltered answer between boot and pfB-DNS's first answer (#4672).

    pfSense starts Unbound in rc.bootup, the packages later. The Resolver hook puts that first Unbound on loopback and
    starts Core, so nothing but pfB-DNS ever answers port 53.

    Given pfB-DNS on, with DNSBL on or off, applied, `/var` on disk or just switched to a RAM disk (where the early
      shell command puts the hook back), and a bounded probe in /etc/rc.custom_boot_early that asks 127.0.0.1:53 from
      early boot for a listed name and for a fresh allowed name (the upstream is a stub on the host),
    When the firewall reboots,
    Then no query is answered before pfB-DNS holds 127.0.0.1:53, and the listed name never gets another answer than
      pfB-DNS's own (the DNSBL's null address, or the upstream's with DNSBL off);
      And Core runs before rc.start_packages begins (it creates its running marker);
      And from pfB-DNS's first answers to the end of the probe (the package stage over and PROBE_SERVED rounds
      answered after it) every query is answered and pfB-DNS keeps its pids and the port;
      And Unbound runs moved while config.xml's `unbound` section is what the admin saved, and a lookup from the
      firewall after the boot succeeds through pfB-DNS.
    """
    vm = rig.vm
    expected = h.NULL_IP4 if dnsbl_on else STUB_DNS_A
    _set_dnsbl(vm, dnsbl_on)
    try:
        _apply(vm)
        if dnsbl_on:
            _wait_proxy_serves(rig)
        else:
            _wait_forwards(rig, rig.names.dnsbl_off_client)
        # no Update after the switch to a RAM disk: the boot that makes /var one is the first without the staged hook
        with _ramdisk_var(rig) if ramdisk else contextlib.nullcontext():
            log, boot, events = _reboot_under_probe(rig)
            probe = _judge_boot_probe(log, boot=boot, listed_address=expected, upstream_address=STUB_DNS_A)
            state = _capture(vm)
            upstream_saw = stub_dns.received(probe.served_name)
            _say(
                f"boot timeline, DNSBL {'on' if dnsbl_on else 'off'}, RAM disk {ramdisk} (kern.boottime {boot}):\n"
                f"{_boot_report(boot, probe, events)}\n"
                f"pfB-DNS pids after the probe (pid files): {(state.proxy_pid, state.daemon_pid)}\n"
                f"the upstream stub saw {probe.served_name}: {upstream_saw}\n"
                f"probe records (query rows that repeat the answers before them left out):\n{_digest(_probe_rows(log))}"
            )
            assert upstream_saw, f"the upstream never saw {probe.served_name}, so the answer was not its own"
            assert (str(state.proxy_pid), str(state.daemon_pid)) == probe.pids, (
                f"pfB-DNS pids after the probe (Core, supervisor) {(state.proxy_pid, state.daemon_pid)}, "
                f"while it held the port before {probe.pids}"
            )
            assert _is_on(state), f"pfB-DNS is not in place after the reboot: {state}"
            assert state.unbound == rig.before.unbound, (
                f"config.xml's unbound section after the reboot:\n{state.unbound}\n"
                f"before the toggle:\n{rig.before.unbound}"
            )
            assert state.hook == "pfb_core", f"python_script {state.hook!r} after the reboot: no Resolver hook named"
            if dnsbl_on:
                name = rig.names.firewall
                _wait_proxy_serves(rig)
            else:
                name = rig.names.dnsbl_off_firewall
                _wait_forwards(rig, rig.names.dnsbl_off_client)
            answer = _firewall_lookup(vm, name)
            assert answer == expected, (
                f"the firewall's own lookup of {name} after the reboot: {answer!r}, not {expected}"
            )
    finally:
        if not dnsbl_on:
            _set_dnsbl(vm, True)
            _apply(vm)
            _wait_proxy_serves(rig)


# --------------------------------------------------------------------------- #
# Readiness: Core's GetDNSStatus, and starts that do not race
# --------------------------------------------------------------------------- #

START_LOCK = "/var/run/pfb_core.lock"  # lockf(1): Core's `rc start` runs under it (#4303); kept between starts
RACE_ROUNDS = 6
RACE_READY_CAP = 90  # s per round: a start whose proxy Core does not report serving by then is stuck, not slow
CORE_API = "/var/run/pfb_core/api.sock"


def test_core_reports_a_serving_proxy_and_a_repeated_start_keeps_everything(rig: Rig, proxy_on: State) -> None:
    """Core's GetDNSStatus reports the proxy serving, as Core's own pid; a healthy second start changes nothing.

    Given the toggle on and the proxy answering,
    Then GetDNSStatus reports the outcome serving and a ready applied status whose pid is the child pid the
      supervisor's pidfile names (Core hosts the gateway, #4303);
    When the service is started again (a second package start),
    Then it exits 0 and the supervisor pid, the child pid, and Core's instance and generation are all unchanged.
    """
    vm = rig.vm
    child = proxy_on.proxy_pid
    assert child is not None, f"no proxy child pid: {proxy_on}"
    status = h.dns_status(vm)
    assert status is not None and status["outcome"]["state"] == "serving", f"GetDNSStatus: {status}\n{_diagnostics(vm)}"
    applied = status["status"]
    assert (applied["pid"], applied["ready"]) == (child, True), (
        f"GetDNSStatus's applied status names pid {applied['pid']} ready {applied['ready']}, expected the child pid "
        f"{child} ready\n{_diagnostics(vm)}"
    )

    started = _sh(vm, f"{PROXY_RC} start; echo rc=$?")

    assert "rc=0" in started.stdout, f"a repeated start failed: {started.stdout!r} {started.stderr!r}"
    after = _capture(vm)
    assert (after.proxy_pid, after.daemon_pid) == (proxy_on.proxy_pid, proxy_on.daemon_pid), (
        f"a repeated start replaced the proxy: {proxy_on.proxy_pid}/{proxy_on.daemon_pid} -> "
        f"{after.proxy_pid}/{after.daemon_pid}"
    )
    again = h.dns_status(vm)
    kept = (status["instance"], status["generation"])
    assert again is not None and (again["instance"], again["generation"]) == kept, (
        f"a repeated start reconfigured pfB-DNS: {status} -> {again}"
    )


def test_the_start_lock_is_free_while_the_proxy_runs(rig: Rig, proxy_on: State) -> None:
    """lockf(1) holds the start lock for the one run of the rc script, not for the daemon that script launches.

    FreeBSD's lockf closes its lock descriptor before it runs the command, so the launched proxy does not
    inherit the lock; the rc script also closes descriptors 3-9 at launch, defensively. Were a proxy to keep
    the lock, every later start would wait the whole 10 s and fail (lockf's status 75). The proxy has been
    running since before this test, so this probe checks that the lock is free; the race probe below proves
    the lock itself.

    Given the proxy running,
    When the lock is tried without waiting (`lockf -t 0` is a state probe: status 75 means held),
    Then lockf gets it (status 0).
    """
    probe = _sh(rig.vm, f"/usr/bin/lockf -k -t 0 {START_LOCK} /usr/bin/true; echo rc=$?")
    assert "rc=0" in probe.stdout, (
        f"the start lock is still held while the proxy runs (rc 75 = held): {probe.stdout!r} {probe.stderr!r}\n"
        f"{_sh(rig.vm, f'ls -l {START_LOCK}; fstat {START_LOCK} 2>&1').stdout}"
    )


SAVE_DIR = "/var/tmp/pfb3566_saved"  # the installed file a test edits, as it was
UPGRADE_PROBE_DIR = "/var/tmp/pfb3566_probe"
UPGRADE_PROBE_LOG = f"{UPGRADE_PROBE_DIR}/log"
UPGRADE_PROBE_PROCESS = "pfb3566_probe[.]sh"  # for pkill -f; the brackets keep it off its own command
UPGRADE_PROBE_SPAN = 800  # s: the probe ends itself by then whatever happens
UPGRADE_PROBE_MIN_ROWS = 5
UPGRADE_PROBE_WAIT = 30.0
# s: the most pfB-DNS may go unanswered over an upgrade, which restarts Core on the new binary (#4303): the rc stop's
# 7 s bound, the start and the snapshot load, with room for a loaded runner
UPGRADE_DNS_GAP_MAX = 20

# One row per answer: "<epoch> <RCODE>:<addresses>", NONE:- when nothing answered in 3 s.
UPGRADE_PROBE_SCRIPT = r"""#!/bin/sh
while [ "$(/bin/date +%s)" -lt "$PROBE_END" ]; do
	a=$(/usr/bin/timeout 3 /usr/local/bin/drill "$PROBE_NAME" A @127.0.0.1 2>/dev/null | /usr/bin/awk '
		/rcode:/ { sub(/.*rcode: */, ""); sub(/,.*/, ""); rc = $0 }
		/^;; ANSWER SECTION/ { ans = 1; next }
		ans && (NF == 0 || /^;;/) { ans = 0 }
		ans && $4 == "A" { a = a (a == "" ? "" : ",") $5 }
		END { print (rc == "" ? "NONE" : rc) ":" (a == "" ? "-" : a) }')
	printf '%s %s\n' "$(/bin/date +%s)" "$a" >>"$PROBE_LOG"
	/bin/sleep 0.2
done
"""


@dataclass(frozen=True)
class Pids:
    """The two processes of a serving pfB-DNS: the supervisor and the gateway it keeps up (the gateway has no child)."""

    gateway: int | None
    supervisor: int | None

    def complete(self) -> bool:
        return None not in (self.gateway, self.supervisor)


def _pids(vm: SmokeVM) -> Pids:
    """The pidfiles name the gateway and its supervisor."""
    return Pids(_pid_file(vm, PROXY_PID_FILE), _pid_file(vm, DAEMON_PID_FILE))


def _settled_pids(vm: SmokeVM) -> Pids:
    """The pids once a gateway and a supervisor are both there."""
    seen: list[Pids] = []

    def settled() -> bool:
        seen.append(_pids(vm))
        return seen[-1].complete()

    try:
        h.wait_until(settled, timeout=60.0, interval=2.0)
    except RuntimeError as exc:
        raise RuntimeError(
            f"{exc}\nexpected a gateway and a supervisor within 60 s, last read: {seen[-1]}\n{_diagnostics(vm)}"
        ) from exc
    return seen[-1]


def _cat(vm: SmokeVM, path: str) -> str | None:
    result = vm.ssh("cat", path)
    return result.stdout if result.returncode == 0 else None


class _Probe:
    """An on-box loop (daemon(8)) asking the proxy at 127.0.0.1 for a name every 0.2 s; `stop` returns its log."""

    def __init__(self, vm: SmokeVM, name: str) -> None:
        self.vm = vm
        self.name = name
        self.rows: list[str] | None = None

    def start(self) -> None:
        script = (
            "set -e\n"
            "for tool in /usr/local/bin/drill /usr/bin/timeout /usr/sbin/daemon; do\n"
            '    [ -x "$tool" ] || { echo "missing $tool"; exit 1; }\n'
            "done\n"
            f"rm -rf {UPGRADE_PROBE_DIR}\n"
            f"mkdir -p {UPGRADE_PROBE_DIR}\n"
            f"cat > {UPGRADE_PROBE_DIR}/pfb3566_probe.sh <<'PROBE_EOF'\n" + UPGRADE_PROBE_SCRIPT + "PROBE_EOF\n"
            f"true > {UPGRADE_PROBE_LOG}\n"
            f"end=$(($(/bin/date +%s) + {UPGRADE_PROBE_SPAN}))\n"
            f"/usr/sbin/daemon -f /usr/bin/env PROBE_NAME={shlex.quote(self.name)} PROBE_END=$end "
            f"PROBE_LOG={UPGRADE_PROBE_LOG} /bin/sh {UPGRADE_PROBE_DIR}/pfb3566_probe.sh\n"
        )
        started = _sh(self.vm, script)
        assert started.returncode == 0, f"starting the probe: rc={started.returncode} {started.stdout}{started.stderr}"
        h.wait_until(
            lambda: bool((_cat(self.vm, UPGRADE_PROBE_LOG) or "").strip()), timeout=UPGRADE_PROBE_WAIT, interval=1.0
        )

    def stop(self) -> list[str]:
        """Guarantee the minimum sample size, not coverage of the restart window; always clean up."""
        try:
            if self.rows is None:
                h.wait_until(
                    lambda: len((_cat(self.vm, UPGRADE_PROBE_LOG) or "").splitlines()) >= UPGRADE_PROBE_MIN_ROWS,
                    timeout=UPGRADE_PROBE_WAIT,
                    interval=0.5,
                )
        finally:
            self.abort()
        assert self.rows is not None
        return self.rows

    def abort(self) -> list[str]:
        """Stop immediately; repeated calls return the first read."""
        if self.rows is None:
            _sh(self.vm, f"pkill -KILL -f '{UPGRADE_PROBE_PROCESS}'; true")
            self.rows = (_cat(self.vm, UPGRADE_PROBE_LOG) or "").splitlines()
            _sh(self.vm, f"rm -rf {UPGRADE_PROBE_DIR}")
        return self.rows


def _dns_gap(rows: list[str], address: str) -> int | None:
    """The longest time, in seconds, from an answer of `address` to the next one; None when one never comes back.

    Rows are the probe's "<epoch> <RCODE>:<addresses>"; a probe that begins with a miss has no answer to count from.
    """
    gap, last, missed = 0, None, False
    for row in rows:
        epoch, _, answer = row.partition(" ")
        if not _answered(answer, address):
            missed = True
            continue
        if missed and last is not None:
            gap = max(gap, int(epoch) - last)
        if missed and last is None:
            return None
        last, missed = int(epoch), False
    return None if missed or last is None else gap


def _assert_never_resolved(rows: list[str], diagnostics: str) -> None:
    """Each answer the probe got for the listed name is the VIP or holds no address: nothing resolved it unfiltered."""
    resolved = [row for row in rows if row.rpartition(":")[2] not in ("-", h.NULL_IP4)]
    assert not resolved, "the listed name was resolved:\n" + "\n".join(resolved[:20]) + f"\n{diagnostics}"


@pytest.mark.timeout(600)
def test_a_restart_of_the_service_resolves_no_listed_name(rig: Rig, proxy_on: State) -> None:
    """The service is restarted from Status > Services: silence at most, never an unfiltered answer (#4986).

    Given pfB-DNS serving, and an on-box probe asking for a listed name every 0.2 s,
    When the pfb_core service is restarted from Status > Services,
    Then the probe got the VIP or no answer each time, and the VIP again within UPGRADE_DNS_GAP_MAX s; Core is another
      process, and no notice says that pfB-DNS is stopped.
    """
    vm = rig.vm
    before = _settled_pids(vm)
    probe = _Probe(vm, rig.names.blocked)
    try:
        probe.start()
        _php_ok(
            vm,
            "require_once('service-utils.inc'); require_once('services.inc'); service_control_restart('pfb_core', []);",
            "restart pfb_core",
        )
        _wait_proxy_serves(rig)
        after = _settled_pids(vm)
        assert after.gateway != before.gateway, f"premise: the service did not restart: {before} -> {after}"
        rows = probe.stop()
    finally:
        probe.abort()
    _assert_never_resolved(rows, _diagnostics(vm))
    gap = _dns_gap(rows, h.NULL_IP4)
    assert gap is not None and gap <= UPGRADE_DNS_GAP_MAX, f"gap {gap}:\n" + "\n".join(rows[-40:])
    assert _startup_notices(vm, STOPPED_NOTICE_ID) == [], "the notice about the stop outlived the restart"


@pytest.mark.timeout(900)  # a pkg upgrade with its install hooks, an update pass, then the branch build put back
def test_a_package_upgrade_keeps_pfb_dns_on_and_serving(rig: Rig, proxy_on: State, tmp_path: Path) -> None:
    """A package upgrade with pfB-DNS on leaves it on and serving (issue #3562).

    pfSense's delete_package_xml() stops and deregisters the package's services, and install_package_xml() runs the
    install command before it registers them again; start_service() acts only on a registered service, so the
    installer's restart of the proxy has to reach the service all the same, or the restart is a silent no-op and the
    readiness wait times out. Only a real version move runs pfSense's removal step:
    `pkg add -f` of the installed version is an in-place overwrite that skips it.

    Given the toggle on and the proxy serving, its gateway and supervisor pids, and an on-box probe asking for
      a listed name every 0.2 s,
    When the branch package, re-versioned higher, comes in by `pkg upgrade` from a file:// repo,
    Then the toggle is still on, the Resolver still moved, the proxy running, a listed name still gets the VIP, and
      the probe got the VIP again within UPGRADE_DNS_GAP_MAX s of its last answer before the upgrade's restart: Core
      hosts pfB-DNS (#4303) and an upgrade restarts Core on the new binary, so pfB-DNS has a short, bounded gap, in
      which nothing resolves the listed name (#4986);
    When the next update pass runs,
    Then the two pids are the ones the upgrade left (the update restarts nothing) and no restart is pending.
    """
    vm = rig.vm
    pkg = Path(os.environ["SMOKE_PKG"])
    higher = reversion_pkg(pkg, f"{read_compact_version(pkg)}_9", tmp_path)
    h._write_cron_disable_flag(vm)
    before = _settled_pids(vm)
    assert before.complete(), f"before: expected a gateway and a supervisor: {before}\n{_diagnostics(vm)}"
    probe = _Probe(vm, rig.names.blocked)
    try:
        probe.start()
        try:
            build_guest_repo(vm, UPGRADE_REPO_DIR, [higher])
            write_repo_conf(vm, UPGRADE_REPO_DIR, ours_priority=repo_priority(vm, NETGATE_REPO_NAME) + 100)
            updated = vm.ssh("env", "ASSUME_ALWAYS_YES=yes", "pkg", "update", "-f", "-r", OURS_REPO_NAME, timeout=240.0)
            assert updated.returncode == 0, f"pkg update failed: {updated.stdout[-1500:]}{updated.stderr[-1500:]}"
            upgraded = vm.ssh(
                "env", "ASSUME_ALWAYS_YES=yes", "pkg", "upgrade", "-y", "-r", OURS_REPO_NAME, PKG_NAME, timeout=600.0
            )
        finally:
            h._write_cron_disable_flag(vm)
            vm.ssh("/bin/rm", "-rf", UPGRADE_REPO_DIR, REPO_CONF, timeout=60.0)
        output = upgraded.stdout + upgraded.stderr
        assert upgraded.returncode == 0, f"pkg upgrade failed: rc={upgraded.returncode}\n{output[-3000:]}"
        assert re.search(r"Removing \S+ components", output), f"before: pkg ran no removal step:\n{output[-3000:]}"
        h.wait_unbound_ready(vm)

        diagnostics = f"pkg upgrade output:\n{output[-3000:]}\n{_diagnostics(vm)}"
        toggle = _xml_text(_config_xml(vm), "installedpackages/pfblockerngdns/config/pfb_dns") or ""
        assert toggle == "on", f"the upgrade turned pfB-DNS off: {toggle!r}\n{diagnostics}"
        after = _capture(vm)
        assert _is_on(after), (
            f"the proxy is not serving the moved Resolver after the upgrade: {after.service}\n{diagnostics}"
        )
        blocked, raw = _query(rig.client, rig.names.blocked)
        assert h.is_null_ip(blocked), f"listed name not blocked after the upgrade: {blocked}\n{raw}\n{diagnostics}"
        during = _settled_pids(vm)
        assert during.complete(), f"after: expected a gateway and a supervisor: {during}\n{diagnostics}"
        rows = probe.stop()
        gap = _dns_gap(rows, h.NULL_IP4)
        print(f"pfB-DNS gap over the package upgrade: {gap} s (pids {before} -> {during})", flush=True)
        assert len(rows) >= UPGRADE_PROBE_MIN_ROWS, (
            f"the probe logged {len(rows)} rows, expected {UPGRADE_PROBE_MIN_ROWS}"
        )
        assert gap is not None and gap <= UPGRADE_DNS_GAP_MAX, (
            f"pfB-DNS was not answering again within {UPGRADE_DNS_GAP_MAX} s of the upgrade's restart (gap {gap}):\n"
            + "\n".join(rows[-40:])
            + f"\n{diagnostics}"
        )
        _assert_never_resolved(rows, diagnostics)
        h.reload(vm, "update")  # the next update
        later = _settled_pids(vm)
        assert later == during, (
            f"the update after the upgrade restarted pfB-DNS: (gateway, supervisor) {during} -> {later}\n"
            f"{_diagnostics(vm)}"
        )
    finally:
        try:
            probe.abort()
        finally:
            # the branch build again, at its own version, for the tests after this one
            h.deploy(vm)


def _race(vm: SmokeVM, *, locked: bool) -> list[tuple[int, int, str]]:
    """RACE_ROUNDS times: stop the proxy, run two `start`s at once, count what is left running.

    Returns (supervisors, gateways, the two exit statuses) per round. The unlocked variant sets the rc script's own
    inner-run variable, which makes it skip lockf: the same script, with only the serialization taken away.
    A start returns once it has launched the proxy, not once the proxy serves. The locked race, which is asserted,
    is therefore counted once Core's GetDNSStatus reports pfB-DNS serving; a round whose proxy never serves is stuck,
    not a count. The unlocked race is evidence only and promises no settled state (two supervisors whose gateways
    cannot bind keep restarting them), so it is counted when both starts have returned and awaits nothing.
    """
    env = "" if locked else "PFB_CORE_START_LOCKED=1 "
    wait_for_proxy = (
        f"  end=$(($(/bin/date +%s) + {RACE_READY_CAP}))\n"
        f"  until /usr/local/bin/curl -s --max-time 3 --unix-socket {CORE_API} -X POST "
        'http://localhost/v1/GetDNSStatus 2>/dev/null | grep -q \'"state":"serving"\'; do\n'
        '    if [ "$(/bin/date +%s)" -ge "$end" ]; then\n'
        f'      echo "round=$i stuck: Core did not report pfB-DNS serving in {RACE_READY_CAP} s"; exit 1\n'
        "    fi\n"
        "    sleep 0.2\n"
        "  done\n"
    )
    script = (
        f"i=0\nwhile [ $i -lt {RACE_ROUNDS} ]; do\n"
        f"  {PROXY_RC} stop || {{ echo 'round='$i' stop-failed'; exit 1; }}\n"
        f"  s1=$(mktemp /tmp/pfb3515_race.XXXXXX); s2=$(mktemp /tmp/pfb3515_race.XXXXXX)\n"
        f"  ( {env}{PROXY_RC} start; echo $? > $s1 ) &\n"
        f"  ( {env}{PROXY_RC} start; echo $? > $s2 ) &\n"
        "  wait\n"
        f"{wait_for_proxy if locked else ''}"
        "  sup=$(ps -axww -o args= | grep -c 'daemon: pfb_cor[e]')\n"
        # Core hosts the gateway (#4303): the served pfb-core, the Outpost's child on its link, not an Update worker
        "  gateways=$(ps -axww -o args= | awk '$1 ~ /\\/core\\/bin\\/pfb-core$/ && $2 == \"--link-fd\"' "
        "| wc -l | tr -d ' ')\n"
        '  echo "round=$i supervisors=$sup gateways=$gateways rc=$(cat $s1)/$(cat $s2)"\n'
        "  rm -f $s1 $s2\n"
        "  i=$((i + 1))\n"
        "done\n"
    )
    try:
        out = _sh(vm, script, timeout=RACE_ROUNDS * (RACE_READY_CAP + 30.0) + 60.0).stdout
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"STUCK/ENVIRONMENT: the race probe did not return within {exc.timeout:.0f}s") from exc
    stuck = [line for line in out.splitlines() if " stuck: " in line]
    if stuck:
        raise RuntimeError(f"STUCK/ENVIRONMENT: {stuck[0]}\nrace probe output:\n{out}")
    rounds = [re.fullmatch(r"round=\d+ supervisors=(\d+) gateways=(\d+) rc=(\S+)", line) for line in out.splitlines()]
    parsed = [(int(m.group(1)), int(m.group(2)), m.group(3)) for m in rounds if m]
    assert len(parsed) == RACE_ROUNDS, f"race probe output:\n{out}"
    return parsed


@pytest.mark.timeout(900)
def test_starts_that_race_each_other_leave_exactly_one_proxy(rig: Rig, proxy_on: State) -> None:
    """The package stage's background start and an apply's start_service() both run `rc start`, at about the same
    moment.

    Given the proxy stopped before each of RACE_ROUNDS rounds,
    When two `start`s run at once,
    Then both exit 0 and exactly one supervisor and one gateway are left, in every round;
      the same starts with the serialization taken away are printed too, as a snapshot taken when both starts had
      returned (not a race finding and not asserted: the proxies they launched may not have settled, and a race may
      or may not fire in a given run).
    """
    vm = rig.vm
    try:
        unlocked = _race(vm, locked=False)
        _say(
            "unlocked starts, snapshot taken when both had returned (not a race finding; supervisors, gateways, "
            f"exit statuses), per round: {unlocked}"
        )
        _force_stop_proxy(vm)
        locked = _race(vm, locked=True)
        _say(f"locked start race (supervisors, gateways, exit statuses), per round: {locked}")
        assert all(round_ == (1, 1, "0/0") for round_ in locked), (
            f"two racing starts did not leave exactly one proxy: {locked}\n{_diagnostics(vm)}"
        )
    finally:
        _force_stop_proxy(vm)
        _sh(vm, f"{PROXY_RC} start")
    _wait_proxy_serves(rig)


# --------------------------------------------------------------------------- #
# An Update that changes unbound.conf and nothing else
# --------------------------------------------------------------------------- #


@pytest.mark.timeout(900)
def test_an_update_that_changes_only_unbound_conf_restarts_unbound(rig: Rig, proxy_on: State) -> None:
    """Unbound runs from the unbound.conf an Update made live (issue #6236).

    Given pfB-DNS serving, no setting changed, and a line in unbound.conf that names an earlier version's include,
      which an Update removes (as a comment, so that Unbound could start from it too),
    When an Update runs,
    Then the line is gone, and Unbound is a new process that answers.
    """
    vm, line = rig.vm, "# include: /var/unbound/pfb_dnsbl.*conf"
    _wait_proxy_serves(rig)
    _sh(vm, f"echo '{line}' >> {h.UNBOUND_CONF}")
    assert line in h.read_log_file(vm, h.UNBOUND_CONF), "before: the line is not in unbound.conf"
    before = h.unbound_pid(vm)
    h.apply_update(vm)
    conf = h.read_log_file(vm, h.UNBOUND_CONF)
    assert conf and line not in conf, f"the Update did not take the line out of unbound.conf:\n{conf}"
    h.wait_unbound_ready(vm)
    assert h.unbound_pid(vm) != before, "Unbound still runs from the unbound.conf the Update replaced"
    _wait_proxy_serves(rig)


@pytest.mark.timeout(900)
def test_an_update_takes_an_old_script_out_of_a_post_validator_unbound_conf(rig: Rig, proxy_on: State) -> None:
    """Unbound starts from the unbound.conf an Update took an earlier version's script out of (issue #6272).

    Given pfB-DNS serving, and an unbound.conf as pfSense writes it for an earlier version's script with Python Module
      Order at Post Validator (python after the validator),
    When an Update runs,
    Then neither the script nor its python is left in unbound.conf, and Unbound is a new process that answers.
    """
    vm, order = rig.vm, 'module-config: "validator python iterator"'
    _wait_proxy_serves(rig)
    _sh(
        vm,
        f"sed -i '' 's/^module-config: .*/{order}/' {h.UNBOUND_CONF}"
        f" && printf '\\npython:\\npython-script: pfb_unbound.py\\n' >> {h.UNBOUND_CONF}",
    )
    conf = h.read_log_file(vm, h.UNBOUND_CONF)
    assert order in conf and "python-script: pfb_unbound.py" in conf, (
        f"before: the script is not in unbound.conf:\n{conf}"
    )
    before = h.unbound_pid(vm)
    h.apply_update(vm)
    conf = h.read_log_file(vm, h.UNBOUND_CONF)
    assert 'module-config: "validator iterator"' in conf and "python-script:" not in conf, (
        f"the Update did not take the script and its python out of unbound.conf:\n{conf}"
    )
    h.wait_unbound_ready(vm)
    assert h.unbound_pid(vm) != before, "Unbound still runs from the unbound.conf the Update replaced"
    _wait_proxy_serves(rig)


# --------------------------------------------------------------------------- #
# Toggle off + apply: everything is back
# --------------------------------------------------------------------------- #


@pytest.mark.timeout(900)
def test_toggle_off_stops_the_proxy_and_gives_unbound_back_as_config_xml_has_it(rig: Rig, proxy_on: State) -> None:
    """Turning the toggle off and applying gives Unbound back as config.xml has it and leaves no proxy behind.

    Given the toggle on (Unbound running moved, the proxy serving, config.xml as the admin saved it),
    When the toggle is turned off and applied,
    Then the proxy and the supervisor are gone with both pidfiles and the service reads stopped;
      config.xml's `unbound` section is still byte for byte what it was before the toggle and names no hook;
      unbound.conf has neither our clause nor a python module (pfB-DNS off is DNSBL off, #3770); Unbound listens
      where it did before the toggle (53 and 853, not 5353);
      And the client's blocked / allowed / DoT queries are answered by the upstream: Unbound blocks nothing again.
    """
    vm, before = rig.vm, rig.before
    assert _is_on(proxy_on), f"the toggle is not on before the test turns it off: {proxy_on}"
    _set_proxy_toggle(vm, False)
    _apply(vm)
    state = _capture(vm)
    assert state.service == "stopped" and state.ps == [], f"proxy left running: {state.service} {state.ps}"
    assert state.proxy_pid is None and state.daemon_pid is None, (state.proxy_pid, state.daemon_pid)
    assert state.unbound == before.unbound, (
        f"config.xml's unbound section after the toggle off:\n{state.unbound}\nbefore:\n{before.unbound}"
    )
    assert not state.hook, f"python_script {state.hook!r} after the toggle off: the Resolver hook is still named"
    assert not state.moved, f"unbound.conf still carries our clause:\n{state.conf}"
    _assert_no_python_module(state.conf, "toggle off")
    assert state.unbound_dns() == before.unbound_dns(), (
        f"Unbound sockets {sorted(state.unbound_dns())}, before the toggle {sorted(before.unbound_dns())}"
    )
    blocked, raw = _query(rig.client, rig.names.blocked)
    assert h.resolves_to(blocked, STUB_DNS_A), f"listed name through Unbound after the toggle off: {blocked}\n{raw}"
    allowed, raw = _query(rig.client, h.unique_domain("restored"))
    assert h.resolves_to(allowed, STUB_DNS_A), f"allowed name through Unbound again: {allowed}\n{raw}"
    dot, raw = _query(rig.client, rig.names.blocked, dot=True)
    assert h.resolves_to(dot, STUB_DNS_A), f"listed name over Unbound's own DoT after the toggle off: {dot}\n{raw}"


# --------------------------------------------------------------------------- #
# A part that cannot start never takes port 53 down (issue #3848)
# --------------------------------------------------------------------------- #

STARTUP_NOTICE_ID = "pfBlockerNG DNS Proxy startup"
TLS_PEM = "/var/etc/pfb_dns/tls.pem"  # DoT's certificate and key; the rc start rewrites it only when missing
PHP_BIN = "/usr/local/bin/php"
STATUS_BOOTSTRAP = (
    "require_once('util.inc'); require_once('functions.inc'); require_once('pkg-utils.inc');"
    " require_once('globals.inc');"
    " require_once('services.inc'); require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');"
    " require_once('/usr/local/pkg/pfblockerng/pfblockerng_extra.inc'); global $g, $pfb; pfb_global();"
)


def _drill_local(vm: SmokeVM, name: str) -> tuple[h.DnsAnswer, str]:
    """drill on the box at pfB-DNS's own port 53 (Unbound is on 5354): the answer and drill's full output."""
    out = vm.ssh(f"/usr/bin/timeout 15 {h.DRILL_BIN} -p 53 A {name} @127.0.0.1 2>&1", timeout=30.0).stdout
    return h._parse_drill(out, "A"), out


def _wait_local_forwards(vm: SmokeVM, name: str) -> None:
    """Poll until port 53 on the box forwards `name` to the upstream: the restarted gateway serves."""
    try:
        h.wait_until(lambda: h.resolves_to(_drill_local(vm, name)[0], STUB_DNS_A), timeout=120.0, interval=3.0)
    except RuntimeError as exc:
        raise RuntimeError(f"{exc}\n{_diagnostics(vm)}") from exc


def _php_cli(vm: SmokeVM, code: str, what: str) -> str:
    """A read-only PHP one-liner through /bin/sh (`php -r`, no pfSsh lock); stdout, or raise."""
    result = _sh(vm, f"{PHP_BIN} -r {shlex.quote(STATUS_BOOTSTRAP + code)}", timeout=300.0)
    if result.returncode != 0:
        raise RuntimeError(f"{what} failed: rc={result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}")
    return result.stdout


def _dns_status(vm: SmokeVM) -> dict[str, Any]:
    """pfb_dns_status(): what the DNS General status panel shows."""
    out = _php_cli(vm, "echo '<<<STATUS>>>' . json_encode(pfb_dns_status()) . '<<<END>>>';", "pfb_dns_status")
    found = re.search(r"<<<STATUS>>>(.*?)<<<END>>>", out, re.DOTALL)
    assert found is not None, f"pfb_dns_status() printed no status: {out!r}"
    status: dict[str, Any] = json.loads(found.group(1))
    return status


def _degraded(status: dict[str, Any]) -> dict[str, str]:
    """The status's degraded rows as part -> reason."""
    return {row["part"]: row["reason"] for row in status["degraded"]}


def _startup_notices(vm: SmokeVM, notice_id: str = STARTUP_NOTICE_ID) -> list[str]:
    """The text of every notice `notice_id` (the startup notice by default) on the box."""
    out = _php_ok(
        vm,
        "require_once('notices.inc');\n"
        "echo '<<<NOTICES>>>' . json_encode(array_values(get_notices() ?: [])) . '<<<END>>>';",
        "read notices",
    )
    found = re.search(r"<<<NOTICES>>>(.*?)<<<END>>>", out, re.DOTALL)
    assert found is not None, f"no notices in {out!r}"
    return [html.unescape(row["notice"]) for row in json.loads(found.group(1)) if row["id"] == notice_id]


def _close_startup_notices(vm: SmokeVM, notice_id: str = STARTUP_NOTICE_ID) -> None:
    _php_ok(
        vm,
        "require_once('notices.inc');\n"
        "foreach ((get_notices() ?: []) as $key => $row) {\n"
        f"  if (($row['id'] ?? '') === {h._php_str(notice_id)}) {{ close_notice($key); }}\n"
        "}\n",
        f"close the {notice_id!r} notice",
    )


def _restart_gateway(vm: SmokeVM) -> None:
    """The package's own restart of the gateway: the rc script's restart verb."""
    restarted = _sh(vm, f"{PROXY_RC} restart", timeout=120.0)
    assert restarted.returncode == 0, f"rc restart failed: {restarted.stdout!r} {restarted.stderr!r}"


def _assert_degraded_but_serving(rig: Rig, proxy_on: State, part: str, notice_text: str, allowed: str) -> None:
    """The gateway restarted with `part` broken still serves: Unbound stays moved, an allowed name is forwarded on
    port 53, the status is Running with `part` degraded and the startup notice names it."""
    vm = rig.vm
    _wait_local_forwards(vm, allowed)
    after = _capture(vm)
    diagnostics = _diagnostics(vm)
    assert after.unbound == proxy_on.unbound and after.moved, (
        f"config.xml's Resolver changed or Unbound no longer runs moved (moved: {after.moved}):\n"
        f"expected {proxy_on.unbound}\nactual {after.unbound}\n{diagnostics}"
    )
    assert h.config_get(vm, CFG_PROXY) == "on", f"pfB-DNS did not stay on:\n{diagnostics}"
    status = _dns_status(vm)
    assert status["service"] == "Running", f"service: expected 'Running', got {status['service']!r}\n{diagnostics}"
    degraded = _degraded(status)
    assert part in degraded, f"degraded: expected a {part!r} row, got {degraded}\n{diagnostics}"
    notices = _startup_notices(vm)
    assert any(notice_text in text for text in notices), (
        f"startup notice: expected one naming {notice_text!r}, got {notices}\n{diagnostics}"
    )


@pytest.mark.timeout(1200)
def test_an_unusable_tls_certificate_leaves_pfb_dns_answering_with_dot_not_served(rig: Rig, proxy_on: State) -> None:
    """A gateway with no usable certificate still serves port 53 and forwards, and says DoT is not served (#3848).

    Given pfB-DNS on with DoT, a DoT query for a listed name blocked, and /var/etc/pfb_dns/tls.pem overwritten with
      non-empty garbage (the rc start rewrites it only when missing),
    When the gateway is restarted the way the package does and the start is confirmed (without a save's certificate
      sync, which would rewrite the file from config.xml and hand it to the gateway: the garbage would be gone),
    Then port 53 on the box forwards an allowed name; pfb_dns_status() says Running with a `tls_certificate` degraded
      row and every DoT row not served; the startup notice names the certificate; Unbound still runs moved.
      A save writes the certificate again, the Outpost hands it over, and DoT blocks the listed name again.
    """
    vm, client, names = rig.vm, rig.client, rig.names
    allowed = h.unique_domain("degraded-tls")
    try:
        assert _is_on(proxy_on), f"pfB-DNS is not serving with Unbound moved: {proxy_on}"
        blocked, raw = _query(client, names.blocked, dot=True)
        assert h.is_null_ip(blocked), f"before the corruption, DoT {names.blocked}: expected the block {blocked}\n{raw}"
        assert "tls_certificate" not in _degraded(_dns_status(vm)), "the certificate is degraded before the test"
        _close_startup_notices(vm)

        written = _sh(vm, f"echo 'not a certificate' > {TLS_PEM}")
        assert written.returncode == 0, f"corrupting {TLS_PEM} failed: {written.stderr!r}"
        _restart_gateway(vm)
        _php_ok(vm, STATUS_BOOTSTRAP + "pfb_dns_proxy_confirm_ready();", "confirm the gateway's start")

        _assert_degraded_but_serving(rig, proxy_on, "tls_certificate", "no usable certificate", allowed)
        forwarded, raw = _drill_local(vm, allowed)
        assert h.resolves_to(forwarded, STUB_DNS_A), f"allowed {allowed}: expected {STUB_DNS_A}, got {forwarded}\n{raw}"
        transports = _dns_status(vm)["transports"]
        rows = (transports or {}).get("dot", {}).get("rows") or []
        states = {row["state"] for row in rows}
        assert rows and states == {"not_served"}, f"DoT rows: expected only 'not_served', got {states}: {transports}"
    finally:
        try:
            _apply(vm)  # a save writes the certificate again; its reconcile hands it to the running gateway
            _wait_proxy_serves(rig)
            h.wait_until(lambda: h.is_null_ip(_query(client, names.blocked, dot=True)[0]), timeout=120.0, interval=3.0)
            after = _degraded(_dns_status(vm))
            assert "tls_certificate" not in after, f"after the save: expected no tls_certificate row, got {after}"
        finally:
            _close_startup_notices(vm)
