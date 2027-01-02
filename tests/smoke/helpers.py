"""Per-case loop primitives for the ADR-04 live-VM smoke matrix (Phase 4).

The Phase-5 matrix composes these into one call per case:

    deploy(vm)                      # install the branch-under-test .pkg
    with case(vm, feeds, spec):     # inject -> reload -> (probe) -> reset
        dns_probe(vm, name, "A")
        pfctl_table_members(vm, alias)

Everything here drives the REAL production paths:

* deploy wraps ``scripts/install-pkg.sh`` (``pkg add`` -> POST-INSTALL -> the
  package is registered, Unbound rewired) — the EVOLVED deploy. The superseded
  ``scripts/deploy.sh`` rsync overlay is NOT used (it does not register the
  package or run POST-INSTALL). The .pkg path comes from a parameter / the
  ``SMOKE_PKG`` env (Phase 6 provides it; the FreeBSD build job emits it).
* inject() writes pfBlockerNG config AND the case's Unbound control records via
  the pfSense config API over ``pfSsh.php`` (``config_set_path`` /
  ``write_config``). Control records go in as DNS-Resolver Host Overrides
  (``unbound/hosts``) IN CONFIG, BEFORE the feed update: host overrides are the
  supported name->IP mechanism, they generate ``host_entries.conf`` (Unbound-
  included), and they survive the pfBlockerNG reload — which manages its OWN
  ``unbound.conf`` via ``pfb_stop_start_unbound`` and never calls
  ``services_unbound_configure``, so set_control_records() runs that itself to
  regenerate ``host_entries.conf`` before the reload.
  (Custom Options were tried first; a pfBlockerNG reload never re-applies them.)
* reload() runs the PHP CLI cron verbs (``update`` / ``updateip`` /
  ``updatednsbl``) — the exact cron entry point, no wrapper. reset() runs
  ``clearip`` / ``cleardnsbl`` then a forced ``update`` (pfBlockerNG caches
  feeds; an edited fixture is re-fetched only on a force) — the Phase-3
  session-isolation reset.
* dns_probe / pfctl probes + their assert helpers observe the two paths.

Import-safety: this module is imported only by the smoke suite (which is
``--ignore``d at default collection). Its only non-stdlib touch (dnspython,
via :func:`tests.smoke.conftest.resolve_a`) is deferred into the probe call,
so importing this module does not require the smoke deps.
"""

from __future__ import annotations

import base64
import contextlib
import functools
import hashlib
import ipaddress
import json
import math
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Concatenate, NamedTuple, ParamSpec

from ..timing import step_min_seconds, timed, timed_step  # issue #605 — per-step timing (PFB_TIMING)
from . import cron_entries
from ._matrix import own_variant
from .conftest import (
    DEFAULT_BOOT_TIMEOUT,
    FIXTURES_DIR,
    GUEST_TO_HOST_ALIAS,
    SMOKE_DIR,
    STUB_DNS_A,
    WAIT_READY_SH,
    SmokeVM,
    resolve_a,
)

# --------------------------------------------------------------------------- #
# Paths / constants
# --------------------------------------------------------------------------- #

# Diagnostics dir, RELATIVE to the workspace cwd (where pytest runs) unless
# PFB_DIAG_DIR is absolute. The smoke workflow's "Upload diagnostics" step globs
# ``smoke-diag/**`` -- so anything dropped here is uploaded.
# ponytail: `or "smoke-diag"` guards an exported-empty PFB_DIAG_DIR (Path("") == cwd,
# which escapes the CI upload globs); the `or` treats both None and "" as absent.
DIAG_DIR = Path(os.environ.get("PFB_DIAG_DIR") or "smoke-diag")

INSTALL_PKG_SH = SMOKE_DIR.parent.parent / "scripts" / "install-pkg.sh"
PHP_BIN = "/usr/local/bin/php"
# pfSense developer shell — runs PHP in the fully-bootstrapped env (config
# loaded + locked), so config_set_path/write_config persist a valid config.xml.
PFSSH_BIN = "/usr/local/sbin/pfSsh.php"
PFB_CLI = "/usr/local/www/pfblockerng/pfblockerng.php"
PFB_INC = "/usr/local/pkg/pfblockerng/pfblockerng.inc"
PFB_WWW_DIR = "/usr/local/www/pfblockerng"
PFCTL = "/sbin/pfctl"

# issue #1219: where Core's GeoIP conversion (extra:dcc) reads MaxMind's country database from —
# a purely local conversion, no credential gate.
GEOIP_SHARE_DIR = "/usr/local/share/pfb_core/geoip"

# pfSense config API roots (see pfblockerng.inc).
CFG_GLOBAL = "installedpackages/pfblockerng/config/0"
CFG_DNSBL_SETTINGS = "installedpackages/pfblockerngdnsblsettings/config/0"
# Issue #6119: the groups, whose `item` entries refer to feeds, and the feeds, each stored once by its ID.
CFG_DNSBL_GROUPS = "installedpackages/pfblockernggroupsdnsbl/config"
CFG_IP_V4_GROUPS = "installedpackages/pfblockernggroupsv4/config"
CFG_IP_V6_GROUPS = "installedpackages/pfblockernggroupsv6/config"
CFG_DNSBL_FEEDS = "installedpackages/pfblockerngfeedsdnsbl/config"
CFG_IP_V4_FEEDS = "installedpackages/pfblockerngfeedsv4/config"
CFG_IP_V6_FEEDS = "installedpackages/pfblockerngfeedsv6/config"
# The groups of an earlier version, their feeds as rows: the package converts and removes them (replace_groups_php()).
CFG_DNSBL_LISTS = "installedpackages/pfblockerngdnsbl/config"
CFG_IP_V4_LISTS = "installedpackages/pfblockernglistsv4/config"
CFG_IP_V6_LISTS = "installedpackages/pfblockernglistsv6/config"
CFG_IP_SETTINGS = "installedpackages/pfblockerngipsettings/config/0"
# DNS-Resolver Host Overrides: control names go here (see set_control_records).
CFG_UNBOUND_HOSTS = "unbound/hosts"

NULL_IP4 = "0.0.0.0"

# pfBlockerNG only builds the IP deny rule when an inbound/outbound interface is
# configured (inc:10132 "Inbound interface option not configured"); the alias
# table builds regardless. The wizard sets these — the harness must too.
# Env-overridable; "wan" is the one interface a default single-NIC pfSense has.
# `or` (not get's default) so a set-but-empty env var still falls back.
SMOKE_IP_IFACE = os.environ.get("SMOKE_IP_IFACE") or "wan"


def unique_domain(label: str = "pfbsmoke") -> str:
    """A collision-proof, NON-reserved test domain, e.g. ``blocked-<uuid4hex>.com``.

    Test domains MUST avoid the RFC 6761 special-use TLDs (``.test``, ``.example``,
    ``.invalid``, ``.localhost``, ``.onion``) and ``home.arpa``: DNSBL runs in the
    pfB-DNS decider, which answers a listed name before Unbound is asked, but an
    unlisted name under ``.test`` / ``.invalid`` reaches Unbound's built-in
    ``local-zone`` and is answered NXDOMAIN, so a not-blocked name there never gets
    the upstream's answer. A random
    UUIDv4 under ``.com`` can't collide with a real domain. The
    ``<label>-`` prefix keeps the first label from starting with a digit.
    """
    return f"{label}-{uuid.uuid4().hex}.com"


# --------------------------------------------------------------------------- #
# ABP feed construction (ADR-07/ADR-62)
# --------------------------------------------------------------------------- #
# ADR-62 deleted the feed-level ABP header sniff ($easylist/format_hint='abp');
# every feed now takes the SAME per-line path, and an ABP-shaped line (||/@@
# anchors, /regex/, ##-family) is captured verbatim regardless of which feed it
# sits in. The ``[Adblock Plus 2.0]`` header line itself is just an ordinary
# bracket-wrapped control line now, dropped by the universal control-line skip
# (pfb_dnsbl_is_skippable_control_line) like any other '[...]' — it carries no
# special meaning, but keeping it documents the shape real ABP feeds ship with.

ABP_HEADER = "[Adblock Plus 2.0]"


def abp_feed(*lines: str) -> str:
    """Build a realistic ABP-style feed body: the ``[Adblock Plus 2.0]`` marker
    line followed by raw ABP ``lines`` (``||d^`` / ``@@||d^`` / ``/re/`` /
    ``||d^$important`` / ``0.0.0.0 host`` ...), one per line.

    Deliver via :func:`write_local_feed` and pass the path as a feed/extra-row
    URL; each ABP-shaped line is captured and routed to ``parse_abp`` on its own
    merits (ADR-62 per-line capture, not a feed-level header sniff) — the header
    line itself carries no special meaning, but real ABP feeds ship with one.
    """
    return ABP_HEADER + "\n" + "\n".join(lines) + "\n"


# UTF-8 BOM (EF BB BF). Real-world feeds occasionally emit it before the first
# line; the per-line BOM-strip (pfb_dnsbl_strip_bom) must look THROUGH it so the
# header line still classifies as an ordinary skippable '[...]' control line.
ABP_BOM = "\ufeff"


def abp_feed_bom(*lines: str) -> str:
    """:func:`abp_feed` with a leading UTF-8 BOM before the ``[Adblock Plus 2.0]``
    header. A BOM that masked the bracket shape would leave the header line
    un-skipped and reaching domain validation as garbage — the live
    distinguisher for the per-line BOM-strip running before line classification."""
    return ABP_BOM + abp_feed(*lines)


# --------------------------------------------------------------------------- #
# Case specification (declarative input the matrix fills in)
# --------------------------------------------------------------------------- #


class DnsblMode(str, Enum):
    """The block shape a DNSBL case expects for a matched name.

    On ``devel`` (python-mode-only) the shapes are:

    * ``NULL`` — NOERROR + ``0.0.0.0`` / ``::0``; per-list
      ``logging='disabled'`` → ``logging_type='2'`` → ``null_blocking=True``
      in ``pfb_unbound.py:evaluate_domain``.
    * ``NULL_LOG`` — the ``NULL`` shape, logged; per-list ``logging='disabled_log'`` →
      ``logging_type='0'``. Issue #4053 removed the VIP shape this replaced as the default.
    * ``NXDOMAIN`` — a bare NXDOMAIN rcode, no records (issue #31); per-list
      ``logging='nxdomain_log'`` → ``logging_type='3'`` → ``operate()`` returns
      ``RCODE_NXDOMAIN`` with no DNSMessage. (The ``nxdomain`` / no-logging
      variant '4' yields the IDENTICAL shape — only the dnsbl.log line differs,
      which this on-box DNS-shape probe cannot observe, so it is unit-pinned in
      ``TestEvaluateDomainOracleRows`` (go/pfb_core/dns/decider) rather than duplicated here.)

    Before issue #31, NXDOMAIN was only reachable via SafeSearch; it is now a
    selectable per-list DNSBL block response.
    """

    NULL = "null"
    NULL_LOG = "null_log"
    NXDOMAIN = "nxdomain"


@dataclass
class DnsblCase:
    """A DNSBL matrix case: one feed (served by mock_feeds) + its block mode.

    Fields and the config path each one sets:

      aliasname     -> CFG_DNSBL_GROUPS/<n>/aliasname  (alias = DNSBL_<aliasname>)
      feed_url      -> the url of its feed in CFG_DNSBL_FEEDS  (a mock_feeds.feed_url)
      header        -> the name of that feed
      pre_script    -> the Pre-Process Script of that feed, "" for none
      mode          -> response shape: NULL/NULL_LOG/NXDOMAIN, set via per-list 'logging'
                       (on ``next`` python mode is always on; dnsbl_mode /
                       pfb_py_block are dead config keys)
      wildcard      -> feed entry style; a wildcard feed line blocks subdomains
      whitelist     -> the Custom Source User_DNSBL_Whitelist on Permit; a leading '.'
                       adds the whole subtree. Written as the former setting, which
                       ``replace_groups_php`` has the package convert (issue #6162)
      tld_blacklist -> the Custom Source User_TLD_Blacklist (TLDs) on Deny, written
                       the same way; it is off unless ``tld_enabled``
      no_aaaa       -> the Custom Source User_No_AAAA on No AAAA, written the same way (issue #6168)
      dnsbl_ip_action -> CFG_DNSBL_SETTINGS/action (the "DNSBL IP" firewall
                       feature): "" (Disabled) or e.g. "Deny_Both". When set,
                       IP literals embedded in the DNSBL feed populate the
                       pfB_DNSBLIP_{v4,v6} alias tables (dual-stack contract).
      control_local_data -> {name: {"A": ip, "AAAA": ip6}} injected as DNS-
                       Resolver Host Overrides (unbound/hosts) BEFORE update
      control_local_zone -> unused by the matrix; host overrides can't express a
                       local-zone (DNSBL builds its own blocking zones)

    ADR-07 ABP extensions (all default-empty -> the existing matrix is byte-for-
    byte unchanged; only an ABP case populates them):

      extra_rows    -> additional (header, feed_url) ROWS appended to the SAME
                       DNSBL list group. Each row's ``||``/``@@`` lines are captured
                       per-line INDEPENDENTLY, so two ABP-bodied rows == two ABP
                       feeds whose rules the Python build MERGES — this is how a
                       cross-feed ``@@``/``$badfilter`` (an exception/prune in feed
                       B acting on a block in feed A) is exercised end-to-end.
      user_regex    -> the Custom Source User_Regex_Blacklist (Regular expressions)
                       on Deny, converted as ``whitelist`` is. User regex are sovereign
                       block patterns; they are entries of their group and do not count
                       toward GetDNSStatus's dnsbl.regex.
      regex_cap     -> the opt-in "Limit Regex Length to 200 Characters" static cap
                       (CFG_DNSBL_SETTINGS/pfb_regex_cap 'on', inc:2685 -> ini
                       regex_cap=on). When on, an over-length (>200) pattern is
                       DROPPED at load for FEED and USER regex (the inlined
                       len > REGEX_STATIC_LEN_CAP check), so it never enters a regex container
                       or the admitted count. A pattern RE2 does not compile is
                       dropped always-on by the decider (go/pfb_core/dns/decider/regexrules,
                       #4322), independent of this flag.
      custom_domains -> the DNSBL Group "Custom_List" (the list's base64 'custom'
                       field). pfBlockerNG auto-generates a synthetic
                       '{aliasname}_custom' row from it (inc:7752) which the manifest
                       tags provenance='user' -> the Python build bands those domains
                       as a SOVEREIGN user block (7), beating any feed allow (the user
                       is the sovereign; lists are automated). This is the GUI
                       Custom_List / the alerts "add to DNSBL customlist" button.
    """

    aliasname: str
    feed_url: str
    mode: DnsblMode = DnsblMode.NULL_LOG
    header: str = "smoketest"
    pre_script: str = ""
    wildcard: bool = False
    whitelist: list[str] = field(default_factory=list)
    dnsbl_ip_action: str = ""
    control_local_data: dict[str, dict[str, str]] = field(default_factory=dict)
    control_local_zone: dict[str, str] = field(default_factory=dict)
    extra_rows: list[tuple[str, str]] = field(default_factory=list)
    user_regex: list[str] = field(default_factory=list)
    regex_cap: bool = False
    custom_domains: list[str] = field(default_factory=list)
    # cname_validation -> the "CNAME Validation" toggle (CFG_DNSBL_SETTINGS/pfb_cname
    # 'on', inc:852 -> ini python_cname). When on, pfb_unbound.py walks a resolved
    # answer's CNAME chain (operate(), gated on python_cname + an_numrrsets>1) and
    # blocks the ORIGINAL name if any CNAME target is on the blocklist (re-attributed
    # to the queried name, b_type '_CNAME'). Off (default): only the queried name is
    # checked, so a name whose CNAME target is blocked still resolves.
    cname_validation: bool = False
    # idn_mode -> the "IDN Blocking" selector (CFG_DNSBL_SETTINGS/pfb_idn, ADR-08).
    # 'off'/'' -> no IDN action; 'all' -> block every xn-- (legacy blunt); 'confusable'
    # -> the TR39 mixed-script homoglyph analyzer (pfb_unbound.py classify_idn). ``None``
    # (default) emits nothing -> the existing matrix is unchanged. The two sub-toggles
    # apply only in Confusable mode (pfb_unbound.py idn_confusable_action): block_malicious
    # (default ON) blocks a clearly-malicious homoglyph, else alerts; escalate_suspicious
    # (default OFF) escalates the suspicious/flagged tier from alert to block.
    idn_mode: str | None = None
    idn_block_malicious: bool | None = None
    idn_escalate_suspicious: bool | None = None
    # control -> "DNSBL Control" (CFG_DNSBL_SETTINGS/pfb_control -> ini python_control). On:
    # the next reload starts the pfb_control_watcher reader thread so CLI commands take
    # effect. Carried on the case so inject()'s settings replace writes it with the other
    # toggles (#588) — nothing relies on a pre-inject write surviving. None (default) emits
    # nothing -> the existing matrix is unchanged.
    control: bool | None = None
    # control_legacy -> the deprecated DNS-TXT control sub-path (pfb_control_legacy -> ini
    # python_control_legacy, emitted `on` only when BOTH pfb_control and pfb_control_legacy
    # are on, inc:4744). None (default) emits nothing.
    control_legacy: bool | None = None
    # tld_enabled -> the "TLD Function" toggle (CFG_DNSBL_SETTINGS/tld_wildcard).
    # On: the manifest-build TLD-Wildcard classifier runs with no blacklist/exclusion
    # configured -- a coarse regression guard (ADR-62 issue #1060) that TLD mode
    # coexisting with a plain feed does not disturb ordinary DNSBL blocking. False
    # (default) emits nothing.
    tld_enabled: bool = False
    tld_blacklist: list[str] = field(default_factory=list)
    no_aaaa: list[str] = field(default_factory=list)

    @property
    def alias(self) -> str:
        return f"DNSBL_{self.aliasname}"


@dataclass
class IpCase:
    """An IP matrix case: a feed of IPs -> a pf alias table + a rule.

    Fields and the config path each one sets:

      aliasname  -> CFG_IP_V4_GROUPS/<n>/aliasname  (alias table = pfB_<aliasname>)
      feed_url   -> the url of its feed in CFG_IP_V4_FEEDS
      header     -> the name of that feed
      action     -> CFG_IP_V4_GROUPS/<n>/action  (Deny_Both, etc.)
      custom     -> the lines of the group's Custom Source, a feed too (:func:`inject_ip_lists` only)
      family     -> "v4" (CFG_IP_V4_*) or "v6" (CFG_IP_V6_*)
      control_local_data / control_local_zone -> as DnsblCase
    """

    aliasname: str
    feed_url: str
    header: str = "smoketest"
    action: str = "Deny_Both"
    custom: str = ""
    family: str = "v4"
    control_local_data: dict[str, dict[str, str]] = field(default_factory=dict)
    control_local_zone: dict[str, str] = field(default_factory=dict)

    @property
    def alias(self) -> str:
        # pfBlockerNG suffixes IP alias tables by family: pfB_<aliasname>_<family>
        # (confirmed). The thin-slice IP case is IPv4, so the table + rule
        # reference pfB_<aliasname>_v4.
        return f"pfB_{self.aliasname}_{self.family}"


class SafeSearchEntry(NamedTuple):
    """One SafeSearch CNAME redirect: ``domain`` answers as a CNAME to ``target``, which the resolver chases."""

    domain: str
    target: str


# --------------------------------------------------------------------------- #
# Deploy — install the branch-under-test .pkg (evolved; NOT deploy.sh rsync)
# --------------------------------------------------------------------------- #


@timed_step("deploy")
def deploy(vm: SmokeVM, pkg_path: str | None = None, *, timeout: float = 300.0) -> None:
    """Install the branch's built .pkg onto the guest via install-pkg.sh.

    ``pkg add`` registers the package in pkg's DB, resolves RUN_DEPENDS from the
    LOCAL pkg db (this leg's image bakes its own row's RUN_DEPENDS, see
    scripts/lib/dep-reconcile.sh — so this is OFFLINE, no repo round-trip), and runs POST-INSTALL (menus,
    services, Unbound wiring) — fidelity
    the rsync overlay (``deploy.sh``) does not give. The .pkg is produced by the
    portable Linux build job (build-pkg-linux.yml); its path is ``pkg_path`` or ``SMOKE_PKG``.
    install-pkg.sh polls ``unbound-control status`` after POST-INSTALL, so on
    return Unbound is ready.

    Also reasserts the :data:`PFB_CRON_DISABLE_PATH` sentinel: Core's scheduled work must never
    start an Update mid-suite (issue #1179's flake). The suite drives work explicitly (#1204).
    """
    pkg = pkg_path or os.environ.get("SMOKE_PKG")
    if not pkg or not Path(pkg).is_file():
        raise RuntimeError(f"deploy needs a built .pkg (pkg_path or SMOKE_PKG); got {pkg!r}")

    argv = [
        "sh",
        str(INSTALL_PKG_SH),
        vm.ssh_target,
        "--pkg",
        pkg,
        "--port",
        str(vm.ssh_port),
        "--ssh-key",
        vm.ssh_key_path,
    ]
    # BEFORE the installer: POST-INSTALL arms the cron entry, so a sentinel written only
    # afterwards leaves a window in which Core's scheduled work can start an Update.
    _write_cron_disable_flag(vm, timeout=timeout)

    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    if result.returncode != 0:
        raise RuntimeError(
            f"install-pkg.sh failed (rc={result.returncode})\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    if result.stdout:
        print(result.stdout, end="")
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr)
    # Re-assert after POST-INSTALL: idempotent, and it fails loudly if the install removed dbdir.
    _write_cron_disable_flag(vm, timeout=timeout)

    # issue #1946: the install-time registry pass seeds ip/suppression at its #1907
    # default 'on', and Suppression drops the RFC 5737 documentation ranges (issue
    # #760) the fixture policy mandates — IP tables would never populate. Pin the
    # operator-uncheck baseline; suppression-semantics tests arrange the toggle
    # themselves. (reset_pfb_baseline() re-pins it after each module wipe.)
    pin = php_eval(
        vm,
        f"$ipcfg = config_get_path({_php_str(CFG_IP_SETTINGS)}, array());\n"
        "$ipcfg['suppression'] = 'off';\n"
        f"config_set_path({_php_str(CFG_IP_SETTINGS)}, $ipcfg);\n"
        "write_config('pfBlockerNG smoke: pin suppression off baseline');\n"
        "echo 'OK';",
        timeout=timeout,
    )
    if pin.returncode != 0 or "OK" not in pin.stdout:
        raise RuntimeError(f"suppression-off baseline pin failed: rc={pin.returncode} {pin.stderr!r} {pin.stdout!r}")


# Leave the box as a fresh boot has it. ``pkg delete -f`` empties pkg's database so the next ``deploy()``
# registers the services from scratch (issue #3724: ``pkg add`` of a package pkg still lists registers nothing);
# the DEINSTALL hooks also drop what install-from-repo.sh registered outside pkg.
_UNDEPLOY_SH = r"""
env ASSUME_ALWAYS_YES=yes pkg delete -fyg 'pfSense-pkg-pfBlockerNG*' >/dev/null 2>&1 || true
php -f /etc/rc.packages pfSense-pkg-pfBlockerNG DEINSTALL >/dev/null 2>&1 || true
php -f /etc/rc.packages pfSense-pkg-pfBlockerNG POST-DEINSTALL >/dev/null 2>&1 || true
rm -rf /usr/local/share/pfSense-pkg-pfBlockerNG /usr/local/share/pfSense-pkg-pfBlockerNG-devel
"""


def undeploy(vm: SmokeVM, *, timeout: float = 360.0) -> None:
    """Return a box that took the package outside ``deploy()`` to its fresh-boot state."""
    subprocess.run(
        vm.ssh_argv("/bin/sh"), input=_UNDEPLOY_SH, capture_output=True, text=True, timeout=timeout, check=False
    )


def _write_cron_disable_flag(vm: SmokeVM, *, timeout: float = 60.0) -> None:
    """Write the cron-disable sentinel on the guest, raising loudly on failure.

    mkdir -p first: dbdir does not exist before the package's first install.
    """
    _touch_cron_disable_flag(vm, timeout=timeout)
    boot_cmd = f"/bin/mkdir -p {PFB_OUTPOSTDIR} && /usr/bin/touch {PFB_CRON_DISABLE_PATH}"
    registered = php_eval(
        vm,
        "$cmds = config_get_path('system/earlyshellcmd', array());"
        "if (!is_array($cmds)) { $cmds = empty($cmds) ? array() : array($cmds); }"
        f"$cmd = {_php_str(boot_cmd)};"
        "if (!in_array($cmd, $cmds, TRUE)) {"
        "  $cmds[] = $cmd;"
        "  config_set_path('system/earlyshellcmd', $cmds);"
        "  write_config('pfBlockerNG smoke: permanently disable scheduled ticks');"
        "}"
        "echo 'OK';",
        timeout=timeout,
    )
    if registered.returncode != 0 or "OK" not in registered.stdout:
        raise RuntimeError(
            f"deploy: failed to persist cron-disable boot guard: rc={registered.returncode} "
            f"stdout={registered.stdout!r} stderr={registered.stderr!r}"
        )


def _keep_system_log_whole(vm: SmokeVM, *, timeout: float = 60.0) -> None:
    """Give system.log a size no run reaches, raising loudly on failure (issue #6375).

    The suite's own SSH logins fill pfSense's default of 500 KB in about ten minutes. A rotation in the middle of a
    test then moves the lines that test waits for to an older file. Only system.log changes: the package's own log
    keeps the rotation its tests check.
    """
    kept = php_eval(
        vm,
        "config_set_path('syslog/system_settings/logfilesize', '104857600');"  # bytes; newsyslog's file has KB
        "$saved = write_config('pfBlockerNG smoke: keep system.log whole');"
        "require_once('syslog.inc');"
        "system_log_rotation_setup();"
        "$conf = (string) file_get_contents('/var/etc/newsyslog.conf.d/pfSense.conf');"
        "echo $saved !== FALSE && $saved !== -1 && preg_match("
        "'#^/var/log/system[.]log[[:space:]].*[[:space:]]102400[[:space:]]#m', $conf)"
        " ? 'OK' : 'saved: ' . var_export($saved, TRUE) . PHP_EOL . $conf;",
        timeout=timeout,
    )
    if kept.returncode != 0 or "OK" not in kept.stdout:
        raise RuntimeError(
            f"boot: system.log can still rotate during a test: rc={kept.returncode} "
            f"stdout={kept.stdout!r} stderr={kept.stderr!r}"
        )


def _touch_cron_disable_flag(vm: SmokeVM, *, timeout: float = 60.0) -> None:
    """Reassert the scheduled-work off-switch without changing config.xml."""
    # NEVER REMOVE: every smoke test must keep scheduled work disabled for its entire lifetime.
    result = vm.ssh(f"/bin/mkdir -p {PFB_OUTPOSTDIR} && /usr/bin/touch {PFB_CRON_DISABLE_PATH}", timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(
            f"deploy: failed to write {PFB_CRON_DISABLE_PATH}: rc={result.returncode} "
            f"stdout={result.stdout!r} stderr={result.stderr!r}"
        )


def pkg_installed(vm: SmokeVM, *, timeout: float = 30.0) -> bool:
    """True iff the pfBlockerNG package files are present on the guest.

    A test that uninstalls the package (``pkg delete``) removes
    ``/usr/local/www/pfblockerng/pfblockerng.php``; a later test in the same
    (module-scoped) deploy then fails to reload. Used by the redeploy guard to
    detect that state. Probes the CLI entrypoint file, not pkg's DB, so it is a
    cheap single SSH round-trip.
    """
    result = vm.ssh("/bin/test", "-f", PFB_CLI, timeout=timeout)
    return result.returncode == 0


def pf_state_dump(vm: SmokeVM, *, timeout: float = 30.0) -> str:
    """Return a layered pf snapshot that localises where a bypass rule is lost.

    A redirect/DoT rule can vanish at three stages: config.xml (the sync wrote
    it) -> /tmp/rules.debug (filter_configure emitted it) -> live pf (pfctl
    loaded it). This dumps all three so the pytest log shows the exact stage:

      * CONFIG  — count of pfB_DNS_Redirect_*/pfB_DoT_Block_* rows in
                  config.xml nat/rule + filter/rule (the sync's output);
      * RULES.DEBUG — port-53/853 lines in the generated ruleset
                  (what filter_configure produced for pf);
      * LIVE PF — rdr (``pfctl -sn``) + block (``pfctl -sr``) 53/853 lines.

    A rule in CONFIG but absent from RULES.DEBUG => the pfSense rule generator
    dropped it (rule-shape problem). Present in RULES.DEBUG but absent from
    LIVE PF => a pfctl load error. Absent from CONFIG => the sync did not run.
    """
    # CONFIG: enumerate the pfB redirect/DoT rows (descr|type|interface|ipprotocol)
    # through pfSsh.php (fully bootstrapped — a bare `php -r` cannot read config).
    snippet = (
        "$o=array();\n"
        "foreach(config_get_path('nat/rule',array()) as $r){\n"
        "  $d=(string)($r['descr']??'');\n"
        "  if(strpos($d,'pfB_DNS_Redirect_')===0){\n"
        "    $o[]='NAT '.$d.'|'.($r['interface']??'').'|'.($r['ipprotocol']??'').'|tgt='.($r['target']??'');}\n"
        "}\n"
        "foreach(config_get_path('filter/rule',array()) as $r){\n"
        "  $d=(string)($r['descr']??'');\n"
        "  if(strpos($d,'pfB_DNS_Redirect_')===0||strpos($d,'pfB_DoT_Block_')===0){\n"
        "    $o[]='FILT '.$d.'|'.($r['type']??'').'|'.($r['interface']??'').'|'.($r['ipprotocol']??'')\n"
        "      .'|disabled='.(isset($r['disabled'])?'1':'0').'|tracker='.($r['tracker']??'-');}\n"
        "}\n"
        "echo '<<CFG>>'.implode(' ## ',$o).'<<END>>';"
    )
    cfg_res = php_eval(vm, snippet, timeout=timeout)
    cfg = ""
    if "<<CFG>>" in cfg_res.stdout and "<<END>>" in cfg_res.stdout:
        cfg = cfg_res.stdout.split("<<CFG>>", 1)[1].split("<<END>>", 1)[0]
    # rules.debug freshness (mtime + total lines) tells us whether filter_configure()
    # actually re-ran this reload, plus the LAN/rdr/self lines so we see if the rule
    # was emitted at all. `SmokeVM.ssh` routes every command through `/bin/sh -c`
    # (the remote argv is re-quoted into one POSIX-sh command line), so these tokens
    # — including the grep ERE with `|`/`(`/`$` — reach the program intact rather
    # than being re-parsed by pfSense root's tcsh login shell. BSD stat
    # (pfSense/FreeBSD): %m = mtime epoch, %z = size — joined with no space so the
    # one field stays readable. `now=` is the capture epoch for fresh-vs-stale reads.
    st = vm.ssh("/usr/bin/stat", "-f", "mtime=%m_size=%z", "/tmp/rules.debug", timeout=timeout)
    now = vm.ssh("/bin/date", "+now=%s", timeout=timeout)
    wc = vm.ssh("/usr/bin/wc", "-l", "/tmp/rules.debug", timeout=timeout)
    meta_str = " ".join(f"{st.stdout} {now.stdout} {wc.stdout}".split())
    dbg = vm.ssh(
        "/usr/bin/grep",
        "-nE",
        "Redirect|DoT|rdr|\\(self\\)|port (= )?(53|853)|on \\$LAN|on \\$OPT",
        "/tmp/rules.debug",
        timeout=timeout,
    )
    sn = vm.ssh(PFCTL, "-sn", timeout=timeout)
    sr = vm.ssh(PFCTL, "-sr", timeout=timeout)

    # pfctl renders port 53 as the /etc/services name `domain` (853 likewise may render by
    # name), so match the service name as well as the numeric form. A numeric-only filter
    # reports a misleading "rdr: 0" when the rule IS loaded — it bit this very test.
    def _port53ish(ln: str) -> bool:
        return "53" in ln or "853" in ln or "domain" in ln

    rdr = [ln for ln in sn.stdout.splitlines() if "rdr" in ln and _port53ish(ln)]
    blk = [ln for ln in sr.stdout.splitlines() if "block" in ln and _port53ish(ln)]
    dbg_lines = [ln for ln in dbg.stdout.splitlines() if ln.strip()]
    # Dry-run the generated ruleset (parse-only, never loads). This DISTINGUISHES
    # the two ways a rule "in rules.debug" fails to reach live pf: a clean dry-run
    # means filter_configure's pf load succeeded and the rule simply was not emitted
    # (rule-shape/generator skip); a non-zero dry-run with a parse error means pf
    # REJECTED the ruleset (e.g. a `to ! (self)` redirect pfctl won't accept), so the
    # kernel kept the prior rule set and the whole reload was a silent no-op.
    nf = vm.ssh(PFCTL, "-nf", "/tmp/rules.debug", timeout=timeout)
    nf_msg = " ".join((nf.stderr or nf.stdout or "").split()) or "(clean)"
    return (
        f"[CONFIG rows] {cfg.strip()}\n"
        f"[rules.debug meta] {meta_str}\n"
        f"[RULES.DEBUG lan/rdr/self/53/853: {len(dbg_lines)}] " + " || ".join(dbg_lines[:12]) + "\n"
        f"[pfctl -nf dry-run] rc={nf.returncode} {nf_msg[:400]}\n"
        f"[LIVE PF rdr: {len(rdr)}] " + " || ".join(rdr[:6]) + "\n"
        f"[LIVE PF block: {len(blk)}] " + " || ".join(blk[:6])
    )


_ALIAS_RE = re.compile(r"^[A-Za-z0-9_]+$")


def _pre_stall_text(buf: str | bytes | None) -> str:
    """Decode what a probe wrote before it hung.

    TimeoutExpired carries the pre-stall buffer UNDECODED (bytes) even under ``text=True``,
    and the stall truncates at an arbitrary byte — so it routinely ends mid-UTF-8 sequence.
    """
    if buf is None:
        return ""
    return buf if isinstance(buf, str) else buf.decode("utf-8", errors="replace")


def _tolerate_timeout(call: Callable[[], subprocess.CompletedProcess[str]]) -> subprocess.CompletedProcess[str]:
    """issue #1252: a stalled TRANSPORT is a FAILED PROBE, not a raw exception wrecking the dump.

    rc 124 (the conventional timeout code) is what makes every rc-based verdict branch below
    treat the stall as the failed probe it is. The partial output is kept: unusable as PROOF,
    but it is precisely the diagnostic this dump exists to surface.
    """
    try:
        return call()
    except subprocess.TimeoutExpired as exc:
        stderr = f"transport timeout after {exc.timeout}s"
        return subprocess.CompletedProcess(exc.cmd, 124, _pre_stall_text(exc.stdout), stderr)


def alias_rule_dump(vm: SmokeVM, alias: str, *, timeout: float = 30.0) -> str:
    """Return a layered snapshot naming WHERE a pfB alias's auto-rule was lost.

    The single-shot rule read is authoritative after its caller's sync boundary; a
    missing rule naming ``alias`` is therefore a real assertion failure.
    Two very different causes produce that, and only the layer that still has the rule
    tells them apart, so dump all three:

      * CONFIG — ``filter/rule`` rows whose source/destination address IS ``alias`` (what the
        pfBlockerNG sync wrote to config.xml). A rule merely NAMING the alias in its ``descr``
        does not count: descr is a label, and a label must never satisfy "a rule references
        this table" — that would report the rule as generated when nothing enforces it;
      * RULES.DEBUG — ``alias`` in ``/tmp/rules.debug`` (what filter_configure emitted);
      * LIVE PF — ``alias`` in ``pfctl -sr``, plus whether the pf table itself exists.

    The reported ``[STAGE LOST]`` is the verdict: absent from CONFIG ⇒ the rule was never
    generated (a product bug, NOT reload lag); in CONFIG but not RULES.DEBUG ⇒ the pfSense
    rule generator dropped it; in RULES.DEBUG but not LIVE PF ⇒ filter_configure has not
    applied it yet (genuine lag) or pfctl rejected the ruleset; present at all three ⇒ the
    single-shot read saw stale state.

    A FAILED PROBE is never a missing rule: if one of the three VERDICT probes — the config
    read, the rules.debug grep, or ``pfctl -sr`` — errors out OR its transport stalls
    (``subprocess.TimeoutExpired``), the verdict is ``UNPROVEN``: a broken or stalled probe
    reads as an empty layer, and silently blaming the product for a pfSsh.php error or a hung
    SSH is exactly the misdiagnosis this helper exists to prevent (issue #1239, #1252). The
    fourth probe, ``pfctl -sTables``, only annotates whether the table exists — a failure
    there reports that line as ``UNKNOWN`` and leaves the verdict to the three layers.

    The ruleset layers use :func:`_rule_line_has_alias`, the same match rule
    :func:`pfctl_rule_has_alias` applies, so the dump cannot contradict the assertion it explains.
    """
    # fullmatch, not match: `$` also matches just before a TRAILING newline, so `match()` would
    # admit "pfB_x\n" into the PHP string literal below.
    if not _ALIAS_RE.fullmatch(alias):
        raise ValueError(f"alias must be a bare pf table name ([A-Za-z0-9_]+), got {alias!r}")

    # pfSsh.php, not `php -r`: only it can read the config.
    snippet = (
        f"$a='{alias}';\n"
        "$o=array();\n"
        "foreach(config_get_path('filter/rule',array()) as $r){\n"
        "  $s=(string)($r['source']['address']??'');\n"
        "  $d=(string)($r['destination']['address']??'');\n"
        "  if($s===$a||$d===$a){\n"
        "    $o[]=(string)($r['descr']??'').'|'.($r['type']??'').'|if='.($r['interface']??'')\n"
        "      .'|'.($r['ipprotocol']??'').'|src='.$s.'|dst='.$d\n"
        "      .'|disabled='.(isset($r['disabled'])?'1':'0');}\n"
        "}\n"
        "echo '<<CFG>>'.implode(' ## ',$o).'<<END>>';"
    )
    cfg_res = _tolerate_timeout(lambda: php_eval(vm, snippet, timeout=timeout))
    cfg = ""
    # The sentinels are the ONLY proof the snippet ran to completion: pfSsh.php exits 0 even
    # when the PHP inside it fatals, so rc alone cannot tell a clean empty result from a crash.
    cfg_ok = cfg_res.returncode == 0 and "<<CFG>>" in cfg_res.stdout and "<<END>>" in cfg_res.stdout
    if cfg_ok:
        cfg = cfg_res.stdout.split("<<CFG>>", 1)[1].split("<<END>>", 1)[0]

    # grep: rc 0 = matched, rc 1 = no match (a real answer), rc >= 2 = the grep itself failed
    # (missing/unreadable /tmp/rules.debug) — only the last is an unusable probe.
    dbg = _tolerate_timeout(lambda: vm.ssh("/usr/bin/grep", "-n", alias, "/tmp/rules.debug", timeout=timeout))
    sr = _tolerate_timeout(lambda: vm.ssh(PFCTL, "-sr", timeout=timeout))
    dbg_ok = dbg.returncode in (0, 1)
    sr_ok = sr.returncode == 0
    dbg_lines = [ln for ln in dbg.stdout.splitlines() if _rule_line_has_alias(ln, alias)]
    live = [ln for ln in sr.stdout.splitlines() if _rule_line_has_alias(ln, alias)]

    tables_res = _tolerate_timeout(lambda: vm.ssh(PFCTL, "-sTables", timeout=timeout))
    tables_ok = tables_res.returncode == 0
    table_exists = alias in [ln.strip() for ln in tables_res.stdout.splitlines()] if tables_ok else None

    broken = [
        name
        for name, ok in (("CONFIG(pfSsh)", cfg_ok), ("RULES.DEBUG(grep)", dbg_ok), ("LIVE PF(pfctl -sr)", sr_ok))
        if not ok
    ]
    if broken:
        stage = (
            f"UNPROVEN — a probe FAILED ({', '.join(broken)}), so an empty layer below proves nothing. "
            f"rc: pfSsh={cfg_res.returncode} grep={dbg.returncode} pfctl-sr={sr.returncode}"
        )
    elif not cfg.strip():
        stage = f"CONFIG — no filter/rule references {alias}: the rule was NEVER generated (product bug, not lag)"
    elif not dbg_lines:
        stage = "RULES.DEBUG — in config.xml but never emitted into the ruleset (rule generator dropped it)"
    elif not live:
        stage = "LIVE PF — emitted but not loaded: filter_configure has not applied it yet (lag), or pfctl refused it"
    else:
        stage = "NONE — the rule is present at all three layers; the single-shot read saw stale state"

    return (
        f"[STAGE LOST] {stage}\n"
        f"[CONFIG rows] {cfg.strip()}\n"
        f"[RULES.DEBUG {alias}: {len(dbg_lines)}] " + " || ".join(dbg_lines[:12]) + "\n"
        f"[LIVE PF -sr {alias}: {len(live)}] " + " || ".join(live[:6]) + "\n"
        f"[pf table {alias} exists] {'UNKNOWN (pfctl -sTables failed)' if table_exists is None else table_exists}"
    )


def deinstall_debug(vm: SmokeVM, *, timeout: float = 30.0) -> str:
    """Return deinstall-sweep evidence for the uninstall-survival failures.

    After ``pkg delete`` the pfBlockerNG log persists at /var/log/pfblockerng.
    Surfaces the deinstall/sweep lines so a 'rule survived uninstall' failure
    shows whether pfblockerng_php_pre_deinstall_command + the owned-object sweep
    ran at all (vs ran but missed the rows). Best-effort; tolerates a missing log.
    """
    log = vm.ssh(
        "/usr/bin/grep",
        "-iE",
        "deinstall|sweep|orphan firewall",
        "/var/log/pfblockerng/pfblockerng.log",
        timeout=timeout,
    )
    lines = [ln for ln in log.stdout.splitlines() if ln.strip()]
    return f"[deinstall/sweep log lines: {len(lines)}]\n" + "\n".join(lines[-12:])


# --------------------------------------------------------------------------- #
# Local feed file — write a list directly under /var/db/pfblockerng/<name> and
# use its PATH as the source (pfBlockerNG accepts a local path in a source's URL
# field, re-read each update). More reliable in CI than the HTTP mock fetch.
# --------------------------------------------------------------------------- #


PFB_DBDIR = "/var/db/pfblockerng"
# issue #4450: Core's data (list folders, masterfile, markers, DNS statistics) lives in its own subfolder
PFB_COREDBDIR = "/var/db/pfblockerng/core"
# issue #4450: the driver's own files (ledgers, locks, markers, caches) live in their own folder, never in Core's
PFB_OUTPOSTDIR = "/var/db/pfb_outpost"
# issue #1204: presence-only sentinel pfb_cron_disabled() checks — mirrors
# pfb_cron_disable_path()'s default (pfblockerng.inc). Written at boot before deploy so the
# guest's own scheduled work never races the suite; never gates a receive's pending-change notice (#4599).
PFB_CRON_DISABLE_PATH = f"{PFB_OUTPOSTDIR}/.pfb_cron_disable"


def write_local_feed(vm: SmokeVM, name: str, contents: str, *, timeout: float = 30.0, folder: str = PFB_DBDIR) -> str:
    """Write ``contents`` to /var/db/pfblockerng/<name> on the guest (or to ``folder``/<name>); return the path.

    The file goes DIRECTLY under /var/db/pfblockerng (NOT the deny/permit/native
    subdirs — those are pfBlockerNG's own reload output). The path is then used
    as the feed source's URL field.

    ``mkdir -p`` the data dir first: pfBlockerNG's POST-INSTALL does NOT create it
    (only a reload/update does), so a case that writes its feed BEFORE its first
    reload — e.g. the whole ABP matrix's first test — would otherwise hit
    ``tee: …: No such file or directory``.
    """
    path = f"{folder}/{name}"
    # Ensure the data dir exists FIRST, as its own simple round-trip, so the tee
    # below keeps stdin free for the file contents (no `mkdir … && tee …` pipeline
    # competing for stdin). `SmokeVM.ssh` already routes the argv through `/bin/sh`.
    mk = subprocess.run(
        vm.ssh_argv("/bin/mkdir", "-p", folder),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if mk.returncode != 0:
        raise RuntimeError(f"write_local_feed({path}): mkdir {folder} failed: rc={mk.returncode} {mk.stderr!r}")
    result = subprocess.run(
        vm.ssh_argv("tee", path),
        input=contents,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"write_local_feed({path}) failed: rc={result.returncode} {result.stderr!r}")
    return path


# The 9 continent/category pages the apply renders from Core's GeoIP catalog
# (pfb_geoip_render_catalog) + the Reputation page written alongside them (issue #1219).
GEOIP_CONTINENT_PAGES = (
    "pfblockerng_Africa.php",
    "pfblockerng_Antarctica.php",
    "pfblockerng_Asia.php",
    "pfblockerng_Europe.php",
    "pfblockerng_North_America.php",
    "pfblockerng_Oceania.php",
    "pfblockerng_South_America.php",
    "pfblockerng_Proxy_and_Satellite.php",
    "pfblockerng_Top_Spammers.php",
    "pfblockerng_reputation.php",
)

_GEOIP_MMDB_FIXTURE = "GeoLite2-Country.mmdb"
# issue #1228: 67.43.156.0/24 -> BT in the pinned MaxMind-DB test corpus (see
# tests/smoke/fixtures/README.md) -- Core's country lookup (GeoLookup).
_GEOIP_MMDB_PROBE_IP = "67.43.156.1"
_GEOIP_MMDB_PROBE_CC = "BT"
# $pfb['ccdir'] (pfblockerng.inc) -- per-continent/per-ISO-code txt files Core's extra:dcc conversion derives from the
# database (#3977); teardown_geoip_dataset's cleanup.
_GEOIP_CCDIR = "/usr/local/share/pfb_core/geoip/cc"


def convert_geoip_through_core(vm: SmokeVM, *, timeout: float = 120.0) -> None:
    """One Core Update that converts the seeded MaxMind database into the country lists, with no download (#3977).

    Only Core's extra:dcc step converts, and an Update runs it only when it is due: the smoke box has no MaxMind key, so
    missing data never makes it run. Core is stopped, extra:dcc is dropped from its scheduler state (an Extra that never
    completed is due) and ``geoip.update`` is set (it converts even over existing lists), then Core starts again and a
    retry Update runs: the quarter-hour evaluation plans the due Extras, a manual Update none. The apply that ends
    it renders the GeoIP pages from Core's new catalog. Core skips a retry Update while pfBlockerNG is disabled (#4563),
    so the package is on until the Update ends, then as it was.
    """
    enable_path = f"{CFG_GLOBAL}/enable_cb"
    enabled = config_get_state(vm, enable_path)
    set_package_enabled(vm, True, timeout=timeout)
    try:
        _convert_geoip_through_core(vm, timeout=timeout)
    finally:
        config_restore_state(vm, enable_path, enabled, timeout=timeout)


def _convert_geoip_through_core(vm: SmokeVM, *, timeout: float) -> None:
    """:func:`convert_geoip_through_core` with the package on."""
    old_pid = vm.ssh("/bin/cat", "/var/run/pfb_core.pid", timeout=timeout).stdout.strip()
    stop = vm.ssh(PFB_CORE_RC, "stop", timeout=timeout)
    if stop.returncode != 0:
        raise RuntimeError(
            f"convert_geoip_through_core: Core did not stop: rc={stop.returncode} {stop.stdout}{stop.stderr}"
        )
    state = f"{CORE_STATE_DIR}/schedule_state.json"
    edit = php_eval(
        vm,
        f"$f = {_php_str(state)};\n"
        "$s = is_file($f) ? json_decode((string) file_get_contents($f), TRUE) : NULL;\n"
        "if (is_array($s) && isset($s['items']['extra:dcc'])) { unset($s['items']['extra:dcc']);"
        " if (file_put_contents($f, json_encode($s)) === FALSE) { exit(1); } }\n"
        f"if (!touch({_php_str(PFB_COREDBDIR + '/geoip.update')})) {{ exit(1); }}\n"
        "echo 'OK';",
        timeout=timeout,
    )
    if edit.returncode != 0 or "OK" not in edit.stdout:
        raise RuntimeError(
            f"convert_geoip_through_core: state edit failed: rc={edit.returncode} {edit.stdout!r} {edit.stderr!r}"
        )
    start = vm.ssh(PFB_CORE_RC, "start", timeout=timeout)
    if start.returncode != 0:
        raise RuntimeError(
            f"convert_geoip_through_core: Core did not start: rc={start.returncode} {start.stdout}{start.stderr}"
        )
    deadline = time.monotonic() + timeout
    while core_call(vm, "GetVersion")["status"] != 200:  # the real condition: the API answers
        if time.monotonic() > deadline:
            raise RuntimeError(f"STUCK: Core did not answer GetVersion within {timeout:.0f}s of its start")
        time.sleep(1)
    new_pid = vm.ssh("/bin/cat", "/var/run/pfb_core.pid", timeout=timeout).stdout.strip()
    if not new_pid or new_pid == old_pid:
        raise RuntimeError(f"convert_geoip_through_core: Core was not restarted (pid {old_pid!r} -> {new_pid!r})")
    before = core_update_view(vm)["update"]
    reply = core_call(vm, "StartUpdate", {"trigger": "retry"})
    if reply["status"] != 200:
        raise RuntimeError(f"convert_geoip_through_core: StartUpdate did not answer 200: {reply}")
    view = await_core_update_end(vm, before=before)
    if vm.ssh("test", "-e", f"{PFB_COREDBDIR}/geoip.update", timeout=timeout).returncode == 0:
        raise RuntimeError(
            f"convert_geoip_through_core: the Update ended without consuming geoip.update: {view}\n"
            f"{core_update_log(vm)[-3000:]}"
        )


def seed_geoip_dataset(vm: SmokeVM, *, timeout: float = 120.0) -> None:
    """Seed the official MaxMind-DB test database, then have Core convert it.

    Core reads ``tests/smoke/fixtures/GeoLite2-Country.mmdb`` for its country lookups, for the country
    lists and for the GeoIP pages the Outpost apply renders from them (:func:`convert_geoip_through_core`).
    Mirrors :func:`write_local_feed`'s mkdir-then-tee round trip (mkdir first, as its own request, so `tee` keeps
    stdin free).

    FAILS LOUDLY on a failed conversion Update, a missing generated page, a corrupted mmdb
    transfer, or a failing GeoLookup sanity probe -- never a silent skip that would
    let a 404 or a corrupt database reach the Tier-A sweep uninformed.
    """
    ensure_core_dir(vm, GEOIP_SHARE_DIR)

    # The mmdb is binary: NO text=True (an SSH channel is 8-bit clean; a text-mode round
    # trip would corrupt it). Verified below by comparing the on-box byte count.
    mmdb_bytes = (FIXTURES_DIR / _GEOIP_MMDB_FIXTURE).read_bytes()
    mmdb_path = f"{GEOIP_SHARE_DIR}/{_GEOIP_MMDB_FIXTURE}"
    mmdb_result = subprocess.run(
        vm.ssh_argv("tee", mmdb_path),
        input=mmdb_bytes,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if mmdb_result.returncode != 0:
        raise RuntimeError(
            f"seed_geoip_dataset({mmdb_path}) failed: rc={mmdb_result.returncode} {mmdb_result.stderr!r}"
        )
    size = vm.ssh("/usr/bin/wc", "-c", mmdb_path, timeout=timeout)
    on_box_size = int(size.stdout.split()[0]) if size.returncode == 0 and size.stdout.split() else -1
    if on_box_size != len(mmdb_bytes):
        raise RuntimeError(
            f"seed_geoip_dataset({mmdb_path}): byte-count mismatch after tee: "
            f"local={len(mmdb_bytes)} on-box={on_box_size} (wc rc={size.returncode} stdout={size.stdout!r})"
        )

    convert_geoip_through_core(vm, timeout=timeout)

    missing = [
        page
        for page in GEOIP_CONTINENT_PAGES
        if vm.ssh("test", "-f", f"{PFB_WWW_DIR}/{page}", timeout=timeout).returncode != 0
    ]
    if missing:
        listing = vm.ssh("/bin/ls", "-la", _GEOIP_CCDIR, timeout=timeout).stdout
        raise RuntimeError(
            f"seed_geoip_dataset: the conversion Update ended but page(s) missing: {missing}\n"
            f"{_GEOIP_CCDIR}:\n{listing[-2000:]}\nextras log:\n"
            f"{vm.ssh('/usr/bin/tail', '-n', '40', f'{CORE_LOGDIR}/extras.log', timeout=timeout).stdout}"
        )

    lookup = core_call(vm, "GeoLookup", {"address": _GEOIP_MMDB_PROBE_IP})
    if lookup["status"] != 200 or lookup["body"]["country"] != _GEOIP_MMDB_PROBE_CC:
        raise RuntimeError(f"seed_geoip_dataset: Core does not look up the seeded database: {lookup}")


def teardown_geoip_dataset(vm: SmokeVM, *, timeout: float = 60.0) -> None:
    """Undo :func:`seed_geoip_dataset`'s on-box footprint (issue #1214).

    Removes the seeded database, the derived per-continent/per-ISO-code
    txt files (:data:`_GEOIP_CCDIR`), and the generated GUI pages
    (:data:`GEOIP_CONTINENT_PAGES`) -- restoring the box's natural "no GeoIP
    database" state (none of this is package-shipped; the GeoIP conversion creates it
    all). Plain ``rm``, so a path never seeded/generated this run is not an error;
    wired into :func:`reset_pfb_baseline` so a later module never inherits it.
    """
    page_paths = [f"{PFB_WWW_DIR}/{page}" for page in GEOIP_CONTINENT_PAGES]
    result = vm.ssh("rm", "-f", f"{GEOIP_SHARE_DIR}/{_GEOIP_MMDB_FIXTURE}", *page_paths, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"teardown_geoip_dataset: rm -f failed: rc={result.returncode} stderr={result.stderr!r}")
    result = vm.ssh("rm", "-rf", _GEOIP_CCDIR, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(
            f"teardown_geoip_dataset: rm -rf {_GEOIP_CCDIR} failed: rc={result.returncode} stderr={result.stderr!r}"
        )


# --------------------------------------------------------------------------- #
# Chroot files the smoke helpers read
# --------------------------------------------------------------------------- #


def await_pfb_dns_settings(vm: SmokeVM, *, timeout: float = 60.0) -> None:
    """Tell Core the settings changed, as a page save does, and return once pfB-DNS serves them (issue #4842).

    ``SettingsChanged`` answers at once and names a reconfigure generation; ``GetDNSStatus`` reports that generation
    once pfB-DNS serves the listeners and the DNSBL settings of the notice. Another Core instance read the saved
    settings at its start, so it only has to serve. Raises when pfB-DNS stopped or failed to start for the notice, when
    Core named no generation, and as ``stuck/environment`` once ``timeout`` is spent.

    The generation covers no DNSBL snapshot, nor the settings a snapshot is built with (the regex cap, TLD Wildcard, TLD
    Allow), which reach pfB-DNS with an Update's: :func:`wait_pfb_dns_swap`.
    """
    generation, instance = tell_core_the_settings_changed(vm)
    if generation is None:
        raise RuntimeError("SettingsChanged named no pfB-DNS generation: Core does not host pfB-DNS")
    deadline = time.monotonic() + timeout
    while True:
        status = dns_status(vm)
        if status is not None:
            outcome, told = status["outcome"], status["instance"] == instance
            if outcome["state"] == "serving" and (not told or status["generation"] >= generation):
                return
            if told and outcome["state"] in ("stopped", "failed") and outcome["generation"] >= generation:
                raise RuntimeError(f"pfB-DNS does not serve the settings of generation {generation}: {outcome}")
        if time.monotonic() >= deadline:
            raise RuntimeError(
                f"stuck/environment: pfB-DNS did not serve the settings of generation {generation} "
                f"(instance {instance}) within {timeout:.0f}s; last GetDNSStatus: {status}"
            )
        time.sleep(0.5)


# SafeSearch test IPs — each is DISTINCT from the stub sentinel (STUB_DNS_A /
# STUB_DNS_AAAA) so a test can tell "chase reached the target" from "sentinel default".
SS_TARGET_A = "198.51.100.10"  # RFC 5737 TEST-NET-2: the CNAME chase target address
SS_TARGET_AAAA = "2001:db8:5350::10"  # RFC 3849: the CNAME chase target address


# --------------------------------------------------------------------------- #
# Hermetic gate — block the runner's egress for the test phase (ADR §4 req 4)
# --------------------------------------------------------------------------- #
# This is the per-case HERMETIC PROBE gate: dropped around the probe so a "blocked"
# name cannot secretly resolve upstream. Egress stays OPEN through deploy + the
# reload/DNSBL-update phase instead — that path needs a working resolver (see
# CaseContext.__enter__) — and is restored for teardown. NOTE: `pkg add` (deploy)
# is OFFLINE: pfBlockerNG's RUN_DEPENDS are baked into this leg's smoke image (the
# row's own dep set, see scripts/lib/dep-reconcile.sh), so the install
# never needs egress.
# Guarded by SMOKE_BLOCK_EGRESS (CI sets it) so a local `pytest -m smoke` never
# touches the dev machine's firewall. Loopback stays up (the mock feed server is
# reached via SLIRP 192.168.89.2 -> runner 127.0.0.1) and established flows (the
# live SSH session) are kept.


@timed_step("block_egress")
def block_egress() -> None:
    """Drop the runner's new outbound traffic (loopback + established kept)."""
    if not os.environ.get("SMOKE_BLOCK_EGRESS"):
        return
    for argv in (
        ["sudo", "iptables", "-P", "OUTPUT", "DROP"],
        ["sudo", "iptables", "-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"],
        ["sudo", "iptables", "-A", "OUTPUT", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
    ):
        subprocess.run(argv, check=True, timeout=30)


@timed_step("unblock_egress")
def unblock_egress() -> None:
    """Restore egress (teardown counterpart of :func:`block_egress`). Never raises.

    Call sites put this at the head of teardown/``finally`` blocks, ahead of must-run
    cleanup (the ramdisk revert + reboot, ``clear_dnsbl_settings``, diagnostics
    collection). ``check=False`` only suppresses a nonzero exit — ``TimeoutExpired``
    (iptables/xtables lock contention on a loaded runner) would still raise and abort
    the whole block, so it is swallowed here, once, for every caller. The autouse
    ``_restore_egress`` fixture retries after every test anyway.
    """
    if not os.environ.get("SMOKE_BLOCK_EGRESS"):
        return
    try:
        subprocess.run(["sudo", "iptables", "-P", "OUTPUT", "ACCEPT"], check=False, timeout=30)
        subprocess.run(["sudo", "iptables", "-F", "OUTPUT"], check=False, timeout=30)
    except Exception as exc:  # noqa: BLE001 -- best-effort teardown, never mask the caller's cleanup
        print(f"[smoke] unblock_egress failed (non-fatal): {exc}")


# --------------------------------------------------------------------------- #
# PHP helpers — run a snippet through the pfSense config API over SSH
# --------------------------------------------------------------------------- #


def php_eval(vm: SmokeVM, snippet: str, *, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
    """Run a PHP snippet in the FULLY-bootstrapped pfSense env via pfSsh.php.

    pfSsh.php is the pfSense developer shell: it loads AND locks the config, so
    config_set_path/write_config persist a complete, valid config.xml. A bare
    ``php -r`` (even requiring globals/config) wrote a partial config that the
    next read could not recover ("A valid config file could not be recovered").

    The PHP is fed on stdin; pfSsh.php buffers typed lines, ``exec`` compiles +
    runs the buffer, ``exit`` quits. pfSsh.php prints a startup banner on stdout,
    so a snippet that READS a value must delimit it (see :func:`config_get`);
    writers just emit an 'OK' sentinel the caller greps for.
    """
    program = snippet + "\nexec\nexit\n"
    # issue #605: php_eval runs its OWN subprocess (not SmokeVM.ssh), so time it here —
    # threshold-gated like ssh so the many fast config writes don't flood the log.
    with timed("php_eval", min_seconds=step_min_seconds()):
        return subprocess.run(
            vm.ssh_argv(PFSSH_BIN),
            input=program,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )


_CFG_VAL_OPEN = "<<<CFGVAL>>>"
_CFG_VAL_CLOSE = "<<<CFGEND>>>"


DNS_SHARED_FIELDS = frozenset(
    (
        "pfb_dns_dot",
        "pfb_dns_doh",
        "pfb_dns_doq",
        "pfb_dns_dot_port",
        "pfb_dns_dot_port6",
        "pfb_dns_doh_port",
        "pfb_dns_doh_port6",
        "pfb_dns_doq_port",
        "pfb_dns_doq_port6",
        "pfb_dns_doh_trusted",
        "pfb_dns_ddr",
    )
)


def dns_config_path(key: str) -> str:
    """Route a pfB-DNS leaf without moving node-local state or interface lists."""
    section = "pfblockerngdnssettings" if key in DNS_SHARED_FIELDS else "pfblockerngdns"
    return f"installedpackages/{section}/config/0/{key}"


def _pfb_dns_on_php() -> str:
    """PHP storing pfB-DNS 'on': #3770 makes DNSBL run only through pfB-DNS, so a DNSBL-on writer turns it on too."""
    return f"config_set_path({_php_str(dns_config_path('pfb_dns'))}, 'on');\n"


def pfb_core_pid(vm: SmokeVM) -> str:
    """The pid of pfb-core as the Outpost runs it; "" unless exactly one runs."""
    pids = vm.ssh("/bin/pgrep", "-f", "/pfb-core --link-fd").stdout.split()
    return pids[0] if len(pids) == 1 else ""


def event_reader_pid(vm: SmokeVM) -> str:
    """The pid of the Outpost that reads the filter log for Core (#4725); "" unless exactly one runs."""
    pids = vm.ssh("/bin/pgrep", "-f", "pfb-outpost .*--filter-log /var/log/filter.log").stdout.split()
    return pids[0] if len(pids) == 1 else ""


def pfb_core_listening(vm: SmokeVM, listen: str) -> bool:
    """pfb-core holds a TCP listener on the loopback address ``listen`` (sockstat's own address column)."""
    result = vm.ssh("/usr/bin/sockstat", "-l", "-P", "tcp")
    if result.returncode != 0:
        raise RuntimeError(f"sockstat failed: {result.stderr!r}")
    rows = [line.split() for line in result.stdout.splitlines()[1:]]
    # USER COMMAND PID FD PROTO LOCAL FOREIGN
    return any(len(row) > 5 and row[1] == "pfb-core" and row[5] == listen for row in rows)


def config_get(vm: SmokeVM, path: str, *, timeout: float = 60.0) -> str:
    """Read a scalar config value back via the config API (for self-tests).

    Delimited so pfSsh.php's startup banner doesn't pollute the value.
    """
    snippet = (
        f"echo {_php_str(_CFG_VAL_OPEN)} . (string) config_get_path({_php_str(path)}, '') . {_php_str(_CFG_VAL_CLOSE)};"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"config_get({path!r}) failed: {result.stderr!r}")
    out = result.stdout
    start = out.find(_CFG_VAL_OPEN)
    end = out.find(_CFG_VAL_CLOSE)
    if start == -1 or end == -1:
        raise RuntimeError(f"config_get({path!r}): no delimited value in pfSsh.php output: {out!r}")
    return out[start + len(_CFG_VAL_OPEN) : end]


def config_get_state(vm: SmokeVM, path: str, *, timeout: float = 60.0) -> tuple[bool, str]:
    """Read exact stored presence and raw scalar token for a config path."""
    marker = "<<<CFGABSENT>>>"
    snippet = (
        f"$v = config_get_path({_php_str(path)}, NULL); "
        f"echo {_php_str(_CFG_VAL_OPEN)} . "
        f"($v === NULL ? {_php_str(marker)} : 'PRESENT|' . (string) $v) . "
        f"{_php_str(_CFG_VAL_CLOSE)};"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"config_get_state({path!r}) failed: {result.stderr!r}")
    out = result.stdout
    start = out.find(_CFG_VAL_OPEN)
    end = out.find(_CFG_VAL_CLOSE)
    if start == -1 or end == -1:
        raise RuntimeError(f"config_get_state({path!r}): no delimited value in pfSsh.php output: {out!r}")
    value = out[start + len(_CFG_VAL_OPEN) : end]
    if value == marker:
        return False, ""
    if not value.startswith("PRESENT|"):
        raise RuntimeError(f"config_get_state({path!r}): malformed value {value!r}")
    return True, value[len("PRESENT|") :]


def config_restore_state(vm: SmokeVM, path: str, state: tuple[bool, str], *, timeout: float = 60.0) -> None:
    """Restore exact presence/raw state captured by :func:`config_get_state`."""
    if state[0]:
        config_set(vm, path, state[1], timeout=timeout)
        return
    snippet = (
        f"config_del_path({_php_str(path)});\n"
        "write_config('pfBlockerNG smoke: restore absent config value');\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"config_restore_state({path!r}) failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )


def config_set(vm: SmokeVM, path: str, value: str, *, timeout: float = 60.0) -> None:
    """Write one scalar config value back VERBATIM (the restore half of config_get).

    Restores preserve the captured stored token exactly. This raw helper deliberately
    bypasses adapter canonicalisation, including for legacy ``'off'`` toggle values.
    """
    snippet = (
        f"config_set_path({_php_str(path)}, {_php_str(value)});\n"
        "write_config('pfBlockerNG smoke: restore config value verbatim');\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"config_set({path!r}) failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


def _php_str(value: str) -> str:
    """Render a Python str as a single-quoted PHP string literal."""
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _php_kv_array(data: dict[str, str]) -> str:
    """Render a flat dict as a PHP associative-array literal."""
    items = ", ".join(f"{_php_str(k)} => {_php_str(v)}" for k, v in data.items())
    return f"array({items})"


def replace_groups_php(groups: dict[str, str]) -> str:
    """PHP that replaces every group of the types in ``groups``: a ``CFG_*_LISTS`` path => its groups, a PHP list.

    The groups are written down as an earlier version stored them, each with its feeds as rows, and the package converts
    them (issue #6119), as it does after a restored backup: a feed whose name is there keeps its ID, and one that no
    group uses any more goes. The Custom Sources of the former lists go first, or the next ones would get a number.
    The notice of the conversion is closed: every later page would have it as a second ``.modal`` beside its own dialog.
    A package of an earlier version, or none, finds them as they are. The caller's
    ``write_config`` follows. No ``pfb_global()`` here: it reads config.xml again, so what the snippet has
    set would be gone. The closure keeps pfblockerng.inc's ``global $g`` away from the snippet's own ``$g``.
    """
    former = ", ".join(f"{_php_str(path)} => {value}" for path, value in groups.items())
    return (
        "(function (array $former): void {\n"
        "  foreach ($former as $path => $groups) { config_set_path($path, $groups); }\n"
        "  if (!is_file('/usr/local/pkg/pfblockerng/pfblockerng_feeds.inc')) { return; }\n"
        "  require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n"
        "  foreach (PFB_FEEDS_FORMER_SECTIONS as $type => $section) {\n"
        '    if (!isset($former["installedpackages/{$section}/config"])) { continue; }\n'
        "    $path = 'installedpackages/' . PFB_FEEDS_SECTIONS[$type] . '/config';\n"
        "    $kept = fn($feed) => !isset(PFB_USER_LISTS[$feed['name'] ?? '']);\n"
        "    $feeds = array_filter(config_get_path($path, array()), $kept);\n"
        "    config_set_path($path, array_values($feeds));\n"
        "  }\n"
        "  if (!pfb_feeds_convert_stored()) { throw new RuntimeException('the groups were not converted'); }\n"
        "  pfb_core_dns_notice('', 'pfBlockerNG Feeds');\n"
        "  foreach (PFB_FEEDS_FORMER_SECTIONS as $type => $section) {\n"
        '    if (!isset($former["installedpackages/{$section}/config"])) { continue; }\n'
        "    $groups = config_get_path('installedpackages/' . PFB_GROUPS_SECTIONS[$type] . '/config', array());\n"
        "    $used = array_column(array_merge(array(), ...array_column($groups, 'item')), 'feed');\n"
        "    $path = 'installedpackages/' . PFB_FEEDS_SECTIONS[$type] . '/config';\n"
        "    $feeds = array_filter(config_get_path($path, array()), fn($feed) => in_array($feed['id'], $used, TRUE));\n"
        "    config_set_path($path, array_values($feeds));\n"
        "  }\n"
        f"}})(array({former}));\n"
    )


_FEEDS_OF = {"dnsbl": CFG_DNSBL_FEEDS, "v4": CFG_IP_V4_FEEDS, "v6": CFG_IP_V6_FEEDS}


def baseline_without_group_php(group: str) -> str:
    """PHP that clears the enabled DNSBL group ``group`` in Baseline as its page does. Refusals go to ``$no``."""
    return (
        "$used = pfb_policy_baseline_groups(pfb_core_policy_clients_settings())['used'];\n"
        "$no = array_merge($no, pfb_policy_baseline_save(['dnsblGroups' => "
        f"array_values(array_diff($used, [{_php_str(group)}]))]));"
    )


def policy_group_php(
    name: str, sources: list[tuple[str, list[str]]], *, names: Sequence[str] = (), baseline: bool = False
) -> str:
    """PHP that adds the DNSBL group ``name`` with a Custom Source of domains per item of ``sources``.

    Baseline uses the group only with ``baseline``. An item is the action (``Deny`` or ``Permit``) and the lines;
    ``names`` are the names of the sources, else ``name`` and their number. The snippet has loaded pfblockerng.inc as
    the page's administrator, and collects refusals in ``$no``.
    """
    feeds, items = [], []
    for at, (action, lines) in enumerate(sources):
        feed = {
            "id": str(uuid.uuid4()),
            "name": names[at] if names else f"{name}_{at}",
            "text": _b64_textarea(lines),
            "state": "Enabled",
        }
        feeds.append(_php_kv_array(feed))
        items.append(_php_kv_array({"kind": "feed", "state": "Enabled", "feed": feed["id"], "action": action}))
    group = {"aliasname": name, "action": "unbound", "block_response": "null", "block_log": "on"}
    feeds_path, groups_path = _php_str(CFG_DNSBL_FEEDS), _php_str(CFG_DNSBL_GROUPS)
    return (
        f"config_set_path({feeds_path}, [...config_get_path({feeds_path}, []), {', '.join(feeds)}]);\n"
        f"config_set_path({groups_path}, [...config_get_path({groups_path}, []), "
        f"{_php_kv_array(group)} + ['item' => [{', '.join(items)}]]]);\n"
        + ("" if baseline else f"{baseline_without_group_php(name)}\n")
    )


def stored_feed(vm: SmokeVM, family: str, name: str) -> dict[str, Any]:
    """The stored feed ``name`` of ``family`` (``dnsbl``, ``v4`` or ``v6``); its absence is an error."""
    raw = _php_read_scalar(vm, "", f"json_encode(config_get_path({_php_str(_FEEDS_OF[family])}, array()))")
    feeds: list[dict[str, Any]] = json.loads(raw) or []
    for feed in feeds:
        if feed.get("name") == name:
            return feed
    raise RuntimeError(f"no {family} feed {name!r} is stored: {[feed.get('name') for feed in feeds]}")


def set_source_text(vm: SmokeVM, family: str, name: str, lines: list[str], *, timeout: float = 60.0) -> None:
    """Make the stored Custom Source ``name`` of ``family`` hold exactly ``lines``; its absence is an error."""
    path = _php_str(_FEEDS_OF[family])
    result = php_eval(
        vm,
        f"$feeds = config_get_path({path}, array());\n"
        f"$at = array_search({_php_str(name)}, array_column($feeds, 'name'), TRUE);\n"
        "if ($at === FALSE) { throw new RuntimeException('no such Custom Source'); }\n"
        f"$feeds[$at]['text'] = {_php_str(_b64_textarea(lines))};\n"
        f"config_set_path({path}, $feeds);\n"
        "write_config('pfBlockerNG smoke: a Custom Source');\necho 'OK';",
        timeout=timeout,
    )
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"set_source_text({name!r}) failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )


def feed_stem(vm: SmokeVM, family: str, name: str) -> str:
    """What Core names the files of the stored feed ``name``: its ID, with ``-v6`` in the folder that IPv4 shares."""
    return str(stored_feed(vm, family, name)["id"]) + ("-v6" if family == "v6" else "")


CORE_STATE_DIR = "/usr/local/etc/pfb_core"
PFB_CORE_RC = "/usr/local/etc/rc.d/pfb_core.sh"
_CORE_OPEN, _CORE_CLOSE = "<<<CORE>>>", "<<<CORE-END>>>"


def core_calls(
    vm: SmokeVM, calls: Sequence[tuple[str, dict[str, Any] | None]], *, timeout: float = 60.0
) -> list[dict[str, Any]]:
    """Several Core API calls in ONE on-box process, in order: each reply as ``pfb_core_call()`` gives it.

    ``{"status": int, "body": dict | None, "error": str | None}``. A ``StartUpdate`` without a ``requestId`` gets a
    fresh one. One process matters when the calls must follow each other within milliseconds (a second
    ``StartUpdate`` while the first runs).
    """
    lines = []
    for method, params in calls:
        body = dict(params or {})
        if method == "StartUpdate":
            body.setdefault("requestId", uuid.uuid4().hex)
        lines.append(f"$r[] = pfb_core_call({_php_str(method)}, json_decode({_php_str(json.dumps(body))}, TRUE));")
    result = php_eval(
        vm,
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n$r = array();\n"
        + "\n".join(lines)
        + f"\necho {_php_str(_CORE_OPEN)} . json_encode($r) . {_php_str(_CORE_CLOSE)};",
        timeout=timeout,
    )
    out = result.stdout
    if _CORE_OPEN not in out or _CORE_CLOSE not in out:
        raise RuntimeError(f"core_calls: no reply printed: rc={result.returncode} {out!r} {result.stderr!r}")
    replies: list[dict[str, Any]] = json.loads(out.split(_CORE_OPEN, 1)[1].split(_CORE_CLOSE, 1)[0])
    return replies


def core_call(vm: SmokeVM, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    """One Core API call from the box (:func:`core_calls`)."""
    return core_calls(vm, [(method, params)])[0]


def wait_core_api(vm: SmokeVM, *, timeout: float = 60.0, interval: float = 1.0) -> None:
    """Block until Core's API answers at all (any HTTP status): a Core that restarts leaves it unanswered for a moment.

    The update verbs fail at once when Core does not answer (issue #4260: no fallback, no retry), and Core restarts
    whenever pfB-DNS's part of its rc script changes (#4303), so a caller that may come right after such a restart waits
    here first. Raises ``stuck/environment`` with the last reply once ``timeout`` is spent.
    """
    deadline = time.monotonic() + timeout
    while True:
        last = core_call(vm, "GetUpdate")
        if last["status"] != 0:
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(f"stuck/environment: Core's API did not answer within {timeout:.0f}s; last reply {last}")
        time.sleep(interval)


def dnsbl_unlocks(vm: SmokeVM) -> dict[str, str]:
    """The temporary DNSBL unlocks Core holds (``GetTemporaryUnlocks``), as domain -> type."""
    reply = core_call(vm, "GetTemporaryUnlocks", {})
    if reply["status"] != 200:
        raise RuntimeError(f"GetTemporaryUnlocks did not answer 200: {reply}")
    return {u["domain"]: u["type"] for u in (reply["body"] or {}).get("unlocks") or []}


def guest_now(vm: SmokeVM) -> int:
    """The guest's clock, in Unix seconds: Core judges an unlock's expiry by it."""
    result = vm.ssh("/bin/date", "+%s")
    if result.returncode != 0:
        raise RuntimeError(f"guest_now: date failed: rc={result.returncode} {result.stderr!r}")
    return int(result.stdout.strip())


def dnsbl_unlock_expiries(vm: SmokeVM) -> dict[str, int]:
    """The expiry, in the guest's Unix seconds, of each temporary DNSBL unlock Core holds (issue #1508)."""
    reply = core_call(vm, "GetTemporaryUnlocks", {})
    if reply["status"] != 200:
        raise RuntimeError(f"GetTemporaryUnlocks did not answer 200: {reply}")
    return {u["domain"]: u["expires"] for u in (reply["body"] or {}).get("unlocks") or []}


def set_dnsbl_unlocks(vm: SmokeVM, unlocks: dict[str, str]) -> None:
    """Hand Core this whole set of temporary DNSBL unlocks (``SetTemporaryUnlocks``), domain -> type.

    Each lasts an hour from the guest's clock.
    """
    expires = guest_now(vm) + 3600
    rows = [{"domain": d, "type": t, "expires": expires} for d, t in unlocks.items()]
    reply = core_call(vm, "SetTemporaryUnlocks", {"requestId": uuid.uuid4().hex, "unlocks": rows})
    if reply["status"] != 200:
        raise RuntimeError(f"SetTemporaryUnlocks did not answer 200: {reply}")
    held = dnsbl_unlocks(vm)
    if held != unlocks:
        # Core keeps the unlocks as rows of its DNSBL manifest: with no manifest (no DNSBL feed built) it keeps none.
        raise RuntimeError(f"Core holds {held!r} after SetTemporaryUnlocks({unlocks!r})")


def await_core_idle(vm: SmokeVM, *, watchdog: float = 600.0) -> None:
    """Block until no Update runs: Core queues a change to its temporary IP unlocks while one does (issue #1508)."""
    deadline = time.monotonic() + watchdog
    while core_update_view(vm)["running"]:
        if time.monotonic() > deadline:
            raise RuntimeError(f"STUCK: an Update still runs after {watchdog:.0f}s")
        time.sleep(1)


def _ip_unlock_rows(vm: SmokeVM) -> list[dict[str, Any]]:
    """The temporary IP unlocks Core holds (``GetTemporaryIPUnlocks``, issue #1508): address, table and expires."""
    reply = core_call(vm, "GetTemporaryIPUnlocks", {})
    if reply["status"] != 200:
        raise RuntimeError(f"GetTemporaryIPUnlocks did not answer 200: {reply}")
    return (reply["body"] or {}).get("unlocks") or []


def ip_unlocks(vm: SmokeVM) -> dict[str, str]:
    """The temporary IP unlocks Core holds, as address -> table."""
    return {u["address"]: u["table"] for u in _ip_unlock_rows(vm)}


def ip_unlock_ends(vm: SmokeVM) -> dict[str, int]:
    """When each temporary IP unlock Core holds ends, as address -> the guest's Unix seconds."""
    return {u["address"]: u["expires"] for u in _ip_unlock_rows(vm)}


def set_ip_unlocks(vm: SmokeVM, unlocks: dict[str, str], *, expires: int | None = None) -> None:
    """Hand Core this whole set of temporary IP unlocks (``SetTemporaryIPUnlocks``), address -> table.

    Each lasts until ``expires`` (the guest's Unix seconds); by default an hour from the guest's clock. Core punches
    each new one out of its live table and mirror through the Outpost, or queues the set while an Update runs (issue
    #1508): this returns once Core holds the set and has no queued one left.
    """
    if expires is None:
        expires = guest_now(vm) + 3600
    rows = [{"address": a, "table": t, "expires": expires} for a, t in unlocks.items()]
    reply = core_call(vm, "SetTemporaryIPUnlocks", {"requestId": uuid.uuid4().hex, "unlocks": rows})
    if reply["status"] != 200:
        raise RuntimeError(f"SetTemporaryIPUnlocks did not answer 200: {reply}")
    deadline = time.monotonic() + 600
    while True:
        reply = core_call(vm, "GetTemporaryIPUnlocks", {})
        if reply["status"] != 200:
            raise RuntimeError(f"GetTemporaryIPUnlocks did not answer 200: {reply}")
        if not (reply["body"] or {}).get("queued"):
            break
        if time.monotonic() > deadline:
            raise RuntimeError("STUCK: Core still queues the temporary IP unlocks after 600s")
        time.sleep(1)
    held = ip_unlocks(vm)
    if held != unlocks:
        raise RuntimeError(f"Core holds {held!r} after SetTemporaryIPUnlocks({unlocks!r})")


def core_update(vm: SmokeVM, trigger: str, *, watchdog: float = 600.0, retry_skipped: float = 0.0) -> None:
    """Start an Update of ``trigger`` (``apply`` or ``retry``) through Core and wait until it ended in success.

    ``apply`` is what a page save starts; ``retry`` plans what is due, as Core's quarter-hour Update does (the
    harness keeps that one from running). ``retry_skipped`` (seconds) starts a skipped Update again, and only a
    skipped one, as :func:`reload`'s ``retry_deferred`` does: for a caller that can meet a process outside Core
    that holds the apply's lock.
    """
    started, skipped = time.monotonic(), 0
    while True:
        before = core_update_view(vm)["update"]
        reply = core_call(vm, "StartUpdate", {"trigger": trigger})
        if reply["status"] != 200:
            raise RuntimeError(f"core_update({trigger}): StartUpdate did not answer 200: {reply}")
        view = await_core_update_end(vm, before=before, watchdog=watchdog)
        result = (view["update"] or {}).get("result")
        waited = time.monotonic() - started
        if skipped and result != "skipped":
            print(f"core_update({trigger}): skipped {skipped} time(s) in {waited:.0f}s, then {result}", flush=True)
        if result == "success":
            return
        if result != "skipped" or waited >= retry_skipped:
            raise RuntimeError(f"core_update({trigger}): the Update did not succeed: {view['update']}")
        skipped += 1
        time.sleep(RELOAD_RETRY_INTERVAL)


def apply_update(vm: SmokeVM, *, watchdog: float = 600.0, retry_skipped: float = 0.0) -> None:
    """Start an ``apply`` Update through Core, as a page save does, and wait until it ended in success."""
    core_update(vm, "apply", watchdog=watchdog, retry_skipped=retry_skipped)


def tell_core_the_settings_changed(vm: SmokeVM) -> tuple[int | None, str | None]:
    """A page save's notice, run by hand: Core reads config.xml again (feed groups and schedule included).

    Returns the pfB-DNS reconfigure generation the notice started and the Core instance it belongs to
    (:func:`await_pfb_dns_settings`), ``None`` both when Core names none.
    """
    pre = (
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\npfb_global();\n"
        "$reason = pfb_core_settings_changed(NULL, TRUE, $generation, $instance);"
    )
    told = json.loads(
        _php_read_scalar(
            vm, pre, "json_encode(array('reason' => $reason, 'generation' => $generation, 'instance' => $instance))"
        )
    )
    if told["reason"] is not None:
        raise RuntimeError(f"Core was not told that the settings changed: {told['reason']}")
    return told["generation"], told["instance"]


@contextlib.contextmanager
def scheduled_updates_on(vm: SmokeVM) -> Iterator[None]:
    """Scheduled feed updates ON and told to Core; restored, and told again, after.

    Core plans a feed only while they are on, and the Outpost asks for a retry only then.
    """
    path = f"{CFG_GLOBAL}/pfb_scheduled_feed_updates"
    state = config_get_state(vm, path)
    config_set(vm, path, "on")
    try:
        tell_core_the_settings_changed(vm)
        yield
    finally:
        config_restore_state(vm, path, state)
        tell_core_the_settings_changed(vm)


def stop_core(vm: SmokeVM, pid: str) -> None:
    """TERM, then KILL after a bounded wait (salvage only); returns once the process is gone."""
    vm.ssh(
        f"kill {pid}; for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 {pid} 2>/dev/null || break; sleep 1; done; "
        f"kill -9 {pid} 2>/dev/null; true",
        timeout=60,
    )


@contextlib.contextmanager
def start_core(vm: SmokeVM, command: str, api: str, log: str, *, watchdog: float = 60.0) -> Iterator[str]:
    """A second pfb-core, ``command`` with its output in ``log``; yields its pid once it answers GetVersion on ``api``.

    A Core that exits first fails at once with the end of its log; the watchdog only salvages a stuck start. The Core is
    stopped on the way out (stop_core()).
    """
    start = vm.ssh(f"nohup {command} </dev/null >{log} 2>&1 & echo $!", timeout=30)
    pid = start.stdout.strip()
    if start.returncode != 0 or not pid.isdigit():
        raise AssertionError(f"the second Core did not start: {start.stdout}{start.stderr}")
    try:
        deadline = time.monotonic() + watchdog
        while True:  # the real condition: the API answers
            up = vm.ssh(
                f"/usr/local/bin/curl -s -o /dev/null -w '%{{http_code}}' --unix-socket {api} "
                "-X POST http://localhost/v1/GetVersion"
            )
            if up.stdout.strip() == "200":
                break
            if vm.ssh(f"kill -0 {pid}", timeout=30).returncode != 0 or time.monotonic() > deadline:
                said = vm.ssh(f"tail -n 20 {log}", timeout=30).stdout
                raise AssertionError(
                    f"STUCK: the second Core never answered on {api} (curl: {up.stdout}{up.stderr}):\n{said}"
                )
            time.sleep(1)
        yield pid
    finally:
        stop_core(vm, pid)


def core_update_view(vm: SmokeVM, after: str | None = None) -> dict[str, Any]:
    """``GetUpdate``'s body: ``running``, ``update``, ``log`` and ``next`` (the cursor is an opaque string)."""
    reply = core_call(vm, "GetUpdate", {} if after is None else {"after": after})
    if reply["status"] != 200:
        raise RuntimeError(f"GetUpdate did not answer 200: {reply}")
    body: dict[str, Any] = reply["body"]
    return body


def core_update_log(vm: SmokeVM) -> str:
    """The whole log of the last Update, read the way a client follows it: each call passes the last ``next`` back."""
    log, after = "", None
    while True:
        view = core_update_view(vm, after)
        if not view["log"]:
            return log
        log, after = log + view["log"], view["next"]


def await_core_update_end(vm: SmokeVM, *, before: dict[str, Any] | None, watchdog: float = 600.0) -> dict[str, Any]:
    """Block until an Update newer than ``before`` (the ``update`` of an earlier view) has ended; returns that view.

    The watchdog only salvages a stuck run: it is never an assertion about how long an Update takes.
    """
    deadline = time.monotonic() + watchdog
    while True:
        view = core_update_view(vm)
        if not view["running"] and view["update"] is not None and view["update"] != before:
            return view
        if time.monotonic() > deadline:
            raise RuntimeError(f"STUCK: no Update newer than {before} ended within {watchdog:.0f}s; last view: {view}")
        time.sleep(1)


def settled_core_update(vm: SmokeVM) -> dict[str, Any] | None:
    """Core's last Update, once none runs: ``pkg`` returns while the Update an install starts still does (#3977)."""
    view: dict[str, Any] = {}

    def idle() -> bool:
        view.update(core_update_view(vm))
        return not view["running"]

    wait_until(idle, timeout=300.0, interval=1.0, what="no Update runs")
    last: dict[str, Any] | None = view["update"]
    return last


def guest_hour(vm: SmokeVM) -> int:
    """Read the guest's CURRENT wall-clock hour (0-23) via ``date('G')``, delimited."""
    sentinel_open, sentinel_close = "<<<HOUR>>>", "<<<END>>>"
    res = php_eval(vm, f"echo '{sentinel_open}' . date('G') . '{sentinel_close}';")
    if sentinel_open not in res.stdout or sentinel_close not in res.stdout:
        raise RuntimeError(f"guest_hour: no delimited value in output: {res.stdout!r} {res.stderr!r}")
    raw = res.stdout.split(sentinel_open, 1)[1].split(sentinel_close, 1)[0]
    try:
        return int(raw)
    except ValueError as exc:
        raise RuntimeError(f"guest_hour: could not parse hour from {res.stdout!r}") from exc


# --------------------------------------------------------------------------- #
# Strict PHP error reporting — run the VM above every level pfSense itself ships
# --------------------------------------------------------------------------- #

# pfSense's rc.php_ini_setup selects error_reporting by build channel (verified against
# upstream master + RELENG_2_7_2):
#
#   RELEASE ("reduce error reporting")     -> E_ERROR | E_PARSE          <- PRODUCTION
#   non-RELEASE ("increase error reporting") -> E_ALL ^ (E_WARNING | E_NOTICE | E_DEPRECATED)
#
# The wider one is the DEVELOPMENT / pre-release level, the one that exists so package
# maintainers see problems during a testing phase -- and note what it still masks: the
# runtime E_WARNING / E_NOTICE / E_DEPRECATED class. Even upstream's maintainer-facing
# level cannot show an "Undefined array key" warning.
#
# We run the smoke + UI VM ABOVE BOTH, at a true E_ALL, so a page or reload emitting ANY
# diagnostic -- the structural classes (E_STRICT / E_RECOVERABLE / E_CORE_* / E_COMPILE_* /
# E_USER_*) AND that runtime class -- reaches the log, plus arg-rich traces
# (zend.exception_ignore_args=0). This is a level pfSense ships nowhere, so it is confined
# to the disposable smoke guest: nothing here touches a shipped file or a user's appliance.
#
# Issue #1218: this level used to keep upstream's dev-build mask of the runtime classes, because
# a plain E_ALL also surfaces pre-existing undefined-array-key / deprecated lines from
# pfSense CORE. The cost was that every "this page no longer warns" assertion was vacuous
# -- the class it named could not be observed at all, so the test passed identically before
# and after its fix. The noise is now filtered where it belongs, in the sweep's log guard
# (``ui.render_oracle.gating_log_lines``), which gates on the diagnostic's ORIGINATING file:
# core noise is ignored, our own warnings fail. Never re-mask a class here to quiet a log --
# that blinds the gate; scope it in the guard instead.
_GUEST_PHP_INI = "/usr/local/etc/php.ini"
# A PHP ini expression: every diagnostic class is generated and logged.
STRICT_PHP_ERROR_REPORTING = "E_ALL"


def php_effective_error_reporting(vm: SmokeVM, *, timeout: float = 30.0) -> int:
    """The guest's EFFECTIVE ``error_reporting`` bitmask, read with a bare ``php -r``.

    Bare ``php -r`` — NOT ``pfSsh.php`` — so no pfSense bootstrap can override the
    level; the returned value reflects ``/usr/local/etc/php.ini`` verbatim, and the
    output is a plain int with no banner to strip.
    """
    res = vm.ssh(PHP_BIN, "-r", "echo error_reporting();", timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError(f"reading guest error_reporting failed: {(res.stderr or res.stdout).strip()!r}")
    return int(res.stdout.strip())


def php_constant(vm: SmokeVM, name: str, *, timeout: float = 30.0) -> int:
    """The guest PHP's value for an integer constant (e.g. ``E_ALL``).

    ``E_ALL`` differs across PHP versions (CE vs Plus), so resolve it ON the box
    rather than hardcoding a magic int the two editions would disagree on.
    """
    res = vm.ssh(PHP_BIN, "-r", f"echo (int)({name});", timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError(f"reading guest PHP constant {name} failed: {(res.stderr or res.stdout).strip()!r}")
    return int(res.stdout.strip())


def php_error_log_path(vm: SmokeVM, *, timeout: float = 30.0) -> str:
    """The guest php.ini ``error_log`` target — where ``log_errors`` writes."""
    res = vm.ssh(PHP_BIN, "-r", "echo ini_get('error_log');", timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError(f"reading guest php error_log path failed: {(res.stderr or res.stdout).strip()!r}")
    return res.stdout.strip()


def php_ini_int(vm: SmokeVM, key: str, *, timeout: float = 30.0) -> int:
    """The guest's EFFECTIVE integer value for a php.ini directive (bare ``php -r`` ``ini_get``)."""
    res = vm.ssh(PHP_BIN, "-r", f"echo (int)ini_get({_php_str(key)});", timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError(f"reading guest php.ini {key} failed: {(res.stderr or res.stdout).strip()!r}")
    return int(res.stdout.strip())


def guest_file_contains(vm: SmokeVM, path: str, needle: str, *, timeout: float = 30.0) -> bool:
    """True iff the guest file at ``path`` contains the fixed string ``needle`` (``grep -F -q``).

    A missing file (e.g. a not-yet-created log) legitimately reads as "does not contain":
    the existence pre-check maps it to rc 1 before grep runs. Any OTHER failure — an
    unreadable file (grep rc 2) or an ssh transport fault (rc 255) — raises instead of
    reading as absent, so a negative assertion (``assert not guest_file_contains(...)``)
    can never pass vacuously on a file that was never actually read (issue #909).
    """
    probe = f"[ -e {shlex.quote(path)} ] || exit 1; /usr/bin/grep -F -q -- {shlex.quote(needle)} {shlex.quote(path)}"
    res = vm.ssh(probe, timeout=timeout)
    if res.returncode == 0:
        return True
    if res.returncode == 1:
        return False
    raise RuntimeError(
        f"grep on guest {path!r} failed rc={res.returncode} (0=match/1=absent expected): "
        f"{(res.stderr or res.stdout).strip()!r}"
    )


_FPM_PROBE_FILE = "/usr/local/www/pfb_smoke_er_probe.php"
_FPM_PROBE_URL = "/pfb_smoke_er_probe.php"


def php_fpm_probe(vm: SmokeVM, get: Callable[[str], Any], *, warn_tag: str, timeout: float = 30.0) -> int:
    """Execute a probe through php-fpm: echo the effective ``error_reporting`` AND fire a tagged
    ``E_USER_WARNING``, so a diagnostic is logged via the REAL GUI SAPI at the box's configured
    level. Returns the FPM ``error_reporting`` bitmask; the caller asserts the level AND that
    ``warn_tag`` landed in a watched log candidate — the two facts the render sweep depends on but
    a bare ``php -r`` cannot show (workers strict; FPM logs where the guard looks).

    ``get`` is an authenticated ``WebUI.get`` bound method (its request rides the fpm path). With
    ``display_errors=off`` the warning goes to the log, not the body, so the body is just the int.
    The probe is inert (an int + a tagged warning) and removed after; a failed removal is surfaced
    loudly rather than leaving a stray webroot file silently.
    """
    probe = f"<?php echo error_reporting(); trigger_error({_php_str(warn_tag)}, E_USER_WARNING);"
    write = vm.ssh(f"printf '%s' {shlex.quote(probe)} > {_FPM_PROBE_FILE}", timeout=timeout)
    if write.returncode != 0:
        raise RuntimeError(f"writing fpm probe {_FPM_PROBE_FILE} failed: {(write.stderr or write.stdout).strip()!r}")
    try:
        resp = get(_FPM_PROBE_URL)
        if resp.status_code != 200:
            raise RuntimeError(f"fpm probe GET {_FPM_PROBE_URL} -> HTTP {resp.status_code}")
        body = resp.text.strip()
        try:
            return int(body)
        except ValueError as exc:
            raise RuntimeError(f"fpm probe returned a non-int error_reporting: {body!r}") from exc
    finally:
        rm = vm.ssh("/bin/rm", "-f", _FPM_PROBE_FILE, timeout=timeout)
        if rm.returncode != 0:
            print(
                f"[smoke] WARNING: failed to remove fpm probe {_FPM_PROBE_FILE} "
                f"(rc={rm.returncode}): {(rm.stderr or rm.stdout).strip()!r} — stray file left in webroot"
            )


def php_trigger_undefined_variable_warning(vm: SmokeVM, *, path: str, tag: str, timeout: float = 30.0) -> None:
    """Raise a real ``E_WARNING`` (``Undefined variable``) from a PHP file AT ``path``.

    The runtime ``E_WARNING`` / ``E_NOTICE`` / ``E_DEPRECATED`` class is the one issue
    #1218 made observable, and the sweep's log guard scopes it by the file the diagnostic
    was raised in — so a proof of that scoping needs the warning to come from a CHOSEN
    file, which ``php -r`` (origin ``Command line code``) cannot give. The file is written,
    executed at the box's CONFIGURED level (no ``-d`` override, so the ini is under test
    too), and removed again; ``tag`` becomes the variable name, hence the logged message, so
    a caller can grep the log for exactly this trigger.

    ``Undefined variable`` deliberately, NOT ``Undefined array key``: the latter is the
    endemic class the guard reports rather than gates (``ENDEMIC_MESSAGE_PREFIXES``), so a
    probe using it would prove nothing about gating. ``tag`` must therefore be a valid PHP
    identifier.
    """
    if not tag.isidentifier():
        raise ValueError(f"tag must be a PHP identifier (it becomes a variable name): {tag!r}")
    code = f"<?php echo ${tag};"
    write = vm.ssh(f"printf '%s' {shlex.quote(code)} > {shlex.quote(path)}", timeout=timeout)
    if write.returncode != 0:
        raise RuntimeError(f"writing php warning probe {path} failed: {(write.stderr or write.stdout).strip()!r}")
    try:
        res = vm.ssh(PHP_BIN, path, timeout=timeout)
        # php exits 0 after a warning; nonzero is a real invocation failure (bad binary,
        # unreadable probe), not the warning itself — surface it rather than assert on a
        # trigger that never ran.
        if res.returncode != 0:
            raise RuntimeError(f"php warning probe {path} failed: {(res.stderr or res.stdout).strip()!r}")
    finally:
        rm = vm.ssh("/bin/rm", "-f", path, timeout=timeout)
        if rm.returncode != 0:
            print(
                f"[smoke] WARNING: failed to remove php warning probe {path} "
                f"(rc={rm.returncode}): {(rm.stderr or rm.stdout).strip()!r} — stray file left on the guest"
            )


def enable_strict_php_error_reporting(vm: SmokeVM, *, timeout: float = 30.0) -> None:
    """Set ``error_reporting`` to a true ``E_ALL`` in the guest php.ini and reload php-fpm.

    Called ONCE per session from the ``smoke_vm`` fixture, before any test, so both
    the CLI / ``pfSsh.php`` paths AND the webConfigurator (php-fpm) run at that level —
    higher than pfSense's own development builds, which still mask the runtime
    E_WARNING / E_NOTICE / E_DEPRECATED class (see the channel table above). Fails LOUDLY
    (expected vs actual) if the level does not take, so the suite never runs believing it
    is strict when it is not.

    ponytail: ``rc.php_ini_setup`` regenerates php.ini only at BOOT, so this single
    edit survives the session (deploy / reload never re-run it). If some future path
    re-runs it mid-session, ``test_smoke_vm_php_error_reporting_is_strict`` fails loud
    (it re-reads the level post-deploy) — move this to a post-deploy re-apply then.
    """
    # Rewrite the two channel-conditional lines rc.php_ini_setup emits (the only ones that
    # differ RELEASE vs beta): error_reporting -> the beta mask, and zend.exception_ignore_args
    # -> 0 (arg-rich traces). BSD sed (FreeBSD) needs the empty ``-i ''`` backup arg. Passed as
    # one sh command line (SmokeVM.ssh routes it through /bin/sh -c), so tcsh never sees the
    # metachars; the mask's ^ ( ) | are literal in a sed REPLACEMENT and the value carries no '/'.
    sed = (
        f"/usr/bin/sed -i '' -E "
        f"-e 's/^error_reporting[[:space:]]*=.*/error_reporting = {STRICT_PHP_ERROR_REPORTING}/' "
        f"-e 's/^zend.exception_ignore_args[[:space:]]*=.*/zend.exception_ignore_args=0/' "
        f"{_GUEST_PHP_INI}"
    )
    edit = vm.ssh(sed, timeout=timeout)
    if edit.returncode != 0:
        raise RuntimeError(
            f"setting php error_reporting in {_GUEST_PHP_INI} failed: {(edit.stderr or edit.stdout).strip()!r}"
        )

    # php-fpm workers cache php.ini at start — SIGUSR2 makes the master gracefully
    # re-exec (``execvp`` with its original ``-c /usr/local/etc/php.ini`` argv) and
    # respawn workers at the new level, so the GUI (webConfigurator) picks it up too.
    # Signal the MASTER only — via its pidfile, else by its ``php-fpm: master`` argv —
    # NOT ``killall php-fpm`` (that also SIGUSR2s workers, whose default USR2 action is
    # terminate). FATAL if neither lands: a silently-unreloaded fpm would leave the GUI
    # at the stale RELEASE level with the render sweep catching nothing (false green).
    # Never use rc.php-fpm_restart — it re-runs rc.php_ini_setup, which regenerates
    # php.ini and REVERTS this raise on a RELEASE image.
    reload_fpm = vm.ssh("/usr/bin/pkill", "-USR2", "-F", "/var/run/php-fpm.pid", timeout=timeout)
    if reload_fpm.returncode != 0:
        reload_fpm = vm.ssh("/usr/bin/pkill", "-USR2", "-f", "php-fpm: master", timeout=timeout)
    if reload_fpm.returncode != 0:
        raise RuntimeError(
            f"php-fpm SIGUSR2 reload failed (rc={reload_fpm.returncode}): "
            f"{(reload_fpm.stderr or reload_fpm.stdout).strip()!r} — the GUI would run at the stale level"
        )

    # Assert the CLI effective level actually took — source of truth is the box.
    expected = php_constant(vm, STRICT_PHP_ERROR_REPORTING, timeout=timeout)
    actual = php_effective_error_reporting(vm, timeout=timeout)
    if actual != expected:
        raise AssertionError(
            "guest php error_reporting did not take:\n"
            f"  expected: {expected} ({STRICT_PHP_ERROR_REPORTING})\n"
            f"  actual:   {actual}\n"
            f"  php.ini:  {_GUEST_PHP_INI}"
        )
    # Assert the arg-rich-traces directive took too (the second sed edit) — verify the
    # EFFECTIVE value, so a silently no-op'd substitution (e.g. an unmatched line) is caught.
    ignore_args = php_ini_int(vm, "zend.exception_ignore_args", timeout=timeout)
    if ignore_args != 0:
        raise AssertionError(
            f"guest zend.exception_ignore_args did not take: expected 0, got {ignore_args} ({_GUEST_PHP_INI})"
        )


def _b64_textarea(lines: list[str]) -> str:
    """Base64-encode a CRLF-joined textarea value — the shape pfBlockerNG stores.

    pfBlockerNG TEXTAREA settings and the ``text`` of a Custom Source are kept
    base64-encoded in config (the GUI base64_encodes on save) and read with
    ``pfb_text_area_decode()``. Encode with CRLF separators so every consumer sees
    the intended rows. Empty list -> '' (no entries)."""
    return base64.b64encode("\r\n".join(lines).encode()).decode()


# --------------------------------------------------------------------------- #
# Control records — DNS-Resolver Host Overrides, set IN CONFIG before update
# --------------------------------------------------------------------------- #

# The descr stamped on every smoke control Host Override row. reset_pfb_baseline prunes
# unbound/hosts rows by this marker, so the two MUST stay in sync — keep it a constant.
CONTROL_DESCR = "pfBlockerNG smoke control"


def _host_override_rows(local_data: dict[str, dict[str, str]]) -> list[dict[str, str]]:
    """Build ``unbound/hosts`` rows from ``{name: {rtype: ip}}``.

    One row per name: host = first label, domain = the rest, ip = a comma list
    of every A/AAAA value (pfSense expands a multi-IP host override into one
    ``local-data`` line per address). rtype is implicit in the address family,
    so the keys ("A"/"AAAA") are advisory only.
    """
    rows: list[dict[str, str]] = []
    for name, records in local_data.items():
        ips = [v for v in records.values() if v]
        if not ips:
            continue
        label, _, domain = name.partition(".")
        rows.append(
            {
                "host": label,
                "domain": domain,
                "ip": ",".join(ips),
                "descr": CONTROL_DESCR,
                "aliases": "",
            }
        )
    return rows


def set_control_records(
    vm: SmokeVM,
    local_data: dict[str, dict[str, str]],
    local_zone: dict[str, str],
    *,
    timeout: float = 120.0,
) -> None:
    """Persist control names as DNS-Resolver Host Overrides (``unbound/hosts``).

    Host overrides are the supported pfSense name->IP mechanism: they generate
    ``host_entries.conf`` (Unbound-included) and survive the pfBlockerNG reload,
    which manages its OWN ``unbound.conf`` (``pfb_reload_unbound`` ->
    ``pfb_stop_start_unbound``) and never calls ``services_unbound_configure``.
    So we add the rows to CONFIG (idempotent on host+domain) and run
    ``services_unbound_configure()`` ourselves to regenerate
    ``host_entries.conf``; the later pfBlockerNG ``update`` reloads the DNSBL lists
    in the gateway's decider (inject() does control records first, reload second).

    ``local_zone`` is unsupported here — a host override can't express a
    local-zone, and no matrix case needs one (DNSBL builds its own blocking
    zones). A non-empty one is rejected rather than silently dropped.
    """
    if local_zone:
        raise ValueError(f"set_control_records: local_zone unsupported via host overrides: {local_zone!r}")
    rows = _host_override_rows(local_data)
    if not rows:
        return
    php_rows = "array(" + ", ".join(_php_kv_array(r) for r in rows) + ")"
    snippet = (
        f"$cur = config_get_path({_php_str(CFG_UNBOUND_HOSTS)}, array());\n"
        f"foreach ({php_rows} as $row) {{\n"
        "  $dup = FALSE;\n"
        "  foreach ($cur as $e) {\n"
        "    if (($e['host'] ?? '') === $row['host']\n"
        "        && ($e['domain'] ?? '') === $row['domain']) { $dup = TRUE; break; }\n"
        "  }\n"
        "  if (!$dup) { $cur[] = $row; }\n"
        "}\n"
        f"config_set_path({_php_str(CFG_UNBOUND_HOSTS)}, $cur);\n"
        "write_config('pfBlockerNG smoke: control host overrides');\n"
        "services_unbound_configure();\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"set_control_records failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


# --------------------------------------------------------------------------- #
# Package-owned VIP markers — live introspection helpers
# --------------------------------------------------------------------------- #

# The descr marker an earlier version stamped on its auto-created v4 DNSBL VIP (PFB_AUTO_VIP_DESCR_V4); the
# upgrade cleanup (issue #4053) removes that VIP.
AUTO_VIP_DESCR_V4 = "pfB_AUTO_VIP_v4"


def pfb_cron_entries(vm: SmokeVM) -> list[str]:
    """Every pfBlockerNG entry in root's crontab, /etc/crontab and config.xml ``cron/item`` (issue #3996).

    Core runs every pfBlockerNG schedule, so the expected answer is ``[]`` after any install,
    upgrade, sync or settings save.
    """
    root = vm.ssh("/usr/bin/crontab", "-l")
    try:
        root_text = cron_entries.root_crontab_text(root.returncode, root.stdout, root.stderr)
    except RuntimeError as exc:
        raise AssertionError(str(exc)) from exc
    effective = vm.ssh("/bin/cat", "/etc/crontab")
    assert effective.returncode == 0, f"unreadable effective crontab: {effective}"
    raw = _php_read_scalar(vm, "", "json_encode(array_column(config_get_path('cron/item', array()), 'command'))")
    commands = json.loads(raw)
    assert isinstance(commands, list) and all(isinstance(c, str) for c in commands), raw
    return cron_entries.find_entries([root_text, effective.stdout], commands)


def assert_no_pfb_cron_entry(vm: SmokeVM, phase: str) -> None:
    found = pfb_cron_entries(vm)
    assert not found, f"{phase}: competing pfBlockerNG cron entry (Core runs every schedule): {found}"


def restore_guest_clock(
    vm: SmokeVM, *, guest_before: int, elapsed: Callable[[], float], tolerance: int = 5, attempts: int = 2
) -> None:
    """Set the guest clock back to ``guest_before`` plus the time elapsed since, then VERIFY it.

    A module that stepped the clock must never leak a skew into later modules: a clock still off by more than
    ``tolerance`` seconds after ``attempts`` tries fails loudly, naming the skew.
    """
    skew = 0
    for _ in range(attempts):
        expected = guest_before + int(elapsed())
        vm.ssh("date", "-f", "%s", str(expected))
        result = vm.ssh("date", "+%s")
        now = int(result.stdout.strip()) if result.returncode == 0 and result.stdout.strip().isdigit() else None
        if now is not None:
            skew = now - (guest_before + int(elapsed()))
            if abs(skew) <= tolerance:
                return
    raise AssertionError(f"the guest clock is not restored: skew of {skew:+d}s after {attempts} attempts")


def _php_read_scalar(vm: SmokeVM, pre: str, expr: str, *, timeout: float = 60.0) -> str:
    """Run PHP statements ``pre`` then echo the DELIMITED string value of ``expr``.

    Same delimiter trick as :func:`config_get` (pfSsh.php prints a banner, so a
    read must be fenced). Returns the inner string; raises if the fence is absent.
    """
    snippet = pre + f"\necho {_php_str(_CFG_VAL_OPEN)} . (string) ({expr}) . {_php_str(_CFG_VAL_CLOSE)};"
    result = php_eval(vm, snippet, timeout=timeout)
    out = result.stdout
    start = out.find(_CFG_VAL_OPEN)
    end = out.find(_CFG_VAL_CLOSE)
    if start == -1 or end == -1:
        raise RuntimeError(
            f"_php_read_scalar: no delimited value: rc={result.returncode} out={out!r} err={result.stderr!r}"
        )
    return out[start + len(_CFG_VAL_OPEN) : end]


def set_dnsbl_enabled(vm: SmokeVM, on: bool, *, timeout: float = 60.0) -> None:
    """Toggle the DNSBL component (``pfb_dnsbl``) so the next reload runs
    pfb_create_dnsbl in 'enabled' / 'disabled' mode (mode keys on dnsbl=='on').

    Turning it on also turns pfB-DNS on in the same write (#3770 makes DNSBL run only through pfB-DNS). Turning it off
    leaves pfB-DNS alone: with DNSBL off it only forwards, and :func:`release_pfb_dns` gives the Resolver back."""
    val = "on" if on else ""
    snippet = (
        f"$d = config_get_path({_php_str(CFG_DNSBL_SETTINGS)}, array());\n"
        f"$d['pfb_dnsbl'] = {_php_str(val)};\n"
        f"config_set_path({_php_str(CFG_DNSBL_SETTINGS)}, $d);\n"
        f"{_pfb_dns_on_php() if on else ''}"
        "write_config('pfBlockerNG smoke: toggle pfb_dnsbl');\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"set_dnsbl_enabled({on}) failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )


def set_package_enabled(vm: SmokeVM, on: bool, *, timeout: float = 60.0) -> None:
    """Toggle the pfBlockerNG MASTER switch (``enable_cb``) at ``CFG_GLOBAL``.

    ``enable_cb='on'`` → master ON (``$pfb['enable']=='on'``; ``$mode=='enabled'``
    when DNSBL is also on and the DNS resolver is up).
    ``enable_cb=''`` → master OFF (``$mode`` never reaches ``'enabled'``).

    Written via the same section-read/write pattern as :func:`set_dnsbl_enabled`.
    """
    val = "on" if on else ""
    snippet = (
        f"$g = config_get_path({_php_str(CFG_GLOBAL)}, array());\n"
        f"$g['enable_cb'] = {_php_str(val)};\n"
        f"config_set_path({_php_str(CFG_GLOBAL)}, $g);\n"
        "write_config('pfBlockerNG smoke: toggle enable_cb');\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"set_package_enabled({on}) failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )


def set_pfb_keep(vm: SmokeVM, keep: bool, *, timeout: float = 60.0) -> None:
    """Set ``pfb_keep`` at ``CFG_GLOBAL``: ``True`` → ``'on'`` (retain settings + data on
    uninstall); ``False`` → ``''`` (full removal — live objects + settings + data all gone).

    ``pfb_keep`` uses the merged toggle adapter (``PfbToggle``): a present empty token is
    canonical Off while an absent key resolves to the registered default On.

    ``pfb_keep`` defaults to ``'on'`` (issue #281), so a test that asserts sections are
    swept after uninstall MUST call ``set_pfb_keep(vm, False)`` explicitly to select the
    full-removal path.  A test that asserts sections are RETAINED after uninstall (the
    #484 fix) uses ``set_pfb_keep(vm, True)`` (or relies on the default, but explicit
    is clearer).
    """
    val = "on" if keep else ""
    snippet = (
        f"$g = config_get_path({_php_str(CFG_GLOBAL)}, array());\n"
        f"$g['pfb_keep'] = {_php_str(val)};\n"
        f"config_set_path({_php_str(CFG_GLOBAL)}, $g);\n"
        "write_config('pfBlockerNG smoke: set pfb_keep');\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"set_pfb_keep({keep}) failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


# The Custom Source of the addresses that the user exempts, and the Exempt group that has it (issue #6162).
EXEMPT_NAMES = {"v4": "User_IPv4_Whitelist", "v6": "User_IPv6_Whitelist"}


def set_exempt(vm: SmokeVM, *, v4: list[str] | None = None, v6: list[str] | None = None, timeout: float = 60.0) -> None:
    """Make the user's Exempt group of each IP family hold exactly these lines. One without lines is removed.

    ``inject()`` and ``inject_ip_lists()`` replace all groups, so call this after them.
    """
    snippet = "$without = fn($path, $key, $name) => array_values(array_filter(\n"
    snippet += "  config_get_path($path, array()), fn($row) => ($row[$key] ?? '') !== $name));\n"
    for family, lines in (("v4", v4), ("v6", v6)):
        name = EXEMPT_NAMES[family]
        feeds, groups = _FEEDS_OF[family], CFG_IP_V6_GROUPS if family == "v6" else CFG_IP_V4_GROUPS
        source = {"id": str(uuid.uuid4()), "name": name, "text": _b64_textarea(lines or []), "state": "Enabled"}
        entry = {"kind": "feed", "state": "Enabled", "feed": source["id"]}
        snippet += (
            f"$feeds = $without({_php_str(feeds)}, 'name', {_php_str(name)});\n"
            f"$groups = $without({_php_str(groups)}, 'aliasname', {_php_str(name)});\n"
        )
        if lines:
            snippet += (
                f"$feeds[] = {_php_kv_array(source)};\n"
                f"$groups[] = array('aliasname' => {_php_str(name)}, 'action' => 'Exempt', "
                f"'item' => array({_php_kv_array(entry)}));\n"
            )
        snippet += f"config_set_path({_php_str(feeds)}, $feeds);\nconfig_set_path({_php_str(groups)}, $groups);\n"
    result = php_eval(vm, snippet + "write_config('pfBlockerNG smoke: Exempt groups');\necho 'OK';", timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"set_exempt failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


def exempt_entries(vm: SmokeVM, family: str) -> set[str]:
    """The entries, without comments, of the user's Exempt Custom Source of ``family``; none when it does not exist."""
    raw = _php_read_scalar(vm, "", f"json_encode(config_get_path({_php_str(_FEEDS_OF[family])}, array()))")
    texts = [feed["text"] for feed in json.loads(raw) or [] if feed.get("name") == EXEMPT_NAMES[family]]
    lines = base64.b64decode(texts[0]).decode("utf-8", "replace").splitlines() if texts else []
    return {line.split()[0] for line in lines if line.strip()}


# The Custom Source of the domains that the user allows, and the DNSBL group that has it on Permit (issue #6162).
WHITELIST_NAME = "User_DNSBL_Whitelist"


def set_whitelist(vm: SmokeVM, lines: list[str], *, timeout: float = 60.0) -> None:
    """Make the user's ``User_DNSBL_Whitelist`` group hold exactly these lines; without lines it is removed.

    ``inject()`` and ``inject_dnsbl_lists()`` replace all groups, so call this after them.
    """
    source = {"id": str(uuid.uuid4()), "name": WHITELIST_NAME, "text": _b64_textarea(lines), "state": "Enabled"}
    entry = {"kind": "feed", "state": "Enabled", "feed": source["id"], "action": "Permit"}
    name, feeds, groups = _php_str(WHITELIST_NAME), _php_str(CFG_DNSBL_FEEDS), _php_str(CFG_DNSBL_GROUPS)
    snippet = (
        "$without = fn($path, $key) => array_values(array_filter(\n"
        f"  config_get_path($path, array()), fn($row) => ($row[$key] ?? '') !== {name}));\n"
        f"$feeds = $without({feeds}, 'name');\n$groups = $without({groups}, 'aliasname');\n"
    )
    if lines:
        snippet += (
            f"$feeds[] = {_php_kv_array(source)};\n"
            f"$groups[] = array('aliasname' => {name}, 'action' => 'unbound', "
            "'block_response' => 'default', 'block_log' => 'default', "
            f"'item' => array({_php_kv_array(entry)}));\n"
        )
    snippet += f"config_set_path({feeds}, $feeds);\nconfig_set_path({groups}, $groups);\n"
    result = php_eval(vm, snippet + "write_config('pfBlockerNG smoke: whitelist');\necho 'OK';", timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"set_whitelist failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


def whitelist_lines(vm: SmokeVM) -> list[str]:
    """The lines of the Custom Source ``User_DNSBL_Whitelist``, without empty ones; none when it does not exist."""
    raw = _php_read_scalar(vm, "", f"json_encode(config_get_path({_php_str(CFG_DNSBL_FEEDS)}, array()))")
    texts = [feed["text"] for feed in json.loads(raw) or [] if feed.get("name") == WHITELIST_NAME]
    lines = base64.b64decode(texts[0]).decode("utf-8", "replace").splitlines() if texts else []
    return [line.strip() for line in lines if line.strip()]


def whitelist_entries(vm: SmokeVM) -> set[str]:
    """The entries of :func:`whitelist_lines`, without their comments."""
    return {line.split()[0] for line in whitelist_lines(vm)}


def set_ip_continent(
    vm: SmokeVM,
    continent: str,
    *,
    action: str = "Deny_Both",
    countries4: str = "",
    countries6: str = "",
    timeout: float = 60.0,
) -> None:
    """Set one GeoIP continent's action/ISO lists at
    ``installedpackages/pfblockerng<continent>/config/0`` -- pfblockerng.inc derives that root
    as ``$cont_key = 'pfblockerng' . strtolower(str_replace(' ', '', $continent))``.

    ``continent`` is the GUI continent name (a ``$pfb['continents']`` key -- e.g. ``'Africa'``,
    ``'North America'``); ``countries4``/``countries6`` are comma-separated ISO codes (the
    ``$cont_types`` fields). Read-modify-write -- any other key
    already in the section survives untouched.
    """
    root = f"installedpackages/pfblockerng{continent.lower().replace(' ', '')}/config/0"
    settings = {"action": action, "countries4": countries4, "countries6": countries6}
    assigns = "".join(f"$c[{_php_str(k)}] = {_php_str(v)};\n" for k, v in settings.items())
    snippet = (
        f"$c = config_get_path({_php_str(root)}, array());\n"
        f"{assigns}"
        f"config_set_path({_php_str(root)}, $c);\n"
        "write_config('pfBlockerNG smoke: continent config');\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"set_ip_continent({continent!r}) failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )


def set_dnsbl_parse_mode(vm: SmokeVM, mode: str, *, timeout: float = 60.0) -> None:
    """Set the issue #4272 feed-line parsing mode ``pfb_dnsbl_parse_mode`` in the DNSBL-settings section.

    ``mode`` is ``'strict'`` (keep only ``(<scheme>://)?<domain>/?``), ``'ports'`` (Strict plus a
    ``:<port>``) or ``'lenient'`` (the ADR-22 permissive host cut). Both strict modes skip every other
    line, record it in the DNSBL parse-error log and emit one per-feed WARNING. The retired ADR-22
    ``pfb_dnsbl_lenient`` key is removed. Written via ``array_merge`` so it never clobbers the rest of
    the DNSBL settings ``inject()`` already wrote. Set BEFORE the reload that rebuilds the feed
    (``pfb_global`` reads it once per run)."""
    if mode not in ("strict", "ports", "lenient"):
        raise ValueError(f"set_dnsbl_parse_mode: unknown mode {mode!r}")
    snippet = (
        f"$d = config_get_path({_php_str(CFG_DNSBL_SETTINGS)}, array());\n"
        f"$d['pfb_dnsbl_parse_mode'] = {_php_str(mode)};\n"
        "unset($d['pfb_dnsbl_lenient']);\n"
        f"config_set_path({_php_str(CFG_DNSBL_SETTINGS)}, $d);\n"
        "write_config('pfBlockerNG smoke: set pfb_dnsbl_parse_mode');\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"set_dnsbl_parse_mode({mode}) failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )


def set_dnsbl_tld_wildcard(vm: SmokeVM, on: bool, *, timeout: float = 60.0) -> None:
    """Toggle DNSBL Wildcard Blocking (TLD) (``tld_wildcard`` -> ini ``python_tld_wildcard``).

    issue #1255: ``tld_wildcard`` is read as a bare truthy check, so off is
    the empty string, matching
    :func:`set_dnsbl_control`. On: the next reload's ini carries
    ``python_tld_wildcard = on`` and the shipped public-suffix oracle
    (``dnsbl_psl``) gates tld_wildcard_classify()'s PSL wildcard branch; off:
    the oracle is never opened, so tld_wildcard_classify() forces exact DATA for every
    domain.
    """
    val = "on" if on else ""
    snippet = (
        f"$d = config_get_path({_php_str(CFG_DNSBL_SETTINGS)}, array());\n"
        f"$d['tld_wildcard'] = {_php_str(val)};\n"
        f"config_set_path({_php_str(CFG_DNSBL_SETTINGS)}, $d);\n"
        "write_config('pfBlockerNG smoke: toggle tld_wildcard');\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"set_dnsbl_tld_wildcard({on}) failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )


def read_log_file(vm: SmokeVM, path: str, *, timeout: float = 30.0) -> str:
    """Return the full text of a guest log file (empty string if absent).

    Used to assert ADR-22 strict-mode skips landed in the DNSBL parse-error log:
    a rejected line's original text (its ``uuid-*`` label) appears in the CSV record
    pfb_parse_fail_log() appended. ``cat`` a missing file -> '' (never raises)."""
    result = vm.ssh("cat", path, timeout=timeout)
    return result.stdout if result.returncode == 0 else ""


CFG_SAFESEARCH_ENABLE = "installedpackages/pfblockerngsafesearch/safesearch_enable"


def set_safesearch_enabled(vm: SmokeVM, on: bool, *, timeout: float = 60.0) -> None:
    """Toggle DNSBL SafeSearch (``safesearch_enable`` = 'Enable' / 'Disable').

    SafeSearch lives at its OWN config root (``pfblockerngsafesearch``), a scalar
    (not under ``config/0``) read by pfb_global() as
    ``config_get_path('installedpackages/pfblockerngsafesearch/safesearch_enable')``.
    When 'Enable', the next DNSBL update writes the SafeSearch python CSV
    (``pfb_py_ss.txt``) — including the duckduckgo/pixabay CNAME redirect rows
    (issue #149) — which pfb_unbound.py loads as ``safeSearchDB``.
    """
    val = "Enable" if on else "Disable"
    snippet = (
        f"config_set_path({_php_str(CFG_SAFESEARCH_ENABLE)}, {_php_str(val)});\n"
        "write_config('pfBlockerNG smoke: toggle safesearch_enable');\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"set_safesearch_enabled({on}) failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )


CFG_SAFESEARCH_DOH = "installedpackages/pfblockerngsafesearch/safesearch_doh"
CFG_SAFESEARCH_DOH_LIST = "installedpackages/pfblockerngsafesearch/safesearch_doh_list"


def set_safesearch_doh(vm: SmokeVM, on: bool, doh_list: str = "", *, timeout: float = 60.0) -> None:
    """Toggle the #740 DoH/DoT/DoQ block (``safesearch_doh`` = 'Enable'/'Disable' + ``safesearch_doh_list``).

    Also lives at the ``pfblockerngsafesearch`` config root (see
    :func:`set_safesearch_enabled`). ``doh_list`` is a CSV of option keys (e.g.
    ``"dns.yandex"``, the pfblockerng_dnsbl.php ``safesearch_doh_list`` multi-select
    values) whose conf-line substrings get UNCOMMENTED in the shipped
    ``pfb_dnsbl.doh.conf`` on the next reload (pfblockerng.inc ~14148) — every other
    endpoint stays commented (inert). The next reload also detects the resulting
    SafeSearch CSV (``pfb_py_ss.txt``) change and sets ``$safesearch_update``
    (inc:14040), which forces ``$pfbpython = TRUE`` (inc:15856): the SafeSearch CSV
    is loaded ONLY at python-module init (issue #149), so this routes the reload
    through the RESTART path (never the ADR-10 zero-downtime data swap) —
    ``reload(vm, "update")`` (the default ``wait_unbound_ready`` wait) is therefore
    sufficient to observe the new NXDOMAIN entries; no raw Unbound bounce needed.
    """
    val = "Enable" if on else "Disable"
    snippet = (
        f"config_set_path({_php_str(CFG_SAFESEARCH_DOH)}, {_php_str(val)});\n"
        f"config_set_path({_php_str(CFG_SAFESEARCH_DOH_LIST)}, {_php_str(doh_list)});\n"
        "write_config('pfBlockerNG smoke: toggle safesearch_doh');\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"set_safesearch_doh({on}, {doh_list!r}) failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )


def marked_vip_subnet(vm: SmokeVM, descr: str = AUTO_VIP_DESCR_V4, *, timeout: float = 60.0) -> str:
    """Subnet (IP) of the first ``virtualip/vip`` entry whose ``descr`` == ``descr``, or '' if none.

    The marker is package-owned, so a non-empty return is the live proof an auto
    VIP exists; '' proves it was never created / already removed.
    """
    pre = (
        "$out = '';\n"
        "foreach (config_get_path('virtualip/vip', array()) as $v) {\n"
        f"  if (($v['descr'] ?? '') === {_php_str(descr)}) {{ $out = (string) ($v['subnet'] ?? ''); break; }}\n"
        "}"
    )
    return _php_read_scalar(vm, pre, "$out", timeout=timeout)


def fwobj_state_snapshot(vm: SmokeVM, *, timeout: float = 60.0) -> str:
    """On-box DNSBL-mode inputs + pfB-owned firewall objects, for failure diagnostics.

    Reports the resolved DNSBL ``mode`` and its three inputs, plus the live
    ``virtualip/vip`` and pfB-owned ``nat/rule`` rows. Embed in a 'setup failed'
    / before-state assertion message so a red leg shows WHY an object was (not)
    removed instead of asserting a bare boolean.
    """
    pre = (
        f"$d = config_get_path({_php_str(CFG_DNSBL_SETTINGS)}, array());\n"
        f"$g = config_get_path({_php_str(CFG_GLOBAL)}, array());\n"
        "$enable = ($g['enable_cb'] ?? '');\n"
        "$dnsbl = ($d['pfb_dnsbl'] ?? '');\n"
        "$unb = config_path_enabled('unbound') ? 'on' : '';\n"
        "$mode = ($enable === 'on' && $dnsbl === 'on' && $unb === 'on') ? 'enabled' : 'disabled';\n"
        "$out = 'mode=' . $mode . ' enable_cb=' . $enable . ' pfb_dnsbl=' . $dnsbl"
        " . ' unbound=' . $unb . \"\\nVIPs:\";\n"
        "foreach (config_get_path('virtualip/vip', array()) as $v) {\n"
        "  $out .= ' [' . ($v['descr'] ?? '') . '@' . ($v['subnet'] ?? '') . '/' . ($v['interface'] ?? '') . ']';\n"
        "}\n"
        '$out .= "\\nNAT:";\n'
        "foreach (config_get_path('nat/rule', array()) as $r) {\n"
        "  $dsc = (string) ($r['descr'] ?? '');\n"
        "  if (strpos($dsc, 'pfB') !== FALSE) { $out .= ' [' . $dsc . ']'; }\n"
        "}"
    )
    try:
        return _php_read_scalar(vm, pre, "$out", timeout=timeout)
    except Exception as exc:
        # Best-effort: a probe failure must never replace the real assertion
        # error with a RuntimeError raised from the failure-message path.
        return f"fwobj_state_snapshot_error={exc!r}"


def set_feed_internal_allowlist(vm: SmokeVM, value: str, *, timeout: float = 60.0) -> None:
    """Set the General-settings feed-host internal-address ALLOWLIST (``pfb_feed_internal_allowlist``).

    The feed-host filter (``pfb_feed_internal_filter``, default-ON SSRF guard) rejects a feed
    whose host resolves to an internal/private address — but EXEMPTS any IP covered by this
    allowlist (IPs/CIDRs, whitespace/comma-separated, stored base64-encoded; ``pfb_feed_internal_allowlist()``
    parses it, Core's feed-host vetting matches by CIDR). The smoke mock feed server is the WAN
    SLIRP host alias ``192.168.89.2`` (RFC1918, and NOT the box's own IP, so the self-exemption does
    not apply), so the HTTP-feed smoke allowlists the WAN SLIRP test network ``192.168.89.0/16`` —
    keeping the filter ON while letting the mock fetch through.

    The field is stored base64-encoded (the pfBlockerNG textarea convention; the reader
    base64_decodes it), so ``value`` is encoded here before it is written.
    """
    encoded = base64.b64encode(value.encode()).decode()
    snippet = (
        f"config_set_path({_php_str(CFG_GLOBAL + '/pfb_feed_internal_allowlist')}, {_php_str(encoded)});\n"
        "write_config('pfBlockerNG smoke: set feed internal allowlist');\necho 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"set_feed_internal_allowlist failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )


def set_feed_sanity(vm: SmokeVM, on: bool, *, timeout: float = 60.0) -> None:
    """Set the ADR-49 opt-in plain-text feed sanity scan (``pfb_feed_sanity``, default OFF).

    Config-only knob (no www/ checkbox) -- written through the ADR-29 gateway's
    system-context entry point (``PfbConfig::writeSystem``): this helper runs from
    ``pfSsh.php``, a no-session CLI caller, not a page-authorized UI save (issue #2071).
    Gates ``pfb_text_sanity()`` inside ``pfb_download()`` on accepted ``text/plain`` /
    ``text/html`` / ``text/csv`` feeds: ON rejects a feed whose sampled body looks
    like an HTML error page / NUL-laden / near-empty (``stage=plaintext``); OFF
    (the default) never calls the scanner. Call BEFORE the reload under test --
    ``pfb_download()`` reads the flag once per fetch.
    """
    value = "PfbToggle::On" if on else "PfbToggle::Off"
    snippet = (
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng_extra.inc');\n"
        f"PfbConfig::writeSystem('gen/pfb_feed_sanity', {value});\n"
        "write_config('pfBlockerNG smoke: set pfb_feed_sanity');\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"set_feed_sanity({on}) failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


@contextlib.contextmanager
def require_converter_scripts(vm: SmokeVM, on: bool, *, timeout: float = 60.0) -> Iterator[None]:
    """Run the block with the General page's Require Converter Scripts (``pfb_require_converter_scripts``, #5136) set.

    ON refuses a feed that is a web page, or JSON or XML Core has no reader for, unless a pre-script runs. The stored
    value, or its absence, is put back after the block.
    """
    path = f"{CFG_GLOBAL}/pfb_require_converter_scripts"
    before = config_get_state(vm, path, timeout=timeout)
    value = "PfbToggle::On" if on else "PfbToggle::Off"
    snippet = (
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng_extra.inc');\n"
        f"PfbConfig::writeSystem('gen/pfb_require_converter_scripts', {value});\n"
        "write_config('pfBlockerNG smoke: set pfb_require_converter_scripts');\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"require_converter_scripts({on}) failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )
    try:
        yield
    finally:
        config_restore_state(vm, path, before, timeout=timeout)


_DNS_CONFIG_KEYS = (
    "system/dnsserver",
    "system/dnsallowoverride",
    "unbound/forwarding",
    "unbound/dnssec",
    "unbound/custom_options",
)

_DNS_BASELINE: tuple[SmokeVM, str] | None = None


def _remember_dns_baseline(vm: SmokeVM, *, timeout: float = 60.0) -> None:
    """Snapshot :data:`_DNS_CONFIG_KEYS` ONCE per module, before the first mutator
    (:func:`use_system_dns_upstream` / :func:`set_unbound_forwarding` /
    :func:`use_stub_for_safesearch`) touches them, so :func:`restore_dns_config` can put the
    SHARED session VM back exactly as it found it at module end.

    A no-op after the first call within a module (the module-scoped teardown clears
    :data:`_DNS_BASELINE`, so the NEXT module's first mutator snapshots again). Presence vs.
    absence is preserved per key (json_encode-d as ``{'present': bool, 'value': ...}``) -- a
    key that was never set must be restored as ABSENT, not written back as an empty value.
    """
    global _DNS_BASELINE
    if _DNS_BASELINE is not None:
        if _DNS_BASELINE[0] is not vm:
            raise RuntimeError("_remember_dns_baseline: a DNS baseline is already held for a different VM")
        return
    php_paths = ", ".join(_php_str(p) for p in _DNS_CONFIG_KEYS)
    snippet = (
        f"$__paths = array({php_paths});\n"
        "$__snap = array();\n"
        "foreach ($__paths as $__p) {\n"
        "    $__v = config_get_path($__p, NULL);\n"
        "    $__snap[$__p] = array('present' => $__v !== NULL, 'value' => $__v);\n"
        "}\n"
        f"echo {_php_str(_CFG_VAL_OPEN)} . json_encode($__snap) . {_php_str(_CFG_VAL_CLOSE)};"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    out = result.stdout
    start = out.find(_CFG_VAL_OPEN)
    end = out.find(_CFG_VAL_CLOSE, start + len(_CFG_VAL_OPEN)) if start != -1 else -1
    if result.returncode != 0 or start == -1 or end == -1:
        raise RuntimeError(f"_remember_dns_baseline failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")
    _DNS_BASELINE = (vm, out[start + len(_CFG_VAL_OPEN) : end])


def restore_dns_config(*, timeout: float = 120.0) -> None:
    """Put :data:`_DNS_CONFIG_KEYS` back to what :func:`_remember_dns_baseline` captured.

    A no-op if no mutator ran this module (:data:`_DNS_BASELINE` is still ``None``) -- the
    common case for a module that never touches DNS forwarding. Otherwise writes the snapshot
    back (a present key is restored verbatim, an absent key is unset -- never written back as
    empty), ``write_config``s, ``services_unbound_configure``s, and waits for Unbound.
    :data:`_DNS_BASELINE` is cleared ONLY once BOTH the write and :func:`wait_unbound_ready`
    succeed. On failure it raises and the baseline is KEPT: the next mutator call is a
    no-op while a baseline is set (see :func:`_remember_dns_baseline`), so a retried or
    next-module restore still targets the true pre-mutation snapshot instead of a lost one.

    Called once per smoke module by ``conftest.py``'s autouse
    ``_restore_dns_config_per_module`` teardown.
    """
    global _DNS_BASELINE
    if _DNS_BASELINE is None:
        return
    vm, snapshot = _DNS_BASELINE
    snippet = (
        f"$__snap = json_decode({_php_str(snapshot)}, true);\n"
        "foreach ($__snap as $__p => $__entry) {\n"
        "    if ($__entry['present']) {\n"
        "        config_set_path($__p, $__entry['value']);\n"
        "    } else {\n"
        "        config_del_path($__p);\n"
        "    }\n"
        "}\n"
        "write_config('pfBlockerNG smoke: restore DNS config');\n"
        "services_unbound_configure();\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"restore_dns_config failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")
    wait_unbound_ready(vm)
    _DNS_BASELINE = None


_P = ParamSpec("_P")


def _edits_resolver_off_pfb_dns(
    fn: Callable[Concatenate[SmokeVM, _P], None],
) -> Callable[Concatenate[SmokeVM, _P], None]:
    """Run a Resolver edit while pfB-DNS does not hold the Resolver, then hand it back to pfB-DNS.

    While pfB-DNS serves, Unbound runs moved (#4303: pfB-DNS's marked clause in the live unbound.conf only); an edit
    that regenerates Unbound from config.xml puts it back on :53, colliding with the proxy. So pfB-DNS is released
    first and, when it was on, stored on again after the edit and its own checks: the caller's next reload starts
    pfB-DNS, whose takeover moves Unbound again with the edited settings.
    """

    @functools.wraps(fn)
    def wrapper(vm: SmokeVM, *args: _P.args, **kwargs: _P.kwargs) -> None:
        was_on = config_get(vm, dns_config_path("pfb_dns")) == "on"
        release_pfb_dns(vm)
        fn(vm, *args, **kwargs)
        if not was_on:
            return
        snippet = (
            f"{_pfb_dns_on_php()}write_config('pfBlockerNG smoke: pfB-DNS on again after a Resolver edit');\necho 'OK';"
        )
        result = php_eval(vm, snippet)
        if result.returncode != 0 or "OK" not in result.stdout:
            raise RuntimeError(
                f"{fn.__name__}: storing pfB-DNS on again failed: rc={result.returncode} "
                f"{result.stderr!r} {result.stdout!r}"
            )

    return wrapper


@timed_step("use_system_dns_upstream")
@_edits_resolver_off_pfb_dns
def use_system_dns_upstream(vm: SmokeVM, *, timeout: float = 120.0) -> None:
    """Point pfSense at the runner-side mock via its REAL System-DNS path (no custom zone on :53).

    The realistic wiring: pfSense forwards (forwarding mode) to its System DNS server
    ``192.168.89.2`` — QEMU/libslirp's WAN host alias — which NATs ``guest->192.168.89.2:53``
    straight to the mock on the runner's loopback (``127.0.0.1:53``), port-preserving.
    This is the SAME WAN host-alias path the in-runner mock-feed HTTP server already rides
    (``http://192.168.89.2:<port>/...``), so the chain is:

        guest Unbound --(forward)--> 192.168.89.2:53 (WAN SLIRP alias) --(NAT)--> 127.0.0.1:53 (mock)

    Crucially this needs NO ``/etc/resolv.conf`` override on the runner (the SLIRP virtual
    DNS at 192.168.89.3 would read resolv.conf; the 192.168.89.2 host alias does not) — the runner's
    own resolver is left fully intact, so nothing on the host loses DNS during the run. The
    guest-side config change made here is restored at module end by :func:`restore_dns_config`
    (no manual teardown here). No custom ``forward-zone`` (on :53) and no guestfwd either. The
    mock records every query (``stub.received(...)``), so blocking is read off the upstream.
    Loopback survives the per-case egress block (``-o lo ACCEPT``), so it stays hermetic.

    Config set (idempotent; written + ``services_unbound_configure``):
      * ``system/dnsserver = [192.168.89.2]`` and DHCP-override OFF — so ``192.168.89.2`` is the
        SOLE forwarder (drops the baked image's dead 1.1.1.1/1.0.0.1, which egress-block
        makes unreachable and would only add forward timeouts).
      * ``unbound/forwarding = ''`` — forward to the System DNS server (config.xml keeps the checkbox as an
        empty element).
      * ``unset unbound/dnssec`` — the mock's answers are unsigned; a validator would
        mark them bogus (SERVFAIL).
      * ``unset unbound/custom_options`` — drop any prior custom forward-zone. A stub NOT on :53 (the UI
        tier gets an ephemeral port) is the exception: the System DNS list cannot carry a port, so
        a catch-all ``forward-zone`` to ``192.168.89.2@<port>`` overrides pfSense's generated zone.
        Forwarding stays ON (the gateway runs the upstream observer only then).

    Edits the Resolver only while pfB-DNS does not hold it: released first, stored on again after the self-check.
    """
    _remember_dns_baseline(vm)
    port = vm.upstream_dns_port or 53
    if port == 53:
        custom_options = "unset($u['custom_options']);\n"
    else:
        zone = f'forward-zone:\n    name: "."\n    forward-addr: {GUEST_TO_HOST_ALIAS}@{port}\n'
        custom_options = f"$u['custom_options'] = {_php_str(base64.b64encode(zone.encode()).decode())};\n"
    snippet = (
        "$s = config_get_path('system', array());\n"
        f"$s['dnsserver'] = array({_php_str(GUEST_TO_HOST_ALIAS)});\n"
        # Disable 'Allow DNS server list to be overridden by DHCP' so only 192.168.89.2 is used.
        "unset($s['dnsallowoverride']);\n"
        "config_set_path('system', $s);\n"
        "$u = config_get_path('unbound', array());\n"
        "$u['forwarding'] = '';\n"
        "unset($u['dnssec']);\n"
        f"{custom_options}"
        "config_set_path('unbound', $u);\n"
        "write_config('pfBlockerNG smoke: system-DNS upstream (SLIRP host alias -> mock)');\n"
        "services_unbound_configure();\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"use_system_dns_upstream failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )
    # services_unbound_configure restarts Unbound — wait for it before any probe.
    wait_unbound_ready(vm)
    # READINESS + RELAY SELF-CHECK (fail fast, don't let the matrix hang): resolve one
    # throwaway name on-box. With the mock as upstream it MUST come back as the sentinel
    # (pfSense -> 192.168.89.2 WAN SLIRP alias -> runner 127.0.0.1:53 mock). The FIRST response
    # is authoritative; if it isn't the sentinel, the relay isn't wired — raise NOW with
    # the answer, rather than letting every per-case forward time out (~300s each).
    probe = unique_domain("sysdnsselfcheck")
    ans = dns_probe(vm, probe, "A", timeout=10.0, attempts=3, delay=3.0)
    if not resolves_to(ans, STUB_DNS_A):
        raise RuntimeError(
            f"System-DNS relay self-check FAILED: {probe} -> {ans} (expected the mock sentinel "
            f"{STUB_DNS_A}). pfSense's 192.168.89.2 WAN alias -> runner 127.0.0.1:{port} mock path is not "
            f"working (libslirp not NATing the WAN host alias to the mock, or unbound not forwarding)."
        )


@_edits_resolver_off_pfb_dns
def set_unbound_forwarding(vm: SmokeVM, on: bool, *, upstream: str = "1.1.1.1", timeout: float = 120.0) -> None:
    """Set Unbound to RECURSIVE (``on=False``) or FORWARDING (``on=True``) mode.

    Toggles ``unbound/forwarding`` while holding the System DNS server CONSTANT
    (``system/dnsserver = [upstream]``) and DNSSEC OFF, so a recursive-vs-forwarding
    comparison of the SafeSearch CNAME redirect (issue #149) varies exactly one thing.
    ``on=False`` = recursive (the constant dnsserver is then unused); ``on=True`` =
    forward every query to ``upstream`` (a REAL resolver — the redirect chase then
    resolves the real SafeSearch target, unlike the mock stub which answers every name
    identically and would mask the result).

    The redirect works in BOTH modes (the iterator checks the message cache — where the
    module plants the CNAME — before forwarding or recursing; the chase then forwards/
    recurses the TARGET). Forcing the mode here — rather than trusting whatever config the
    previous test in this module left in place — keeps the comparison varying exactly one
    thing, independent of test order within the module.

    Idempotent; written + ``services_unbound_configure`` (restarts Unbound). NOTE: Unbound
    never loads ``pfb_unbound.py`` (the gateway's in-process decider hosts it), so this does not
    touch the DNSBL module; the caller MUST still run a pfBlockerNG reload afterwards so the
    decider reloads ``safeSearchDB``.

    Edits the Resolver only while pfB-DNS does not hold it: released first, stored on again after the edit.
    """
    _remember_dns_baseline(vm)
    snippet = (
        "$s = config_get_path('system', array());\n"
        f"$s['dnsserver'] = array({_php_str(upstream)});\n"
        "unset($s['dnsallowoverride']);\n"
        "config_set_path('system', $s);\n"
        "$u = config_get_path('unbound', array());\n"
        + ("$u['forwarding'] = '';\n" if on else "unset($u['forwarding']);\n")
        + "unset($u['dnssec']);\n"  # held OFF in both states (unsigned upstream answers)
        "unset($u['custom_options']);\n"  # drop any leftover forward-zone
        "config_set_path('unbound', $u);\n"
        "write_config('pfBlockerNG smoke: set unbound forwarding');\n"
        "services_unbound_configure();\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"set_unbound_forwarding({on}) failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )
    # services_unbound_configure restarts Unbound — wait for it before any probe.
    wait_unbound_ready(vm)


@_edits_resolver_off_pfb_dns
def use_stub_for_safesearch(vm: SmokeVM, forwarding_on: bool, *, timeout: float = 120.0) -> None:
    """Wire Unbound to the stub DNS so SafeSearch CNAME redirects resolve hermetically.

    Supports BOTH resolver modes so a test can vary forwarding without touching
    the stub wiring:

    ``forwarding_on=True`` (FORWARDING mode): delegates to the same config as
    :func:`use_system_dns_upstream` — sets ``system/dnsserver = [192.168.89.2]``,
    ``unbound/forwarding = ''``, clears ``dnssec`` and ``custom_options``.
    Queries forward to ``192.168.89.2`` (the WAN SLIRP host alias), which NATs
    ``guest->192.168.89.2:53`` to the stub on the runner's loopback.

    ``forwarding_on=False`` (RECURSIVE mode): keeps ``unbound/forwarding`` UNSET
    (Unbound recurses normally) but injects a catch-all ``forward-zone`` in
    ``unbound/custom_options`` pointing every query at ``192.168.89.2``, so the stub
    still answers all queries while Unbound operates in recursive mode.
    ``custom_options`` is stored base64-encoded in ``config.xml`` (the pfBlockerNG
    textarea convention: the GUI base64-encodes on save, the renderer decodes on
    read); the encoded value is written here.  ``dnssec`` is cleared in both
    modes — the stub's answers are unsigned and a validator would mark them bogus.

    In BOTH modes: runs ``services_unbound_configure()`` + :func:`wait_unbound_ready`,
    then probes a throwaway name to confirm the stub relay is live before returning.
    A failed self-check raises immediately with the mode and the answer received.

    NOTE: Unbound never loads ``pfb_unbound.py`` (the gateway's in-process decider hosts it), so
    ``services_unbound_configure`` does not touch the DNSBL module.  The caller MUST still run a
    pfBlockerNG reload AFTER this call so the decider reloads ``safeSearchDB`` before any
    SafeSearch probe.

    Edits the Resolver only while pfB-DNS does not hold it: released first, stored on again after the self-check.
    """
    if forwarding_on:
        # Forwarding mode: identical to use_system_dns_upstream — delegate so
        # the self-check and config shape stay in sync with that helper.
        use_system_dns_upstream(vm, timeout=timeout)
        return

    # Recursive mode: no unbound/forwarding, but route every query to the stub
    # via a catch-all forward-zone in custom_options.  pfSense stores
    # custom_options base64-encoded (pfb_text_area_decode / base64_encode on
    # save), so encode before writing.
    forward_zone = f'forward-zone:\n    name: "."\n    forward-addr: {GUEST_TO_HOST_ALIAS}\n'
    encoded = base64.b64encode(forward_zone.encode()).decode()
    _remember_dns_baseline(vm)
    snippet = (
        "$s = config_get_path('system', array());\n"
        f"$s['dnsserver'] = array({_php_str(GUEST_TO_HOST_ALIAS)});\n"
        "unset($s['dnsallowoverride']);\n"
        "config_set_path('system', $s);\n"
        "$u = config_get_path('unbound', array());\n"
        "unset($u['forwarding']);\n"
        "unset($u['dnssec']);\n"
        f"$u['custom_options'] = {_php_str(encoded)};\n"
        "config_set_path('unbound', $u);\n"
        "write_config('pfBlockerNG smoke: stub-DNS SafeSearch recursive mode');\n"
        "services_unbound_configure();\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"use_stub_for_safesearch(forwarding_on=False) failed: "
            f"rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )
    # services_unbound_configure restarts Unbound — wait for it before any probe.
    wait_unbound_ready(vm)
    # RELAY SELF-CHECK: resolve a throwaway name; in recursive mode every query
    # routes to the stub via the catch-all forward-zone and MUST return the sentinel.
    probe = unique_domain("ssstubselfcheck")
    ans = dns_probe(vm, probe, "A", timeout=10.0, attempts=3, delay=3.0)
    if not resolves_to(ans, STUB_DNS_A):
        raise RuntimeError(
            f"SafeSearch stub relay self-check FAILED (recursive mode): "
            f"{probe} -> {ans} (expected sentinel {STUB_DNS_A}). "
            f"The catch-all forward-zone -> 192.168.89.2 -> runner 127.0.0.1:53 path is not working."
        )


def restart_pfb_dns_if_hosting_dnsbl(vm: SmokeVM, *, timeout: float = 60.0) -> bool:
    """Restart the pfB-DNS service when it hosts the DNSBL module and return True; False when Unbound hosts it.

    pfB-DNS is one process (the ``pfb-core`` gateway decides in-process), so its restart is the product's own module
    reload: the new process re-reads lists and settings as an Unbound restart does for the module in Unbound. The
    restart is the product's own ``pfb_dns_proxy_restart()`` (rc script, restart, wait for the gateway to serve again).
    On False the caller reloads Unbound.
    """
    # Fenced and compared as a whole token: a failure text may itself contain the word UNBOUND.
    host = _php_read_scalar(
        vm,
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\npfb_global();\n"
        "if (!pfb_dns_proxy_hosts_module()) { $host = 'UNBOUND'; } else {\n"
        "  $host = pfb_dns_proxy_restart() ? 'PFB-DNS-RESTARTED' : 'PFB-DNS-NOT-READY';\n}",
        "$host",
        timeout=timeout,
    )
    if host == "PFB-DNS-RESTARTED":
        return True
    if host == "PFB-DNS-NOT-READY":
        tail = vm.ssh(f"tail -n 40 {PFB_DNS_PROXY_LOG} 2>&1").stdout
        raise RuntimeError(
            f"restart_pfb_dns_if_hosting_dnsbl: pfB-DNS did not serve again after its restart; "
            f"last 40 lines of {PFB_DNS_PROXY_LOG}:\n{tail}"
        )
    if host != "UNBOUND":
        raise RuntimeError(f"restart_pfb_dns_if_hosting_dnsbl: unexpected host answer: {host!r}")
    return False


# The package's SafeSearch list the Core Updater builds dnsbl/safesearch from while SafeSearch is on, and the copy
# :func:`inject_safesearch_cname_entries` keeps of it for :func:`restore_safesearch_source`.
SS_SOURCE = "/usr/local/pkg/pfblockerng/core/share/pfb_dnsbl.safesearch.conf"
SS_SOURCE_SAVED = f"{SS_SOURCE}.smoke-saved"


def inject_safesearch_cname_entries(
    vm: SmokeVM,
    entries: Sequence[SafeSearchEntry],
    *,
    timeout: float = 600.0,
) -> None:
    """Add fabricated SafeSearch CNAME redirects through Core, and wait until pfB-DNS serves them.

    Since the cutover (#3977) pfB-DNS takes SafeSearch from Core (``dnsbl/safesearch``), which the Core Updater builds
    from the package's lists (``dnsbl.SafeSearchTable``) while SafeSearch is on. Each entry becomes a
    ``local-data: "<domain> CNAME <target>"`` line appended to :data:`SS_SOURCE` (saved first, put back by
    :func:`restore_safesearch_source`), SafeSearch is turned on, and a DNSBL Force Reload publishes the table; it
    returns once pfB-DNS swapped it in.
    """
    lines = "".join(f'local-data: "{e.domain} CNAME {e.target}"\n' for e in entries)
    saved = vm.ssh(f"test -e {SS_SOURCE_SAVED} || cp -p {SS_SOURCE} {SS_SOURCE_SAVED}", timeout=60)
    if saved.returncode != 0:
        raise RuntimeError(f"inject_safesearch_cname_entries: cannot save {SS_SOURCE}: {saved.stderr!r}")
    result = subprocess.run(
        vm.ssh_argv("tee", "-a", SS_SOURCE), input=lines, capture_output=True, text=True, timeout=60, check=False
    )
    if result.returncode != 0:
        raise RuntimeError(f"inject_safesearch_cname_entries: tee to {SS_SOURCE} failed: {result.stderr!r}")
    set_safesearch_enabled(vm, True)
    reload(vm, "updatednsbl", data_path=True, timeout=timeout)


def restore_safesearch_source(vm: SmokeVM, previous: tuple[bool, str], *, timeout: float = 600.0) -> None:
    """Undo :func:`inject_safesearch_cname_entries`: the package's list back, SafeSearch as it was before the injection
    (``previous``, from :func:`config_get_state` of :data:`CFG_SAFESEARCH_ENABLE`), published again."""
    moved = vm.ssh(f"if [ -e {SS_SOURCE_SAVED} ]; then mv {SS_SOURCE_SAVED} {SS_SOURCE}; fi", timeout=60)
    config_restore_state(vm, CFG_SAFESEARCH_ENABLE, previous)
    reload(vm, "updatednsbl", timeout=timeout)
    if moved.returncode != 0:
        raise RuntimeError(f"restore_safesearch_source: {SS_SOURCE} not put back: {moved.stderr!r}")


# --------------------------------------------------------------------------- #
# Update hooks (ADR-12) — pre/post script hooks fired from the update pass
# --------------------------------------------------------------------------- #
# pfBlockerNG runs admin-VETTED pre/post SCRIPTS once per Update, pre at its start and
# post at its end (go/pfb_core/update/stages.go). The hooks live as a
# PLAIN NUMERIC array under the 'row' listtag at CFG_GLOBAL/hooks/row (NOT a bare
# list under <hooks>: 'hooks' is not a pfSense listtag, so a bare list serializes
# to invalid <0> XML and never reloads). The runner runs ONLY entries with enabled==='on'
# whose ``when`` matches the fire point and whose ``script`` is non-empty; the
# runner additionally requires that ``script`` be a hook_<when>_*.{sh,py,star} file
# present in HOOK_SCRIPT_DIR (ADR-12 security model: a hook runs an on-box script,
# never a GUI-typed command). A shell or Python hook runs AS ROOT, a Starlark one as
# Core's account (issue #5107), in the HOST context (NOT
# chrooted), started by Core's hook runner (go/pfb_core/hooks) — so a hook that
# writes /tmp/<file> on the guest is plainly readable back over SSH, which is
# exactly how these smoke tests observe a hook's environment and that it ran. The
# env carries PFB_WHEN plus one PFB_<UPPER(key)> per ctx entry: pre ⇒
# {WHEN, TRIGGER}; post ⇒ {WHEN, TRIGGER, IP_CHANGED, DNSBL_CHANGED, STATUS,
# CHANGED_IP_ALIASES, CHANGED_DNSBL_GROUPS}. reload(vm, scope) fires the hooks
# because it runs the same ``pfblockerng.php <scope>`` CLI the GUI/cron use.

HOOK_MARKER_DIR = "/tmp"

# On-box dir holding the admin-authored hook scripts (PFB_HOOK_SCRIPT_DIR in the
# inc). The picker/runner accept ONLY hook_<when>_*.{sh,py,star} files that live here, so
# a smoke hook installs its script here before referencing it (see install_hook_script).
HOOK_SCRIPT_DIR = "/usr/local/pkg/pfblockerng/hooks"


def install_hook_script(vm: SmokeVM, name: str, body: str, *, timeout: float = 60.0) -> str:
    """Write an executable hook script ``name`` into the on-box hook-script dir; return ``name``.

    The runner and GUI picker accept ONLY scripts that live in ``HOOK_SCRIPT_DIR`` and
    match ``hook_<when>_*.{sh,py,star}`` (the ADR-12 allow-list), so a smoke hook must
    install its script before set_update_hooks() references it. Writes via ``tee`` (the
    same file-write pattern used elsewhere) and ``chmod 0755`` so the script runs via
    its shebang (the hook-script dir convention).
    """
    # A bare basename only -- never let a caller's ``name`` (``..``/``/``) escape
    # HOOK_SCRIPT_DIR and write elsewhere on the guest.
    if name != os.path.basename(name) or name in ("", ".", ".."):
        raise ValueError(f"install_hook_script: unsafe script name {name!r}")
    path = f"{HOOK_SCRIPT_DIR}/{name}"
    res = subprocess.run(
        vm.ssh_argv("tee", path), input=body, capture_output=True, text=True, timeout=timeout, check=False
    )
    if res.returncode != 0:
        raise RuntimeError(f"install_hook_script({name}): tee failed: rc={res.returncode} {res.stderr!r}")
    chmod = subprocess.run(
        vm.ssh_argv("/bin/chmod", "0755", path), capture_output=True, text=True, timeout=timeout, check=False
    )
    if chmod.returncode != 0:
        raise RuntimeError(f"install_hook_script({name}): chmod failed: rc={chmod.returncode} {chmod.stderr!r}")
    return name


def hook_marker_path(token: str, when: str) -> str:
    """Path of a hook's marker file on the guest, e.g. ``/tmp/pfb_hook_<token>_<when>``.

    The marker lives under ``/tmp`` on the HOST (not a chroot): a hook runs in
    host context, so an env-dump hook writing here is read straight back over
    SSH. ``token`` is per-test (unique) so concurrent/leftover markers can't collide;
    ``when`` ('pre'/'post' or any label) lets one test use distinct pre/post markers.
    """
    return f"{HOOK_MARKER_DIR}/pfb_hook_{token}_{when}"


def env_dump_hook(
    token: str, when: str, *, enabled: str = "on", timeout: str = "60", description: str = ""
) -> dict[str, str]:
    """A hook whose installed SCRIPT dumps the env to this test's ``when`` marker.

    Returns the config entry referencing a ``hook_<when>_<token>.sh`` script plus a
    transient ``_body`` (the script source) that set_update_hooks() writes into the
    on-box hook-script dir before persisting (so the runner finds + execs it). The
    script runs ``/usr/bin/env > <marker>``; read_hook_env() then parses the PFB_*
    lines back. The persisted shape == what pfb_get_hooks() reads (a flat
    ``{script, when, enabled, description, timeout}`` assoc array), so the entry runs
    (or is skipped) by the real production gate.
    """
    return {
        "script": f"hook_{when}_{token}.sh",
        "_body": f"#!/bin/sh\n/usr/bin/env > {hook_marker_path(token, when)}\n",
        "when": when,
        "enabled": enabled,
        "description": description or f"smoke {token} {when}",
        "timeout": timeout,
    }


# curl on pfSense (FreeBSD ports prefix) lives at /usr/local/bin/curl — the GUI/pkg
# download path uses it. The hook runs in HOST context (not chrooted), as root, so
# this absolute path is correct (CLAUDE.md: absolute binary paths, no $PATH).
GUEST_CURL = "/usr/local/bin/curl"


def webhook_hook(
    url: str,
    token: str,
    *,
    when: str = "post",
    guard: str = "IP",
    enabled: str = "on",
    timeout: str = "60",
    description: str = "",
) -> dict[str, str]:
    """A recipe-shaped ``post`` hook SCRIPT that POSTs the changed-alias context to ``url``.

    Mirrors the README webhook recipe's SHAPE (minus HAProxy): a guard on the
    NON-EMPTY ``PFB_CHANGED_*`` list for the side (``guard='IP'`` ⇒
    ``[ -n "$PFB_CHANGED_IP_ALIASES" ]``; ``'DNSBL'`` ⇒
    ``[ -n "$PFB_CHANGED_DNSBL_GROUPS" ]``), then a synchronous ``curl`` that forwards
    the four post-context fields. Each field goes through its OWN ``--data-urlencode``
    so the space-separated ``PFB_CHANGED_*`` lists (which may be empty) are URL-encoded
    — NEVER interpolated naked into the URL (a naked ``?ip=$VAR`` breaks on the
    embedded space). Default verb is POST ``application/x-www-form-urlencoded``,
    which the sink decodes with ``parse_qs`` on the body.

    GUARD = non-empty changed-list, NOT ``PFB_IP_CHANGED=1``: ``PFB_IP_CHANGED`` is a
    firewall-RULE-change signal (``$pfb['filter_configure']``) and stays ``0`` on a
    pure alias-CONTENT change (the ``pfctl -T replace`` else-branch, inc:11277, never
    sets it), even though the table changed and ``PFB_CHANGED_IP_ALIASES`` IS
    populated. Guarding on the rule flag would MISS the content-only reload — the exact
    "blocklist data changed" case a webhook wants — so the recipe (and this helper)
    keys off the non-empty changed-list, which tracks the genuinely-updated set on both
    sides. ``PFB_IP_CHANGED`` / ``PFB_DNSBL_CHANGED`` are still forwarded as payload.

    The script is POSIX-sh-safe (``[ … ] && curl …``): when the changed list is empty
    the ``&&`` short-circuits and ``curl`` never runs (so the sink gets no callback —
    the OFF branch). ``-sS`` keeps it quiet but surfaces errors; ``-m 5`` bounds it well
    under the per-hook ``timeout``. The body is installed (via the ``_body`` key that
    set_update_hooks() writes to the hook-script dir) as ``hook_<when>_<token>_webhook_<guard>.sh``.
    """
    guard_var = "PFB_CHANGED_IP_ALIASES" if guard == "IP" else "PFB_CHANGED_DNSBL_GROUPS"
    command = (
        f'[ -n "${guard_var}" ] && {GUEST_CURL} -sS -m 5 '
        '--data-urlencode "ip_aliases=$PFB_CHANGED_IP_ALIASES" '
        '--data-urlencode "dnsbl_groups=$PFB_CHANGED_DNSBL_GROUPS" '
        '--data-urlencode "ip_changed=$PFB_IP_CHANGED" '
        '--data-urlencode "dnsbl_changed=$PFB_DNSBL_CHANGED" '
        f"{url}"
    )
    return {
        "script": f"hook_{when}_{token}_webhook_{guard.lower()}.sh",
        "_body": f"#!/bin/sh\n{command}\n",
        "when": when,
        "enabled": enabled,
        "description": description or f"smoke webhook {guard} {when}",
        "timeout": timeout,
    }


# Hook entries are stored under the 'row' listtag: config/0/hooks/row. A list
# stored DIRECTLY under the non-listtag <hooks> serializes to invalid <0> child
# tags that never round-trip through config.xml (see pfb_get_hooks()); 'row' is a
# pfSense listtag, so <hooks><row>...</row>...</hooks> parses back as a list for
# any count. clear deletes the parent <hooks> node entirely (UI's empty case).
CFG_HOOKS = CFG_GLOBAL + "/hooks"
CFG_HOOKS_ROW = CFG_HOOKS + "/row"


def set_update_hooks(vm: SmokeVM, hooks: list[dict[str, str]], *, timeout: float = 60.0) -> None:
    """Persist ``hooks`` as the pfBlockerNG update-hook list (CFG_GLOBAL/hooks/row).

    Writes the ``hooks/row`` SUBPATH directly (``config_set_path(.../hooks/row, …)``),
    matching the canonical UI save path (pfblockerng_hooks.php) byte-for-byte. Storing
    under the ``row`` listtag is what makes the list survive a config.xml round-trip:
    a list set straight under the non-listtag ``<hooks>`` dumps to numeric child tags
    (``<hooks><0>...</0></hooks>``) which are INVALID XML (a name can't start with a
    digit) and silently fail to reload — that was the live-smoke failure. ``row`` is a
    listtag, so ``<hooks><row>...</row>...</hooks>`` round-trips for 1..N rows. Each
    dict is emitted as a PHP assoc via _php_kv_array and the rows as a PLAIN NUMERIC
    array; only enabled==='on' + matching ``when`` + non-empty ``script`` entries (and a vetted script file)
    actually run (inc gate).

    READ-BACK GUARD: after writing, reads ``hooks/row`` back and computes the effective
    hook count the SAME way pfb_get_hooks() does (a lone <row> stays a 1-element list
    because 'row' is a listtag; a flat single-hook collapse is wrapped). Raises with
    the raw persisted value if that count != len(hooks) — turning a silent non-persist
    into an early, precise failure. An empty list routes to clear_update_hooks()
    (config_del_path), so this guard runs only for >=1 hook.
    """
    if not hooks:
        clear_update_hooks(vm, timeout=timeout)
        return
    # Install each hook's script file FIRST (the transient ``_body`` key carries the
    # source; the runner only execs a hook_<when>_*.{sh,py,star} present in HOOK_SCRIPT_DIR),
    # then persist the entry WITHOUT ``_body`` (config stores only {script, when, ...}).
    persist: list[dict[str, str]] = []
    for hook in hooks:
        entry = dict(hook)
        body = entry.pop("_body", None)
        if body is not None:
            install_hook_script(vm, entry["script"], body, timeout=timeout)
        persist.append(entry)
    hooks_php = "array(" + ", ".join(_php_kv_array(h) for h in persist) + ")"
    snippet = (
        f"config_set_path({_php_str(CFG_HOOKS_ROW)}, {hooks_php});\n"
        "write_config('pfBlockerNG smoke: set update hooks');\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"set_update_hooks failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")

    # Read back and count the way pfb_get_hooks() sees it (row listtag, with the same
    # single-assoc-collapse tolerance the inc applies defensively).
    pre = (
        f"$r = config_get_path({_php_str(CFG_HOOKS_ROW)}, array());\n"
        "if (isset($r['script']) || isset($r['when']) || isset($r['enabled'])) { $r = array($r); }\n"
        "$n = is_array($r) ? count($r) : -1;"
    )
    count = _php_read_scalar(vm, pre, "$n", timeout=timeout)
    if count != str(len(hooks)):
        raw = config_get(vm, CFG_HOOKS_ROW, timeout=timeout)
        raise RuntimeError(
            f"set_update_hooks: persisted hook count {count!r} != {len(hooks)} written; raw persisted value: {raw!r}"
        )


def clear_update_hooks(vm: SmokeVM, *, timeout: float = 60.0) -> None:
    """Delete CFG_GLOBAL/hooks so NO hook fires (no hooks node remains).

    Mirrors the UI's empty-list case (pfblockerng_hooks.php,
    ``config_del_path('installedpackages/pfblockerng/config/0/hooks')``) — deletes the
    whole <hooks> node (including its <row> children) so an "absent" assertion is
    clean. Call at the start of each hook test (so a stale hook can't false-green this
    one) and on teardown (so a leftover hook can't fire during another module's
    reloads). No hooks node ⇒ the runner has nothing to run ⇒ a byte-identical no-op
    pass.
    """
    snippet = (
        f"config_del_path({_php_str(CFG_HOOKS)});\nwrite_config('pfBlockerNG smoke: clear update hooks');\necho 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"clear_update_hooks failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


def clear_dnsbl_settings(vm: SmokeVM, *, timeout: float = 60.0) -> None:
    """Delete the whole CFG_DNSBL_SETTINGS node so DNSBL settings return to baseline.

    ``inject()`` MERGES into ``installedpackages/pfblockerngdnsblsettings/config/0``
    (``array_merge``, inc-side ``config_set_path``), so a setting one case turns on —
    ``pfb_regex`` + ``pfb_regex_list`` (user-regex), ``pfb_regex_cap``, ``pfb_cname``,
    and any IDN/TLD Allow toggles — STAYS on for every later case/module, because a plain
    (non-regex) ``DnsblCase`` never sets those keys to clear them. ``reset()`` only does
    ``clearip``/``cleardnsbl`` + a forced update (it drops tables/sqlite, NOT config
    settings), so the toggle bleeds across modules: e.g. a leftover ``pfb_regex=on``
    rebuilds ``DNSBL_Regex`` and flips ``PFB_DNSBL_CHANGED`` on an unrelated module's
    reloads. Deleting the node (the UI "all-default" state) isolates modules; the next
    module's ``inject()`` rebuilds the settings it needs from scratch. Call from a
    MODULE FINALIZER of any module that enables non-default DNSBL settings.
    """
    snippet = (
        f"config_del_path({_php_str(CFG_DNSBL_SETTINGS)});\n"
        "write_config('pfBlockerNG smoke: clear DNSBL settings');\necho 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"clear_dnsbl_settings failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


def clear_hook_markers(vm: SmokeVM, token: str, *, timeout: float = 30.0) -> None:
    """``rm -f`` every marker for ``token`` so an "absent" assertion is meaningful.

    Removes both the ``pre`` and ``post`` markers (and is harmless if neither
    exists). Run BEFORE the reload under test: asserting a marker is ABSENT only
    proves "the hook did not run" if the file was cleared first.
    """
    vm.ssh("/bin/rm", "-f", hook_marker_path(token, "pre"), hook_marker_path(token, "post"), timeout=timeout)


def hook_marker_exists(vm: SmokeVM, path: str, *, timeout: float = 30.0) -> bool:
    """True iff ``path`` exists on the guest (``test -f`` rc==0).

    The proof a hook ran (marker present) or did not (absent) — read off the host
    filesystem, since the hook writes there as root in host context.
    """
    return vm.ssh("test", "-f", path, timeout=timeout).returncode == 0


def read_hook_env(vm: SmokeVM, path: str, *, timeout: float = 30.0) -> dict[str, str] | None:
    """Parse a hook's env-dump marker into its ``PFB_*`` vars, or None if absent.

    ``cat`` the marker; a non-zero rc (file missing ⇒ the hook never ran) returns
    None so callers can distinguish "did not fire" from "fired with empty PFB_*".
    Only ``PFB_*`` lines are kept (the rest of root's env is noise); each is split
    on the FIRST ``=`` so an empty value (``PFB_CHANGED_DNSBL_GROUPS=``) parses to ''
    and a value containing ``=`` is preserved.
    """
    result = vm.ssh("cat", path, timeout=timeout)
    if result.returncode != 0:
        return None
    env: dict[str, str] = {}
    for line in result.stdout.splitlines():
        if not line.startswith("PFB_"):
            continue
        key, sep, value = line.partition("=")
        if sep:
            env[key] = value
    return env


# --------------------------------------------------------------------------- #
# Aggregate ("Uber") aliases (ADR-11) — the opt-in per-type aggregate selector
# --------------------------------------------------------------------------- #
# The IP-settings multi-select ``pfb_agg_types`` is a CSV SCALAR at
# CFG_GLOBAL/pfb_agg_types (e.g. "Deny,Permit"; default "" = none) — a single string
# (NOT a listtag) so it round-trips with no '<0>' list XML (mirrors blacklist_selected;
# see pfblockerng.inc:1174). For each selected Type x family, Core's Updater builds the Native
# urltable alias ``pfB_<Type>_Aggregated_<family>`` (Type in {Deny,Permit,Match,Native},
# family in {v4,v6}) = the union of that type's dir as the fewest networks, whether CIDR Aggregation
# is on or off. NO firewall rule (Native). Deselect/disable tears the aggregate down.
# A changed aggregate is loaded by the apply and named in the post-hook PFB_CHANGED_IP_ALIASES.

AGG_TYPES = ("Deny", "Permit", "Match", "Native")
CFG_AGG_TYPES = CFG_GLOBAL + "/pfb_agg_types"


def aggregate_table(agg_type: str, family: str) -> str:
    """The pf table / urltable alias name for a (type, family) aggregate.

    Matches the PHP ``"pfB_{$type}_Aggregated_{$family}"`` (inc:2158) exactly — this
    is BOTH the pf table queried via ``pfctl_tables``/``pfctl_table_members`` and the
    alias name that lands in ``PFB_CHANGED_IP_ALIASES`` when the aggregate is rebuilt.
    """
    return f"pfB_{agg_type}_Aggregated_{family}"


def set_aggregate_types(vm: SmokeVM, types: list[str], *, timeout: float = 60.0) -> None:
    """Persist the ADR-11 ``pfb_agg_types`` CSV scalar at CFG_GLOBAL/pfb_agg_types.

    Mirrors :func:`set_update_hooks`'s shape: write via ``config_set_path`` +
    ``write_config``, then a READ-BACK GUARD that raises if the value did not persist —
    turning a silent non-persist into an early, precise failure. ``types`` is validated
    against the four legal action types ({Deny,Permit,Match,Native}); the stored value
    is ``implode(',', types)`` (the GUI save shape, pfblockerng_general.php:162). An
    EMPTY list stores ``""`` (the default "none" / OFF branch — no aggregate is built).

    The order is preserved as given (the PHP read intersects against the canonical
    {Deny,Permit,Match,Native} order, so functional behaviour is order-independent; we
    keep the caller's order for a faithful round-trip the read-back can compare).
    """
    bad = [t for t in types if t not in AGG_TYPES]
    if bad:
        raise ValueError(f"set_aggregate_types: invalid type(s) {bad!r}; legal: {AGG_TYPES}")
    csv = ",".join(types)
    snippet = (
        f"config_set_path({_php_str(CFG_AGG_TYPES)}, {_php_str(csv)});\n"
        "write_config('pfBlockerNG smoke: set aggregate types');\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"set_aggregate_types failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")
    # READ-BACK GUARD: the persisted scalar must equal the CSV we wrote.
    persisted = config_get(vm, CFG_AGG_TYPES, timeout=timeout)
    if persisted != csv:
        raise RuntimeError(f"set_aggregate_types: persisted {persisted!r} != {csv!r} written — did not round-trip")


# --------------------------------------------------------------------------- #
# Config injection — emit exactly the fields a case sets
# --------------------------------------------------------------------------- #


def _dnsbl_mode_settings(mode: DnsblMode) -> dict[str, str]:
    """Drive dnsbl/block_response from the case's mode (#3291/#3332: built-ins inherit
    the global answer)."""
    response = "nxdomain" if mode is DnsblMode.NXDOMAIN else "null"
    return {"global_log_mode": "default", "block_response": response, "block_log": "on"}


def _dnsbl_list_logging(mode: DnsblMode) -> str:
    """Per-list ``logging`` value of an earlier version, which :func:`replace_groups_php` has converted:
    'disabled' → null 0.0.0.0; 'disabled_log' → the same, logged; 'nxdomain_log' → NXDOMAIN rcode (issue #31)."""
    return {
        DnsblMode.NULL: "disabled",
        DnsblMode.NXDOMAIN: "nxdomain_log",
        DnsblMode.NULL_LOG: "disabled_log",
    }[mode]


@timed_step(lambda vm, spec, **_k: f"inject:{spec.aliasname}")
def inject(vm: SmokeVM, spec: DnsblCase | IpCase, *, timeout: float = 90.0) -> None:
    """Apply a case's pfBlockerNG config AND control records, then write_config.

    Control records are written FIRST (so a reload regenerating unbound.conf
    keeps them), then the pfBlockerNG list/settings config, in one write_config.
    """
    # 1) Control records (their own write_config — safe to persist first).
    set_control_records(vm, spec.control_local_data, spec.control_local_zone, timeout=timeout)

    # 2) The pfBlockerNG list + settings config.
    if isinstance(spec, DnsblCase):
        snippet = _dnsbl_inject_snippet(spec)
    else:
        snippet = _ip_inject_snippet(spec)
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"inject failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


def _ip_list_php(spec: IpCase) -> str:
    """One IP list-group as a PHP assoc-array literal (aliasname/action/cron + its 'row')."""
    base = ", ".join(
        f"{_php_str(k)} => {_php_str(v)}"
        for k, v in (("aliasname", spec.aliasname), ("action", spec.action), ("cron", "EveryDay"))
    )
    if spec.custom:
        base += f", 'custom' => base64_encode({_php_str(spec.custom)})"
    row = {"header": spec.header, "url": spec.feed_url, "state": "Enabled", "format": "auto"}
    return f"array({base}, 'row' => array({_php_kv_array(row)}))"


def inject_ip_lists(vm: SmokeVM, specs: list[IpCase], *, timeout: float = 90.0) -> None:
    """Inject MULTIPLE IP lists in ONE config write, preserving every one.

    ``inject()`` (via ``_ip_inject_snippet``) writes a SINGLE-element array to a family's
    list-config root (``replace_groups_php()``), so calling it twice for the
    SAME family REPLACES the first list with the second. When a test needs two same-family
    lists to coexist -- e.g. a Deny + a Permit IPv4 feed for the additive-combination
    aggregate test -- use this: it groups the specs by family root and writes each root with
    ALL its list groups at once (and still sets enable_cb + the inbound/outbound interface,
    like ``inject``). Control records are applied first, per IpCase, mirroring ``inject``.

    issue #1214: BOTH family roots are always written -- a family absent from ``specs``
    gets reset to ``array()`` -- so a family untouched by this call never inherits a
    stale list group a PRIOR call (same module, no reset in between) left behind.
    """
    for spec in specs:
        set_control_records(vm, spec.control_local_data, spec.control_local_zone, timeout=timeout)
    by_root: dict[str, list[str]] = {CFG_IP_V4_LISTS: [], CFG_IP_V6_LISTS: []}
    for spec in specs:
        root = CFG_IP_V6_LISTS if spec.family == "v6" else CFG_IP_V4_LISTS
        by_root[root].append(_ip_list_php(spec))
    ipset = {"inbound_interface": SMOKE_IP_IFACE, "outbound_interface": SMOKE_IP_IFACE}
    set_roots = replace_groups_php({root: f"array({', '.join(groups)})" for root, groups in by_root.items()})
    snippet = (
        f"$g = config_get_path({_php_str(CFG_GLOBAL)}, array());\n"
        "$g['enable_cb'] = 'on';\n"
        f"config_set_path({_php_str(CFG_GLOBAL)}, $g);\n"
        f"$ip = config_get_path({_php_str(CFG_IP_SETTINGS)}, array());\n"
        f"$ip = array_merge($ip, {_php_kv_array(ipset)});\n"
        f"config_set_path({_php_str(CFG_IP_SETTINGS)}, $ip);\n"
        f"{set_roots}"
        "write_config('pfBlockerNG smoke: IP cases');\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"inject_ip_lists failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


def _dnsbl_list_php(spec: DnsblCase, row_action: str = "Deny") -> str:
    """One DNSBL list-group as a PHP literal, for :func:`inject` and :func:`inject_dnsbl_lists`.

    Builds the group's array (aliasname / action='unbound' / cron / order / logging / custom /
    row) and returns it as a PHP expression suitable for embedding in an array literal.

    The action MUST be 'unbound': any other one yields no folder for the list, so the feed
    silently writes nowhere and the blocklist is empty. Each row is downloaded and read on its
    own, so an ABP body per row yields one ABP feed per row. ``logging`` belongs to the group,
    not to a row. A non-empty ``custom`` makes pfBlockerNG generate the '{aliasname}_custom' row.

    ``row_action`` sets the per-primary-row ``action`` key (``'Deny'`` or ``'Permit'``).
    The default ``'Deny'`` is byte-identical to the absent-key behaviour (Phase 4 reads
    ``$row['action'] ?? ''`` and treats any non-'Permit' value as Deny); ``'Permit'``
    marks this feed as an allow-list (band 2 whiteDB, overrides block feeds).

    Only the primary feed row's action is settable here; ``extra_rows`` carry no action
    override (they inherit the Deny default). Custom_List (``spec.custom_domains``) is
    rendered as a PHP ``base64_encode()`` call for correctness across PHP string escaping.
    """
    row: dict[str, str] = {
        "header": spec.header,
        "url": spec.feed_url,
        "state": "Enabled",
        "format": "auto",
    }
    if row_action == "Permit":
        row["action"] = "Permit"
    if spec.pre_script:
        row["script_pre"] = spec.pre_script
    rows = [row]
    rows += [{"header": hdr, "url": url, "state": "Enabled", "format": "auto"} for (hdr, url) in spec.extra_rows]
    rows_php = "array(" + ", ".join(_php_kv_array(r) for r in rows) + ")"
    logging_php = _php_str(_dnsbl_list_logging(spec.mode))
    if spec.custom_domains:
        # Encoded here: pfSsh.php does not keep a CRLF inside a literal as it is.
        custom_php = f", 'custom' => {_php_str(_b64_textarea(spec.custom_domains))}"
    else:
        custom_php = ""
    # Build the list-group PHP array literal directly (no _php_kv_array for the outer
    # shell so we can embed the non-string 'row' and 'logging' PHP expressions).
    alias_php = _php_str(spec.aliasname)
    return (
        f"array('aliasname' => {alias_php}, 'action' => 'unbound', 'cron' => 'EveryDay',"
        f" 'order' => 'primary', 'logging' => {logging_php}, 'row' => {rows_php}{custom_php})"
    )


def _dnsbl_settings_replace_php(settings: dict[str, str]) -> str:
    """PHP that sets the DNSBL settings to EXACTLY ``settings`` (replace, not merge).

    REPLACES every behaviour toggle. A plain ``array_merge`` would let a prior case's
    ``pfb_idn`` / ``pfb_regex`` survive into this one — :func:`reset` never clears
    config, so within a module a case would inherit toggles it never declared. Shared by
    :func:`_dnsbl_inject_snippet`, :func:`inject_dnsbl_lists` and the test-local writers.

    A replace that turns DNSBL on (``pfb_dnsbl`` 'on') also turns pfB-DNS on in the same write: DNSBL runs only through
    pfB-DNS (#3770). Without ``pfb_dnsbl`` 'on' the PHP never mentions pfB-DNS."""
    return (
        f"$s = {_php_kv_array(settings)};\n"
        f"config_set_path({_php_str(CFG_DNSBL_SETTINGS)}, $s);\n"
        f"{_pfb_dns_on_php() if settings.get('pfb_dnsbl') == 'on' else ''}"
    )


def inject_dnsbl_lists(
    vm: SmokeVM,
    specs_and_actions: list[tuple[DnsblCase, str]],
    *,
    timeout: float = 90.0,
) -> None:
    """Inject MULTIPLE DNSBL list-groups in ONE config write, preserving every one.

    :func:`inject` (via ``_dnsbl_inject_snippet``) calls
    ``replace_groups_php({CFG_DNSBL_LISTS: "array($list)"})``, which replaces the entire DNSBL
    config with a SINGLE list-group. Calling it twice for two groups therefore discards
    the first. Use this helper when a test needs two (or more) DNSBL groups to coexist —
    for example a Deny feed and a Permit feed that share a domain (the ADR-31 §2.2.2
    contract: the Permit allow overrides the block).

    ``specs_and_actions`` is a list of ``(DnsblCase, row_action)`` pairs, where
    ``row_action`` is ``'Deny'`` (default block feed) or ``'Permit'`` (allow feed that
    loads its domains into whiteDB at band 2). Settings from the FIRST spec are used for
    the DNSBL-settings section (``pfb_dnsbl``, whitelist, etc.); per-list settings
    (logging, aliasname, custom_domains) come from each spec individually.

    Control records are applied per-spec, mirroring :func:`inject`.
    """
    if not specs_and_actions:
        raise ValueError("inject_dnsbl_lists: at least one (spec, action) pair required")
    for spec, _ in specs_and_actions:
        set_control_records(vm, spec.control_local_data, spec.control_local_zone, timeout=timeout)

    # Build the DNSBL-settings snippet from the FIRST spec (the primary block feed).
    primary_spec, _ = specs_and_actions[0]
    settings = _dnsbl_mode_settings(primary_spec.mode)
    settings["pfb_dnsbl"] = "on"
    if primary_spec.whitelist:
        settings["whitelist"] = _b64_textarea(primary_spec.whitelist)
    if primary_spec.dnsbl_ip_action:
        settings["action"] = primary_spec.dnsbl_ip_action
    if primary_spec.user_regex:
        settings["pfb_regex"] = "on"
        settings["pfb_regex_list"] = _b64_textarea(primary_spec.user_regex)
    if primary_spec.regex_cap:
        settings["pfb_regex_cap"] = "on"
    if primary_spec.cname_validation:
        settings["pfb_cname"] = "on"
    if primary_spec.idn_mode is not None:
        settings["pfb_idn"] = primary_spec.idn_mode
    if primary_spec.idn_block_malicious is not None:
        settings["pfb_idn_block_malicious"] = "on" if primary_spec.idn_block_malicious else ""
    if primary_spec.idn_escalate_suspicious is not None:
        settings["pfb_idn_escalate_suspicious"] = "on" if primary_spec.idn_escalate_suspicious else ""

    # Build each list-group PHP literal.
    lists_php = ", ".join(_dnsbl_list_php(spec, action) for spec, action in specs_and_actions)
    snippet = (
        f"$g = config_get_path({_php_str(CFG_GLOBAL)}, array());\n"
        "$g['enable_cb'] = 'on';\n"
        f"config_set_path({_php_str(CFG_GLOBAL)}, $g);\n"
        f"{_dnsbl_ip_iface_php(primary_spec.dnsbl_ip_action)}"
        f"{_dnsbl_settings_replace_php(settings)}"
        f"{replace_groups_php({CFG_DNSBL_LISTS: f'array({lists_php})'})}"
        "write_config('pfBlockerNG smoke: DNSBL multi-list (ADR-31)');\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"inject_dnsbl_lists failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


def _dnsbl_ip_iface_php(dnsbl_ip_action: str | None) -> str:
    """PHP configuring the firewall interfaces a DNSBL-IP case needs — '' when it isn't one.

    DNSBL-IP reuses the IP-side rule builder, so it needs the SAME inbound/outbound interface
    config ``_ip_inject_snippet`` sets: without it pfBlockerNG builds the pfB_DNSBLIP_* tables
    but NO rule (inc:10132). Shared by EVERY DNSBL-IP injection path, so a case can never
    depend on an IpCase sibling having run first and left the interfaces in the shared config
    (issue #1239). A domain-only DNSBL case emits nothing and leaves the firewall alone.
    """
    if not dnsbl_ip_action:
        return ""
    ipset = {"inbound_interface": SMOKE_IP_IFACE, "outbound_interface": SMOKE_IP_IFACE}
    return (
        f"$ip = config_get_path({_php_str(CFG_IP_SETTINGS)}, array());\n"
        f"$ip = array_merge($ip, {_php_kv_array(ipset)});\n"
        f"config_set_path({_php_str(CFG_IP_SETTINGS)}, $ip);\n"
    )


def _dnsbl_inject_snippet(spec: DnsblCase) -> str:
    settings = _dnsbl_mode_settings(spec.mode)
    settings["pfb_dnsbl"] = "on"
    if spec.whitelist:
        # The former setting: replace_groups_php() below has the package convert it to a Custom Source.
        settings["whitelist"] = _b64_textarea(spec.whitelist)
    if spec.dnsbl_ip_action:
        # The "DNSBL IP" firewall feature: collect IP literals from the DNSBL
        # feed into the pfB_DNSBLIP_{v4,v6} alias tables (inc:7022 reads this
        # from CFG_DNSBL_SETTINGS/action; != 'Disabled' enables it).
        settings["action"] = spec.dnsbl_ip_action
    if spec.user_regex:
        # The former settings, converted as the whitelist is; the source is on because pfb_regex is.
        settings["pfb_regex"] = "on"
        settings["pfb_regex_list"] = _b64_textarea(spec.user_regex)
    if spec.regex_cap:
        # Opt-in length cap (inc:2685 -> ini regex_cap=on). Drops over-LENGTH feed AND
        # user regex at load. A pattern RE2 does not compile is dropped ALWAYS
        # (the decider's regexrules package, #4322), independent of this flag.
        settings["pfb_regex_cap"] = "on"
    if spec.cname_validation:
        # "CNAME Validation" (inc:852 -> ini python_cname). Walk a resolved answer's
        # CNAME chain and block the original name if a target is blocklisted.
        settings["pfb_cname"] = "on"
    if spec.idn_mode is not None:
        # "IDN Blocking" selector (ADR-08; CFG_DNSBL_SETTINGS/pfb_idn -> ini idn_mode).
        # 'confusable' runs the TR39 homoglyph analyzer; the two sub-toggles map to the
        # ini keys the matcher reads (python_idn_block_malicious / _escalate_suspicious).
        # Only emitted when the case sets it, so the default matrix is unchanged.
        settings["pfb_idn"] = spec.idn_mode
    if spec.idn_block_malicious is not None:
        settings["pfb_idn_block_malicious"] = "on" if spec.idn_block_malicious else ""
    if spec.idn_escalate_suspicious is not None:
        settings["pfb_idn_escalate_suspicious"] = "on" if spec.idn_escalate_suspicious else ""
    if spec.control is not None:
        # "DNSBL Control" (CFG_DNSBL_SETTINGS/pfb_control -> ini python_control). Folded into
        # the replace so the control state rides the same write as every other toggle — see
        # set_dnsbl_control for the reader-thread semantics.
        settings["pfb_control"] = "on" if spec.control else ""
    if spec.control_legacy is not None:
        # The deprecated DNS-TXT sub-path (pfb_control_legacy -> ini python_control_legacy).
        settings["pfb_control_legacy"] = "on" if spec.control_legacy else ""
    if spec.tld_enabled:
        # "TLD Function" (CFG_DNSBL_SETTINGS/tld_wildcard).
        settings["tld_wildcard"] = "on"
    if spec.tld_blacklist:
        settings["tld_wildcard_blacklist"] = _b64_textarea(spec.tld_blacklist)
    if spec.no_aaaa:
        settings["pfb_noaaaa"] = "on"
        settings["pfb_noaaaa_list"] = _b64_textarea(spec.no_aaaa)
    ip_iface_line = _dnsbl_ip_iface_php(spec.dnsbl_ip_action)
    return (
        # pfBlockerNG must be globally enabled for the DNSBL (and DNSBL-IP)
        # paths to run (inc:793 reads enable_cb; inc:3389/9307 gate on it).
        f"$g = config_get_path({_php_str(CFG_GLOBAL)}, array());\n"
        "$g['enable_cb'] = 'on';\n"
        f"config_set_path({_php_str(CFG_GLOBAL)}, $g);\n"
        f"{ip_iface_line}"
        f"{_dnsbl_settings_replace_php(settings)}"
        f"{replace_groups_php({CFG_DNSBL_LISTS: f'array({_dnsbl_list_php(spec)})'})}"
        "write_config('pfBlockerNG smoke: DNSBL case');\n"
        "echo 'OK';"
    )


def _ip_inject_snippet(spec: IpCase) -> str:
    root = CFG_IP_V6_LISTS if spec.family == "v6" else CFG_IP_V4_LISTS
    other_root = CFG_IP_V4_LISTS if spec.family == "v6" else CFG_IP_V6_LISTS
    row = {
        "header": spec.header,
        "url": spec.feed_url,
        "state": "Enabled",
        "format": "auto",
    }
    listcfg = {
        "aliasname": spec.aliasname,
        "action": spec.action,
        "cron": "EveryDay",
    }
    # The IP deny rule is built per inbound/outbound interface; with none
    # configured pfBlockerNG logs "Inbound interface option not configured" and
    # builds the alias table but NO rule (inc:10132). The wizard sets these — so
    # the harness must too (a Deny_Both case needs both directions).
    ipset = {"inbound_interface": SMOKE_IP_IFACE, "outbound_interface": SMOKE_IP_IFACE}
    return (
        # pfBlockerNG must be globally enabled for the IP path to build the
        # alias table + rule (inc:793 enable_cb).
        f"$g = config_get_path({_php_str(CFG_GLOBAL)}, array());\n"
        "$g['enable_cb'] = 'on';\n"
        f"config_set_path({_php_str(CFG_GLOBAL)}, $g);\n"
        f"$ip = config_get_path({_php_str(CFG_IP_SETTINGS)}, array());\n"
        f"$ip = array_merge($ip, {_php_kv_array(ipset)});\n"
        f"config_set_path({_php_str(CFG_IP_SETTINGS)}, $ip);\n"
        f"$list = {_php_kv_array(listcfg)};\n"
        f"$list['row'] = array({_php_kv_array(row)});\n"
        # issue #1456 (inject_ip_lists' #1214 sibling): reset the OTHER family's
        # root too, else it keeps holding a PRIOR call's list group.
        f"{replace_groups_php({root: 'array($list)', other_root: 'array()'})}"
        "write_config('pfBlockerNG smoke: IP case');\n"
        "echo 'OK';"
    )


# --------------------------------------------------------------------------- #
# Reload / reset — the PHP CLI cron verbs (no wrapper)
# --------------------------------------------------------------------------- #


# ADR-43 Phase 3: maps the legacy reload() scope names to pfb_trigger args.
# "update" preserves its pre-Phase-3 behavior (scope=both force=false trigger=cron,
# same as the old pfblockerng.php 'update' → sync_package_pfblockerng('cron') path).
# Use reload_deprecated_verb() to exercise the deprecated verb strings themselves.
_SCOPE_TO_PFBTRIGGER: dict[str, tuple[str, str, str]] = {
    "update": ("both", "false", "cron"),
    "updateip": ("ip", "true", "force"),
    "updatednsbl": ("dnsbl", "true", "force"),
}

# Gap between re-runs of a deferred pass (reload's retry_deferred, core_update's retry_skipped).
# The lock has no readiness signal to wait on.
RELOAD_RETRY_INTERVAL = 5.0


def _require_pfb_dns_serving(vm: SmokeVM) -> None:
    """Raise when DNSBL and pfB-DNS are both on (package enabled) but pfB-DNS does not come to serve.
    When it serves, wait until it serves the DNSBL data Core publishes now (:func:`wait_pfb_dns_swap`).

    #3770 makes DNSBL run only through pfB-DNS, so a DNSBL apply that leaves the proxy not serving turns every later
    block probe into a timeout. The Update has no pfB-DNS step (#4798) and Core takes a config.xml write over on its
    own, so the one read is the product's own bounded wait (``pfb_dns_proxy_await_ready()``, 60 s).
    """
    import json

    pre = (
        f"$s = array('enable_cb' => config_get_path({_php_str(CFG_GLOBAL + '/enable_cb')}, ''),\n"
        f"  'dnsbl' => config_get_path({_php_str(CFG_DNSBL_SETTINGS + '/pfb_dnsbl')}, ''),\n"
        f"  'pfb_dns' => config_get_path({_php_str(dns_config_path('pfb_dns'))}, ''));\n"
        "$on = $s['enable_cb'] === 'on' && $s['dnsbl'] === 'on' && $s['pfb_dns'] === 'on';\n"
        "if ($on) { require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc'); }"
    )
    state = json.loads(
        _php_read_scalar(
            vm, pre, "json_encode($s + array('serving' => $on ? pfb_dns_proxy_await_ready() : NULL))", timeout=90.0
        )
    )
    if all(state[key] == "on" for key in ("enable_cb", "dnsbl", "pfb_dns")) and state["serving"] is not True:
        tail = vm.ssh(f"tail -n 40 {PFB_DNS_PROXY_LOG} 2>&1").stdout
        raise RuntimeError(
            "reload: DNSBL and pfB-DNS are on, pfb_dns_proxy_await_ready(): "
            f"expected True, actual {state['serving']}\n"
            f"last 40 lines of {PFB_DNS_PROXY_LOG}:\n{tail}"
        )
    if state["serving"] is True:
        # The first probe after the reload sees the Update's data.
        wait_pfb_dns_swap(vm, since=None)


@timed_step(lambda vm, scope="update", **_k: f"reload:{scope}")
def reload(
    vm: SmokeVM,
    scope: str = "update",
    *,
    data_path: bool = False,
    wait_unbound: bool = True,
    timeout: float = 600.0,
    retry_deferred: float = 0.0,
) -> None:
    """Run a pfBlockerNG reload via the PHP CLI.

    ``scope`` maps to an explicit trigger request (ADR-43 Phase 3, via ``pfb_trigger``):
    ``update`` (scope=both force=false trigger=cron — full update, respects change detector),
    ``updateip`` (scope=ip force=true trigger=force — IP-side force reload),
    or ``updatednsbl`` (scope=dnsbl force=true trigger=force — DNSBL-side force reload). The quarter-hour
    maintenance (``pfb_log_mgmt()`` among it) is :func:`run_maintenance`.

    READINESS depends on whether a restart is expected:

    * ``data_path=False`` (default): treat this as a RESTART-class reload and wait on ``wait_unbound_ready`` (poll
      ``unbound-control status``).
    * ``data_path=True``: a pure DNSBL-DATA update. Core's pfB-DNS loads the new snapshot once the Update is done
      and swaps it in with NO restart. We capture :func:`pfb_dns_applied` BEFORE the verb runs and afterwards wait on
      :func:`wait_pfb_dns_swap`. Use this only when the update changes the DNSBL data; it RAISES if pfB-DNS never
      serves the new snapshot.

    ``wait_unbound=False`` (only honoured on the default ``data_path=False`` path) SKIPS the
    ``wait_unbound_ready`` poll. Pass it from a test that asserts only pf-level state (NAT/
    filter rules via ``pfctl``) and never probes DNS resolution — the resolver-readiness wait
    is pure wasted wall-clock there. Pair it with :func:`apply_filter_sync` so the live pf
    ruleset is authoritative on the next read. The ``data_path=True`` path ignores this flag:
    it must wait on the pfB-DNS swap regardless.

    Once the readiness wait returns, DNSBL and pfB-DNS both on (package enabled) must mean a serving proxy
    (``pfb_dns_proxy_await_ready()``, the product's bounded wait): ``RuntimeError`` with the
    last lines of the proxy log otherwise. ``wait_unbound=False`` on the default path skips it; ``data_path=True``
    always checks, as it always waits for the swap.

    Feed-pass lock deferrals return 75 and fail immediately with the precise stderr
    reason, before either readiness wait. ``retry_deferred`` (seconds, default none) re-runs a
    deferred pass, and only a deferred one, until it is accepted or the budget is spent, then fails the same way
    (naming the attempts and the time spent): for a caller whose first pass can land inside core's own package
    restart (``rc.start_packages``). A retry that happened is printed with its attempt count and elapsed seconds.
    """
    if scope not in _SCOPE_TO_PFBTRIGGER:
        raise ValueError(f"reload scope must be update/updateip/updatednsbl, got {scope!r}")
    swap_before = pfb_dns_applied(vm) if data_path else ""
    deadline = time.monotonic() + timeout
    s, f, t = _SCOPE_TO_PFBTRIGGER[scope]
    argv = (PHP_BIN, PFB_CLI, "pfb_trigger", f"scope={s}", f"force={f}", f"trigger={t}")
    # One extra attempt per interval of the budget at most, so a stuck clock or sleep cannot keep this loop alive.
    attempts = 1 + math.ceil(retry_deferred / RELOAD_RETRY_INTERVAL)
    started = time.monotonic()
    for attempt in range(1, attempts + 1):
        result = vm.ssh(*argv, timeout=timeout)
        if result.returncode != 75 or attempt == attempts or time.monotonic() - started >= retry_deferred:
            break
        time.sleep(RELOAD_RETRY_INTERVAL)
    waited = f"{time.monotonic() - started:.0f}s"
    if attempt > 1 and result.returncode != 75:
        print(f"reload({scope}): ran on attempt {attempt} after {waited} of rc=75 deferrals", flush=True)
    if result.returncode == 75:
        gave_up = f" [gave up after {attempt} attempts in {waited}]" if attempt > 1 else ""
        raise RuntimeError(f"reload({scope}) deferred (rc=75): {result.stderr.strip()}{gave_up}")
    if result.returncode != 0:
        # Report STDOUT too, not just stderr: pfBlockerNG writes a PHP fatal (e.g. an uncaught
        # TypeError that aborts the verb) to stdout, while stderr may only carry incidental noise
        # like "pfctl: Table does not exist." A stderr-only message hides the real cause and can
        # read like a transport failure -- surface both so the actual error is visible.
        raise RuntimeError(
            f"reload({scope}) failed: rc={result.returncode} stdout={result.stdout[-2000:]!r} stderr={result.stderr!r}"
        )
    if data_path:
        # Forward the caller's remaining budget so a slow box honours `timeout` instead
        # of wait_pfb_dns_swap's shorter default.
        wait_pfb_dns_swap(vm, since=swap_before, timeout=max(1.0, deadline - time.monotonic()))
    elif wait_unbound:
        wait_unbound_ready(vm)
    else:
        return  # a pf-level caller never probes DNS
    _require_pfb_dns_serving(vm)


def reload_skipped(vm: SmokeVM, scope: str = "update") -> None:
    """Run the ``scope`` reload (:func:`reload`'s verbs) and require Core to skip its Update: pfBlockerNG is disabled.

    The verb exits 75 for a skipped Update; Core's record of the Update reads ``skipped`` and its log names the reason.
    """
    if scope not in _SCOPE_TO_PFBTRIGGER:
        raise ValueError(f"reload_skipped scope must be update/updateip/updatednsbl, got {scope!r}")
    s, f, t = _SCOPE_TO_PFBTRIGGER[scope]
    result = vm.ssh(PHP_BIN, PFB_CLI, "pfb_trigger", f"scope={s}", f"force={f}", f"trigger={t}", timeout=600)
    assert result.returncode == 75, (
        f"reload({scope}) must be skipped (rc=75), got rc={result.returncode}: "
        f"stdout={result.stdout[-2000:]!r} stderr={result.stderr!r}"
    )
    update = core_update_view(vm)["update"] or {}
    assert update.get("result") == "skipped", f"Core's last Update must read skipped, got {update}"
    log = core_update_log(vm)
    assert "the Update is skipped: pfBlockerNG is disabled" in log, (
        f"the Update's log must say it was skipped because pfBlockerNG is disabled; got {log[-2000:]!r}"
    )


def reload_deprecated_verb(vm: SmokeVM, verb: str, *, timeout: float = 600.0) -> None:
    """Invoke a deprecated pfblockerng CLI verb (ADR-43 Phase 3 adapter coverage only).

    Tests that ``update``/``updateip``/``updatednsbl`` still reload AND emit the
    deprecation warning in pfblockerng.log. Use :func:`reload` for all test fixtures;
    this is the dedicated deprecated-verb exercise path.
    """
    if verb not in ("update", "updateip", "updatednsbl"):
        raise ValueError(f"reload_deprecated_verb: expected a deprecated verb, got {verb!r}")
    result = vm.ssh(PHP_BIN, PFB_CLI, verb, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(
            f"reload_deprecated_verb({verb!r}) failed: rc={result.returncode} "
            f"stdout={result.stdout[-2000:]!r} stderr={result.stderr!r}"
        )
    wait_unbound_ready(vm)


@timed_step("apply_filter_sync")
def apply_filter_sync(vm: SmokeVM, *, timeout: float = 60.0) -> None:
    """Force a BLOCKING pf filter reload via ``/etc/rc.filter_configure_sync``.

    When a pass changes firewall rules, pfBlockerNG's reload (``pfb_filter_reload_exec()``)
    launches ``/etc/rc.filter_configure_sync`` detached, so the first ``pfctl`` read after
    ``reload()`` can still see the previous ruleset — which is why the older tests wrapped
    every ``pfctl`` read in a bounded :func:`wait_until` poll. This runs the same script
    blocking: it returns only once the ruleset has been rebuilt and applied, so the FIRST
    ``pfctl -sn`` / ``-sr`` read afterwards is authoritative — assert once, no poll, no flake.

    A bare ``filter_configure_sync()`` from ``pfSsh.php`` eval is NOT equivalent — it needs
    the full rc environment (``shaper.inc`` / ``interfaces.inc`` globals) and throws
    "undefined function" or builds a degraded result; the ``/etc/rc.*`` entrypoint is the
    supported path (see ``docs/misc/local-smoke-debian.md``). Raises ``RuntimeError`` on a
    non-zero exit.
    """
    result = vm.ssh("/etc/rc.filter_configure_sync", timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(
            f"apply_filter_sync failed: rc={result.returncode} stdout={result.stdout!r} stderr={result.stderr!r}"
        )


@timed_step("reset")
def reset(vm: SmokeVM, *, timeout: float = 60.0) -> None:
    """Return the VM to the per-case baseline (Phase-3 isolation strategy).

    ``clearip`` + ``cleardnsbl`` drop the accumulated tables/sqlite, then a
    blocking ``apply_filter_sync`` settles the pf ruleset — the same proven
    teardown shape :func:`reset_pfb_baseline` uses. This is teardown ONLY: it
    drops derived state so the next case starts clean. It does NOT rebuild from
    config — the old forced ``update`` here was pure overhead (~31s/case on CI's
    nested-KVM, issue #611), because the NEXT ``CaseContext.__enter__`` re-injects
    its spec and runs its own targeted force-reload (``updateip``/``updatednsbl``,
    which re-reads the feed regardless), so re-fetching the just-tested feed on
    teardown is wasted work.
    """
    for verb in ("clearip", "cleardnsbl"):
        result = vm.ssh(PHP_BIN, PFB_CLI, verb, timeout=120.0)
        if result.returncode != 0:
            raise RuntimeError(f"reset {verb} failed: rc={result.returncode} stderr={result.stderr!r}")
    apply_filter_sync(vm, timeout=timeout)


# Whole config sections a smoke case injects into. reset_pfb_baseline DELETES these — they
# are pure test-injected (feed lists) or fully re-established by each module's deployed_vm
# fixture on setup (the IP/DNSBL settings via inject()), so wiping them between modules
# costs nothing the next setup does not rebuild.
# CFG_GLOBAL (config/0) is deliberately NOT here: it also holds the package's install
# defaults + wizard flag, so only the toggles a case writes are unset there (below).
_BASELINE_DEL_SECTIONS = (
    CFG_DNSBL_LISTS,
    CFG_IP_V4_LISTS,
    CFG_IP_V6_LISTS,
    CFG_DNSBL_GROUPS,
    CFG_IP_V4_GROUPS,
    CFG_IP_V6_GROUPS,
    CFG_DNSBL_FEEDS,
    CFG_IP_V4_FEEDS,
    CFG_IP_V6_FEEDS,
    CFG_DNSBL_SETTINGS,
)
# Behaviour toggles a case writes into CFG_GLOBAL (config/0). Derived from every config/0
# write-site in this module + the apply/tick tests: the IP master switch (enable_cb), the
# ADR-38 syslog toggle (log_syslog), scheduled-feed controls, the managed-objects keep flag
# (pfb_keep) and the ADR-11 aggregate selector (pfb_agg_types). The retired pfb_tick_interval
# cleanup stays inert for stale config.xml values and is deliberately not read by production.
_BASELINE_GLOBAL_KEYS = (
    "enable_cb",
    "log_syslog",
    "pfb_keep",
    "pfb_scheduled_feed_updates",
    "pfb_schedule_weekday",
    "pfb_schedule_hour",
    "pfb_schedule_minute",
    "skipfeed",
    "pfb_agg_types",
    # Retired scheduler knob: stale raw XML is cleaned between smoke cases, never read.
    "pfb_tick_interval",
    # ADR-40 apply-path mode: test_smoke_adr40 writes 'delta'/'auto'/'replace' via
    # PfbConfig (General section, issue #804); unset so later modules read the
    # box's own default (end-state is mode-invariant, but the apply path is not).
    "pfb_alias_delta_mode",
    # Feed-host SSRF-guard allowlist: a module that allowlists the SLIRP mock net
    # (test_trigger_api / test_smoke_feeds) must not leak the exemption forward, or a
    # later module runs with the default-ON guard effectively disabled (false-green).
    "pfb_feed_internal_allowlist",
    # ADR-49 opt-in plain-text sanity scan: test_smoke_feeds flips this ON to prove the
    # reject branch; unset so a later module's healthy text/html-ish feed is not
    # spuriously rejected by a leaked-forward flag (default is OFF).
    "pfb_feed_sanity",
)


# Does pfB-DNS hold port 53: a live proxy, or Unbound running moved for it (our marked clause in the live unbound.conf;
# config.xml never records the move, #4303).
_UNBOUND_MOVED = "str_contains((string) @file_get_contents('/var/unbound/unbound.conf'), PFB_DNS_PROXY_MARKER)"
_PFB_DNS_HELD = f"pfb_dns_proxy_running() || {_UNBOUND_MOVED}"


def _pfb_dns_state(vm: SmokeVM) -> tuple[str, bool]:
    """The pfB-DNS toggle as stored and whether pfB-DNS holds the Resolver (:func:`_pfb_dns_moved`), in ONE PHP read."""
    import json

    pre = "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');"
    stored = f"(string) config_get_path({_php_str(dns_config_path('pfb_dns'))}, '')"
    toggle, held = json.loads(_php_read_scalar(vm, pre, f"json_encode(array({stored}, {_PFB_DNS_HELD}))"))
    return toggle, held


def _pfb_dns_moved(vm: SmokeVM) -> bool:
    """Does pfB-DNS hold port 53: a live proxy, or Unbound running moved for it (:data:`_PFB_DNS_HELD`)?

    Never config.xml: the move exists only in the Unbound pfB-DNS runs (#4303)."""
    pre = "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');"
    held = f"json_encode({_PFB_DNS_HELD})"
    return _php_read_scalar(vm, pre, held) == "true"


def release_pfb_dns(vm: SmokeVM) -> None:
    """Give port 53 back: pfB-DNS off, plus the product's own apply when pfB-DNS holds it.

    Only an apply that sees pfB-DNS off stops the proxy and gives Unbound back as config.xml has it, so the toggle is
    stored off and an ``apply`` runs, as a page save starts: the one Update Core runs while pfBlockerNG is off, too
    (issue #6327); pfB-DNS still holding it afterwards raises, because
    wiping or restoring config under a running proxy leaves Unbound colliding with it on :53. pfB-DNS on with nothing
    held needs only the store; off with nothing held, nothing. An uninstalled package is left alone: its uninstall gave
    Unbound back itself.
    """
    if not pkg_installed(vm):
        return
    stored, moved = _pfb_dns_state(vm)
    if not moved and stored != "on":
        return
    if moved:
        settled_core_update(vm)  # Core refuses an Update while one runs, and the store never changes under one
    snippet = (
        f"config_set_path({_php_str(dns_config_path('pfb_dns'))}, '');\n"
        "write_config('pfBlockerNG smoke: release pfB-DNS');\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"release_pfb_dns: storing pfB-DNS off failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )
    if not moved:
        return
    # skipped while core's own package restart holds the lock: ha_policy's CORE_RESTART_TIMEOUT for the same deferral
    apply_update(vm, retry_skipped=300.0)
    try:  # Core gives Unbound back in a process of its own, which can end after the apply
        wait_until(lambda: not _pfb_dns_moved(vm), timeout=60.0, interval=1.0, what="the Resolver released")
    except RuntimeError as exc:
        raise RuntimeError(
            "release_pfb_dns: expected the Resolver released after the apply, but pfB-DNS still holds it: "
            f"{_pfb_dns_hold_report(vm)}"
        ) from exc
    wait_unbound_ready(vm)


def _pfb_dns_hold_report(vm: SmokeVM) -> str:
    """Why pfB-DNS still holds port 53: each witness :data:`_PFB_DNS_HELD` reads, the last Update, the log tail."""
    pre = "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');"
    witnesses = (
        "json_encode(array('toggle' => (string) config_get_path("
        f"{_php_str(dns_config_path('pfb_dns'))}, ''), 'pid_alive' => isvalidpid(PFB_DNS_PROXY_PIDFILE), "
        "'serving' => pfb_dns_proxy_running(), "
        f"'unbound_moved' => {_UNBOUND_MOVED}))"
    )
    # A diagnostic: what cannot be read is said, never raised over the failure it explains
    try:
        held = _php_read_scalar(vm, pre, witnesses)
    except Exception as exc:  # noqa: BLE001
        held = f"<witnesses unreadable: {exc}>"
    try:
        update = json.dumps(core_update_view(vm).get("update"))
    except Exception as exc:  # noqa: BLE001
        update = f"<GetUpdate failed: {exc}>"
    try:
        tail = vm.ssh(f"tail -n 30 {PFB_LOG} {CORE_MAIN_LOG} 2>&1").stdout
    except Exception as exc:  # noqa: BLE001
        tail = f"<unreadable: {exc}>"
    return f"{held}; last Update {update}; pfblockerng.log tails (driver, Core):\n{tail}"


def reset_pfb_baseline(vm: SmokeVM, *, timeout: float = 300.0) -> None:
    """Wipe pfBlockerNG config to a known-EMPTY baseline (cross-module isolation).

    The session VM is ONE long-lived boot whose copy-on-write disk persists across every
    test and module; :func:`reset` only drops the pf tables/sqlite, NOT ``config.xml``, so
    injected feeds / settings / host-overrides / global toggles bleed into the NEXT module
    along collection order (the #532-style false-green this guards against). This is the
    missing clean slate: it

      * gives the Resolver back first (:func:`release_pfb_dns`: pfB-DNS off, then the product's own apply), while the
        module's config is still in place;
      * deletes every test-injected pfBlockerNG config section (:data:`_BASELINE_DEL_SECTIONS`
        + the update hooks + the SafeSearch toggle);
      * unsets the behaviour toggles a case writes into ``config/0``
        (:data:`_BASELINE_GLOBAL_KEYS`), leaving the package's install defaults intact;
      * removes the ``pfBlockerNG smoke control`` Host Overrides (so a stale ``local-data``
        row cannot answer a later module's probe before the DNSBL module) and regenerates
        the resolver config so the live daemon matches;
      * removes the firewall rules pfBlockerNG made (``pfB_*``) and its record of them;
      * clears the counters (``clearip``/``cleardnsbl``), then loads the pf rules with a blocking
        ``apply_filter_sync``; the ``pfB_*`` aliases and their tables stay until the next Update;
      * removes any :func:`seed_geoip_dataset` footprint (issue #1214) so a later module never
        reads a fake GeoIP corpus a prior module seeded.

    NO forced ``update``: the config is now empty, so there is nothing to rebuild — the next
    module's ``deployed_vm`` re-establishes the VIP/DNS/feed config it needs. (Like :func:`reset`,
    teardown drops derived state only; this one also wipes config.) Used by the module-scoped
    autouse teardown in ``conftest.py``; safe to call
    directly. Raises on a non-zero ``pfSsh.php`` eval so a broken baseline surfaces loudly.
    """
    release_pfb_dns(vm)
    del_sections = "".join(f"config_del_path({_php_str(s)});\n" for s in _BASELINE_DEL_SECTIONS)
    unset_keys = "".join(f"unset($g[{_php_str(k)}]);\n" for k in _BASELINE_GLOBAL_KEYS)
    snippet = (
        f"{del_sections}"
        f"config_del_path({_php_str(CFG_HOOKS)});\n"
        f"config_del_path({_php_str(CFG_SAFESEARCH_ENABLE)});\n"
        f"$g = config_get_path({_php_str(CFG_GLOBAL)}, array());\n"
        f"{unset_keys}"
        f"config_set_path({_php_str(CFG_GLOBAL)}, $g);\n"
        # Drop the smoke control Host Overrides (descr-tagged) so a stale local-data row
        # cannot answer a later test module's probe for that name.
        f"$hosts = config_get_path({_php_str(CFG_UNBOUND_HOSTS)}, array());\n"
        "$hosts = array_values(array_filter($hosts, function($r) {\n"
        f"  return ($r['descr'] ?? '') !== {_php_str(CONTROL_DESCR)};\n"
        "}));\n"
        f"config_set_path({_php_str(CFG_UNBOUND_HOSTS)}, $hosts);\n"
        # Without this, the rules of the lists deleted above stay until the next Update and still match traffic, as
        # their tables stay filled (#5556). Their record goes too: with it, an Update that makes the same rules again
        # reports them as missing.
        "$rules = config_get_path('filter/rule', array());\n"
        "$rules = array_values(array_filter($rules, function($r) {\n"
        "  return !str_starts_with($r['descr'] ?? '', 'pfB_');\n"
        "}));\n"
        "config_set_path('filter/rule', $rules);\n"
        f"unlink_if_exists({_php_str(PFB_OUTPOSTDIR + '/pfb_sync_copied.json')});\n"
        # issue #1946: in an empty ip section, an absent 'suppression' resolves to the
        # #1907 registry default ON, and Suppression drops the RFC 5737 documentation
        # ranges (issue #760) the fixture policy mandates — every IP table would come up
        # empty. Pin the operator-uncheck baseline so inert fixtures keep populating;
        # suppression-semantics tests arrange the toggle themselves. One set replaces the row:
        # pfSense 26.10 silently refuses to set a row the same process deleted (#5148).
        f"config_set_path({_php_str(CFG_IP_SETTINGS)}, array('suppression' => 'off'));\n"
        "write_config('pfBlockerNG smoke: reset to clean baseline');\n"
        # Regenerate host_entries.conf so the live resolver matches the emptied config —
        # the control-record removal only takes effect after an unbound reconfigure.
        "services_unbound_configure();\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"reset_pfb_baseline failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")
    # Plain filesystem cleanup, independent of package install state (unlike the CLI-driven
    # clears below) — always undo any GeoIP corpus a prior module seeded.
    teardown_geoip_dataset(vm)
    # Clear the counters (clearip/cleardnsbl), then load the pf rules (blocking sync).
    # Skip the CLI-driven clears when the package is uninstalled — a prior test's `pkg delete`
    # (e.g. test_dot_doq_block's uninstall case) removes PFB_CLI, so shelling it here fails with
    # "Could not open input file". The uninstall already dropped the tables/rules, so there is no
    # pfBlockerNG derived state left to clear; the config-section wipe above ran via pfSsh.php
    # (core, no package needed). Without this guard the module-scoped teardown ERRORs after any
    # uninstall test that happens to be last in its module.
    if pkg_installed(vm):
        for verb in ("clearip", "cleardnsbl"):
            cleared = vm.ssh(PHP_BIN, PFB_CLI, verb, timeout=120.0)
            if cleared.returncode != 0:
                try:
                    why = vm.ssh("/usr/bin/tail", "-n", "20", "/var/log/pfblockerng/pfblockerng.log").stdout
                except Exception as exc:  # noqa: BLE001 -- the clear's failure is what to report
                    why = f"<unreadable: {exc}>"
                raise RuntimeError(
                    f"reset_pfb_baseline {verb} failed: rc={cleared.returncode} stderr={cleared.stderr!r}, log: {why}"
                )
    apply_filter_sync(vm)


def restore_config_command(snapshot_path: str) -> str:
    """The guest command that puts ``/conf/config.xml`` back from a snapshot, and with it the live configuration.

    Before pfSense 26.10 dropping the serialized cache is enough: the next process parses the file again. 26.10 keeps
    one live configuration for all processes, and only a read past the cache by a process that holds its own copy
    replaces it with the file (issue #5148).

    The rename puts the file there whole: pfSense puts its last backup back when it reads half a file (issue #6337).
    """
    live = (
        'require_once("config.inc"); if (function_exists("config_provider_force_local")) '
        "{ config_provider_force_local(TRUE); exit(config_read_file(FALSE, FALSE) ? 0 : 1); }"
    )
    return (
        f"cp -p {shlex.quote(snapshot_path)} /conf/config.xml.tmp && mv /conf/config.xml.tmp /conf/config.xml && "
        "rm -f /tmp/config.cache && "
        f"{PHP_BIN} -r {shlex.quote(live)}"
    )


def restore_pfb_config_baseline(vm: SmokeVM, *, snapshot_path: str, timeout: float = 300.0) -> None:
    """Restore ``/conf/config.xml`` from a guest-side snapshot (UI-tier session isolation).

    :func:`reset_pfb_baseline` WIPES pfBlockerNG config to empty — correct for the
    module-scoped SMOKE tier, where the next module's ``deployed_vm`` re-establishes
    whatever infrastructure it needs. The UI tier is ONE session: a wipe deleted the
    infrastructure (then the DNSBL VIP and ports, removed by issue #4053) with nothing
    left in the session to re-provision it, so every LATER DNSBL/SafeSearch save
    was rejected — 23 functional-leg tests failed this
    way in ui-tests.yml run 28900064099, all reading back ``''`` after the FIRST
    dirty-path reset (that run's one browser-leg failure was the unrelated,
    pre-existing issue #964 vocabulary bug, fixed separately). So the UI tier's
    per-test isolation is RESTORE-to-session-
    baseline, not wipe-to-empty: copy back a config.xml snapshot taken once at session
    start (after the DNSBL VIP was established — see ``deployed_vm``), rather than
    reconstructing it from nothing.

    Sequence, each step raising ``RuntimeError`` on failure so a broken restore
    surfaces loudly (never silently leaves a dirty box for the next test):

    1. Copy the snapshot over ``/conf/config.xml`` and drop the serialized config
       cache; on 26.10 also reset the live configuration (:func:`restore_config_command`). Before 26.10 pfSense
       re-parses ``config.xml`` only when the cache is absent/stale —
       upstream ``config.lib.inc`` itself does
       ``unlink_if_exists(g_get('tmp_path') . '/config.cache')`` (``/tmp/config.cache``)
       right after replacing the file on disk, commented "Configuration file has been
       replaced, remove the config cache." (config.lib.inc:198-199 and :720-721,
       confirmed against pfsense/pfSense ``master`` this session) — mirrored here
       exactly.
    2. ``services_unbound_configure()`` regenerates the resolver config/host entries
       from the restored config (a fresh ``pfSsh.php`` process, which reads what step 1
       put back).
    3. ``clearip``/``cleardnsbl`` (skipped when the package is uninstalled — same
       guard and rationale as :func:`reset_pfb_baseline`: an uninstall test already
       dropped the derived state, and ``PFB_CLI`` no longer exists to shell out to).
    4. A blocking :func:`apply_filter_sync` that loads the rules in any case, so the pf ruleset and its tables match
       the restored config, and a check that no other group's table is left (:func:`_assert_no_table_outlived`).

    :func:`release_pfb_dns` runs before step 1: restoring a pre-move ``config.xml`` under a running pfB-DNS proxy
    would leave Unbound colliding with it on :53.

    Issue #810.
    """
    release_pfb_dns(vm)
    cp_result = vm.ssh(restore_config_command(snapshot_path), timeout=timeout)
    if cp_result.returncode != 0:
        raise RuntimeError(
            f"restore_pfb_config_baseline: restoring {snapshot_path} failed: "
            f"rc={cp_result.returncode} stderr={cp_result.stderr!r}"
        )
    eval_result = php_eval(vm, "services_unbound_configure();\necho 'OK';", timeout=timeout)
    if eval_result.returncode != 0 or "OK" not in eval_result.stdout:
        raise RuntimeError(
            f"restore_pfb_config_baseline: services_unbound_configure failed: "
            f"rc={eval_result.returncode} {eval_result.stderr!r} {eval_result.stdout!r}"
        )
    if pkg_installed(vm):
        for verb in ("clearip", "cleardnsbl"):
            cleared = vm.ssh(PHP_BIN, PFB_CLI, verb, timeout=120.0)
            if cleared.returncode != 0:
                raise RuntimeError(
                    f"restore_pfb_config_baseline {verb} failed: rc={cleared.returncode} "
                    f"{cleared.stdout!r} {cleared.stderr!r}\n"
                    f"{vm.ssh('tail -n 15 /var/log/pfblockerng/pfblockerng.log').stdout}"
                )
    # pfSense skips a reload whose rules equal those in this file, and removes the tables of gone groups only when it
    # loads. A group without a rule can have a table and equal rules: the Update of release_pfb_dns makes one. The
    # file is emptied, not removed, as pfSense opens it without a check. A reload that an Update started can still
    # run with the old configuration: it would write the file again and keep the table, so it has to end first.
    wait_until(
        lambda: vm.ssh("/bin/pgrep", "-f", "/etc/rc[.]filter_configure_sync").returncode == 1,
        timeout=120.0,
        interval=0.5,
        what="no other filter reload runs",
    )
    emptied = vm.ssh("lockf -k -t 120 /tmp/filter.lock truncate -s 0 /tmp/rules.debug", timeout=150.0)
    if emptied.returncode != 0:
        raise RuntimeError(f"cannot empty /tmp/rules.debug: rc={emptied.returncode} {emptied.stderr!r}")
    apply_filter_sync(vm)
    _assert_no_table_outlived(vm, snapshot_path)


def _assert_no_table_outlived(vm: SmokeVM, snapshot_path: str) -> None:
    """Raise when a group's firewall table is left that the restored snapshot does not name (issue #6337).

    pfSense reports a ruleset that it could not load as a notice only, and then loads the previous one: the filter
    reload succeeds with the old rules. The evidence tells the causes apart: a configuration that another process
    wrote back (its history), rules that did not load (the notices, and the hashes of the loaded and the written
    rules), or a reload that began before the restore and ended after it (the processes, the files' times).

    pfSense reloads one at a time, under its filter lock. A reload that read the old configuration and waited for the
    restore's own reload loads its rules after it, so the tables are read once that lock was free again.
    """
    lock = vm.ssh("lockf -k -t 120 /tmp/filter.lock true", timeout=150.0)
    if lock.returncode != 0:
        raise RuntimeError(f"the filter lock stayed taken after the restore: rc={lock.returncode} {lock.stderr!r}")
    tables = [table for table in pfctl_tables(vm) if table.startswith("pfB_")]
    if not tables:
        return
    snapshot = vm.ssh("cat", snapshot_path)
    if snapshot.returncode != 0:
        raise RuntimeError(f"cannot read {snapshot_path}: rc={snapshot.returncode} {snapshot.stderr!r}")
    left = [table for table in tables if f"<name>{table}</name>" not in snapshot.stdout]
    if not left:
        return
    names = "|".join(left)
    try:
        ran = vm.ssh(
            "date; "
            f"echo '--- in config.xml now:'; grep -oE '<name>({names})</name>' /conf/config.xml; "
            "echo '--- its last writes:'; grep -A4 -m1 '<revision>' /conf/config.xml; "
            "ls -lT /conf/backup | tail -n 8; head -c 1500 /conf/backup/backup.cache; echo; "
            "echo '--- rules loaded:'; /sbin/pfctl -sr | grep -o 'ruleset:[0-9a-f]*' | sort -u; "
            "echo '--- rules written:'; grep -o 'ruleset:[0-9a-f]*' /tmp/rules.debug | sort -u; "
            # -c: when it was put there, as the restore's copy keeps the time of the snapshot
            "ls -lTc /tmp/rules.debug /conf/rules.debug.old /conf/config.xml /tmp/filter.lock; "
            "echo '--- notices:'; tail -c 2000 /tmp/notices/notices.serial; echo; "
            "echo '--- processes:'; ps -axwwo pid,ppid,lstart,command | grep -E '[p]hp|[r]c[.]|[p]fctl' "
            "| grep -vE 'minicron|dpinger'; "
            "echo '--- system log:'; grep -v sshd /var/log/system.log | tail -n 60"
        )
        evidence = f"{ran.stdout}\n{ran.stderr}"
    except (subprocess.TimeoutExpired, UnicodeDecodeError) as exc:
        evidence = f"no evidence: {exc}"
    raise RuntimeError(
        f"restore_pfb_config_baseline: {', '.join(left)} still loaded after the filter reload\n{evidence}"
    )


# --------------------------------------------------------------------------- #
# Per-test UI config-change detection (issue #810) — cheap probe so the UI
# tier's per-test reset only pays reset_pfb_baseline's cost when a test
# actually left config dirty.
# --------------------------------------------------------------------------- #


def strip_config_revision(text: str) -> str:
    """Remove the FIRST ``<revision>...</revision>`` block from a config.xml body.

    ``<revision>`` (time/description/username) is REWRITTEN by every
    ``write_config()`` call, so it is pure noise for detecting a REAL config
    change (issue #810). It is the volatile block near the top, a direct child
    of ``<pfsense>`` — ``count=1`` strips ONLY that first occurrence. Any LATER
    ``<revision>``-shaped content (hostile: a package key literally named
    "revision") is deliberately PRESERVED, so a change buried in it still reads
    as dirty — false-dirty (an extra reset) is safe, false-clean is not.
    """
    return re.sub(r"<revision>.*?</revision>", "", text, count=1, flags=re.DOTALL)


def pfb_config_digest(vm: SmokeVM, *, timeout: float = 30.0) -> str:
    """A cheap content digest of the guest's ``/conf/config.xml`` (issue #810).

    One ``ssh`` round-trip (a bare ``cat``, no ``pfSsh.php`` spin-up) — that
    spin-up cost is exactly what the UI tier's per-test isolation probe must
    avoid on the common (test self-restored) path. MD5 of the config text with
    its volatile ``<revision>`` block stripped (:func:`strip_config_revision`) —
    a Python-side SELF-comparison digest only (ADR-42 policy), never a
    cross-language digest. Raises on a non-zero read or EMPTY stdout: a
    failed/truncated read must NEVER fold into a digest value — the same #909
    lesson as :func:`guest_file_contains` (a bad read must surface, never
    silently compare-equal to some other bad read).
    """
    result = vm.ssh("cat", "/conf/config.xml", timeout=timeout)
    if result.returncode != 0 or not result.stdout:
        raise RuntimeError(
            f"pfb_config_digest: reading /conf/config.xml failed: rc={result.returncode} "
            f"stderr={result.stderr!r} stdout={result.stdout!r}"
        )
    return hashlib.md5(strip_config_revision(result.stdout).encode("utf-8"), usedforsecurity=False).hexdigest()


# --------------------------------------------------------------------------- #
# Reboot — restart the guest OS, then wait until it is fully usable again
# --------------------------------------------------------------------------- #
# conftest.smoke_vm is ONE long-lived boot whose copy-on-write overlay IS the guest
# disk, so a guest ``/sbin/reboot`` restarts the OS while QEMU, the overlay,
# /conf/config.xml and /var/db all survive -- exactly the boot path issue #334 is
# about (``is_platform_booting()`` true). A test that reboots carries the ``reboot``
# marker (deselected from ``-m smoke``): the reboot mutates the SHARED session VM, so
# it must run in its own dispatch, not interleaved with the per-case smoke matrix.


_BOOTTIME_SYSCTL = "sysctl -n kern.boottime"
_BOOT_FAILED_MARK = "/sbin/zfs get -H -o value pfsense:failed /"


def package_boots_and_pending_mark(vm: SmokeVM) -> tuple[int, str]:
    """How many boots the package's own log tells of, and the version of the pending-changes mark (empty: no mark).

    Each mark has a new random version, so an unchanged one across a reboot says the boot marked nothing (issue #5060).
    """
    log = vm.ssh("grep -c 'Sync terminated during boot process' /var/log/pfblockerng/pfblockerng.log || [ $? -eq 1 ]")
    mark = vm.ssh("cat /usr/local/etc/pfb_pending_changes 2>/dev/null || true")
    assert (log.returncode, mark.returncode) == (0, 0), f"cannot read the package log or the pending mark: {log.stderr}"
    return int(log.stdout), mark.stdout.strip()


def assert_boot_marked_nothing_pending(vm: SmokeVM, before: tuple[int, str], *, timeout: float = 120.0) -> None:
    """The boot since ``before`` ran the package's boot branch and marked no change pending (issue #5060)."""
    deadline = time.monotonic() + timeout
    while (after := package_boots_and_pending_mark(vm))[0] <= before[0] and time.monotonic() < deadline:
        time.sleep(1.0)
    assert after[0] > before[0], f"the package resync did not take its boot branch: {before} then {after}"
    assert after[1] == before[1], f"the boot marked a change pending that nobody made: {before} then {after}"


def _wait_boot_ended(vm: SmokeVM, *, timeout: float) -> None:
    """Block until a reboot starts the same boot environment again (issue #5051).

    pfSense Plus marks the running boot environment ``pfsense:failed=yes`` at the start of its boot. A SIGTERM before
    ``/etc/pfSense-rc`` has ended, which is what a reboot sends, makes it activate the previous boot environment. It
    drops that handler and then the mark, after the package start: later than ``/var/run/booting`` and the web port.
    ``bectl list`` does not tell the two states apart. pfSense CE has no such mark.
    """
    deadline = time.monotonic() + timeout
    while True:
        try:
            mark = vm.ssh(_BOOT_FAILED_MARK, timeout=15.0)
            last = f"rc={mark.returncode} stdout={mark.stdout!r} stderr={mark.stderr!r}"
            if mark.returncode == 0 and mark.stdout.strip() != "yes":
                return
        except subprocess.TimeoutExpired as exc:
            last = str(exc)
        if time.monotonic() >= deadline:
            raise RuntimeError(
                f"stuck/environment: reboot_vm: the guest's boot has not ended before the salvage cap "
                f"({timeout:.0f}s): a reboot now would start the previous boot environment; pfsense:failed {last}"
            )
        time.sleep(1.0)


def reboot_vm(
    vm: SmokeVM,
    *,
    timeout: float = DEFAULT_BOOT_TIMEOUT,
    require_pkg_metadata: bool = False,
    wait_unbound: bool = True,
    power_cut: bool = False,
) -> None:
    """Let the current boot end, reboot, observe the guest go offline and a new ``kern.boottime``, then await readiness.

    Offline, a changed ``kern.boottime`` and readiness are the events, in that order; ``timeout`` supplies independent
    salvage caps for the reboot (offline, then the new boot) and for the readiness gate. No duration is asserted, and
    an expired cap says which event was missing: the guest never went down, it went down and did not come back with a
    new boot, or it came back and was not ready.

    ``require_pkg_metadata`` defaults False: the metadata sentinel only guards a
    pkg operation through the refresh's ABI-flip window (#2242/#2458), and no
    reboot caller performs one after its own reboot -- requiring it deadlocks
    the reboot tests (issue #2624). A caller that pkg-adds after its reboot
    passes True explicitly.

    ``power_cut`` reboots with ``-q``, which runs no shutdown script: pfSense saves nothing of a RAM-disk /var to
    ``/cf/conf/RAM_Disk_Store`` for the next boot to restore. The disks are still synced.
    """
    # Fail FAST on an unreadable before-side: without it the proof is already lost, so
    # refusing to reboot saves the whole reboot+readiness cycle and leaves the box up in
    # its pre-reboot state for diagnosis (#761 review).
    try:
        before_read = vm.ssh(_BOOTTIME_SYSCTL, timeout=15.0)
    except subprocess.TimeoutExpired as exc:
        # Route the timeout through the boot-proof diagnostics (#761 review): a hung read
        # is the same "no before-side" failure as an empty one, just slower.
        raise AssertionError(
            f"reboot_vm: kern.boottime read timed out BEFORE the reboot ({exc}) -- refusing to "
            "reboot without the before-side of the proof"
        ) from exc
    before_token = before_read.stdout.strip()
    if before_read.returncode != 0 or not before_token:
        raise AssertionError(
            f"reboot_vm: kern.boottime unreadable BEFORE the reboot (rc={before_read.returncode} "
            f"stdout={before_read.stdout!r} stderr={before_read.stderr!r}) -- refusing to reboot "
            "without the before-side of the proof"
        )

    _wait_boot_ended(vm, timeout=timeout)

    # Issue the reboot; it drops (or hangs) our SSH connection, so a non-zero/dropped/hung result is EXPECTED. Whether
    # the guest really went down is the next loop's question, not this call's.
    try:
        if power_cut:
            # Nothing closes this connection: waiting longer for it could outlast the offline phase observed below.
            vm.ssh("/sbin/reboot", "-q", timeout=5.0)
        else:
            vm.ssh("/sbin/reboot", timeout=30.0)
    except subprocess.TimeoutExpired:
        pass

    # Observe the reboot events in order. A boot-identity read that fails at the transport (ssh's own exit 255, a
    # dropped or hung connection) is the guest going offline; a non-empty token different from the pre-reboot one
    # completes this gate only AFTER that, so a guest that never went down is not taken for a rebooted one.
    deadline = time.monotonic() + timeout
    went_offline = False
    new_token = ""
    after_token = ""
    last_boottime = "<not observed>"
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if went_offline:
                missing = "the guest went offline but did not come back with a new kern.boottime"
            elif new_token:
                missing = f"kern.boottime changed to {new_token!r} but the guest was never observed offline"
            else:
                missing = "the guest never went offline: it kept answering with its old kern.boottime"
            raise RuntimeError(
                f"stuck/environment: reboot_vm: {missing} before the salvage cap ({timeout:.0f}s); "
                f"before={before_token!r} last={last_boottime!r}"
            )
        try:
            read = vm.ssh(_BOOTTIME_SYSCTL, timeout=min(15.0, max(1.0, remaining)))
        except (OSError, subprocess.TimeoutExpired) as exc:
            went_offline = True
            last_boottime = f"{type(exc).__name__}: {exc}"
        else:
            token = read.stdout.strip()
            last_boottime = f"rc={read.returncode} stdout={read.stdout!r} stderr={read.stderr!r}"
            if read.returncode == 255:  # ssh's own status for a connection that failed: the guest is not answering
                went_offline = True
            elif read.returncode == 0 and token and token != before_token:
                if went_offline:
                    after_token = token
                    break
                new_token = token
        time.sleep(min(2.0, remaining))

    # Full readiness via the SAME shell gate the initial boot uses. wait_ready.sh's positional
    # args are <ssh-key> [host] [port] [timeout] [vm-pid] [web-port]; pass the vm-pid + web-port
    # pair when the pid is known (so a dead boot fails fast AND web readiness requires nginx+PHP,
    # not just sshd).
    wait_budget = int(timeout)
    argv = [
        "sh",
        str(WAIT_READY_SH),
        vm.ssh_key_path,
        vm.host,
        str(vm.ssh_port),
        str(wait_budget),
    ]
    if vm.vm_pid is not None:
        argv += [str(vm.vm_pid), str(vm.web_port)]
    # Cap the subprocess itself a little past the script's own budget, so a stalled
    # wait_ready.sh can never hang the (timeout-exempt) module fixture indefinitely.
    try:
        result = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=wait_budget + 30)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"stuck/environment: reboot_vm: the guest is back with a new boot but wait_ready.sh did not return "
            f"within {wait_budget + 30}s"
        ) from exc
    if result.returncode != 0:
        raise RuntimeError(
            f"stuck/environment: reboot_vm: the guest is back with a new boot (kern.boottime {before_token!r} -> "
            f"{after_token!r}) but is not ready: wait_ready exit {result.returncode}; stderr={result.stderr!r}"
        )
    wait_boot_complete(vm, require_pkg_metadata=require_pkg_metadata)
    flag = vm.ssh("/bin/test", "-f", PFB_CRON_DISABLE_PATH)
    if flag.returncode != 0:
        raise RuntimeError(f"reboot_vm: earlyshellcmd did not restore {PFB_CRON_DISABLE_PATH} before tests resumed")
    _write_cron_disable_flag(vm)
    # Extra over a bare boot: the reboot tests probe DNS, so wait for Unbound to answer. pfB-DNS in Standalone mode
    # stops Unbound at boot, so its callers pass wait_unbound=False and wait for pfB-DNS instead.
    if wait_unbound:
        wait_unbound_ready(vm)


# pfBlockerNG archives its IP aliastables + DNSBL DB here for RAMDISK installs; the
# earlyshellcmd `pfblockerng.sh aliastables` restores it on boot (pfblockerng.inc:7791,
# pfblockerng.sh:208). Present only after an `update` runs with use_mfs_tmpvar enabled.
# Extension-less BASE: pfblockerng.sh's archive helper appends .zst; an
# older version left a .bz2. Use archive_exists() to check for either.
ALIASARCHIVE = "/usr/local/etc/aliastables.tar"


def archive_exists(vm: SmokeVM, base: str) -> bool:
    """True if a pfBlockerNG MFS restore archive exists for ``base`` — ``<base>.zst``,
    or the ``<base>.bz2`` of an older install."""
    return vm.ssh("test", "-f", f"{base}.zst", "-o", "-f", f"{base}.bz2").returncode == 0


def set_ramdisk(vm: SmokeVM, on: bool, *, var_size: int = 512, tmp_size: int = 128, timeout: float = 60.0) -> None:
    """Enable/disable pfSense RAM disks for /tmp and /var (takes effect on next boot).

    pfSense mounts /tmp and /var as memory filesystems when ``<system><use_mfs_tmpvar>``
    is present (``system_advanced_misc.php``); sizes are MiB (GUI minimums: /tmp 40,
    /var 60). The element's mere PRESENCE is "enabled" — both pfSense's
    ``config_path_enabled('system', 'use_mfs_tmpvar')`` (pfblockerng.inc:7777) and the
    shell's ``grep -c use_mfs_tmpvar`` (pfblockerng.sh:101) key on it.

    On the conversion reboot pfSense WIPES /var, so pfBlockerNG's earlyshellcmd restores
    its aliastables from :data:`ALIASARCHIVE` — the exact path issue #334 exercises on a
    RAMDISK install. ``var_size`` is generous (the default 60 MiB is tight for the
    unbound chroot + pfBlockerNG DB on a 4 GB box).
    """
    if on:
        snippet = (
            f"config_set_path('system/use_mfs_tmpvar', '');\n"
            f"config_set_path('system/use_mfs_var_size', {_php_str(str(var_size))});\n"
            f"config_set_path('system/use_mfs_tmp_size', {_php_str(str(tmp_size))});\n"
            "write_config('pfBlockerNG smoke: enable RAM disks');\necho 'OK';"
        )
    else:
        snippet = (
            "config_del_path('system/use_mfs_tmpvar');\n"
            "write_config('pfBlockerNG smoke: disable RAM disks');\necho 'OK';"
        )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"set_ramdisk({on}) failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


UNBOUND_CONF = "/var/unbound/unbound.conf"
UNBOUND_BEFORE = "/tmp/pfb_unbound_before.conf"
# Snapshot of the EFFECTIVE unbound config (unbound.conf + every file it pulls in
# via `include:`) captured before any DNSBL reload; assert_unbound_adds_only_
# python_config diffs the post-reload effective config against it. unbound.conf
# alone is NOT enough: pfSense splits config across includes (access_lists.conf =
# the DNS Resolver ACLs, host_entries.conf, domainoverrides.conf, remotecontrol.conf).
UNBOUND_SETUP = "/tmp/pfb_unbound_setup.conf"
# Dump the whole resolver config the daemon loads by FOLLOWING the actual
# `include:` directives from unbound.conf (recursively), rather than assuming a
# fixed `*.conf` glob — so an include outside /var/unbound, a non-.conf name, a
# glob include, or a nested include is still covered. Handles quoted/unquoted and
# glob targets; `echo` between files guards a missing trailing newline.
# `for inc in $pat` is UNQUOTED ON PURPOSE — word-splitting is what expands an
# `include:` glob (e.g. `/var/unbound/*.conf`). pfSense/Unbound include paths
# never contain whitespace, and this is read-only diagnostic code, so the
# split-on-spaces tradeoff is safe here.
UNBOUND_EFFECTIVE_CMD = (
    '_dump() { cat "$1" 2>/dev/null; '
    "awk '/^[[:space:]]*include:/{print $2}' \"$1\" 2>/dev/null | tr -d '\"' | "
    'while read -r pat; do for inc in $pat; do [ -f "$inc" ] && { echo; _dump "$inc"; }; done; done; }; '
    "_dump /var/unbound/unbound.conf"
)
CONFIG_XML = "/conf/config.xml"
# Per-step state snapshots: config.xml + unbound.conf are copied here at each
# harness step so dump_diagnostics can diff consecutive states and show EXACTLY
# what each step (deploy / VIP inject / case inject / each reload) changes — full
# visibility instead of inference. Gated by SMOKE_STATE_DIFF to keep normal runs
# lean. See snap_state / dump_state_diffs.
SNAP_DIR = "/tmp/pfb_snap"
_snap_seq = 0


def snapshot_unbound_conf(vm: SmokeVM, *, timeout: float = 30.0) -> None:
    """Snapshot the DNSBL-OFF unbound.conf so a later diff shows what DNSBL changed.

    Captured right after deploy (before any DNSBL reload); dump_diagnostics diffs
    it against the live unbound.conf to reveal EXACTLY what pfBlockerNG's DNSBL
    reload adds/removes — including whether it drops custom access-control.
    """
    vm.ssh("cp", UNBOUND_CONF, UNBOUND_BEFORE, timeout=timeout)


PFB_LOGDIR = "/var/log/pfblockerng"
# issue #4450: Core's logs, in its own folder: its main/error/extras logs, pfB-DNS's logs, the parse-error logs
CORE_LOGDIR = f"{PFB_LOGDIR}/core"
CORE_MAIN_LOG = f"{CORE_LOGDIR}/pfblockerng.log"  # the Update loop, feed stages, hooks runner (--main-log)
# The logs only Core writes; pfblockerng.log, error.log and extras.log exist in both folders, each its writer's
CORE_ONLY_LOGS = frozenset(
    {
        "dnsbl.log",
        "dns_reply.log",
        "ip_block.log",
        "ip_permit.log",
        "ip_match.log",
        "unified.log",
        "py_error.log",
        "dnsbl_parsed_error.log",
        "ip_parsed_error.log",
        "maxmind_ver",
    }
)


def pfb_log_path(name: str) -> str:
    """The path of the pfBlockerNG log ``name``: Core's folder for the logs only Core writes, else the package's."""
    return f"{CORE_LOGDIR if name in CORE_ONLY_LOGS else PFB_LOGDIR}/{name}"


# issue #4725: the firewall events' logs, which Core writes from what the Outpost reads in the filter log
IP_BLOCK_LOG = pfb_log_path("ip_block.log")
UNIFIED_LOG = pfb_log_path("unified.log")


def ensure_core_log(vm: SmokeVM, path: str) -> None:
    """Core's log ``path`` exists, created empty as Core's own: one root creates is one Core cannot append to."""
    made = vm.ssh(
        f"[ -e {path} ] || /usr/bin/install -o _pfblockerng -g _pfblockerng -m 644 /dev/null {path}", timeout=15
    )
    assert made.returncode == 0, f"failed to ensure {path!r} exists: rc={made.returncode} stderr={made.stderr!r}"


_CORE_OWNED_ROOTS = (
    "/var/db/pfblockerng/core",
    "/var/log/pfblockerng/core",
    "/usr/local/share/pfb_core",
    "/usr/local/etc/pfb_core",
)


def _expand_core_dirs(paths: tuple[str, ...]) -> list[str]:
    """Expand paths to include intermediate parents under Core-owned roots in parent-first order.

    FreeBSD ``install -d`` creates missing intermediate parents with ``mkdir(0755)`` as root
    and only applies ``-o/-g/-m`` to the final leaf argument.
    """
    expanded: list[str] = []
    seen: set[str] = set()
    for raw in paths:
        norm = raw.rstrip("/") or "/"
        ancestors: list[str] = []
        for root in _CORE_OWNED_ROOTS:
            prefix = root + "/"
            if norm.startswith(prefix):
                rel_parts = norm[len(prefix) :].split("/")
                cur = root
                for part in rel_parts[:-1]:
                    cur = f"{cur}/{part}"
                    ancestors.append(cur)
                break
        for candidate in (*ancestors, norm):
            if candidate not in seen:
                seen.add(candidate)
                expanded.append(candidate)
    return expanded


def ensure_core_dir(vm: SmokeVM, *paths: str) -> None:
    """Ensure Core-owned directories exist as ``_pfblockerng:_pfblockerng`` (issue #6861)."""
    expanded = _expand_core_dirs(paths)
    if not expanded:
        return
    made = vm.ssh(
        "/usr/bin/install", "-d", "-o", "_pfblockerng", "-g", "_pfblockerng", "-m", "755", "--", *expanded, timeout=15
    )
    assert made.returncode == 0, f"failed to ensure {paths!r} exist: rc={made.returncode} stderr={made.stderr!r}"


def reread_lists(vm: SmokeVM) -> None:
    """Have Core's event log read the lists again after a test wrote one itself: their digest is newer then."""
    touched = vm.ssh("/usr/bin/touch", f"{PFB_COREDBDIR}/ip_lists.xxhash128", timeout=15)
    assert touched.returncode == 0, f"touching the lists' digest failed: {touched.stderr!r}"


PFB_DNS_PROXY_LOG = f"{PFB_LOGDIR}/core.log"  # Core hosts pfB-DNS (#4303): the gateway logs there


@timed_step(lambda vm, tag, **_k: f"snap_state:{tag}")
def snap_state(vm: SmokeVM, tag: str, *, timeout: float = 30.0) -> None:
    """Snapshot full state into SNAP_DIR/<NN>_<tag>/ (best-effort), SECRET-SCRUBBED.

    Captures a scrubbed config.xml (bcrypt-hash / prv / authorizedkeys /
    tls_certificate + Actuator-style sensitive-tag pass — same scrub as
    :func:`collect_host_diagnostics`), unbound.conf, pfb_unbound.ini,
    pfb_dnsbl.conf, pfb_py_data.txt, every pfBlockerNG log file
    (/var/log/pfblockerng/*), /tmp/rules.debug, and live runtime state (pfctl
    rules/NAT/tables, ifconfig, :53 listeners).

    After all files are captured, applies the same value-redaction pass as
    :func:`collect_host_diagnostics` over every text file in the snapshot dir
    — catching the Plus MAC/SMBIOS uuid that can appear in ifconfig.txt or logs.
    The pass is a strict no-op for CE legs (``SMOKE_REDACT_VALUES`` unset or empty).

    :func:`dump_state_diffs` diffs consecutive snapshot dirs, showing config /
    unbound / log changes AND the generated ruleset (/tmp/rules.debug) at each step.
    No-op unless ``SMOKE_STATE_DIFF`` is set.
    """
    if not os.environ.get("SMOKE_STATE_DIFF"):
        return
    global _snap_seq
    dest = f"{SNAP_DIR}/{_snap_seq:02d}_{tag}"
    _snap_seq += 1
    # Build the config-scrub sed invocation (ERE; same program as collect_host_diagnostics).
    scrub_prog = _config_xml_scrub_sed_program()
    # Value-redaction: mirrors collect_host_diagnostics — no-op for CE (empty set).
    redact_values_set = parse_redact_values(os.environ.get("SMOKE_REDACT_VALUES"))
    # dest is a literal path (no shell variable needed); quote it for the shell.
    dest_sh = shlex.quote(dest)
    build_redact_sed, redact_bundle = _build_value_redact_shell(dest_sh, redact_values_set)

    # Files + every pfBlockerNG log + live runtime state (firewall rules/NAT/
    # tables, the generated ruleset, interface aliases incl. the DNSBL VIP,
    # :53 listeners). All land in one per-step dir so the recursive diff shows
    # every change at each step.
    # config.xml is written through the secret-scrub sed — NEVER a plain cp.
    cmd = (
        f"/bin/mkdir -p {dest_sh} && "
        # Secret-scrub config.xml: the same sed program as collect_host_diagnostics.
        f"sed -E '{scrub_prog}' {CONFIG_XML} > {dest_sh}/config.xml 2>/dev/null; "
        f"cp {UNBOUND_CONF} {dest_sh}/unbound.conf 2>/dev/null; "
        # The unbound-mode block file (local-zone/local-data) + the python blocklist.
        f"cp /var/unbound/pfb_dnsbl.conf {dest_sh}/ 2>/dev/null; "
        f"cp /var/unbound/pfb_py_data.txt {dest_sh}/ 2>/dev/null; "
        f"cp -p {PFB_LOGDIR}/* {dest_sh}/ 2>/dev/null; "
        # The generated pf ruleset — ground truth for whether filter_configure()
        # emitted a rule; key artifact for per-step "did the rule render" diffs.
        f"cp /tmp/rules.debug {dest_sh}/rules.debug 2>/dev/null; "
        f"/sbin/pfctl -sr  > {dest_sh}/pf_rules.txt   2>/dev/null; "
        f"/sbin/pfctl -sn  > {dest_sh}/pf_nat.txt     2>/dev/null; "
        f"/sbin/pfctl -sTables > {dest_sh}/pf_tables.txt 2>/dev/null; "
        f"/sbin/ifconfig > {dest_sh}/ifconfig.txt 2>/dev/null; "
        f"/usr/bin/sockstat | /usr/bin/grep -E ':53|unbound' > {dest_sh}/sockets.txt 2>/dev/null; "
        # Value-redaction over ALL text files in the snapshot dir (Plus only — no-op
        # for CE). Must run AFTER all files are captured so it covers ifconfig.txt too.
        + build_redact_sed
        + redact_bundle
        + "true"
    )
    vm.ssh(cmd, timeout=timeout)


def dump_state_diffs(vm: SmokeVM, *, timeout: float = 120.0) -> None:
    """Recursively diff consecutive per-step snapshot dirs (config + unbound + logs)."""
    if not os.environ.get("SMOKE_STATE_DIFF"):
        return
    print("\n========== PER-STEP STATE DIFFS (config + unbound + logs) ==========")
    cmd = (
        f"cd {SNAP_DIR} 2>/dev/null || exit 0; prev=''; "
        f"for d in $(ls -d */ 2>/dev/null | sort); do "
        f'  if [ -n "$prev" ]; then echo "########## ${{prev%/}} -> ${{d%/}} ##########"; '
        f'  diff -ruN "$prev" "$d" 2>/dev/null | head -150; fi; prev="$d"; done'
    )
    try:
        result = vm.ssh(cmd, timeout=timeout)
        print(result.stdout + result.stderr)
    except Exception as exc:  # noqa: BLE001
        print(f"state diffs failed: {exc}")
    print("========== END PER-STEP STATE DIFFS ==========\n")


def snapshot_unbound_effective(vm: SmokeVM, dest: str = UNBOUND_SETUP, *, timeout: float = 30.0) -> None:
    """Snapshot the EFFECTIVE unbound config (unbound.conf + every *.conf include).

    Capture this BEFORE a DNSBL reload so assert_unbound_adds_only_python_config
    can diff the post-reload effective config against it. Reading unbound.conf
    alone misses the ACLs (they live in the included access_lists.conf).
    """
    vm.ssh("/bin/sh", "-c", f"{UNBOUND_EFFECTIVE_CMD} > {dest}", timeout=timeout)


def unbound_access_control(vm: SmokeVM, *, timeout: float = 30.0) -> set[str]:
    """The ACLs the RUNNING daemon actually enforces, via ``unbound-control``.

    This is the authoritative source (includes resolved, live state) — not a
    grep of one generated file. Returns the normalised set of access-control
    entries (e.g. ``{"192.168.89.0/24 allow", ...}``).
    """
    result = vm.ssh(
        "/usr/local/sbin/unbound-control",
        "-c",
        UNBOUND_CONF,
        "get_option",
        "access-control",
        timeout=timeout,
    )
    return {ln.strip() for ln in result.stdout.splitlines() if ln.strip()}


def assert_unbound_adds_only_python_config(vm: SmokeVM, *, timeout: float = 30.0) -> None:
    """Assert a DNSBL reload only adds python-module config to the EFFECTIVE config.

    DNSBL runs only through pfB-DNS, which moves the Resolver (``interface:`` lines,
    the forward-zone): take the baseline after pfB-DNS's own apply, or its move reads
    as a loss.

    Compares ``UNBOUND_SETUP`` (the effective config — unbound.conf + all *.conf
    includes — captured by snapshot_unbound_effective BEFORE the DNSBL reload)
    against the current effective config. Reading the full include set is the
    point: the DNS Resolver ACLs live in access_lists.conf, host overrides in
    host_entries.conf, etc. — diffing unbound.conf alone would miss a dropped ACL.

    1. **Nothing removed except module-config**: pfBlockerNG legitimately replaces
       ``module-config: "iterator"`` with ``module-config: "python iterator"``.
       Everything else (access-control, forward-zones, host entries, server
       tuning) must be preserved.
    2. **Only python additions**: added lines must be python module directives,
       includes of pfBlockerNG-managed files, or the DNSBL VIP ``interface:`` entry.
    """
    setup_result = vm.ssh("cat", UNBOUND_SETUP, timeout=timeout)
    current_result = vm.ssh("/bin/sh", "-c", UNBOUND_EFFECTIVE_CMD, timeout=timeout)
    if setup_result.returncode != 0 or not setup_result.stdout:
        # No baseline => snapshot_unbound_effective() wasn't called before the
        # DNSBL reload (a test-setup bug). Make it LOUD rather than silently
        # "passing" — a missing baseline must never read as immutability proven.
        print(
            "[smoke] WARNING: assert_unbound_adds_only_python_config skipped — "
            f"baseline {UNBOUND_SETUP} missing (snapshot_unbound_effective not called?)"
        )
        return
    setup_lines = {ln.strip() for ln in setup_result.stdout.splitlines() if ln.strip()}
    current_lines = {ln.strip() for ln in current_result.stdout.splitlines() if ln.strip()}

    # module-config is legitimately REPLACED (iterator → python iterator).
    removed = {ln for ln in (setup_lines - current_lines) if "module-config" not in ln.lower()}
    assert not removed, (
        f"pfBlockerNG DNSBL reload REMOVED lines from the effective unbound config "
        f"(access-control / forward-zone / host entries / server config must be preserved): {sorted(removed)}"
    )

    added = current_lines - setup_lines

    # Allow: python module directives and pfBlockerNG managed includes (issue #4053 removed the VIP interface).
    def _is_allowed(line: str) -> bool:
        low = line.lower()
        return "python" in low or "module-config" in low or ("include:" in low and "pfb" in low)

    unexpected = [ln for ln in added if not _is_allowed(ln)]
    assert not unexpected, (
        f"pfBlockerNG DNSBL reload made unexpected changes to the effective unbound config "
        f"(only python-module config is allowed): {sorted(unexpected)}"
    )


@timed_step("wait_unbound_ready")
def wait_unbound_ready(vm: SmokeVM, *, timeout: float = 120.0, delay: float = 2.0) -> None:
    """Poll ``unbound-control status`` until ready (mirrors install-pkg.sh).

    The deadline is wider than the shell twin's (120s vs. install-pkg.sh's 60s, issue #845): a restart-class
    reload (unbound restart + DNSBL structure rebuild before the control socket answers) can legitimately exceed
    60s under CI load. It is a salvage cap on real time, so a status probe that hangs spends it too; ``delay`` is
    only the poll interval, and expiry raises ``stuck/environment``.
    """
    cmd = "/usr/local/sbin/unbound-control -c /var/unbound/unbound.conf status"
    deadline = time.monotonic() + timeout
    last = "<not polled>"
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            result = vm.ssh(cmd, timeout=min(15.0, remaining))
        except (OSError, subprocess.TimeoutExpired) as exc:
            last = f"{type(exc).__name__}: {exc}"
        else:
            if result.returncode == 0:
                return
            last = f"rc={result.returncode} stdout={result.stdout!r} stderr={result.stderr!r}"
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(delay, remaining))
    # issue #845: never raise a bare message — print expected vs. actual (the last
    # poll) plus the process list, so "never started" reads differently from "slow".
    # The probe is best-effort: on an unresponsive box it can itself time out, and
    # that must not swallow the detailed RuntimeError below (PR #846 review).
    try:
        procs = vm.ssh('ps auxww | grep -i "[u]nbound"', timeout=15.0)
        procs_diag = f"rc={procs.returncode} stdout={procs.stdout!r} stderr={procs.stderr!r}"
    except Exception as exc:
        procs_diag = f"<process-list probe failed: {exc!r}>"
    raise RuntimeError(
        f"stuck/environment: Unbound did not become ready after reload: expected rc=0 from "
        f"`unbound-control status` within {timeout:.0f}s (polled every {delay}s); "
        f"last poll {last}; unbound processes: {procs_diag}"
    )


# Single-probe replacement for the old bare `test -f` sentinel check (issue #2242 owner
# residual 02:55): `pfSense-upgrade -uf` only publishes the sentinel on SUCCESS, so a
# finished-but-failed run leaves it absent forever -- the old probe could not tell that
# apart from "still running" and spun to the full timeout. One ssh round-trip answers
# present/running/gone/idle. `gone` alone is NOT a verdict (issue #2458): the boot flag can
# clear before rc.update_pkg_metadata starts, so it reads "not started yet" until a
# `running` probe has been seen and "died without the sentinel" after one. Both
# alternatives are bracket-escaped (``[-]``, ``[.]``) so the pattern text
# embedded in THIS command's own argv never satisfies itself as a match --
# unescaped, `pgrep -f` matches its own invoking shell (verified live: an unescaped
# `pfSense-upgrade` branch made every probe report "running" with no job anywhere).
# The last marker test catches a job that published it and exited between the checks.
_METADATA_PROBE_CMD = (
    "if /bin/test -f /var/run/pfSense_version.rc; then echo present; "
    "elif /bin/pgrep -f 'pfSense[-]upgrade|rc[.]update_pkg_metadata' >/dev/null 2>&1; then echo running; "
    "elif /bin/test -e /var/run/booting || /bin/pgrep -f '[/]etc/pfSense[-]rc' >/dev/null 2>&1; then echo gone; "
    "elif /bin/test -f /var/run/pfSense_version.rc; then echo present; "
    "else echo idle; fi"
)


# What Netgate's server answered on a CI runner and on a smoke box (issue #4491).
_DEVICE_REFUSALS = ("device fingerprint not recognized", "license does not belong to device")


def _metadata_refused(vm: SmokeVM, *, timeout: float) -> bool:
    """Whether the refresh fails because Netgate's server refuses the guest's device ID.

    No wait can produce the marker then (issue #4491). A Plus guest has a licensed device ID, so a
    refusal there stays an error.
    """
    try:
        refresh = vm.ssh("/usr/local/sbin/pfSense-upgrade", "-uf", timeout=timeout)
    except subprocess.TimeoutExpired:
        return False
    print(f"PFB_BOOT_METADATA pfSense-upgrade -uf rc={refresh.returncode}\n{refresh.stdout}{refresh.stderr}")
    return (
        refresh.returncode != 0
        and any(refusal in refresh.stdout + refresh.stderr for refusal in _DEVICE_REFUSALS)
        and own_variant().variant != "Plus"
    )


def wait_boot_complete(
    vm: SmokeVM,
    *,
    timeout: float = 180.0,
    delay: float = 3.0,
    require_pkg_metadata: bool = True,
) -> None:
    """Block until pfSense has finished booting and, when requested, metadata has settled.

    pfSense's rc removes ``/var/run/booting`` late in bootup, before the package start -- AFTER
    the web port (which ``wait_ready.sh`` keys on) already answers. So a fast box can
    reach "ready" and run a pfBlockerNG update while ``is_platform_booting()`` is still
    true, and pfBlockerNG then ABORTED every sync during boot ("Sync terminated during boot
    process.", pfblockerng.inc) -- a silent no-op: no feed load, no rule, then a later
    reload trips "pfctl: Table does not exist". Observed live: at 35s uptime the flag was
    still set; it cleared by 40s. We gate on pfSense's own function, not on the bare
    ``/var/run/booting`` file. It clears before the package start, so the package's resync of this
    boot (``pfb_resync_at_boot()``, issue #5060) can still run when this returns.

    This is a last-resort poll of production-side state we cannot signal (issue #456);
    the timeout RAISES loudly rather than returning, so a never-completing boot fails the
    run instead of silently racing. The boot flag can clear while
    ``rc.update_pkg_metadata`` still runs ``pfSense-upgrade`` and temporarily rewrites
    pkg's effective ABI. That job atomically publishes ``pfSense_version.rc`` only after
    both update phases finish, so the per-boot file is the stable completion signal.

    That job can also start AFTER the boot flag clears (issue #2458; #2242 measured the
    metadata process absent at 10:16:37Z and active 26s later), so an absent job is only
    conclusive once the job has been observed running -- and then it means the refresh
    FAILED, which raises rather than letting callers pkg-add through the ABI flip window.
    The exception is a refresh Netgate's server refuses, see ``_metadata_refused``.
    """
    deadline = time.monotonic() + timeout
    snippet = "echo '<<BOOT>>' . (is_platform_booting() ? '1' : '0') . '<<END>>';"
    last = "?"
    last_metadata = "not checked"
    seen_metadata_job = False
    retried_metadata_job = False
    checked_refusal = False
    while True:
        remaining = deadline - time.monotonic()
        if not remaining > 0:
            break
        # Under boot load pfSsh.php (full config load+lock) can be slow; let one over-30s probe
        # retry on the remaining budget instead of aborting the whole wait. The deadline still
        # bounds it -- a persistently slow box times out loudly below.
        try:
            out = php_eval(vm, snippet, timeout=min(30.0, remaining)).stdout
        except subprocess.TimeoutExpired:
            last = "timeout"
            continue
        if "<<BOOT>>" in out and "<<END>>" in out:
            last = out.split("<<BOOT>>", 1)[1].split("<<END>>", 1)[0].strip()
            if last == "0":
                if not require_pkg_metadata:
                    return
                remaining = deadline - time.monotonic()
                if not remaining > 0:
                    break
                try:
                    metadata = vm.ssh(
                        "/bin/sh",
                        "-c",
                        _METADATA_PROBE_CMD,
                        timeout=min(30.0, remaining),
                    )
                except subprocess.TimeoutExpired:
                    last_metadata = "timeout"
                    continue
                last_metadata = f"rc={metadata.returncode} stdout={metadata.stdout!r} stderr={metadata.stderr!r}"
                word = metadata.stdout.strip()
                if word == "present":
                    return
                if word == "idle" and retried_metadata_job and not checked_refusal:
                    checked_refusal = True
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    if _metadata_refused(vm, timeout=min(30.0, remaining)):
                        print(
                            "PFB_BOOT_METADATA sentinel=absent: Netgate's server refuses this "
                            "guest's device ID; continuing without the package metadata (issue #4491)"
                        )
                        return
                if word == "running":
                    seen_metadata_job = True
                elif word == "idle" and not retried_metadata_job:
                    retried_metadata_job = True
                    seen_metadata_job = False
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    refresh = vm.ssh("/etc/rc.update_pkg_metadata", "now", timeout=min(30.0, remaining))
                    if refresh.returncode:
                        raise RuntimeError(f"Could not retry the pfSense package metadata refresh: {refresh.stderr}")
                elif word == "idle" and seen_metadata_job:
                    raise RuntimeError(
                        "PFB_BOOT_METADATA sentinel=absent job=idle — pfSense metadata refresh "
                        "started and then exited without publishing /var/run/pfSense_version.rc "
                        "(metadata FAILED, not still booting; issues #2242, #2458). Last probe: "
                        f"{last_metadata}"
                    )
                # The boot script can still be between stages after a running probe.
        remaining = deadline - time.monotonic()
        if not remaining > 0:
            break
        time.sleep(min(delay, remaining))
    raise RuntimeError(
        f"stuck/environment: pfSense boot did not settle after {timeout:.0f}s: "
        + (
            f"the package-metadata sentinel /var/run/pfSense_version.rc was not observed "
            f"before the deadline (last probe: {last_metadata}) "
            f"while is_platform_booting() last returned {last!r}"
            if last == "0"
            else f"is_platform_booting() last returned {last!r} (expected '0'); metadata last probe: {last_metadata}"
        )
        + ". pfBlockerNG updates would race boot-time state."
    )


# A CLI pass or the Update Core runs (issue #3941), as pfb_update_pass_running() (pfblockerng.inc) reads them.
_PFB_TASK_RE = re.compile(r"pfblockerng[.](?:php\s+(?:cron|update|pfb_trigger|forcecheck)|inc\s+core_update)")


def run_maintenance(vm: SmokeVM, *, timeout: float = 180.0) -> subprocess.CompletedProcess[str]:
    """Drain active pfBlockerNG tasks, then run the quarter-hour maintenance Core runs (``core_maintenance``, #4599).

    Core's own quarter hour is off in smoke (``.pfb_cron_disable``), so a test that needs the maintenance runs it here.
    """
    wait_no_active_pfb_task(vm)
    return vm.ssh(PHP_BIN, "-f", PFB_INC, "core_maintenance", timeout=timeout)


def wait_no_active_pfb_task(vm: SmokeVM, *, timeout: float = 90.0, delay: float = 1.0) -> None:
    """Block until no pfBlockerNG feed task is running on the box.

    The Update page's Run Now guard skips when a cron/update/pfb_trigger/forcecheck
    process is already running -- so a test that POSTs Run Now while a PRIOR test's
    backgrounded run is still alive gets skipped (no reload, no sidecar clear) and fails
    spuriously. ``pfb_runnow*`` blocks on the log marker, but ``pfblockerng_sync_cron``
    lingers briefly after writing it (a trailing sleep + the ADR-19 software-update check),
    so the process outlives the POST. This polls the SAME ``ps`` signal the page checks so a
    test establishes a quiescent box itself (self-encapsulated; never order-dependent).

    Last-resort poll of production-side state we cannot signal (issue #456); the timeout
    RAISES loudly with the offending process lines rather than returning on a still-busy box.
    """
    deadline = time.monotonic() + timeout
    last: list[str] = []
    while time.monotonic() < deadline:
        out = vm.ssh("/bin/ps", "-wax").stdout
        last = [ln.strip() for ln in out.splitlines() if _PFB_TASK_RE.search(ln)]
        if not last:
            return
        time.sleep(delay)
    raise AssertionError(
        f"pfBlockerNG task still running after {timeout:.0f}s -- Run Now would be skipped.\n"
        f"  expected: no cron/update/pfb_trigger/forcecheck process\n"
        f"  actual:   {last!r}"
    )


# --------------------------------------------------------------------------- #
# No-restart DNSBL data updates — readiness + invariants
# --------------------------------------------------------------------------- #
# A data update never restarts a DNS host: Core's pfB-DNS loads the Update's snapshot once the Update is done. So a
# no-restart data update needs two primitives: (1) wait until pfB-DNS serves that snapshot (wait_pfb_dns_swap), and
# (2) poll the decision until it flips within a bounded window. The host pids are the hard
# no-restart proof: UNCHANGED across a data update, CHANGED across a config one.

UNBOUND_PID_FILE = "/var/run/unbound.pid"
# The pfB-DNS gateway's pidfile (PFB_DNS_PROXY_PIDFILE): the pid of the one process that decides.
PFB_DNS_PROXY_PIDFILE = "/var/run/pfb_core.pid"
# The driver's main log (pfb_logger: maintenance, the Outpost apply, install, page actions); Core's is CORE_MAIN_LOG.
PFB_LOG = f"{PFB_LOGDIR}/pfblockerng.log"
# The per-run log (issue #680): truncated at the start of every sync run and fed BOTH the
# pfb_logger() mirror AND the raw stdout of the dispatched process and the hook scripts
# (pfb_run_log_target() routes hook/exec output here while a run is active). This is the file
# the #671 AJAX live tail reads, so anything that must appear in the live view lands here.
PFB_RUNLOG = f"{PFB_LOGDIR}/pfblockerng_run.log"
# The DNSBL module's stderr is appended here by the gateway's decider (pfb_unbound_stderr.go, as
# pfb_unbound.py's log_stderr did); a FAILED build (bad/partial manifest) writes "Failed to load DNSBL
# manifest" / "DNSBL rebuild failed, keeping current snapshot" here — the fail-closed signal.
PY_ERROR_LOG = f"{CORE_LOGDIR}/py_error.log"
# The DNSBL per-line parse-error log: pfb_parse_fail_log() appends one CSV record
# ({date},{header},{line},{oline},{lineno}) here for every rejected line — including
# an ADR-22 strict-mode scheme/path skip. Mirrors $pfb['dnsbl_parse_err'] (inc:91,
# "{$pfb['corelogdir']}/dnsbl_parsed_error.log"), the established per-line failure sink.
DNSBL_PARSE_ERR_LOG = f"{CORE_LOGDIR}/dnsbl_parsed_error.log"
# issue #1004: the generic IP-list sibling sink. pfb_parse_fail_log() (strict mode)
# appends one CSV record ({date},{header},{line-or-'null'},{oline},{lineno}) here for
# every line the Site-B "other family" heuristic rejects. Mirrors $pfb['ip_parse_err']
# (inc:92, "{$pfb['corelogdir']}/ip_parsed_error.log").
IP_PARSE_ERR_LOG = f"{CORE_LOGDIR}/ip_parsed_error.log"


def unbound_pid(vm: SmokeVM, *, timeout: float = 30.0) -> int:
    """Return Unbound's current pid from /var/run/unbound.pid (raises if absent/bad).

    The hard no-restart proof for ADR-10: capture it before a data update and assert
    it is UNCHANGED after (the swap reuses the running process); across a CONFIG
    change it CHANGES (pfb_stop_start_unbound restarts the daemon). Reading the pid
    file is exactly what the ADR §7 smoke checklist tracks (``cat /var/run/unbound.pid``).
    """
    result = vm.ssh("cat", UNBOUND_PID_FILE, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"unbound_pid: cannot read {UNBOUND_PID_FILE}: rc={result.returncode} {result.stderr!r}")
    text = result.stdout.strip()
    try:
        return int(text)
    except ValueError as exc:
        raise RuntimeError(f"unbound_pid: {UNBOUND_PID_FILE} not an integer: {text!r}") from exc


def dns_host_pids(vm: SmokeVM, *, timeout: float = 30.0) -> tuple[int, int]:
    """The two DNSBL hosts' identities: ``(Unbound's pid, the pfB-DNS gateway's start count)``.

    DNSBL runs in the pfB-DNS gateway, which Core hosts (#4303) and reconfigures in its own process, so the
    gateway has no pid of its own: each of its starts logs ``starting pid`` in Core's log, which a restart of Core also
    moves. Pin this tuple: unchanged means no host restarted, changed means one did (Unbound reloaded: a new pid; the
    gateway restarted: one more start).
    """
    log = shlex.quote(PFB_DNS_PROXY_LOG)
    # a missing log is no start (0); an unreadable one is an error, never "no start" before and after
    result = vm.ssh(
        f"if [ -e {log} ]; then grep -c '^starting pid ' {log} || [ $? -eq 1 ]; else echo 0; fi", timeout=timeout
    )
    if result.returncode != 0:
        raise RuntimeError(f"dns_host_pids: cannot read {PFB_DNS_PROXY_LOG}: rc={result.returncode} {result.stderr!r}")
    text = result.stdout.strip()
    if not text.isdigit():
        raise RuntimeError(f"dns_host_pids: the start count in {PFB_DNS_PROXY_LOG} is not an integer: {text!r}")
    return unbound_pid(vm, timeout=timeout), int(text)


def count_log_marker(vm: SmokeVM, path: str, marker: str, *, timeout: float = 30.0) -> int:
    """Count occurrences in the file ``path`` of one fixed string ``marker``.

    Capture it BEFORE a trigger: a count strictly greater than the captured baseline proves the line was appended
    AFTER the trigger, not left over from an earlier run. Matching is fixed-string (non-regex); a missing
    file / no match yields 0 (grep exits non-zero) — never raises.
    """
    # Count OCCURRENCES, not matching lines: a log line that carries two failure strings would
    # make `grep -c` (line count) under-count them. `grep -Fo` prints one line per match;
    # `wc -l` counts those. Run as ONE shell
    # string (the guest login shell handles the pipe); a missing file / no match -> 0.
    quoted_marker = shlex.quote(marker)
    quoted_path = shlex.quote(path)
    cmd = f"/usr/bin/grep -Fo {quoted_marker} {quoted_path} 2>/dev/null | /usr/bin/wc -l"
    result = vm.ssh(cmd, timeout=timeout)
    text = result.stdout.strip()
    try:
        return int(text)
    except ValueError:
        return 0


def pfb_dns_applied(vm: SmokeVM, *, timeout: float = 30.0) -> str:
    """The last Update Core ran (``GetUpdate``'s ``update``, as JSON), or '' when it ran none.

    Capture it BEFORE a data update and pass it as ``since`` to :func:`wait_pfb_dns_swap`.
    """
    del timeout  # the Core call has its own
    update = core_update_view(vm).get("update")
    return json.dumps(update, sort_keys=True) if update else ""


@timed_step("wait_pfb_dns_swap")
def wait_pfb_dns_swap(vm: SmokeVM, *, since: str | None, timeout: float = 60.0, interval: float = 2.0) -> None:
    """Block until Core's pfB-DNS serves the snapshot of Core's last Update: no restart, Core reloads it in place.

    ``since`` is :func:`pfb_dns_applied` captured BEFORE the trigger, or ``None`` when the trigger may leave the data
    as it was. Done when no Update runs, the last one finished is not ``since`` (any finished one, for ``None``) AND
    ``GetDNSStatus``'s ``snapshot`` says that its load is over (issue #4850): Core only queues that load when the Update
    ends. With pfB-DNS off or serving without the DNSBL there is none to wait for. A snapshot that did not load raises
    at once, with the decider's ledger, which is empty when only the log has the reason. One guest process asks both,
    ``GetUpdate`` first: the status is then read after the end it is to cover.
    """
    deadline = time.monotonic() + timeout
    last: Any = None
    status: Any = None
    while time.monotonic() < deadline:
        told, dns = core_calls(vm, [("GetUpdate", None), ("GetDNSStatus", None)])
        if told["status"] != 200:
            raise RuntimeError(f"GetUpdate did not answer 200: {told}")
        last, status = told["body"], dns["body"] if dns["status"] == 200 else None
        update = last.get("update")
        ended = not last.get("running") and update and update.get("finishedAt") is not None
        if ended and json.dumps(update, sort_keys=True) != since and status is not None:
            if status["snapshot"] == "failed":
                ledger = (status["dnsbl"] or {}).get("ledger")
                raise RuntimeError(f"pfB-DNS did not load the snapshot of the last Update: {ledger}")
            if status["snapshot"] != "loading" and status["outcome"]["state"] != "starting":
                return
        time.sleep(interval)
    raise RuntimeError(
        f"wait_pfb_dns_swap timed out after {timeout}s: Core finished no Update after {since!r}, or pfB-DNS does not "
        f"serve its snapshot; last GetUpdate: running={(last or {}).get('running')} "
        f"update={(last or {}).get('update')}; last GetDNSStatus: snapshot={(status or {}).get('snapshot')} "
        f"outcome={(status or {}).get('outcome')}"
    )


def flush_unbound_name(vm: SmokeVM, name: str, *, timeout: float = 30.0) -> None:
    """Flush a SINGLE name from Unbound's C message cache (``unbound-control flush <name>``).

    Generic smoke-test utility for cases that need independent probes. Production bulk
    swaps can clear the full cache after the applied-generation handshake when the user
    enables that option; exact Alerts allow-to-block edits use the targeted equivalent
    for their validated domain.
    """
    result = vm.ssh("/usr/local/sbin/unbound-control", "-c", UNBOUND_CONF, "flush", name, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"flush_unbound_name({name}) failed: rc={result.returncode} {result.stderr!r}")


def force_dnsbl_refetch(vm: SmokeVM, header: str, *, timeout: float = 30.0) -> None:
    """Make the next no-force Update RE-INGEST a DNSBL feed whose local source was edited mid-case.

    A no-force Update reuses a feed's published lists unless the feed is marked failed: the Core Updater plans a
    feed with a ``.fail`` file for a check (feedplan), downloads it again and retires the marker on success. A test
    that rewrites a local feed fixture in place therefore touches the marker, as a failed download would leave it.
    """
    marker = f"{PFB_COREDBDIR}/dnsbl/{feed_stem(vm, 'dnsbl', header)}.fail"
    result = vm.ssh("/usr/bin/touch", marker, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"force_dnsbl_refetch({header}) failed: rc={result.returncode} {result.stderr!r}")


def force_ip_refetch(vm: SmokeVM, header: str, *, timeout: float = 30.0) -> None:
    """The IP-side :func:`force_dnsbl_refetch`: the feed's ``.fail`` file in the IP feed folder (``original``).

    Pass the name that the logs show, INCLUDING the family suffix (e.g. ``f"{spec.header}_v4"``), not the bare
    ``IpCase.header``: the suffix says which family's feed is meant.
    """
    name, _, family = header.rpartition("_")
    marker = f"{PFB_COREDBDIR}/original/{feed_stem(vm, family, name)}.fail"
    result = vm.ssh("/usr/bin/touch", marker, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"force_ip_refetch({header}) failed: rc={result.returncode} {result.stderr!r}")


def dnsbl_alert_lock_toggle(
    vm: SmokeVM, domain: str, action: str, *, seconds: int = 300, timeout: float = 300.0
) -> None:
    """Drive the alerts-page temporary Lock/Unlock for a DNSBL ``domain`` (#51, #3977).

    The per-alert temporary Unlock/Lock has NO CLI verb: it is the ``pfblockerng_alerts.php`` ``dnsbl_remove`` web
    handler. It maps the icon's action to a mode (``pfb_dnsbl_unlock_action``) and changes the set of temporary unlocks
    Core holds (``pfb_dnsbl_unlock_toggle`` over ``pfb_core_call``). Core's pfB-DNS serves the changed set before
    ``SetTemporaryUnlocks`` answers, with no restart. We run the SAME two production functions over ``pfSsh.php``.

    ``action`` is one of the four icon labels: ``'unlock'`` (temporarily allow a blocked domain), ``'relock'``
    (temporarily block a whitelisted one), or ``'lock'`` / ``'reunlock'`` (end either). On return pfB-DNS serves the
    changed set. An unlock or a relock lasts ``seconds`` (issue #1508), as the page's Unlock Duration does.
    """
    if action not in ("unlock", "lock", "relock", "reunlock"):
        raise ValueError(f"action must be one of unlock/lock/relock/reunlock, got {action!r}")
    snippet = (
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n"
        "pfb_global();\n"
        f"$ua = pfb_dnsbl_unlock_action({_php_str(action)});\n"
        f"$error = pfb_dnsbl_unlock_toggle('pfb_core_call', $ua['mode'], {_php_str(domain)}, 'DNSBL',"
        f" time() + {int(seconds)});\n"
        "echo $error === NULL ? 'OK' : \"ERROR: {$error}\";"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"dnsbl_alert_lock_toggle({domain}, {action}) failed: "
            f"rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )


def flush_unbound_cache(vm: SmokeVM, *, timeout: float = 30.0) -> None:
    """Flush Unbound's whole cache so the NEXT probe is evaluated FRESH by the module.

    Unbound answers a message-cache HIT directly, AHEAD of the pfBlockerNG python
    module — so a name cached as a side effect of an earlier query is served from
    cache and skips the DNSBL block check. This bites the CNAME case: resolving the
    SOURCE (A→CNAME→B) caches B's chained A record, so a later DIRECT query for B is
    served that cached value instead of being blocked. Flush between such probes to
    keep each one independent. (``flush_zone .`` drops every cached name.)
    """
    result = vm.ssh("/usr/local/sbin/unbound-control", "-c", UNBOUND_CONF, "flush_zone", ".", timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"flush_unbound_cache failed: rc={result.returncode} {result.stderr!r}")


# --------------------------------------------------------------------------- #
# DNS probe + assert helpers (rcode/record shapes)
# --------------------------------------------------------------------------- #


@dataclass
class DnsAnswer:
    """A resolved DNS answer: rcode name + the A/AAAA records returned."""

    rcode: str
    records: list[str]


DRILL_BIN = "/usr/local/bin/drill"


def _parse_drill(output: str, rtype: str) -> DnsAnswer:
    """Parse ``drill`` text output into an rcode + the records of ``rtype``."""
    rcode = "UNKNOWN"
    records: list[str] = []
    in_answer = False
    for line in output.splitlines():
        if "rcode:" in line:
            m = re.search(r"rcode:\s*([A-Z]+)", line)
            if m:
                rcode = m.group(1)
        if line.startswith(";; ANSWER SECTION"):
            in_answer = True
            continue
        if in_answer:
            stripped = line.strip()
            if not stripped or line.startswith(";;"):
                in_answer = False
                continue
            # "<name>. <ttl> IN <type> <rdata>"
            parts = stripped.split()
            if len(parts) >= 5 and parts[3] == rtype:
                records.append(parts[4])
    return DnsAnswer(rcode=rcode, records=records)


def dns_probe(
    vm: SmokeVM, name: str, rtype: str = "A", *, timeout: float = 30.0, attempts: int = 3, delay: float = 5.0
) -> DnsAnswer:
    """Resolve (name, rtype) ON the guest via ``drill <name> <rtype> @127.0.0.1`` over SSH.

    Verified on a live box: python-mode DNSBL has **no localhost exemption** — a
    blocked domain returns its block shape (VIP / NULL) even for a 127.0.0.1-sourced
    query. So the on-box query is sufficient AND avoids the QEMU SLIRP WAN-hostfwd
    path (which, unlike a real LAN client, does not get answered in CI — that path,
    not Unbound being slow, is what produced the earlier transport TIMEOUTs).

    Caller MUST use a non-RFC-6761 domain (see ``unique_domain``):
    Unbound's built-in ``local-zone``s for ``.test`` / ``.example`` / etc. shadow
    those names (NXDOMAIN/NODATA) before DNSBL.

    Probe semantics (load-bearing): the caller has already waited for Unbound to be
    ready after the reload (``reload`` -> ``wait_unbound_ready``). The FIRST parsed
    DNS response is therefore authoritative — whatever Unbound returns is the real
    answer, so we return it and let the caller assert/error on it. We do NOT re-query
    hoping the answer becomes the expected value (that could loop forever). The only
    retry is a short settle for the window where ``drill`` got NO DNS response at all
    (e.g. queried during the restart) — bounded at ``attempts`` x ``delay`` (~5s).
    """
    cmd = f"{DRILL_BIN} {shlex.quote(name)} {shlex.quote(rtype)} @127.0.0.1"
    last = ""
    for attempt in range(attempts):
        result = vm.ssh(cmd, timeout=timeout)
        if "rcode:" in result.stdout:
            # A DNS response came back -> it IS Unbound's answer. Return it as-is;
            # the caller asserts the shape. Never loop for a "better" answer.
            return _parse_drill(result.stdout, rtype)
        # No DNS response at all (drill produced no rcode) — only here do we wait +
        # retry, to ride out the brief post-restart window.
        last = f"rc={result.returncode} stdout={result.stdout!r} stderr={result.stderr!r}"
        if attempt < attempts - 1:
            time.sleep(delay)
    raise RuntimeError(f"dns_probe({name}, {rtype}) got no drill answer after {attempts} attempts: {last}")


def dns_probe_until(
    vm: SmokeVM,
    name: str,
    predicate: Callable[[DnsAnswer], bool],
    rtype: str = "A",
    *,
    timeout: float = 60.0,
    interval: float = 3.0,
) -> DnsAnswer:
    """Poll ``drill <name> <rtype> @127.0.0.1`` until ``predicate(answer)`` holds; raise on timeout.

    The ZERO-DOWNTIME analog of :func:`dns_probe`'s authoritative single-shot. ADR-10's
    swap is ASYNC: after a data update Unbound never restarts and the new decision lands a
    moment later (the watcher rebuilds + atomically swaps the snapshot once the sentinel
    advances — "briefly stale by design", ADR.md SS2). So the restart-era "first response
    is authoritative, never loop" rule does NOT apply to the swap transition: there is no
    down/up edge to make the first post-readiness answer the new one. The observed predicate
    event decides success; expiry is only a loud ``stuck/environment`` salvage failure, not a
    duration assertion.

    Use ONLY for the swap transition (a data update / #51 toggle whose decision must flip).
    Keep :func:`dns_probe` for steady-state and restart-class reads where the first answer
    is authoritative. Caller MUST pass a non-RFC-6761 name (see
    :func:`unique_domain`).
    """
    deadline = time.monotonic() + timeout
    last: DnsAnswer | None = None
    while time.monotonic() < deadline:
        last = dns_probe(vm, name, rtype, timeout=15.0, attempts=2, delay=2.0)
        if predicate(last):
            return last
        time.sleep(interval)
    raise RuntimeError(
        f"stuck/environment: dns_probe_until({name}, {rtype}) observed no matching predicate "
        f"before salvage cap {timeout}s (last answer: {last})"
    )


def _parse_dig(output: str, rtype: str) -> DnsAnswer:
    """Parse ``dig`` text output into an rcode + the records of ``rtype``.

    Mirrors :func:`_parse_drill` for the Debian client VM where ``dig`` (from
    bind-tools) is the default query tool. ``dig`` prints the status token in
    the header line::

        ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 12345

    and the answer section as::

        ;; ANSWER SECTION:
        name. ttl IN <type> <rdata>

    Extracts rcode from the ``status:`` token and the rdata of records whose
    type matches ``rtype``. Stops collecting at the first blank line or ``;;``
    comment after the ANSWER header, identical to :func:`_parse_drill`'s stop
    condition.
    """
    rcode = "UNKNOWN"
    records: list[str] = []
    in_answer = False
    for line in output.splitlines():
        # Header line: ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: ..."
        if "status:" in line:
            m = re.search(r"status:\s*([A-Z]+)", line)
            if m:
                rcode = m.group(1)
        if line.startswith(";; ANSWER SECTION"):
            in_answer = True
            continue
        if in_answer:
            stripped = line.strip()
            if not stripped or line.startswith(";;"):
                in_answer = False
                continue
            # "<name>. <ttl> IN <type> <rdata>"
            parts = stripped.split()
            if len(parts) >= 5 and parts[3] == rtype:
                records.append(parts[4])
    return DnsAnswer(rcode=rcode, records=records)


def dns_probe_client(
    client_vm: SmokeVM,
    name: str,
    rtype: str = "A",
    *,
    server: str = "192.168.1.1",
    timeout: float = 30.0,
    attempts: int = 3,
    delay: float = 5.0,
) -> DnsAnswer:
    """Resolve ``(name, rtype)`` FROM civm via ``dig`` over SSH, querying pfSense's LAN IP.

    The realistic behind-the-firewall DNS path: civm runs ``dig`` on 192.168.1.1
    (pfSense LAN, ``PFSENSE_LAN_IP``) over its data NIC (net1, the socket crossover).
    This is the probe that proves pfBlockerNG's DNSBL actually affects traffic from a
    real LAN client — not just on-box queries.

    Probe semantics: identical to :func:`dns_probe` — the first parsed DNS response is
    authoritative (caller has already ensured Unbound is ready). Retry only when ``dig``
    produced NO DNS response at all (e.g. the LAN socket link is still settling), bounded
    at ``attempts`` × ``delay`` (~5 s). A response that came back but contains an
    unexpected answer is returned as-is for the caller to assert — we never re-query
    hoping for a "better" answer.

    ``server`` is the resolver civm queries — defaults to ``PFSENSE_LAN_IP`` (192.168.1.1).
    Override to probe a different resolver (e.g. a secondary DNS).

    Caller MUST use a non-RFC-6761 domain (see :func:`unique_domain`)
    for the same reasons as :func:`dns_probe`.
    """
    cmd = f"dig +tries=1 +time=5 {shlex.quote(rtype)} {shlex.quote(name)} @{shlex.quote(server)}"
    last = ""
    for attempt in range(attempts):
        result = client_vm.ssh(cmd, timeout=timeout)
        if "status:" in result.stdout:
            # dig returned a DNS response — authoritative; return as-is.
            return _parse_dig(result.stdout, rtype)
        # No DNS response (dig produced no status line) — only here do we retry.
        last = f"rc={result.returncode} stdout={result.stdout!r} stderr={result.stderr!r}"
        if attempt < attempts - 1:
            time.sleep(delay)
    raise RuntimeError(
        f"dns_probe_client({name}, {rtype}) got no dig answer from {server} after {attempts} attempts: {last}"
    )


def dns_probe_client_until(
    client_vm: SmokeVM,
    name: str,
    predicate: Callable[[DnsAnswer], bool],
    rtype: str = "A",
    *,
    server: str = "192.168.1.1",
    timeout: float = 60.0,
    interval: float = 3.0,
) -> DnsAnswer:
    """Poll until the observed client DNS answer satisfies ``predicate``; raise on salvage expiry.

    The client-side analog of :func:`dns_probe_until` — for the zero-downtime swap
    transition (ADR-10) observed from a real LAN client. The observed predicate event decides
    success; expiry is a loud ``stuck/environment`` salvage failure.

    Use ONLY for swap/toggle transitions. Keep :func:`dns_probe_client` for steady-state
    reads. Caller MUST pass a non-RFC-6761 name (see :func:`unique_domain`).
    """
    deadline = time.monotonic() + timeout
    last: DnsAnswer | None = None
    while time.monotonic() < deadline:
        last = dns_probe_client(client_vm, name, rtype, server=server, timeout=15.0, attempts=2, delay=2.0)
        if predicate(last):
            return last
        time.sleep(interval)
    raise RuntimeError(
        f"stuck/environment: dns_probe_client_until({name}, {rtype}) observed no matching predicate "
        f"before salvage cap {timeout}s (last answer: {last})"
    )


@timed_step("assert_link_health")
def assert_link_health(
    client_vm: SmokeVM,
    vm: SmokeVM,
    *,
    control_name: str,
    timeout: float = 60.0,
) -> None:
    """Assert the pfSense LAN → civm link is healthy by probing a known-good control name.

    Polls until civm can get ANY DNS response (any rcode) from pfSense's LAN IP
    (192.168.1.1 / ``PFSENSE_LAN_IP``) for ``control_name``. On timeout, runs an
    ON-BOX :func:`dns_probe` as a differentiator to localise the fault:

    * If the on-box probe answers: pfSense is healthy — the fault is in the civm/LAN
      link (QEMU socket crossover not carrying traffic, civm data NIC not configured,
      or pfSense DHCP not handing out the static lease).
    * If the on-box probe also fails: pfSense itself is not answering DNS — the fault
      is in Unbound or pfBlockerNG, not the link.

    ``control_name`` MUST resolve to a real DNS answer on-box (use a name that is in
    Unbound's local data or that the stub upstream will answer). Typically the baked
    control name from :func:`tests.smoke.conftest.expected_control_answer`.

    This is a one-time link gate — call it at the start of any test that relies on
    the client path, not in a polling loop.
    """
    from .conftest import PFSENSE_LAN_IP  # local import; avoids a circular reference at module level

    deadline = time.time() + timeout
    last_client_error = ""
    while time.time() < deadline:
        try:
            answer = dns_probe_client(
                client_vm, control_name, server=PFSENSE_LAN_IP, timeout=10.0, attempts=1, delay=0.0
            )
            if answer.rcode != "UNKNOWN":
                # Any real DNS response from pfSense means the link is up.
                return
        except RuntimeError as exc:
            last_client_error = str(exc)
        time.sleep(3.0)

    # Timeout — run on-box differentiator.
    try:
        on_box = dns_probe(vm, control_name, timeout=10.0, attempts=2, delay=2.0)
        on_box_summary = f"on-box answered: {on_box}"
        fault = "civm/LAN link (pfSense Unbound is healthy on-box but civm cannot reach it)"
    except RuntimeError as exc:
        on_box_summary = f"on-box also failed: {exc}"
        fault = "pfSense Unbound or pfBlockerNG (on-box probe also failed)"

    raise RuntimeError(
        f"assert_link_health: civm could not get a DNS response from {PFSENSE_LAN_IP} "
        f"for {control_name!r} within {timeout}s. "
        f"Fault localised to: {fault}. "
        f"On-box differentiator — {on_box_summary}. "
        f"Last client error: {last_client_error}"
    )


def is_nxdomain(answer: DnsAnswer) -> bool:
    """True iff the resolver returned NXDOMAIN with no records."""
    return answer.rcode == "NXDOMAIN" and not answer.records


def is_null_ip(answer: DnsAnswer, null_ip: str = NULL_IP4) -> bool:
    """True iff the answer is the null-block IP (default ``0.0.0.0`` / ``::``).

    Compares by VALUE, not string: pfb_unbound.py emits the IPv6 null as ``::``
    and drill prints the canonical ``::``, but callers may pass ``::0`` — same
    address, different text. Normalise both via ``ipaddress`` so representation
    never matters (``::`` == ``::0``, ``0.0.0.0`` == ``0.0.0.0``).
    """
    try:
        target = ipaddress.ip_address(null_ip)
    except ValueError:
        return null_ip in answer.records
    for record in answer.records:
        try:
            if ipaddress.ip_address(record) == target:
                return True
        except ValueError:
            continue
    return False


def resolves_to(answer: DnsAnswer, addr: str) -> bool:
    """True iff ``addr`` is among the returned records (a real pass)."""
    return addr in answer.records


def resolve_control(vm: SmokeVM, name: str) -> list[str]:
    """A control/whitelist passthrough A lookup (reuses conftest.resolve_a)."""
    return resolve_a(name, vm.host, vm.dns_port)


# --------------------------------------------------------------------------- #
# DNSBL Control (PFBL-03) — CLI driver
# --------------------------------------------------------------------------- #
# DNSBL runtime control (disable/enable/addbypass/removebypass) is the ``dnsbl-control``
# action of the package shell script (``pfblockerng.sh dnsbl-control …``), which forwards
# to ``pfblockerng.php dnsbl-control …``: PHP validates the command and calls Core's API
# (``DNSBLDisable``, ``DNSBLEnable``, ``AddBypass``, ``RemoveBypass``; issue #4459), which
# answers once the live decider applied it. Core refuses every command while the DNSBL
# Control toggle (``pfb_control``, the ``dns`` projection's ``control``) is off.

PFB_SH = "/usr/local/pkg/pfblockerng/pfblockerng.sh"


def set_dnsbl_control(vm: SmokeVM, on: bool, *, timeout: float = 60.0) -> None:
    """Toggle the DNSBL Control feature (``pfb_control``, the ``dns`` projection's ``control``).

    Off: Core refuses every control command (``conflict``), so the CLI fails and nothing changes.
    """
    val = "on" if on else ""
    snippet = (
        f"$d = config_get_path({_php_str(CFG_DNSBL_SETTINGS)}, array());\n"
        f"$d['pfb_control'] = {_php_str(val)};\n"
        f"config_set_path({_php_str(CFG_DNSBL_SETTINGS)}, $d);\n"
        "write_config('pfBlockerNG smoke: toggle pfb_control');\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"set_dnsbl_control({on}) failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )


def set_dnsbl_control_legacy(vm: SmokeVM, on: bool, *, timeout: float = 60.0) -> None:
    """Toggle the deprecated DNS-TXT control sub-path (``pfb_control_legacy``, ``controlLegacy``).

    It is on only when BOTH ``pfb_control`` and ``pfb_control_legacy`` are on; with it off
    (default) the in-band ``python_control.*`` DNS-TXT branch in ``operate()`` is inert.
    """
    val = "on" if on else ""
    snippet = (
        f"$d = config_get_path({_php_str(CFG_DNSBL_SETTINGS)}, array());\n"
        f"$d['pfb_control_legacy'] = {_php_str(val)};\n"
        f"config_set_path({_php_str(CFG_DNSBL_SETTINGS)}, $d);\n"
        "write_config('pfBlockerNG smoke: toggle pfb_control_legacy');\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"set_dnsbl_control_legacy({on}) failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )


def dnsbl_control_cli(vm: SmokeVM, *args: str, applied: bool = True, timeout: float = 30.0) -> str:
    """Run the operator CLI ``pfblockerng.sh dnsbl-control <args…>`` ON the guest as root; its output line.

    This is the REAL operator entry point. With ``applied`` the command must answer
    ``DNSBL control command [ <cmd> ] applied: …`` and exit 0 (Core answers once the live
    decider applied it, so no wait follows); otherwise it must answer ``… failed: …`` and
    exit non-zero. Anything else raises, so a refused or unapplied command is never a silent pass.
    """
    result = vm.ssh("/bin/sh", PFB_SH, "dnsbl-control", *args, timeout=timeout)
    marker = f"DNSBL control command [ {args[0]} ] {'applied' if applied else 'failed'}: "
    if (result.returncode == 0) != applied or marker not in result.stdout:
        raise RuntimeError(
            f"dnsbl-control {args}: expected {marker!r}, got rc={result.returncode} "
            f"stdout={result.stdout!r} stderr={result.stderr!r}"
        )
    return result.stdout.strip()


def drill_txt(
    vm: SmokeVM, name: str, *, server: str = "127.0.0.1", timeout: float = 30.0
) -> subprocess.CompletedProcess[str]:
    """Issue a TXT query for ``name`` against the on-box resolver (``drill <name> TXT @<server>``).

    Used to drive the deprecated in-band ``python_control.<cmd>`` DNS-TXT path: the side
    effect (whether DNSBL blocking changes) is what the test asserts via a follow-up
    A-record probe, NOT the TXT answer — so this returns the raw process for diagnostics.
    ``server`` picks the loopback the query arrives from (``127.0.0.1`` or ``::1``).
    """
    return vm.ssh(f"{DRILL_BIN} {shlex.quote(name)} TXT @{shlex.quote(server)}", timeout=timeout)


# --------------------------------------------------------------------------- #
# pfB-DNS status (issue #4459) — Core's GetDNSStatus: what the gateway serves and
# what its decider loaded (the counts the DNSBL UI aliases read, the build's rejects,
# the decider's ledger).
# --------------------------------------------------------------------------- #


def dns_status(vm: SmokeVM) -> dict[str, Any] | None:
    """Core's ``GetDNSStatus`` reply body, or ``None`` when Core does not answer it with 200."""
    reply = core_call(vm, "GetDNSStatus")
    return reply["body"] if reply["status"] == 200 and isinstance(reply["body"], dict) else None


def dnsbl_status(vm: SmokeVM) -> dict[str, Any]:
    """The ``dnsbl`` part of :func:`dns_status`, ``{}`` when Core does not answer or pfB-DNS has no DNSBL module."""
    status = dns_status(vm)
    return (status or {}).get("dnsbl") or {}


def regex_admitted_count(vm: SmokeVM) -> int | None:
    """The ADMITTED regex total the decider loaded (``dnsbl.regex``), the same total as the DNSBL_Regex row.

    It includes the regexes that only Group Policies block by (#5667), and not those of a Custom Source of regular
    expressions, which are entries of their group. The decider counts its block and allow regex lists AFTER the
    feed and Custom Source load AND after the opt-in static cap drops over-cap
    patterns — so this is the *admitted* count, which legitimately shrinks when
    ``regex_cap`` is on (ADR-07 "Counts change by design").
    """
    return dnsbl_status(vm).get("regex")


def py_loaded_count(vm: SmokeVM) -> int | None:
    """The LOADED DNSBL entry total the decider reports (``dnsbl.entries``, ADR-06)."""
    return dnsbl_status(vm).get("entries")


# --------------------------------------------------------------------------- #
# IP probe — pfctl table members + rule references
# --------------------------------------------------------------------------- #


def pfctl_table_members(vm: SmokeVM, alias: str, *, timeout: float = 30.0) -> list[str]:
    """Return the members of a pf alias table (``pfctl -t <alias> -T show``)."""
    result = vm.ssh(PFCTL, "-t", alias, "-T", "show", timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"pfctl -t {alias} -T show failed: rc={result.returncode} stderr={result.stderr!r}")
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def pfctl_table_test_raw(vm: SmokeVM, alias: str, ip: str, *, timeout: float = 30.0) -> tuple[bool, str]:
    """Run ``pfctl -t <alias> -T test <ip>`` ONCE; return ``(matched, raw combined output)``.

    Unlike :func:`pfctl_table_members` (an exact-token list -- useless once a
    containing entry has been carved into covering CIDRs by ADR-53's live-punch
    plan), ``-T test`` is pf's own longest-prefix-match membership check: it
    answers "is this address COVERED by the table", the authoritative oracle for
    the Alerts "+" live-punch e2e (ADR-53 §2.1). ``pfctl`` prints
    ``"1/1 addresses match."`` on a hit and ``"0/1 addresses match."`` on a miss
    (rc 0 when every address matches, 2 when one does not) —
    on STDERR, not stdout (verified live on FreeBSD), so both streams are combined here and returned RAW so a caller can
    print pf's own actual output on a failing assertion (CLAUDE.md
    "expected vs actual" -- never a bare derived boolean).
    """
    result = vm.ssh(PFCTL, "-t", alias, "-T", "test", ip, timeout=timeout)
    raw = (result.stdout + result.stderr).strip()
    return "1/1 addresses match" in raw, raw


def pfctl_table_test(vm: SmokeVM, alias: str, ip: str, *, timeout: float = 30.0) -> bool:
    """True iff ``ip`` matches an entry in pf table ``alias``. See :func:`pfctl_table_test_raw`
    for the raw pfctl output a failing assertion should print instead of this bare bool.
    """
    matched, _raw = pfctl_table_test_raw(vm, alias, ip, timeout=timeout)
    return matched


def pfctl_tables(vm: SmokeVM, *, timeout: float = 30.0) -> list[str]:
    """Return all defined pf table names (``pfctl -sTables``)."""
    result = vm.ssh(PFCTL, "-sTables", timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"pfctl -sTables failed: rc={result.returncode} stderr={result.stderr!r}")
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def pfctl_rule_has_alias(vm: SmokeVM, alias: str, *, timeout: float = 30.0) -> bool:
    """Return whether one authoritative ``pfctl -sr`` snapshot references ``alias``."""
    result = vm.ssh(PFCTL, "-sr", timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"pfctl -sr failed: rc={result.returncode} stderr={result.stderr!r}")
    return any(_rule_line_has_alias(line, alias) for line in result.stdout.splitlines())


def _rule_line_has_alias(line: str, alias: str) -> bool:
    """Return whether one ruleset line references table ``alias``."""
    escaped = re.escape(alias)
    if re.search(rf"<{escaped}>", line):
        return True
    return alias.startswith("pfB_") and re.search(rf"(?<![A-Za-z0-9_]){escaped}(?![A-Za-z0-9_])", line) is not None


def wait_until(predicate: Callable[[], bool], *, timeout: float = 12.0, interval: float = 2.0, what: str = "") -> bool:
    """Poll until the predicate event is observed; expiry is salvage only.

    A rule-changing ``reload()`` launches ``/etc/rc.filter_configure_sync`` detached, so a
    ``pfctl`` read right after it can still see the previous ruleset. A truthy predicate
    observation is the verdict; expiry raises ``stuck/environment`` and is never a false
    observation.
    """
    deadline = time.monotonic() + timeout
    while True:
        if predicate():
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            awaited = f": {what}" if what else ""
            raise RuntimeError(
                f"stuck/environment: wait_until predicate not observed before salvage cap {timeout}s{awaited}"
            )
        # Clamp the sleep to the time left so the salvage cap is not overshot by a full interval.
        time.sleep(min(interval, remaining))


def member_present(members: list[str], ip: str) -> bool:
    """True iff ``ip`` appears in a table's members (CIDR-tolerant exact/prefix)."""
    return ip in members or any(m.split("/", 1)[0] == ip for m in members)


# The ADR-61 ledger the version 2 apply files Core's Update issues in (pfb_outpost_issues()), and the module-default
# IP placeholder the apply pads an empty IP set's table with (#4196).
SYNC_STATUS_FILE = f"{PFB_OUTPOSTDIR}/pfb_sync_status.json"
IP_PLACEHOLDER = "127.1.7.7"


def ip_list_file(spec: IpCase, folder: str) -> str:
    """The list that the case's group makes of its feed, in Core's class ``folder`` (``deny``, ``native``, ...)."""
    return f"{PFB_COREDBDIR}/{folder}/{spec.aliasname}.{spec.header}_{spec.family}.txt"


def core_issue(vm: SmokeVM, resource: str, *, facility: str = "ip", stage: str = "download") -> str:
    """The message of the ledger entry the apply opened for Core's issue on ``resource`` at ``stage``; '' when none is.

    A feed the Core Updater refused is an issue of its group's set (``ip-set/<group>/<family>``), stage ``download``,
    its message ``<reason>: the feed failed at its fetch stage; its last list stays``. The next apply that no longer
    names the issue closes the entry, so read it before the case's reset.
    """
    raw = vm.ssh("cat", SYNC_STATUS_FILE, timeout=30).stdout
    entry: Any = json.loads(raw) if raw.strip() else {}
    for key in (facility, resource, stage):  # an empty level is written as a JSON list ([])
        entry = entry.get(key) if isinstance(entry, dict) else None
    return str(entry.get("message", "")) if isinstance(entry, dict) else ""


def dnsbl_entry_rejects(vm: SmokeVM, feed: str) -> dict[str, int]:
    """The ADR-48 per-entry reject tally of pfB-DNS's last build for ``feed`` (its buckets), {} when it has no row.

    Core reports it as ``dnsbl.rejects`` of ``GetDNSStatus`` (issue #4459), from the build its decider serves: one
    row per feed and group with a nonzero bucket.
    """
    rows = dnsbl_status(vm).get("rejects") or []
    return {k: v for row in rows if row.get("feed") == feed for k, v in row.items() if k not in ("feed", "group")}


def assert_ip_feed_refused(vm: SmokeVM, spec: IpCase, reason: str, *, stage: str = "download") -> None:
    """Core refused the case's feed: its set's table holds nothing of it, and the Update filed the refusal's ``reason``.

    The Core Updater publishes an enabled group whose feeds hold nothing as an empty set (#4038, no placeholder), so the
    table exists, holding at most the apply's placeholder; the refusal is the group's issue in the ADR-61 ledger.
    """
    members = pfctl_table_members(vm, spec.alias) if spec.alias in pfctl_tables(vm) else []
    assert set(members) <= {IP_PLACEHOLDER}, f"{spec.alias} loaded the refused feed: {members}"
    family = "ipv4" if spec.family == "v4" else "ipv6"
    resource = f"ip-set/{spec.aliasname}/{family}"
    message = core_issue(vm, resource, stage=stage)
    assert message.startswith(f"{reason}: "), (
        f"expected Core's issue on {resource} to name {reason!r}; the ledger holds {message!r}"
    )


def validate_reject_marker(spec: IpCase, stage: str, reason: str, detected: str = "") -> str:
    """ADR-48's reject line for the case's feed, as Core's feed stage writes it to the main log (owner, 2026-11-29):
    ``pfb_validate: REJECT feed=<header>_<family> stage=<stage> reason=<reason> detected=<detected>``. With no
    ``detected`` it is the line's prefix, which any detail matches. A detail that names a file names it by the feed's ID
    (:func:`feed_stem`), which the feed has once it is stored."""
    return f"pfb_validate: REJECT feed={spec.header}_{spec.family} stage={stage} reason={reason} detected={detected}"


def assert_validate_reject_logged(vm: SmokeVM, marker: str, before: int) -> None:
    """The main log gained ``marker`` (:func:`validate_reject_marker`) since ``before``, its count captured before the
    case's Update: the line is this Update's, not one an earlier run left."""
    after = count_log_marker(vm, CORE_MAIN_LOG, marker)
    if after > before:
        return
    lines = [ln for ln in read_log_file(vm, CORE_MAIN_LOG).splitlines() if "pfb_validate:" in ln]
    recent = "\n".join(lines[-5:]) if lines else "(no 'pfb_validate:' line in the log)"
    raise AssertionError(
        f"expected a new {marker!r} in {CORE_MAIN_LOG} (count before={before}, after={after}); "
        f"the latest pfb_validate lines:\n{recent}"
    )


def member_covers(members: list[str], ip: str) -> bool:
    """True iff ``ip`` is CONTAINED in any member entry, treating each as a network.

    Stronger than :func:`member_present` (which matches an exact IP or a member's network
    *address*): this tests CIDR containment, needed when an aggregate's ``iprange`` collapse
    has folded ``ip`` into a SUPERNET. E.g. an aggregate holding ``198.51.100.16/31`` covers
    both ``.16`` and ``.17`` — an exact check for ``.17`` misses it, but ``.17`` is genuinely
    in the set. Malformed members / a bad ``ip`` are skipped (return False), never raise.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for m in members:
        try:
            if addr in ipaddress.ip_network(m, strict=False):
                return True
        except ValueError:
            continue
    return False


# --------------------------------------------------------------------------- #
# Diagnostics — dump live box state on a failed case (printed to the CI log)
# --------------------------------------------------------------------------- #

REDACTED = "REDACTED"

# ADR-24: Spring-Boot-Actuator-style sensitive-KEY redaction. Scrubs the inner text
# of any config.xml element whose TAG NAME looks sensitive — auto-catching unknown
# Plus license/token/secret tags by name, without enumerating them. Mirrors Spring
# Boot Actuator's default keys-to-sanitize
# (password / secret / key / token / *credentials* — suffix/regex match on the key
# name, value -> placeholder). Lowercase; the lone `key` entry is a deliberately
# broad Actuator-style suffix that may over-redact (e.g. `<monkey>`): over-redaction
# in diagnostics is safe, under-redaction of a secret is not.
_SENSITIVE_TAG_WORDS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "authkey",
    "privatekey",
    "passphrase",
    "psk",
    "credential",
    "key",
)

# Built ONCE from _SENSITIVE_TAG_WORDS so the Python and `sed` redactors below share
# the exact same alternation and can never drift. A tag name is `[a-z0-9_:-]*`
# ending in one of the words, optionally followed by a single plural `s`.
_SENSITIVE_TAG_ALTERNATION = "|".join(_SENSITIVE_TAG_WORDS)
_SENSITIVE_TAG_PATTERN = re.compile(r"(<[a-z0-9_:-]*(?:" + _SENSITIVE_TAG_ALTERNATION + r")s?>)[^<]*", re.IGNORECASE)


def redact_sensitive_xml_tags(text: str) -> str:
    """Replace the inner text of every config.xml element whose OPENING tag name
    looks sensitive (Spring-Boot-Actuator style) with ``REDACTED``.

    A tag name is matched when it is composed of ``[a-z0-9_:-]`` and ENDS WITH one
    of :data:`_SENSITIVE_TAG_WORDS`, optionally followed by a single plural ``s``
    (so ``<token>`` and ``<tokens>`` both match, as do compound names like
    ``<api_token>`` / ``<wg_privatekey>``). The opening tag is preserved verbatim;
    only the inner text up to the next ``<`` is replaced. Only OPENING tags
    (``<name>…``) match — never closing tags (``</name>``, excluded because the name
    charset omits ``/``) — so element structure is never corrupted.

    Match is CASE-INSENSITIVE (``re.IGNORECASE`` here, the ``I`` sed flag in the
    counterpart): pfSense ``config.xml`` tag names are machine-generated lowercase,
    but matching any case is strictly safer (a stray ``<TOKEN>`` is still scrubbed)
    and costs nothing.

    Pure Python — the in-guest scrub uses the equivalent ``sed`` program from
    :func:`sensitive_tag_sed_program`; the two are pinned together by a parity test.
    """
    return _SENSITIVE_TAG_PATTERN.sub(r"\1" + REDACTED, text)


def sensitive_tag_sed_program() -> str:
    """Return the ``sed -E`` substitution that performs the SAME redaction as
    :func:`redact_sensitive_xml_tags`.

    Delimiter ``#``, constant replacement ``REDACTED``, alternation built from
    :data:`_SENSITIVE_TAG_WORDS` (so the shell and Python redactors cannot drift).
    The ``I`` flag makes it case-insensitive — supported by both FreeBSD ``sed``
    (in-guest) and GNU ``sed`` — mirroring the Python pattern's ``re.IGNORECASE``.
    """
    return "s#(<[a-z0-9_:-]*(" + _SENSITIVE_TAG_ALTERNATION + ")s?>)[^<]*#\\1" + REDACTED + "#gI"


def _config_xml_scrub_sed_program() -> str:
    """Return the full ``sed -E`` PROGRAM (not the invocation) that scrubs secrets
    from config.xml — the same program used by both :func:`snap_state` (per-step
    diff snapshots) and :func:`collect_host_diagnostics` (the full diagnostics
    bundle).

    Combines four explicit credential substitutions (bcrypt-hash / prv /
    authorizedkeys / tls_certificate — these are NOT caught by the tag-name pass)
    with the Actuator-style sensitive-tag pass from
    :func:`sensitive_tag_sed_program`, joined into one ``sed -E`` program so a
    single ``sed`` invocation handles both layers. The two callers share this
    builder so they cannot drift.
    """
    return (
        "s#(<bcrypt-hash>)[^<]*#\\1REDACTED#g; s#(<prv>)[^<]*#\\1REDACTED#g; "
        "s#(<authorizedkeys>)[^<]*#\\1REDACTED#g; s#(<tls_certificate>)[^<]*#\\1REDACTED#g; "
        + sensitive_tag_sed_program()
    )


def _build_value_redact_shell(dir_ref: str, redact_values_set: list[str]) -> tuple[str, str]:
    """Build the pair of shell fragments that value-redact all text files under
    ``dir_ref`` using the Plus secret identity from ``redact_values_set``.

    ``dir_ref`` is the shell expression for the directory — e.g. ``'"$D"'`` when
    the caller uses a shell variable, or a ``shlex.quote``-d literal path when the
    directory is known at call time.

    Returns ``(build_redact_sed, redact_bundle)`` — two shell-script fragments
    meant to be concatenated into a larger script:

    * ``build_redact_sed`` — writes ``{dir_ref}/redact.sed`` (one
      ``s#…#REDACTED#gI;`` per secret value, plus the live in-guest SMBIOS serial
      appended with the same escaping).
    * ``redact_bundle`` — runs ``sed -i '' -f redact.sed`` over every TEXT file in
      ``{dir_ref}`` (text detected by ``grep -Iq .``), then removes ``redact.sed``
      so the program itself (which embeds the secret literals) is never shipped.

    When ``redact_values_set`` is empty (CE leg) BOTH strings are empty — the
    caller's script is byte-identical to the no-redaction path (strict no-op).

    Shared by :func:`snap_state` and :func:`collect_host_diagnostics` so the two
    callers cannot drift.
    """
    if not redact_values_set:
        return "", ""
    # `I` flag = case-insensitive so an upper-case secret matches lower-case
    # rendering in ifconfig/dmesg/logs (supported by both FreeBSD and GNU sed).
    sed_prog = "".join(f"s#{_sed_escape_literal(v)}#{REDACTED}#gI;" for v in redact_values_set)
    # In-guest BRE-escape of the live SMBIOS serial — SAME metachar set + order as
    # _sed_escape_literal (`\` first, then `. * [ ] ^ $ #`), one `-e` per
    # metachar (NOT a bracket-class: `[\.*[]^$#]` closes early at the first `]`).
    serial_esc = (
        "sed -e 's/\\\\/\\\\\\\\/g' -e 's/\\./\\\\./g' -e 's/\\*/\\\\*/g' "
        "-e 's/\\[/\\\\[/g' -e 's/\\]/\\\\]/g' -e 's/\\^/\\\\^/g' "
        "-e 's/\\$/\\\\$/g' -e 's/#/\\\\#/g'"
    )
    build_redact_sed = (
        f"printf '%s' {shlex.quote(sed_prog)} > {dir_ref}/redact.sed; "
        "S=$(kenv -q smbios.system.serial 2>/dev/null); "
        # Drop generic SMBIOS placeholders (mirror parse_redact_values).
        "SL=$(printf '%s' \"$S\" | tr '[:upper:]' '[:lower:]'); "
        "case \"$SL\" in 'not specified'|'to be filled by o.e.m.'|'0'|'none'|'default string'|'') S='' ;; esac; "
        'if [ -n "$S" ]; then '
        f"ES=$(printf '%s' \"$S\" | {serial_esc}); "
        f"printf 's#%s#REDACTED#gI;' \"$ES\" >> {dir_ref}/redact.sed; "
        "fi; "
    )
    redact_bundle = (
        f"find {dir_ref} -type f ! -name redact.sed 2>/dev/null | while IFS= read -r f; do "
        f'LC_ALL=C grep -Iq . "$f" 2>/dev/null && sed -i \'\' -f {dir_ref}/redact.sed "$f" 2>/dev/null; '
        "done; "
        f"rm -f {dir_ref}/redact.sed 2>/dev/null; "
    )
    return build_redact_sed, redact_bundle


# --------------------------------------------------------------------------- #
# ADR-24 — value-based redaction of the pfSense Plus secret VM identity
# --------------------------------------------------------------------------- #
# The Plus source-VM MAC + SMBIOS uuid (and, if supplied, the Netgate Device ID)
# are LICENSE/NDI-keyed secrets — they come from the SMOKE_PLUS_MAC /
# SMOKE_PLUS_SMBIOS_UUID (/ SMOKE_PLUS_NDI) GitHub secrets, NEVER the public
# ci-metadata matrix. Booting the licensed Plus image in CI puts those values into
# the diagnostics bundle (the MAC lands in ifconfig.txt, the uuid in dmesg.txt,
# both can surface in /var/log), so a live Plus run would otherwise LEAK them in an
# uploaded artifact. The set is supplied newline-/comma-joined via
# SMOKE_REDACT_VALUES (smoke-single.yml builds it for the Plus leg only) plus the live
# in-guest serial; a CE leg sets it empty -> the parsed set is empty -> every
# redactor below is a strict no-op and the CE bundle stays byte-identical.

# Generic SMBIOS placeholders that are NOT secrets — `kenv smbios.system.serial`
# returns one of these on hardware/VMs without a real serial. Redacting them would
# scrub harmless ubiquitous strings out of the logs (and could even no-op-mangle
# unrelated text), so they are dropped from the redaction set.
_SMBIOS_PLACEHOLDERS = frozenset(
    {
        "not specified",
        "to be filled by o.e.m.",
        "0",
        "none",
        "default string",
    }
)


def _sed_escape_literal(value: str) -> str:
    """Escape ``value`` so it is safe as the PATTERN of a ``sed`` BRE ``s###``
    substitution (the in-guest/runner shell redactor).

    The substitution uses ``#`` as the delimiter and a constant replacement
    (``REDACTED``), so only the PATTERN side needs escaping. In a POSIX BRE the
    active metacharacters are ``\\ . * [ ] ^ $`` (``^``/``$`` only as anchors, but
    escaping them unconditionally is safe and simpler); the chosen delimiter ``#``
    must also be escaped so a value containing it cannot terminate the pattern.
    Backslash is escaped FIRST so the escapes we add are not themselves re-escaped.
    """
    out = value.replace("\\", "\\\\")
    for ch in (".", "*", "[", "]", "^", "$", "#"):
        out = out.replace(ch, "\\" + ch)
    return out


_PKG_USERINFO_RE = re.compile(r"(https?://)[^/@:]+(?::[^/@]*)?@", re.IGNORECASE)
_PKG_TOKEN_QUERY_RE = re.compile(
    r"([?&](?:token|key|secret|password|auth)=)[^&\s]+",
    re.IGNORECASE,
)

# Guest capture uses BSD sed (no I flag). Spell every letter so ?TOKEN= redacts.
_PKG_URL_GUEST_SED_USERINFO = r"s#(https?://)[^/@:]+(:[^/@]*)?@#\1REDACTED@#g"
_PKG_URL_GUEST_SED_QUERY = (
    r"s#([?&]("
    r"[Tt][Oo][Kk][Ee][Nn]|"
    r"[Kk][Ee][Yy]|"
    r"[Ss][Ee][Cc][Rr][Ee][Tt]|"
    r"[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|"
    r"[Aa][Uu][Tt][Hh]"
    r")=)[^&[:space:]]+#\1REDACTED#g"
)


def apply_guest_pkg_url_sed(text: str) -> str:
    """The on-box capture redactor (sed ERE). Host tests drive this same program."""
    result = subprocess.run(
        ["sed", "-E", "-e", _PKG_URL_GUEST_SED_USERINFO, "-e", _PKG_URL_GUEST_SED_QUERY],
        input=text,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return text
    return result.stdout


def redact_pkg_urls(text: str) -> str:
    """Strip userinfo and token-shaped query values from pkg dump text.

    ``pkg -vv`` and ``/usr/local/etc/pkg/repos/*`` can embed credentials.
    Capture-time redaction (issue #2754) is a partial mitigation: userinfo
    and the named query keywords are stripped. Residual risk includes
    path-segment tokens, compound names, headers, and ``;``-separated params.
    ABI / ALTABI / ``uname -mr`` have no URLs and are unchanged.
    """
    out = _PKG_USERINFO_RE.sub(r"\1REDACTED@", text)
    return _PKG_TOKEN_QUERY_RE.sub(r"\1REDACTED", out)


def _redact_pkg_tar_filter(member: tarfile.TarInfo, dest_path: str) -> tarfile.TarInfo | None:
    """Keep data-filter protections and drop links that could alias outside ``pkg/``."""
    try:
        filtered = tarfile.data_filter(member, dest_path)
    except (tarfile.AbsoluteLinkError, tarfile.LinkOutsideDestinationError):
        return None
    if member.islnk() or member.issym():
        return None
    return filtered


def redact_pkg_tarball(tgz_path: str) -> None:
    """Host-side second pass over a pulled diag tarball's ``pkg/`` files.

    The guest sed has no case-insensitive flag; this IGNORECASE pass is the
    belt. Missing archives and incomplete pkg-file processing raise.
    """
    with tempfile.TemporaryDirectory() as tmp:
        with tarfile.open(tgz_path, "r:gz") as tar:
            tar.extractall(tmp, filter=_redact_pkg_tar_filter)
        pkg_root = os.path.join(tmp, "pfb_smoke_diag", "pkg")
        failures: list[str] = []
        if not os.path.isdir(pkg_root):
            raise RuntimeError("host-side pkg redaction incomplete: missing pfb_smoke_diag/pkg")
        for dirpath, _, files in os.walk(pkg_root):
            for name in files:
                path = os.path.join(dirpath, name)
                relative = os.path.relpath(path, pkg_root)
                try:
                    raw = Path(path).read_text(encoding="utf-8", errors="surrogateescape")
                except OSError as exc:
                    failures.append(f"{relative}: read failed: {exc!r}")
                    continue
                new = redact_pkg_urls(raw)
                if new != raw:
                    try:
                        Path(path).write_text(new, encoding="utf-8", errors="surrogateescape")
                    except OSError as exc:
                        failures.append(f"{relative}: write failed: {exc!r}")
        if failures:
            raise RuntimeError("host-side pkg redaction incomplete: " + "; ".join(failures))

        output_dir = os.path.dirname(os.path.abspath(tgz_path))
        output_fd, tmp_out = tempfile.mkstemp(
            dir=output_dir,
            prefix=f".{os.path.basename(tgz_path)}.redact-",
            suffix=".tmp",
        )
        output_closed = False
        try:
            os.close(output_fd)
            output_closed = True
            with tarfile.open(tmp_out, "w:gz") as tar:
                tar.add(os.path.join(tmp, "pfb_smoke_diag"), arcname="pfb_smoke_diag")
            os.replace(tmp_out, tgz_path)
        finally:
            if not output_closed:
                try:
                    os.close(output_fd)
                except OSError:
                    pass
            try:
                os.unlink(tmp_out)
            except FileNotFoundError:
                pass


def redact_values(text: str, values: Iterable[str]) -> str:
    """Replace every non-empty ``value`` (matched LITERALLY, not as a regex, and
    CASE-INSENSITIVELY) in ``text`` with ``REDACTED``.

    Case-insensitive to mirror the ``s###REDACTED###gI`` sed flag the shell paths
    use, so an upper-case MAC/uuid secret still scrubs its lower-case rendering.
    Pure Python — pinned in the unit suite against the shell ``sed`` redactor
    (:func:`_sed_escape_literal` parity). Empty / whitespace-only values are ignored
    (an empty needle would otherwise match everywhere). With an empty ``values`` this
    is the identity function — the load-bearing CE no-op.
    """
    out = text
    for value in values:
        if value and value.strip():
            # Case-insensitive (mirrors the `s###gI` sed flag) so an upper-case secret
            # still matches the lower-case MAC/uuid that ifconfig/dmesg/logs emit.
            out = re.sub(re.escape(value), REDACTED, out, flags=re.IGNORECASE)
    return out


def parse_redact_values(raw: str | None) -> list[str]:
    """Parse ``SMOKE_REDACT_VALUES`` into the de-duplicated literal redaction set.

    The raw env value is newline- and/or comma-separated. Each token is stripped;
    empties and obviously-generic SMBIOS placeholders (``Not Specified``,
    ``To Be Filled By O.E.M.``, ``0``, ``None``, ``Default string``,
    case-insensitive) are dropped — they are not secrets and redacting them would
    mangle unrelated diagnostics. ``None`` / empty -> ``[]`` (the CE no-op).
    """
    if not raw:
        return []
    seen: set[str] = set()
    values: list[str] = []
    for token in raw.replace(",", "\n").split("\n"):
        value = token.strip()
        if not value or value.lower() in _SMBIOS_PLACEHOLDERS:
            continue
        if value not in seen:
            seen.add(value)
            values.append(value)
    return values


@timed_step("collect_host_diagnostics")
def collect_host_diagnostics(vm: SmokeVM, dest_dir: str = "smoke-diag", *, timeout: float = 240.0) -> None:
    """Tar a COMPREHENSIVE pfSense-GUEST snapshot and pull it to ``dest_dir/`` on
    the runner, for the workflow to upload as an artifact.

    Collected ALWAYS (even on a green run): we might need it to debug a failure,
    and even when we don't, an after-the-fact analysis of the full logs can surface
    issues we didn't know to look for. Best-effort — never raises (diagnostics, not
    a gate). The guest VM is torn down at session end, so this must run in-process
    before teardown; a workflow step after pytest can't reach the guest.

    Captures: ALL of /var/log (system / filter(firewall) / resolver / pfBlockerNG /
    …), dmesg + boot, full pf state (``pfctl -sa``), network (ifconfig / sockstat /
    netstat), Unbound + pfBlockerNG runtime files (``*.conf`` / ``*.ini`` /
    ``pfb_py_*``), the process table, and a SECRET-SCRUBBED config.xml (bcrypt hash,
    cert private keys, authorized keys redacted before it leaves the box).
    """
    remote_tar = "/tmp/pfb_smoke_diag.tgz"
    # ADR-24: value-based redaction of the Plus secret VM identity. Active IFF
    # SMOKE_REDACT_VALUES parses to a non-empty set; CE legs (no secret) -> empty
    # -> redaction is a strict no-op and the emitted script below is byte-identical
    # to before (the CE bundle is unchanged).
    redact_values_set = parse_redact_values(os.environ.get("SMOKE_REDACT_VALUES"))

    # config.xml secret scrub. The explicit credential substitutions
    # (bcrypt/prv/authorizedkeys/tls_certificate) stay belt-and-suspenders — they are
    # NOT name-matched by the sensitive-tag pass. ADR-24: the Actuator-style
    # sensitive-TAG pass (sensitive_tag_sed_program) is APPENDED to the SAME single
    # sed invocation, after the explicit ones, so it runs for EVERY leg.
    # Shared builder — same program as snap_state; they cannot drift.
    config_scrub = (
        "sed -E '" + _config_xml_scrub_sed_program() + '\' /conf/config.xml > "$D/config.scrubbed.xml" 2>/dev/null; '
    )

    # /var/log: tarred directly when value-redaction is OFF; when ON it is STAGED
    # (cp -a) so the per-bundle redaction pass below can scrub the log text in place
    # before the stage is tarred — the secret MAC/uuid can surface in /var/log too.
    var_log_capture = 'tar czf "$D/var_log.tgz" -C /var log 2>/dev/null; '

    # Value-redaction pass (Plus only). The MAC lives in ifconfig.txt, the SMBIOS
    # uuid in dmesg.txt, and either can land in the staged /var/log — so the WHOLE
    # bundle (config.scrubbed.xml, the var_log stage, ifconfig/dmesg/ps/sockstat/
    # netstat, the unbound *.conf copies, …) is scrubbed, not just config + logs.
    # Shared builder with snap_state — they cannot drift.
    build_redact_sed, redact_bundle_base = _build_value_redact_shell('"$D"', redact_values_set)
    if redact_values_set:
        var_log_capture = 'cp -a /var/log "$D/var_log_stage" 2>/dev/null; '
        # Run AFTER every file is collected (so it also catches the var_log stage,
        # ifconfig.txt, dmesg.txt, the unbound confs, …) and BEFORE the final tar.
        # redact.sed itself is removed so the program (which embeds the literals) is
        # never shipped in the bundle. Then the staged /var/log is tarred + dropped.
        redact_bundle = (
            redact_bundle_base
            + 'tar czf "$D/var_log.tgz" -C "$D" var_log_stage 2>/dev/null; '
            + 'rm -rf "$D/var_log_stage" 2>/dev/null; '
        )
    else:
        redact_bundle = ""

    script = (
        'set +e; D=/tmp/pfb_smoke_diag; rm -rf "$D"; mkdir -p "$D/unbound"; '
        + build_redact_sed
        + var_log_capture
        + '/sbin/dmesg > "$D/dmesg.txt" 2>&1; cp /var/run/dmesg.boot "$D/dmesg.boot" 2>/dev/null; '
        '/sbin/pfctl -sa > "$D/pfctl_sa.txt" 2>&1; '
        # The generated pf ruleset — ground truth for whether filter_configure()
        # emitted a rule (a config row that never reaches here was dropped by the
        # pfSense rule generator; ADR-36/37 DNS-bypass debugging).
        'cp /tmp/rules.debug "$D/rules.debug" 2>/dev/null; '
        '/sbin/ifconfig -a > "$D/ifconfig.txt" 2>&1; '
        '/usr/bin/sockstat > "$D/sockstat.txt" 2>&1; /usr/bin/netstat -rn > "$D/netstat_rn.txt" 2>&1; '
        'cp /var/unbound/*.conf /var/unbound/*.ini "$D/unbound/" 2>/dev/null; '
        'cp /var/unbound/pfb_py_* "$D/unbound/" 2>/dev/null; '
        # The chroot python script + its include — NOT matched by the globs above, yet
        # central to a "pythonmod: can't open file" resolver failure, so capture them
        # explicitly (their presence/absence is the ground truth for a staging desync).
        'cp /var/unbound/pfb_unbound.py "$D/unbound/" 2>/dev/null; '
        'cp /var/unbound/pfb_unbound_include.inc "$D/unbound/" 2>/dev/null; '
        # pfBlockerNG database (feeds / masterfiles / orig / deny / dnsbl / …) and
        # pfSense's pf alias-table files — the IP/domain state behind the rules.
        'tar czf "$D/var_db_pfblockerng.tgz" -C /var/db pfblockerng 2>/dev/null; '
        'tar czf "$D/var_db_aliastables.tgz" -C /var/db aliastables 2>/dev/null; '
        '/bin/ps auxww > "$D/ps.txt" 2>&1; '
        # pkg ABI / repos (issue #2754): ABI drift is otherwise invisible after
        # teardown. pkg -vv and repo confs can carry credentials — redact
        # userinfo and token-shaped query parameters before the tarball.
        'mkdir -p "$D/pkg"; '
        'pkg config ABI > "$D/pkg/abi.txt" 2>&1; '
        'pkg config ALTABI > "$D/pkg/altabi.txt" 2>&1; '
        'uname -mr > "$D/pkg/uname_mr.txt" 2>&1; '
        'pkg -vv > "$D/pkg/pkg_vv.txt" 2>&1; '
        'cp -a /usr/local/etc/pkg/repos "$D/pkg/repos" 2>/dev/null; '
        'find "$D/pkg" -type f 2>/dev/null | while IFS= read -r _pfb_pkg_f; do '
        'LC_ALL=C grep -Iq . "$_pfb_pkg_f" 2>/dev/null || continue; '
        "sed -i '' -E "
        f"-e '{_PKG_URL_GUEST_SED_USERINFO}' "
        f"-e '{_PKG_URL_GUEST_SED_QUERY}' "
        '"$_pfb_pkg_f"; '
        "done; "
        # Scrub secrets from config.xml BEFORE it leaves the box.
        + config_scrub
        # ADR-24: value-redact the Plus secret identity across the WHOLE bundle
        # (no-op for CE — redact_bundle is empty), then tar.
        + redact_bundle
        + f"tar czf {remote_tar} -C /tmp pfb_smoke_diag 2>/dev/null; true"
    )
    try:
        vm.ssh("/bin/sh", "-c", script, timeout=timeout)
        os.makedirs(dest_dir, exist_ok=True)
        scp_argv = [
            "scp",
            "-i",
            vm.ssh_key_path,
            "-P",
            str(vm.ssh_port),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "LogLevel=ERROR",
            f"{vm.ssh_target}:{remote_tar}",
            os.path.join(dest_dir, "pfb_smoke_diag.tgz"),
        ]
        result = subprocess.run(scp_argv, capture_output=True, text=True, timeout=timeout, check=False)
        if result.returncode == 0:
            tgz_path = os.path.join(dest_dir, "pfb_smoke_diag.tgz")
            try:
                redact_pkg_tarball(tgz_path)
            except Exception as exc:  # noqa: BLE001
                print(
                    "[smoke] host-side diagnostics redaction failed; "
                    f"archive has guest-side redaction only -> {tgz_path}: {exc!r}"
                )
            else:
                print(f"[smoke] collected and redacted full guest diagnostics -> {tgz_path}")
        else:
            print(f"[smoke] guest-diagnostics scp failed (non-fatal): {result.stderr!r}")
        # Surface the VM SERIAL CONSOLE in the uploaded artifact. boot_vm.sh runs
        # QEMU with ``-serial stdio`` into this log, but it lives under the runner
        # tmp dir — OUTSIDE the workflow's artifact globs — so a TEST failure (as
        # opposed to a boot failure, which _capture_boot_failure already snapshots)
        # never carried it. Copy it into dest_dir named ``vm-*.log`` so BOTH the
        # ``**/vm*.log`` upload glob picks it up AND the Plus secret-scrub step
        # (``find . -name 'vm*.log'``) redacts it. Best-effort; never fatal.
        if vm.log_path and os.path.exists(vm.log_path):
            try:
                shutil.copy(vm.log_path, os.path.join(dest_dir, "vm-serial.log"))
                print(f"[smoke] copied VM serial console -> {dest_dir}/vm-serial.log")
            except OSError as exc:
                print(f"[smoke] vm serial-console copy failed (non-fatal): {exc!r}")
    except Exception as exc:  # noqa: BLE001
        print(f"[smoke] collect_host_diagnostics failed (non-fatal): {exc!r}")


def dump_diagnostics(vm: SmokeVM) -> None:
    """Print key pfSense/pfBlockerNG/Unbound state for post-mortem on failure.

    The session VM is torn down at the end of pytest, so a failed case must
    capture state here (within the run) — a workflow step after pytest can't
    reach the guest. Best-effort; never raises.
    """
    # Each probe is ONE shell string run by the guest's login shell. Passing
    # ("sh","-c",cmd) as separate args fails: ssh re-joins remote args with
    # spaces and the remote shell re-parses, so a pipeline lands as sh's $0/$1.
    probes: list[tuple[str, str]] = [
        ("pfctl -sTables", "/sbin/pfctl -sTables"),
        ("pf rules (pfB_/DNSBL refs)", "/sbin/pfctl -sr 2>/dev/null | grep -iE 'pfB_|DNSBL' || true"),
        ("/var/db/pfblockerng listing", "ls -lR /var/db/pfblockerng 2>/dev/null | head -80 || true"),
        (
            # The listing above shows only presence/size; the scheduling (ADR-43) failures need
            # the actual per-job next_due values as they were at failure time.
            "due-ledger content (pfb_due_ledger.json)",
            "cat /var/db/pfb_outpost/pfb_due_ledger.json 2>/dev/null || echo '(absent)'",
        ),
        (
            # Target unbound.conf only — a recursive grep over /var/unbound is slow
            # (large python data files) and timed out. Include the forward config.
            "unbound.conf: forward/local-data/access",
            "grep -nE 'forward-zone|forward-addr|forward-tcp|local-(zone|data):|access-control|do-not-query' "
            "/var/unbound/unbound.conf 2>/dev/null | head -40 || true",
        ),
        ("unbound pfb includes", "ls -l /var/unbound/pfb_dnsbl* /var/unbound/pfb_py* 2>/dev/null || true"),
        (
            # The guest runs a true E_ALL (#1218), so this log carries every pfBlockerNG
            # diagnostic the run provoked — the Tier-A sweep's own evidence. Timestamps
            # are stripped and the list deduped, so a page emitting one warning 500 times
            # costs one line: what matters post-mortem is WHICH sites fired, not how often.
            "pfBlockerNG diagnostics in php_error.log (deduped)",
            "grep -hF pfblockerng /tmp/PHP_errors.log /var/log/php_error.log /var/log/php-fpm.log "
            "2>/dev/null | sed 's/^\\[[^]]*\\] //' | sort -u | head -500 || true",
        ),
        (
            # Direct before/after: what pfBlockerNG's DNSBL reload changed in
            # unbound.conf — crucially whether it dropped any access-control.
            "unbound.conf DNSBL diff (before -> after)",
            f"diff -u {UNBOUND_BEFORE} {UNBOUND_CONF} 2>/dev/null | head -80 || true",
        ),
        (
            "access-control lines (before vs after)",
            f"echo '== before =='; grep -nE 'access-control' {UNBOUND_BEFORE} 2>/dev/null | head; "
            f"echo '== after =='; grep -nE 'access-control' {UNBOUND_CONF} 2>/dev/null | head",
        ),
        (
            "DNSBL python data (pfb_py_data/zone) — what python mode blocks",
            "wc -l /var/unbound/pfb_py_data.txt /var/unbound/pfb_py_zone.txt 2>/dev/null; "
            "echo '--- data head ---'; head -8 /var/unbound/pfb_py_data.txt 2>/dev/null; "
            "echo '--- blocked refs ---'; "
            "grep -nE 'blocked-|null-|guard-|allowed-' "
            "/var/unbound/pfb_py_data.txt /var/unbound/pfb_py_zone.txt 2>/dev/null | head",
        ),
        (
            # ADR-06 manifest the module BUILDS dataDB from on next (not pfb_py_data
            # directly) + the per-load count it emits + any python load/build error.
            "DNSBL python manifest + pfB-DNS status + py_error",
            "echo '--- pfb_py_sources.json ---'; "
            "head -c 1200 /var/unbound/pfb_dns/pfb_py_sources.json 2>/dev/null; echo; "
            "echo '--- GetDNSStatus ---'; /usr/local/bin/curl -s --max-time 5 --unix-socket /var/run/pfb_core/api.sock "
            "-X POST http://localhost/v1/GetDNSStatus 2>/dev/null | head -c 4000; echo; "
            "echo '--- py_error.log ---'; tail -n 40 /var/log/pfblockerng/core/py_error.log 2>/dev/null || true",
        ),
        (
            # mode=='enabled' needs unbound_state == config_path_enabled('unbound').
            "DNS Resolver enabled? (<unbound><enable>)",
            "sed -n '/<unbound>/,/<\\/unbound>/p' /conf/config.xml 2>/dev/null "
            "| grep -nE '<enable|<python|forwarding' | head || true",
        ),
        (
            "DNSBL unbound.conf blocks — what unbound mode builds (local-zone/data)",
            "wc -l /var/unbound/pfb_dnsbl.conf 2>/dev/null; "
            "grep -nE 'blocked-|local-zone|local-data' /var/unbound/pfb_dnsbl.conf 2>/dev/null | head -15",
        ),
        (
            "guest-local DNS query (does the resolver answer NON-quiet?)",
            # localhost always resolves locally -> a clean liveness check, with no
            # RFC 6761 local-zone or per-case-domain confusion.
            "/usr/local/bin/drill localhost A @127.0.0.1 2>&1 | "
            "grep -iE 'rcode|ANSWER SECTION|^[a-z].*IN' | head -6 || true",
        ),
        (
            "unbound process + :53 sockets",
            "ps auxww 2>/dev/null | grep -i '[u]nbound'; sockstat 2>/dev/null | grep -E 'unbound|:53' | head",
        ),
        (
            "DNSBL python chroot (mounts + interpreter present?)",
            "mount 2>/dev/null | grep -i unbound; "
            "ls -l /var/unbound/usr/local/bin/ /var/unbound/usr/local/lib/ 2>/dev/null | head -20 || true",
        ),
        (
            "DNSBL db files (orig + parsed)",
            "ls -lR /var/db/pfblockerng/core/dnsbl /var/db/pfblockerng/core/dnsblorig 2>/dev/null | head -60 || true",
        ),
        (
            "DNSBL parsed/orig sample",
            "for f in /var/db/pfblockerng/core/dnsbl/*.orig /var/db/pfblockerng/core/dnsbl/*.parsed.ndjson; do "
            'echo "== $f =="; head -3 "$f" 2>/dev/null; done 2>/dev/null | head -40 || true',
        ),
        (
            "DNSBL log summary (counts/skips)",
            "grep -iE 'DNSBL|domain|unique|final|skip|TLD|invalid' "
            "/var/log/pfblockerng/core/pfblockerng.log 2>/dev/null | tail -50 || true",
        ),
        (
            "config.xml virtualip section",
            "sed -n '/<virtualip>/,/<\\/virtualip>/p' /conf/config.xml 2>/dev/null | head -40 || true",
        ),
        ("lo0 aliases (is the VIP plumbed?)", "/sbin/ifconfig lo0 2>/dev/null || true"),
        (
            "config.xml pfBlockerNG section",
            "sed -n '/<pfblockerng>/,/<\\/pfblockerng>/p' /conf/config.xml 2>/dev/null | head -120 || true",
        ),
        ("pfBlockerNG log tail", "tail -n 120 /var/log/pfblockerng/pfblockerng.log 2>/dev/null || true"),
        ("pfBlockerNG error log tail", "tail -n 40 /var/log/pfblockerng/error.log 2>/dev/null || true"),
        # issue #4450: Core's own main and error logs (the Update loop, feed stages, hooks), in its folder
        ("Core log tail", "tail -n 120 /var/log/pfblockerng/core/pfblockerng.log 2>/dev/null || true"),
        ("Core error log tail", "tail -n 40 /var/log/pfblockerng/core/error.log 2>/dev/null || true"),
        # issue #4303: Core's and the Outpost's lines (the Outpost logs to Core's service log), Unbound's own log, and
        # the takeover as the Resolver hook sees it: the record, the moved unbound.conf's clause and its grants
        ("Core + Outpost log tail (core.log)", "tail -n 150 /var/log/pfblockerng/core.log 2>/dev/null || true"),
        ("Unbound log tail (resolver.log)", "tail -n 80 /var/log/resolver.log 2>/dev/null || true"),
        (
            "Unbound takeover (record, clause, pfB-DNS's grants)",
            "echo '--- record ---'; cat /var/run/pfb_core/unbound.taken 2>/dev/null; echo; "
            "echo '--- clause + includes ---'; "
            "sed -n '/# pfBlockerNG DNS proxy/,/# end pfBlockerNG DNS proxy/p;/^include:/p' "
            "/var/unbound/unbound.conf 2>/dev/null; "
            "echo '--- /var/unbound/pfb/access_lists.conf ---'; "
            "cat /var/unbound/pfb/access_lists.conf 2>/dev/null || true",
        ),
        # --- bypass-rule render diagnostics (ADR-36/37): a rule can be in config.xml
        # yet dropped by filter_*_rules_generate when its interface has no usable IP /
        # is absent from $FilterIflist. These show interface reality + whether ANY rdr
        # renders, so a "in config, absent from rules.debug" failure is localised.
        (
            "interface addrs (which real-ifs are UP + carry an IP)",
            "/sbin/ifconfig -a 2>/dev/null | grep -E '^[a-z0-9_]+:|inet ' | head -50 || true",
        ),
        ("up interfaces (ifconfig -lu)", "/sbin/ifconfig -lu 2>/dev/null || true"),
        (
            "friendly->real iface assignments (config.xml <interfaces>)",
            "sed -n '/<interfaces>/,/<\\/interfaces>/p' /conf/config.xml 2>/dev/null | "
            "grep -nE '<lan>|<wan>|<opt|<if>|<ipaddr>|<enable>' | head -40 || true",
        ),
        (
            "rules.debug rdr/nat lines (does ANY rdr render at all?)",
            "grep -nE 'rdr|^nat |Redirect|DoT|pfB_DNS|\\(self\\)' /tmp/rules.debug 2>/dev/null | head -40 || true",
        ),
        (
            "config nat/rule redirect rows (sync wrote them?)",
            "sed -n '/<nat>/,/<\\/nat>/p' /conf/config.xml 2>/dev/null | "
            "grep -nE 'Redirect|associated-rule-id|<network>|<interface>|<target>' | head -30 || true",
        ),
        (
            "config filter DoT block row + tracker",
            "grep -nE 'DoT_Block|853' /conf/config.xml 2>/dev/null | head -10 || true",
        ),
    ]
    # Stub-upstream reachability: can the guest reach the runner-side stub, and
    # does forwarding through it resolve a random (non-blocked, non-local) name
    # to the sentinel? Proves the forward path end-to-end.
    if vm.upstream_dns_port:
        p = vm.upstream_dns_port
        probes += [
            (
                f"guest -> stub directly (@{GUEST_TO_HOST_ALIAS} -p {p})",
                f"/usr/local/bin/drill pfbsmoke-nonblocked-probe.com A @{GUEST_TO_HOST_ALIAS} -p {p} 2>&1 | "
                "grep -iE 'rcode|ANSWER|IN.A' | head -5 || true",
            ),
            (
                "forwarding resolves a non-blocked name to the sentinel?",
                "/usr/local/bin/drill pfbsmoke-nonblocked-probe.com A @127.0.0.1 2>&1 | "
                "grep -iE 'rcode|ANSWER|IN.A' | head -5 || true",
            ),
        ]
    print("\n========== VM DIAGNOSTICS (case failed) ==========")
    for label, cmd in probes:
        try:
            result = vm.ssh(cmd, timeout=30)
            print(f"----- {label} -----\n{result.stdout}{result.stderr}")
        except Exception as exc:  # noqa: BLE001 (diagnostics must never mask the real failure)
            print(f"----- {label}: dump failed: {exc}")
    print("========== END VM DIAGNOSTICS ==========\n")
    dump_state_diffs(vm)


# --------------------------------------------------------------------------- #
# Composed per-case context manager
# --------------------------------------------------------------------------- #


class CaseContext:
    """One matrix case: inject -> reload -> (probe in the body) -> reset.

    Usage::

        with CaseContext(vm, spec) as ctx:
            answer = dns_probe(vm, "blocked.test")
            assert is_nxdomain(answer)

    On enter: inject(spec) then a SINGLE targeted Force Reload
    (``updatednsbl`` for a DnsblCase, ``updateip`` for an IpCase). For an IP
    case the targeted ``updateip`` re-parses the IP feed + loads the pf table,
    and ``apply_filter_sync()`` then does the BLOCKING ``filter_configure`` that
    lands the table + Deny rule synchronously — so the old preceding full
    ``update`` (and its unbound-readiness wait, which an IP case never needs —
    it asserts pf state, not DNS) is pure wasted reload (issue #611). On exit:
    reset(vm) so the next case starts from the baseline (Phase-3 session-
    isolation). ``scope`` is auto-chosen as above; override via ``scope=``.
    """

    def __init__(self, vm: SmokeVM, spec: DnsblCase | IpCase, *, scope: str | None = None) -> None:
        self.vm = vm
        self.spec = spec
        if scope is not None:
            self.scope = scope
        elif isinstance(spec, DnsblCase):
            self.scope = "updatednsbl"
        else:
            self.scope = "updateip"

    @timed_step(lambda self: f"casecontext_enter:{self.spec.aliasname}")
    def __enter__(self) -> CaseContext:
        # Egress stays OPEN across inject + reload: the DNSBL update path needs a
        # working resolver/network and deadlocks the guest if egress is dark.
        unblock_egress()
        snap_state(self.vm, f"{self.spec.aliasname}_pre")
        inject(self.vm, self.spec)
        snap_state(self.vm, f"{self.spec.aliasname}_injected")
        # One targeted force-reload per case (issue #611). For an IP case the
        # targeted updateip re-parses the IP feed + loads the pf table, then
        # apply_filter_sync() does the BLOCKING filter_configure that lands the
        # table + Deny rule — the reason the old code ran a preceding full
        # `update`, now superseded by PR #557's synchronous apply. IP cases assert
        # pf state and never probe DNS, so the reload also skips the unbound-
        # readiness wait. DNSBL cases need the single targeted updatednsbl WITH
        # the resolver-readiness wait (reload's default), since they probe DNS.
        if isinstance(self.spec, IpCase):
            reload(self.vm, self.scope, wait_unbound=False)
            apply_filter_sync(self.vm)
        else:
            reload(self.vm, self.scope)
        snap_state(self.vm, f"{self.spec.aliasname}_reloaded")
        # NOW block egress: the per-case probe must prove the block/pass with no
        # upstream (a non-blocked name would hang, not silently resolve upstream).
        # ISOLATION (temporary): SMOKE_HERMETIC_PROBE=0 leaves egress OPEN for the
        # probe to separate "egress is the cause" from "DNSBL/hostfwd is the cause".
        if os.environ.get("SMOKE_HERMETIC_PROBE", "1") != "0":
            block_egress()
        return self

    @timed_step(lambda self, *exc: f"casecontext_exit:{self.spec.aliasname}")
    def __exit__(self, *exc: object) -> None:
        # Restore egress so the box is left in a clean network state for the next case
        # (reset() itself is now local-only: clearip/cleardnsbl + a blocking filter sync).
        unblock_egress()
        # Don't let a reset() failure during teardown MASK a failure the case body
        # already raised — pytest would report the teardown error and bury the real
        # one. If an exception is in flight, log the reset failure and let the
        # original propagate; otherwise reset errors surface normally.
        try:
            reset(self.vm)
        except Exception as reset_exc:  # noqa: BLE001
            if exc and exc[0] is not None:
                print(f"[smoke] reset() failed during teardown (suppressed; original error stands): {reset_exc!r}")
            else:
                raise


# --------------------------------------------------------------------------- #
# IPv6 locality helpers — issue #361 live-VM coverage
# --------------------------------------------------------------------------- #

# RFC 3849 documentation-range constants used by the locality smoke tests.
# These are inert (documentation range only; no internet routing).
IPV6_LOCAL_IFACE = "lan"  # LAN — never touches the WAN/SSH path
IPV6_LOCAL_ADDR = "2001:db8:51:1::1"  # static address on the LAN interface
IPV6_LOCAL_BITS = 64  # prefix length → /64
IPV6_LOCAL_SUBNET = "2001:db8:51:1::/64"  # network address of the /64, CIDR notation
IPV6_LOCAL_HOST = "2001:db8:51:1::1234"  # a host INSIDE the /64
IPV6_FOREIGN = "2001:db8:dead:beef::1"  # OUTSIDE the /64 → must be foreign


def set_interface_ipv6(
    vm: SmokeVM,
    iface: str,
    addr: str,
    bits: int,
    *,
    timeout: float = 120.0,
) -> dict[str, str]:
    """Set a static IPv6 address on ``iface`` and return the prior IPv6 config.

    Writes ``ipaddrv6 = addr`` and ``subnetv6 = str(bits)`` to the
    ``interfaces/<iface>`` config section, calls ``interface_configure()`` to
    apply the address to the OS, then polls ``get_configured_ipv6_addresses()``
    until the address is live (up to 20 s).

    Only the LAN interface (``IPV6_LOCAL_IFACE``) should be used here: the WAN
    interface carries the SLIRP-NAT SSH path; changing its IPv6 config risks
    disconnecting the guest.

    Returns the *prior* IPv6 keys so the caller can restore them in ``finally``:
    ``{"ipaddrv6": <old_ipaddrv6>, "subnetv6": <old_subnetv6>}`` (empty strings
    when the keys were absent).
    """
    # Read the prior IPv6 config first so the caller can restore on teardown.
    prior_snippet = (
        f"$iface = config_get_path({_php_str('interfaces/' + iface)}, array());\n"
        f"echo {_php_str(_CFG_VAL_OPEN)}"
        " . ($iface['ipaddrv6'] ?? '')"
        f" . {_php_str('|||')}"
        " . ($iface['subnetv6'] ?? '')"
        f" . {_php_str(_CFG_VAL_CLOSE)};"
    )
    prior_result = php_eval(vm, prior_snippet, timeout=timeout)
    out = prior_result.stdout
    start = out.find(_CFG_VAL_OPEN)
    end = out.find(_CFG_VAL_CLOSE)
    if start == -1 or end == -1:
        raise RuntimeError(f"set_interface_ipv6: could not read prior config: rc={prior_result.returncode} out={out!r}")
    inner = out[start + len(_CFG_VAL_OPEN) : end]
    parts = inner.split("|||", 1)
    prior = {"ipaddrv6": parts[0], "subnetv6": parts[1] if len(parts) > 1 else ""}

    # Apply the new static IPv6 via pfSsh.php → the pfSense config API.
    # interface_configure() brings the address up on the OS level.
    snippet = (
        "require_once('interfaces.inc');\n"
        f"$iface = config_get_path({_php_str('interfaces/' + iface)}, array());\n"
        f"$iface['ipaddrv6'] = {_php_str(addr)};\n"
        f"$iface['subnetv6'] = {_php_str(str(bits))};\n"
        f"config_set_path({_php_str('interfaces/' + iface)}, $iface);\n"
        "write_config('pfBlockerNG smoke: set static IPv6 for locality test');\n"
        f"if (function_exists('interface_configure')) {{ interface_configure({_php_str(iface)}); }}\n"
        "echo 'OK';"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"set_interface_ipv6({iface}, {addr}/{bits}) failed: "
            f"rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )

    # Poll until get_configured_ipv6_addresses() returns the address (≤20 s).
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        live_snippet = (
            "$addrs = get_configured_ipv6_addresses();\n"
            f"echo {_php_str(_CFG_VAL_OPEN)}"
            " . (isset($addrs[" + _php_str(iface) + "]) ? $addrs[" + _php_str(iface) + "] : '')"
            f" . {_php_str(_CFG_VAL_CLOSE)};"
        )
        live_result = php_eval(vm, live_snippet, timeout=30.0)
        lout = live_result.stdout
        ls = lout.find(_CFG_VAL_OPEN)
        le = lout.find(_CFG_VAL_CLOSE)
        if ls != -1 and le != -1:
            live_addr = lout[ls + len(_CFG_VAL_OPEN) : le].strip()
            if live_addr == addr:
                return prior
        time.sleep(1.0)
    raise RuntimeError(
        f"set_interface_ipv6({iface}, {addr}/{bits}): address never appeared in "
        f"get_configured_ipv6_addresses() within 20 s"
    )


def restore_interface_ipv6(
    vm: SmokeVM,
    iface: str,
    prior: dict[str, str],
    *,
    timeout: float = 120.0,
) -> None:
    """Restore the IPv6 config on ``iface`` to the state saved by :func:`set_interface_ipv6`.

    When ``prior["ipaddrv6"]`` is empty the keys are removed (the interface had no
    static IPv6 before the test). Calls ``interface_configure()`` to make the
    removal/change effective on the OS.
    """
    if prior.get("ipaddrv6"):
        snippet = (
            "require_once('interfaces.inc');\n"
            f"$iface = config_get_path({_php_str('interfaces/' + iface)}, array());\n"
            f"$iface['ipaddrv6'] = {_php_str(prior['ipaddrv6'])};\n"
            f"$iface['subnetv6'] = {_php_str(prior.get('subnetv6', ''))};\n"
            f"config_set_path({_php_str('interfaces/' + iface)}, $iface);\n"
            "write_config('pfBlockerNG smoke: restore IPv6 after locality test');\n"
            f"if (function_exists('interface_configure')) {{ interface_configure({_php_str(iface)}); }}\n"
            "echo 'OK';"
        )
    else:
        snippet = (
            "require_once('interfaces.inc');\n"
            f"$iface = config_get_path({_php_str('interfaces/' + iface)}, array());\n"
            "unset($iface['ipaddrv6'], $iface['subnetv6']);\n"
            f"config_set_path({_php_str('interfaces/' + iface)}, $iface);\n"
            "write_config('pfBlockerNG smoke: restore IPv6 after locality test');\n"
            f"if (function_exists('interface_configure')) {{ interface_configure({_php_str(iface)}); }}\n"
            "echo 'OK';"
        )
    result = php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"restore_interface_ipv6({iface}) failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )


def collect_localip(
    vm: SmokeVM,
    *,
    timeout: float = 60.0,
) -> tuple[set[str], list[str]]:
    """Call the REAL ``pfb_collect_localip()`` on the box and return its two structures.

    Returns ``(pfb_local, pfb_localsub)`` where:

    * ``pfb_local``   — a :class:`set` of exact local IP strings (the keys of the
      PHP hash; ``$pfb_local`` after the ``array_flip`` in the function).
    * ``pfb_localsub`` — a :class:`list` of local CIDR subnet strings
      (``$pfb_localsub``).

    Both are serialized from PHP as JSON so the boundary is explicit and survives
    any value that might contain the sentinel delimiters.  The function is called
    via ``pfSsh.php`` so it runs in the FULLY bootstrapped pfSense + pfBlockerNG
    environment (config loaded, all includes available).
    """
    snippet = (
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n"
        "list($pfb_local, $pfb_localsub) = pfb_collect_localip();\n"
        # pfb_local is an array_flip'd hash: keys are the IPs, values are indices.
        # json_encode a plain array of its keys so Python gets clean strings.
        "$out_local  = array_keys($pfb_local);\n"
        "$out_sub    = array_values($pfb_localsub);\n"
        f"echo {_php_str(_CFG_VAL_OPEN)}"
        " . json_encode(array('local' => $out_local, 'localsub' => $out_sub))"
        f" . {_php_str(_CFG_VAL_CLOSE)};"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    out = result.stdout
    start = out.find(_CFG_VAL_OPEN)
    end = out.find(_CFG_VAL_CLOSE)
    if start == -1 or end == -1:
        raise RuntimeError(
            f"collect_localip: no delimited JSON in pfSsh.php output: "
            f"rc={result.returncode} out={out!r} err={result.stderr!r}"
        )
    import json

    payload = json.loads(out[start + len(_CFG_VAL_OPEN) : end])
    pfb_local: set[str] = set(payload["local"])
    pfb_localsub: list[str] = list(payload["localsub"])
    return pfb_local, pfb_localsub


def ip_in(addr: str, pool: set[str] | list[str]) -> bool:
    """By-VALUE membership for IP strings (#723): equal-but-differently-rendered
    forms (:: == ::0) must count as present. Unparseable entries on either side
    never match. Sibling of ip_in_localsub (the CIDR-side counterpart below).
    """
    try:
        target = ipaddress.ip_address(addr)
    except ValueError:
        return False
    for cand in pool:
        try:
            if ipaddress.ip_address(cand) == target:
                return True
        except ValueError:
            continue
    return False


def ip_in_localsub(addr: str, pfb_localsub: list[str]) -> bool:
    """Return True iff ``addr`` falls inside any subnet in ``pfb_localsub``.

    Pure Python mirror of ``pfb_local_ip()`` (``ip_in_subnet()`` in PHP).
    Uses :mod:`ipaddress` so IPv6 normalisation (``::`` == ``::0``) is handled
    correctly.  Only the CIDR-subnet side (``pfb_localsub``) is checked; the
    exact-match side (``pfb_local``) is tested by simple set membership.
    """
    import ipaddress

    try:
        target = ipaddress.ip_address(addr)
    except ValueError:
        return False
    for cidr in pfb_localsub:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            if target in net:
                return True
        except ValueError:
            continue
    return False


def get_lan_ipv4(vm: SmokeVM, *, timeout: float = 30.0) -> str:
    """Return the configured IPv4 address of the LAN interface (or '' if absent).

    Used by the locality smoke test to assert the IPv4 path is unaffected.
    Reads ``interfaces/lan/ipaddr`` from config.xml — the stored address (valid
    for static interfaces; DHCP stores 'dhcp', which is also a usable string for
    the test's assertion that it appears in ``pfb_local``).
    """
    snippet = (
        f"$iface = config_get_path({_php_str('interfaces/lan')}, array());\n"
        f"echo {_php_str(_CFG_VAL_OPEN)}"
        " . ($iface['ipaddr'] ?? '')"
        f" . {_php_str(_CFG_VAL_CLOSE)};"
    )
    result = php_eval(vm, snippet, timeout=timeout)
    out = result.stdout
    start = out.find(_CFG_VAL_OPEN)
    end = out.find(_CFG_VAL_CLOSE)
    if start == -1 or end == -1:
        raise RuntimeError(f"get_lan_ipv4: no delimited value: rc={result.returncode} out={out!r}")
    return out[start + len(_CFG_VAL_OPEN) : end].strip()


def get_live_ipv4(vm: SmokeVM, iface: str = "lan", *, timeout: float = 30.0) -> str:
    """Return the RUNTIME IPv4 of ``iface`` via ``get_interface_ip()`` (or '').

    ``get_interface_ip()`` resolves DHCP/static/alias so it is the authoritative
    live address even when config.xml stores 'dhcp'.
    """
    return _php_read_scalar(
        vm,
        "",
        f"get_interface_ip({_php_str(iface)}) ?: ''",
        timeout=timeout,
    )


def get_lan_ipv6(vm: SmokeVM, *, timeout: float = 60.0) -> str:
    """pfSense's static LAN IPv6 (``interfaces/lan/ipaddrv6``), read live from config.

    Never a constant: ``test_smoke_ipv6_alerts`` swaps this address while it runs. Raises
    unless the stored value is an IPv6 address (``track6``/``dhcp6``/empty give a client
    nothing to query).
    """
    addr = config_get(vm, "interfaces/lan/ipaddrv6", timeout=timeout)
    try:
        ipaddress.IPv6Address(addr)
    except ValueError:
        raise RuntimeError(f"interfaces/lan/ipaddrv6 is not a static IPv6 address: {addr!r}") from None
    return addr


# --------------------------------------------------------------------------- #
# civm IPv6 transport — issue #3392
# --------------------------------------------------------------------------- #


def pick_client_ipv6(ip6_addr_output: str, nic: str, lan_addr: str) -> str:
    """The usable global IPv6 on ``nic`` that lies in the /64 of pfSense's LAN address ``lan_addr``.

    ``ip6_addr_output`` is ``ip -6 -o addr``. SLAAC keeps the previous prefix after a LAN swap, so
    the first global address can sit outside the LAN and hit "Default deny rule IPv6" (#3727).
    """
    lan = ipaddress.ip_network(f"{lan_addr}/64", strict=False)
    for line in ip6_addr_output.splitlines():
        fields = line.split()
        if len(fields) > 3 and fields[1] == nic and fields[2] == "inet6" and "global" in fields:
            if {"tentative", "dadfailed", "deprecated", "temporary"} & set(fields):
                continue
            addr = fields[3].split("/")[0]
            if ipaddress.ip_address(addr) in lan:
                return addr
    raise RuntimeError(
        f"civm NIC {nic} has no usable global IPv6 in {lan} (the /64 of {lan_addr}); "
        f"`ip -6 -o addr`:\n{ip6_addr_output}"
    )


def _client_lan_nic_ipv6(client_vm: SmokeVM, via: str, *, timeout: float = 30.0) -> tuple[str, str]:
    """civm's LAN NIC (the one holding its 192.168.1.x lease) and its usable IPv6 inside ``via``'s /64."""
    res = client_vm.ssh("ip -4 -o addr show | awk '/ 192\\.168\\.1\\./{print $2; exit}'", timeout=timeout)
    nic = res.stdout.strip()
    if res.returncode != 0 or not nic:
        raise RuntimeError(f"civm has no NIC holding 192.168.1.x: rc={res.returncode} {res.stdout!r} {res.stderr!r}")
    res = client_vm.ssh("ip", "-6", "-o", "addr", timeout=timeout)
    try:
        return nic, pick_client_ipv6(res.stdout, nic, via)
    except RuntimeError as exc:
        raise RuntimeError(f"{exc} (rc={res.returncode} stderr={res.stderr!r})") from None


def pin_client_route6(client_vm: SmokeVM, dst: str, via: str, *, timeout: float = 30.0) -> str:
    """Route civm's traffic for ``dst`` via ``via`` out its LAN NIC; return the pinned source.

    A ``/128`` host route sourced from civm's usable address in ``via``'s /64 (see
    :func:`pick_client_ipv6`). Needed for destinations outside the LAN prefix: civm's MGMT NIC can
    carry an IPv6 default route too, so such a probe may otherwise leave through QEMU user
    networking instead of pfSense. The route's ``src`` fixes which LAN address pfSense sees. Undo
    with :func:`unpin_client_route6`.

    Linux skips a route whose gateway's neighbor entry is FAILED and takes the default route, with any
    source. ``via`` is FAILED when civm asked for it while a test had replaced pfSense's LAN address, and
    nothing resets that when the address is back. So the entry is dropped here: the next packet asks for
    ``via`` again (#6429).
    """
    nic, src = _client_lan_nic_ipv6(client_vm, via, timeout=timeout)
    res = client_vm.ssh(
        f"ip -6 neigh flush to {via} dev {nic} && ip -6 route replace {dst}/128 via {via} dev {nic} src {src}",
        timeout=timeout,
    )
    if res.returncode != 0:
        raise RuntimeError(f"pinning {dst} via {via} dev {nic} src {src} failed: rc={res.returncode} {res.stderr!r}")
    return src


def unpin_client_route6(client_vm: SmokeVM, dst: str, *, timeout: float = 30.0) -> None:
    """Remove the civm host route :func:`pin_client_route6` installed for ``dst``."""
    res = client_vm.ssh("ip", "-6", "route", "del", f"{dst}/128", timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError(f"unpinning {dst} failed: rc={res.returncode} {res.stderr!r}")
