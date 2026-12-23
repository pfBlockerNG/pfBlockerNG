"""Which loaded pf rules the filter-log daemon lists as pfBlockerNG's, on a real pfSense ruleset.

``pfb_filterrules()`` reads ``pfctl -vvsr`` and maps each rule's tracker id to the table name the
IP logs and the Alerts page show. A rule is pfBlockerNG's through a table whose name starts with
``pfB_`` in that exact case.

This module builds one ruleset holding every kind of table pfBlockerNG creates: Deny (IPv4 and
IPv6), Permit and Match feed aliases, a GeoIP continent alias, the Deny aggregate alias (used in
a rule of the admin's own, since an aggregate has no rule of its own) and ``pfB_DNSBL_VIPs`` (the
DNSBL Ping and Permit rules once an IPv6 VIP is set and a DNSBL list answers with the VIP). It
adds two rules of the admin's own: one over a feed alias, and one that names the admin's alias
``pfb_mylist`` before a feed alias.

The rule map the package builds from that ruleset is compared with the map read the previous way
(the name found by a case-insensitive search) and the exact-case way: every rule keeps its entry,
and only the rule that names ``pfb_mylist`` first changes, to the feed alias.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass

import pytest

from . import helpers as h
from .conftest import SmokeVM, _StubDnsServer

pytestmark = pytest.mark.smoke

DENY4 = h.IpCase(aliasname="rmapdeny", feed_url="", header="rmapdeny", action="Deny_Both")
ADMIN_ALIAS = "pfb_mylist"
ADMIN_ALIAS_ADDR = "192.0.2.250"
TRACKER_OWN_RULE = "1790000101"
TRACKER_MIXED_RULE = "1790000102"
TRACKER_AGG_RULE = "1790000103"
AGG = h.aggregate_table("Deny", "v4")
GEOIP_V4 = "pfB_NAmerica_v4"


@dataclass(frozen=True)
class Ruleset:
    rules: list[str]  # `pfctl -vvsr` lines
    names: dict[str, str]  # tracker id -> table name, as pfb_filterrules() lists them


_OPEN = "<<<RULEMAP>>>"
_CLOSE = "<<<RULEMAPEND>>>"


def _ip_cases(vm: SmokeVM) -> list[h.IpCase]:
    deny4 = h.write_local_feed(vm, "rmap_deny4.txt", "198.51.100.31\n")
    deny6 = h.write_local_feed(vm, "rmap_deny6.txt", "2001:db8:31::1\n")
    permit = h.write_local_feed(vm, "rmap_permit.txt", "198.51.100.32\n")
    match = h.write_local_feed(vm, "rmap_match.txt", "198.51.100.33\n")
    return [
        h.IpCase(aliasname=DENY4.aliasname, feed_url=deny4, header="rmapdeny", action="Deny_Both"),
        h.IpCase(aliasname="rmapdeny", feed_url=deny6, header="rmapdeny6", action="Deny_Both", family="v6"),
        h.IpCase(aliasname="rmappermit", feed_url=permit, header="rmappermit", action="Permit_Outbound"),
        h.IpCase(aliasname="rmapmatch", feed_url=match, header="rmapmatch", action="Match_Both"),
    ]


def _admin_rules_php(*, remove: bool) -> str:
    """Add (or remove) the admin's own alias and rules, keyed by their tracker ids."""
    trackers = ", ".join(h._php_str(t) for t in (TRACKER_OWN_RULE, TRACKER_MIXED_RULE, TRACKER_AGG_RULE))
    keep = (
        "$rules = array_values(array_filter(config_get_path('filter/rule', array()),"
        f" fn ($r) => !in_array((string) ($r['tracker'] ?? ''), array({trackers}), TRUE)));\n"
        "$aliases = array_values(array_filter(config_get_path('aliases/alias', array()),"
        f" fn ($a) => ($a['name'] ?? '') !== {h._php_str(ADMIN_ALIAS)}));\n"
    )
    if remove:
        add = ""
    else:
        rule = (
            "fn ($t, $src, $dst, $descr) => array('type' => 'block', 'interface' => 'wan', 'ipprotocol' => 'inet',"
            " 'tracker' => $t, 'log' => '', 'descr' => $descr,"
            " 'source' => $src === '' ? array('any' => '') : array('address' => $src),"
            " 'destination' => $dst === '' ? array('any' => '') : array('address' => $dst))"
        )
        add = (
            f"$aliases[] = array('name' => {h._php_str(ADMIN_ALIAS)}, 'type' => 'host',"
            f" 'address' => {h._php_str(ADMIN_ALIAS_ADDR)}, 'descr' => 'admin list', 'detail' => '');\n"
            f"$mk = {rule};\n"
            f"$rules[] = $mk({h._php_str(TRACKER_OWN_RULE)}, {h._php_str(DENY4.alias)}, '',"
            " 'admin rule over a feed alias');\n"
            f"$rules[] = $mk({h._php_str(TRACKER_MIXED_RULE)}, {h._php_str(ADMIN_ALIAS)}, {h._php_str(DENY4.alias)},"
            " 'admin rule, own alias first');\n"
            f"$rules[] = $mk({h._php_str(TRACKER_AGG_RULE)}, {h._php_str(AGG)}, '', 'admin rule over the aggregate');\n"
        )
    return (
        keep
        + add
        + "config_set_path('aliases/alias', $aliases);\n"
        + "config_set_path('filter/rule', $rules);\n"
        + "write_config('pfBlockerNG smoke: admin rules for the rule map');\n"
        + "echo 'OK';"
    )


def _dnsbl_vip_list(vm: SmokeVM) -> h.DnsblCase:
    """A DNSBL list that answers with the VIP: without one the VIP is not served and its rules are not written."""
    feed = h.write_local_feed(vm, "rmap_dnsbl.txt", f"{h.unique_domain('rmapdnsbl')}\n")
    return h.DnsblCase(aliasname="rmapdnsbl", feed_url=feed, header="rmapdnsbl", mode=h.DnsblMode.VIP)


def _set_dnsbl_rule(vm: SmokeVM, on: bool) -> None:
    settings = {"pfb_dnsbl_rule": "on" if on else "", "dnsbl_allow_int": "lan" if on else ""}
    assigns = "".join(f"$d[{h._php_str(k)}] = {h._php_str(v)};\n" for k, v in settings.items())
    result = h.php_eval(
        vm,
        f"$d = config_get_path({h._php_str(h.CFG_DNSBL_SETTINGS)}, array());\n{assigns}"
        f"config_set_path({h._php_str(h.CFG_DNSBL_SETTINGS)}, $d);\n"
        "write_config('pfBlockerNG smoke: DNSBL VIP rules');\necho 'OK';",
    )
    assert result.returncode == 0 and "OK" in result.stdout, f"DNSBL rule settings: {result.stdout!r} {result.stderr!r}"


@pytest.fixture(scope="module")
def ruleset(smoke_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[Ruleset]:  # noqa: ARG001
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    vm = smoke_vm
    h.deploy(vm)
    h.ensure_dnsbl_vip(vm)
    h.use_system_dns_upstream(vm)
    try:
        h.set_package_enabled(vm, True)
        h.set_dnsbl_enabled(vm, True)
        h.inject(vm, _dnsbl_vip_list(vm))
        h.set_dnsbl_vip6(vm, True)
        _set_dnsbl_rule(vm, True)
        h.seed_geoip_dataset(vm)
        h.set_ip_continent(vm, "North America", action="Deny_Both", countries4="US", countries6="US")
        h.inject_ip_lists(vm, _ip_cases(vm))
        h.set_aggregate_types(vm, ["Deny"])
        h.reload(vm, "update")
        result = h.php_eval(vm, _admin_rules_php(remove=False))
        assert result.returncode == 0 and "OK" in result.stdout, f"admin rules: {result.stdout!r} {result.stderr!r}"
        h.apply_filter_sync(vm, timeout=180)

        rules = vm.ssh("/sbin/pfctl -vvsr", timeout=60)
        assert rules.returncode == 0, f"pfctl -vvsr: {rules.stderr!r}"
        mapped = h.php_eval(
            vm,
            "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\npfb_global();\n"
            f"echo {h._php_str(_OPEN)} . json_encode(@pfb_filterrules()) . {h._php_str(_CLOSE)};",
        )
        body = re.search(re.escape(_OPEN) + r"(.*?)" + re.escape(_CLOSE), mapped.stdout, re.DOTALL)
        assert body, f"pfb_filterrules() gave no map: {mapped.stdout[-2000:]!r} {mapped.stderr!r}"
        parsed = json.loads(body.group(1))
        names = {tracker: entry["name"] for tracker, entry in parsed.items() if tracker.isdigit()}
        yield Ruleset(rules=rules.stdout.splitlines(), names=names)
    finally:
        h.php_eval(vm, _admin_rules_php(remove=True))
        h.inject_ip_lists(vm, [])
        h.set_aggregate_types(vm, [])
        h.set_ip_continent(vm, "North America", action="Disabled")
        _set_dnsbl_rule(vm, False)
        h.set_dnsbl_vip6(vm, False)
        h.php_eval(
            vm,
            f"config_set_path({h._php_str(h.CFG_DNSBL_LISTS)}, array());\n"
            "write_config('pfBlockerNG smoke: no DNSBL lists');\necho 'OK';",
        )
        h.clear_dnsbl_settings(vm)
        h.teardown_geoip_dataset(vm)
        try:
            h.reload(vm, "update")
        except Exception as exc:  # noqa: BLE001 -- teardown cleanup, never mask the test result
            print(f"[smoke] rule-map teardown reload failed (non-fatal): {exc}")


_TRACKER = re.compile(r"ridentifier (\d+)")


def _read_map(lines: list[str], exact_case: bool) -> dict[str, str]:
    """Tracker id -> table name for every block/pass/match rule with a ' <pfB_' table, read either way."""
    names: dict[str, str] = {}
    for line in lines:
        words = line.split(" ")
        tracker = _TRACKER.search(line)
        if not line.startswith("@") or len(words) < 2 or words[1] not in ("block", "pass", "match") or not tracker:
            continue
        if " <pfB_" not in line:
            continue
        start = line.index(" <pfB_") + 2 if exact_case else line.lower().index("<pfb_") + 1
        names[tracker.group(1)] = line[start:].split(":", 1)[0]
    return names


def test_every_kind_of_pfblockerng_table_is_in_the_ruleset(ruleset: Ruleset) -> None:
    """Precondition: the ruleset holds a rule over each kind of table, and the admin's two rules."""
    names = set(_read_map(ruleset.rules, exact_case=True).values())
    for table in (
        DENY4.alias,
        "pfB_rmapdeny_v6",
        "pfB_rmappermit_v4",
        "pfB_rmapmatch_v4",
        GEOIP_V4,
        AGG,
        "pfB_DNSBL_VIPs",
    ):
        assert table in names, f"no loaded rule uses {table}: {sorted(names)}"
    trackers = _read_map(ruleset.rules, exact_case=True)
    for tracker in (TRACKER_OWN_RULE, TRACKER_MIXED_RULE, TRACKER_AGG_RULE):
        assert tracker in trackers, f"admin rule {tracker} is not loaded: {sorted(trackers)}"


def test_the_rule_map_changes_only_for_the_rule_naming_another_case_table_first(ruleset: Ruleset) -> None:
    """Every pfBlockerNG rule keeps its table; the mixed rule now names the feed alias."""
    lines = ruleset.rules
    before = _read_map(lines, exact_case=False)
    after = _read_map(lines, exact_case=True)
    package = ruleset.names

    assert before[TRACKER_MIXED_RULE] == ADMIN_ALIAS, (
        f"previous reading of the mixed rule: {before[TRACKER_MIXED_RULE]!r}"
    )
    assert package[TRACKER_MIXED_RULE] == DENY4.alias, f"mixed rule is listed as {package.get(TRACKER_MIXED_RULE)!r}"
    assert package == after, f"package rule map differs from the exact-case reading: {package} != {after}"
    changed = {t for t in before if before[t] != after.get(t)} | (set(after) - set(before))
    assert changed == {TRACKER_MIXED_RULE}, f"rules whose entry changed: {sorted(changed)}"
