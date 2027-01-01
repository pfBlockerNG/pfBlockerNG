"""ADR-07 — the ABP DNSBL smoke matrix (live pfSense VM).

Proves the **full Adblock-Plus DNS decision logic** (``@@`` exceptions, cross-feed
``@@``, deep-anchor subdomain coverage (#718), ``$important`` / ``$badfilter``
precedence, regex block/allow + admitted count, whitelist sovereignty, the
opt-in regex static cap, and CNAME-chain validation incl. a deep (3-label) target
whose long label is INTERIOR to the wire format (#717)) holds END-TO-END on
a real resolver — what the pure ADR-07 unit oracle (``tests/test_adr07_*``) cannot:
it models ``decide()`` in Python, but only a live Unbound + ``pfb_unbound.py`` loader
proves the manifest build + matcher agree with that model on the box.

DESELECTED from the default ``python -m pytest`` (``--ignore=tests/smoke`` in
pyproject.toml). Run only by the smoke workflow::

    python -m pytest tests/smoke -m smoke --override-ini="addopts="

ABP feed delivery (see ``helpers.abp_feed`` / ``write_local_feed``): ADR-62 retired
PHP's feed-level ``[Adblock Plus 2.0]`` header sniff — there is no more whole-feed
``format_hint='abp'`` tag. Every feed is tagged ``'plain'``; a PER-LINE predicate
(``pfb_dnsbl_is_abp_rule_line()``, mirrored in Python's per-line routing) captures
``||``/``@@``/``/regex/``/element-hiding shapes verbatim wherever they occur and
routes them to the Python ABP parser (``parse_abp``); the ``[Adblock Plus 2.0]``
header line itself is now just an ordinary skippable bracket-wrapped control line.
Detection is still CONTENT-based (per-line, not per-feed), so each DNSBL row's
``format`` stays ``auto``.

Every expected answer is pinned to the REAL semantics in
``src/usr/local/pkg/pfblockerng/pfb_unbound.py`` (verified against source):

* ``||domain^`` / ``@@||domain^`` / hosts / bare-domain are **wildcard** rules —
  they cover the domain AND its subdomains (``parse_abp`` ``wildcard=True``,
  pfb_unbound.py:2161/2186/2206); a block lands in zoneDB (suffix match).
* The precedence (``PRIO_*``): feed-block **1**,
  feed-allow **2**, feed-block+``$important`` **3**, feed-allow+``$important`` **4**,
  the block of a setting **5**, user-block **7**, user-allow **8**. A matched block STANDS iff
  ``block_band > allow_band`` (``_resolve_numeric_allow`` returns
  ``allow_band >= block_band`` == "resolves"). Loading any feed ``@@`` / feed regex /
  ``$important`` sets ``important_rules=True`` so the numeric branch runs.
* Block SHAPE is unchanged from ADR-04: per-list ``logging='enabled'`` →
  ``log_type='1'`` → NOERROR + DNSBL VIP; a **regex** block forces ``log_type='1'``
  (null) at pfb_unbound.py:3545. NXDOMAIN is NEVER an ABP feed-match shape.
* The DNSBL_Regex alias count (``dnsbl.regex`` of Core's ``GetDNSStatus``) is
  ``len(regexDB)+len(allowRegexDB)+len(userRegexDB)+len(userAllowRegexDB)`` and the patterns that only
  Group Policies block by, AFTER the static cap drops over-cap patterns — the **admitted** count
  (``regexes()`` in pfb_unbound.go), which shrinks by design with the cap on.

HERMETIC PROBE NOTE (load-bearing, inherited from the ADR-04 matrix): during the
per-case probe ``CaseContext`` blocks the runner's egress, so a name that is NOT
blocked needs either a control Host-Override (``control_local_data``) or an
``h.unblock_egress()`` call to reach the controlled stub upstream (``STUB_DNS_A``);
otherwise it would hang. A host override is served as ``local-data`` BEFORE the
python module runs, so it would SHADOW a block on that same name — a "resolves"
expectation whose name could plausibly be block-shadowed by its own case therefore
unblocks egress and asserts the stub sentinel instead (#582); the rest keep the
control-record + control-IP pattern. Every "resolves" expectation asserts an exact
answer (a control IP or the stub sentinel) — never a loose "not blocked".

These need the booted ``smoke_vm`` fixture, the branch ``.pkg`` (``SMOKE_PKG``),
and the smoke deps; without them they skip cleanly.

Items the harness does NOT automate (run by hand on a live box — see ADR.md
"Live smoke"): the runtime slow-match warning (the trip is CPU-bound and flaky
in CI), the ABP×DNSBL-TLD live mode, and the async DNSBL-IP table populate (the
ADR-04 matrix already defers ``test_dnsblip_dual_stack_partition`` for the same
reason).
"""

from __future__ import annotations

import base64
import os
import uuid
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import STUB_DNS_A, SmokeVM, _MockFeedServer, _StubDnsServer

pytestmark = pytest.mark.smoke

# TEST-NET-2 (RFC 5737) control answers for names a case expects to RESOLVE.
PASS_IP = "198.51.100.60"
PASS_IP2 = "198.51.100.61"


@pytest.fixture(scope="module")
def deployed_vm(smoke_vm: SmokeVM, client_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[SmokeVM]:
    """Deploy the branch .pkg once for the ABP matrix (mirrors the ADR-04 matrix).

    Egress is managed per-case by ``CaseContext``; the DNSBL VIP is injected once
    (DNSBL force-disables itself without one). pfSense forwards to the runner-side mock
    via its real System-DNS path (``use_system_dns_upstream``: System DNS = the SLIRP
    host alias 192.168.89.2, which libslirp NATs to the runner-loopback mock) so a not-blocked name resolves to
    a known answer AND is recorded on the mock. A full guest snapshot is collected on
    teardown for the workflow to upload.
    """
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    h.use_system_dns_upstream(smoke_vm)
    h.assert_link_health(client_vm, smoke_vm, control_name=h.unique_domain())
    try:
        yield smoke_vm
    finally:
        h.unblock_egress()
        # MODULE ISOLATION: this module enables non-default DNSBL settings (pfb_regex +
        # pfb_regex_list, pfb_regex_cap, pfb_cname, TLD Blacklist, IDN Blocking) via
        # user_regex/regex_cap/cname_validation cases and the precedence case.
        # inject() MERGES into the DNSBL-settings node and reset() does NOT clear it,
        # so a leftover (e.g. pfb_regex=on) would keep rebuilding DNSBL_Regex and flipping
        # PFB_DNSBL_CHANGED on a LATER module's reloads (e.g. the hooks module's changed-list
        # assertions). Delete the node so the next module starts from the default state.
        # (Best-effort: never mask the test outcome with a teardown error.)
        try:
            h.clear_dnsbl_settings(smoke_vm)
        except Exception as cleanup_exc:  # noqa: BLE001
            print(f"[smoke] clear_dnsbl_settings failed on ABP teardown (suppressed): {cleanup_exc!r}")
        h.collect_host_diagnostics(smoke_vm)


# --------------------------------------------------------------------------- #
# 1) @@ exception un-blocks (same feed) — checklist "`@@` exception un-blocks"
# --------------------------------------------------------------------------- #


def test_abp_exception_unblocks(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """An ABP feed that blocks ``||base^`` and exempts ``@@||good.base^``:
    ``good.base`` resolves; ``base`` and a non-exempt subdomain stay null-blocked.

    ``||base^`` is a wildcard block (zoneDB suffix; covers base + subdomains).
    ``@@||good.base^`` is a wildcard feed-allow (band 2). For ``good.base``:
    block_band 1, allow_band 2 → ``1 > 2`` false → allow wins → resolves via the
    controlled stub upstream. For ``base`` / ``bad.base``: no allow match → block
    stands → VIP. Loading the feed ``@@`` sets ``important_rules`` so the numeric
    branch runs. NOTE: no ``control_local_data`` override on ``good`` — it would be
    served as local-data BEFORE the python module and mask a broken exception as a
    pass (#582); egress is unblocked for the whole body (the VIP probes are served
    locally regardless).
    """
    base = h.unique_domain("abpexc")
    good = f"good.{base}"
    bad = f"bad.{base}"
    body = h.abp_feed(f"||{base}^", f"@@||{good}^")
    feed_url = h.write_local_feed(deployed_vm, "smoke_abp_exc.txt", body)
    spec = h.DnsblCase(
        aliasname="smokeabpexc",
        feed_url=feed_url,
        header="smokeabpexc",
    )
    with h.CaseContext(deployed_vm, spec):
        h.unblock_egress()
        ans_base = h.dns_probe_client(client_vm, base, "A")
        assert h.is_null_ip(ans_base), f"{base} expected a null block, got {ans_base}"
        ans_bad = h.dns_probe_client(client_vm, bad, "A")
        assert h.is_null_ip(ans_bad), f"{bad} (non-exempt subdomain) expected a null block, got {ans_bad}"
        ans_good = h.dns_probe_client(client_vm, good, "A")
        assert h.resolves_to(ans_good, STUB_DNS_A), f"exempted {good} should resolve via stub, got {ans_good}"
        assert not h.is_null_ip(ans_good), f"exempted {good} wrongly null-blocked: {ans_good}"


# --------------------------------------------------------------------------- #
# 1a) An asterisk in the name, of a block and of an exception (#6796)
# --------------------------------------------------------------------------- #


def test_abp_asterisk_in_the_name(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """``||ads*.base^`` blocks those names and the ones below; ``@@||ads9*.base^`` exempts its own."""
    base = h.unique_domain("abpmask")
    body = h.abp_feed(f"||ads*.{base}^", f"@@||ads9*.{base}^")
    feed_url = h.write_local_feed(deployed_vm, "smoke_abp_mask.txt", body)
    with h.CaseContext(deployed_vm, h.DnsblCase(aliasname="smokeabpmask", feed_url=feed_url, header="smokeabpmask")):
        h.unblock_egress()
        for name in (f"ads1.{base}", f"x.ads2.{base}"):
            answer = h.dns_probe_client(client_vm, name, "A")
            assert h.is_null_ip(answer), f"{name} expected a null block, got {answer}"
        for name in (f"ads91.{base}", f"other.{base}"):
            answer = h.dns_probe_client(client_vm, name, "A")
            assert h.resolves_to(answer, STUB_DNS_A), f"{name} should resolve via stub, got {answer}"


# --------------------------------------------------------------------------- #
# 1b) Deep anchor — ||host^ covers subdomains at ANY anchor depth (#718)
# --------------------------------------------------------------------------- #


def test_abp_deep_anchor_blocks_subdomains(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """A ≥3-label ABP anchor ``||ads.base^`` blocks its own subdomains (#718).

    ``||host^`` covers the host AND all its subdomains regardless of
    registrable-parent depth: the anchor emits a wildcard ZONE keyed at itself
    (reconcile no longer demotes a deeper-than-registrable anchor to an exact
    entry). Scenario: Given a feed anchoring ``ads.<base>``, When the client
    queries the unlisted parent, the anchor apex, and a subdomain of the anchor,
    Then the parent resolves (block scoped to the anchor) while apex AND
    subdomain are null-blocked.
    """
    base = h.unique_domain("abpdeep")
    anchor = f"ads.{base}"  # 3-label anchor -- deeper than the registrable parent
    deep = f"deep.{anchor}"  # subdomain of the anchor
    body = h.abp_feed(f"||{anchor}^")
    feed_url = h.write_local_feed(deployed_vm, "smoke_abp_deep.txt", body)
    spec = h.DnsblCase(
        aliasname="smokeabpdeep",
        feed_url=feed_url,
        header="smokeabpdeep",
        control_local_data={base: {"A": PASS_IP}},
    )
    with h.CaseContext(deployed_vm, spec):
        # Given: the unlisted parent still resolves -- proves the zone is keyed at
        # the anchor, not lifted/widened to the registrable parent.
        ans_base = h.dns_probe_client(client_vm, base, "A")
        assert h.resolves_to(ans_base, PASS_IP), f"unlisted parent {base} should resolve to {PASS_IP}, got {ans_base}"
        # Then: the anchor apex and its subdomain are both null-blocked.
        ans_anchor = h.dns_probe_client(client_vm, anchor, "A")
        assert h.is_null_ip(ans_anchor), f"anchor {anchor} expected a null block, got {ans_anchor}"
        ans_deep = h.dns_probe_client(client_vm, deep, "A")
        assert h.is_null_ip(ans_deep), f"{deep} (subdomain of deep anchor) expected a null block, got {ans_deep}"


# --------------------------------------------------------------------------- #
# 2) Cross-feed @@ — an exception in feed B un-blocks a block in feed A
# --------------------------------------------------------------------------- #


def test_abp_cross_feed_exception(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """Feed A blocks ``||base^``; feed B exempts ``@@||base^`` → ``base`` resolves.

    The two feeds are two ROWS of ONE DNSBL group (each row's ``||``/``@@`` lines
    captured per-line, independently); the Python build MERGES their rules. Cross-feed global ``@@`` is
    intended ABP semantics (ADR.md): feed-allow band 2 ≥ feed-block band 1 → resolves
    via the controlled stub upstream. NOTE: no ``control_local_data`` override — it
    would be served as local-data BEFORE the python module and mask a broken
    cross-feed merge as a pass (#582); egress is unblocked so the probe reaches the
    stub for real.
    """
    base = h.unique_domain("abpxfeed")
    feed_a = h.write_local_feed(deployed_vm, "smoke_abp_xfeed_a.txt", h.abp_feed(f"||{base}^"))
    feed_b = h.write_local_feed(deployed_vm, "smoke_abp_xfeed_b.txt", h.abp_feed(f"@@||{base}^"))
    spec = h.DnsblCase(
        aliasname="smokeabpxf",
        feed_url=feed_a,
        header="smokeabpxfa",
        extra_rows=[("smokeabpxfb", feed_b)],
    )
    with h.CaseContext(deployed_vm, spec):
        h.unblock_egress()
        ans = h.dns_probe_client(client_vm, base, "A")
        assert h.resolves_to(ans, STUB_DNS_A), f"cross-feed @@ should un-block {base} via stub, got {ans}"
        assert not h.is_null_ip(ans), f"{base} wrongly null-blocked despite cross-feed @@: {ans}"


# --------------------------------------------------------------------------- #
# 3) $important / $badfilter precedence
# --------------------------------------------------------------------------- #


def test_abp_important_block_beats_feed_allow(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """Feed ``||x^$important`` (band 3) beats a feed ``@@||x^`` (band 2): x stays blocked.

    block_band 3 > allow_band 2 → block wins → VIP. (The ``@@`` makes the numeric
    branch run; ``$important`` is what raises the block above the feed allow.)
    """
    x = h.unique_domain("abpimp")
    body = h.abp_feed(f"||{x}^$important", f"@@||{x}^")
    feed_url = h.write_local_feed(deployed_vm, "smoke_abp_important.txt", body)
    spec = h.DnsblCase(aliasname="smokeabpimp", feed_url=feed_url, header="smokeabpimp")
    with h.CaseContext(deployed_vm, spec):
        ans = h.dns_probe_client(client_vm, x, "A")
        assert h.is_null_ip(ans), f"{x}: $important block must beat feed @@ (null), got {ans}"


def test_abp_badfilter_prunes_feed_block(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """Feed ``||y^$badfilter`` prunes the matching feed ``||y^`` → y resolves.

    ``$badfilter`` removes every FEED rule with the matching signature (``(y, ())``),
    including the badfilter rule itself — so y has no surviving block and resolves
    via the controlled stub upstream. Sovereignty caveat is covered separately: a
    user rule's signature is NOT pruned. NOTE: no ``control_local_data`` override —
    it would be served as local-data BEFORE the python module and mask a broken
    prune as a pass (#582); egress is unblocked so the probe reaches the stub for
    real.
    """
    y = h.unique_domain("abpbad")
    body = h.abp_feed(f"||{y}^", f"||{y}^$badfilter")
    feed_url = h.write_local_feed(deployed_vm, "smoke_abp_badfilter.txt", body)
    spec = h.DnsblCase(
        aliasname="smokeabpbad",
        feed_url=feed_url,
        header="smokeabpbad",
    )
    with h.CaseContext(deployed_vm, spec):
        h.unblock_egress()
        ans = h.dns_probe_client(client_vm, y, "A")
        assert h.resolves_to(ans, STUB_DNS_A), f"$badfilter should prune the block on {y} via stub, got {ans}"
        assert not h.is_null_ip(ans), f"{y} wrongly null-blocked despite $badfilter: {ans}"


# --------------------------------------------------------------------------- #
# 4) Regex — block + @@ allow (irreducible) and the admitted count
# --------------------------------------------------------------------------- #


def test_abp_regex_block_and_allow(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """An ABP feed regex blocks a matching name; an ``@@/re/`` allow un-blocks an
    also-matching name.

    Block ``/badword/`` (irreducible substring regex → compiled into regexDB, band 1,
    forced ``log_type='1'`` → VIP). Allow ``@@/goodword/`` (allowRegexDB, band 2). A
    name carrying ONLY ``badword`` is null-blocked; a name carrying BOTH matches the
    allow (band 2 ≥ block band 1) → resolves via the controlled stub upstream. NOTE:
    no ``control_local_data`` override on ``unblocked`` — it would be served as
    local-data BEFORE the python module and mask a broken allow-regex as a pass
    (#582); egress is unblocked for the whole body (the VIP block probe is served
    locally regardless).
    """
    uid = h.unique_domain("abprx").split(".", 1)[0]  # the uuid label only
    blocked = f"xbadwordx-{uid}.com"
    unblocked = f"goodwordbadword-{uid}.com"
    body = h.abp_feed("/badword/", "@@/goodword/")
    feed_url = h.write_local_feed(deployed_vm, "smoke_abp_regex.txt", body)
    spec = h.DnsblCase(
        aliasname="smokeabprx",
        feed_url=feed_url,
        header="smokeabprx",
    )
    with h.CaseContext(deployed_vm, spec):
        h.unblock_egress()
        ans_block = h.dns_probe_client(client_vm, blocked, "A")
        assert h.is_null_ip(ans_block), f"regex-matched {blocked} expected VIP, got {ans_block}"
        ans_allow = h.dns_probe_client(client_vm, unblocked, "A")
        assert h.resolves_to(ans_allow, STUB_DNS_A), f"@@ regex should un-block {unblocked} via stub, got {ans_allow}"


@pytest.mark.timeout(90)  # two CaseContext reload cycles; the second changes a module setting (pfb_regex_cap),
# which pfB-DNS takes on its next 10 s poll of Core.
def test_abp_regex_admitted_count(deployed_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """The DNSBL_Regex count reflects ADMITTED regex; the length cap (opt-in) shrinks it.

    Two regex patterns of a feed — one short benign (``ads[0-9]+``), one long-but-benign
    (a >200-char literal alternation, structurally safe). With the opt-in length cap
    OFF both are admitted (count 2); with it ON the over-length pattern is dropped at
    load (count 1). A pattern RE2 does not compile would be dropped regardless of
    the cap — that UNCONDITIONAL drop is asserted separately in ``test_abp_re2_refused_regex_dropped``;
    here the long-but-benign pattern proves the LENGTH ceiling stays gated. (allowRegexDB
    is empty here, so the count is purely regexDB.)
    """
    domain = h.unique_domain("abpcnt")
    # A long pattern RE2 compiles: a long concatenation of literal labels with a single
    # optional group, over the 200-char length ceiling -- so only the opt-in LENGTH cap
    # can drop it.
    long_benign = r"^(sub)?" + "verylongsubdomainlabel" * 10 + r"\.example\.com$"
    assert len(long_benign) > 200
    feed_url = h.write_local_feed(
        deployed_vm, "smoke_abp_cnt.txt", h.abp_feed(f"||{domain}^", r"/ads[0-9]+/", f"/{long_benign}/")
    )

    spec_off = h.DnsblCase(aliasname="smokeabpcnt", feed_url=feed_url, header="smokeabpcnt", mode=h.DnsblMode.NULL_LOG)
    with h.CaseContext(deployed_vm, spec_off):
        n_off = h.regex_admitted_count(deployed_vm)
    assert n_off == 2, f"cap OFF: both regex admitted (length cap not enforced), expected 2, got {n_off!r}"

    spec_on = h.DnsblCase(
        aliasname="smokeabpcnt",
        feed_url=feed_url,
        header="smokeabpcnt",
        regex_cap=True,
    )
    with h.CaseContext(deployed_vm, spec_on):
        n_on = h.regex_admitted_count(deployed_vm)
    assert n_on == 1, f"cap ON: over-length pattern dropped at load, expected admitted 1, got {n_on!r}"
    assert n_on < n_off, f"cap must shrink the admitted count: off={n_off} on={n_on}"


def _store_policy_of_group(vm: SmokeVM, group: str) -> None:
    """Store one Group Policy that is on and blocks by the DNSBL group ``group``, which only it uses."""
    result = h.php_eval(
        vm,
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n"
        # As the page's administrator: PfbConfig::write() refuses a caller without a web session
        "if (!function_exists('isAllowedPage')) { function isAllowedPage($page) { return TRUE; } }\n"
        "$no = pfb_policy_user_group_save(['name' => 'Kids', 'networks' => '192.0.2.0/24']);\n"
        f"{h.baseline_without_group_php(group)}\n"
        "$group = array_column(pfb_core_policy_clients_settings()['userGroups'], 'id', 'name')['Kids'] ?? '';\n"
        "$post = ['name' => 'Kids', 'enabled' => 'on', 'userGroups' => [$group], 'top1mCount' => '1000',\n"
        f"    'blockResponse' => 'null', 'logBlocks' => 'on', 'dnsblGroups' => ['{group}']]\n"
        "    + array_fill_keys(array_keys(pfb_policy_features()), 'fallthrough');\n"
        "$no = array_merge($no, pfb_policy_save($post));\n"
        "echo $no ? 'REFUSED ' . implode('; ', $no) : 'STORED';",
    )
    assert "STORED" in result.stdout, f"the policy is not stored: {result.stdout!r} {result.stderr!r}"


def test_a_group_policys_regexes_are_in_the_first_updates_count(
    deployed_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """The DNSBL_Regex row counts the regexes of a Group Policy's own group from the Update that builds them (#5667).

    Baseline's feed has one regex and the policy's two. The statistics are saved before pfB-DNS loads the new snapshot,
    so the row written by this Update shows that Core counted the snapshot it built, not the one pfB-DNS still served.
    """
    feed_url = h.write_local_feed(
        deployed_vm, "smoke_abp_policy.txt", f"||{h.unique_domain('abppolicy')}^\n/^base[0-9]+\\./\n"
    )
    spec = h.DnsblCase(aliasname="smokeabppolicy", feed_url=feed_url, header="smokeabppolicy")
    kids_url = h.write_local_feed(
        deployed_vm, "smoke_abp_kids.txt", f"||{h.unique_domain('abpkids')}^\n/^kids[0-9]+\\./\n/^games[0-9]+\\./\n"
    )
    kids = h.DnsblCase(aliasname="smokeabpkids", feed_url=kids_url, header="smokeabpkids")
    h.clear_dnsbl_settings(deployed_vm)
    h.unblock_egress()
    try:
        # It replaces the DNSBL settings, so the policy is stored after it
        h.inject_dnsbl_lists(deployed_vm, [(spec, "Deny"), (kids, "Deny")])
        _store_policy_of_group(deployed_vm, "smokeabpkids")
        before = h.regex_admitted_count(deployed_vm)
        assert before != 3, "pfB-DNS serves 3 regexes before the Update, so the count after it would prove nothing"
        h.reload(deployed_vm, "updatednsbl", data_path=True)
        reply = h.core_call(deployed_vm, "GetDNSBLStats")
        loaded = h.regex_admitted_count(deployed_vm)
    finally:
        h.clear_dnsbl_settings(deployed_vm)
        h.reset(deployed_vm)
    assert reply["status"] == 200, reply
    rows = {row["groupname"]: row for row in reply["body"]["groups"]}
    assert int(rows["DNSBL_Regex"]["entries"]) == 3, rows["DNSBL_Regex"]
    assert loaded == 3, f"pfB-DNS loaded {loaded!r} regexes once the Update ended"


def test_abp_re2_refused_regex_dropped(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """A feed's regex RE2 does not compile is dropped at load with the length cap OFF (#4322).

    The decider serves every pattern RE2 compiles, independent of the opt-in "Limit Regex Length
    to 200 Characters" setting: a lookahead (``(?=x)evil``, which RE2 refuses) is never compiled
    into the regexDB, while ``ads[0-9]+`` and the nested quantifier ``(a+)+evil`` (linear-time in
    RE2, refused only by the retired Python gate) are served. The count alone (``n == 2``) can't
    tell WHICH patterns survived, so a DNS probe per served pattern (each null-blocked) closes
    that gap (#582).
    """
    domain = h.unique_domain("abpcat")
    feed_url = h.write_local_feed(
        deployed_vm,
        "smoke_abp_cat.txt",
        h.abp_feed(f"||{domain}^", r"/ads[0-9]+/", r"/(a+)+evil/", r"/(?=x)evil/"),
    )
    uid = h.unique_domain("abpcatrx").split(".", 1)[0]  # the uuid label only
    ads_hit = f"ads1-{uid}.com"  # matches the ads[0-9]+ pattern only
    nested_hit = f"aaevil-{uid}.com"  # matches the (a+)+evil pattern only

    spec = h.DnsblCase(aliasname="smokeabpcat", feed_url=feed_url, header="smokeabpcat", mode=h.DnsblMode.NULL_LOG)
    with h.CaseContext(deployed_vm, spec):
        n = h.regex_admitted_count(deployed_vm)
        ans = h.dns_probe_client(client_vm, ads_hit, "A")
        assert h.is_null_ip(ans), f"surviving ads[0-9]+ pattern should VIP-block {ads_hit}, got {ans}"
        ans = h.dns_probe_client(client_vm, nested_hit, "A")
        assert h.is_null_ip(ans), f"served (a+)+evil pattern should VIP-block {nested_hit}, got {ans}"
    assert n == 2, f"cap OFF: only the RE2-refused lookahead is dropped, expected 2 admitted, got {n!r}"


# --------------------------------------------------------------------------- #
# 5) User sovereignty — the whitelist beats any feed rule (incl. $important)
# --------------------------------------------------------------------------- #


def test_abp_whitelist_sovereign_over_important(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """A whitelisted name resolves even against a feed ``||w^$important``.

    The settings whitelist (``suppression``) loads into whiteDB as a user allow
    (``important=True`` → the user-allow band, ``_white_entry_band``). vs feed block+``$important``
    band 3: user allow ≥ block_band 3 → resolves via the controlled stub upstream.
    The whitelist is the ultimate override — it beats even a sovereign user regex
    (a user block), proven by ``test_user_regex_beats_feed_important_allow`` below. NOTE:
    no ``control_local_data`` override — it would be served as local-data BEFORE the
    python module and mask a broken sovereignty rule as a pass (#582); egress is
    unblocked so the probe reaches the stub for real.
    """
    w = h.unique_domain("abpwl")
    body = h.abp_feed(f"||{w}^$important")
    feed_url = h.write_local_feed(deployed_vm, "smoke_abp_wl.txt", body)
    spec = h.DnsblCase(
        aliasname="smokeabpwl",
        feed_url=feed_url,
        header="smokeabpwl",
        whitelist=[w],
    )
    with h.CaseContext(deployed_vm, spec):
        h.unblock_egress()
        ans = h.dns_probe_client(client_vm, w, "A")
        assert h.resolves_to(ans, STUB_DNS_A), f"whitelisted {w} must resolve via stub despite $important, got {ans}"
        assert not h.is_null_ip(ans), f"whitelisted {w} wrongly null-blocked: {ans}"


def test_user_regex_blocks(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """A pattern of a Custom Source of regular expressions blocks a matching name (VIP shape).

    The user regex loads into userRegexDB (a ``{"re", "important", "band"}`` payload); a regex
    block forces ``log_type='1'`` → VIP. This pins user-regex *functionality* end-to-end (a
    sovereign whitelist still wins, proven above); a minimal plain feed is present so
    the DNSBL build runs.
    """
    uid = h.unique_domain("abpurx").split(".", 1)[0]
    blocked = f"trackerx-{uid}.com"
    plain = h.unique_domain("abpurxfeed")
    feed_url = h.write_local_feed(deployed_vm, "smoke_user_regex.txt", f"{plain}\n")
    spec = h.DnsblCase(
        aliasname="smokeurx",
        feed_url=feed_url,
        header="smokeurx",
        user_regex=[r"trackerx-"],
    )
    with h.CaseContext(deployed_vm, spec):
        ans = h.dns_probe_client(client_vm, blocked, "A")
        assert h.is_null_ip(ans), f"user-regex-matched {blocked} expected a null block, got {ans}"


def test_user_regex_beats_feed_important_allow(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """A user regex is SOVEREIGN over an ABP feed allow — even ``@@…$important``.

    A pattern of the user's Custom Source matching the name (a user block) vs a feed
    ``@@||name^$important`` (band 4, feed allow+important): user block > feed allow
    → the name stays null-blocked. The user regex loads as the payload
    (``PRIO_USER_BLOCK``) so a feed ``@@`` can never un-block it; only the user
    whitelist can — see ``test_abp_whitelist_sovereign_over_important``.
    """
    uid = h.unique_domain("urxsov").split(".", 1)[0]
    name = f"trackerx-{uid}.com"
    body = h.abp_feed(f"@@||{name}^$important")
    feed_url = h.write_local_feed(deployed_vm, "smoke_user_regex_sov.txt", body)
    spec = h.DnsblCase(
        aliasname="smokeurxsov",
        feed_url=feed_url,
        header="smokeurxsov",
        user_regex=[r"trackerx-"],
    )
    with h.CaseContext(deployed_vm, spec):
        ans = h.dns_probe_client(client_vm, name, "A")
        assert h.is_null_ip(ans), f"user regex must beat feed @@$important (band 4): {name} -> {ans}"


def test_custom_list_block_beats_feed_important_allow(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """A DNSBL Group Custom_List entry is SOVEREIGN over a feed ``@@…$important``.

    The user is the sovereign: an explicit Custom_List block (the
    ``{alias}_custom`` row tagged provenance='user' through the manifest) must beat a
    feed ``@@||name^$important`` (band 4) — user block > feed allow → VIP. This is
    the live proof of the PHP→Python provenance threading the build() unit tests
    (``TestUserCustomListSovereign``) prove in pure Python. The feed alone would
    un-block the name (the ADR-04 contrast); the user's Custom_List overrides it.
    """
    name = h.unique_domain("custsov")
    body = h.abp_feed(f"@@||{name}^$important")
    feed_url = h.write_local_feed(deployed_vm, "smoke_custsov.txt", body)
    spec = h.DnsblCase(
        aliasname="smokecustsov",
        feed_url=feed_url,
        header="smokecustsov",
        custom_domains=[name],
    )
    with h.CaseContext(deployed_vm, spec):
        ans = h.dns_probe_client(client_vm, name, "A")
        assert h.is_null_ip(ans), f"Custom_List block must beat feed @@$important (band 4): {name} -> {ans}"


def _set_custom_source(vm: SmokeVM, name: str, lines: list[str], action: str) -> None:
    """Store ``lines`` in the DNSBL Custom Source ``name`` and ``action`` at each entry that uses it, and apply that."""
    result = h.php_eval(
        vm,
        f"$feeds = config_get_path({h._php_str(h._FEEDS_OF['dnsbl'])});\n"
        f"$at = array_search({h._php_str(name)}, array_column($feeds, 'name'), TRUE);\n"
        f"$feeds[$at]['text'] = {h._php_str(h._b64_textarea(lines))};\n"
        f"config_set_path({h._php_str(h._FEEDS_OF['dnsbl'])}, $feeds);\n"
        f"$groups = config_get_path({h._php_str(h.CFG_DNSBL_GROUPS)});\n"
        "foreach ($groups as $g => $group) { foreach ($group['item'] as $i => $item) {\n"
        "  if (($item['feed'] ?? '') === $feeds[$at]['id']) {"
        f" $groups[$g]['item'][$i]['action'] = {h._php_str(action)}; }}\n"
        "} }\n"
        f"config_set_path({h._php_str(h.CFG_DNSBL_GROUPS)}, $groups);\n"
        "write_config('pfBlockerNG smoke: a Custom Source');\necho 'OK';",
    )
    assert result.returncode == 0 and "OK" in result.stdout, f"the Custom Source was not stored: {result!r}"
    h.reload(vm, "updatednsbl")
    h.unblock_egress()


def test_a_leading_dot_covers_the_subdomains_only_in_a_custom_source(deployed_vm: SmokeVM, client_vm: SmokeVM) -> None:
    """Issue #6119: in a Custom Source the dot alone adds subdomains; the upgrade puts it where Wildcard Blocking did.

    Given: Wildcard Blocking is on; a 4.0 Custom List with ``a``, ``.ads.b`` and a TLD alone; a feed that blocks ``p``
           and ``q`` with their subdomains
    When:  the list becomes a Custom Source; the user types ``a`` and the TLD with a dot; it is Permit for ``.p``, ``q``
    Then:  first ``a`` with its subdomains and ``ads.b`` alone are blocked, as in 4.0; then ``a`` alone, whatever the
           option says, and the TLD, but nothing under the public suffix ``.co.uk``; as Permit, ``.p`` opens the
           subdomains and ``q`` only itself and its ``www.`` name
    """
    a, b, p, q = (h.unique_domain(f"dot{n}") for n in "abpq")
    ads = f"ads.{b}"
    tld = f"pfb{uuid.uuid4().hex}"
    shop = f"shop.{tld}"
    feed_url = h.write_local_feed(deployed_vm, "smoke_dot.txt", h.abp_feed(f"||{p}^", f"||{q}^"))
    spec = h.DnsblCase(
        aliasname="smokedot",
        feed_url=feed_url,
        header="smokedot",
        custom_domains=[f"{a} # mine", f".{ads}", f".{tld}"],
        tld_enabled=True,
    )

    def blocked(*names: str) -> list[str]:
        answers = {name: h.dns_probe_client(client_vm, name, "A") for name in names}
        opened = [name for name in names if h.resolves_to(answers[name], STUB_DNS_A)]
        assert all(h.is_null_ip(answers[name]) for name in names if name not in opened), answers
        return [name for name in names if name not in opened]

    with h.CaseContext(deployed_vm, spec):
        h.unblock_egress()
        text = base64.b64decode(h.stored_feed(deployed_vm, "dnsbl", "smokedot_custom")["text"]).decode()
        assert text.split("\r\n") == [f".{a} # mine", ads, f"# .{tld}"]
        assert blocked(a, f"sub.{a}", ads, f"sub.{ads}", shop) == [a, f"sub.{a}", ads]

        _set_custom_source(deployed_vm, "smokedot_custom", [a, f".{tld}", ".co.uk"], "Deny")
        assert blocked(a, f"sub.{a}", shop, f"{tld}.co.uk") == [a, shop]

        _set_custom_source(deployed_vm, "smokedot_custom", [f".{p}", q], "Permit")
        assert blocked(p, f"sub.{p}", q, f"www.{q}", f"sub.{q}") == [f"sub.{q}"]


def test_exact_whitelist_entry_keeps_the_feed_exception_below_it(deployed_vm: SmokeVM, client_vm: SmokeVM) -> None:
    """Issue #4107: with ``t`` whitelisted, a feed's ``@@||t^`` still opens ``b.t``, but not the user's own block."""
    t = h.unique_domain("abpwlexact")
    below, own = f"b.{t}", f"c.{t}"
    feed_url = h.write_local_feed(
        deployed_vm, "smoke_abp_wl_exact.txt", h.abp_feed(f"||{t}^", f"||{below}^", f"@@||{t}^")
    )
    spec = h.DnsblCase(
        aliasname="smokeabpwlexact",
        feed_url=feed_url,
        header="smokeabpwlexact",
        whitelist=[t],
        custom_domains=[t, own],  # only the whitelist beats the block of t itself
    )
    with h.CaseContext(deployed_vm, spec):
        h.unblock_egress()
        answers = {name: h.dns_probe_client(client_vm, name, "A") for name in (t, below, own)}
        assert h.resolves_to(answers[t], STUB_DNS_A), f"the whitelisted {t} must resolve: {answers}"
        assert h.resolves_to(answers[below], STUB_DNS_A), f"the feed's exception must still open {below}: {answers}"
        assert h.is_null_ip(answers[own]), f"the Custom_List block of {own} must beat the feed's exception: {answers}"


def test_user_settings_beat_a_feeds_allow(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """Issue #5943: a feed's allow does not open what the user's TLDs or IDN Confusable block; a user's does."""
    tld = f"pfb{uuid.uuid4().hex}"
    shop, opened = f"shop.{tld}", f"open.{tld}"
    confusable = "xn--pple-43d.com"
    base = h.unique_domain("pfb5943")
    good, bad = f"good.{base}", f"bad.{base}"
    blocks = h.write_local_feed(deployed_vm, "smoke_5943_block.txt", h.abp_feed(f"||{base}^", f"||{shop}^"))
    allows = h.write_local_feed(
        deployed_vm, "smoke_5943_allow.txt", h.abp_feed(*(f"@@||{n}^" for n in (shop, opened, confusable, good)))
    )
    spec = h.DnsblCase(
        aliasname="smoke5943",
        feed_url=blocks,
        header="smoke5943blk",
        extra_rows=[("smoke5943alw", allows)],
        whitelist=[opened],
        tld_enabled=True,
        tld_blacklist=[tld],
        idn_mode="confusable",
        idn_block_malicious=True,
    )
    h.unblock_egress()
    try:
        h.inject(deployed_vm, spec)
        h.reload(deployed_vm, "updatednsbl")
        h.unblock_egress()
        answers = {n: h.dns_probe_client(client_vm, n, "A") for n in (shop, confusable, bad, opened, good)}
        wrong = [n for n in (shop, confusable, bad) if not h.is_null_ip(answers[n])]
        wrong += [n for n in (opened, good) if not h.resolves_to(answers[n], STUB_DNS_A)]
        assert not wrong, f"blocked or opened against the order: {wrong}; answers {answers}"
    finally:
        h.unblock_egress()
        h.reset(deployed_vm)


# --------------------------------------------------------------------------- #
# 8) CNAME validation — A CNAMEs to a blocked B: blocked iff python_cname is ON
# --------------------------------------------------------------------------- #


@pytest.mark.timeout(90)  # same class as test_abp_regex_admitted_count above: two CaseContext
# reload cycles, both flipping a module ini setting (pfb_cname) -> the RESTART path each time,
# whose bounded 30s stop-wait can stall one cycle past the default 30s cap (#875).
def test_cname_validation_on_off(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer, stub_dns: _StubDnsServer
) -> None:
    """A→CNAME→B with B blocklisted: A blocks IFF CNAME validation is ON; B always blocks.

    Proves a REAL Unbound populates ``qstate.return_msg.rep`` with the CNAME chain
    ``pfb_unbound.py``'s validation walk reads (``an_numrrsets > 1``, the CNAME rrset
    carrying the blocked target) — the one thing the pure unit oracle
    (``TestOperateCnameTargetBlocksTheOriginal`` in go/pfb_core/dns/decider) cannot,
    since it hand-builds that ``return_msg``.

    Controlled-chain delivery (issue #41). The chain MUST come from the resolver's
    answer, and a pfSense Host Override only expresses A/AAAA — never a CNAME. A raw
    Unbound ``local-data`` CNAME does NOT work either: Unbound returns the bare CNAME
    without chasing it (a single rrset, so ``an_numrrsets`` stays 1 and the walk never
    runs). So the mock — pfSense's upstream via its System-DNS path
    (``use_system_dns_upstream``: forward to 192.168.89.2 → libslirp host-alias NAT → mock) — crafts
    the 2-rrset chain: ``stub_dns.register_cname(A, B)`` answers a forwarded query for A
    with ``A CNAME B`` + ``B A <addr>``, which Unbound forwards whole.

    Only A's fate differs between the runs; B (= `unique_domain('cnametgt')`, a plain
    exact-match feed entry) is listed in both — the invariant:

      * ``cname_validation=False`` (default): probe A → RESOLVES to the stub sentinel
        (the chain is not walked, so A is forwarded — and recorded on the stub);
        probe B → VIP (and B never reaches the stub).
      * ``cname_validation=True``: probe A → VIP (blocked via its CNAME target,
        re-attributed to A with b_type ``DNSBL_CNAME``); probe B → VIP.

    The chase of B during A's resolution does NOT independently block A — pfBlockerNG's
    module only inspects the resolved chain at MODDONE, and only when CNAME validation
    is on; that opt-in is the whole point of the feature (else OFF could never resolve A).
    """
    src = h.unique_domain("cnamesrc")  # A — resolves CNAME→B via the stub
    tgt = h.unique_domain("cnametgt")  # B — the blocklisted CNAME target
    tgt_ip = "198.51.100.42"  # B's OWN address (distinct from VIP / control / sentinel)
    # The stub (Unbound's upstream) gives B its own A, and answers A with the chain
    # A→CNAME→B (+ B's A). So A resolves to B's exact address — known, not a generic
    # sentinel. B is blocked by the DNSBL python before any forward, so a DIRECT query
    # for B never reaches the stub.
    stub_dns.register_a(tgt, tgt_ip)
    stub_dns.register_cname(src, tgt)
    feed_url = h.write_local_feed(deployed_vm, "smoke_cname.txt", f"{tgt}\n")
    try:
        # --- CNAME validation OFF (default): chain not walked → A resolves. ---
        spec_off = h.DnsblCase(
            aliasname="smokecnameoff",
            feed_url=feed_url,
            header="smokecnameoff",
            cname_validation=False,
        )
        with h.CaseContext(deployed_vm, spec_off):
            stub_dns.reset_queries()
            ans_src = h.dns_probe_client(client_vm, src, "A")
            assert h.resolves_to(ans_src, tgt_ip), (
                f"CNAME validation OFF: {src} should resolve to its CNAME target's address {tgt_ip}, got {ans_src}"
            )
            assert not h.is_null_ip(ans_src), f"CNAME validation OFF: {src} wrongly null-blocked: {ans_src}"
            # Upstream-side proof (no inference): A WAS forwarded (not blocked locally).
            assert stub_dns.received(src), f"{src} should have been forwarded to the stub upstream"
            # The DIRECT B query is blocked BEFORE any forward. FLUSH first: resolving A
            # above cached B's chained A record, and Unbound serves a cache hit ahead of
            # the python module — without the flush B is served the cached sentinel.
            # Reset the stub log too, so received(B) reflects only this direct query.
            h.flush_unbound_cache(deployed_vm)
            stub_dns.reset_queries()
            ans_tgt = h.dns_probe_client(client_vm, tgt, "A")
            assert h.is_null_ip(ans_tgt), f"listed target {tgt} expected a null block (validation OFF), got {ans_tgt}"
            assert not stub_dns.received(tgt), f"blocked {tgt} must NOT reach the upstream: {stub_dns.received(tgt)}"

        # --- CNAME validation ON: chain walked → A blocked via its target. ---
        spec_on = h.DnsblCase(
            aliasname="smokecnameon",
            feed_url=feed_url,
            header="smokecnameon",
            cname_validation=True,
        )
        with h.CaseContext(deployed_vm, spec_on):
            h.flush_unbound_cache(deployed_vm)
            ans_src = h.dns_probe_client(client_vm, src, "A")
            assert h.is_null_ip(ans_src), (
                f"CNAME validation ON: {src} must be null-blocked via its CNAME target {tgt}, got {ans_src}"
            )
            # Flush so the direct B probe is evaluated fresh (not served A's cached chain).
            h.flush_unbound_cache(deployed_vm)
            ans_tgt = h.dns_probe_client(client_vm, tgt, "A")
            assert h.is_null_ip(ans_tgt), f"listed target {tgt} expected a null block (validation ON), got {ans_tgt}"
    finally:
        stub_dns.clear_cname()


def test_cname_deep_target_long_interior_label_blocks(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer, stub_dns: _StubDnsServer
) -> None:
    """A 3-label CNAME target with a long INTERIOR label blocks with validation ON (#717).

    ``test_cname_validation_on_off`` above only exercises a 2-label target
    (``<uuid-label>.com``), whose long label is the FIRST one in the wire-format
    dname — the pre-#717 ``convert_other`` scrape skipped the first length octet
    unconditionally, so a 2-label target happened to decode fine and this bug
    never tripped on the live suite. Here the target is 3 labels
    (``ads.<uuid-label>.com``), so the long (>12 char) uuid label sits in the
    MIDDLE of the wire format — exactly the interior-label shape #717 fixed: the
    old decoder dropped the dot / truncated / emitted a junk char at that length
    octet, mangling the target so the DNSBL CNAME walk missed the feed entry
    entirely and the chain resolved instead of blocking.

    Given a feed listing the 3-label target and CNAME validation ON, When the
    client resolves the source name (whose chain CNAMEs to that target), Then
    the source is null-blocked via the correctly decoded target. Red on the
    pre-fix decoder (the chain resolved to the target's own address instead);
    green with the wire-format decode fixed.
    """
    src = h.unique_domain("cnamedsrc")  # A — resolves CNAME→target via the stub
    base = h.unique_domain("cnamedtgt")
    tgt = f"ads.{base}"  # 3-label target; base's uuid label (>12 chars) is INTERIOR, not first
    tgt_ip = "198.51.100.43"  # target's own address (distinct from the sibling test's sentinel)
    stub_dns.register_a(tgt, tgt_ip)
    stub_dns.register_cname(src, tgt)
    feed_url = h.write_local_feed(deployed_vm, "smoke_cname_deep.txt", f"{tgt}\n")
    try:
        spec = h.DnsblCase(
            aliasname="smokecnamedeep",
            feed_url=feed_url,
            header="smokecnamedeep",
            cname_validation=True,
        )
        with h.CaseContext(deployed_vm, spec):
            h.flush_unbound_cache(deployed_vm)
            ans_src = h.dns_probe_client(client_vm, src, "A")
            assert h.is_null_ip(ans_src), (
                f"CNAME validation ON: {src} must be null-blocked via its deep target {tgt} "
                f"(long interior label decode, #717), got {ans_src}"
            )
            # Sanity leg: the target itself is feed-blocked directly, so a failing
            # src assertion above isolates the decoder/walk rather than feed loading.
            h.flush_unbound_cache(deployed_vm)
            ans_tgt = h.dns_probe_client(client_vm, tgt, "A")
            assert h.is_null_ip(ans_tgt), f"listed deep target {tgt} expected a null block, got {ans_tgt}"
    finally:
        stub_dns.clear_cname()


# --------------------------------------------------------------------------- #
# 7) No regression — a plain (non-ABP) feed still blocks; the loaded count renders
# --------------------------------------------------------------------------- #


def test_abp_no_regression_plain_feed(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """A plain (non-ABP) feed blocks exactly as before and the loaded count renders.

    The body carries no ABP header, so it is NOT tagged ABP — it takes the ADR-06
    plain path (exact dataDB entry). The loaded count (``dnsbl.entries``) must be a positive
    integer (the UI alias). This guards the fast path stays intact alongside ABP.
    """
    domain = h.unique_domain("abpnoreg")
    feed_url = h.write_local_feed(deployed_vm, "smoke_plain_noreg.txt", f"{domain}\n")
    spec = h.DnsblCase(aliasname="smokenoreg", feed_url=feed_url, header="smokenoreg")
    with h.CaseContext(deployed_vm, spec):
        ans = h.dns_probe_client(client_vm, domain, "A")
        assert h.is_null_ip(ans), f"plain feed {domain} expected a null block (no regression), got {ans}"
        count = h.py_loaded_count(deployed_vm)
        assert count is not None and count >= 1, f"dnsbl.entries must be >=1, got {count!r}"
