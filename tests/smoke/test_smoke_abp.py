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
* The 6-band precedence (``_dnsbl_rule_band`` / ``PRIO_*``): feed-block **1**,
  feed-allow **2**, feed-block+``$important`` **3**, feed-allow+``$important`` **4**,
  user-block **5**, user-allow **6**. A matched block STANDS iff
  ``block_band > allow_band`` (``_resolve_numeric_allow`` returns
  ``allow_band >= block_band`` == "resolves"). Loading any feed ``@@`` / feed regex /
  ``$important`` sets ``important_rules=True`` so the numeric branch runs.
* Block SHAPE is unchanged from ADR-04: per-list ``logging='enabled'`` →
  ``log_type='1'`` → NOERROR + DNSBL VIP; a **regex** block forces ``log_type='1'``
  (VIP) at pfb_unbound.py:3545. NXDOMAIN is NEVER an ABP feed-match shape.
* The DNSBL_Regex alias count (``/var/unbound/pfb_py_regex_count``) is
  ``len(regexDB)+len(allowRegexDB)+len(userRegexDB)+len(userAllowRegexDB)`` AFTER the static cap
  drops over-cap patterns — the **admitted** count (pfb_unbound.py:755), which shrinks by design
  with the cap on.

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
    h.ensure_dnsbl_vip(smoke_vm)
    h.use_system_dns_upstream(smoke_vm)
    h.assert_link_health(client_vm, smoke_vm, control_name=h.unique_domain())
    try:
        yield smoke_vm
    finally:
        h.unblock_egress()
        # MODULE ISOLATION: this module enables non-default DNSBL settings (pfb_regex +
        # pfb_regex_list, pfb_regex_cap, pfb_cname) via user_regex/regex_cap/cname_validation
        # cases. inject() MERGES into the DNSBL-settings node and reset() does NOT clear it,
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
    ``good.base`` resolves; ``base`` and a non-exempt subdomain stay VIP-blocked.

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
        mode=h.DnsblMode.VIP,
    )
    with h.CaseContext(deployed_vm, spec):
        h.unblock_egress()
        ans_base = h.dns_probe_client(client_vm, base, "A")
        assert h.is_vip(ans_base), f"{base} expected VIP block, got {ans_base}"
        ans_bad = h.dns_probe_client(client_vm, bad, "A")
        assert h.is_vip(ans_bad), f"{bad} (non-exempt subdomain) expected VIP block, got {ans_bad}"
        ans_good = h.dns_probe_client(client_vm, good, "A")
        assert h.resolves_to(ans_good, STUB_DNS_A), f"exempted {good} should resolve via stub, got {ans_good}"
        assert not h.is_vip(ans_good), f"exempted {good} wrongly VIP-blocked: {ans_good}"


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
    subdomain are VIP-blocked.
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
        mode=h.DnsblMode.VIP,
        control_local_data={base: {"A": PASS_IP}},
    )
    with h.CaseContext(deployed_vm, spec):
        # Given: the unlisted parent still resolves -- proves the zone is keyed at
        # the anchor, not lifted/widened to the registrable parent.
        ans_base = h.dns_probe_client(client_vm, base, "A")
        assert h.resolves_to(ans_base, PASS_IP), f"unlisted parent {base} should resolve to {PASS_IP}, got {ans_base}"
        # Then: the anchor apex and its subdomain are both VIP-blocked.
        ans_anchor = h.dns_probe_client(client_vm, anchor, "A")
        assert h.is_vip(ans_anchor), f"anchor {anchor} expected VIP block, got {ans_anchor}"
        ans_deep = h.dns_probe_client(client_vm, deep, "A")
        assert h.is_vip(ans_deep), f"{deep} (subdomain of deep anchor) expected VIP block, got {ans_deep}"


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
        mode=h.DnsblMode.VIP,
        extra_rows=[("smokeabpxfb", feed_b)],
    )
    with h.CaseContext(deployed_vm, spec):
        h.unblock_egress()
        ans = h.dns_probe_client(client_vm, base, "A")
        assert h.resolves_to(ans, STUB_DNS_A), f"cross-feed @@ should un-block {base} via stub, got {ans}"
        assert not h.is_vip(ans), f"{base} wrongly VIP-blocked despite cross-feed @@: {ans}"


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
    spec = h.DnsblCase(aliasname="smokeabpimp", feed_url=feed_url, header="smokeabpimp", mode=h.DnsblMode.VIP)
    with h.CaseContext(deployed_vm, spec):
        ans = h.dns_probe_client(client_vm, x, "A")
        assert h.is_vip(ans), f"{x}: $important block must beat feed @@ (VIP), got {ans}"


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
        mode=h.DnsblMode.VIP,
    )
    with h.CaseContext(deployed_vm, spec):
        h.unblock_egress()
        ans = h.dns_probe_client(client_vm, y, "A")
        assert h.resolves_to(ans, STUB_DNS_A), f"$badfilter should prune the block on {y} via stub, got {ans}"
        assert not h.is_vip(ans), f"{y} wrongly VIP-blocked despite $badfilter: {ans}"


# --------------------------------------------------------------------------- #
# 4) Regex — block + @@ allow (irreducible) and the admitted count
# --------------------------------------------------------------------------- #


def test_abp_regex_block_and_allow(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """An ABP feed regex blocks a matching name; an ``@@/re/`` allow un-blocks an
    also-matching name.

    Block ``/badword/`` (irreducible substring regex → compiled into regexDB, band 1,
    forced ``log_type='1'`` → VIP). Allow ``@@/goodword/`` (allowRegexDB, band 2). A
    name carrying ONLY ``badword`` is VIP-blocked; a name carrying BOTH matches the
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
        mode=h.DnsblMode.VIP,
    )
    with h.CaseContext(deployed_vm, spec):
        h.unblock_egress()
        ans_block = h.dns_probe_client(client_vm, blocked, "A")
        assert h.is_vip(ans_block), f"regex-matched {blocked} expected VIP, got {ans_block}"
        ans_allow = h.dns_probe_client(client_vm, unblocked, "A")
        assert h.resolves_to(ans_allow, STUB_DNS_A), f"@@ regex should un-block {unblocked} via stub, got {ans_allow}"


@pytest.mark.timeout(90)  # two CaseContext reload cycles, and BOTH change module ini settings
# (pfb_regex_list, then pfb_regex_cap) -> $pfbpython=TRUE -> $datapath=FALSE, so each cycle takes
# the full RESTART path (pfb_stop_start_unbound), never the zero-downtime swap. Its bounded
# stop-wait (up to 30s for unbound to terminate) can stall either cycle past the default 30s cap
# on a rare transient -- observed once, reload 29.22s vs 2.5s sibling norm (#875).
def test_abp_regex_admitted_count(deployed_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """The DNSBL_Regex count reflects ADMITTED regex; the length cap (opt-in) shrinks it.

    Two USER regex patterns — one short benign (``ads[0-9]+``), one long-but-benign
    (a >200-char literal alternation, structurally safe). With the opt-in length cap
    OFF both are admitted (count 2); with it ON the over-length pattern is dropped at
    load (count 1). A pattern outside the admission grammar would be dropped regardless of
    the cap — that UNCONDITIONAL gate is asserted separately in ``test_abp_catastrophic_regex_dropped``;
    here the long-but-benign pattern proves the LENGTH ceiling stays gated. A minimal
    plain feed is present so the DNSBL build runs and emits the count file. (allowRegexDB
    is empty here, so the count is purely regexDB.)
    """
    domain = h.unique_domain("abpcnt")
    feed_url = h.write_local_feed(deployed_vm, "smoke_abp_cnt.txt", f"{domain}\n")
    # A long-but-structurally-safe pattern: a long concatenation of literal labels with a
    # single optional group, over the 200-char length ceiling but inside the admission
    # grammar and cost bound (no quantified group, no unbounded run) -- so only the
    # opt-in LENGTH cap can drop it.
    long_benign = r"^(sub)?" + "verylongsubdomainlabel" * 10 + r"\.example\.com$"
    assert len(long_benign) > 200
    patterns = [r"ads[0-9]+", long_benign]

    spec_off = h.DnsblCase(
        aliasname="smokeabpcnt", feed_url=feed_url, header="smokeabpcnt", mode=h.DnsblMode.VIP, user_regex=patterns
    )
    with h.CaseContext(deployed_vm, spec_off):
        n_off = h.regex_admitted_count(deployed_vm)
    assert n_off == 2, f"cap OFF: both user regex admitted (length cap not enforced), expected 2, got {n_off!r}"

    spec_on = h.DnsblCase(
        aliasname="smokeabpcnt",
        feed_url=feed_url,
        header="smokeabpcnt",
        mode=h.DnsblMode.VIP,
        user_regex=patterns,
        regex_cap=True,
    )
    with h.CaseContext(deployed_vm, spec_on):
        n_on = h.regex_admitted_count(deployed_vm)
    assert n_on == 1, f"cap ON: over-length pattern dropped at load, expected admitted 1, got {n_on!r}"
    assert n_on < n_off, f"cap must shrink the admitted count: off={n_off} on={n_on}"


def test_abp_catastrophic_regex_dropped(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """A user regex outside the admission grammar is dropped at load with the length cap OFF.

    The always-on admission gate is independent of the opt-in "Limit regex length to 200 characters"
    setting: a quantified-group pattern (``(a+)+evil``) is never compiled into the
    regexDB even when ``regex_cap`` is OFF, while a benign sibling (``ads[0-9]+``) is
    admitted. Proves the admission half of the decoupled gate is unconditional (the key
    behaviour change) on the live box, not just in the unit suite. The count alone
    (``n == 1``) can't tell WHICH pattern survived — a regression that instead
    admitted the catastrophic one and dropped the benign one would also read as
    ``n == 1``; a DNS probe of a name matching the surviving ``ads[0-9]+`` pattern
    (VIP-blocked) closes that gap (#582).
    """
    domain = h.unique_domain("abpcat")
    feed_url = h.write_local_feed(deployed_vm, "smoke_abp_cat.txt", f"{domain}\n")
    patterns = [r"ads[0-9]+", r"(a+)+evil"]
    uid = h.unique_domain("abpcatrx").split(".", 1)[0]  # the uuid label only
    ads_hit = f"ads1-{uid}.com"  # matches the benign ads[0-9]+ pattern only

    spec = h.DnsblCase(
        aliasname="smokeabpcat", feed_url=feed_url, header="smokeabpcat", mode=h.DnsblMode.VIP, user_regex=patterns
    )
    with h.CaseContext(deployed_vm, spec):
        n = h.regex_admitted_count(deployed_vm)
        ans = h.dns_probe_client(client_vm, ads_hit, "A")
        assert h.is_vip(ans), f"surviving ads[0-9]+ pattern should VIP-block {ads_hit}, got {ans}"
    assert n == 1, f"cap OFF: unsupported shape dropped unconditionally, only benign admitted, expected 1, got {n!r}"


# --------------------------------------------------------------------------- #
# 5) User sovereignty — the whitelist beats any feed rule (incl. $important)
# --------------------------------------------------------------------------- #


def test_abp_whitelist_sovereign_over_important(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """A whitelisted name resolves even against a feed ``||w^$important``.

    The settings whitelist (``suppression``) loads into whiteDB as a user allow
    (``important=True`` → band 6, ``_white_entry_band``). vs feed block+``$important``
    band 3: allow_band 6 ≥ block_band 3 → resolves via the controlled stub upstream.
    The whitelist is the ultimate override — it beats even a sovereign user regex
    (band 5), proven by ``test_user_regex_beats_feed_important_allow`` below. NOTE:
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
        mode=h.DnsblMode.VIP,
        whitelist=[w],
    )
    with h.CaseContext(deployed_vm, spec):
        h.unblock_egress()
        ans = h.dns_probe_client(client_vm, w, "A")
        assert h.resolves_to(ans, STUB_DNS_A), f"whitelisted {w} must resolve via stub despite $important, got {ans}"
        assert not h.is_vip(ans), f"whitelisted {w} wrongly VIP-blocked: {ans}"


def test_user_regex_blocks(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """A user "Python Regex List" pattern blocks a matching name (VIP shape).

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
        mode=h.DnsblMode.VIP,
        user_regex=[r"trackerx-"],
    )
    with h.CaseContext(deployed_vm, spec):
        ans = h.dns_probe_client(client_vm, blocked, "A")
        assert h.is_vip(ans), f"user-regex-matched {blocked} expected VIP block, got {ans}"


def test_user_regex_beats_feed_important_allow(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """A user regex is SOVEREIGN over an ABP feed allow — even ``@@…$important``.

    A user ``pfb_regex_list`` pattern matching the name (band 5, user block) vs a feed
    ``@@||name^$important`` (band 4, feed allow+important): block_band 5 > allow_band 4
    → the name stays VIP-blocked. The user regex loads as the band-5 payload
    (``PRIO_USER_BLOCK``) so a feed ``@@`` can never un-block it; only the user
    whitelist (band 6) can — see ``test_abp_whitelist_sovereign_over_important``.
    """
    uid = h.unique_domain("urxsov").split(".", 1)[0]
    name = f"trackerx-{uid}.com"
    body = h.abp_feed(f"@@||{name}^$important")
    feed_url = h.write_local_feed(deployed_vm, "smoke_user_regex_sov.txt", body)
    spec = h.DnsblCase(
        aliasname="smokeurxsov",
        feed_url=feed_url,
        header="smokeurxsov",
        mode=h.DnsblMode.VIP,
        user_regex=[r"trackerx-"],
    )
    with h.CaseContext(deployed_vm, spec):
        ans = h.dns_probe_client(client_vm, name, "A")
        assert h.is_vip(ans), f"user regex (band 5) must beat feed @@$important (band 4): {name} -> {ans}"


def test_custom_list_block_beats_feed_important_allow(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """A DNSBL Group Custom_List entry is SOVEREIGN over a feed ``@@…$important``.

    The user is the sovereign: an explicit Custom_List block (band 5, the
    ``{alias}_custom`` row tagged provenance='user' through the manifest) must beat a
    feed ``@@||name^$important`` (band 4) — block_band 5 > allow_band 4 → VIP. This is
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
        mode=h.DnsblMode.VIP,
        custom_domains=[name],
    )
    with h.CaseContext(deployed_vm, spec):
        ans = h.dns_probe_client(client_vm, name, "A")
        assert h.is_vip(ans), f"Custom_List block (band 5) must beat feed @@$important (band 4): {name} -> {ans}"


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
    ``pfb_unbound.py``'s validation walk reads (the CNAME rrset
    carrying the blocked target) — the one thing the pure unit oracle
    (`tests/test_pfb_unbound.py::TestOperateDnsbl::test_cname_*`) cannot, since it
    hand-builds that ``return_msg``.

    Controlled-chain delivery (issue #41). The chain MUST come from the resolver's
    answer, and a pfSense Host Override only expresses A/AAAA — never a CNAME. A raw
    Unbound ``local-data`` CNAME does NOT work either: Unbound returns the bare CNAME
    without chasing it, before the module is asked. So the mock — pfSense's upstream via its System-DNS path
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
            mode=h.DnsblMode.VIP,
            cname_validation=False,
        )
        with h.CaseContext(deployed_vm, spec_off):
            stub_dns.reset_queries()
            ans_src = h.dns_probe_client(client_vm, src, "A")
            assert h.resolves_to(ans_src, tgt_ip), (
                f"CNAME validation OFF: {src} should resolve to its CNAME target's address {tgt_ip}, got {ans_src}"
            )
            assert not h.is_vip(ans_src), f"CNAME validation OFF: {src} wrongly VIP-blocked: {ans_src}"
            # Upstream-side proof (no inference): A WAS forwarded (not blocked locally).
            assert stub_dns.received(src), f"{src} should have been forwarded to the stub upstream"
            # The DIRECT B query is blocked BEFORE any forward. FLUSH first: resolving A
            # above cached B's chained A record, and Unbound serves a cache hit ahead of
            # the python module — without the flush B is served the cached sentinel.
            # Reset the stub log too, so received(B) reflects only this direct query.
            h.flush_unbound_cache(deployed_vm)
            stub_dns.reset_queries()
            ans_tgt = h.dns_probe_client(client_vm, tgt, "A")
            assert h.is_vip(ans_tgt), f"listed target {tgt} expected VIP block (validation OFF), got {ans_tgt}"
            assert not stub_dns.received(tgt), f"blocked {tgt} must NOT reach the upstream: {stub_dns.received(tgt)}"

        # --- CNAME validation ON: chain walked → A blocked via its target. ---
        spec_on = h.DnsblCase(
            aliasname="smokecnameon",
            feed_url=feed_url,
            header="smokecnameon",
            mode=h.DnsblMode.VIP,
            cname_validation=True,
        )
        with h.CaseContext(deployed_vm, spec_on):
            h.flush_unbound_cache(deployed_vm)
            ans_src = h.dns_probe_client(client_vm, src, "A")
            assert h.is_vip(ans_src), (
                f"CNAME validation ON: {src} must be VIP-blocked via its CNAME target {tgt}, got {ans_src}"
            )
            # Flush so the direct B probe is evaluated fresh (not served A's cached chain).
            h.flush_unbound_cache(deployed_vm)
            ans_tgt = h.dns_probe_client(client_vm, tgt, "A")
            assert h.is_vip(ans_tgt), f"listed target {tgt} expected VIP block (validation ON), got {ans_tgt}"
    finally:
        stub_dns.clear_cname()


def test_listed_names_without_records_stay_blocked_after_an_alias_of_them_resolved(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer, stub_dns: _StubDnsServer
) -> None:
    """Unbound keeps the empty answer it found for a listed CNAME target out of its cache (#6089).

    Given a listed name for which the upstream has no A record, another that does not exist there,
    and CNAME validation OFF, When a client resolves an alias of each, Then the alias gets the
    upstream's empty answer and a query for the listed name itself, with no cache flush in between,
    gets the VIP.
    """
    names = {rcode: (h.unique_domain("emptysrc"), h.unique_domain("emptytgt")) for rcode in ("NOERROR", "NXDOMAIN")}
    for rcode, (src, tgt) in names.items():
        stub_dns.register_empty(tgt, nxdomain=rcode == "NXDOMAIN")
        stub_dns.register_cname(src, tgt)
    listed = "".join(f"{tgt}\n" for _, tgt in names.values())
    feed_url = h.write_local_feed(deployed_vm, "smoke_cname_empty.txt", listed)
    try:
        spec = h.DnsblCase(
            aliasname="smokecnameempty",
            feed_url=feed_url,
            header="smokecnameempty",
            mode=h.DnsblMode.VIP,
            cname_validation=False,
        )
        with h.CaseContext(deployed_vm, spec):
            stub_dns.reset_queries()
            got = {}
            for rcode, (src, tgt) in names.items():
                ans_src = h.dns_probe_client(client_vm, src, "A")
                assert (ans_src.rcode, ans_src.records) == (rcode, []), (
                    f"{src} should get the empty answer of its CNAME target {tgt}, got {ans_src}"
                )
                assert stub_dns.received(tgt), f"Unbound never asked the upstream for the CNAME target {tgt}"
                got[rcode] = h.dns_probe_client(client_vm, tgt, "A")
            assert all(h.is_vip(answer) for answer in got.values()), (
                f"the listed names expected the VIP after their aliases resolved, got {got}"
            )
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
    the source is VIP-blocked via the correctly decoded target. Red on the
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
            mode=h.DnsblMode.VIP,
            cname_validation=True,
        )
        with h.CaseContext(deployed_vm, spec):
            h.flush_unbound_cache(deployed_vm)
            ans_src = h.dns_probe_client(client_vm, src, "A")
            assert h.is_vip(ans_src), (
                f"CNAME validation ON: {src} must be VIP-blocked via its deep target {tgt} "
                f"(long interior label decode, #717), got {ans_src}"
            )
            # Sanity leg: the target itself is feed-blocked directly, so a failing
            # src assertion above isolates the decoder/walk rather than feed loading.
            h.flush_unbound_cache(deployed_vm)
            ans_tgt = h.dns_probe_client(client_vm, tgt, "A")
            assert h.is_vip(ans_tgt), f"listed deep target {tgt} expected VIP block, got {ans_tgt}"
    finally:
        stub_dns.clear_cname()


# --------------------------------------------------------------------------- #
# 7) No regression — a plain (non-ABP) feed still blocks; pfb_py_count renders
# --------------------------------------------------------------------------- #


def test_abp_no_regression_plain_feed(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """A plain (non-ABP) feed blocks exactly as before and pfb_py_count renders.

    The body carries no ABP header, so it is NOT tagged ABP — it takes the ADR-06
    plain path (exact dataDB entry). The loaded-count file must render a positive
    integer (the UI alias). This guards the fast path stays intact alongside ABP.
    """
    domain = h.unique_domain("abpnoreg")
    feed_url = h.write_local_feed(deployed_vm, "smoke_plain_noreg.txt", f"{domain}\n")
    spec = h.DnsblCase(aliasname="smokenoreg", feed_url=feed_url, header="smokenoreg", mode=h.DnsblMode.VIP)
    with h.CaseContext(deployed_vm, spec):
        ans = h.dns_probe_client(client_vm, domain, "A")
        assert h.is_vip(ans), f"plain feed {domain} expected VIP block (no regression), got {ans}"
        count = h.py_loaded_count(deployed_vm)
        assert count is not None and count >= 1, f"pfb_py_count must render >=1, got {count!r}"


def _write_tld_blacklist(vm: SmokeVM, tld: str) -> None:
    """Store one TLD Blacklist row with Wildcard Blocking on, and leave the rest of the case."""
    snippet = (
        f"$s = config_get_path({h._php_str(h.CFG_DNSBL_SETTINGS)}, array());\n"
        "$s['tld_wildcard'] = 'on';\n"
        f"$s['tld_wildcard_blacklist'] = {h._php_str(h._b64_textarea([tld]))};\n"
        f"config_set_path({h._php_str(h.CFG_DNSBL_SETTINGS)}, $s);\n"
        "write_config('pfBlockerNG smoke: issue #5895 TLD Blacklist');\n"
        "echo 'OK';"
    )
    result = h.php_eval(vm, snippet, timeout=90)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"_write_tld_blacklist failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


def test_user_blocks_stay_closed_when_a_feed_exempts_the_name(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """Issue #5895: a feed exception leaves the TLD Blacklist and a Custom List closed.

    A whitelisted name stays open. A feed exception still opens one feed block,
    and a second name of that block stays closed.
    """
    # Synthetic TLD, same shape as _tld_label() in test_smoke_dnsbl_builtin_mechanism.py.
    tld = f"pfb5895{uuid.uuid4().hex}"
    shop = f"shop.{tld}"
    listed = f"listed.{tld}"
    listed_www = f"www.{listed}"
    whitelisted = f"open.{tld}"
    base = h.unique_domain("pfb5895com")
    exempted = f"good.{base}"
    still_blocked = f"bad.{base}"
    block_url = h.write_local_feed(deployed_vm, "smoke_5895_block.txt", h.abp_feed(f"||{base}^"))
    exempt_url = h.write_local_feed(
        deployed_vm,
        "smoke_5895_exc.txt",
        h.abp_feed(f"@@||{shop}^", f"@@||{listed_www}^", f"@@||{whitelisted}^", f"@@||{exempted}^"),
    )
    spec = h.DnsblCase(
        aliasname="smoke5895",
        feed_url=block_url,
        header="smoke5895blk",
        mode=h.DnsblMode.VIP,
        extra_rows=[("smoke5895exc", exempt_url)],
        whitelist=[whitelisted],
        custom_domains=[listed],
        tld_enabled=True,
    )
    h.unblock_egress()
    try:
        h.inject(deployed_vm, spec)
        _write_tld_blacklist(deployed_vm, tld)
        wildcard = h.config_get(deployed_vm, f"{h.CFG_DNSBL_SETTINGS}/tld_wildcard")
        assert wildcard == "on", f"Wildcard Blocking: expected 'on', got {wildcard!r}"
        stored = h.config_get(deployed_vm, f"{h.CFG_DNSBL_SETTINGS}/tld_wildcard_blacklist")
        expect_stored = h._b64_textarea([tld])
        assert stored == expect_stored, f"TLD Blacklist: expected {expect_stored!r}, got {stored!r}"
        h.reload(deployed_vm, "updatednsbl")
        h.unblock_egress()
        probes = (
            (shop, "blocked"),
            (listed_www, "blocked"),
            (whitelisted, "opened"),
            (exempted, "opened"),
            (still_blocked, "blocked"),
        )
        mismatches: list[str] = []
        for name, want in probes:
            answer = h.dns_probe_client(client_vm, name, "A")
            if want == "blocked":
                ok = h.is_vip(answer)
                expect = "blocked (VIP)"
            else:
                ok = h.resolves_to(answer, STUB_DNS_A) and not h.is_vip(answer)
                expect = f"open ({STUB_DNS_A})"
            if not ok:
                mismatches.append(f"{name}: expected {expect}, got {answer}")
        assert not mismatches, "expected vs actual:\n" + "\n".join(mismatches)
    finally:
        h.unblock_egress()
        h.reset(deployed_vm)


def _expect(client_vm: SmokeVM, probes: tuple[tuple[str, str], ...]) -> None:
    """Collect each name, then compare the whole setup once."""
    mismatches: list[str] = []
    for name, want in probes:
        answer = h.dns_probe_client(client_vm, name, "A")
        if want == "blocked":
            ok = h.is_vip(answer)
            expect = "blocked (VIP)"
        else:
            ok = h.resolves_to(answer, STUB_DNS_A) and not h.is_vip(answer)
            expect = f"open ({STUB_DNS_A})"
        if not ok:
            mismatches.append(f"{name}: expected {expect}, got {answer}")
    assert not mismatches, "expected vs actual:\n" + "\n".join(mismatches)


def _write_tld_allow_only_com(vm: SmokeVM) -> None:
    """The same keys as _write_tld_allow_config: only com is selected."""
    snippet = (
        f"$s = config_get_path({h._php_str(h.CFG_DNSBL_SETTINGS)}, array());\n"
        "$s['tld_allow'] = 'on';\n"
        "$s['tld_allow_gtld'] = 'com';\n"
        f"config_set_path({h._php_str(h.CFG_DNSBL_SETTINGS)}, $s);\n"
        "write_config('pfBlockerNG smoke: issue #5895 TLD Allow');\n"
        "echo 'OK';"
    )
    result = h.php_eval(vm, snippet, timeout=90)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"_write_tld_allow_only_com failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )


def test_tld_allow_keeps_a_synthetic_suffix_closed_when_a_feed_exempts_it(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """Only com is allowed. A feed exception leaves another suffix closed, and opens a .com name."""
    tld = f"pfb5895{uuid.uuid4().hex}"
    both = f"shop.{tld}"
    only_exempt = f"only.{tld}"
    whitelisted = f"open.{tld}"
    com_name = h.unique_domain("pfb5895com")
    block_url = h.write_local_feed(deployed_vm, "smoke_5895_tld_block.txt", h.abp_feed(f"||{both}^", f"||{com_name}^"))
    exempt_url = h.write_local_feed(
        deployed_vm,
        "smoke_5895_tld_exc.txt",
        h.abp_feed(f"@@||{both}^", f"@@||{only_exempt}^", f"@@||{whitelisted}^", f"@@||{com_name}^"),
    )
    spec = h.DnsblCase(
        aliasname="smoke5895tld",
        feed_url=block_url,
        header="smoke5895tld",
        mode=h.DnsblMode.VIP,
        extra_rows=[("smoke5895tldexc", exempt_url)],
        whitelist=[whitelisted],
    )
    h.unblock_egress()
    try:
        h.inject(deployed_vm, spec)
        _write_tld_allow_only_com(deployed_vm)
        allow = h.config_get(deployed_vm, f"{h.CFG_DNSBL_SETTINGS}/tld_allow")
        assert allow == "on", f"TLD Allow: expected 'on', got {allow!r}"
        selected = h.config_get(deployed_vm, f"{h.CFG_DNSBL_SETTINGS}/tld_allow_gtld")
        assert selected == "com", f"TLD Allow list: expected 'com', got {selected!r}"
        h.reload(deployed_vm, "updatednsbl")
        h.unblock_egress()
        _expect(
            client_vm,
            (
                (both, "blocked"),
                (only_exempt, "blocked"),
                (whitelisted, "opened"),
                (com_name, "opened"),
            ),
        )
    finally:
        h.unblock_egress()
        h.reset(deployed_vm)


def test_idn_always_keeps_an_xn_name_closed_when_a_feed_exempts_it(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """IDN Always keeps an xn-- name closed when a feed exempts it. The Whitelist opens one."""
    closed = f"xn--pfb{uuid.uuid4().hex}.com"
    opened = f"xn--open{uuid.uuid4().hex}.com"
    exempt_url = h.write_local_feed(
        deployed_vm,
        "smoke_5895_idn_exc.txt",
        h.abp_feed(f"@@||{closed}^", f"@@||{opened}^"),
    )
    spec = h.DnsblCase(
        aliasname="smoke5895idn",
        feed_url=exempt_url,
        header="smoke5895idn",
        mode=h.DnsblMode.VIP,
        whitelist=[opened],
        idn_mode="on",
    )
    h.unblock_egress()
    try:
        h.inject(deployed_vm, spec)
        h.reload(deployed_vm, "updatednsbl")
        h.unblock_egress()
        _expect(client_vm, ((closed, "blocked"), (opened, "opened")))
    finally:
        h.unblock_egress()
        h.reset(deployed_vm)


def test_idn_confusable_keeps_a_name_closed_when_a_feed_exempts_it(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """IDN Confusable keeps a name it blocks closed when a feed exempts it. The Whitelist opens one."""
    closed = "xn--pple-43d.com"
    opened = "xn--mxa00ab.com"
    exempt_url = h.write_local_feed(
        deployed_vm, "smoke_5895_conf_exc.txt", h.abp_feed(f"@@||{closed}^", f"@@||{opened}^")
    )
    spec = h.DnsblCase(
        aliasname="smoke5895conf",
        feed_url=exempt_url,
        header="smoke5895conf",
        mode=h.DnsblMode.VIP,
        whitelist=[opened],
        idn_mode="confusable",
        idn_block_malicious=True,
    )
    h.unblock_egress()
    try:
        h.inject(deployed_vm, spec)
        h.reload(deployed_vm, "updatednsbl")
        h.unblock_egress()
        _expect(client_vm, ((closed, "blocked"), (opened, "opened")))
    finally:
        h.unblock_egress()
        h.reset(deployed_vm)


def test_a_permit_source_leaves_a_blacklisted_tld_closed(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """A Permit source leaves a blacklisted suffix closed, and opens a .com name a feed blocks."""
    tld = f"pfb5895{uuid.uuid4().hex}"
    blacklisted = f"shop.{tld}"
    com_name = h.unique_domain("pfb5895permit")
    deny_url = h.write_local_feed(deployed_vm, "smoke_5895_permit_deny.txt", h.abp_feed(f"||{com_name}^"))
    permit_url = h.write_local_feed(deployed_vm, "smoke_5895_permit.txt", f"{blacklisted}\n{com_name}\n")
    deny = h.DnsblCase(
        aliasname="smoke5895deny",
        feed_url=deny_url,
        header="smoke5895deny",
        mode=h.DnsblMode.VIP,
    )
    permit = h.DnsblCase(
        aliasname="smoke5895permit",
        feed_url=permit_url,
        header="smoke5895permit",
        mode=h.DnsblMode.VIP,
    )
    h.unblock_egress()
    try:
        h.inject_dnsbl_lists(deployed_vm, [(deny, "Deny"), (permit, "Permit")])
        _write_tld_blacklist(deployed_vm, tld)
        wildcard = h.config_get(deployed_vm, f"{h.CFG_DNSBL_SETTINGS}/tld_wildcard")
        assert wildcard == "on", f"Wildcard Blocking: expected 'on', got {wildcard!r}"
        stored = h.config_get(deployed_vm, f"{h.CFG_DNSBL_SETTINGS}/tld_wildcard_blacklist")
        expect_stored = h._b64_textarea([tld])
        assert stored == expect_stored, f"TLD Blacklist: expected {expect_stored!r}, got {stored!r}"
        h.reload(deployed_vm, "updatednsbl")
        h.unblock_egress()
        _expect(client_vm, ((blacklisted, "blocked"), (com_name, "opened")))
    finally:
        h.unblock_egress()
        h.reset(deployed_vm)
