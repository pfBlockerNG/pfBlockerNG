"""ADR-62 — the closing §7 acceptance rows (live pfSense VM).

Retiring PHP's feed-level ABP classification (``$easylist``/header-sniff/
``$validate_header``) in favour of a single per-line capture predicate
(``pfb_dnsbl_is_abp_rule_line``, mirrored in Python's per-line routing) is proven
off-appliance by the byte-identity corpus (``tests/test_adr62_*``,
``tests/php/Adr62*Test.php``). This module supplies the AUTOMATED live-VM rows
ADR.md §7 requires for Accepted (CLAUDE.md "ADR acceptance" — automated tests, not
a manual sign-off): each of the seven acceptance rows maps to one test here, or to
an existing case elsewhere (noted in the row's docstring) that already covers it.

DESELECTED from the default ``python -m pytest`` (``--ignore=tests/smoke`` in
pyproject.toml). Run only by the smoke workflow::

    python -m pytest tests/smoke -m smoke --override-ini="addopts="

Row -> test map (ADR.md §7):
  1. Plain hosts feed            -> test_smoke_feeds.py::test_dnsbl_http_hosts_feed_loads (reused, unchanged by ADR-62)
  2. ABP feed, full shape set    -> test_adr62_abp_full_shape_set_no_marker (this module)
  3. Mixed plain feed, D2        -> test_adr62_mixed_plain_feed_all_block_delta_d2 (this module)
  4. Bracketed IPv6 vs [Adblock] -> test_adr62_bracketed_ipv6_dnsblip_vs_adblock_marker (this module)
  5. CSV feed type                -> test_adr62_csv_bambenek_feed_blocks (this module)
  6. IDN/punycode                -> test_adr62_idn_raw_unicode_blocks_under_punycode (this module)
  7. TLD-enabled run             -> test_adr62_tld_enabled_run_keeps_plain_row_classification (this module)

These need the booted ``smoke_vm`` fixture, the branch ``.pkg`` (``SMOKE_PKG``), and
the smoke deps; without them they skip cleanly.
"""

from __future__ import annotations

import os
import shlex
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import STUB_DNS_A, SmokeVM, _StubDnsServer

pytestmark = pytest.mark.smoke


def _feed_log_count(vm: SmokeVM, header: str, phrase: str, *, timeout: float = 30.0) -> int:
    """Count main-log lines for THIS feed (``[ <header> ]``) that also contain ``phrase``.

    Mirrors ``test_smoke_feeds.py``'s private helper of the same name/shape (kept local
    here rather than imported across test modules).
    """
    cmd = (
        f"/usr/bin/grep -F {shlex.quote(f'[ {header} ]')} {shlex.quote(h.CORE_MAIN_LOG)} 2>/dev/null "
        f"| /usr/bin/grep -Fc {shlex.quote(phrase)}"
    )
    res = vm.ssh(cmd, timeout=timeout)
    try:
        return int(res.stdout.strip())
    except ValueError:
        return 0


def _set_dnsbl_row_state(vm: SmokeVM, header: str, state: str, *, timeout: float = 30.0) -> None:
    """Flip one DNSBL row's ``state`` field in-place, post-:func:`h.inject`.

    ``DnsblCase`` rows are always emitted 'Enabled' (helpers.py:2307/2484) — no per-row state
    override exists on the dataclass. This reaches into the already-written config for
    the one test that needs a 'Hold' row, rather than widening ``DnsblCase`` for it.
    """
    snippet = (
        f"$lists = config_get_path({h._php_str(h.CFG_DNSBL_LISTS)}, array());\n"  # noqa: SLF001
        "foreach ($lists as $li => $l) {\n"
        "    if (!isset($l['row'])) { continue; }\n"
        "    foreach ($l['row'] as $ri => $r) {\n"
        f"        if (($r['header'] ?? '') === {h._php_str(header)}) {{\n"  # noqa: SLF001
        f"            $lists[$li]['row'][$ri]['state'] = {h._php_str(state)};\n"  # noqa: SLF001
        "        }\n"
        "    }\n"
        "}\n"
        f"config_set_path({h._php_str(h.CFG_DNSBL_LISTS)}, $lists);\n"  # noqa: SLF001
        "write_config('pfBlockerNG smoke #1083: DNSBL row state override');\n"
        "echo 'OK';"
    )
    res = h.php_eval(vm, snippet, timeout=timeout)
    if res.returncode != 0 or "OK" not in res.stdout:
        raise RuntimeError(
            f"_set_dnsbl_row_state({header!r}, {state!r}) failed: rc={res.returncode} {res.stderr!r} {res.stdout!r}"
        )


@pytest.fixture(scope="module")
def deployed_vm(smoke_vm: SmokeVM, client_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[SmokeVM]:
    """Deploy the branch .pkg once for the ADR-62 closing rows (mirrors the ABP module).

    All feeds here are delivered via ``write_local_feed`` (no HTTP mock needed — Part
    C's HTTP-fetch contract is proven elsewhere); egress is managed per-case by
    ``CaseContext``. The DNSBL VIP is injected once (DNSBL force-disables itself
    without one) and System DNS points at the controlled stub.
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
        # MODULE ISOLATION: several cases below enable non-default DNSBL settings
        # (dnsbl_ip_action, tld_enabled) via inject()'s config-merge, which reset()
        # does not clear (same isolation concern test_smoke_abp.py documents).
        try:
            h.clear_dnsbl_settings(smoke_vm)
        except Exception as cleanup_exc:  # noqa: BLE001
            print(f"[smoke] clear_dnsbl_settings failed on ADR-62 teardown (suppressed): {cleanup_exc!r}")
        h.collect_host_diagnostics(smoke_vm)


# --------------------------------------------------------------------------- #
# Row 2 — an ABP-headed feed's full shape set: || blocks, @@|| resolves (already
# proven by test_smoke_feeds.py::test_dnsbl_http_abp_feed_loads), PLUS the shapes
# that test does not cover: a feed /regex/ block, an element-hiding line producing
# NO spurious domain (D2/D3), and — the ADR-62-specific assertion — NO '.abp'
# marker file on-box (the marker mechanism is retired; every feed is tagged
# 'plain' now, per Decision 5).
# --------------------------------------------------------------------------- #


@pytest.mark.timeout(300)
def test_adr62_abp_full_shape_set_no_marker(deployed_vm: SmokeVM, client_vm: SmokeVM) -> None:
    """Row 2: an ABP-headed feed's ||/regex/element-hiding shapes, with NO '.abp' marker.

    Given (before the feed loads) both the anchor and the regex targets RESOLVE via
      the controlled stub, and the element-hiding line's domain-shaped prefix ALSO
      resolves.
    When a feed carrying the ``[Adblock Plus 2.0]`` header plus a ``||anchor^``
      block, a ``/^regex$/`` block, and a ``elem##.ad-banner`` element-hiding line
      loads (Force Update),
    Then the anchor and regex targets are null-blocked (per-line capture routes both
      to ``parse_abp``, unchanged from before this ADR — the header line itself is
      now an ordinary skippable ``[...]`` control line, ADR-62 Decision 1/2), the
      element-hiding target STILL RESOLVES (its domain-shaped prefix must never
      become a spurious block — D2/D3), and the feed's ``.abp`` marker file is
      ABSENT on-box (Decision 5: the marker mechanism is retired; a pre-fix reader
      would find this feed marked ``format_hint='abp'`` via a stray marker file).
    """
    anchor = h.unique_domain("adr62r2anchor")  # ||anchor^ -> must BLOCK
    regex_target = h.unique_domain("adr62r2rx")  # /^regex$/ -> must BLOCK
    elem = h.unique_domain("adr62r2elem")  # elem##.ad-banner -> must RESOLVE (no spurious block)
    regex_line = "/^" + regex_target.replace(".", "\\.") + "$/"
    body = h.abp_feed(f"||{anchor}^", regex_line, f"{elem}##.ad-banner")
    header = "adr62row2"
    feed_url = h.write_local_feed(deployed_vm, "smoke_adr62_row2.txt", body)
    spec = h.DnsblCase(aliasname="adr62row2", feed_url=feed_url, header=header)

    for name in (anchor, regex_target, elem):
        before = h.dns_probe_client(client_vm, name, "A")
        assert h.resolves_to(before, STUB_DNS_A), f"{name} should resolve via stub BEFORE listing, got {before}"
        assert not h.is_null_ip(before), f"{name} unexpectedly null-blocked before any feed: {before}"

    with h.CaseContext(deployed_vm, spec):
        h.unblock_egress()  # the "resolves" probes (elem) must reach the controlled stub
        for name in (anchor, regex_target, elem):
            h.flush_unbound_name(deployed_vm, name)

        ans_anchor = h.dns_probe_client_until(client_vm, anchor, h.is_null_ip)
        assert not h.resolves_to(ans_anchor, STUB_DNS_A), f"{anchor} still resolving after ||{anchor}^: {ans_anchor}"

        ans_regex = h.dns_probe_client_until(client_vm, regex_target, h.is_null_ip)
        assert not h.resolves_to(ans_regex, STUB_DNS_A), (
            f"{regex_target} still resolving after its feed /regex/ block: {ans_regex}"
        )

        ans_elem = h.dns_probe_client(client_vm, elem, "A")
        assert h.resolves_to(ans_elem, STUB_DNS_A), (
            f"element-hiding line {elem}##.ad-banner must NOT block {elem} (D2/D3 no-spurious-domain): {ans_elem}"
        )
        assert not h.is_null_ip(ans_elem), f"{elem} wrongly null-blocked by an element-hiding line: {ans_elem}"

        marker = f"{h.PFB_COREDBDIR}/dnsbl/{header}.abp"
        marker_check = deployed_vm.ssh("/bin/test", "-e", marker)
        assert marker_check.returncode != 0, (
            f"'.abp' marker file {marker} exists on-box — the marker mechanism is retired (ADR-62 Decision 5), "
            f"every feed is tagged 'plain' now: test -e rc={marker_check.returncode}"
        )


# --------------------------------------------------------------------------- #
# Row 3 — a mixed, HEADER-LESS plain feed (hosts + stray ||anchor^ + /regex/):
# ALL THREE block (delta D2 — a feed regex rule, host-mangled and dropped before
# this ADR, is now honoured wherever it occurs).
# --------------------------------------------------------------------------- #


@pytest.mark.timeout(300)
def test_adr62_mixed_plain_feed_all_block_delta_d2(deployed_vm: SmokeVM, client_vm: SmokeVM) -> None:
    """Row 3 (delta D2): a header-less mixed feed — hosts + ||anchor^ + /regex/ — all block.

    Given (before the feed loads) all three names RESOLVE via the controlled stub.
    When a feed with NO ABP header (``[Adblock``/``! Title:``) mixing a hosts-format
      line, a stray ``||anchor^`` anchor, and a ``/^regex$/`` block loads,
    Then all three are null-blocked: the hosts line via the unaffected plain
      pipeline, the anchor via the pre-existing ADR-21 per-line capture, and the
      regex line via ADR-62's broadened capture (delta D2 — pre-ADR-62 this line
      was host-mangled + parse-fail-logged, never a block; the D2 delta's own
      target: a feed regex rule now works wherever it occurs, not only inside a
      header-classified ABP feed).
    """
    hosts_dom = h.unique_domain("adr62r3host")
    anchor_dom = h.unique_domain("adr62r3anchor")
    regex_dom = h.unique_domain("adr62r3rx")
    inline_dom = h.unique_domain("adr62r3inline")
    regex_line = "/^" + regex_dom.replace(".", "\\.") + "$/"
    # The ' ## ' inline-comment row guards the PR #1107 fail-open class: an
    # unanchored '##' capture diverted this line to parse_abp (None) and
    # silently LOST the block; the cosmetic-prefix guard keeps it plain-path.
    body = (
        "\n".join([f"0.0.0.0 {hosts_dom}", f"||{anchor_dom}^", regex_line, f"0.0.0.0 {inline_dom} ## inline comment"])
        + "\n"
    )
    feed_url = h.write_local_feed(deployed_vm, "smoke_adr62_row3.txt", body)
    spec = h.DnsblCase(aliasname="adr62row3", feed_url=feed_url, header="adr62row3")

    for name in (hosts_dom, anchor_dom, regex_dom, inline_dom):
        before = h.dns_probe_client(client_vm, name, "A")
        assert h.resolves_to(before, STUB_DNS_A), f"{name} should resolve via stub BEFORE listing, got {before}"
        assert not h.is_null_ip(before), f"{name} unexpectedly null-blocked before any feed: {before}"

    with h.CaseContext(deployed_vm, spec):
        h.unblock_egress()
        for name in (hosts_dom, anchor_dom, regex_dom, inline_dom):
            h.flush_unbound_name(deployed_vm, name)
            ans = h.dns_probe_client_until(client_vm, name, h.is_null_ip)
            assert not h.resolves_to(ans, STUB_DNS_A), f"{name} still resolving after the mixed feed loaded: {ans}"


# --------------------------------------------------------------------------- #
# Row 4 — a bracketed IPv6 literal collects into the DNSBLIP alias table; a
# genuine '[Adblock Plus 2.0]' marker (also bracket-wrapped) does NOT.
# --------------------------------------------------------------------------- #


@pytest.mark.timeout(300)
def test_adr62_bracketed_ipv6_dnsblip_vs_adblock_marker(deployed_vm: SmokeVM, client_vm: SmokeVM) -> None:
    """Row 4 (Semantics #3): a bracketed IPv6 literal collects; a real [Adblock...] marker does not.

    Scenario: a feed carries the ``[Adblock Plus 2.0]`` header line (a bracket-
    wrapped NON-IPv6 control line — must be SKIPPED, never mistaken for an
    address) followed by a bracketed IPv6 literal (``[2001:db8:aaaa:bbbb::]`` —
    RFC 3849 documentation range, issue #938's shape) and a plain domain (to keep
    the feed a valid DNSBL entry).

    Given the domain RESOLVES via the stub before the feed loads.
    When the feed loads with ``dnsbl_ip_action="Deny_Both"`` (the "DNSBL IP"
      firewall feature) and a Force Update runs,
    Then the domain is null-blocked (feed loaded), the UNWRAPPED IPv6 address
      is present in ``pfB_DNSBLIP_v6`` (``pfb_dnsbl_unbracket_ip6`` — unaffected
      by this ADR, still runs BEFORE the universal control-line skip), and NO
      DNSBLIP_v6 member contains the literal ``Adblock`` text (the header line
      was correctly skipped as a non-IPv6 bracketed control line, never
      misparsed as an address).
    """
    domain = h.unique_domain("adr62r4dom")
    ipv6_lit = "2001:db8:aaaa:bbbb::"  # RFC 3849 documentation range
    ipv4_anchor = "192.0.2.77"  # RFC 5737; delta D6: plain-feed ||<IP>^ now collects
    body = "\n".join([h.ABP_HEADER, f"[{ipv6_lit}]", f"||{ipv4_anchor}^", domain]) + "\n"
    feed_url = h.write_local_feed(deployed_vm, "smoke_adr62_row4.txt", body)
    spec = h.DnsblCase(
        aliasname="adr62row4",
        feed_url=feed_url,
        header="adr62row4",
        dnsbl_ip_action="Deny_Both",
    )

    before = h.dns_probe_client(client_vm, domain, "A")
    assert h.resolves_to(before, STUB_DNS_A), f"{domain} should resolve via stub BEFORE listing, got {before}"

    with h.CaseContext(deployed_vm, spec):
        h.flush_unbound_name(deployed_vm, domain)
        ans = h.dns_probe_client_until(client_vm, domain, h.is_null_ip)
        assert not h.resolves_to(ans, STUB_DNS_A), f"{domain} still resolving after the feed loaded: {ans}"

        h.apply_filter_sync(deployed_vm)
        v6_members = h.pfctl_table_members(deployed_vm, "pfB_DNSBLIP_v6")
        assert h.member_present(v6_members, ipv6_lit), (
            f"bracketed IPv6 literal {ipv6_lit} not collected into pfB_DNSBLIP_v6: {v6_members}"
        )
        assert not any("Adblock" in m for m in v6_members), (
            f"the '[Adblock Plus 2.0]' header line leaked into pfB_DNSBLIP_v6 as a member: {v6_members}"
        )

        # Delta D6 (ADR §2, PR #1107 review): a plain feed's ||<IPv4>^ anchor
        # collects into the DNSBLIP v4 alias (origin/devel silently dropped it).
        v4_members = h.pfctl_table_members(deployed_vm, "pfB_DNSBLIP_v4")
        assert h.member_present(v4_members, ipv4_anchor), (
            f"plain-feed ABP IP anchor ||{ipv4_anchor}^ not collected into pfB_DNSBLIP_v4 (delta D6): {v4_members}"
        )


# --------------------------------------------------------------------------- #
# Row 5 — a representative CSV feed type (Bambenek Consulting 'bbc': 4-col CSV,
# domain detected via csvline[3] containing 'osint.bambenekconsulting.com'). The
# CSV classify/extract switch is now pfb_dnsbl_csv_extract() (issue #1118),
# unit-tested off-appliance by PfbDnsblCsvExtractTest; this row is its live
# end-to-end wiring proof (the download loop has no other off-appliance driver).
# --------------------------------------------------------------------------- #


@pytest.mark.timeout(300)
def test_adr62_csv_bambenek_feed_blocks(deployed_vm: SmokeVM, client_vm: SmokeVM) -> None:
    """Row 5: a Bambenek Consulting ('bbc') CSV-format DNSBL row extracts and blocks.

    Given the CSV row's domain (col 0) RESOLVES via the stub before the feed loads.
    When a single-line 4-column CSV body (``domain,comment,date,url``, with col 3
      containing ``osint.bambenekconsulting.com`` — the bbc detection marker) loads,
    Then the domain is null-blocked — ``pfb_dnsbl_csv_extract()`` (issue #1118)
      extracts col 0 and the extracted domain flows through the SAME plain
      pipeline (host-prefix/scheme/IDN/pfb_filter) as any other domain line.
    """
    domain = h.unique_domain("adr62r5csv")
    body = f"{domain},bambenek-comment,20260101,http://osint.bambenekconsulting.com/manual/index.php\n"
    feed_url = h.write_local_feed(deployed_vm, "smoke_adr62_row5.txt", body)
    spec = h.DnsblCase(aliasname="adr62row5", feed_url=feed_url, header="adr62row5")

    before = h.dns_probe_client(client_vm, domain, "A")
    assert h.resolves_to(before, STUB_DNS_A), f"{domain} should resolve via stub BEFORE listing, got {before}"

    with h.CaseContext(deployed_vm, spec):
        h.flush_unbound_name(deployed_vm, domain)
        ans = h.dns_probe_client_until(client_vm, domain, h.is_null_ip)
        assert not h.resolves_to(ans, STUB_DNS_A), (
            f"CSV-extracted domain {domain} still resolving after the bbc feed loaded: {ans}"
        )


# --------------------------------------------------------------------------- #
# Row 6 — a raw (non-punycode) IDN feed line blocks under its punycode form.
# PHP's idn_to_ascii() converts at parse time (pfblockerng.inc); Python
# never converts (ADR §1.5) — the query MUST use the already-converted form.
# ``café-adr62row6.com`` -> ``xn--caf-adr62row6-dhb.com``, verified against the
# REAL idn_to_ascii() this session (`php -r 'echo idn_to_ascii(...)'`) — a fixed
# literal (like the existing IDN-confusable smoke cases in test_smoke_matrix.py),
# not helpers.unique_domain(), because the exact Unicode shape under test cannot
# be a random hex label.
# --------------------------------------------------------------------------- #


@pytest.mark.timeout(300)
def test_adr62_idn_raw_unicode_blocks_under_punycode(deployed_vm: SmokeVM, client_vm: SmokeVM) -> None:
    """Row 6: a raw Unicode IDN feed line blocks when queried under its punycode form.

    Given the punycode name RESOLVES via the stub before the feed loads.
    When a feed containing the RAW UTF-8 line ``café-adr62row6.com`` loads,
    Then a query for ``xn--caf-adr62row6-dhb.com`` (PHP's ``idn_to_ascii()``
      conversion, verified against the real function) is null-blocked — proving
      the plain pipeline's IDN conversion (unaffected by this ADR) still runs
      for a bare domain line reaching the plain path.
    """
    raw = "café-adr62row6.com"
    punycode = "xn--caf-adr62row6-dhb.com"
    body = f"{raw}\n"
    feed_url = h.write_local_feed(deployed_vm, "smoke_adr62_row6.txt", body)
    spec = h.DnsblCase(aliasname="adr62row6", feed_url=feed_url, header="adr62row6")

    before = h.dns_probe_client(client_vm, punycode, "A")
    assert h.resolves_to(before, STUB_DNS_A), f"{punycode} should resolve via stub BEFORE listing, got {before}"

    with h.CaseContext(deployed_vm, spec):
        h.flush_unbound_name(deployed_vm, punycode)
        ans = h.dns_probe_client_until(client_vm, punycode, h.is_null_ip)
        assert not h.resolves_to(ans, STUB_DNS_A), (
            f"punycode form {punycode} of raw IDN line {raw!r} still resolving after the feed loaded: {ans}"
        )


# --------------------------------------------------------------------------- #
# Row 7 — a TLD-enabled update run does not disturb ordinary plain-row
# classification, in the EXACT shape that triggered issue #1060 (a mixed feed —
# a comma-first plain row alongside a verbatim-captured line — with NO
# ABP-classified feed configured at all, so the old '$abp_feeds' marker glob was
# always empty). Deep TLD-classification correctness (whole-TLD blacklisting,
# the empty-feed-column skip itself) is the Go build tests' job
# (TestDnsblBuildFromManifestMatchesPython in go/pfb_core/dns/decider;
# classification lives in the manifest build since ADR-65) — this row is a coarse live
# end-to-end regression guard that turning tld_wildcard on does not break normal
# DNSBL blocking for the plain/anchor rows sharing that same update pass.
# --------------------------------------------------------------------------- #


@pytest.mark.timeout(300)
def test_adr62_tld_enabled_run_keeps_plain_row_classification(deployed_vm: SmokeVM, client_vm: SmokeVM) -> None:
    """Row 7 (issue #1060 regression guard): TLD mode + a mixed feed still blocks both rows.

    Given both names RESOLVE via the stub before the feed loads.
    When ``tld_wildcard=on`` (no TLD blacklist configured) and a mixed, HEADER-LESS
      feed (a hosts line + a verbatim ``||anchor^`` line — no ABP-classified
      feed anywhere in this pass, matching issue #1060's exact trigger shape)
      loads,
    Then both the hosts-line domain and the anchor domain are null-blocked — the
      TLD-analysis pass's unconditional empty-feed-column skip (ADR-62 Phase 5,
      the surviving half of issue #1060) does not misclassify the comma-first
      plain row just because a verbatim-captured line coexists in the same feed.
    """
    hosts_dom = h.unique_domain("adr62r7bhost")
    anchor_dom = h.unique_domain("adr62r7banchor")
    body = "\n".join([f"0.0.0.0 {hosts_dom}", f"||{anchor_dom}^"]) + "\n"
    feed_url = h.write_local_feed(deployed_vm, "smoke_adr62_row7b.txt", body)
    spec = h.DnsblCase(
        aliasname="adr62row7btld",
        feed_url=feed_url,
        header="adr62row7btld",
        tld_enabled=True,
    )

    for name in (hosts_dom, anchor_dom):
        before = h.dns_probe_client(client_vm, name, "A")
        assert h.resolves_to(before, STUB_DNS_A), f"{name} should resolve via stub BEFORE listing, got {before}"

    with h.CaseContext(deployed_vm, spec):
        for name in (hosts_dom, anchor_dom):
            h.flush_unbound_name(deployed_vm, name)
            ans = h.dns_probe_client_until(client_vm, name, h.is_null_ip)
            assert not h.resolves_to(ans, STUB_DNS_A), (
                f"{name} still resolving with tld_wildcard=on (TLD mode broke ordinary plain-row blocking): {ans}"
            )


# --------------------------------------------------------------------------- #
# Row 8 — issue #1117: the first line of a formerly-"liteparser"-trusted feed
# that needs host-munging must be salvaged, not silently dropped.
#
# Pre-fix, $liteparser=TRUE (set when a feed autodetects as bbc/pon/et, or for a
# user custom list) forced the per-line $lite fast path, skipping the ADR-22
# scheme strip. So a trusted feed's FIRST line carrying a URL-form value in its
# extracted domain column failed pfb_filter(PFB_FILTER_DOMAIN) on the raw string
# and was dropped+logged; the failure flipped the flag FALSE, and a SECOND such
# line was then munged and salvaged. This is the only end-to-end driver of that
# bug: the ADR-62 corpus oracle consumes post-munging .raw fixtures, so it is
# structurally blind to the PHP download/parse loop (its own docstring says so).
# --------------------------------------------------------------------------- #


@pytest.mark.timeout(300)
def test_adr62_liteparser_first_url_line_salvaged_not_dropped(deployed_vm: SmokeVM, client_vm: SmokeVM) -> None:
    """Row 8 (issue #1117): the FIRST URL-form line of a bbc-trusted feed blocks.

    Scenario: the $liteparser fast path skipped host-munging for feeds it trusted
      (custom/bbc/pon/et), silently dropping the first line munging would have fixed.
    Given two bbc-CSV rows whose extracted domain (col 0) is a URL — ``https://<first>``
      then ``https://<second>`` — both RESOLVING via the stub before the feed loads,
    When the feed loads (col 3 carries the Bambenek marker that selects the formerly
      liteparser-trusted 'bbc' type),
    Then BOTH domains are null-blocked. Pre-#1117 the SECOND URL line was salvaged (the
      adaptive reset had flipped the flag) while the FIRST was dropped — so the
      second-line block is the control proving the feed loaded and the URL pipeline
      works, and the first-line block is the fix.
    """
    first_dom = h.unique_domain("adr62r8first")  # first URL line — dropped pre-#1117
    second_dom = h.unique_domain("adr62r8second")  # second URL line — salvaged pre-#1117 (control)
    marker = "http://osint.bambenekconsulting.com/manual/index.php"  # bbc detector, pfblockerng.inc
    body = (
        f"https://{first_dom},bambenek-comment,20260101,{marker}\n"
        f"https://{second_dom},bambenek-comment,20260102,{marker}\n"
    )
    feed_url = h.write_local_feed(deployed_vm, "smoke_adr62_row8.txt", body)
    spec = h.DnsblCase(aliasname="adr62row8", feed_url=feed_url, header="adr62row8")

    for name in (first_dom, second_dom):
        before = h.dns_probe_client(client_vm, name, "A")
        assert h.resolves_to(before, STUB_DNS_A), f"{name} should resolve via stub BEFORE listing, got {before}"

    with h.CaseContext(deployed_vm, spec):
        # Control: the SECOND URL line is salvaged even pre-fix. Poll it to VIP — this is
        # the feed-load/settle transition; once it holds, the whole feed is in place.
        h.flush_unbound_name(deployed_vm, second_dom)
        ans_second = h.dns_probe_client_until(client_vm, second_dom, h.is_null_ip)
        assert not h.resolves_to(ans_second, STUB_DNS_A), (
            f"control: second URL line {second_dom} did not block — the feed failed to load, "
            f"so this test cannot isolate the #1117 first-line bug: {ans_second}"
        )
        # The fix: with the feed settled, the FIRST line's block state is authoritative on
        # the first read (smoke rule: do not loop for the expected value). Pre-#1117 it was
        # dropped and stays resolving via the stub; after the fix it is null-blocked.
        h.flush_unbound_name(deployed_vm, first_dom)
        ans_first = h.dns_probe_client(client_vm, first_dom, "A")
        assert h.is_null_ip(ans_first), (
            f"issue #1117: first URL-form line {first_dom} was dropped, not salvaged — "
            f"$liteparser skipped host-munging for the feed's first trusted line; "
            f"expected a null block, got {ans_first}"
        )
