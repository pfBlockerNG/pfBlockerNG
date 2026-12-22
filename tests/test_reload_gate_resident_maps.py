"""What the module's reload RAM gate charges.

The maps Unbound keeps resident beside the feed lists -- the whitelist (user whitelist and
unlock), the TOP1M names, the HSTS list and the PSL rules -- are part of the live set, and the
next build reads them again, so both sides of the projection charge them.

An element-hiding line, which the build drops, costs what reading a line costs, not the ABP rule
cost, so a cosmetic-heavy list is not declined for rules it never builds. Any other ABP rule line
costs the ABP rule charge, also one whose options the build drops (an over-charge).

The gate is driven through ``_reload_run_swap`` with total RAM sized for exactly 4000 entries of
``RELOAD_BYTES_PER_ENTRY`` (plus the headroom); the live set is the snapshot a real
``_build_swap_snapshot`` built from a published manifest.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import unboundmodule

import pfb_unbound as P

_RAM_FOR_4000 = P.RELOAD_RAM_HEADROOM_BYTES + 4000 * P.RELOAD_BYTES_PER_ENTRY


def _names(count: int, prefix: str) -> list[str]:
    return ["{}{}.example.com".format(prefix, i) for i in range(count)]


def _publish(
    directory: Path,
    raws: dict[str, list[str]],
    *,
    config: dict[str, Any] | None = None,
    top1m: list[str] | None = None,
    top1m_rows: bool = False,
) -> str:
    """Publish a manifest (one row per raw file) and its raw files into ``directory``."""
    directory.mkdir(parents=True, exist_ok=True)
    for name, lines in raws.items():
        (directory / name).write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    manifest_config = dict(config or {})
    if top1m is not None:
        manifest_config["top1m_enabled"] = True
        # The fixed sidecar holds one bare domain per line (#1542).
        (directory / "pfb_py_top1m.txt").write_text("".join(name + "\n" for name in top1m), encoding="utf-8")
    feeds = []
    for i, name in enumerate(raws):
        row: dict[str, Any] = {"raw": name, "feed": "F{}".format(i), "group": "G", "log_flag": "1"}
        if top1m_rows:
            row["top1m"] = True
        feeds.append(row)
    path = directory / "pfb_py_sources.json"
    path.write_text(json.dumps({"version": 1, "config": manifest_config, "feeds": feeds}), encoding="utf-8")
    return str(path)


def _psl_text(rules: list[str]) -> str:
    return "\n".join([P._PSL_ICANN_BEGIN, *rules, P._PSL_ICANN_END, P._PSL_PRIVATE_BEGIN, P._PSL_PRIVATE_END]) + "\n"


@pytest.fixture
def gate(tmp_path: Path, monkeypatch: Any) -> Any:
    """Module state for one gate run: no ini, no count writes, RAM for 4000 entries."""
    P.pfb["pfb_unbound.ini"] = str(tmp_path / "absent.ini")
    P.pfb["pfb_py_count"] = "pfb_py_count"
    P.pfb["pfb_py_regex_count"] = "pfb_py_regex_count"
    P.pfb["pfb_py_resident_count"] = "pfb_py_resident_count"
    P.pfb["pfb_py_hsts"] = str(tmp_path / "pfb_py_hsts.txt")
    P.pfb["pfb_py_psl"] = str(tmp_path / "dnsbl_psl")
    monkeypatch.setattr(P, "dnsbl_emit_count", lambda *a, **k: True)
    monkeypatch.setattr(P, "_reload_total_ram_bytes", lambda: _RAM_FOR_4000)

    class Gate:
        def live(self, manifest: str) -> P.Snapshot:
            """Build the live snapshot from ``manifest`` as the watcher would, and install it."""
            P.pfb["pfb_py_sources"] = manifest
            snapshot = P._build_swap_snapshot()
            assert snapshot is not None, "the live manifest must build"
            P._snapshot = snapshot
            return snapshot

        def swaps(self, manifest: str) -> bool:
            """Run one gated reload of ``manifest``; True iff the builder ran and was swapped in."""
            P.pfb["pfb_py_sources"] = manifest
            old = P._snapshot
            built: list[P.Snapshot] = []

            def builder() -> P.Snapshot:
                snapshot = P.Snapshot(
                    data_db={"new.example.com": {"log": "1", "index": 0, "important": False}},
                    zone_db={},
                    white_db={},
                    regex_db={},
                    allow_regex_db={},
                    user_regex_db={},
                    user_allow_regex_db={},
                    feed_group_index_db={},
                    hsts_db={},
                )
                built.append(snapshot)
                return snapshot

            swapped = P._reload_run_swap(builder)
            assert swapped == bool(built), "swap reported {} but the builder ran {} time(s)".format(swapped, len(built))
            assert (P._snapshot is not old) == swapped
            P._snapshot = old
            return swapped

    return Gate()


# --------------------------------------------------------------------------- #
# The live side -- the resident maps of the snapshot that is serving
# --------------------------------------------------------------------------- #


class TestTheLiveResidentMapsArePartOfTheLiveSet:
    """Given a live set whose only entries are a resident map, a new list of 3999 rows fits RAM for
    4000 entries beside one resident entry, and is declined beside two."""

    @pytest.mark.parametrize("key", ["user_whitelist", "user_unlock"])
    def test_the_live_whitelist_is_charged(self, gate: Any, tmp_path: Path, key: str) -> None:
        incoming = _publish(tmp_path / "new", {"a.txt": _names(3999, "n")})
        gate.live(_publish(tmp_path / "one", {"live.txt": []}, config={key: ["w0.example.com"]}))
        assert gate.swaps(incoming) is True, "one live {} entry plus 3999 new rows fit".format(key)
        gate.live(_publish(tmp_path / "two", {"live.txt": []}, config={key: _names(2, "w")}))
        assert gate.swaps(incoming) is False, "two live {} entries plus 3999 new rows do not".format(key)

    def test_the_live_hsts_list_is_charged(self, gate: Any, tmp_path: Path) -> None:
        P.pfb["python_hsts"] = True
        hsts = tmp_path / "pfb_py_hsts.txt"
        incoming = _publish(tmp_path / "new", {"a.txt": _names(3999, "n")})
        live = _publish(tmp_path / "live", {"live.txt": []})
        hsts.write_text("h0.example\n", encoding="utf-8")
        gate.live(live)
        hsts.unlink()  # the next build reads no HSTS list, so only the live one is charged
        assert gate.swaps(incoming) is True, "one live HSTS entry plus 3999 new rows fit"
        hsts.write_text("h0.example\nh1.example\n", encoding="utf-8")
        gate.live(live)
        hsts.unlink()
        assert gate.swaps(incoming) is False, "two live HSTS entries plus 3999 new rows do not"

    def test_the_live_psl_rules_are_charged(self, gate: Any, tmp_path: Path) -> None:
        psl = tmp_path / "dnsbl_psl"
        incoming = _publish(tmp_path / "new", {"a.txt": _names(3999, "n")})
        live = _publish(tmp_path / "live", {"live.txt": []})
        for rules, fits in ((["pa"], True), (["pa", "pb"], False)):
            psl.write_text(_psl_text(rules), encoding="utf-8")
            P.pfb["python_tld_wildcard"] = True
            gate.live(live)
            P.pfb["python_tld_wildcard"] = False  # the next build reads no PSL, so only the live rules are charged
            assert gate.swaps(incoming) is fits, "{} live PSL rule(s) plus 3999 new rows: fits={}".format(
                len(rules), fits
            )

    def test_the_live_top1m_names_are_charged(self, gate: Any, tmp_path: Path) -> None:
        # One live zone row in a Group that ticks TOP1M Whitelist: the zone entry holds the TOP1M
        # names, so they stay resident.
        incoming = _publish(tmp_path / "new", {"a.txt": _names(3997, "n")})
        two = gate.live(
            _publish(tmp_path / "two", {"live.txt": ["||x.example.org^"]}, top1m=_names(2, "t"), top1m_rows=True)
        )
        assert two.zone_db, "the fixture row must be a zone entry"
        assert gate.swaps(incoming) is True, "one live row, two live TOP1M names and 3997 new rows fit"
        gate.live(
            _publish(tmp_path / "three", {"live.txt": ["||x.example.org^"]}, top1m=_names(3, "t"), top1m_rows=True)
        )
        assert gate.swaps(incoming) is False, "one live row, three live TOP1M names and 3997 new rows do not"

    def test_top1m_names_a_subdomain_mask_keeps_are_charged(self, gate: Any, tmp_path: Path) -> None:
        # An unfiltered '.x^' before a TOP1M-filtered '||x^' on the same key: the key's entry is
        # unfiltered, but its apex payload keeps the TOP1M filter, so the names stay resident.
        live = tmp_path / "live"
        live.mkdir()
        (live / "a.txt").write_text("||x.example.org^\n", encoding="utf-8")
        (live / "b.txt").write_text(".x.example.org^\n", encoding="utf-8")
        (live / "pfb_py_top1m.txt").write_text("".join(n + "\n" for n in _names(3, "t")), encoding="utf-8")
        feeds = [
            {"raw": "b.txt", "feed": "F1", "group": "G1", "log_flag": "1"},
            {"raw": "a.txt", "feed": "F0", "group": "G0", "log_flag": "1", "top1m": True},
        ]
        manifest = live / "pfb_py_sources.json"
        manifest.write_text(
            json.dumps({"version": 1, "config": {"top1m_enabled": True}, "feeds": feeds}), encoding="utf-8"
        )
        snap = gate.live(str(manifest))
        apex = snap.zone_db["x.example.org"].get("apex")
        assert isinstance(apex, dict) and "top1m" in apex, "the fixture's apex payload must carry the TOP1M filter"
        assert snap.top1m_count == 3

    def test_top1m_names_no_entry_holds_are_not_charged(self, gate: Any, tmp_path: Path) -> None:
        # An exact row is filtered against TOP1M while the build runs; no entry keeps the names.
        incoming = _publish(tmp_path / "new", {"a.txt": _names(3997, "n")})
        live = gate.live(
            _publish(tmp_path / "live", {"live.txt": ["x.example.org"]}, top1m=_names(3, "t"), top1m_rows=True)
        )
        assert not live.zone_db, "the fixture row must be an exact entry"
        assert live.top1m_count == 0
        assert gate.swaps(incoming) is True, "one live row and 3997 new rows fit; the three TOP1M names are gone"


class TestTheResidentCountIsEmittedForPhp:
    """PHP's pre-flip gate reads the live resident maps from ``pfb_py_resident_count``."""

    def test_a_swap_emits_the_new_snapshots_resident_count(self, tmp_path: Path, monkeypatch: Any) -> None:
        P.pfb["pfb_py_count"] = str(tmp_path / "pfb_py_count")
        P.pfb["pfb_py_regex_count"] = str(tmp_path / "pfb_py_regex_count")
        P.pfb["pfb_py_resident_count"] = str(tmp_path / "pfb_py_resident_count")
        emitted: dict[str, int] = {}
        monkeypatch.setattr(P, "dnsbl_emit_count", lambda path, count: emitted.update({path: count}) or True)
        snapshot = P.Snapshot(
            data_db={},
            zone_db={},
            white_db={name: {"wildcard": False, "important": True, "band": 6} for name in _names(2, "w")},
            regex_db={},
            allow_regex_db={},
            user_regex_db={},
            user_allow_regex_db={},
            feed_group_index_db={},
            hsts_db={"h0.example": 0, "h1.example": 0, "h2.example": 0},
            psl_rules=P.PslRules(
                icann_exact=("pa",),
                icann_wildcard=("pb",),
                icann_exception=("pc",),
                private_exact=("pd",),
                private_wildcard=("pe",),
                private_exception=("pf",),
            ),
            top1m_count=4,
        )
        assert P.rebuild_and_swap(lambda: snapshot) is True
        assert emitted.get(P.pfb["pfb_py_resident_count"]) == 15, (
            "2 whitelist + 3 HSTS + 6 PSL + 4 TOP1M, got {}".format(emitted)
        )

    def test_init_emits_the_loaded_resident_count(self, tmp_path: Path, monkeypatch: Any) -> None:
        (tmp_path / "pfb_unbound.ini").write_text(
            "[MAIN]\npython_enable = true\npython_hsts = true\n", encoding="utf-8"
        )
        (tmp_path / "pfb_py_hsts.txt").write_text("h0.example\nh1.example\nh2.example\n", encoding="utf-8")
        _publish(tmp_path, {"a.txt": ["a.example.com"]}, config={"user_whitelist": _names(2, "w")})
        monkeypatch.chdir(tmp_path)
        P.pfb["mod_maxminddb_e"] = "stub"
        P.pfb["mod_threading_e"] = "stub"
        P.pfb["mod_sqlite3_e"] = "stub"
        P.pfb["mod_sqlite3"] = False
        P.pfb["mod_threading"] = False
        try:
            assert P.init_standard(0, unboundmodule.module_env()) is True
            resident = tmp_path / "pfb_py_resident_count"
            assert resident.is_file(), "init wrote no pfb_py_resident_count"
            assert resident.read_text(encoding="utf-8").strip() == "5", "2 whitelist + 3 HSTS entries"
        finally:
            P.deinit(0)

    def test_init_counts_the_psl_rules_and_the_top1m_names_it_keeps(self, tmp_path: Path, monkeypatch: Any) -> None:
        (tmp_path / "pfb_unbound.ini").write_text(
            "[MAIN]\npython_enable = true\npython_tld_wildcard = true\n", encoding="utf-8"
        )
        psl = tmp_path / "dnsbl_psl"
        psl.write_text(_psl_text(["pa", "pb"]), encoding="utf-8")
        _publish(tmp_path, {"a.txt": ["||a.example.com^"]}, top1m=_names(3, "t"), top1m_rows=True)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setitem(P.pfb, "pfb_py_psl", str(psl))
        P.pfb["mod_maxminddb_e"] = "stub"
        P.pfb["mod_threading_e"] = "stub"
        P.pfb["mod_sqlite3_e"] = "stub"
        P.pfb["mod_sqlite3"] = False
        P.pfb["mod_threading"] = False
        try:
            assert P.init_standard(0, unboundmodule.module_env()) is True
            assert P._snapshot.top1m_count == 3, "init's snapshot keeps the TOP1M names its zone entry holds"
            resident = (tmp_path / "pfb_py_resident_count").read_text(encoding="utf-8").strip()
            assert resident == "5", "2 PSL rules + 3 TOP1M names, got {}".format(resident)
        finally:
            P.deinit(0)


# --------------------------------------------------------------------------- #
# The incoming side -- what the next build reads besides the raw files
# --------------------------------------------------------------------------- #


class TestTheNextBuildsResidentInputsAreCharged:
    """Given an empty live set, 3998 new rows fit RAM for 4000 entries beside two more entries the
    next build reads, and are declined beside three."""

    def test_the_new_whitelist_and_unlock_lists_are_charged(self, gate: Any, tmp_path: Path) -> None:
        gate.live(_publish(tmp_path / "live", {"live.txt": []}))
        raws = {"a.txt": _names(3998, "n")}
        fits = _publish(
            tmp_path / "fits", raws, config={"user_whitelist": ["w0.example.com"], "user_unlock": ["u0.example.com"]}
        )
        assert gate.swaps(fits) is True, "3998 rows, one whitelist and one unlock entry fit"
        over = _publish(
            tmp_path / "over", raws, config={"user_whitelist": _names(2, "w"), "user_unlock": ["u0.example.com"]}
        )
        assert gate.swaps(over) is False, "one more whitelist entry does not"

    def test_the_hsts_list_is_charged_while_hsts_is_on(self, gate: Any, tmp_path: Path) -> None:
        gate.live(_publish(tmp_path / "live", {"live.txt": []}))
        incoming = _publish(tmp_path / "new", {"a.txt": _names(3998, "n")})
        (tmp_path / "pfb_py_hsts.txt").write_text("h0.example\nh1.example\nh2.example\n", encoding="utf-8")
        assert gate.swaps(incoming) is True, "HSTS off: the list is not read, so 3998 rows fit"
        P.pfb["python_hsts"] = True
        assert gate.swaps(incoming) is False, "HSTS on: its three lines are read beside 3998 rows"

    def test_the_psl_authority_is_charged_while_the_build_reads_it(self, gate: Any, tmp_path: Path) -> None:
        gate.live(_publish(tmp_path / "live", {"live.txt": []}))
        incoming = _publish(tmp_path / "new", {"a.txt": _names(3990, "n")})
        # Four marker lines and seven rules: eleven lines.
        (tmp_path / "dnsbl_psl").write_text(_psl_text(["p{}".format(i) for i in range(7)]), encoding="utf-8")
        assert gate.swaps(incoming) is True, "every PSL gate off: the authority is not read"
        for flag, value in (
            ("python_tld_wildcard", True),
            ("tld_allow", True),
            ("psl_feed_private_policy", "apex"),
            ("psl_feed_icann_policy", "ignore"),
        ):
            P.pfb[flag] = value
            assert gate.swaps(incoming) is False, "{}={!r}: the authority's 11 lines are read".format(flag, value)
            P.pfb.pop(flag)
            P.pfb.setdefault("python_tld_wildcard", False)
            P.pfb.setdefault("tld_allow", False)


# --------------------------------------------------------------------------- #
# Lines the build drops are charged as a plain line, not as an ABP rule
# --------------------------------------------------------------------------- #


class TestAbpLinesTheBuildDropsCostAPlainLine:
    """Given one live entry, 3999 new lines fit RAM for 4000 entries only at the plain line charge;
    a 4000th line does not."""

    @pytest.mark.parametrize(
        "shape",
        [
            "example{}.com##.banner",
            "##.ad-{}",
            "example{}.com#@#.ad",
            "example{}.com#?#div:has(.ad)",
        ],
    )
    def test_a_dropped_abp_line_is_charged_as_a_plain_line(self, gate: Any, tmp_path: Path, shape: str) -> None:
        assert P._dnsbl_is_abp_rule_line(shape.format(0)), "the fixture line must be a captured ABP line"
        assert P.parse_abp(shape.format(0)) is None, "and one the build drops"
        gate.live(_publish(tmp_path / "live", {"live.txt": ["x.example.org"]}))
        lines = [shape.format(i) for i in range(4000)]
        assert gate.swaps(_publish(tmp_path / "fits", {"a.txt": lines[:3999]})) is True, "3999 dropped lines fit"
        assert gate.swaps(_publish(tmp_path / "over", {"a.txt": lines})) is False, "a 4000th line does not"

    @pytest.mark.parametrize(
        "shape",
        [
            "||n{}.example.com^$important",
            "||n{}.example.com^$badfilter",
            "@@||n{}.example.com^",
            "||n{}.example.com^$\x0cimportant",
            "/ads{}[0-9]+/",
            "@@/ads{}/$important",
            "/ads{}/$badfilter",
        ],
    )
    def test_a_kept_abp_rule_still_costs_the_abp_rule_charge(self, gate: Any, tmp_path: Path, shape: str) -> None:
        assert P.parse_abp(shape.format(0)) is not None, "the fixture line must be one the build keeps"
        self._abp_rule_charge(gate, tmp_path, shape)

    @pytest.mark.parametrize(
        "shape",
        [
            "||n{}.example.com^$third-party",
            "||n{}.example.com^$script,domain=example.org",
            "@@||n{}.example.com^$elemhide",
            "/ads{}[0-9]+/$domain=example.org",
            "@@/ads{}/$popup",
            "@@example{}.com",
            "||n{}.example.com^$important\x00",
        ],
    )
    def test_a_rule_whose_options_the_build_drops_costs_the_abp_rule_charge(
        self, gate: Any, tmp_path: Path, shape: str
    ) -> None:
        # No element-hiding marker: charged as an ABP rule, an over-charge the gate accepts.
        assert P.parse_abp(shape.format(0)) is None, "the fixture line is one the build drops"
        self._abp_rule_charge(gate, tmp_path, shape)

    @staticmethod
    def _abp_rule_charge(gate: Any, tmp_path: Path, shape: str) -> None:
        gate.live(_publish(tmp_path / "live", {"live.txt": ["x.example.org"]}))
        lines = [shape.format(i) for i in range(1546)]
        # 1545 x 828 = 1,279,260 B fits the 1,279,680 B left beside one live entry; 1546 do not.
        assert gate.swaps(_publish(tmp_path / "fits", {"a.txt": lines[:1545]})) is True
        assert gate.swaps(_publish(tmp_path / "over", {"a.txt": lines})) is False


def test_the_hsts_and_psl_files_are_charged_without_the_caller_naming_them(
    gate: Any, tmp_path: Path, monkeypatch: Any
) -> None:
    # The function collects the files the next build reads itself: no caller can leave them out.
    manifest = _publish(tmp_path / "new", {"a.txt": _names(10, "n")})
    (tmp_path / "pfb_py_hsts.txt").write_text("h0.example\nh1.example\nh2.example\n", encoding="utf-8")
    (tmp_path / "dnsbl_psl").write_text(_psl_text(["p0"]), encoding="utf-8")
    monkeypatch.setitem(P.pfb, "python_hsts", True)
    monkeypatch.setitem(P.pfb, "python_tld_wildcard", True)
    charged = P._reload_incoming_bytes(manifest)
    assert charged == (10 + 3 + 5) * P.RELOAD_BYTES_PER_ENTRY, "ten rows, three HSTS lines and five PSL lines"


def test_an_anchor_rule_carrying_a_cosmetic_marker_is_charged_as_a_plain_line(gate: Any, tmp_path: Path) -> None:
    # The build drops any line holding an element-hiding marker, an anchored one included.
    assert P.parse_abp("||n0.example.com^##.ad") is None
    gate.live(_publish(tmp_path / "live", {"live.txt": ["x.example.org"]}))
    lines = ["||n{}.example.com^##.ad".format(i) for i in range(3999)]
    assert gate.swaps(_publish(tmp_path / "fits", {"a.txt": lines})) is True, "3999 such lines fit at 320 B"
