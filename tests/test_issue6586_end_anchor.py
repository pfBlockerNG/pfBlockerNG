"""issue #6586: a ``|`` at the end of an Adblock rule stands for the end of the name.

In a DNS list it changes nothing about ``||name^``, and ``@@|name^|`` is the name alone. Most rules here are
those of AdGuard's DNS filter and of EasyList's lists, whose URL paths must stay ignored.
"""

from __future__ import annotations

import pytest

import pfb_unbound as P
from tests.test_adr07_emit_wire import _build, _live_label


def _parse(line: str) -> P.Rule | None:
    return P.parse_abp(line, provenance=P.RULE_PROV_FEED, feed="F", group="G", log="1")


@pytest.mark.parametrize(
    ("line", "same"),
    [
        ("@@||www.googleadservices.com^|", "@@||www.googleadservices.com^"),
        ("||clarity.ms^|", "||clarity.ms^"),
        ("||clarity.ms|", "||clarity.ms^"),
        ("||clarity.ms^|$important", "||clarity.ms^$important"),
        ("@@||clarity.ms^|$badfilter", "@@||clarity.ms^$badfilter"),
    ],
)
def test_the_end_anchor_changes_nothing_about_an_anchored_rule(line: str, same: str) -> None:
    rule = _parse(line)
    assert rule is not None
    assert rule == _parse(same)


@pytest.mark.parametrize(
    "line",
    [
        "||cdn77.org^*.mp4|",
        "||anysex.com/*/js|",
        "||dsp.lenovo.com.cn^*&clientType=api|",
        "@@||video.520cc.cc/ad.php|",
        "@@||cdn.us*.exponea.com^|",
        "@@-ds.metric.gstatic.com^|",
        "@@||ads.viralize.tv^|$script,domain=automoto.it|ilquaderno.it|moto.it",
        "@@|example.com^",
        "@@|example.com",
        "@@|data:text^$popup,domain=atspace.cc",
        "@@|blob:$popup,domain=mos.ru",
        "||example.com^||",
    ],
)
def test_other_rules_stay_skipped(line: str) -> None:
    assert _parse(line) is None


def test_an_exception_with_an_end_anchor_opens_the_name() -> None:
    result = _build(
        {
            "ADS": [
                "||googleadservices.com^",
                "@@||www.googleadservices.com^|",
                "||taboola.com^",
                "@@|api.taboola.com^|",
                "||clarity.ms^|",
                # an exact exception and its $badfilter are of another rule than "@@||name^"
                "||adsterra.com^",
                "@@|ads.adsterra.com^|$badfilter",
                "@@||ads.adsterra.com^",
                "@@|partners.adsterra.com^|",
                "@@|partners.adsterra.com^|$badfilter",
                "||notion.so^",
                "@@|affiliate.notion.so^|",
                "@@||affiliate.notion.so^$badfilter",
            ],
            "OTHER": ["||api.taboola.com^"],
        }
    )
    want = {
        "googleadservices.com": "block",
        "www.googleadservices.com": "resolve",
        "x.www.googleadservices.com": "resolve",
        "api.taboola.com": "resolve",  # against the other feed too
        "x.api.taboola.com": "block",
        "www.api.taboola.com": "block",
        "cdn.taboola.com": "block",
        "clarity.ms": "block",
        "www.clarity.ms": "block",
        "ads.adsterra.com": "resolve",
        "x.ads.adsterra.com": "resolve",
        "partners.adsterra.com": "block",
        "affiliate.notion.so": "resolve",
        "x.affiliate.notion.so": "block",
    }
    assert {name: _live_label(result, name) for name in want} == want


def test_a_custom_list_exception_opens_only_its_name() -> None:
    result = _build({"ADS": ["||taboola.com^"], "MINE": ["@@|api.taboola.com^|"]}, user_feeds=["MINE"])
    names = ("api.taboola.com", "x.api.taboola.com", "www.api.taboola.com")
    assert [_live_label(result, name) for name in names] == ["resolve", "block", "block"]
