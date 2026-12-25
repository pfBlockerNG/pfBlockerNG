"""Issue #3455: hermetic contract of the pure oracles behind ``tests/smoke/test_ha_policy_authority.py``.

The live proof runs on two real guests. Two of its assertions lean on a helper that computes the expected answer (the
labels the copied-object detector gives pfB rules, and the attributes in which a copied rule differs from the generated
one), so each is pinned here with a case that fails when its rule is dropped: a wrong oracle would let the live test
pass vacuously or fail for the wrong reason.
"""

from __future__ import annotations

import importlib
from contextlib import ExitStack
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest


@pytest.fixture(scope="module")
def ha() -> ModuleType:
    return importlib.import_module("tests.smoke.test_ha_policy_authority")


# --------------------------------------------------------------------------- #
# rule_labels / expected_rule_findings
# --------------------------------------------------------------------------- #


def _rule(descr: str, interface: str = "wan", **extra: Any) -> dict[str, Any]:
    return {
        "descr": descr,
        "interface": interface,
        "type": "block",
        "created": {"time": "1"},
        "updated": {"time": "2"},
        **extra,
    }


def test_labels_number_rules_that_share_a_descr_and_drop_the_time_stamps(ha: ModuleType) -> None:
    labels = ha.rule_labels([_rule("pfB_a auto rule"), _rule("pfB_b auto rule"), _rule("pfB_a auto rule", "lan")])

    assert list(labels) == ["pfB_a auto rule#0", "pfB_b auto rule#0", "pfB_a auto rule#1"]
    assert "created" not in labels["pfB_a auto rule#0"] and "updated" not in labels["pfB_a auto rule#0"]
    assert labels["pfB_a auto rule#1"]["interface"] == "lan"


def test_labels_replace_what_the_detector_replaces(ha: ModuleType) -> None:
    """The detector keeps ``[A-Za-z0-9_. ?-]`` and writes ``?`` for the rest (PFB_SYNC_COPIED_LABEL_CLASS)."""
    labels = ha.rule_labels([_rule("pfB_x<y>&z auto rule")])

    assert list(labels) == ["pfB_x?y??z auto rule#0"]


def test_findings_name_each_differing_attribute_and_only_those(ha: ModuleType) -> None:
    copied = [_rule("pfB_a auto rule", "lan", gateway="gw"), _rule("pfB_b auto rule", "lan")]
    generated = [_rule("pfB_a auto rule", "wan"), _rule("pfB_b auto rule", "lan")]

    findings = ha.expected_rule_findings(copied, generated)

    assert findings == {"pfB_a auto rule#0": ["gateway", "interface"]}


def test_identical_copies_have_no_findings(ha: ModuleType) -> None:
    rules = [_rule("pfB_a auto rule"), _rule("pfB_b auto rule", "lan")]

    assert ha.expected_rule_findings(rules, [dict(rule, created={"time": "9"}) for rule in rules]) == {}


def test_a_different_rule_set_is_a_broken_premise_not_an_empty_answer(ha: ModuleType) -> None:
    """If the copy and the node do not generate one rule set, "no findings" would be a vacuous expectation."""
    with pytest.raises(AssertionError, match="not the same rules"):
        ha.expected_rule_findings(
            [_rule("pfB_a auto rule"), _rule("pfB_only_here auto rule")], [_rule("pfB_a auto rule")]
        )


# --------------------------------------------------------------------------- #
# Per-test undo and what a record print may show
# --------------------------------------------------------------------------- #


def _undo_rig(ha: ModuleType, monkeypatch: pytest.MonkeyPatch, *, reset_fails: bool) -> list[str]:
    calls: list[str] = []

    def reset(_pair: object, _baseline: object) -> None:
        calls.append("reset")
        if reset_fails:
            raise AssertionError("reset did not take")

    monkeypatch.setattr(ha, "reset_pair", reset)
    monkeypatch.setattr(ha, "assert_dnsbl_vips", lambda _pair, when: calls.append(f"vips: {when}"))
    monkeypatch.setattr(ha, "wait_carp_state", lambda _vm, state, node: calls.append(f"carp {node} {state}"))
    return calls


def test_the_per_test_undo_runs_its_callbacks_then_the_reset_then_the_vip_and_carp_checks(
    ha: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _undo_rig(ha, monkeypatch, reset_fails=False)
    stack = ExitStack()
    stack.callback(calls.append, "test callback")

    ha.undo_per_test(SimpleNamespace(primary=object(), secondary=object()), object(), stack)

    assert calls == [
        "test callback",
        "reset",
        "vips: after the per-test reset",
        "carp primary MASTER",
        "carp secondary BACKUP",
    ]


def test_a_failed_reset_still_runs_the_vip_and_carp_checks_and_is_raised(
    ha: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reset that does not take must not hide which VIP is gone or that the roles did not come back."""
    calls = _undo_rig(ha, monkeypatch, reset_fails=True)

    with pytest.raises(AssertionError, match="reset did not take"):
        ha.undo_per_test(SimpleNamespace(primary=object(), secondary=object()), object(), ExitStack())

    assert calls == ["reset", "vips: after the per-test reset", "carp primary MASTER", "carp secondary BACKUP"]


def test_a_failed_test_callback_still_resets_the_pair(ha: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _undo_rig(ha, monkeypatch, reset_fails=False)
    stack = ExitStack()
    stack.callback(lambda: (_ for _ in ()).throw(RuntimeError("nic undo failed")))

    with pytest.raises(RuntimeError, match="nic undo failed"):
        ha.undo_per_test(SimpleNamespace(primary=object(), secondary=object()), object(), stack)

    assert calls[0] == "reset", f"the baseline reset must run after a failing test callback: {calls}"


def test_show_prints_the_record_with_every_secret_redacted(ha: ModuleType, capsys: pytest.CaptureFixture[str]) -> None:
    ha.show("log lines", {"stdout": "auth with s3cret/x and s3cret%2Fx"}, secrets=["s3cret/x"])

    out = capsys.readouterr().out
    assert out.startswith("[HA3455] log lines: ") and "REDACTED" in out
    assert "s3cret" not in out, f"a secret survived the redaction: {out!r}"
