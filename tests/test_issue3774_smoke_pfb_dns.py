"""The smoke harness turns pfB-DNS on wherever it turns DNSBL on, and gives the Resolver back afterwards.

Issue #3774 (map #3511): #3770 makes DNSBL run only through pfB-DNS, so a harness that enables DNSBL with pfB-DNS off
would stop blocking. These pins are pure (no VM): the harness writers are string builders and the shared state
transitions are driven through stubbed collaborators, so the contract is enforced on every PR rather than only when
the live smoke lane runs.
"""

from __future__ import annotations

import ast
import json
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.smoke import helpers

PFB_DNS_PATH = "installedpackages/pfblockerngdns/config/0/pfb_dns"
PFB_DNS_ON = f"config_set_path('{PFB_DNS_PATH}', 'on');"
PFB_DNS_OFF = f"config_set_path('{PFB_DNS_PATH}', '');"
LOG_TAIL = "dns_proxy.log tail marker line"


class _Vm:
    """Records every guest command in the shared event list, in call order."""

    def __init__(self, events: list[str]) -> None:
        self.events = events

    def ssh(self, *argv: str, **_kw: object) -> SimpleNamespace:
        self.events.append("ssh:" + " ".join(argv))
        return SimpleNamespace(returncode=0, stdout=LOG_TAIL, stderr="")


def _case(**kwargs: object) -> helpers.DnsblCase:
    return helpers.DnsblCase(
        aliasname="smoke3774",
        feed_url="http://127.0.0.1:1/feed.txt",
        header="smoke3774",
        mode=helpers.DnsblMode.NULL,
        **kwargs,  # type: ignore[arg-type]
    )


def _capture_php_eval(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    captured: list[str] = []

    def php_eval(_vm: object, snippet: str, **_kw: object) -> SimpleNamespace:
        captured.append(snippet)
        return SimpleNamespace(returncode=0, stdout="OK", stderr="")

    monkeypatch.setattr(helpers, "php_eval", php_eval)
    return captured


# --- R1: every DNSBL settings replace that turns DNSBL on turns pfB-DNS on in the same write -----------------


def test_dnsbl_settings_replace_that_turns_dnsbl_on_also_turns_pfb_dns_on() -> None:
    """Given DNSBL settings with pfb_dnsbl 'on' When the replace PHP is built
    Then it also stores pfB-DNS 'on', so DNSBL keeps blocking once it runs only through pfB-DNS (#3770)."""
    php = helpers._dnsbl_settings_replace_php({"pfb_dnsbl": "on", "pfb_idn": "on"})

    assert PFB_DNS_ON in php, f"pfb_dnsbl is on but pfB-DNS is not turned on:\n{php}"


@pytest.mark.parametrize("settings", [{}, {"pfb_dnsbl": ""}, {"pfb_dnsbl": "off"}], ids=["absent", "empty", "off"])
def test_dnsbl_settings_replace_without_dnsbl_on_leaves_pfb_dns_alone(settings: dict[str, str]) -> None:
    """Given DNSBL settings that do not turn DNSBL on When the replace PHP is built
    Then it never mentions pfB-DNS: pfB-DNS with DNSBL off only forwards, so it is not this writer's business."""
    php = helpers._dnsbl_settings_replace_php(settings)

    assert PFB_DNS_PATH not in php, f"pfB-DNS touched although DNSBL is not turned on:\n{php}"


def test_inject_and_inject_dnsbl_lists_turn_pfb_dns_on_with_their_dnsbl(monkeypatch: pytest.MonkeyPatch) -> None:
    """Given the two real DNSBL injectors When each builds its config write
    Then both carry the pfB-DNS 'on' line, so no test-local caller needs its own."""
    single = helpers._dnsbl_inject_snippet(_case())
    captured = _capture_php_eval(monkeypatch)
    helpers.inject_dnsbl_lists(_Vm([]), [(_case(), "Deny")])  # type: ignore[arg-type]

    assert PFB_DNS_ON in single, f"inject() does not turn pfB-DNS on:\n{single}"
    assert PFB_DNS_ON in captured[0], f"inject_dnsbl_lists() does not turn pfB-DNS on:\n{captured[0]}"


# --- R2: set_dnsbl_enabled ------------------------------------------------------------------------------------


def test_set_dnsbl_enabled_true_turns_pfb_dns_on_in_the_same_write(monkeypatch: pytest.MonkeyPatch) -> None:
    """Given DNSBL is being enabled When set_dnsbl_enabled(True) writes
    Then pfB-DNS 'on' rides the same write_config as pfb_dnsbl 'on'."""
    captured = _capture_php_eval(monkeypatch)

    helpers.set_dnsbl_enabled(_Vm([]), True)  # type: ignore[arg-type]

    snippet = captured[0]
    assert "$d['pfb_dnsbl'] = 'on';" in snippet, f"DNSBL is not turned on:\n{snippet}"
    assert PFB_DNS_ON in snippet, f"pfB-DNS is not turned on with DNSBL:\n{snippet}"
    assert snippet.count("write_config(") == 1, f"pfB-DNS must ride the same write as DNSBL:\n{snippet}"
    assert snippet.index(PFB_DNS_ON) < snippet.index("write_config("), f"pfB-DNS is set after the write:\n{snippet}"


def test_set_dnsbl_enabled_false_leaves_pfb_dns_untouched(monkeypatch: pytest.MonkeyPatch) -> None:
    """Given DNSBL is being disabled When set_dnsbl_enabled(False) writes
    Then pfB-DNS is not mentioned: the module teardown gives the Resolver back, not this toggle."""
    captured = _capture_php_eval(monkeypatch)

    helpers.set_dnsbl_enabled(_Vm([]), False)  # type: ignore[arg-type]

    snippet = captured[0]
    assert "$d['pfb_dnsbl'] = '';" in snippet, f"DNSBL is not turned off:\n{snippet}"
    assert PFB_DNS_PATH not in snippet, f"disabling DNSBL touched pfB-DNS:\n{snippet}"


# --- R4: release_pfb_dns ----------------------------------------------------------------------------------------


def _arrange_release(
    monkeypatch: pytest.MonkeyPatch,
    *,
    installed: bool = True,
    moved: tuple[bool, ...] = (False,),
    pfb_dns: str = "",
    apply_kwargs: list[dict[str, object]] | None = None,
) -> list[str]:
    """Stub release_pfb_dns's collaborators; the returned list holds only its writes and Updates, in order."""
    events: list[str] = []
    moved_reads = iter(moved)

    def php_eval(_vm: object, snippet: str, **_kw: object) -> SimpleNamespace:
        assert PFB_DNS_OFF in snippet and "write_config(" in snippet, f"unexpected write:\n{snippet}"
        events.append("store pfb_dns ''")
        return SimpleNamespace(returncode=0, stdout="OK", stderr="")

    def reload(_vm: object, scope: str = "update", **_kw: object) -> None:
        events.append(f"reload:{scope}")

    def settled(_vm: object) -> None:
        events.append("no Update runs")

    def apply_update(_vm: object, **kw: object) -> None:
        events.append("apply")
        if apply_kwargs is not None:
            apply_kwargs.append(kw)

    monkeypatch.setattr(helpers, "pkg_installed", lambda _vm, **_kw: installed)
    monkeypatch.setattr(helpers, "_pfb_dns_state", lambda _vm: (pfb_dns, next(moved_reads)))
    monkeypatch.setattr(helpers, "_pfb_dns_moved", lambda _vm: next(moved_reads))
    monkeypatch.setattr(helpers, "php_eval", php_eval)
    monkeypatch.setattr(helpers, "reload", reload)
    monkeypatch.setattr(helpers, "settled_core_update", settled)
    monkeypatch.setattr(helpers, "apply_update", apply_update)
    monkeypatch.setattr(helpers, "wait_unbound_ready", lambda _vm, **_kw: events.append("Unbound answers"))
    return events


RELEASED = ["no Update runs", "store pfb_dns ''", "apply", "Unbound answers"]


def test_release_pfb_dns_does_nothing_when_pfb_dns_is_off_and_the_resolver_is_not_moved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events = _arrange_release(monkeypatch, moved=(False,), pfb_dns="")

    helpers.release_pfb_dns(_Vm([]))  # type: ignore[arg-type]

    assert events == [], f"nothing was moved, yet the harness wrote or reloaded: {events}"


def test_release_pfb_dns_only_stores_off_when_pfb_dns_is_on_but_the_resolver_was_never_moved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events = _arrange_release(monkeypatch, moved=(False,), pfb_dns="on")

    helpers.release_pfb_dns(_Vm([]))  # type: ignore[arg-type]

    assert events == ["store pfb_dns ''"], f"expected a store with no apply (nothing was moved): {events}"


def test_release_pfb_dns_stores_off_and_applies_when_the_resolver_is_moved(monkeypatch: pytest.MonkeyPatch) -> None:
    """Given pfB-DNS holds port 53 (a running proxy, or Unbound running moved for it) When it is released
    Then pfB-DNS is stored off and an apply runs, as a page save starts, once no Update runs, and it returns once
    nothing holds it. Never another Update: while pfBlockerNG is off, Core skips all but an apply (issue #6327)."""
    events = _arrange_release(monkeypatch, moved=(True, False))

    helpers.release_pfb_dns(_Vm([]))  # type: ignore[arg-type]

    assert events == RELEASED, f"wrong release sequence: {events}"


def test_release_pfb_dns_retries_an_apply_deferred_by_core_s_package_restart(monkeypatch: pytest.MonkeyPatch) -> None:
    """Given the release's apply can land inside core's own package restart (the lock is held: Core records it skipped)
    When pfB-DNS is released Then the apply is re-run for a budget, not failed on the first deferral, so the config
    copy that follows never runs under a proxy that still holds the Resolver."""
    kwargs: list[dict[str, object]] = []
    _arrange_release(monkeypatch, moved=(True, False), apply_kwargs=kwargs)

    helpers.release_pfb_dns(_Vm([]))  # type: ignore[arg-type]

    assert len(kwargs) == 1, f"the apply ran {len(kwargs)} times: {kwargs}"
    budget = kwargs[0].get("retry_skipped", 0.0)
    assert isinstance(budget, float) and budget > 0, f"the release's apply does not retry a deferral: {kwargs}"


@pytest.mark.parametrize(
    ("results", "kwargs", "starts", "failure"),
    [
        (("skipped", "success"), {"retry_skipped": 60.0}, 2, None),
        (("skipped", "failed"), {"retry_skipped": 60.0}, 2, "failed"),
        (("skipped",), {}, 1, "skipped"),
    ],
    ids=["skipped-then-applied", "a-failure-is-not-retried", "no-budget"],
)
def test_apply_update_starts_a_skipped_update_again_only_within_a_budget(
    monkeypatch: pytest.MonkeyPatch,
    results: tuple[str, ...],
    kwargs: dict[str, float],
    starts: int,
    failure: str | None,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Given an apply that Core records skipped, since a process outside Core holds the apply's lock
    When a caller asks for a budget Then the apply is started anew until it ran, and what it ended in counts;
    without one the skip raises. A retry that happened is printed."""
    ends = iter(results)
    asked: list[object] = []

    def core_call(_vm: object, method: str, params: dict[str, object]) -> dict[str, object]:
        asked.append((method, params))
        return {"status": 200}

    monkeypatch.setattr(helpers, "core_update_view", lambda _vm: {"running": False, "update": None})
    monkeypatch.setattr(helpers, "core_call", core_call)
    monkeypatch.setattr(helpers, "await_core_update_end", lambda _vm, **_kw: {"update": {"result": next(ends)}})
    monkeypatch.setattr(helpers.time, "sleep", lambda _s: None)

    if failure is None:
        helpers.apply_update(_Vm([]), **kwargs)  # type: ignore[arg-type]
    else:
        with pytest.raises(RuntimeError, match=f"did not succeed.*{failure}"):
            helpers.apply_update(_Vm([]), **kwargs)  # type: ignore[arg-type]

    assert asked == [("StartUpdate", {"trigger": "apply"})] * starts
    assert ("skipped 1 time" in capsys.readouterr().out) == (starts > 1)


def test_release_pfb_dns_waits_until_core_has_given_the_resolver_back(monkeypatch: pytest.MonkeyPatch) -> None:
    """Given Core gives Unbound back in a process of its own, which can end after the apply When pfB-DNS is released
    Then it returns once nothing holds the Resolver, and only then waits for Unbound to answer."""
    events = _arrange_release(monkeypatch, moved=(True, True, True, False))
    monkeypatch.setattr(helpers.time, "sleep", lambda _s: events.append("held"))

    helpers.release_pfb_dns(_Vm([]))  # type: ignore[arg-type]

    assert events == [*RELEASED[:-1], "held", "held", RELEASED[-1]]


def test_release_pfb_dns_fails_loudly_when_the_apply_leaves_the_resolver_moved(monkeypatch: pytest.MonkeyPatch) -> None:
    """Given the apply leaves pfB-DNS holding the Resolver When it is released
    Then the harness raises with expected vs actual instead of wiping config under a running proxy."""
    events = _arrange_release(monkeypatch, moved=(True, True))

    def expires(predicate: Callable[[], bool], **_kw: object) -> None:
        assert not predicate()
        raise RuntimeError("stuck/environment")

    monkeypatch.setattr(helpers, "wait_until", expires)

    with pytest.raises(RuntimeError, match=r"expected.*released.*still"):
        helpers.release_pfb_dns(_Vm([]))  # type: ignore[arg-type]

    assert events == RELEASED[:-1], f"the failure came before the apply ran: {events}"


def test_release_pfb_dns_does_nothing_when_the_package_is_not_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Given the package was uninstalled When the Resolver is released
    Then nothing is read, written or applied: the uninstall gave the Resolver back itself."""
    events = _arrange_release(monkeypatch, installed=False, moved=(True,), pfb_dns="on")

    helpers.release_pfb_dns(_Vm([]))  # type: ignore[arg-type]

    assert events == [], f"the harness touched an uninstalled package: {events}"


def test_a_release_with_nothing_to_do_costs_one_php_read(monkeypatch: pytest.MonkeyPatch) -> None:
    """Given pfB-DNS is off and holds nothing When it is released
    Then the toggle and the ownership come from ONE PHP read: every guest round trip costs seconds, and a release
    runs before every config wipe and restore."""
    reads: list[str] = []

    def php_eval(_vm: object, snippet: str, **_kw: object) -> SimpleNamespace:
        reads.append(snippet)
        fenced = f'{helpers._CFG_VAL_OPEN}["",false]{helpers._CFG_VAL_CLOSE}'
        return SimpleNamespace(returncode=0, stdout=fenced, stderr="")

    def update(*_a: object, **_kw: object) -> None:
        raise AssertionError("a release with nothing held started an Update")

    monkeypatch.setattr(helpers, "pkg_installed", lambda _vm, **_kw: True)
    monkeypatch.setattr(helpers, "php_eval", php_eval)
    monkeypatch.setattr(helpers, "reload", update)
    monkeypatch.setattr(helpers, "apply_update", update)

    helpers.release_pfb_dns(_Vm([]))  # type: ignore[arg-type]

    assert len(reads) == 1, f"expected one PHP read for a no-op release, got {len(reads)}: {reads}"
    assert PFB_DNS_PATH in reads[0], f"the one read does not carry the pfB-DNS toggle:\n{reads[0]}"


# --- the no-restart pins watch both processes that can host DNSBL ------------------------------------------------


class _PidVm:
    """A guest that answers the count of the gateway's starts in Core's log with ``count`` (exit status ``rc``); refuses
    any other command."""

    def __init__(self, count: str, rc: int = 0) -> None:
        self.count, self.rc = count, rc

    def ssh(self, *argv: str, **_kw: object) -> SimpleNamespace:
        (command,) = argv
        assert "/var/log/pfblockerng/core.log" in command and "starting pid " in command, command
        return SimpleNamespace(returncode=self.rc, stdout=self.count, stderr="grep: broken")


@pytest.mark.parametrize(("count", "starts"), [("3\n", 3), ("0\n", 0)], ids=["gateway", "no-start"])
def test_dns_host_pids_pairs_unbounds_pid_with_the_gateways_start_count(
    monkeypatch: pytest.MonkeyPatch, count: str, starts: int
) -> None:
    """Given Core's log holds the gateway's starts When the DNSBL hosts are read Then they are (Unbound's pid, the
    gateway's start count): Core hosts pfB-DNS (#4303) and restarts it in its own process, so its pid stays and only
    the count moves when the gateway restarts."""
    monkeypatch.setattr(helpers, "unbound_pid", lambda _vm, **_kw: 77)

    assert helpers.dns_host_pids(_PidVm(count)) == (77, starts)  # type: ignore[arg-type]


def test_dns_host_pids_refuses_a_count_that_is_no_number(monkeypatch: pytest.MonkeyPatch) -> None:
    """Given the count read is something else When the hosts are read Then it raises: a tuple built from it would pin
    nothing."""
    monkeypatch.setattr(helpers, "unbound_pid", lambda _vm, **_kw: 77)

    with pytest.raises(RuntimeError, match=r"not an integer.*4242.*4343"):
        helpers.dns_host_pids(_PidVm("4242\n4343\n"))  # type: ignore[arg-type]


def test_dns_host_pids_fails_loudly_when_the_log_cannot_be_read(monkeypatch: pytest.MonkeyPatch) -> None:
    """Given Core's log exists but cannot be read When the hosts are read Then it raises: a broken read must not read as
    "no start" both before and after, which would pass every no-restart pin."""
    monkeypatch.setattr(helpers, "unbound_pid", lambda _vm, **_kw: 77)

    with pytest.raises(RuntimeError, match="grep: broken"):
        helpers.dns_host_pids(_PidVm("", rc=2))  # type: ignore[arg-type]


def test_pfb_dns_state_returns_the_stored_toggle_then_whether_pfb_dns_holds_the_resolver(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Given one PHP read answers the toggle and the hold together When release_pfb_dns asks for both
    Then the read names exactly the pfb_dns key and the product's hold test, in that order, and the pair comes back in
    that order: a swapped pair would skip the apply while the proxy still holds the Resolver."""
    reads: list[str] = []
    answers = iter(['["on",false]', '["",true]'])

    def read_scalar(_vm: object, _pre: str, expr: str, **_kw: object) -> str:
        reads.append(expr)
        return next(answers)

    monkeypatch.setattr(helpers, "_php_read_scalar", read_scalar)

    assert helpers._pfb_dns_state(_Vm([])) == ("on", False)  # type: ignore[arg-type]
    assert helpers._pfb_dns_state(_Vm([])) == ("", True)  # type: ignore[arg-type]
    expected = (
        f"json_encode(array((string) config_get_path('{PFB_DNS_PATH}', ''), "
        "pfb_dns_proxy_running() || str_contains((string) @file_get_contents('/var/unbound/unbound.conf'), "
        "PFB_DNS_PROXY_MARKER)))"
    )
    assert reads[0] == expected, f"the state read is not exactly {expected!r}: {reads[0]!r}"


def test_pfb_dns_holds_port_53_only_by_a_running_proxy_or_unbound_running_moved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Given the move exists only in the Unbound pfB-DNS runs, never in config.xml (#4303)
    When the harness asks whether pfB-DNS holds port 53
    Then it asks the box (a live proxy, or our marker in the live unbound.conf), never config.xml's Resolver.
    Held is exactly the string "true"; "false" (and nothing else) means not held."""
    reads: list[str] = []
    answer = {"value": "true"}

    def read_scalar(_vm: object, pre: str, expr: str, **_kw: object) -> str:
        reads.append(pre + "\n" + expr)
        return answer["value"]

    monkeypatch.setattr(helpers, "_php_read_scalar", read_scalar)

    assert helpers._pfb_dns_moved(_Vm([])) is True  # type: ignore[arg-type]
    answer["value"] = "false"
    assert helpers._pfb_dns_moved(_Vm([])) is False  # type: ignore[arg-type]
    php = reads[0]
    assert "pfb_dns_proxy_running() || str_contains(" in php, php
    assert "'/var/unbound/unbound.conf'" in php and "PFB_DNS_PROXY_MARKER" in php, php
    assert "config_get" not in php, f"config.xml decides a move: {php}"


# --- R5 / R6: the wipe and the restore give the Resolver back first ----------------------------------------------


def test_reset_pfb_baseline_releases_pfb_dns_before_it_wipes_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """Given a module that left pfB-DNS on When the baseline is reset
    Then pfB-DNS is released while the module's config is still in place, and only then is it wiped."""
    events: list[str] = []

    def php_eval(_vm: object, _snippet: str, **_kw: object) -> SimpleNamespace:
        events.append("wipe")
        return SimpleNamespace(returncode=0, stdout="OK", stderr="")

    monkeypatch.setattr(helpers, "release_pfb_dns", lambda _vm, **_kw: events.append("release"), raising=False)
    monkeypatch.setattr(helpers, "php_eval", php_eval)
    monkeypatch.setattr(helpers, "teardown_geoip_dataset", lambda _vm, **_kw: None)
    monkeypatch.setattr(helpers, "pkg_installed", lambda _vm, **_kw: False)
    monkeypatch.setattr(helpers, "apply_filter_sync", lambda _vm, **_kw: None)

    helpers.reset_pfb_baseline(_Vm(events))  # type: ignore[arg-type]

    assert "release" in events, f"reset_pfb_baseline never released pfB-DNS: {events}"
    assert events.index("release") < events.index("wipe"), f"the wipe ran before the release: {events}"


def test_restore_pfb_config_baseline_releases_pfb_dns_before_it_copies_the_snapshot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Given a UI test that left pfB-DNS on When the session baseline is restored
    Then pfB-DNS is released before config.xml is replaced: a pre-move config under a running proxy would leave
    Unbound colliding with it on :53."""
    events: list[str] = []

    def php_eval(_vm: object, _snippet: str, **_kw: object) -> SimpleNamespace:
        events.append("regenerate")
        return SimpleNamespace(returncode=0, stdout="OK", stderr="")

    monkeypatch.setattr(helpers, "release_pfb_dns", lambda _vm, **_kw: events.append("release"), raising=False)
    monkeypatch.setattr(helpers, "php_eval", php_eval)
    monkeypatch.setattr(helpers, "pkg_installed", lambda _vm, **_kw: False)
    monkeypatch.setattr(helpers, "apply_filter_sync", lambda _vm, **_kw: None)
    monkeypatch.setattr(helpers, "wait_until", lambda *_a, **_kw: True)  # no other filter reload runs

    helpers.restore_pfb_config_baseline(_Vm(events), snapshot_path="/var/tmp/snap.xml")  # type: ignore[arg-type]

    copied = next((i for i, e in enumerate(events) if e.startswith("ssh:cp ")), None)
    assert "release" in events, f"restore_pfb_config_baseline never released pfB-DNS: {events}"
    assert copied is not None, f"the snapshot was never copied: {events}"
    assert events.index("release") < copied, f"the snapshot was copied before the release: {events}"


# --- R7: the module baseline tears down before the DNS config restore ---------------------------------------------


def test_pfb_module_baseline_requests_the_dns_config_restore_so_it_tears_down_first() -> None:
    """Given two module-scoped autouse teardowns When the baseline fixture requests the DNS config restore
    Then pytest tears the baseline (which releases pfB-DNS) down BEFORE restore_dns_config runs, while the module's
    DNS mutations are still in place."""
    conftest = Path(helpers.__file__).with_name("conftest.py")
    fixture = next(
        node
        for node in ast.walk(ast.parse(conftest.read_text()))
        if isinstance(node, ast.FunctionDef) and node.name == "_pfb_module_baseline"
    )

    requested = [arg.arg for arg in fixture.args.args]

    assert "_restore_dns_config_per_module" in requested, (
        f"_pfb_module_baseline does not depend on the DNS config restore: {requested}"
    )


# --- the HA pair restore gives the Resolver back before it copies the pre-pair config.xml ---------------------------


def test_ha_restore_node_releases_pfb_dns_before_it_copies_the_pre_pair_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """Given an HA node whose DNSBL turned pfB-DNS on When the pair is restored
    Then pfB-DNS is released before the pre-pair config.xml is copied back: that config predates the move, and
    restoring it under a running proxy leaves the next module's Unbound behind a proxy with no upstream (SERVFAIL)."""
    from tests.smoke import ha_pair

    events: list[str] = []

    def ssh_ok(_vm: object, command: str, **_kw: object) -> str:
        events.append("config-restore" if "/conf/config.xml" in command else "ssh")
        return ""

    monkeypatch.setattr(ha_pair, "_baseline_exists", lambda _vm, _node: True)
    monkeypatch.setattr(ha_pair, "_php_ok", lambda *_a, **_kw: events.append("runtime-teardown"))
    monkeypatch.setattr(ha_pair, "_ssh_ok", ssh_ok)
    monkeypatch.setattr(ha_pair, "clear_sshguard", lambda _vm: None)
    monkeypatch.setattr(ha_pair, "clear_pending_marker", lambda _vm: None)
    monkeypatch.setattr(ha_pair, "_verify_baseline", lambda _vm: None)
    # ha_pair's own reference: another test module may have re-imported tests.smoke.helpers under it.
    monkeypatch.setattr(ha_pair.helpers, "apply_filter_sync", lambda _vm, **_kw: None)
    monkeypatch.setattr(ha_pair.helpers, "release_pfb_dns", lambda _vm, **_kw: events.append("release"))

    ha_pair.restore_node(object(), "primary")  # type: ignore[arg-type]

    assert "release" in events, f"restore_node never released pfB-DNS: {events}"
    assert events.index("release") < events.index("config-restore"), f"config.xml was restored first: {events}"


# --- R8: a DNSBL apply that leaves pfB-DNS on but not serving fails loudly -------------------------------------------


def _arrange_reload(
    monkeypatch: pytest.MonkeyPatch,
    *,
    enable_cb: str = "on",
    dnsbl: str = "on",
    pfb_dns: str = "on",
    serving: bool | None = False,
) -> tuple[list[str], list[str]]:
    """Stub reload's collaborators: the guest verb succeeds, the one PHP read reports this state."""
    events: list[str] = []
    snippets: list[str] = []
    state = {"enable_cb": enable_cb, "dnsbl": dnsbl, "pfb_dns": pfb_dns, "serving": serving}

    def php_eval(_vm: object, snippet: str, **_kw: object) -> SimpleNamespace:
        events.append("php_eval")
        snippets.append(snippet)
        fenced = f"banner{helpers._CFG_VAL_OPEN}{json.dumps(state)}{helpers._CFG_VAL_CLOSE}"
        return SimpleNamespace(returncode=0, stdout=fenced, stderr="")

    monkeypatch.setattr(helpers, "php_eval", php_eval)
    monkeypatch.setattr(helpers, "wait_unbound_ready", lambda _vm, **_kw: events.append("wait_unbound_ready"))
    monkeypatch.setattr(helpers, "pfb_dns_applied", lambda _vm, **_kw: "before")
    monkeypatch.setattr(helpers, "wait_pfb_dns_swap", lambda _vm, **_kw: events.append("wait_swap"))
    return events, snippets


@pytest.mark.parametrize("data_path", [False, True], ids=["wait_unbound", "data_path"])
def test_reload_fails_when_dnsbl_and_pfb_dns_are_on_but_the_proxy_is_not_serving(
    monkeypatch: pytest.MonkeyPatch, data_path: bool
) -> None:
    """Given DNSBL and pfB-DNS are both on and the apply left the proxy not serving
    When reload returns Then it raises with expected vs actual and the proxy log tail, on either readiness path,
    after the readiness wait (so a still-starting Unbound is not misread as a dead proxy)."""
    events, _ = _arrange_reload(monkeypatch, serving=False)

    with pytest.raises(RuntimeError, match=r"pfb_dns_proxy_await_ready\(\).*expected True.*actual False") as caught:
        helpers.reload(_Vm(events), "updatednsbl", data_path=data_path)  # type: ignore[arg-type]

    assert LOG_TAIL in str(caught.value), f"the failure does not carry the dns_proxy.log tail: {caught.value}"
    readiness = "wait_swap" if data_path else "wait_unbound_ready"
    assert events.index(readiness) < events.index("php_eval"), f"the serving check ran before readiness: {events}"


@pytest.mark.parametrize("data_path", [False, True], ids=["wait_unbound", "data_path"])
def test_reload_accepts_a_serving_proxy(monkeypatch: pytest.MonkeyPatch, data_path: bool) -> None:
    events, _ = _arrange_reload(monkeypatch, serving=True)

    helpers.reload(_Vm(events), "updatednsbl", data_path=data_path)  # type: ignore[arg-type]

    assert "php_eval" in events, f"the serving check never ran: {events}"


@pytest.mark.parametrize(
    "off",
    [{"enable_cb": ""}, {"dnsbl": ""}, {"pfb_dns": ""}],
    ids=["package-off", "dnsbl-off", "pfb-dns-off"],
)
def test_reload_requires_no_serving_proxy_unless_all_of_enable_dnsbl_and_pfb_dns_are_on(
    monkeypatch: pytest.MonkeyPatch, off: dict[str, str]
) -> None:
    """Given any one of the package, DNSBL and pfB-DNS is off When reload returns
    Then no proxy readiness is required: with one of them off the proxy is not the DNSBL path."""
    events, _ = _arrange_reload(monkeypatch, serving=False, **off)

    helpers.reload(_Vm(events), "update")  # type: ignore[arg-type]

    assert "php_eval" in events, f"the state read never ran: {events}"


def test_reload_without_the_unbound_wait_does_not_check_the_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Given a pf-level caller that passes wait_unbound=False When reload returns
    Then the guest is not asked about the proxy at all: that caller never probes DNS."""
    events, _ = _arrange_reload(monkeypatch, serving=False)

    helpers.reload(_Vm(events), "update", wait_unbound=False)  # type: ignore[arg-type]

    assert "php_eval" not in events, f"reload(wait_unbound=False) still queried the proxy: {events}"


def test_reload_reads_the_three_switches_and_the_serving_predicate_in_one_php_eval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Given a reload When the readiness read is built Then ONE snippet reads enable_cb, pfb_dnsbl and pfb_dns and
    asks the product's own pfb_dns_proxy_await_ready() (it waits: the Update has no pfB-DNS step, #4798)."""
    events, snippets = _arrange_reload(monkeypatch, serving=True)

    helpers.reload(_Vm(events), "update")  # type: ignore[arg-type]

    assert events.count("php_eval") == 1, f"expected one PHP read: {events}"
    snippet = snippets[0]
    required = [
        f"{helpers.CFG_GLOBAL}/enable_cb",
        f"{helpers.CFG_DNSBL_SETTINGS}/pfb_dnsbl",
        PFB_DNS_PATH,
        "/usr/local/pkg/pfblockerng/pfblockerng.inc",
        "pfb_dns_proxy_await_ready()",
    ]
    assert all(part in snippet for part in required), f"the readiness snippet lacks one of {required}:\n{snippet}"


def test_reload_requires_the_serving_proxy_exactly_when_enable_dnsbl_and_pfb_dns_are_all_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Given the stubbed reads cannot tell a right PHP expression from a wrong one
    When the readiness read is built Then its conjunction is exactly enable_cb, pfb_dnsbl and pfb_dns all 'on', and
    the serving predicate is asked only under it: an inverted term or an OR would only fail on a live box."""
    events, snippets = _arrange_reload(monkeypatch, serving=True)

    helpers.reload(_Vm(events), "update")  # type: ignore[arg-type]

    on = "$on = $s['enable_cb'] === 'on' && $s['dnsbl'] === 'on' && $s['pfb_dns'] === 'on';"
    assert on in snippets[0], f"the all-three-on conjunction is not exactly {on!r}:\n{snippets[0]}"
    serving = "array('serving' => $on ? pfb_dns_proxy_await_ready() : NULL)"
    assert serving in snippets[0], f"the serving predicate is not asked exactly under $on {serving!r}:\n{snippets[0]}"


# --- the Resolver mutators edit the Resolver only while pfB-DNS does not hold it ---------------------------------

RESOLVER_MUTATORS = [
    pytest.param(lambda vm: helpers.use_system_dns_upstream(vm), id="use_system_dns_upstream"),
    pytest.param(lambda vm: helpers.set_unbound_forwarding(vm, True), id="set_unbound_forwarding"),
    pytest.param(lambda vm: helpers.use_stub_for_safesearch(vm, False), id="use_stub_for_safesearch-recursive"),
    pytest.param(lambda vm: helpers.use_stub_for_safesearch(vm, True), id="use_stub_for_safesearch-forwarding"),
]


def _arrange_resolver_edit(monkeypatch: pytest.MonkeyPatch, *, pfb_dns: str) -> tuple[SimpleNamespace, list[str]]:
    """Stub a Resolver mutator's collaborators; the returned list records them in call order.

    The toggle is stateful (release clears it, the store-on sets it): a mutator reading it after the release sees off.
    """
    events: list[str] = []
    state = {"pfb_dns": pfb_dns}

    def config_get(_vm: object, path: str, **_kw: object) -> str:
        assert path == PFB_DNS_PATH, f"unexpected config read: {path}"
        return state["pfb_dns"]

    def release_pfb_dns(_vm: object) -> None:
        if state["pfb_dns"] == "on":  # the real release is a no-op when pfB-DNS is off and holds nothing
            events.append("release")
            state["pfb_dns"] = ""

    def php_eval(_vm: object, snippet: str, **_kw: object) -> SimpleNamespace:
        if "services_unbound_configure()" in snippet:
            events.append("resolver write")
        elif PFB_DNS_ON in snippet and "write_config(" in snippet:
            events.append("store pfb_dns on")
            state["pfb_dns"] = "on"
        else:
            raise AssertionError(f"unexpected PHP:\n{snippet}")
        return SimpleNamespace(returncode=0, stdout="OK", stderr="")

    def dns_probe(_vm: object, *_a: object, **_kw: object) -> object:
        events.append("probe")
        return object()

    monkeypatch.setattr(helpers, "config_get", config_get)
    monkeypatch.setattr(helpers, "release_pfb_dns", release_pfb_dns)
    monkeypatch.setattr(helpers, "_remember_dns_baseline", lambda _vm, **_kw: events.append("baseline"))
    monkeypatch.setattr(helpers, "php_eval", php_eval)
    monkeypatch.setattr(helpers, "wait_unbound_ready", lambda _vm, **_kw: events.append("wait unbound"))
    monkeypatch.setattr(helpers, "dns_probe", dns_probe)
    monkeypatch.setattr(helpers, "resolves_to", lambda *_a, **_kw: True)
    return SimpleNamespace(upstream_dns_port=None), events


@pytest.mark.parametrize("mutate", RESOLVER_MUTATORS)
def test_a_resolver_mutator_edits_the_resolver_only_while_pfb_dns_does_not_hold_it(
    monkeypatch: pytest.MonkeyPatch, mutate: Callable[[SimpleNamespace], None]
) -> None:
    """Given pfB-DNS is on (DNSBL turned it on, so it holds the Resolver) When a test edits the Resolver
    Then pfB-DNS is released before the baseline and the write, the edit is verified with pfB-DNS off, and pfB-DNS is
    stored on again last, so the caller's next reload moves the edited Resolver and its marked clause survives."""
    vm, events = _arrange_resolver_edit(monkeypatch, pfb_dns="on")

    mutate(vm)

    assert events.count("release") == 1, f"expected exactly one release: {events}"
    assert events.count("store pfb_dns on") == 1, f"expected pfB-DNS stored on exactly once: {events}"
    assert events.index("release") < events.index("baseline"), f"the baseline snapshot saw a moved Resolver: {events}"
    assert events.index("release") < events.index("resolver write"), f"the Resolver was edited while moved: {events}"
    assert events[-1] == "store pfb_dns on", f"pfB-DNS was not stored on again after the edit and its checks: {events}"


@pytest.mark.parametrize("mutate", RESOLVER_MUTATORS)
def test_a_resolver_mutator_never_turns_pfb_dns_on_when_it_was_off(
    monkeypatch: pytest.MonkeyPatch, mutate: Callable[[SimpleNamespace], None]
) -> None:
    """Given pfB-DNS is off When a test edits the Resolver
    Then the edit is written and pfB-DNS stays off: a mutator that turned it on would move the Resolver for tests
    that never asked for it."""
    vm, events = _arrange_resolver_edit(monkeypatch, pfb_dns="")

    mutate(vm)

    assert "resolver write" in events, f"the mutator never wrote the Resolver: {events}"
    assert "store pfb_dns on" not in events, f"pfB-DNS was turned on although it was off: {events}"


# --- SafeSearch rows reach pfB-DNS through Core --------------------------------------------------------------------


SS_ROWS = [helpers.SafeSearchEntry("a.example", "b.example")]


def _arrange_safesearch(
    monkeypatch: pytest.MonkeyPatch, *, save_rc: int = 0, tee_rc: int = 0
) -> tuple[list[tuple[object, ...]], SimpleNamespace]:
    """Stub the SafeSearch injection's guest calls and record them in order: each ``vm.ssh`` command, each list
    append with its input, each SafeSearch toggle and each reload with its scope and data-path flag."""
    events: list[tuple[object, ...]] = []

    def ssh(command: str, **_kw: object) -> SimpleNamespace:
        events.append(("ssh", command))
        rc = save_rc if helpers.SS_SOURCE_SAVED in command and "cp -p" in command else 0
        return SimpleNamespace(returncode=rc, stdout="", stderr="cp: denied" if rc else "")

    def run(argv: list[str], **kwargs: object) -> SimpleNamespace:
        events.append(("append", tuple(argv), kwargs.get("input")))
        return SimpleNamespace(returncode=tee_rc, stdout="", stderr="tee: denied" if tee_rc else "")

    def reload(_vm: object, scope: str = "update", *, data_path: bool = False, **_kw: object) -> None:
        events.append(("reload", scope, data_path))

    vm = SimpleNamespace(ssh_argv=lambda *argv: list(argv), ssh=ssh)
    monkeypatch.setattr(helpers.subprocess, "run", run)
    monkeypatch.setattr(helpers, "set_safesearch_enabled", lambda _vm, on, **_kw: events.append(("safesearch", on)))
    monkeypatch.setattr(
        helpers, "config_restore_state", lambda _vm, path, state, **_kw: events.append(("restore", path, state))
    )
    monkeypatch.setattr(helpers, "reload", reload)
    return events, vm


def test_safesearch_rows_reach_pfb_dns_through_the_core_published_list(monkeypatch: pytest.MonkeyPatch) -> None:
    """Given pfB-DNS takes SafeSearch from Core (#3977) When fabricated CNAME redirects are injected
    Then the package's list is saved first, each redirect is appended to it as a CNAME line Core's SafeSearch stage
    reads, SafeSearch is turned on, and a DNSBL Force Reload runs that waits for pfB-DNS's swap (data path)."""
    events, vm = _arrange_safesearch(monkeypatch)

    helpers.inject_safesearch_cname_entries(vm, SS_ROWS)  # type: ignore[arg-type]

    save = f"test -e {helpers.SS_SOURCE_SAVED} || cp -p {helpers.SS_SOURCE} {helpers.SS_SOURCE_SAVED}"
    assert events == [
        ("ssh", save),
        ("append", ("tee", "-a", helpers.SS_SOURCE), 'local-data: "a.example CNAME b.example"\n'),
        ("safesearch", True),
        ("reload", "updatednsbl", True),
    ], f"wrong injection sequence: {events}"


def test_safesearch_injection_fails_loudly_when_the_list_cannot_be_saved(monkeypatch: pytest.MonkeyPatch) -> None:
    """Given the package's list cannot be saved When redirects are injected
    Then it raises with the reason and changes nothing: the list could not be put back."""
    events, vm = _arrange_safesearch(monkeypatch, save_rc=1)

    with pytest.raises(RuntimeError, match="cp: denied"):
        helpers.inject_safesearch_cname_entries(vm, SS_ROWS)  # type: ignore[arg-type]

    assert [e[0] for e in events] == ["ssh"], f"the injection went on after a failed save: {events}"


def test_safesearch_injection_fails_loudly_when_the_append_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """Given the append to the package's list fails When redirects are injected
    Then it raises with the reason, and neither turns SafeSearch on nor reloads."""
    events, vm = _arrange_safesearch(monkeypatch, tee_rc=1)

    with pytest.raises(RuntimeError, match="tee: denied"):
        helpers.inject_safesearch_cname_entries(vm, SS_ROWS)  # type: ignore[arg-type]

    assert [e[0] for e in events] == ["ssh", "append"], f"the injection went on after a failed append: {events}"


@pytest.mark.parametrize("previous", [(True, "Enable"), (True, "Disable"), (False, "")], ids=["on", "off", "absent"])
def test_restoring_the_safesearch_list_puts_the_saved_copy_back_and_safesearch_as_it_was(
    monkeypatch: pytest.MonkeyPatch, previous: tuple[bool, str]
) -> None:
    """Given redirects were injected over SafeSearch as it was before (on, off or never set) When the list is restored
    Then the saved copy replaces the list only when one exists, SafeSearch gets its previous value back, never a
    forced off, and DNSBL is reloaded."""
    events, vm = _arrange_safesearch(monkeypatch)

    helpers.restore_safesearch_source(vm, previous)  # type: ignore[arg-type]

    put_back = f"if [ -e {helpers.SS_SOURCE_SAVED} ]; then mv {helpers.SS_SOURCE_SAVED} {helpers.SS_SOURCE}; fi"
    assert events == [
        ("ssh", put_back),
        ("restore", helpers.CFG_SAFESEARCH_ENABLE, previous),
        ("reload", "updatednsbl", False),
    ], events


def _serve_core(
    monkeypatch: pytest.MonkeyPatch, replies: list[tuple[dict[str, object], dict[str, object] | None]]
) -> list[dict[str, object]]:
    """Answer each guest process that asks ``GetUpdate`` with the next of ``replies``, ``GetDNSStatus`` (``None``: 503)
    with the same one (the last repeats); returns the ``GetUpdate`` bodies served."""
    served: list[dict[str, object]] = []
    dns: dict[str, object] | None = None

    def core_calls(_vm: object, calls: list[tuple[str, object]], **_kw: object) -> list[dict[str, object]]:
        nonlocal dns
        out: list[dict[str, object]] = []
        for method, _params in calls:
            if method == "GetUpdate":
                view, dns = replies[min(len(served), len(replies) - 1)]
                served.append(view)
                out.append({"status": 200, "body": view, "error": None})
            else:
                assert method == "GetDNSStatus", method
                assert served, "GetDNSStatus was read before GetUpdate: its answer can be older than the Update's end"
                out.append({"status": 503 if dns is None else 200, "body": dns, "error": None})
        return out

    monkeypatch.setattr(helpers, "core_calls", core_calls)
    monkeypatch.setattr(helpers.time, "sleep", lambda _s: None)
    return served


def _dns(snapshot: str | None, state: str = "serving", ledger: list[dict[str, str]] | None = None) -> dict[str, object]:
    return {"outcome": {"state": state}, "snapshot": snapshot, "dnsbl": {"ledger": ledger or []}}


OLD_UPDATE = {"trigger": "manual", "startedAt": 1, "finishedAt": 2, "result": "success"}
NEW_RUNNING = {"trigger": "force", "scope": "dnsbl", "startedAt": 3}
NEW_DONE = {**NEW_RUNNING, "finishedAt": 4, "result": "success"}


def test_the_swap_wait_returns_once_core_finished_an_update_other_than_the_one_captured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The snapshot served before the new Update ends is the old one, so its ``served`` ends no wait."""
    old: tuple[dict[str, object], dict[str, object]] = ({"running": False, "update": OLD_UPDATE}, _dns("served"))
    served = _serve_core(
        monkeypatch,
        [
            old,
            old,
            ({"running": True, "update": NEW_RUNNING}, _dns("served")),
            ({"running": False, "update": NEW_DONE}, _dns("served")),
        ],
    )
    since = helpers.pfb_dns_applied(object())  # type: ignore[arg-type]

    helpers.wait_pfb_dns_swap(object(), since=since, timeout=30.0)  # type: ignore[arg-type]

    assert served[-1]["update"] == NEW_DONE
    assert len(served) == 4


@pytest.mark.parametrize(
    "pending",
    [_dns("loading"), _dns("loading", "starting"), _dns(None, "starting"), None],
    ids=["load pending", "load pending in a start", "starting", "no status"],
)
def test_the_swap_wait_outlasts_the_end_of_the_update_until_its_snapshot_is_served(
    monkeypatch: pytest.MonkeyPatch, pending: dict[str, object] | None
) -> None:
    """Core reports the Update finished while pfB-DNS still has to load its snapshot (#4850)."""
    done: dict[str, object] = {"running": False, "update": NEW_DONE}
    served = _serve_core(monkeypatch, [(done, pending), (done, pending), (done, _dns("served"))])

    helpers.wait_pfb_dns_swap(object(), since=None, timeout=30.0)  # type: ignore[arg-type]

    assert len(served) == 3, f"returned after {len(served)} reads, want 3: the third is the first that shows it served"


def test_the_swap_wait_returns_when_pfb_dns_serves_no_dnsbl(monkeypatch: pytest.MonkeyPatch) -> None:
    served = _serve_core(monkeypatch, [({"running": False, "update": NEW_DONE}, _dns(None, "stopped"))])

    helpers.wait_pfb_dns_swap(object(), since=None, timeout=30.0)  # type: ignore[arg-type]

    assert len(served) == 1


def test_the_swap_wait_raises_at_once_with_the_reason_when_the_snapshot_did_not_load(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ledger = [{"facility": "dnsbl", "stage": "parse", "message": "version 1, want 9"}]
    served = _serve_core(monkeypatch, [({"running": False, "update": NEW_DONE}, _dns("failed", ledger=ledger))])

    with pytest.raises(RuntimeError, match="did not load.*version 1, want 9"):
        helpers.wait_pfb_dns_swap(object(), since=None, timeout=30.0)  # type: ignore[arg-type]

    assert len(served) == 1


def test_the_swap_wait_takes_no_notice_of_a_failed_snapshot_from_before_the_update_ended(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """While the Update runs, ``failed`` is about the load before it."""
    served = _serve_core(
        monkeypatch,
        [
            ({"running": True, "update": NEW_RUNNING}, _dns("failed")),
            ({"running": False, "update": NEW_DONE}, _dns("served")),
        ],
    )

    helpers.wait_pfb_dns_swap(object(), since=None, timeout=30.0)  # type: ignore[arg-type]

    assert len(served) == 2


def test_the_swap_wait_without_a_capture_takes_any_finished_update_and_times_out_on_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _serve_core(monkeypatch, [({"running": False, "update": OLD_UPDATE}, _dns("served"))])
    helpers.wait_pfb_dns_swap(object(), since=None, timeout=30.0)  # type: ignore[arg-type]

    _serve_core(monkeypatch, [({"running": True, "update": NEW_RUNNING}, _dns("served"))])
    with pytest.raises(RuntimeError, match="finished no Update"):
        helpers.wait_pfb_dns_swap(object(), since=None, timeout=0.01)  # type: ignore[arg-type]


def test_the_swap_wait_times_out_naming_the_load_that_never_ended(monkeypatch: pytest.MonkeyPatch) -> None:
    _serve_core(monkeypatch, [({"running": False, "update": NEW_DONE}, _dns("loading"))])
    with pytest.raises(RuntimeError, match="timed out.*snapshot.*loading"):
        helpers.wait_pfb_dns_swap(object(), since=None, timeout=0.01)  # type: ignore[arg-type]
