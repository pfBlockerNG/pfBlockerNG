"""Off-appliance tests of the verdicts on the pfB-DNS reboot tests' early-boot probe log (issues #3515, #4672).

The live tests plant a probe in /etc/rc.custom_boot_early and judge its log with `_judge_boot_probe` (pfB-DNS on) or
`_judge_refused_boot` (a Resolver the move refuses); these cases feed those judges logs a box could write, so a verdict
that stops noticing an unfiltered answer before pfB-DNS serves, a late Core or a missing answer fails here without a VM.

The probe samples Unbound, pfB-DNS (Core) and the package stage after the answers of each query and logs a `state` row,
when something changed, before that query's row. The judges therefore read every order from the position of rows in
the probe's own log: no answer may come before the first `state` row that shows pfB-DNS listening, and Core must show
before the package stage does (`pkg=1`). No epoch decides an order, so a clock that steps while the probe runs cannot
change the verdict (see `test_a_clock_that_steps_backwards_does_not_change_an_order_read_from_the_log`).
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from tests.smoke import test_smoke_dns_proxy as dns

BOOT = 1000
VIP = "10.10.10.1"
UPSTREAM = "192.0.2.9"
UNBOUND = f"listed=NOERROR:{UPSTREAM} answer=NOERROR:{UPSTREAM}"  # Unbound blocks nothing
GOOD = f"listed=NOERROR:{VIP} answer=NOERROR:{UPSTREAM}"  # pfB-DNS with DNSBL on
NONE = "listed=NONE:- answer=NONE:-"
STARTED = "proxy=111 daemon=110 listening=0"
SERVING = "proxy=111 daemon=110 listening=1"


def _log(*rows: str) -> str:
    return "".join(f"@@ {row}\n" for row in rows)


# Unbound starts on loopback at 1011, Core at 1014; pfB-DNS holds 53 from 1020 and answers both names from 1022;
# rc.start_packages begins at 1035, the package stage is over at 1070, and the probe ends once 53 was answered after it.
GREEN = [
    f"1005 boot={BOOT} start pid=9 deadline=300",
    f"1010 boot={BOOT} state unbound= proxy= daemon= listening=0 pkg=0 unbound_age=",
    f"1011 boot={BOOT} query n=1 allowed=p-1.com {NONE}",
    f"1012 boot={BOOT} state unbound=77 proxy= daemon= listening=0 pkg=0 unbound_age=1",
    f"1013 boot={BOOT} query n=2 allowed=p-2.com {NONE}",
    f"1014 boot={BOOT} state unbound=77 {STARTED} pkg=0 unbound_age=3",
    f"1015 boot={BOOT} query n=3 allowed=p-3.com {NONE}",
    f"1020 boot={BOOT} state unbound=77 {SERVING} pkg=0 unbound_age=9",
    f"1021 boot={BOOT} query n=4 allowed=p-4.com {NONE}",
    f"1022 boot={BOOT} query n=5 allowed=p-5.com {GOOD}",
    f"1035 boot={BOOT} state unbound=77 {SERVING} pkg=1 unbound_age=24",
    f"1036 boot={BOOT} query n=6 allowed=p-6.com {GOOD}",
    f"1070 boot={BOOT} state unbound=77 {SERVING} pkg=2 unbound_age=59",
    f"1071 boot={BOOT} query n=7 allowed=p-7.com {GOOD}",
    f"1075 boot={BOOT} end reason=served",
]
PKG_BEGUN = 10  # GREEN's first pkg=1 row


def _judge(rows: list[str]) -> dns.BootProbe:
    return dns._judge_boot_probe(_log(*rows), boot=BOOT, listed_address=VIP, upstream_address=UPSTREAM)


def _swap(rows: list[str], index: int, row: str) -> list[str]:
    return [*rows[:index], row, *rows[index + 1 :]]


def test_silence_until_pfb_dns_serves_and_every_query_answered_after_it_passes() -> None:
    assert _judge(GREEN) == dns.BootProbe(
        core=1014,
        packages_seen=1035,
        listening=1020,
        served=1022,
        served_name="p-5.com",
        unbound_start=1011,
        pids=("111", "110"),
    )


def test_with_dnsbl_off_pfb_dns_answers_the_listed_name_with_the_upstream_s_address() -> None:
    rows = [row.replace(GOOD, UNBOUND) for row in GREEN]
    probe = dns._judge_boot_probe(_log(*rows), boot=BOOT, listed_address=UPSTREAM, upstream_address=UPSTREAM)
    assert (probe.listening, probe.served) == (1020, 1022)


def test_an_unknown_unbound_age_leaves_its_start_unknown() -> None:
    rows = _swap(GREEN, 3, f"1012 boot={BOOT} state unbound=77 proxy= daemon= listening=0 pkg=0 unbound_age=")
    assert _judge(rows).unbound_start is None


def test_a_clock_that_steps_backwards_does_not_change_an_order_read_from_the_log() -> None:
    """The guest clock steps back 200 s as rc.start_packages begins: every row after it carries a smaller epoch.

    A verdict that compared epochs would see Core (1014) after the package stage (835) and refuse a boot whose log is in
    the right order; the judge reads the order of the rows.
    """
    stepped = [
        row if i < PKG_BEGUN else row.replace(f"{row.split()[0]} ", f"{int(row.split()[0]) - 200} ", 1)
        for i, row in enumerate(GREEN)
    ]
    assert stepped[PKG_BEGUN].startswith("835 "), "the fixture must step the clock back at the first pkg=1 row"

    probe = _judge(stepped)

    assert (probe.core, probe.packages_seen) == (1014, 835)


@pytest.mark.parametrize(
    ("rows", "message"),
    [
        # Unbound held port 53 at boot, as it did before #4672
        (_swap(GREEN, 4, f"1013 boot={BOOT} query n=2 allowed=p-2.com {UNBOUND}"), "something else answers"),
        # any answer counts, also one for the name that is not listed, or an error
        (
            _swap(GREEN, 4, f"1013 boot={BOOT} query n=2 allowed=p-2.com listed=NONE:- answer=SERVFAIL:-"),
            "something else answers",
        ),
        # Unbound answered and pfB-DNS never came
        (
            [row.replace(SERVING, STARTED).replace(GOOD, UNBOUND) for row in GREEN],
            "something else answers",
        ),
        # pfB-DNS never took port 53, and nothing answered
        ([row.replace(SERVING, STARTED).replace(GOOD, NONE) for row in GREEN], "never saw pfB-DNS on"),
        # Core came with the package stage
        (
            [row.replace(STARTED, "proxy= daemon= listening=0") for row in GREEN[:7]] + GREEN[10:],
            "Core was not running",
        ),
        # pfB-DNS listened and let the listed name through before it blocked it
        (_swap(GREEN, 8, f"1021 boot={BOOT} query n=4 allowed=p-4.com {UNBOUND}"), "something other than"),
        # pfB-DNS blocked, then let the listed name through again
        (_swap(GREEN, 13, f"1071 boot={BOOT} query n=7 allowed=p-7.com {UNBOUND}"), "something other than"),
        # pfB-DNS never answered
        ([row.replace(GOOD, NONE) for row in GREEN], "never answered both names"),
        # a query went unanswered after pfB-DNS's first answers
        (_swap(GREEN, 11, f"1036 boot={BOOT} query n=6 allowed=p-6.com {NONE}"), "missing or wrong"),
        # the gateway started again: new pids, the socket gone in between
        (
            [
                *GREEN[:10],
                f"1023 boot={BOOT} state unbound=77 proxy= daemon= listening=0 pkg=0 unbound_age=12",
                f"1025 boot={BOOT} state unbound=77 proxy=222 daemon=221 listening=1 pkg=0 unbound_age=14",
                *GREEN[10:],
            ],
            "was listening, then",
        ),
        # the probe never saw rc.start_packages begin, so it cannot speak for the package stage
        ([row for row in GREEN if "pkg=1" not in row and "pkg=2" not in row], "never saw rc.start_packages begin"),
        # the deadline ended the probe before the package stage was over and port 53 had answered after it
        ([*GREEN[:-1], f"1300 boot={BOOT} end reason=deadline"], "STUCK/ENVIRONMENT: the probe hit its 300 s deadline"),
        # a log left by another boot
        ([row.replace(f"boot={BOOT}", "boot=500") for row in GREEN], "another boot"),
        # the probe was killed before it logged its end
        (GREEN[:-1], "STUCK/ENVIRONMENT: the early-boot probe did not finish"),
        # the hook never started it
        ([], "never started"),
    ],
    ids=[
        "unfiltered-before-pfb-dns",
        "an-error-before-pfb-dns",
        "unbound-answers-and-no-pfb-dns",
        "no-pfb-dns",
        "core-with-the-package-stage",
        "unfiltered-while-pfb-dns-starts",
        "block-lost-after-it-began",
        "never-answered",
        "unanswered-after-the-first-answers",
        "gateway-started-again",
        "package-stage-unseen",
        "deadline-before-it-was-over",
        "other-boot",
        "no-end",
        "no-start",
    ],
)
def test_a_boot_that_misses_the_bar_is_refused(rows: list[str], message: str) -> None:
    with pytest.raises(AssertionError, match=message):
        _judge(rows)


# A Resolver the move refuses: Unbound answers on 53 from 1013 to the end, pfB-DNS never listens.
REFUSED = [
    row.replace(SERVING, STARTED).replace(GOOD, UNBOUND) if i not in (4, 6, 8) else row.replace(NONE, UNBOUND)
    for i, row in enumerate(GREEN)
]


def _judge_refused(rows: list[str]) -> None:
    dns._judge_refused_boot(_log(*rows), boot=BOOT, upstream_address=UPSTREAM)


def test_a_refused_resolver_that_answers_from_boot_on_passes() -> None:
    _judge_refused(REFUSED)
    _judge_refused(_swap(REFUSED, 11, f"1036 boot={BOOT} query n=6 allowed=p-6.com {NONE}"))  # one lost query


@pytest.mark.parametrize(
    ("rows", "message"),
    [
        ([row.replace(UNBOUND, NONE) for row in REFUSED], "none of"),
        (
            [row.replace(UNBOUND, NONE) if i < PKG_BEGUN else row for i, row in enumerate(REFUSED)],
            "did not answer before",
        ),
        ([row.replace(UNBOUND, NONE) if i in (9, 11) else row for i, row in enumerate(REFUSED)], "2 quer"),
    ],
    ids=["silent", "late", "gap"],
)
def test_a_refused_resolver_that_goes_silent_is_refused(rows: list[str], message: str) -> None:
    with pytest.raises(AssertionError, match=message):
        _judge_refused(rows)


def test_the_probe_samples_the_pfb_dns_process_from_cores_pidfiles() -> None:
    """Core hosts pfB-DNS (#4303): the probe reads Core's child and supervisor pidfiles, which the rc script writes.

    The VM run read the removed pfb_dns_proxy pidfiles and saw `proxy=` empty and `listening=0` while the gateway
    answered the listed name with the DNSBL's address, so every boot failed with "never saw the proxy listening".
    """
    assert "px=$(/bin/cat /var/run/pfb_core.pid 2>/dev/null)" in dns.PROBE_SCRIPT
    assert f"dm=$(/bin/cat {dns.DAEMON_PID_FILE} 2>/dev/null)" in dns.PROBE_SCRIPT
    assert "pfb_dns_proxy.pid" not in dns.PROBE_SCRIPT
    assert "pfb_dns_proxy_daemon.pid" not in dns.PROBE_SCRIPT


@pytest.mark.parametrize(
    ("rows", "gap"),
    [
        (["10 NOERROR:0.0.0.0", "11 NOERROR:0.0.0.0"], 0),
        # the restart on the new binary: from the last answer before it to the first after it
        (["10 NOERROR:0.0.0.0", "11 NONE:-", "14 SERVFAIL:-", "16 NOERROR:0.0.0.0"], 6),
        # the longest of two gaps
        (["10 NOERROR:0.0.0.0", "11 NONE:-", "12 NOERROR:0.0.0.0", "13 NONE:-", "20 NOERROR:0.0.0.0"], 8),
    ],
)
def test_the_upgrade_dns_gap_runs_from_the_last_answer_to_the_next(rows: list[str], gap: int) -> None:
    """Core hosts pfB-DNS (#4303), so an upgrade's restart on the new binary is a bounded gap, measured on the probe."""
    assert dns._dns_gap(rows, "0.0.0.0") == gap


def test_an_upgrade_probe_that_never_answers_again_is_an_unbounded_gap() -> None:
    assert dns._dns_gap(["10 NOERROR:0.0.0.0", "11 NONE:-", "20 NONE:-"], "0.0.0.0") is None
    assert dns._dns_gap(["10 NONE:-"], "0.0.0.0") is None


def test_the_probe_sees_a_package_stage_shorter_than_any_look_at_it(tmp_path: Path) -> None:
    """Given rc.start_packages creates and removes its marker between two looks, the probe still sees it begun and over.

    The probe polled for the marker (issue #5177): a boot that kept it for less than one look ran into the deadline.
    """
    running, booting = tmp_path / "running", tmp_path / "booting"
    script = dns.PROBE_SCRIPT[dns.PROBE_SCRIPT.index("n=0 pkg=0") : dns.PROBE_SCRIPT.index("say() {")]
    for path, stand_in in (("/tmp/.rc.start_packages.running", running), ("/var/run/booting", booting)):
        assert path in script
        script = script.replace(path, str(stand_in))
    looks = f"""DIR={tmp_path}
{script}
look() {{ stage; echo "$pkg"; }}
true >"$BOOTING"
look
[ ! -e "$RUNNING" ] || echo "rc.start_packages would skip the packages"
true >"$RUNNING"; rm "$RUNNING"
look
rm "$BOOTING"
look
"""
    subprocess.run(["/bin/sh", "-c", f"exec >{tmp_path}/out 2>&1\n{looks}"], timeout=30, check=True)
    assert (tmp_path / "out").read_text().split() == ["0", "1", "2"]
