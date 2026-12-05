"""Off-appliance tests of the verdict on the pfB-DNS reboot test's early-boot probe log (issues #3515, #4303).

The live test plants a probe in /etc/rc.custom_boot_early and judges its log with `_judge_boot_probe`; these cases feed
that judge logs a box could write, so a verdict that stops noticing a late or missing answer, a pfB-DNS that answers
before Unbound, a block before the takeover or a bounced gateway fails here without a VM.

The probe samples Unbound, pfB-DNS (Core) and the package stage after the answers of each query and logs a `state` row,
when something changed, before that query's row. The judge therefore reads every order from the position of rows in
the probe's own log: Unbound's first answers must come before the first `state` row that shows the package stage begun
(`pkg=1`) and before the first that shows pfB-DNS listening (the takeover, #4303: config.xml never records it, so the
boot starts Unbound on 53). No epoch decides an order, so a clock that steps while the probe runs cannot change the
verdict (see `test_a_clock_that_steps_backwards_does_not_change_an_order_read_from_the_log`).
"""

from __future__ import annotations

import pytest

from tests.smoke import test_smoke_dns_proxy as dns

BOOT = 1000
VIP = "10.10.10.1"
UPSTREAM = "192.0.2.9"
UNBOUND = f"listed=NOERROR:{UPSTREAM} answer=NOERROR:{UPSTREAM}"  # Unbound blocks nothing
GOOD = f"listed=NOERROR:{VIP} answer=NOERROR:{UPSTREAM}"  # pfB-DNS with DNSBL on
NONE = "listed=NONE:- answer=NONE:-"
SERVING = "proxy=111 daemon=110 listening=1"


def _log(*rows: str) -> str:
    return "".join(f"@@ {row}\n" for row in rows)


# Unbound answers from 1013, rc.start_packages begins at 1035, pfB-DNS takes 53 over at 1040 (Unbound restarted moved)
# and blocks from 1042; the package stage is over at 1070 and the probe ends once pfB-DNS has served after it.
GREEN = [
    f"1005 boot={BOOT} start pid=9 deadline=300",
    f"1010 boot={BOOT} state unbound= proxy= daemon= listening=0 pkg=0 unbound_age=",
    f"1011 boot={BOOT} query n=1 allowed=p-1.com {NONE}",
    f"1012 boot={BOOT} state unbound=77 proxy= daemon= listening=0 pkg=0 unbound_age=1",
    f"1013 boot={BOOT} query n=2 allowed=p-2.com {UNBOUND}",
    f"1035 boot={BOOT} state unbound=77 proxy= daemon= listening=0 pkg=1 unbound_age=23",
    f"1036 boot={BOOT} query n=3 allowed=p-3.com {UNBOUND}",
    f"1040 boot={BOOT} state unbound=88 {SERVING} pkg=1 unbound_age=0",
    f"1041 boot={BOOT} query n=4 allowed=p-4.com {UNBOUND}",
    f"1042 boot={BOOT} query n=5 allowed=p-5.com {GOOD}",
    f"1070 boot={BOOT} state unbound=88 {SERVING} pkg=2 unbound_age=30",
    f"1071 boot={BOOT} query n=6 allowed=p-6.com {GOOD}",
    f"1075 boot={BOOT} end reason=served",
]
PKG_BEGUN = 5  # GREEN's first pkg=1 row


def _judge(rows: list[str]) -> dns.BootProbe:
    return dns._judge_boot_probe(_log(*rows), boot=BOOT, listed_address=VIP, upstream_address=UPSTREAM)


def _swap(rows: list[str], index: int, row: str) -> list[str]:
    return [*rows[:index], row, *rows[index + 1 :]]


def test_unbound_first_then_pfb_dns_with_every_query_answered_passes() -> None:
    assert _judge(GREEN) == dns.BootProbe(
        first=1013,
        first_name="p-2.com",
        listening=1040,
        served=1042,
        unbound_start=1011,
        pids=("111", "110"),
        packages_seen=1035,
    )


def test_with_dnsbl_off_pfb_dns_answers_the_listed_name_with_the_upstream_s_address() -> None:
    rows = [row.replace(GOOD, UNBOUND) for row in GREEN]
    probe = dns._judge_boot_probe(_log(*rows), boot=BOOT, listed_address=UPSTREAM, upstream_address=UPSTREAM)
    assert (probe.first, probe.listening, probe.served) == (1013, 1040, 1041)


def test_an_unknown_unbound_age_leaves_its_start_unknown() -> None:
    rows = _swap(GREEN, 3, f"1012 boot={BOOT} state unbound=77 proxy= daemon= listening=0 pkg=0 unbound_age=")
    assert _judge(rows).unbound_start is None


def test_a_clock_that_steps_backwards_does_not_change_an_order_read_from_the_log() -> None:
    """The guest clock steps back 200 s as rc.start_packages begins: every row after it carries a smaller epoch.

    A verdict that compared epochs would see the first answers (1013) after the package stage (835) and refuse a boot
    whose log is in the right order; the judge reads the order of the rows.
    """
    stepped = [
        row if i < PKG_BEGUN else row.replace(f"{row.split()[0]} ", f"{int(row.split()[0]) - 200} ", 1)
        for i, row in enumerate(GREEN)
    ]
    assert stepped[PKG_BEGUN].startswith("835 "), "the fixture must step the clock back at the first pkg=1 row"

    probe = _judge(stepped)

    assert (probe.first, probe.packages_seen) == (1013, 835)


@pytest.mark.parametrize(
    ("rows", "message"),
    [
        # nothing ever answered port 53
        ([row.replace(UNBOUND, NONE).replace(GOOD, NONE) for row in GREEN], "none of"),
        # port 53 answered only once the package stage had begun
        (_swap(GREEN, 4, f"1013 boot={BOOT} query n=2 allowed=p-2.com {NONE}"), "not before rc.start_packages began"),
        # pfB-DNS held the port before anything answered: the first answers are not Unbound's from config.xml
        (
            [*GREEN[:3], f"1012 boot={BOOT} state unbound=77 {SERVING} pkg=0 unbound_age=1", *GREEN[4:]],
            "did not come from Unbound before",
        ),
        # pfB-DNS never took port 53 over
        ([row.replace(SERVING, "proxy=111 daemon=110 listening=0") for row in GREEN], "never saw pfB-DNS take"),
        # a query went unanswered during the takeover
        (_swap(GREEN, 8, f"1041 boot={BOOT} query n=4 allowed=p-4.com {NONE}"), "went unanswered"),
        # a query went unanswered after the takeover
        (_swap(GREEN, 11, f"1071 boot={BOOT} query n=6 allowed=p-6.com {NONE}"), "went unanswered"),
        # the listed name was blocked while Unbound held port 53
        (_swap(GREEN, 6, f"1036 boot={BOOT} query n=3 allowed=p-3.com {GOOD}"), "before pfB-DNS took over"),
        # pfB-DNS took over but never blocked the listed name
        ([row.replace(GOOD, UNBOUND) for row in GREEN], "never gave the listed name"),
        # pfB-DNS blocked, then let the listed name through again
        (_swap(GREEN, 11, f"1071 boot={BOOT} query n=6 allowed=p-6.com {UNBOUND}"), "later answer"),
        # the gateway started again after the takeover: new pids, the socket gone in between
        (
            [
                *GREEN[:9],
                f"1043 boot={BOOT} state unbound=88 proxy= daemon= listening=0 pkg=1 unbound_age=3",
                f"1045 boot={BOOT} state unbound=88 proxy=222 daemon=221 listening=1 pkg=1 unbound_age=5",
                *GREEN[9:],
            ],
            "was listening, then",
        ),
        # the probe never saw rc.start_packages begin, so it cannot speak for the package stage
        ([row for row in GREEN if "pkg=1" not in row and "pkg=2" not in row], "never saw rc.start_packages begin"),
        # the deadline ended the probe before the package stage was over and pfB-DNS had served after it
        ([*GREEN[:-1], f"1300 boot={BOOT} end reason=deadline"], "STUCK/ENVIRONMENT: the probe hit its 300 s deadline"),
        # a log left by another boot
        ([row.replace(f"boot={BOOT}", "boot=500") for row in GREEN], "another boot"),
        # the probe was killed before it logged its end
        (GREEN[:-1], "STUCK/ENVIRONMENT: the early-boot probe did not finish"),
        # the hook never started it
        ([], "never started"),
    ],
    ids=[
        "no-answer",
        "first-answer-after-the-package-stage-began",
        "pfb-dns-before-unbound",
        "no-takeover",
        "unanswered-during-the-takeover",
        "unanswered-after-the-takeover",
        "blocked-before-the-takeover",
        "never-blocked-after-the-takeover",
        "block-lost-after-it-began",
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
