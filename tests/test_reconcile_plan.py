"""Tests for scripts/reconcile-plan.py (issue #1823).

Scenario: the daily image-reconcile plan for one channel
  Given the box facts from the booted smoke image(s) — /etc/version,
        `pfSense-repoc -p`, `pfSense-upgrade -c` — and the matrix
  Then the plan proposes exactly the actions the owner's reconcile rules
       demand, with the box as the sole source of truth.

Repoc fixtures are the LIVE outputs probed on the owner's CE 2.8.1 and
Plus 26.03.1 test VMs (2026-07-28), tab-delimited exactly as emitted.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "reconcile-plan.py"
_spec = importlib.util.spec_from_file_location("reconcile_plan", _SCRIPT)
assert _spec is not None and _spec.loader is not None
rp = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = rp
_spec.loader.exec_module(rp)

# ── Live-probed fixtures ──────────────────────────────────────────────────────

REPOC_PLUS = "26.07\t\tBeta Version (26.07)\n26_03_1 (release) (default)\t\tCurrent Stable Version (26.03.1)\n"
REPOC_CE = "2_8_1 (release) (default)\t\tCurrent Stable Version (2.8.1)\n"
UPGRADE_AVAILABLE = (
    ">>> Updating repositories metadata...done.\n26.07.b.20260727.1443 version of pfSense is available\n"
)
UPGRADE_CURRENT = ">>> Updating repositories metadata...done.\nYour system is up to date\n"

PLUS_2603 = {
    "pfsense_version": "26.03",
    "channel": "Plus",
    "status": "active",
    "ci": True,
    "image_name": "pfsense-plus",
}
PLUS_2607_BETA = {
    "pfsense_version": "26.07",
    "channel": "Plus",
    "status": "beta",
    "ci": False,
    "image_name": "pfsense-plus",
}
PLUS_2603_AARCH64 = dict(PLUS_2603, ci=False, arch="aarch64")


def _boot(family: str, etc: str, repoc: str, check: str = UPGRADE_CURRENT) -> dict[str, str]:
    return {"family": family, "etc_version": etc, "repoc": repoc, "upgrade_check": check}


def _plan(
    matrix: list[dict[str, Any]],
    published: dict[str, bool],
    boots: list[dict[str, str]],
    channel: str = "Plus",
) -> list[dict[str, str]]:
    return rp.plan(channel, matrix, published, boots)


# ── Repoc parsing ─────────────────────────────────────────────────────────────


class TestParseRepoc:
    def test_unified_beta_description_and_catalog_family(self) -> None:
        repoc = "26.10\t\tpfSense 26.10 (beta)\n"
        assert rp.parse_repoc(repoc) == [
            {"name": "26.10", "version": "26.10", "family": "26.10", "kind": "beta"},
        ]
        assert _plan([PLUS_2603], {"26.03": True}, [_boot("26.03", "26.03.1-RELEASE", repoc)]) == []

    def test_live_plus_output_parses_both_rows(self) -> None:
        branches = rp.parse_repoc(REPOC_PLUS)
        assert branches == [
            {"name": "26.07", "version": "26.07", "family": "26.07", "kind": "beta"},
            {"name": "26_03_1", "version": "26.03.1", "family": "26.03", "kind": "stable"},
        ]

    def test_annotations_stripped_from_name(self) -> None:
        branches = rp.parse_repoc(REPOC_CE)
        assert branches[0]["name"] == "2_8_1"

    def test_hostile_rows_are_dropped(self) -> None:
        hostile = '26.09"x};$(touch pwn)\t\tBad (26.09"x)\nno-tabs-here\n\t\tDescription without version\n'
        assert rp.parse_repoc(hostile) == []

    def test_version_taken_from_description_not_name(self) -> None:
        # The name column can be decorated ('26_03_1 (release) (default)');
        # the trailing parenthesized token in the DESCRIPTION is the version
        branches = rp.parse_repoc("weird_name\t\tSomething Version (26.05.2)\n")
        assert branches == [{"name": "weird_name", "version": "26.05.2", "family": "26.05", "kind": "stable"}]


# ── Rule: -c second source ────────────────────────────────────────────────────


class TestUpgradeCheckSecondSource:
    def test_available_update_fires_republish_even_without_branch_signal(self) -> None:
        # repoc shows nothing new (only the current stable) but -c says newer:
        # the second source alone must act (owner rule, 2026-07-28)
        actions = _plan(
            [PLUS_2603],
            {"26.03": True},
            [
                _boot(
                    "26.03",
                    "26.03.1-RELEASE",
                    REPOC_CE.replace("2.8.1", "26.03.1").replace("2_8_1", "26_03_1"),
                    UPGRADE_AVAILABLE,
                )
            ],
        )
        assert {"type": "republish", "family": "26.03", "branch": "", "reason": "upgrade-check"} in actions

    def test_up_to_date_fires_nothing(self) -> None:
        actions = _plan(
            [PLUS_2603],
            {"26.03": True},
            [_boot("26.03", "26.03.1-RELEASE", "26_03_1 (release) (default)\t\tCurrent Stable Version (26.03.1)\n")],
        )
        assert actions == []


# ── Rule: new family → matrix PR (the only human gate) ────────────────────────


class TestMatrixPrAdd:
    def test_beta_branch_absent_from_matrix_proposes_beta_entry(self) -> None:
        actions = _plan([PLUS_2603], {"26.03": True}, [_boot("26.03", "26.03.1-RELEASE", REPOC_PLUS)])
        assert {"type": "matrix_pr_add", "family": "26.07", "branch": "26.07", "status": "beta"} in actions

    def test_untracked_stable_branch_proposes_active_entry(self) -> None:
        # CR7: no beta row in the fixture — the stable row alone must yield
        # an ACTIVE proposal
        repoc = "26_07\t\tCurrent Stable Version (26.07)\n"
        actions = _plan(
            [PLUS_2603],
            {"26.03": True},
            [
                _boot(
                    "26.03", "26.03.1-RELEASE", REPOC_CE.replace("2.8.1", "26.03.1").replace("2_8_1", "26_03_1") + repoc
                )
            ],
        )
        assert {"type": "matrix_pr_add", "family": "26.07", "branch": "26_07", "status": "active"} in actions

    def test_same_family_beta_and_stable_rows_dedup_to_one_proposal(self) -> None:
        repoc = REPOC_PLUS + "26_07\t\tCurrent Stable Version (26.07)\n"
        actions = _plan([PLUS_2603], {"26.03": True}, [_boot("26.03", "26.03.1-RELEASE", repoc)])
        adds = [a for a in actions if a["type"] == "matrix_pr_add" and a["family"] == "26.07"]
        # beta + stable rows for the same family dedup to ONE proposal (first wins)
        assert len(adds) == 1

    def test_family_already_in_matrix_proposes_nothing(self) -> None:
        actions = _plan(
            [PLUS_2603, PLUS_2607_BETA],
            {"26.03": True, "26.07": True},
            [_boot("26.03", "26.03.1-RELEASE", REPOC_PLUS)],
        )
        assert all(a["type"] != "matrix_pr_add" for a in actions)


# ── Rule: merged entry, unpublished tag → first build ─────────────────────────


class TestPublishNew:
    def test_unpublished_beta_entry_builds_from_newest_stable(self) -> None:
        actions = _plan(
            [PLUS_2603, PLUS_2607_BETA],
            {"26.03": True, "26.07": False},
            [_boot("26.03", "26.03.1-RELEASE", REPOC_PLUS)],
        )
        assert {"type": "publish_new", "family": "26.07", "branch": "26.07", "from": "26.03"} in actions

    def test_branchless_unpublished_entry_warns_instead(self) -> None:
        # Matrix says 26.07 but the box no longer lists any such branch
        actions = _plan(
            [PLUS_2603, PLUS_2607_BETA],
            {"26.03": True, "26.07": False},
            [_boot("26.03", "26.03.1-RELEASE", "26_03_1 (release) (default)\t\tCurrent Stable Version (26.03.1)\n")],
        )
        warns = [a for a in actions if a["type"] == "warn" and a["family"] == "26.07"]
        assert len(warns) == 1
        assert all(a["type"] != "publish_new" for a in actions)

    def test_aarch64_entries_never_planned(self) -> None:
        actions = _plan(
            [PLUS_2603, PLUS_2603_AARCH64],
            {"26.03": False},
            [],
        )
        # the amd64 entry may warn (nothing published at all) but the aarch64
        # sibling must not produce its own duplicate action set
        assert len([a for a in actions if a.get("family") == "26.03"]) <= 1


# ── Rule: newer stable branch for the booted family → republish ───────────────


class TestRepublishNewerBranch:
    def test_new_patch_branch_fires_branch_switch_republish(self) -> None:
        # Booted 26.03.0; the box lists the 26_03_1 pinned branch (patches ARE
        # branch switches — probed live, -c stays silent about them)
        actions = _plan(
            [PLUS_2603],
            {"26.03": True},
            [_boot("26.03", "26.03-RELEASE", REPOC_PLUS)],
        )
        assert {"type": "republish", "family": "26.03", "branch": "26_03_1", "reason": "newer-branch"} in actions

    def test_empty_etc_version_never_fires_republish(self) -> None:
        # CodeRabbit CR5: version_key("") == (0,) would make EVERY stable
        # branch look newer — an unestablished box version must fire nothing
        actions = _plan([PLUS_2603], {"26.03": True}, [_boot("26.03", "", REPOC_PLUS)])
        assert all(a["type"] != "republish" for a in actions)

    def test_current_patch_level_fires_nothing(self) -> None:
        actions = _plan([PLUS_2603], {"26.03": True}, [_boot("26.03", "26.03.1-RELEASE", REPOC_PLUS)])
        assert all(a["type"] != "republish" for a in actions)

    def test_beta_branch_of_another_family_never_republishes_this_one(self) -> None:
        # 26.07 beta is numerically newer than 26.03.1 but a DIFFERENT family
        actions = _plan(
            [PLUS_2603, PLUS_2607_BETA], {"26.03": True, "26.07": True}, [_boot("26.03", "26.03.1-RELEASE", REPOC_PLUS)]
        )
        republishes = [a for a in actions if a["type"] == "republish"]
        assert republishes == []

    def test_prerelease_patch_of_the_family_is_newer(self) -> None:
        repoc = "26_03_2\t\tpfSense+ 26.03.2 (RC)\n26_03_1 (release) (default)\t\tpfSense+ 26.03.1 (current)\n"
        actions = _plan([PLUS_2603], {"26.03": True}, [_boot("26.03", "26.03.1-RELEASE", repoc)])
        assert actions == [
            {"type": "republish", "family": "26.03", "branch": "26_03_2", "reason": "newer-branch"},
        ]

    def test_release_candidate_replaces_the_beta_with_the_same_number(self) -> None:
        candidate = "26_03_2_rc\t\tpfSense+ 26.03.2 (RC)\n"
        beta = "26_03_2\t\tpfSense+ 26.03.2 (beta)\n"
        assert _plan([PLUS_2603], {"26.03": True}, [_boot("26.03", "26.03.2-BETA", beta + candidate)]) == [
            {"type": "republish", "family": "26.03", "branch": "26_03_2_rc", "reason": "newer-branch"},
        ]
        assert _plan([PLUS_2603], {"26.03": True}, [_boot("26.03", "26.03.2-RC", beta + candidate)]) == []

    @pytest.mark.parametrize(
        "description", ["Latest Development Snapshots ({})", "pfSense+ {} (devel)", "pfSense+ {} (alpha)"]
    )
    def test_development_snapshots_are_not_followed(self, description: str) -> None:
        # Neither for the image's own version nor as a proposal for a new one
        repoc = "".join(f"b{v}\t\t{description.format(v)}\n" for v in ("26.03.2", "26.11"))
        assert _plan([PLUS_2603], {"26.03": True}, [_boot("26.03", "26.03.1-RELEASE", repoc)]) == []

    def test_the_highest_of_several_newer_branches_wins(self) -> None:
        # Netgate lists prereleases first
        repoc = "26_03_2\t\tpfSense+ 26.03.2 (RC)\n26_03_3\t\tpfSense+ 26.03.3 (current)\n"
        actions = _plan([PLUS_2603], {"26.03": True}, [_boot("26.03", "26.03.1-RELEASE", repoc)])
        assert actions == [
            {"type": "republish", "family": "26.03", "branch": "26_03_3", "reason": "newer-branch"},
        ]

    def test_final_replaces_the_prerelease_with_the_same_number(self) -> None:
        # Without this, following a prerelease patch would keep the image on it after its final release
        prerelease = "26_03_2\t\tpfSense+ 26.03.2 (RC)\n"
        booted = _boot("26.03", "26.03.2-RC", prerelease)
        assert _plan([PLUS_2603], {"26.03": True}, [booted]) == []
        booted["repoc"] = prerelease + "26_03_2_final (release)\t\tpfSense+ 26.03.2 (current)\n"
        assert _plan([PLUS_2603], {"26.03": True}, [booted]) == [
            {"type": "republish", "family": "26.03", "branch": "26_03_2_final", "reason": "newer-branch"},
        ]


# ── Unified pfSense (26.10 and later) ─────────────────────────────────────────


class TestUnifiedPfSense:
    """Scenario (issue #4491): Netgate refuses the device ID of a unified image, so it cannot
    look for updates itself.
      Given the CE image, which Netgate does answer, lists the unified branches
      Then every unified image is planned from that list and rebuilt from the CE image
    """

    CE_CURRENT = "2_9_2 (release) (default)\t\tpfSense CE 2.9.2 (current)\n"
    RC = "26.10\t\tpfSense 26.10 (RC)\n"
    ROW = dict(PLUS_2603, pfsense_version="26.10", channel="pfSense", status="beta", image_name="pfsense-ce")

    def _plan(self, repoc: str, *, published: bool = True, check: str = UPGRADE_CURRENT) -> list[dict[str, str]]:
        boot = _boot("2.9", "2.9.2-RELEASE", repoc + self.CE_CURRENT, check)
        return _plan([self.ROW], {"26.10": published}, [boot], channel="pfSense")

    def _rebuild(self, branch: str) -> dict[str, str]:
        return {"type": "republish", "family": "26.10", "branch": branch, "from": "2.9", "reason": "rebuild-if-newer"}

    def test_published_prerelease_is_offered_for_rebuild_from_the_ce_image(self) -> None:
        # The branch list does not name the build, so the refresh itself compares builds
        assert self._plan(self.RC) == [self._rebuild("26.10")]

    def test_an_update_of_the_ce_image_is_not_a_unified_action(self) -> None:
        assert self._plan(self.RC, check=UPGRADE_AVAILABLE) == [self._rebuild("26.10")]

    def test_the_final_wins_over_the_leftover_prerelease_and_flips_the_status(self) -> None:
        actions = self._plan(self.RC + "26_10\t\tpfSense 26.10 (current)\n")
        assert actions == [self._rebuild("26_10"), {"type": "matrix_pr_ga_flip", "family": "26.10"}]

    def test_the_highest_patch_wins_prerelease_or_not(self) -> None:
        actions = self._plan("26_10_1\t\tpfSense 26.10.1 (beta)\n26_10\t\tpfSense 26.10 (current)\n")
        assert self._rebuild("26_10_1") in actions
        assert len([a for a in actions if a["type"] == "republish"]) == 1

    def test_the_release_candidate_wins_over_the_leftover_beta(self) -> None:
        assert self._plan("26_10_b\t\tpfSense 26.10 (beta)\n" + self.RC) == [self._rebuild("26.10")]

    def test_a_new_version_is_proposed_for_the_matrix(self) -> None:
        actions = self._plan(self.RC + "27.01\t\tpfSense 27.01 (beta)\n")
        assert {"type": "matrix_pr_add", "family": "27.01", "branch": "27.01", "status": "beta"} in actions

    def test_the_first_build_starts_from_the_ce_image(self) -> None:
        actions = self._plan(self.RC, published=False)
        assert actions == [self._rebuild("26.10")]

    def test_the_newest_version_without_a_branch_is_an_error(self) -> None:
        # Nobody can tell whether a newer build exists, so the daily run must not look healthy
        assert [(a["type"], a["family"]) for a in self._plan("")] == [("error", "26.10")]

    def test_an_older_version_that_left_the_list_only_warns(self) -> None:
        # Netgate lists only the newest versions, so this is the normal end of a version
        rows = [self.ROW, dict(self.ROW, pfsense_version="27.01")]
        boot = _boot("2.9", "2.9.2-RELEASE", "27.01\t\tpfSense 27.01 (beta)\n" + self.CE_CURRENT)
        actions = _plan(rows, {"26.10": True, "27.01": True}, [boot], channel="pfSense")
        assert [(a["type"], a["family"]) for a in actions] == [("warn", "26.10"), ("republish", "27.01")]


class TestUnreadBranchRow:
    def test_a_branch_row_in_an_unknown_format_is_an_error(self) -> None:
        # Netgate changed this format once (#4494): the rows were dropped and the image fell behind unnoticed
        repoc = "26_03_1 (release) (default)\t\tpfSense+ 26.03.1 (current)\n26.07\t\tNext: v26.07\n"
        actions = _plan([PLUS_2603], {"26.03": True}, [_boot("26.03", "26.03.1-RELEASE", repoc)])
        assert [a["type"] for a in actions] == ["error"]
        assert "Next: v26.07" in actions[0]["message"]


# ── Rule: GA detection for beta entries ───────────────────────────────────────


class TestGaFlip:
    def test_booted_beta_image_with_final_version_flips(self) -> None:
        actions = _plan(
            [PLUS_2603, PLUS_2607_BETA],
            {"26.03": True, "26.07": True},
            [_boot("26.07", "26.07-RELEASE", "26_07 (release) (default)\t\tCurrent Stable Version (26.07)\n")],
        )
        assert {"type": "matrix_pr_ga_flip", "family": "26.07"} in actions

    def test_booted_beta_image_still_prerelease_does_not_flip(self) -> None:
        actions = _plan(
            [PLUS_2603, PLUS_2607_BETA],
            {"26.03": True, "26.07": True},
            [_boot("26.07", "26.07-BETA", "26.07\t\tBeta Version (26.07)\n")],
        )
        assert all(a["type"] != "matrix_pr_ga_flip" for a in actions)

    def test_unpublished_beta_family_gone_ga_builds_from_stable_branch(self) -> None:
        # Review F3: GA lands BEFORE the merged beta entry's first build. The
        # family must be built once via publish_new from the STABLE branch (not
        # the leftover beta branch), and no dead republish leg may target the
        # nonexistent tag.
        repoc = REPOC_PLUS + "26_07 (release)\t\tCurrent Stable Version (26.07)\n"
        actions = _plan(
            [PLUS_2603, PLUS_2607_BETA],
            {"26.03": True, "26.07": False},
            [_boot("26.03", "26.03.1-RELEASE", repoc)],
        )
        assert {"type": "publish_new", "family": "26.07", "branch": "26_07", "from": "26.03"} in actions
        assert all(not (a["type"] == "republish" and a["family"] == "26.07") for a in actions)
        # the status flip is still proposed — the built image IS the GA build
        assert {"type": "matrix_pr_ga_flip", "family": "26.07"} in actions

    def test_an_image_already_on_the_final_only_flips_the_status(self) -> None:
        # Until someone merges the flip: another refresh would find nothing and fail every day
        repoc = REPOC_PLUS + "26_07 (release)\t\tCurrent Stable Version (26.07)\n"
        actions = _plan(
            [PLUS_2603, PLUS_2607_BETA],
            {"26.03": True, "26.07": True},
            [_boot("26.03", "26.03.1-RELEASE", repoc), _boot("26.07", "26.07-RELEASE", repoc)],
        )
        assert actions == [{"type": "matrix_pr_ga_flip", "family": "26.07"}]

    def test_stable_branch_for_beta_family_republishes_and_flips(self) -> None:
        # GA lands as a NEW stable pinned branch while the matrix still says
        # beta: refresh the beta image from it AND flip the status
        repoc = "26_07 (release) (default)\t\tCurrent Stable Version (26.07)\n"
        actions = _plan(
            [PLUS_2603, PLUS_2607_BETA],
            {"26.03": True, "26.07": True},
            [_boot("26.03", "26.03.1-RELEASE", REPOC_PLUS + repoc)],
        )
        assert {"type": "republish", "family": "26.07", "branch": "26_07", "reason": "ga-final"} in actions
        assert {"type": "matrix_pr_ga_flip", "family": "26.07"} in actions


# ── Steady state ──────────────────────────────────────────────────────────────


class TestSteadyState:
    def test_consistent_box_and_matrix_plan_nothing(self) -> None:
        actions = _plan(
            [PLUS_2603],
            {"26.03": True},
            [_boot("26.03", "26.03.1-RELEASE", "26_03_1 (release) (default)\t\tCurrent Stable Version (26.03.1)\n")],
        )
        assert actions == []

    def test_ce_steady_state_with_live_fixture(self) -> None:
        ce = {"pfsense_version": "2.8", "channel": "CE", "status": "active", "ci": True}
        actions = _plan([ce], {"2.8": True}, [_boot("2.8", "2.8.1-RELEASE", REPOC_CE)], channel="CE")
        assert actions == []


class TestBootedFamilyMismatch:
    """Scenario (issue #1857): the 26.07-tagged image booted 26.03.1-RELEASE.
    A mislabeled image must surface an error and drive NO rule, instead of
    flipping the beta entry to GA and republishing off the wrong box."""

    MISLABELED = _boot("26.07", "26.03.1-RELEASE", REPOC_PLUS, UPGRADE_AVAILABLE)

    def test_wrong_family_boot_surfaces_error_and_plans_nothing_else(self) -> None:
        # incident shape: -c said update available AND the final-looking
        # version matched no prerelease marker — both rules must stay silent
        actions = _plan([PLUS_2603, PLUS_2607_BETA], {"26.03": True, "26.07": True}, [self.MISLABELED])
        errors = [a for a in actions if a["type"] == "error"]
        assert len(errors) == 1
        assert errors[0]["family"] == "26.07"
        assert "26.03.1-RELEASE" in errors[0]["message"]
        assert [a for a in actions if a["type"] != "error"] == []

    def test_wrong_family_branches_never_drive_matrix_prs(self) -> None:
        # the tainted boot's repoc lists an unknown family — an untrusted box
        # must not open the human-gate PR either
        boot = _boot("26.07", "26.03.1-RELEASE", REPOC_PLUS + "26_09\t\tBeta Version (26.09)\n")
        actions = _plan([PLUS_2603, PLUS_2607_BETA], {"26.03": True, "26.07": True}, [boot])
        assert actions != []
        assert all(a["type"] == "error" for a in actions)

    def test_healthy_sibling_boot_still_drives_its_own_rules(self) -> None:
        # the healthy 26.03 box keeps working while the mislabeled 26.07 one
        # is quarantined
        healthy = _boot("26.03", "26.03-RELEASE", REPOC_PLUS)
        actions = _plan([PLUS_2603, PLUS_2607_BETA], {"26.03": True, "26.07": True}, [healthy, self.MISLABELED])
        assert {"type": "republish", "family": "26.03", "branch": "26_03_1", "reason": "newer-branch"} in actions
        assert all(a["type"] != "matrix_pr_ga_flip" for a in actions)

    def test_missing_etc_version_is_not_a_mismatch(self) -> None:
        # a lost etc-version fact stays a degraded fact (issue #1848), not a
        # mislabeled-image error
        actions = _plan([PLUS_2603], {"26.03": True}, [_boot("26.03", "", REPOC_PLUS)])
        assert all(a["type"] != "error" for a in actions)


class TestMissingSecondSource:
    """Scenario (issue #1848): the -c fact is optional. A boot that gathered its
    branch list but lost the upgrade check must still drive branch-based rules."""

    def test_branches_still_drive_rules_without_upgrade_check(self) -> None:
        actions = _plan(
            [PLUS_2603, PLUS_2607_BETA],
            {"26.03": True, "26.07": False},
            [_boot("26.03", "26.03.1-RELEASE", REPOC_PLUS, check="")],
        )
        assert {"type": "publish_new", "family": "26.07", "branch": "26.07", "from": "26.03"} in actions
