"""Issue #4315 -- the tagged-release ingest gate runs entirely from the released tree, with its own recipe.

``pkg-tagged-ingest.yml``'s live gate calls ``smoke-single.yml``, whose ``build-pkg`` job builds the
branch ``.pkg`` through ``build-pkg-linux.yml``. That gate used to check out the ``devel`` commit
the workflow ran from and build it with the nightly recipe, so a nightly-only ports change broke
the ingest of an edge tag (``v4.0.0.b6``). The gate now checks out the release's ``source_sha`` for
the harness, the build tooling and the packaged source alike, and builds with the release's channel.
``release/3.3`` carries no live smoke corpus, so its tags skip the gate, as ``release.yml`` already
does; a skipped gate on any other line still discards the stage. Every other caller keeps building
``nightly`` from its own ref.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"
NIGHTLY_FALLBACK = "inputs.channel || 'nightly'"


def _workflow(name: str) -> dict[Any, Any]:
    doc: dict[Any, Any] = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    return doc


def _triggers(name: str) -> dict[str, Any]:
    doc = _workflow(name)
    triggers: dict[str, Any] = doc[True]  # PyYAML reads the bare `on:` key as the boolean True
    return triggers


def _checkout_refs(job: dict[str, Any]) -> list[Any]:
    return [
        s.get("with", {}).get("ref") for s in job["steps"] if str(s.get("uses", "")).startswith("actions/checkout@")
    ]


def test_ingest_gate_runs_from_the_released_tree_with_the_release_channel() -> None:
    """The live gate checks out the tag's pinned source SHA and builds with the tag's channel."""
    gate = _workflow("pkg-tagged-ingest.yml")["jobs"]["validate-live-pages-install"]

    assert gate["uses"] == "./.github/workflows/smoke-single.yml"
    assert gate["with"].get("channel") == "${{ inputs.channel }}", gate["with"]
    assert gate["with"].get("checkout_ref") == "${{ inputs.source_sha }}", gate["with"]


def test_ingest_skips_the_gate_only_for_the_release_3_3_bridge() -> None:
    """Scenario: a release/3.3 tag reaches the ingest.

    Given release.yml's rule that the 3.3 bridge carries no live smoke corpus,
    When prepare-live-gate classifies the tag's release line with scripts/release-version.sh,
    Then it reports live_gate=false for release/3.3 only, and the gate job runs only on true.
    """
    jobs = _workflow("pkg-tagged-ingest.yml")["jobs"]
    prepare = jobs["prepare-live-gate"]
    decide = next((s for s in prepare["steps"] if s.get("id") == "line"), {"run": ""})

    assert prepare["outputs"].get("live_gate") == "${{ steps.line.outputs.live_gate }}", prepare["outputs"]
    assert 'sh scripts/release-version.sh "$RELEASE_TAG" "$CHANNEL"' in decide["run"], decide["run"]
    assert '[ "$release_line" = "release/3.3" ]' in decide["run"], decide["run"]
    assert "::notice::" in decide["run"], "a skipped gate must say why in the run log"
    assert jobs["validate-live-pages-install"].get("if") == "needs.prepare-live-gate.outputs.live_gate == 'true'"


def test_finalize_accepts_a_skipped_gate_only_when_the_line_has_none() -> None:
    """A skipped gate promotes only alongside live_gate=false; on any other line it discards."""
    steps = _workflow("pkg-tagged-ingest.yml")["jobs"]["finalize-pkg"]["steps"]
    promote = next(s for s in steps if s.get("name") == "Promote a green stage or discard every other outcome")

    assert promote["env"]["GATE_GREEN"] == (
        "${{ needs.prepare-live-gate.result == 'success' && "
        "(needs.validate-live-pages-install.result == 'success' || "
        "(needs.prepare-live-gate.outputs.live_gate == 'false' && "
        "needs.validate-live-pages-install.result == 'skipped')) }}"
    ), promote["env"]["GATE_GREEN"]


def test_smoke_single_channel_defaults_to_nightly() -> None:
    """Devel's own smoke runs, which pass no channel, keep the nightly recipe devel pairs with.

    Callers get a ``channel`` input defaulting to nightly. A dispatch cannot carry one (GitHub
    caps workflow_dispatch at 25 inputs, all taken), so its empty value falls back to nightly too.
    """
    triggers = _triggers("smoke-single.yml")
    build = _workflow("smoke-single.yml")["jobs"]["build-pkg"]

    assert triggers["workflow_call"]["inputs"].get("channel", {}).get("default") == "nightly"
    assert "channel" not in triggers["workflow_dispatch"]["inputs"]
    assert build["with"].get("channel") == NIGHTLY_FALLBACK.join(("${{ ", " }}")), build["with"]


def test_smoke_single_packages_the_tree_the_suite_runs_from() -> None:
    """The self-built branch .pkg comes from the suite's own checkout_ref (blank = the caller's ref)."""
    workflow = _workflow("smoke-single.yml")
    build = workflow["jobs"]["build-pkg"]

    assert build["uses"] == "./.github/workflows/build-pkg-linux.yml"
    assert build["with"].get("checkout_ref") == "${{ inputs.checkout_ref }}", build["with"]
    assert _checkout_refs(workflow["jobs"]["smoke"]) == ["${{ inputs.checkout_ref }}"]


def test_build_pkg_linux_builds_the_caller_named_tree() -> None:
    """One checkout of ``checkout_ref`` supplies the build scripts and the packaged source.

    The parity spec runs only without one: a caller-named release line brings its own builder,
    whose tooling parity is that line's CI's job.
    """
    call_inputs = _triggers("build-pkg-linux.yml")["workflow_call"]["inputs"]
    steps = _workflow("build-pkg-linux.yml")["jobs"]["build"]["steps"]
    parity = next(s for s in steps if s.get("name") == "Verify direct portable-builder parity")

    assert call_inputs.get("checkout_ref", {}).get("default") == "", call_inputs.get("checkout_ref")
    assert _checkout_refs({"steps": steps}) == ["${{ inputs.checkout_ref }}"]
    assert parity.get("if") == "inputs.checkout_ref == ''", parity.get("if")


def test_nightly_pkg_step_runs_only_for_a_nightly_channel() -> None:
    """The repo-flow -nightly .pkg serves only the nightly-install cases.

    The tagged ingest selects only the live-URL case, and a release tree does not build with the
    nightly recipe; a nightly caller (repo-install.yml, nightly.yml) still builds it.
    """
    steps = _workflow("smoke-single.yml")["jobs"]["smoke"]["steps"]
    nightly = [s for s in steps if s.get("name") == "Build a nightly .pkg (repo-flow nightly smoke)"]

    assert len(nightly) == 1, [s.get("name") for s in steps]
    condition = str(nightly[0].get("if", ""))
    assert "(inputs.pytest_marker || 'smoke') == 'repo'" in condition, condition
    assert f"({NIGHTLY_FALLBACK}) == 'nightly'" in condition, condition
    unwrapped = condition.replace("(inputs.pytest_marker || 'smoke')", "").replace(f"({NIGHTLY_FALLBACK})", "")
    assert "||" not in unwrapped, condition


def test_other_smoke_single_callers_keep_the_nightly_default() -> None:
    """Only the tagged ingest names a channel: every other caller keeps building nightly."""
    callers = {}
    for path in sorted(WORKFLOWS.glob("*.yml")):
        for job_id, job in (_workflow(path.name).get("jobs") or {}).items():
            if job.get("uses") == "./.github/workflows/smoke-single.yml":
                callers[f"{path.name}:{job_id}"] = (job.get("with") or {}).get("channel")

    assert "pkg-tagged-ingest.yml:validate-live-pages-install" in callers, sorted(callers)
    named = {caller: channel for caller, channel in callers.items() if channel is not None}
    assert named == {"pkg-tagged-ingest.yml:validate-live-pages-install": "${{ inputs.channel }}"}
