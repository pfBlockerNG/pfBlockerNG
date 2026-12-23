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

import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"


def _workflow(name: str) -> dict[Any, Any]:
    doc: dict[Any, Any] = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    return doc


def _triggers(name: str) -> dict[str, Any]:
    doc = _workflow(name)
    triggers: dict[str, Any] = doc[True]  # PyYAML reads the bare `on:` key as the boolean True
    return triggers


def _decide_live_gate(tag: str, channel: str, tmp_path: Path) -> tuple[subprocess.CompletedProcess[str], str]:
    """Run prepare-live-gate's release-line decision step as the runner would, from the repo root."""
    steps = _workflow("pkg-tagged-ingest.yml")["jobs"]["prepare-live-gate"]["steps"]
    decide = next(s for s in steps if s.get("id") == "line")
    output = tmp_path / "github_output"
    output.write_text("", encoding="utf-8")
    env = {**os.environ, "RELEASE_TAG": tag, "CHANNEL": channel, "GITHUB_OUTPUT": str(output)}
    proc = subprocess.run(["sh", "-e", "-c", decide["run"]], cwd=ROOT, env=env, capture_output=True, text=True)
    return proc, output.read_text(encoding="utf-8")


def test_ingest_gate_runs_from_the_released_tree_with_the_release_channel() -> None:
    """The live gate checks out the tag's pinned source SHA and builds with the tag's channel."""
    gate = _workflow("pkg-tagged-ingest.yml")["jobs"]["validate-live-pages-install"]

    assert gate["uses"] == "./.github/workflows/smoke-single.yml"
    assert gate["with"].get("channel") == "${{ inputs.channel }}", gate["with"]
    assert gate["with"].get("checkout_ref") == "${{ inputs.source_sha }}", gate["with"]


@pytest.mark.parametrize(
    ("tag", "channel", "live_gate", "release_line"),
    [
        ("v3.3.15", "stable", "false", "release/3.3"),
        ("v4.0.0.b6", "edge", "true", "release/4.0"),
        ("v4.0.0", "stable", "true", "release/4.0"),
    ],
)
def test_ingest_skips_the_gate_only_for_the_release_3_3_bridge(
    tag: str, channel: str, live_gate: str, release_line: str, tmp_path: Path
) -> None:
    """Scenario: a tag reaches the ingest.

    Given release.yml's rule that the release/3.3 bridge carries no live smoke corpus,
    When prepare-live-gate classifies the tag's release line,
    Then only a release/3.3 tag reports live_gate=false, and says why in the run log.
    """
    proc, output = _decide_live_gate(tag, channel, tmp_path)

    assert proc.returncode == 0, proc.stderr
    assert output == f"live_gate={live_gate}\nrelease_line={release_line}\n", output
    assert ("::notice::" in proc.stdout) == (live_gate == "false"), proc.stdout


@pytest.mark.parametrize(("tag", "channel"), [("v4.0.0.b6", "nightly"), ("not-a-tag", "edge"), ("", "stable")])
def test_ingest_gate_decision_fails_closed_on_an_unclassifiable_tag(tag: str, channel: str, tmp_path: Path) -> None:
    """A tag release-version.sh rejects fails prepare-live-gate, so finalize-pkg discards the stage."""
    proc, output = _decide_live_gate(tag, channel, tmp_path)

    assert proc.returncode != 0, (proc.stdout, proc.stderr)
    assert output == "", output


def test_gate_and_its_matrix_run_only_when_the_line_has_a_live_gate() -> None:
    """The gate job, and the matrix it needs, run only on live_gate=true."""
    jobs = _workflow("pkg-tagged-ingest.yml")["jobs"]
    prepare = jobs["prepare-live-gate"]
    matrix_steps = [s for s in prepare["steps"] if s.get("id") in ("ci", "build")]

    assert prepare["outputs"].get("live_gate") == "${{ steps.line.outputs.live_gate }}", prepare["outputs"]
    assert [s.get("if") for s in matrix_steps] == ["steps.line.outputs.live_gate == 'true'"] * 2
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
    assert build["with"].get("channel") == "${{ inputs.channel || 'nightly' }}", build["with"]


def test_smoke_single_packages_the_tree_the_suite_runs_from() -> None:
    """The self-built branch .pkg comes from the suite's own checkout_ref (blank = the caller's ref)."""
    build = _workflow("smoke-single.yml")["jobs"]["build-pkg"]

    assert build["uses"] == "./.github/workflows/build-pkg-linux.yml"
    assert build["with"].get("checkout_ref") == "${{ inputs.checkout_ref }}", build["with"]


def test_build_pkg_linux_builds_the_caller_named_tree() -> None:
    """``checkout_ref`` (its single checkout is pinned by test_issue3489) supplies scripts and source.

    The parity spec runs only without one: a caller-named release line brings its own builder,
    whose tooling parity is that line's CI's job. The uv cache is saved after the sync, under the
    key it was restored from.
    """
    call_inputs = _triggers("build-pkg-linux.yml")["workflow_call"]["inputs"]
    steps = _workflow("build-pkg-linux.yml")["jobs"]["build"]["steps"]
    names = [s.get("name") for s in steps]
    parity = steps[names.index("Verify direct portable-builder parity")]
    restore = steps[names.index("Restore cached uv downloads")]
    save = steps[names.index("Save uv downloads to cache")]

    assert call_inputs.get("checkout_ref", {}).get("default") == "", call_inputs.get("checkout_ref")
    assert parity.get("if") == "inputs.checkout_ref == ''", parity.get("if")
    assert names.index("Sync the locked dependency-package toolchain") < names.index("Save uv downloads to cache")
    assert save["with"]["key"] == restore["with"]["key"], (save["with"], restore["with"])


def test_nightly_pkg_step_runs_only_for_a_nightly_channel() -> None:
    """The repo-flow -nightly .pkg serves only the nightly-install cases.

    The tagged ingest selects only the live-URL case, and a release tree does not build with the
    nightly recipe; a nightly caller (repo-install.yml, nightly.yml) still builds it.
    """
    steps = _workflow("smoke-single.yml")["jobs"]["smoke"]["steps"]
    nightly = [s for s in steps if s.get("name") == "Build a nightly .pkg (repo-flow nightly smoke)"]

    assert len(nightly) == 1, [s.get("name") for s in steps]
    assert nightly[0].get("if") == (
        "${{ (inputs.pytest_marker || 'smoke') == 'repo' && (inputs.channel || 'nightly') == 'nightly' }}"
    ), nightly[0].get("if")


def test_other_smoke_single_callers_keep_the_nightly_default() -> None:
    """Only the tagged ingest jobs name a channel: every other caller keeps building nightly."""
    callers = {}
    for path in sorted(WORKFLOWS.glob("*.yml")):
        for job_id, job in (_workflow(path.name).get("jobs") or {}).items():
            if job.get("uses") == "./.github/workflows/smoke-single.yml":
                callers[f"{path.name}:{job_id}"] = (job.get("with") or {}).get("channel")

    assert "pkg-tagged-ingest.yml:validate-live-pages-install" in callers, sorted(callers)
    named = {caller: channel for caller, channel in callers.items() if channel is not None}
    assert named == {
        "pkg-tagged-ingest.yml:validate-live-pages-install": "${{ inputs.channel }}",
        "pkg-tagged-ingest.yml:validate-beta-pages-install": "${{ inputs.channel }}",
    }
