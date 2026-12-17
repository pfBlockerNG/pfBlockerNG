"""Static contract for the branch-independent Nightly workflow."""

import itertools
import json
import os
import subprocess
from pathlib import Path

import yaml

WORKFLOW = Path(__file__).parents[1] / ".github" / "workflows" / "nightly.yml"
ALERT_WORKFLOW = Path(__file__).parents[1] / ".github" / "workflows" / "nightly-failure-alert.yml"


def _extract_indented_block(text: str, anchor: str) -> str:
    """Return the ``anchor:`` line plus every following line indented deeper than
    it (blank lines pass through), stopping at the first line back at or above
    the anchor's own indent.

    Replaces a fixed-width slice: a hardcoded character count silently
    truncates (or reads past the block into an unrelated sibling key) the
    moment the block's rendered length drifts from the guess.
    """
    lines = text.splitlines()
    anchor_index = next(i for i, line in enumerate(lines) if line.strip() == anchor)
    anchor_indent = len(lines[anchor_index]) - len(lines[anchor_index].lstrip(" "))
    body = itertools.takewhile(
        lambda line: not line.strip() or (len(line) - len(line.lstrip(" "))) > anchor_indent,
        lines[anchor_index + 1 :],
    )
    return "\n".join([lines[anchor_index], *body])


def test_nightly_workflow_exists_and_is_branch_independent() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")

    assert "name: Nightly snapshot" in text
    assert "workflow_dispatch:" in text
    assert "schedule:" in text
    assert "NIGHTLY_SOURCE_REF: ${{ vars.NIGHTLY_SOURCE_REF }}" in text
    assert "source_ref:" in text
    assert "source_sha:" in text
    assert "rev-parse HEAD" in text
    assert "cancel-in-progress: false" in text
    assert "queue: max" in text
    assert "read-version-matrix.sh" in text
    assert "--print-build" in text
    assert "--print-route" in text
    assert "build-record" in text
    assert "pkgversion" in text
    assert "actions/upload-artifact@" in text
    assert "nightly-handoff-" in text
    assert "nightly-state" not in text
    assert "contents: write" not in _extract_indented_block(text, "permissions:")
    assert "::error::missing live BUILD/ROUTE matrix rows" in text
    assert 'nightly_provenance.py" handoff' in text
    assert '--pkg-version "$PKG_VERSION"' in text
    assert 'PKG_VERSION="$(sh "$TRUSTED_DIR/scripts/nightly-pkgversion.sh" "$SOURCE_SHA")"' in text

    forbidden = ("gh release", "git tag", "git push", "release notes", "PORTVERSION")
    assert not any(token in text for token in forbidden), "Nightly workflow must not publish or mutate Ports"


def test_matrix_gate_red_canary_guards_live_matrix_enforcement() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    start = text.index("      - name: Resolve pinned source and live matrices")
    end = text.index("\n      - name: Expose pinned plan", start)
    step = text[start:end]

    canary = (
        "if matrix_gate '[]' '[]'; then\n"
        '            echo "::error::matrix gate red canary passed"\n'
        "            exit 1\n"
        "          fi"
    )
    assert "matrix_nonempty() {" in step
    assert "matrix_gate() {" in step
    assert canary in step
    assert 'echo "matrix gate red canary: expected rejection"' in step
    assert '(cd "$TRUSTED_DIR" && sh scripts/read-version-matrix.sh \\' in step
    assert 'if ! matrix_gate "$BUILD_MATRIX" "$ROUTE_MATRIX"; then' in step
    assert 'echo "::error::missing live BUILD/ROUTE matrix rows"' in step
    assert "TOOLS_SHA=" in step
    assert "matrix_sha" in step
    assert "tools_sha" in step
    assert step.index(canary) < step.index('if ! matrix_gate "$BUILD_MATRIX" "$ROUTE_MATRIX"')


def test_nightly_failure_alert_watches_snapshot_workflow() -> None:
    text = ALERT_WORKFLOW.read_text(encoding="utf-8")

    assert '- "Nightly snapshot"' in text


def _build_and_verify_step(text: str) -> str:
    start = text.index("      - name: Build and verify package")
    end = text.index("\n      - name: Upload verified build", start)
    return text[start:end]


def test_a_nightly_run_is_pinned_by_its_source_ref_alone() -> None:
    """#4322: Nightly builds from packaging/, so a dispatch names only the source ref and the plan
    pins no FreeBSD-ports commit; a retired ports fork cannot stop a run."""
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    # PyYAML reads the bare `on:` key as boolean True.
    assert set(workflow[True]["workflow_dispatch"]["inputs"]) == {"source_ref"}
    assert set(workflow["env"]) == {"NIGHTLY_SOURCE_REF", "SOURCE_REF"}
    assert set(workflow["jobs"]["prepare"]["outputs"]) == {
        "pkg_version",
        "build_matrix",
        "source_sha",
        "tools_sha",
        "matrix_sha",
        "matrix_digest",
        "source_date_epoch",
        "live_downgrade_row",
    }


_ROW = {
    "pfsense_version": "2.8.0",
    "channel": "CE",
    "freebsd_version": "15.0-RELEASE",
    "freebsd_major": "15",
    "php_version": "8.3",
    "py_flavor": "py311",
    "variant": "CE",
    "status": "GA",
    "extra_pkgs": [],
    "arch": "amd64",
}
_SOURCE_SHA = "a" * 40
_VERSION = f"20260814153045.{_SOURCE_SHA[:7]}"
_DEPENDENCY_BUILDER = {
    "python": "3.11.15",
    "pip": "26.2.1",
    "setuptools": "75.6.0",
    "wheel": "0.45.1",
    "zstandard": "0.25.0",
    "uv": "0.12.6",
    "uv_lock_sha256": "f" * 64,
}


def _run_step_command(step: dict, suffix: str, cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    """Run one command of a workflow step with that step's own env, the repository as TRUSTED_DIR."""
    command = _continued_command_ending_with(step["run"], suffix)
    step_env = {key: value for key, value in step.get("env", {}).items() if "${{" not in value}
    full_env = os.environ | step_env | {"TRUSTED_DIR": str(Path(__file__).parents[1])} | env
    return subprocess.run(["dash", "-c", command], cwd=cwd, env=full_env, capture_output=True, text=True)


def test_the_build_and_handoff_steps_record_a_snapshot_without_a_ports_commit(tmp_path: Path) -> None:
    """#4322: the build step's record command and the handoff step's command, as the workflow runs
    them, succeed with no FreeBSD-ports input, and the record names no ports commit."""
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    build = next(step for step in workflow["jobs"]["build"]["steps"] if step.get("name") == "Build and verify package")
    handoff = next(
        step for step in workflow["jobs"]["handoff"]["steps"] if step.get("name") == "Create verified publisher handoff"
    )
    (tmp_path / "row.json").write_text(json.dumps(_ROW), encoding="utf-8")
    (tmp_path / "dependency-builder.json").write_text(json.dumps(_DEPENDENCY_BUILDER), encoding="utf-8")
    snapshot = {"PKG_VERSION": _VERSION, "SOURCE_SHA": _SOURCE_SHA, "SOURCE_DATE_EPOCH": "1800000000"}

    recorded = _run_step_command(build, "--output build-record.json", tmp_path, snapshot)

    assert recorded.returncode == 0, recorded.stdout + recorded.stderr
    record = json.loads((tmp_path / "build-record.json").read_text(encoding="utf-8"))
    assert "freebsd_ports_sha" not in record
    leg = tmp_path / "results" / "nightly-result-15-php8.3-py311-amd64"
    leg.mkdir(parents=True)
    artifact = {"abi": "FreeBSD:15:amd64", "name": f"pfSense-pkg-pfBlockerNG-{_VERSION}.pkg", "sha256": "b" * 64}
    result = {"matrix_row": _ROW, "record": record, "artifact": artifact, "dep_artifacts": []}
    (leg / "result.json").write_text(json.dumps(result), encoding="utf-8")
    plan = tmp_path / "plan"
    plan.mkdir()
    (plan / "build-matrix.json").write_text(json.dumps([_ROW]), encoding="utf-8")
    (plan / "route-matrix.json").write_text(json.dumps([_ROW]), encoding="utf-8")
    (plan / "dependency-builder.json").write_text(json.dumps(_DEPENDENCY_BUILDER), encoding="utf-8")
    pins = {"TOOLS_SHA": "e" * 40, "MATRIX_SHA": "d" * 40, "MATRIX_DIGEST": "c" * 64, "SOURCE_REF": "devel"}
    run = {"GITHUB_RUN_ID": "1", "GITHUB_RUN_ATTEMPT": "1"}

    handed_off = _run_step_command(handoff, "--output nightly-handoff.json", tmp_path, snapshot | pins | run)

    assert handed_off.returncode == 0, handed_off.stdout + handed_off.stderr
    assert json.loads((tmp_path / "nightly-handoff.json").read_text(encoding="utf-8"))["builds"][0]["record"] == record


def _continued_command_ending_with(script: str, suffix: str) -> str:
    lines = script.splitlines()
    end = next(index for index, line in enumerate(lines) if suffix in line)
    start = end
    while start > 0 and lines[start - 1].rstrip().endswith("\\"):
        start -= 1
    return "\n".join(lines[start : end + 1])


def test_prepare_executes_exact_pinned_toolchain_generation(tmp_path: Path) -> None:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    step = next(
        item
        for item in workflow["jobs"]["prepare"]["steps"]
        if item.get("name") == "Resolve pinned source and live matrices"
    )
    command = _continued_command_ending_with(step["run"], "> plan/dependency-builder.json")
    trusted = tmp_path / "trusted"
    trusted.mkdir()
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    toolchain_log = tmp_path / "toolchain-argv"
    python = fake_bin / "python3"
    python.write_text(
        '#!/bin/sh\nprintf \'%s\\0\' "$@" > "$TOOLCHAIN_LOG"\nprintf \'{"locked":true}\\n\'\n',
        encoding="utf-8",
    )
    python.chmod(0o755)
    (tmp_path / "plan").mkdir()
    env = os.environ | {
        "TRUSTED_DIR": str(trusted),
        "TOOLCHAIN_LOG": str(toolchain_log),
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
    }

    completed = subprocess.run(["dash", "-c", command], cwd=tmp_path, env=env, capture_output=True, text=True)

    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert toolchain_log.read_bytes().split(b"\0")[:-1] == [
        str(trusted / "scripts/build-dep-pkg-portable.py").encode(),
        b"--print-toolchain",
    ]
    assert (tmp_path / "plan/dependency-builder.json").read_text(encoding="utf-8") == '{"locked":true}\n'


def test_dependency_builder_toolchain_epoch_and_handoff_are_structurally_locked() -> None:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    prepare_steps = workflow["jobs"]["prepare"]["steps"]
    build_steps = workflow["jobs"]["build"]["steps"]
    handoff_steps = workflow["jobs"]["handoff"]["steps"]

    sync = next(step for step in build_steps if step.get("name") == "Sync the locked dependency-package toolchain")
    prepare = next(step for step in prepare_steps if step.get("name") == "Resolve pinned source and live matrices")
    handoff = next(step for step in handoff_steps if step.get("name") == "Create verified publisher handoff")

    # uv is baked into the ci image (its UV_VERSION ARG is pinned by test_ci_tool_pins.py), not set up per run.
    assert workflow["jobs"]["build"].get("container", {}).get("image") == "${{ needs.ci-image.outputs.ci }}"
    assert sync["run"] == "uv sync --project trusted --locked --only-group dep-pkg-build"
    assert "> plan/dependency-builder.json" in prepare["run"]
    assert "> plan/source-date-epoch" in prepare["run"]
    assert "--dependency-builder plan/dependency-builder.json" in handoff["run"]
    assert handoff["env"]["SOURCE_DATE_EPOCH"] == "${{ needs.prepare.outputs.source_date_epoch }}"
    assert '--source-date-epoch "$SOURCE_DATE_EPOCH"' in handoff["run"]


def test_handoff_step_has_no_durable_completion() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    start = text.index("      - name: Create verified publisher handoff")
    end = text.index("\n      - name: Upload verified publisher handoff", start)
    step = text[start:end]

    assert "--pkg-version" in step
    assert "complete" not in step
    assert "state" not in step


def test_build_run_id_carries_full_runtime_tuple() -> None:
    """issue #2926: the per-leg RUN_ID keys on the exact runtime tuple
    (freebsd_major, php_version, py_flavor) and, since #4322, the architecture — never the major alone."""
    text = WORKFLOW.read_text(encoding="utf-8")
    run_id = next(line.strip() for line in text.splitlines() if "RUN_ID: nightly-" in line)
    expected = (
        "RUN_ID: nightly-${{ github.run_id }}-${{ matrix.freebsd_major }}"
        "-php${{ matrix.php_version }}-${{ matrix.py_flavor }}-${{ matrix.arch }}"
    )
    assert expected == run_id, f"RUN_ID must match nightly-<run_id>-<major>-php<php>-<py_flavor>-<arch>; got {run_id!r}"


def test_build_job_display_name_is_tuple_unique() -> None:
    """issue #2926: the matrix job name carries the full runtime tuple —
    two Plus/FreeBSD-16 legs (PHP 8.4 and 8.5) must not render the same name."""
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    assert workflow["jobs"]["build"]["name"] == (
        "Build Nightly (${{ matrix.variant }} FreeBSD ${{ matrix.freebsd_major }}"
        " php${{ matrix.php_version }} ${{ matrix.py_flavor }} ${{ matrix.arch }})"
    )


def test_build_upload_artifact_name_carries_full_runtime_tuple() -> None:
    """issue #2926: the BUILD upload artifact name matches the pkg consumer's
    leg-directory layout: nightly-result-<major>-php<php>-<py_flavor>-<arch> (#4322)."""
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    steps = workflow["jobs"]["build"]["steps"]
    upload = next(step for step in steps if step.get("name") == "Upload verified build")
    assert upload["with"]["name"] == (
        "nightly-result-${{ matrix.freebsd_major }}-php${{ matrix.php_version }}"
        "-${{ matrix.py_flavor }}-${{ matrix.arch }}"
    ), f"upload artifact name must be the tuple layout; got {upload['with']['name']!r}"


def _download_steps_with_pattern(workflow: dict) -> list[tuple[str, dict]]:
    """Artifact-download steps whose pattern consumes every Nightly result tuple."""
    return [
        (job_name, step)
        for job_name, job in workflow["jobs"].items()
        for step in job.get("steps", [])
        if step.get("uses") == "actions/download-artifact@v8"
        and (step.get("with") or {}).get("pattern") == "nightly-result-*"
    ]


def test_download_layouts_use_tuple_leg_pattern() -> None:
    """issue #2926: EXACTLY ONE download step under the handoff job and EXACTLY
    ONE under the OCI publish job pull every per-tuple leg directory."""
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    found = _download_steps_with_pattern(workflow)
    per_job = {job: [step for jname, step in found if jname == job] for job in {j for j, _ in found}}
    for job in ("handoff", "publish-nightly-oci"):
        count = len(per_job.get(job, []))
        assert count == 1, (
            f"job {job!r} must carry EXACTLY ONE nightly-result-* download step; "
            f"got {count} ({[step.get('name') for step in per_job.get(job, [])]!r})"
        )
    assert set(per_job) == {"handoff", "publish-nightly-oci"}, (
        f"no other job may download the nightly-result legs; got {sorted(per_job)!r}"
    )


def test_each_build_leg_targets_and_records_its_own_architecture() -> None:
    """#4322: a leg builds with --abi FreeBSD:<major>:<arch> and its result names that same concrete ABI."""
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    run = next(step for step in workflow["jobs"]["build"]["steps"] if step.get("name") == "Build and verify package")[
        "run"
    ]
    assert "ARCH=\"$(jq -r '.arch' row.json)\"" in run
    assert '--abi "FreeBSD:${FREEBSD_MAJOR}:${ARCH}"' in run
    assert '--arg abi "FreeBSD:${FREEBSD_MAJOR}:${ARCH}"' in run
    assert ":amd64" not in run and ":*" not in run
