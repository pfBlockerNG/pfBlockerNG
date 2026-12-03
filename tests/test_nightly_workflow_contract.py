"""Static contract for the branch-independent Nightly workflow."""

import itertools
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
    assert "PORTS_REF_COUNT" in text
    assert "PORTS_HEAD_SHA" in text
    assert "PORTS_TAG_SHA" in text
    assert "refs/tags/${PORTS_REF}^{}" in text
    assert "LC_ALL=C sort -u" in text
    assert "^[0-9a-f]{40}$" in text
    assert 'PKG_VERSION="$(sh "$TRUSTED_DIR/scripts/nightly-pkgversion.sh" "$SOURCE_SHA")"' in text

    forbidden = ("gh release", "git tag", "git push", "release notes", "PORTVERSION")
    assert not any(token in text for token in forbidden), "Nightly workflow must not publish or mutate Ports"


def test_matrix_gate_red_canary_guards_live_matrix_enforcement() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    start = text.index("      - name: Resolve pinned source, Ports, and live matrices")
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


def test_prepare_pins_the_ports_sha_the_nightly_provenance_records() -> None:
    """issue #2406: prepare resolves PORTS_REF once to the SHA the build record and handoff carry."""
    text = WORKFLOW.read_text(encoding="utf-8")
    prepare_start = text.index("      - name: Resolve pinned source, Ports, and live matrices")
    prepare_end = text.index("\n      - name: Expose pinned plan", prepare_start)
    prepare = text[prepare_start:prepare_end]
    assert prepare.count('git ls-remote "$PORTS_URL"') == 1
    assert "refs/heads/${PORTS_REF}" in prepare
    assert 'echo "ports_sha=$PORTS_SHA"' in prepare
    assert '--ports-sha "$PORTS_SHA"' in _build_and_verify_step(text)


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
        if item.get("name") == "Resolve pinned source, Ports, and live matrices"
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
    prepare = next(
        step for step in prepare_steps if step.get("name") == "Resolve pinned source, Ports, and live matrices"
    )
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
