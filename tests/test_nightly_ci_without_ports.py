"""The CI paths that build only the nightly package use no FreeBSD-ports checkout and no extra_pkgs (#4322).

Nightly builds from this repository's packaging/ definition. Its runtime dependencies come from pfSense's own
repositories, so these paths neither pass ports inputs nor build or install the matrix rows' extra_pkgs
dependency packages. Release lines keep both.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
PORTS_AND_DEPS = {"ports_repo", "ports_ref", "extra_pkgs", "dep_artifact_name"}


def _workflow(name: str) -> dict:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def _step(workflow: dict, job: str, name: str) -> dict:
    return next(step for step in workflow["jobs"][job]["steps"] if step.get("name") == name)


@pytest.mark.parametrize("name", ["smoke.yml", "ui-tests.yml"])
def test_nightly_fan_outs_build_with_no_ports_inputs_or_dependency_packages(name: str) -> None:
    workflow = _workflow(name)
    build = workflow["jobs"]["build-pkg"]["with"]

    assert build["channel"] == "nightly"
    assert PORTS_AND_DEPS.isdisjoint(build)
    for trigger in ("workflow_dispatch", "workflow_call"):
        assert {"ports_repo", "ports_ref"}.isdisjoint(workflow[True][trigger]["inputs"]), trigger


def test_smoke_installs_dependency_packages_only_for_a_prebuilt_release_package() -> None:
    smoke = _workflow("smoke.yml")["jobs"]["smoke"]["with"]

    assert smoke["extra_pkgs"] == "${{ inputs.pkg_artifact_prefix != '' && toJson(matrix.extra_pkgs) || '[]' }}"


def test_ui_tests_install_dependency_packages_only_for_a_prebuilt_release_package() -> None:
    step = _step(_workflow("ui-tests.yml"), "ui", "Resolve dep-pkg artifact need")

    assert step["env"]["EXTRA_PKGS"] == ("${{ inputs.pkg_artifact_prefix != '' && toJson(matrix.extra_pkgs) || '[]' }}")


@pytest.mark.parametrize("name", ["repo-install.yml", "nightly.yml"])
def test_nightly_smoke_callers_install_no_dependency_packages(name: str) -> None:
    for job in _workflow(name)["jobs"].values():
        if job.get("uses") == "./.github/workflows/smoke-single.yml":
            assert "extra_pkgs" not in job["with"]


def _run_build_step(tmp_path: Path, channel: str) -> tuple[list[str], str]:
    """Run build-pkg-linux.yml's build step with build-leg.sh, select-box.sh, git and python3 stubbed."""
    step = _step(_workflow("build-pkg-linux.yml"), "build", "Build .pkg via build-leg.sh")
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "select-box.sh").write_text("echo run-1\n", encoding="utf-8")
    (scripts / "build-leg.sh").write_text(
        'printf "%s\\n" "$@" > "$LEG_ARGV"\nmkdir -p "$PFB_RUN_ROOT/out"\necho "$PFB_RUN_ROOT/out/p.pkg"\n',
        encoding="utf-8",
    )
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    for tool in ("git", "python3"):
        (fake_bin / tool).write_text(f'#!/bin/sh\necho {tool} "$*" >> "$TOOL_LOG"\n', encoding="utf-8")
        (fake_bin / tool).chmod(0o755)
    env = os.environ | {
        "GITHUB_WORKSPACE": str(tmp_path),
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "LEG_ARGV": str(tmp_path / "leg-argv"),
        "TOOL_LOG": str(tmp_path / "tools"),
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
        "PORTS_REPO": "pfBlockerNG/FreeBSD-ports",
        "PORTS_REF": "pfblockerng/use-github",
        "CHANNEL": channel,
        "ABI": "FreeBSD:15:amd64",
        "PY_FLAVOR": "py311",
        "PHP_VERSION": "8.3",
        "EXTRA_PKGS": json.dumps(["textproc/py-charset-normalizer"]),
        "DEP_ARTIFACT_NAME": "",
    }
    completed = subprocess.run(
        ["dash", "-c", step["run"]], cwd=tmp_path, env=env, capture_output=True, text=True, check=False
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    tools = tmp_path / "tools"
    return (tmp_path / "leg-argv").read_text().splitlines(), tools.read_text() if tools.exists() else ""


def test_build_pkg_linux_builds_nightly_without_ports_or_dependency_packages(tmp_path: Path) -> None:
    argv, tools = _run_build_step(tmp_path, "nightly")

    assert not [arg for arg in argv if arg.startswith("--ports")]
    assert tools == ""
    assert "has_dep_pkgs=0" in (tmp_path / "output").read_text().splitlines()


def test_build_pkg_linux_builds_a_release_line_from_the_named_ports_checkout(tmp_path: Path) -> None:
    argv, tools = _run_build_step(tmp_path, "testing")

    assert argv[argv.index("--ports-repo") + 1] == "pfBlockerNG/FreeBSD-ports"
    assert argv[argv.index("--ports-ref") + 1] == "pfblockerng/use-github"
    assert "build-dep-pkg-portable.py" in tools
    assert "has_dep_pkgs=1" in (tmp_path / "output").read_text().splitlines()


def test_nightly_snapshot_builds_from_packaging_without_ports() -> None:
    step = _step(_workflow("nightly.yml"), "build", "Build and verify package")["run"]
    build_leg = step[step.index('sh "$TRUSTED_DIR/scripts/build-leg.sh"') :]
    build_leg = build_leg[: build_leg.index(")")]

    assert "--ports" not in build_leg
    assert "--build-record build-record.json" in build_leg


def test_nightly_snapshot_plans_rows_without_dependency_packages(tmp_path: Path) -> None:
    """The plan's rows carry no extra_pkgs, so each result's empty dep_artifacts matches its row."""
    run = _step(_workflow("nightly.yml"), "prepare", "Resolve pinned source, Ports, and live matrices")["run"]
    lines = run.splitlines()
    strip = [line for line in lines if "map(.extra_pkgs = [])" in line]
    payload = next(index for index, line in enumerate(lines) if line.strip().startswith("MATRIX_PAYLOAD="))
    assert len(strip) == 2
    assert all(lines.index(line) < payload for line in strip)
    rows = [
        {"variant": "CE", "php_version": "8.3", "extra_pkgs": ["textproc/py-charset-normalizer"]},
        {"variant": "Plus", "php_version": "8.5"},
    ]
    env = os.environ | {"BUILD_MATRIX": json.dumps(rows), "ROUTE_MATRIX": json.dumps(rows)}

    completed = subprocess.run(
        ["dash", "-c", "\n".join([*strip, 'printf "%s\\n%s\\n" "$BUILD_MATRIX" "$ROUTE_MATRIX"'])],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )

    expected = [{**row, "extra_pkgs": []} for row in rows]
    assert [json.loads(line) for line in completed.stdout.splitlines()] == [expected, expected]
