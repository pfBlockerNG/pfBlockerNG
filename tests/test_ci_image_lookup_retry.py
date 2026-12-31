"""ci-image.yml builds the images only when the last of three lookups says that they are missing."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
REFS = {"CI_REF": "r/ci:1", "CI_VM_REF": "r/ci-vm:1", "UNBOUND_REF": "r/unbound:1", "UNBOUND_PY_REF": "r/unbound-py:1"}


def _build_script() -> str:
    doc = yaml.safe_load((ROOT / ".github/workflows/ci-image.yml").read_text(encoding="utf-8"))
    return str(next(s["run"] for s in doc["jobs"]["build"]["steps"] if "docker buildx build" in s.get("run", "")))


@pytest.mark.parametrize(
    ("answers", "status", "builds", "waits"),
    [
        pytest.param(["ok"], 0, 0, "", id="there"),
        pytest.param(["manifest unknown", "ok"], 0, 0, "10 ", id="wrongly-missing-once"),
        pytest.param(["denied", "manifest unknown", "ok"], 0, 0, "10 20 ", id="there-at-the-last-try"),
        pytest.param(["denied", "denied", "manifest unknown"], 0, 4, "10 20 ", id="missing-in-the-end"),
        pytest.param(["manifest unknown", "manifest unknown", "denied"], 1, 0, "10 20 ", id="no-answer-in-the-end"),
    ],
)
def test_images_are_built_only_when_the_last_lookup_says_missing(
    tmp_path: Path, answers: list[str], status: int, builds: int, waits: str
) -> None:
    (tmp_path / "answers").write_text("".join(f"{answer}\n" for answer in answers))
    docker = tmp_path / "docker"
    # The last of the four images gives the answers in turn; the others are there.
    docker.write_text(
        f"""#!/bin/sh
cd {tmp_path}
[ "$1" = buildx ] && {{ echo build >> builds; exit 0; }}
[ "$3" = r/unbound-py:1 ] || exit 0
echo lookup >> lookups
answer=$(sed -n "$(wc -l < lookups)p" answers)
[ "$answer" = ok ] || {{ echo "$answer" >&2; exit 1; }}
"""
    )
    sleep = tmp_path / "sleep"
    sleep.write_text(f'#!/bin/sh\nprintf "%s " "$1" >> {tmp_path}/waits\n')
    for tool in (docker, sleep):
        tool.chmod(0o755)
    env = {"PATH": f"{tmp_path}:{os.environ['PATH']}", **REFS, "EVENT_NAME": "push", "HEAD_REPO": "", "REPO": "r"}
    env |= {"GO_MODULE_DIR": "go", "CONTEXT_DIR": ".github/docker"}

    run = subprocess.run(["bash", "-e", "-c", _build_script()], env=env, capture_output=True, text=True, timeout=20)

    def log(name: str) -> str:
        return (tmp_path / name).read_text() if (tmp_path / name).exists() else ""

    assert run.returncode == status, run.stdout + run.stderr
    assert log("builds") == "build\n" * builds
    assert log("waits") == waits
    for answer in answers:
        assert answer == "ok" or answer in run.stdout, "the registry's error must be in the log"
