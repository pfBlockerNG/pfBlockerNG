"""ci-image.yml logs in to GHCR again when the registry does not answer: every job of a run waits for this one."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


def _login_script() -> str:
    doc = yaml.safe_load((ROOT / ".github/workflows/ci-image.yml").read_text(encoding="utf-8"))
    return str(next(s["run"] for s in doc["jobs"]["build"]["steps"] if s.get("name") == "Log in to GHCR"))


@pytest.mark.parametrize(
    ("fails", "status", "logins", "waits"), [(0, 0, 1, ""), (2, 0, 3, "10 20 "), (9, 1, 3, "10 20 ")]
)
def test_login_is_tried_three_times(tmp_path: Path, fails: int, status: int, logins: int, waits: str) -> None:
    docker = tmp_path / "docker"
    # The token must arrive with every try, not only with the first.
    docker.write_text(
        f'#!/bin/sh\n[ "$(cat)" = secret ] || exit 2\necho "$*" >> "$0.log"\n[ "$(wc -l < "$0.log")" -gt {fails} ]\n'
    )
    sleep = tmp_path / "sleep"
    sleep.write_text('#!/bin/sh\nprintf "%s " "$1" >> "$0.log"\n')
    for tool in (docker, sleep):
        tool.chmod(0o755)
    env = {"PATH": f"{tmp_path}:{os.environ['PATH']}", "GITHUB_TOKEN": "secret", "ACTOR": "someone"}
    # GitHub runs a step without its own shell as `bash -e`.
    run = subprocess.run(["bash", "-e", "-c", _login_script()], env=env, capture_output=True, text=True, timeout=20)
    assert run.returncode == status, run.stderr
    assert (tmp_path / "docker.log").read_text() == "login ghcr.io -u someone --password-stdin\n" * logins
    slept = tmp_path / "sleep.log"
    assert (slept.read_text() if slept.exists() else "") == waits
