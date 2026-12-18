"""Every live-VM job takes its pfSense version from the version matrix (issue #4840).

``smoke-single.yml`` falls back to a fixed version when a caller names none. The Nightly
live-install check did not name one, so it kept booting a version Nightly had stopped
publishing and failed on a catalogue that is meant to be absent.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

_WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
_VERSION_INPUTS = ("pfsense_version", "image_name", "mac", "abi", "php_version", "py_flavor")
_CALLERS = {
    f"{path.name}:{name}": job.get("with", {})
    for path in sorted(_WORKFLOWS.glob("*.yml"))
    for name, job in yaml.safe_load(path.read_text(encoding="utf-8")).get("jobs", {}).items()
    if job.get("uses") == "./.github/workflows/smoke-single.yml"
}


def test_the_nightly_live_checks_are_covered() -> None:
    assert {"nightly.yml:validate-live-pages-install", "nightly.yml:validate-live-downgrade"} <= set(_CALLERS)


@pytest.mark.parametrize("caller", sorted(_CALLERS))
def test_a_live_vm_job_names_the_matrix_row_it_runs_on(caller: str) -> None:
    given = _CALLERS[caller]
    fixed = [name for name in _VERSION_INPUTS if "${{" not in str(given.get(name, ""))]
    assert not fixed, f"{caller} leaves {fixed} to smoke-single.yml's fixed defaults"
