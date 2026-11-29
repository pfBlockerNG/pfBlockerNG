"""Pin issue #4007: a devel change to the Go module's requirements is checked against the Nightly ports recipe.

The Nightly package is built from devel by the recipe on pfBlockerNG/FreeBSD-ports `pfblockerng/use-github`. Two
things there must follow devel, or the build rejects the source:

* `files/modules.txt` must be byte-equal to `go mod vendor`'s for go/go.mod, the one Go module (#4303). #3987 bumped
  golang.org/x/sys to v0.50.0 while the recipe still listed v0.49.0; FreeBSD-ports#22 followed.
* the GH_TUPLE/GL_TUPLE entries must unpack exactly the modules of that modules.txt into go/vendor/. #3929 made Core
  require the github.com/pfBlockerNG/xxh3 fork before the recipe carried its tuple; FreeBSD-ports#20 followed.

`.github/workflows/ports-modules-txt.yml` catches both on the devel PR. These tests run the workflow's REAL check
step under bash, with `curl` and `go` replaced by stubs that serve fixture files (recipe files at the named
FreeBSD-ports commits, `go mod vendor` output at the named devel commits).
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
import yaml

from tests._workflow_steps import extract_job, extract_step

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/ports-modules-txt.yml"
FIXTURES = "tests/fixtures/ports_modules_txt"
I3987 = ROOT / FIXTURES / "issue3987"
PORTS_BEFORE_22 = I3987 / "ports-nightly-modules.txt"  # x/sys v0.50.0 -> v0.49.0 drift
VENDOR_AT_3987 = I3987 / "go-mod-vendor-modules.txt"  # x/sys v0.50.0, == the recipe's modules.txt at #22
TUPLES = ROOT / FIXTURES / "tuple-drift"
ONE_MODULE_TXT = TUPLES / "ports-nightly-modules.txt"  # go mod vendor of the one module (#4303)
MAKEFILE = TUPLES / "ports-nightly-Makefile-with-netipx"  # every module of ONE_MODULE_TXT, under go/vendor/
MAKEFILE_WITHOUT_NETIPX = TUPLES / "ports-nightly-Makefile"
_CONTENTS = "https://api.github.com/repos/pfBlockerNG/FreeBSD-ports/contents/net/pfSense-pkg-pfBlockerNG-nightly/"
MODULES_URL = _CONTENTS + "files/modules.txt?ref=pfblockerng/use-github"
MAKEFILE_URL = _CONTENTS + "Makefile?ref=pfblockerng/use-github"

# Serves the recipe's Makefile or modules.txt by the URL asked for, as the contents API would.
_FAKE_CURL = """#!/bin/sh
printf '%s\\n' "$*" >> "$STUB_LOG"
out=
src="$MODULES_SERVED"
for a in "$@"; do case "$a" in *"/Makefile?"*) src="$MAKEFILE_SERVED" ;; esac; done
while [ $# -gt 0 ]; do [ "$1" = -o ] && out="$2"; shift; done
cp "$src" "$out"
"""
_FAKE_GO = """#!/bin/sh
printf 'go %s in %s\\n' "$*" "$PWD" >> "$STUB_LOG"
[ "$1 $2 $3" = "mod vendor -o" ] || exit 2
mkdir -p "$4"
cp "$VENDOR_SERVED" "$4/modules.txt"
"""


def _check_script() -> str:
    """The `Compare` step's `run: |` body, parsed by YAML so block-scalar rules match what Actions runs."""
    step = extract_step(extract_job(WORKFLOW.read_text(encoding="utf-8"), "nightly-modules-txt"), "Compare")
    return yaml.safe_load("- name: Compare\n" + textwrap.indent(textwrap.dedent(step), "  "))[0]["run"]


def _run_check(
    tmp_path: Path,
    *,
    modules: Path,
    vendor: Path,
    makefile: Path = MAKEFILE,
    fixtures: Path = ROOT / FIXTURES,
) -> tuple[subprocess.CompletedProcess[str], str, Path]:
    tree, bin_dir = tmp_path / "tree", tmp_path / "bin"
    shutil.copytree(fixtures, tree / FIXTURES)
    (tree / "scripts").symlink_to(ROOT / "scripts")
    (tree / "go").mkdir()
    bin_dir.mkdir()
    for name, body in (("curl", _FAKE_CURL), ("go", _FAKE_GO)):
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)
    # The job's `python3` is the ci image's; here it is the interpreter running this test, wherever that lives.
    (bin_dir / "python3").symlink_to(sys.executable)
    log = tmp_path / "stub.log"
    result = subprocess.run(  # noqa: S603
        ["bash", "-e", "-c", _check_script()],  # noqa: S607 - Actions' default `run:` shell on ubuntu runners
        cwd=tree,
        env={
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "GH_TOKEN": "fixture-token",
            "STUB_LOG": str(log),
            "MODULES_SERVED": str(modules),
            "MAKEFILE_SERVED": str(makefile),
            "VENDOR_SERVED": str(vendor),
        },
        capture_output=True,
        text=True,
    )
    return result, (log.read_text() if log.exists() else ""), tree


def _one_error(out: str) -> str:
    errors = [line for line in out.splitlines() if line.startswith("::error::")]
    assert len(errors) == 1, out
    return errors[0]


def test_the_3987_drift_fails_the_devel_pr_naming_the_ports_follow_up(tmp_path: Path) -> None:
    """Scenario: devel vendors x/sys v0.50.0 (#3987) while the Nightly recipe still lists v0.49.0.
    Then the check fails, shows the differing module line, and names the ports change that must follow."""
    result, _log, _tree = _run_check(tmp_path, modules=PORTS_BEFORE_22, vendor=VENDOR_AT_3987)
    out = result.stdout + result.stderr
    assert result.returncode != 0, out
    assert "-# golang.org/x/sys v0.49.0" in out, out
    assert "+# golang.org/x/sys v0.50.0" in out, out
    error = _one_error(out)
    for named in (
        "pfBlockerNG/FreeBSD-ports",
        "pfblockerng/use-github",
        "net/pfSense-pkg-pfBlockerNG-nightly/files/modules.txt",
        "GH_TUPLE/GL_TUPLE",
    ):
        assert named in error, error


def test_a_tuple_drift_fails_the_devel_pr_naming_the_ports_follow_up(tmp_path: Path) -> None:
    """Scenario: modules.txt matches devel's go mod vendor, but the recipe has no GH_TUPLE for go4.org/netipx (the
    drift #3929 had with the xxh3 fork). Then the check fails naming the module and the recipe Makefile change."""
    result, log, _tree = _run_check(
        tmp_path, modules=ONE_MODULE_TXT, vendor=ONE_MODULE_TXT, makefile=MAKEFILE_WITHOUT_NETIPX
    )
    out = result.stdout + result.stderr
    assert result.returncode != 0, out
    assert MAKEFILE_URL in log, log
    error = _one_error(out)
    for named in (
        "modules.txt only: go4.org/netipx v0.0.0-20260823151212-3075585bcbeb",
        "pfBlockerNG/FreeBSD-ports",
        "pfblockerng/use-github",
        "net/pfSense-pkg-pfBlockerNG-nightly/Makefile",
        "go/go.mod",
    ):
        assert named in error, error


@pytest.mark.parametrize("retired", ["pfb_dns_gateway", "pfb_core"])
def test_a_recipe_still_unpacking_into_a_per_module_vendor_tree_fails(tmp_path: Path, retired: str) -> None:
    """Scenario: the recipe still unpacks a module into go/pfb_dns_gateway/vendor or go/pfb_core/vendor, the vendor
    trees of the three modules #4303 merged. Then the check fails naming the one vendor tree, go/vendor."""
    makefile = tmp_path / "Makefile"
    text = MAKEFILE.read_text()
    makefile.write_text(text.replace("/../go/vendor/go4.org/netipx", f"/../go/{retired}/vendor/go4.org/netipx", 1))
    assert makefile.read_text() != text
    result, _log, _tree = _run_check(tmp_path, modules=ONE_MODULE_TXT, vendor=ONE_MODULE_TXT, makefile=makefile)
    out = result.stdout + result.stderr
    assert result.returncode != 0, out
    error = _one_error(out)
    assert f"go/{retired}/vendor/go4.org/netipx" in error and "does not unpack under ../go/vendor/" in error, error


def test_a_recipe_matching_devel_passes_and_compares_the_live_branch(tmp_path: Path) -> None:
    """The one-module recipe against the one module's go mod vendor: modules.txt and every tuple agree."""
    result, log, tree = _run_check(tmp_path, modules=ONE_MODULE_TXT, vendor=ONE_MODULE_TXT)
    assert result.returncode == 0, result.stdout + result.stderr
    assert MODULES_URL in log, log
    assert MAKEFILE_URL in log, log
    assert "go mod vendor -o " in log and f" in {tree / 'go'}\n" in log, log


@pytest.mark.parametrize(
    ("fixture", "replacement"),
    [
        ("issue3987/ports-nightly-modules.txt", "issue3987/go-mod-vendor-modules.txt"),
        ("issue3987/go-mod-vendor-modules.txt", "issue3987/ports-nightly-modules.txt"),
        ("tuple-drift/ports-nightly-Makefile", "tuple-drift/ports-nightly-Makefile-with-netipx"),
    ],
)
def test_a_red_canary_stops_the_job_when_its_drift_no_longer_fails(
    tmp_path: Path, fixture: str, replacement: str
) -> None:
    """Each in-job canary must refuse to grade the tree once its comparison cannot fail on its recorded drift."""
    neutered = tmp_path / "fixtures"
    shutil.copytree(ROOT / FIXTURES, neutered)
    shutil.copy(neutered / replacement, neutered / fixture)
    result, log, _tree = _run_check(tmp_path, modules=ONE_MODULE_TXT, vendor=ONE_MODULE_TXT, fixtures=neutered)
    out = result.stdout + result.stderr
    assert result.returncode != 0, out
    assert "red canary" in _one_error(out), out
    assert log == "", log  # nothing fetched or vendored: the canaries run first


def test_the_check_runs_on_devel_prs_that_can_change_what_the_recipe_must_carry() -> None:
    """modules.txt follows go.mod/go.sum and also every package's imports: a new import of another package of an
    already-required module adds its line with go.mod and go.sum untouched."""
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    trigger = workflow[True]["pull_request"]  # PyYAML (YAML 1.1) reads the `on:` key as True
    assert trigger["branches"] == ["devel"], trigger
    assert {"go/go.mod", "go/go.sum", "go/**/*.go"} <= set(trigger["paths"]), trigger
