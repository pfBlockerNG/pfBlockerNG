"""``build-pkg-portable.py --print-deps``: what a channel's package declares for one PHP and Python (issue #5370).

The smoke image build takes its package list from this option, so it must print what the package built by
that channel's release line records.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / "scripts" / "build-pkg-portable.py"

_STABLE = """\
PORTNAME=	pfSense-pkg-pfBlockerNG
PORTVERSION=	3.3.99
CATEGORIES=	net
RUN_DEPENDS=	${LOCALBASE}/bin/ggrep:textproc/gnugrep \\
		${PYTHON_PKGNAMEPREFIX}maxminddb>0:net/py-maxminddb@${PY_FLAVOR}
USES=		php python
USE_PHP=	intl
"""


def _print_deps(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(BUILDER), "--print-deps", *args], capture_output=True, text=True, timeout=60, check=False
    )


@pytest.fixture
def ports(tmp_path: Path) -> Path:
    """A ports tree with a stable recipe and the two dependency ports whose names or places are looked up."""
    for origin, makefile in {
        "net/pfSense-pkg-pfBlockerNG": _STABLE,
        "textproc/gnugrep": "PORTNAME=	grep\nPORTVERSION=	3.12\nPKGNAMEPREFIX=	gnu\n",
        "devel/php85-intl": "",
        "devel/php83-intl": "",
    }.items():
        (tmp_path / origin).mkdir(parents=True)
        (tmp_path / origin / "Makefile").write_text(makefile, encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize(("php", "py"), [("8.5", "py312"), ("8.3", "py311")])
def test_a_ports_recipe_prints_its_dependencies_for_the_given_php_and_python(ports: Path, php: str, py: str) -> None:
    result = _print_deps("--ports", str(ports), "--channel", "stable", "--php", php, "--py-flavor", py)

    assert result.returncode == 0, result.stderr
    xy = php.replace(".", "")
    assert result.stdout.splitlines() == [
        "gnugrep textproc/gnugrep",
        f"php{xy} lang/php{xy}",
        f"php{xy}-intl devel/php{xy}-intl",
        f"{py}-maxminddb net/py-maxminddb",
        f"python{py[2:]} lang/python{py[2:]}",
    ]


def test_the_php_and_python_guards_do_not_depend_on_the_recipe(ports: Path) -> None:
    """The release lines' builders record the target's PHP and Python for every recipe, whatever it USES."""
    recipe = ports / "net/pfSense-pkg-pfBlockerNG/Makefile"
    recipe.write_text(
        "PORTNAME=	pfSense-pkg-pfBlockerNG\nPORTVERSION=	3.3.99\nCATEGORIES=	net\n", encoding="utf-8"
    )

    result = _print_deps("--ports", str(ports), "--channel", "stable", "--php", "8.5", "--py-flavor", "py312")

    assert result.stdout.splitlines() == ["php85 lang/php85", "python312 lang/python312"], result.stderr


def test_nightly_prints_the_dependencies_of_its_own_definition() -> None:
    result = _print_deps("--local-src", str(ROOT), "--channel", "nightly", "--php", "8.5", "--py-flavor", "py312")

    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "php85 lang/php85",
        "php85-intl devel/php85-intl",
        "rsync net/rsync",
    ]


def test_a_missing_recipe_fails_and_prints_nothing(tmp_path: Path) -> None:
    result = _print_deps("--ports", str(tmp_path), "--channel", "edge", "--php", "8.5", "--py-flavor", "py312")

    assert result.returncode == 1
    assert result.stdout == ""
    assert "port Makefile not found" in result.stderr


@pytest.mark.parametrize("missing", ["--php", "--py-flavor"])
def test_the_php_and_python_must_be_named(ports: Path, missing: str) -> None:
    given = {"--php": "8.5", "--py-flavor": "py312"}
    del given[missing]
    result = _print_deps("--ports", str(ports), "--channel", "stable", *(v for kv in given.items() for v in kv))

    assert result.returncode == 2
    assert "--print-deps requires --php and --py-flavor" in result.stderr
