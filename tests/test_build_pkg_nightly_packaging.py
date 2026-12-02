"""The nightly package built from this repository's packaging/ definition, with no FreeBSD-ports checkout (#4322).

Every case drives the real builder over a throwaway source repository that carries this checkout's
packaging/ directory, a small src/ tree shaped like the real one, and a tiny Go module, then reads the
produced `.pkg` back. The real Go toolchain builds pfb-core; nothing stands in for it or the package writer.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from pathlib import Path

import pfb_pkg
import pytest

from tests.test_build_pkg_portable import _LIVE_BUILD_ROWS, _extract, _git_init, _read_pkg, _record, bpp
from tests.test_build_pkg_portable_pfb_dns import TINY_GO

ROOT = Path(__file__).resolve().parent.parent
DEFINITION = ROOT / "packaging" / "nightly"
NIGHTLY = "pfSense-pkg-pfBlockerNG-nightly"
SHARE = "usr/local/share/pfSense-pkg-pfBlockerNG"
INFO_XML = "<pfsensepkgs><package><name>%%PKGNAME%%</name><version>%%PKGVERSION%%</version></package></pfsensepkgs>\n"
EXECUTABLES = (
    "/usr/local/etc/rc.d/pfblockerng_repo_generate.sh",
    "/usr/local/pkg/pfblockerng/pfblockerng.sh",
    "/usr/local/pkg/pfblockerng/list_scripts/feed.sh",
    "/usr/local/pkg/pfblockerng/pfb_unbound_include.inc",
)
DATA = (
    "/usr/local/pkg/pfblockerng/pfblockerng.inc",
    "/usr/local/www/pfblockerng/pfblockerng.php",
    "/etc/inc/priv/pfblockerng.priv.inc",
)
CORE_BINARIES = (
    "/usr/local/pkg/pfblockerng/core/bin/freebsd-amd64/pfb-core",
    "/usr/local/pkg/pfblockerng/core/bin/freebsd-arm64/pfb-core",
)


def make_source(root: Path, *, omit: tuple[str, ...] = ()) -> tuple[Path, str]:
    """A source repository like pfBlockerNG's: packaging/ (this checkout's), src/ and the go/ module."""
    source = root / "source"
    shutil.copytree(ROOT / "packaging", source / "packaging")
    files = {f"src/{SHARE}/info.xml": INFO_XML}
    files.update({f"src{path}": "#!/bin/sh\n" for path in EXECUTABLES + DATA})
    files.update({f"go/{name}": body for name, body in TINY_GO.items()})
    for relative, body in files.items():
        if relative in omit:
            continue
        path = source / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
    return source, _git_init(source)


def nightly_args(source: Path, out: Path, *, php: str = "8.3", version: str = "20260804153045.aaaaaaa") -> list[str]:
    return [
        "--channel", "nightly",
        "--local-src", str(source),
        "--abi", "FreeBSD:15:amd64",
        "--py-flavor", "py311",
        "--php", php,
        "--pkgversion", version,
        "--compression", "xz",
        "--out", str(out),
    ]  # fmt: skip


def expected_script(name: str, portname: str) -> str:
    return (DEFINITION / name).read_text().replace("%%PORTNAME%%", portname).rstrip("\n")


@pytest.mark.parametrize("php", ["8.3", "8.5"])
def test_nightly_builds_from_packaging_without_a_ports_checkout(tmp_path: Path, php: str) -> None:
    """Scenario: a nightly build names no --ports.

    Given a source repository carrying packaging/nightly
    When the builder runs for the nightly channel without --ports
    Then the package carries the definition's identity, metadata, scripts, directories and dependencies,
    the recipe's file modes and substitutions, and both pfb-core binaries.
    """
    source, _sha = make_source(tmp_path)
    out = tmp_path / "out"
    version = "20260804153045.aaaaaaa"

    assert bpp.main(nightly_args(source, out, php=php, version=version)) == 0

    full, compact, tf = _read_pkg(out / f"{NIGHTLY}-{version}.pkg")
    phpv = php.replace(".", "")
    assert {key: full[key] for key in ("name", "origin", "version", "abi", "arch")} == {
        "name": NIGHTLY,
        "origin": f"net/{NIGHTLY}",
        "version": version,
        "abi": "FreeBSD:15:*",
        "arch": "freebsd:15:*",
    }
    assert full["comment"] == "pfSense package pfBlockerNG"
    assert full["maintainer"] == "coreteam@pfsense.org"
    assert full["www"] == "https://github.com/pfBlockerNG/pfBlockerNG/"
    assert (full["licenses"], full["licenselogic"], full["categories"]) == (["APACHE20"], "single", ["net"])
    assert full["desc"] == (DEFINITION / "pkg-descr").read_text().rstrip()
    # Dependencies by package name and origin only: pkg resolves them at install time. No Python (#4322).
    assert full["deps"] == {
        "iprange": {"origin": "net-mgmt/iprange", "version": "0"},
        "jq": {"origin": "textproc/jq", "version": "0"},
        "rsync": {"origin": "net/rsync", "version": "0"},
        f"php{phpv}": {"origin": f"lang/php{phpv}", "version": "0"},
        f"php{phpv}-intl": {"origin": f"devel/php{phpv}-intl", "version": "0"},
    }
    assert compact["deps"] == full["deps"]
    assert set(full["directories"]) == {"/var/unbound", "/etc/inc/priv", "/etc/inc"}
    assert full["scripts"] == {
        "install": expected_script("pkg-install.in", NIGHTLY),
        "deinstall": expected_script("pkg-deinstall.in", NIGHTLY),
    }

    files = full["files"]
    info = f"/usr/local/share/{NIGHTLY}/info.xml"
    assert set(files) == {info, *EXECUTABLES, *DATA, *CORE_BINARIES}
    assert {path: files[path]["perm"] for path in files} == {
        **{path: "0555" for path in (*EXECUTABLES, *CORE_BINARIES)},
        **{path: "0644" for path in (info, *DATA)},
    }
    assert _extract(tf, info).decode() == INFO_XML.replace("%%PKGNAME%%", "pfBlockerNG-nightly").replace(
        "%%PKGVERSION%%", version
    )


def test_nightly_project_build_from_packaging_validates_as_the_canonical_package(tmp_path: Path) -> None:
    """Scenario: the Nightly workflow's project build, with a build record and no --ports.

    Given a source commit and a nightly build record for a live matrix row
    When the builder runs from packaging/ with that record
    Then the canonical package validates against the record and carries the canonical info.xml.
    """
    source, sha = make_source(tmp_path)
    row = _LIVE_BUILD_ROWS[0]
    record = _record("nightly", "b" * 40, source_sha=sha)
    out = tmp_path / "out"
    args = [
        "--channel", "nightly",
        "--variant", str(row["variant"]),
        "--local-src", str(source),
        "--abi", f"FreeBSD:{row['freebsd_major']}:amd64",
        "--py-flavor", str(row["py_flavor"]),
        "--php", str(row["php_version"]),
        "--pkgversion", record["canonical_package_version"],
        "--build-record", json.dumps(record),
        "--compression", "xz",
        "--out", str(out),
    ]  # fmt: skip

    assert bpp.main(args) == 0

    pkg = out / f"pfSense-pkg-pfBlockerNG-{record['canonical_package_version']}.pkg"
    result = pfb_pkg.validate_project_pkg(pkg, record)
    manifest = result["inspection"]["manifest"]
    assert (manifest["name"], manifest["origin"]) == ("pfSense-pkg-pfBlockerNG", "net/pfSense-pkg-pfBlockerNG")
    info = result["inspection"]["payload"][f"/{SHARE}/info.xml"].decode()
    assert "<name>pfBlockerNG</name>" in info
    assert {entry["mtime"] for entry in manifest["files"].values()} == {record["source_date_epoch"]}


def test_nightly_without_a_local_source_fails(tmp_path: Path) -> None:
    args = nightly_args(tmp_path / "unused", tmp_path / "out")
    index = args.index("--local-src")
    del args[index : index + 2]

    assert bpp.main(args) == 1
    assert not list((tmp_path / "out").glob("*.pkg"))


def test_an_executable_pattern_that_matches_nothing_fails_the_build(tmp_path: Path) -> None:
    """A packaging/ executable pattern that matches no staged file is drift between the definition and src/."""
    source, _sha = make_source(tmp_path, omit=("src/usr/local/pkg/pfblockerng/list_scripts/feed.sh",))

    assert bpp.main(nightly_args(source, tmp_path / "out")) == 1
    assert not list((tmp_path / "out").glob("*.pkg"))


@pytest.mark.parametrize(
    "breakage",
    [
        pytest.param(lambda d: (d / "pkg-install.in").unlink(), id="missing-install-script"),
        pytest.param(lambda d: (d / "pkg-descr").unlink(), id="missing-descr"),
        pytest.param(
            lambda d: (d / "package.json").write_text(
                json.dumps({k: v for k, v in json.loads((d / "package.json").read_text()).items() if k != "www"})
            ),
            id="missing-field",
        ),
        pytest.param(
            lambda d: (d / "package.json").write_text(
                json.dumps({**json.loads((d / "package.json").read_text()), "deps": {"x%%PYTHON%%": "lang/x"}})
            ),
            id="unknown-dependency-token",
        ),
    ],
)
def test_a_broken_definition_fails_the_build_with_an_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], breakage: Callable[[Path], object]
) -> None:
    """A definition the builder cannot fully read is a build error, never a traceback or a package."""
    source, _sha = make_source(tmp_path)
    breakage(source / "packaging" / "nightly")

    assert bpp.main(nightly_args(source, tmp_path / "out")) == 1
    assert "build-pkg-portable: " in capsys.readouterr().err
    assert not list((tmp_path / "out").glob("*.pkg"))


@pytest.mark.parametrize("option", [["--repo-catalogue", "auto"], ["--freebsd-version", "1500068"]])
def test_packaging_build_refuses_dependency_version_inputs(tmp_path: Path, option: list[str]) -> None:
    """The definition records every dependency at version 0, so nothing may pin or annotate versions."""
    source, _sha = make_source(tmp_path)

    assert bpp.main([*nightly_args(source, tmp_path / "out"), *option]) == 1
    assert not list((tmp_path / "out").glob("*.pkg"))


def test_print_build_origins_still_needs_a_ports_tree_for_nightly() -> None:
    with pytest.raises(SystemExit) as raised:
        bpp.main(["--print-build-origins", "--channel", "nightly"])

    assert raised.value.code == 2


def test_a_malformed_abi_fails_the_build_with_an_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    source, _sha = make_source(tmp_path)
    args = nightly_args(source, tmp_path / "out")
    args[args.index("--abi") + 1] = "FreeBSD15"

    assert bpp.main(args) == 1
    assert "--abi must look like FreeBSD:15:amd64" in capsys.readouterr().err


def test_a_release_channel_without_ports_is_a_usage_error() -> None:
    with pytest.raises(SystemExit) as raised:
        bpp.main(["--channel", "testing", "--local-src", ".", "--abi", "FreeBSD:15:amd64"])

    assert raised.value.code == 2
