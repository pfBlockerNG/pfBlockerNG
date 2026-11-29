"""The pfb_crowdsec payload of the portable package build (issue #4069, the CrowdSec bouncer daemon).

The source's one Go module (#4303) must carry the `go/pfb_crowdsec` package, and build-pfb-dns.py cross-builds it beside
pfb-dns; a module without it fails the build. A port recipe without `do-build` has the builder stage both architectures'
binary under pkg/pfblockerng/crowdsec/bin, executable; the go recipe installs what its own `do-build` built. A binary
committed to the source is refused like a committed pfb-dns. Every case drives the real builder and Go toolchain and
reads the `.pkg` back.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from tests.elf_facts import ELFOSABI_FREEBSD, ET_EXEC, elf_facts
from tests.test_build_pkg_portable import _read_pkg
from tests.test_build_pkg_portable_pfb_dns import FORGED, PKG_NAME, TARGETS, TINY_GO, build, make_fixture, member

CROWDSEC = "usr/local/pkg/pfblockerng/crowdsec"
CROWDSEC_BIN = f"/{CROWDSEC}/bin"
TINY_CROWDSEC = {
    "go/pfb_crowdsec/main.go": b'package main\n\nvar marker = "CROWDSEC-SOURCE"\n\nfunc main() { println(marker) }\n',
}


@pytest.mark.parametrize("mode", ["native", "project"])
def test_builder_staging_ships_pfb_crowdsec_for_both_architectures(tmp_path: Path, mode: str) -> None:
    """
    Scenario: a port without do-build, over a source whose module carries the CrowdSec package
      When the package is built
      Then pfb_crowdsec ships for both FreeBSD architectures under crowdsec/bin, mode 0555, each the right static ELF
    """
    fx = make_fixture(tmp_path, source_files=TINY_CROWDSEC)
    assert build(fx, mode, tmp_path / "out") == 0
    full, _compact, tf = _read_pkg(tmp_path / "out" / PKG_NAME)
    shipped = sorted(path for path in full["files"] if path.startswith(f"{CROWDSEC_BIN}/"))
    assert shipped == sorted(f"{CROWDSEC_BIN}/{target}/pfb_crowdsec" for target in TARGETS)
    for target, machine in TARGETS.items():
        path = f"{CROWDSEC_BIN}/{target}/pfb_crowdsec"
        assert full["files"][path]["perm"] == "0555", f"{path} manifest perm {full['files'][path]['perm']}"
        data = member(tf, path)
        assert full["files"][path]["sum"] == "1$" + hashlib.sha256(data).hexdigest()
        assert b"CROWDSEC-SOURCE" in data, f"{path} is not the CrowdSec binary"
        assert elf_facts(data) == {
            "osabi": ELFOSABI_FREEBSD,
            "type": ET_EXEC,
            "machine": machine,
            "has_interpreter": False,
            "has_freebsd_abi_note": True,
        }, f"{path} is not the {target} ELF"


@pytest.mark.parametrize("recipe", ["legacy", "go"])
def test_a_pfb_crowdsec_committed_to_the_source_fails_the_build(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], recipe: str
) -> None:
    forged = {**TINY_CROWDSEC, f"src/{CROWDSEC}/bin/freebsd-amd64/pfb_crowdsec": FORGED}
    fx = make_fixture(tmp_path, source_files=forged, recipe=recipe)
    assert build(fx, "native", tmp_path / "out") == 1
    assert "crowdsec/bin" in capfd.readouterr().err
    assert not list((tmp_path / "out").glob("*.pkg")), "a package shipped a source-tree binary"


@pytest.mark.parametrize("mode", ["native", "project"])
@pytest.mark.parametrize("recipe", ["legacy", "go"])
def test_a_source_without_the_pfb_crowdsec_package_fails_the_build(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], mode: str, recipe: str
) -> None:
    go_files = {name: text for name, text in TINY_GO.items() if not name.startswith("pfb_crowdsec/")}
    fx = make_fixture(tmp_path, go_files=go_files, recipe=recipe)
    assert build(fx, mode, tmp_path / "out") == 1
    assert "go/pfb_crowdsec" in capfd.readouterr().err
    assert not list((tmp_path / "out").glob("*.pkg")), "a package was built without pfb_crowdsec"
