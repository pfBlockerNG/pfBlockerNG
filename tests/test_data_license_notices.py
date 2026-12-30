"""The notices of the third-party data and code in pfb-core ship in core/share, which the package and other images copy
whole."""

from __future__ import annotations

from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
_SHARE = _ROOT / "src/usr/local/pkg/pfblockerng/core/share"
_NOTICE = _SHARE / "LICENSES.md"
_DECIDER = _ROOT / "go/pfb_core/dns/decider"
_PSF_COPYRIGHT = "Copyright (c) 2001-2023 Python Software Foundation; All Rights Reserved"


def test_geonames_is_credited_for_the_country_table() -> None:
    """CC BY 4.0 asks for the source, the license with its link, and a note that the data was changed (#6374)."""
    assert _NOTICE.is_file(), f"{_NOTICE} does not ship"
    text = " ".join(_NOTICE.read_text(encoding="utf-8").split())
    for part in (
        "countries.json",
        "<https://www.geonames.org/>",
        "Creative Commons Attribution 4.0",
        "<https://creativecommons.org/licenses/by/4.0/>",
        "reduced to the ID, code, name and continent",
    ):
        assert part in text, f"{part!r} is missing from: {text}"


@pytest.mark.parametrize(
    ("translation", "module", "own_copyright"),
    [
        (
            "pysem/ipaddress.go",
            "Lib/ipaddress.py",
            "Copyright 2007 Google Inc. Licensed to PSF under a Contributor Agreement.",
        ),
        ("dnswire/dnswire.go", "Lib/shlex.py", ""),
        ("pfb_unbound_idn.go", "Lib/encodings/punycode.py", ""),
    ],
)
def test_a_translation_of_a_python_module_names_its_license_and_changes(
    translation: str, module: str, own_copyright: str
) -> None:
    """The PSF license asks a derivative work for its copyright notice and a summary of the changes (#6383)."""
    header = (_DECIDER / translation).read_text(encoding="utf-8").split("\npackage ")[0]
    header = " ".join(line.removeprefix("//").strip() for line in header.splitlines())
    shipped = " ".join(_NOTICE.read_text(encoding="utf-8").split())
    for where, text in (("header of " + translation, header), (_NOTICE.name, shipped)):
        for part in (module, _PSF_COPYRIGHT, own_copyright, "LICENSE-Python.txt", "Changes: translated to Go"):
            assert part in text, f"{part!r} is missing from the {where}: {text}"


def test_the_python_license_ships_whole() -> None:
    text = " ".join((_SHARE / "LICENSE-Python.txt").read_text(encoding="utf-8").split())
    for part in (
        "PYTHON SOFTWARE FOUNDATION LICENSE VERSION 2",
        "2021, 2022, 2023 Python Software Foundation; All Rights Reserved",
        "8. By copying, installing or otherwise using Python, Licensee agrees to be bound",
        "CNRI LICENSE AGREEMENT FOR PYTHON 1.6.1",
        "CWI LICENSE AGREEMENT FOR PYTHON 0.9.0 THROUGH 1.2",
    ):
        assert part in text, f"{part!r} is missing from LICENSE-Python.txt"
