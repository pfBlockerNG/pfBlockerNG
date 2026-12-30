"""The notices of the third-party data in pfb-core ship in core/share, which the package and other images copy whole."""

from __future__ import annotations

from pathlib import Path

_NOTICE = Path(__file__).resolve().parent.parent / "src/usr/local/pkg/pfblockerng/core/share/LICENSES.md"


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
