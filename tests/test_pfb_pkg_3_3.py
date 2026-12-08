"""Build-record validation for the 3.3 release builder."""

from copy import deepcopy

from scripts import pfb_pkg


def test_build_matrix_row_accepts_unified_pfsense() -> None:
    row = {
        "pfsense_version": "26.10",
        "channel": "pfSense",
        "variant": "pfSense",
        "freebsd_version": "16.0-RELEASE",
        "freebsd_major": "16",
        "php_version": "8.5",
        "py_flavor": "py312",
        "status": "beta",
        "image_name": "pfsense-ce",
        "extra_pkgs": [],
    }
    expected = deepcopy(row)
    assert pfb_pkg.validate_build_matrix_row(row) == expected
