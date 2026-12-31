"""A DNSBL case's mode must drive the global response mechanism (issue #3305).

Since #3291/#3332 (c35bfa8e/390dbeba), built-in DNSBL blocks (regex, IDN, TLD
Allow) inherit ``dnsbl/block_response`` instead of hardcoding VIP.
``helpers._dnsbl_mode_settings`` previously ignored its ``mode`` argument and
always wrote Null Blocking (``block_response='null'`` today) -- so every NXDOMAIN
matrix case's built-in hits answered 0.0.0.0 regardless of the case's own mode. Issue #4053
removed the VIP mode.
This pin is pure (no VM): it targets the snippet-builder mapping directly.
"""

from __future__ import annotations

import pytest

from tests.smoke import helpers


@pytest.mark.parametrize(
    ("mode", "expected_response"),
    [
        (helpers.DnsblMode.NULL_LOG, "null"),
        (helpers.DnsblMode.NXDOMAIN, "nxdomain"),
        (helpers.DnsblMode.NULL, "null"),
    ],
)
def test_dnsbl_mode_settings_drives_the_answer_from_case_mode(mode: helpers.DnsblMode, expected_response: str) -> None:
    settings = helpers._dnsbl_mode_settings(mode)
    assert (settings["block_response"], settings["block_log"]) == (expected_response, "on")
    assert settings["global_log_mode"] == "default"
