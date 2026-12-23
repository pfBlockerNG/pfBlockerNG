"""The DNS Reply and DNSBL log writers escape the soft hyphen (U+00AD) like the other invisible characters (#5249).

Reports shows U+00AD as nothing, so a value logged with it would look like another value there (``NX<U+00AD>DOMAIN``
next to ``NXDOMAIN``). ``_log_text()`` writes it as the presentation escape of its code point, ``\\173``.
"""

from __future__ import annotations

import pytest

import pfb_unbound


@pytest.mark.parametrize(
    ("raw", "logged"),
    [
        ("NX\u00addomain", "NX\\173domain"),
        ("ex\u00adample.com", "ex\\173ample.com"),
        ("\u00ad", "\\173"),
    ],
)
def test_soft_hyphen_is_logged_as_an_escape(raw: str, logged: str) -> None:
    assert pfb_unbound._log_text(raw) == logged


def test_neighbouring_latin1_characters_stay() -> None:
    value = "a\u00acb\u00aec"
    assert pfb_unbound._log_text(value) == value
