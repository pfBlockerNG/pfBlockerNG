"""Tier-B flow: the Sync page never sends a stored target password to the browser.

A Sync target's password is another firewall's login. The rendered page must not carry it,
a Save with the password left blank keeps it for the same target, and a blank password for an
edited target stores none. Whitespace at the ends of a typed password is stripped. A Save refused
for another field shows the typed password back, so the next Save stores it. The oracle is
``config.xml`` read over SSH plus the rendered HTML.
The hermetic legs are ``tests/php/SyncPageStoredPasswordTest.php`` and
``tests/php/SyncPageRefusedSavePasswordTest.php``.
"""

from __future__ import annotations

import uuid

import pytest

from .. import helpers
from .test_sync import _post_sync, _row_path, _seed_row, _seed_sync
from .webui import WebUI, looks_like_login_page, scrape_form_fields

pytestmark = pytest.mark.ui_e2e

SYNC_PAGE = "/pfblockerng/pfblockerng_sync.php"


def _row(password: str, host: str = "peer.example") -> dict[str, str]:
    return {
        "varsyncdestinenable": "",
        "varsyncprotocol": "https",
        "varsyncipaddress": host,
        "varsyncport": "443",
        "varsyncusername": "syncer",
        "varsyncpassword": password,
    }


def _row_post(row: dict[str, str]) -> dict[str, str]:
    """POST fields of target 0; the enable box is left unchecked (absent), as a browser sends it."""
    return {f"{field}-0": value for field, value in row.items() if field != "varsyncdestinenable"}


def test_sync_page_keeps_the_stored_password_out_of_the_page(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given a target stored with a password,
    When the Sync page is rendered, saved with the password blank, then saved with the host changed
      and the password blank,
    Then the page never carries the password, the first Save keeps it, and the second stores none.
    """
    vm = smoke_vm
    secret = f"pfbsmoke-{uuid.uuid4().hex[:12]}"
    _seed_sync(vm)
    try:
        _seed_row(vm, 0, _row(secret))
        assert helpers.config_get(vm, _row_path(0, "varsyncpassword")) == secret, "precondition: password not stored"

        page = webui.get(SYNC_PAGE).text
        assert not looks_like_login_page(page), "GET of the Sync page returned the login form (session lost)"
        assert "varsyncpassword-0" in page, "the Sync page did not render target 0"
        assert secret not in page, "the rendered Sync page carries the stored target password"
        assert "Spaces at the start and end of a typed password are removed." in page, (
            "the Replication Targets note does not say that a typed password's end spaces are removed"
        )

        base = {"varsynconchanges": "manual", "varsynctimeout": "150", "syncscope": "policy"}
        _post_sync(webui, base | _row_post(_row("")))
        kept = helpers.config_get(vm, _row_path(0, "varsyncpassword"))
        assert kept == secret, f"a blank password did not keep the stored one: {kept!r}"

        _post_sync(webui, base | _row_post(_row("", host="elsewhere.example")))
        host = helpers.config_get(vm, _row_path(0, "varsyncipaddress"))
        moved = helpers.config_get(vm, _row_path(0, "varsyncpassword"))
        assert (host, moved) == ("elsewhere.example", ""), (
            "an edited target kept the stored password: "
            f"host={host!r} password={'<stored>' if moved == secret else moved!r}"
        )
    finally:
        _seed_sync(vm)


def test_sync_refused_save_keeps_the_typed_password_for_the_next_save(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given a target stored with a password,
    When a Save types a new password for it but is refused for a username typo, and the refused
      page is then submitted again as rendered with only the username fixed,
    Then the refused Save stores nothing, the refused page carries the typed password (its end spaces
      stripped) and not the stored one, and the second Save stores that password.
    """
    vm = smoke_vm
    secret = f"pfbsmoke-{uuid.uuid4().hex[:12]}"
    typed = f" pfbtyped-{uuid.uuid4().hex[:12]} "
    _seed_sync(vm)
    try:
        _seed_row(vm, 0, _row(secret))
        assert helpers.config_get(vm, _row_path(0, "varsyncpassword")) == secret, "precondition: password not stored"

        base = {"varsynconchanges": "manual", "varsynctimeout": "150", "syncscope": "policy"}
        refused_page = _post_sync(webui, base | _row_post(_row(typed) | {"varsyncusername": "sync er"}))
        assert "The username contains invalid characters." in refused_page, "the typo Save was not refused"
        assert helpers.config_get(vm, _row_path(0, "varsyncpassword")) == secret, "a refused Save changed the password"
        assert secret not in refused_page, "the refused page carries the stored target password"
        fields = scrape_form_fields(refused_page)
        assert fields.get("varsyncpassword-0") == typed.strip(), (
            f"the refused page does not show the typed password back: {fields.get('varsyncpassword-0')!r}"
        )

        resubmit = {name: value for name, value in fields.items() if name != "__csrf_magic"}
        _post_sync(webui, resubmit | {"varsyncusername-0": "syncer"})
        stored = helpers.config_get(vm, _row_path(0, "varsyncpassword"))
        assert stored == typed.strip(), (
            f"the resubmitted Save did not store the typed password: {'<old stored>' if stored == secret else stored!r}"
        )
    finally:
        _seed_sync(vm)


def _parsed_password(vm: helpers.SmokeVM) -> str:
    """Target 0's password as pfSense's own parser reads it from config.xml on disk (not the cache)."""
    snippet = (
        "$c = parse_xml_config('/cf/conf/config.xml', 'pfsense');\n"
        "echo '<<<PWVAL>>>' . (is_array($c)"
        " ? (string) ($c['installedpackages']['pfblockerngsync']['config'][0]['row'][0]['varsyncpassword'] ?? '')"
        " : 'PARSE-FAILED') . '<<<PWEND>>>';"
    )
    out = helpers.php_eval(vm, snippet).stdout
    start, end = out.find("<<<PWVAL>>>"), out.find("<<<PWEND>>>")
    assert start != -1 and end != -1, f"no delimited parse result: {out!r}"
    return out[start + len("<<<PWVAL>>>") : end]


def test_sync_password_survives_a_config_xml_parse_or_is_refused(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given a target stored with a password,
    When a Save types a password with a no-break space inside it, and then one outside ASCII that
      config.xml can hold, with HTML-special characters and spaces, a tab and an invisible character around it,
    Then the first is refused and config.xml keeps the stored password, and the second is stored with
      its ends stripped and reads back byte-identical when pfSense parses config.xml from disk.
    """
    vm = smoke_vm
    secret = f"pfbsmoke-{uuid.uuid4().hex[:12]}"
    # The page strips the end whitespace that pfSense's parser would drop (a leading space before
    # a non-ASCII character) or reject (a no-break space on CE 2.8).
    # A tab and an invisible character at the ends are no part of a password either (issue #6298).
    typed = " \tпароль-\U0001f511&<>'\u00a0\u200d"
    storable = "пароль-\U0001f511&<>'"
    _seed_sync(vm)
    try:
        _seed_row(vm, 0, _row(secret))
        assert _parsed_password(vm) == secret, "precondition: the seeded password does not parse back"

        base = {"varsynconchanges": "manual", "varsynctimeout": "150", "syncscope": "policy"}
        refused_page = _post_sync(webui, base | _row_post(_row("p\u00a0w")))
        assert "The password contains a character some pfSense versions cannot store in config.xml" in refused_page, (
            "a password with a no-break space inside it was not refused"
        )
        kept = _parsed_password(vm)
        assert kept == secret, (
            f"a refused Save changed config.xml: {'parse failed' if kept == 'PARSE-FAILED' else 'changed'}"
        )

        _post_sync(webui, base | _row_post(_row(typed)))
        parsed = _parsed_password(vm)
        assert parsed == storable, f"the stored password did not survive a config.xml parse: {parsed!r}"
    finally:
        _seed_sync(vm)
