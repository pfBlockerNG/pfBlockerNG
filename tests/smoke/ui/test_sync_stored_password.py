"""Tier-B flow: the Sync page never sends a stored target password to the browser.

A Sync target's password is another firewall's login. The rendered page must not carry it,
a Save with the password left blank keeps it for the same target, and a blank password for an
edited target stores none. A Save refused for another field shows the rest of the form as posted, and
asks for the typed password again. The oracle is ``config.xml`` read over SSH plus the rendered HTML.
The hermetic legs are in ``tests/php/SyncPageTargetPasswordTest.php``.
"""

from __future__ import annotations

import uuid

import pytest

from .. import helpers
from ..ha_policy import SYNC_POLICY
from .test_sync import CFG_SYNC, CFG_SYNC_MODE, SYNC_PAGE, _post_sync, _row_path, _seed_row, _seed_sync
from .webui import WebUI, looks_like_login_page, scrape_form_fields

pytestmark = pytest.mark.ui_e2e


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

        base = {"varsynconchanges": "manual", "varsynctimeout": "150", "syncscope": SYNC_POLICY}
        _post_sync(webui, base | _row_post(_row("")))
        kept = helpers.config_get(vm, _row_path(0, "varsyncpassword"))
        assert kept == secret, f"a blank password did not keep the stored one: {kept!r}"
        assert helpers.config_get(vm, CFG_SYNC_MODE) == "manual", "the Save with a blank password was refused"

        _post_sync(webui, base | _row_post(_row("", host="elsewhere.example")))
        host = helpers.config_get(vm, _row_path(0, "varsyncipaddress"))
        moved = helpers.config_get(vm, _row_path(0, "varsyncpassword"))
        assert (host, moved) == ("elsewhere.example", ""), (
            "an edited target kept the stored password: "
            f"host={host!r} password={'<stored>' if moved == secret else moved!r}"
        )
    finally:
        _seed_sync(vm)


def test_sync_refused_save_shows_what_was_posted_but_no_password(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given a target stored with a password,
    When a Save types a new password for it and changes the timeout and the scope, but is refused for a
      username typo, and the refused page is then submitted again with the username fixed and the password typed again,
    Then the refused Save stores nothing, the refused page carries the posted timeout and scope and neither password,
      and asks for the password of that target again, and the second Save stores all of it.
    """
    vm = smoke_vm
    secret = f"pfbsmoke-{uuid.uuid4().hex[:12]}"
    typed = f"pfbtyped-{uuid.uuid4().hex[:12]}"
    _seed_sync(vm)
    try:
        _seed_row(vm, 0, _row(secret))
        assert helpers.config_get(vm, _row_path(0, "varsyncpassword")) == secret, "precondition: password not stored"

        base = {"varsynconchanges": "manual", "varsynctimeout": "300", "syncscope": "all"}
        refused_page = _post_sync(webui, base | _row_post(_row(typed) | {"varsyncusername": "sync er"}))
        assert "The username contains invalid characters." in refused_page, "the typo Save was not refused"
        assert "Type the password again for Target #1." in refused_page, "the page does not ask for the password again"
        assert helpers.config_get(vm, _row_path(0, "varsyncpassword")) == secret, "a refused Save changed the password"
        assert secret not in refused_page, "the refused page carries the stored target password"
        assert typed not in refused_page, "the refused page carries the typed target password"
        fields = scrape_form_fields(refused_page)
        shown = {name: fields.get(name) for name in base}
        assert shown == base, f"the refused page does not show what was posted: {shown!r}"

        resubmit = {name: str(value) for name, value in fields.items() if name != "__csrf_magic"}
        _post_sync(webui, resubmit | {"varsyncusername-0": "syncer", "varsyncpassword-0": typed})
        stored = helpers.config_get(vm, _row_path(0, "varsyncpassword"))
        assert stored == typed, (
            f"the resubmitted Save did not store the typed password: {'<old stored>' if stored == secret else stored!r}"
        )
        assert helpers.config_get(vm, f"{CFG_SYNC}/varsynctimeout") == "300", "the posted timeout was not stored"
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
      config.xml can hold, with HTML-special characters and a leading space and trailing no-break space,
    Then the first is refused and config.xml keeps the stored password, and the second is stored with
      its ends stripped and reads back byte-identical when pfSense parses config.xml from disk.
    """
    vm = smoke_vm
    secret = f"pfbsmoke-{uuid.uuid4().hex[:12]}"
    # The page strips the end whitespace that pfSense's parser would drop (a leading space before
    # a non-ASCII character) or reject (a no-break space on CE 2.8).
    typed = " пароль-\U0001f511&<>'\u00a0"
    storable = "пароль-\U0001f511&<>'"
    _seed_sync(vm)
    try:
        _seed_row(vm, 0, _row(secret))
        assert _parsed_password(vm) == secret, "precondition: the seeded password does not parse back"

        base = {"varsynconchanges": "manual", "varsynctimeout": "150", "syncscope": SYNC_POLICY}
        refused_page = _post_sync(webui, base | _row_post(_row("p\u00a0w")))
        assert "Target #1: the password contains a character that cannot be stored" in refused_page, (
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
