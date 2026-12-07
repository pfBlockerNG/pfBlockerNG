"""issue #4472 -- a feed URL that upstream 3.1.0_14 left HTML-escaped comes out clean in the group editor.

3.1.0_14 ran every feed URL through htmlspecialchars() on each save of its group, so a stored URL can carry
``&amp;amp;...;`` where the feed server needs ``&``. The editor now shows a non-ASN Source with its ``&amp;``
layers decoded, and a Save stores it decoded, whether the posted value is the form's own (load then Save) or the
old escaped string.

Tier B (``ui_e2e``): the state under test exists only after a seeded group row holds an escaped URL, which the
hermetic Tier-A render sweep (``test_render_smoke.py``'s PAGE_TABLE, which already sweeps this page) cannot
produce. The statements themselves are pinned off-box by ``tests/php/CategoryEditFeedUrlEntityTest.php``.
The row is Disabled, so the save runs no source validation and no feed is downloaded.
"""

from __future__ import annotations

import html
import re
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_category_edit import (
    CATEGORY_PAGE,
    CFG_DNSBL,
    SAVE_TIMEOUT,
    _del_rowid,
    _dnsbl_payload,
    _free_rowid,
    _input_tag,
    _post_form,
)
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

# What the reporting box held for yoyo: seven layers of escaping, as PHP reads config.xml.
_ESCAPED = (
    "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&amp;amp;amp;amp;amp;amp;amp;mimetype=plaintext"
)
_CLEAN = "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&mimetype=plaintext"
_ALIAS = "smokeurlentity"


def _seed_group(vm: helpers.SmokeVM, rowid: int) -> None:
    """Store a DNSBL group whose one (Disabled) feed row holds the escaped URL, as 3.1.0_14 left it."""
    group = (
        "array('aliasname' => " + helpers._php_str(_ALIAS) + ", 'description' => 'smoke #4472', 'action' => 'unbound',"
        " 'cron' => 'Never', 'sort' => 'sort', 'order' => 'default', 'logging' => 'disabled_log', 'custom' => '',"
        " 'row' => array(array('format' => 'auto', 'state' => 'Disabled', 'url' => " + helpers._php_str(_ESCAPED) + ","
        " 'header' => 'Yoyo', 'action' => 'Deny')))"
    )
    snippet = (
        f"config_set_path({helpers._php_str(f'{CFG_DNSBL}/{rowid}')}, {group});\n"
        "write_config('pfBlockerNG smoke: seed an escaped feed URL (issue #4472)');\n"
        "echo 'OK';"
    )
    result = helpers.php_eval(vm, snippet, timeout=SAVE_TIMEOUT)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"seeding {CFG_DNSBL}/{rowid} failed: rc={result.returncode} {result.stdout!r}")


def _source_value(webui: WebUI, rowid: int) -> str:
    """The group form's Source field (url-0), decoded as a browser decodes the attribute: what its Save posts."""
    body = webui.get(CATEGORY_PAGE, params={"type": "dnsbl", "rowid": str(rowid)}).text
    assert not looks_like_login_page(body), "category GET returned the login form (session lost)"
    tag = _input_tag(body, "url-0")
    assert tag, "the edit form must carry the url-0 Source field"
    value = re.search(r'\bvalue="([^"]*)"', tag)
    assert value is not None, f"the url-0 field must carry a value attribute: {tag}"
    return html.unescape(value.group(1))


def _payload(rowid: int, url: str) -> dict[str, str]:
    fields = {"description": "smoke #4472", "header-0": "Yoyo", "url-0": url, "action-0": "Deny"}
    return _dnsbl_payload(rowid, _ALIAS, **fields)


def test_an_escaped_feed_url_shows_and_saves_clean(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given a stored row escaped seven times, the form shows the clean URL, and both a load-then-Save and a Save of the
    old escaped string store the clean URL; a further load-then-Save keeps it byte for byte."""
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    cfg = f"{CFG_DNSBL}/{rowid}/row/0/url"
    try:
        _seed_group(vm, rowid)
        # BEFORE: config.xml holds the escaped URL
        assert helpers.config_get(vm, cfg) == _ESCAPED

        # load: the form shows the URL a feed server must get
        shown = _source_value(webui, rowid)
        assert shown == _CLEAN, f"the Source field shows {shown!r}, expected {_CLEAN!r}"

        # Save of the old escaped string (a form rendered before the upgrade): stored clean
        _post_form(webui, _payload(rowid, _ESCAPED))
        stored = helpers.config_get(vm, cfg)
        assert stored == _CLEAN, f"a Save stored {stored!r}, expected {_CLEAN!r}"

        # load then Save, again: byte-stable
        _post_form(webui, _payload(rowid, _source_value(webui, rowid)))
        stored = helpers.config_get(vm, cfg)
        assert stored == _CLEAN, f"a second load-then-Save stored {stored!r}, expected {_CLEAN!r}"
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)
