"""The widget save stores the parsed integer for its numeric settings, never the POST string.

``pfb_maxfails`` and ``pfb_maxheight`` were checked numerically but
stored as the raw POST text, so zero-padded or float forms landed verbatim in config.xml.
What reaches the real config through ``config_set_path``/``write_config`` is observable
only end to end; the PHPUnit harness doubles both.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard
from .webui import looks_like_login_page, scrape_form_fields

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

WIDGET_PAGE = "/widgets/widgets/pfblockerng.widget.php"
MAXHEIGHT_PATH = "installedpackages/pfblockerngglobal/widget-maxheight"
MAXFAILS_PATH = "installedpackages/pfblockerngglobal/widget-maxfails"


def test_widget_save_stores_canonical_integer_and_keeps_old_value_on_junk(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """A padded value is stored as its integer; a non-integer form keeps the stored value.

    Scenario: widget save normalises the numeric settings.
      Background: pfBlockerNG deployed; webConfigurator authenticated.

    Given the widget page's scraped form,

    When ``pfb_maxheight`` is posted as ``000000500`` and ``pfb_maxfails`` as ``007``,
    Then the stored ``widget-maxheight`` is ``500`` and ``widget-maxfails`` is ``7``,

    When ``pfb_maxheight`` is then posted as ``0.0`` (and once as an array),
    Then the stored value is still ``500``,

    When ``pfb_maxfails`` is then posted as ``0.0`` (and once as an array),
    Then the stored value is still ``7`` and no php_error.log diagnostic was logged.
    """
    before = helpers.config_get_state(smoke_vm, MAXHEIGHT_PATH)
    before_fails = helpers.config_get_state(smoke_vm, MAXFAILS_PATH)
    guard = PhpErrorLogGuard(smoke_vm)
    guard.snapshot()

    def save(**overrides: str) -> None:
        page = webui.get(WIDGET_PAGE)
        assert page.status_code == 200, f"GET {WIDGET_PAGE} -> HTTP {page.status_code} (expected 200)"
        assert not looks_like_login_page(page.text), "pre-save GET bounced to the login page"
        payload: dict[str, object] = dict(scrape_form_fields(page.text))
        payload["pfb_submit"] = "save"
        payload.update(overrides)
        # pfb_widget_post_allowed() is default-deny on an absent Sec-Fetch-Site.
        resp = webui.session.post(
            webui.url(WIDGET_PAGE),
            data=payload,
            headers={"Sec-Fetch-Site": "same-origin"},
            verify=webui._verify,
            timeout=30,
        )
        assert resp.status_code == 200, f"POST {WIDGET_PAGE} -> HTTP {resp.status_code} (expected 200)"
        assert not looks_like_login_page(resp.text), "save POST bounced to the login page"

    try:
        save(pfb_maxheight="000000500", pfb_maxfails="007")
        stored = helpers.config_get(smoke_vm, MAXHEIGHT_PATH)
        assert stored == "500", f"padded input stored as {stored!r} (expected '500')"
        stored = helpers.config_get(smoke_vm, MAXFAILS_PATH)
        assert stored == "7", f"padded maxfails stored as {stored!r} (expected '7')"

        save(pfb_maxheight="0.0")
        stored = helpers.config_get(smoke_vm, MAXHEIGHT_PATH)
        assert stored == "500", f"non-integer input replaced the stored value with {stored!r} (expected '500')"

        save(**{"pfb_maxheight[]": "5"})
        stored = helpers.config_get(smoke_vm, MAXHEIGHT_PATH)
        assert stored == "500", f"array input replaced the stored value with {stored!r} (expected '500')"

        save(pfb_maxfails="0.0")
        stored = helpers.config_get(smoke_vm, MAXFAILS_PATH)
        assert stored == "7", f"non-integer maxfails replaced the stored value with {stored!r} (expected '7')"

        save(**{"pfb_maxfails[]": "5"})
        stored = helpers.config_get(smoke_vm, MAXFAILS_PATH)
        assert stored == "7", f"array maxfails replaced the stored value with {stored!r} (expected '7')"
        guard.assert_no_growth()
    finally:
        helpers.config_restore_state(smoke_vm, MAXHEIGHT_PATH, before)
        helpers.config_restore_state(smoke_vm, MAXFAILS_PATH, before_fails)
