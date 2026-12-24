"""Tier-B proof of the sanitized settings export on the Diagnostics page (issue #1485).

Marker ``ui_e2e``: the form is posted as a browser does, in both states of its option, on a firewall with a seeded
secret and a seeded client. The rules of the redaction themselves are PfbDiagExportTest's.
"""

from __future__ import annotations

import base64
import json
import uuid
from collections.abc import Iterator
from typing import TYPE_CHECKING
from xml.etree import ElementTree

import pytest

from .. import helpers
from .webui import scrape_form_fields

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

PAGE = "/pfblockerng/pfblockerng_diagnostics.php"
SECTION = "installedpackages/pfblockerngcredentials"
BYPASS = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_gp_bypass_list"
CLIENT = "192.168.213.77"
SECRET = f"smoke{uuid.uuid4().hex}"


@pytest.fixture
def seeded(smoke_vm: helpers.SmokeVM) -> Iterator[None]:
    """A credential set with SECRET, and CLIENT on the Group Policy bypass list; the former values come back after."""
    sets = json.dumps([{"id": "smokeset", "item": [{"name": "field", "value": SECRET}]}])
    client = base64.b64encode(CLIENT.encode()).decode()
    read = f"config_get_path({helpers._php_str(BYPASS)}, '')"
    former = helpers._php_read_scalar(smoke_vm, "", read)
    write = (
        "config_set_path({section}, json_decode({sets}, TRUE));\nconfig_set_path({bypass}, {client});\n"
        "write_config('pfBlockerNG smoke: sanitized export');\necho 'OK';"
    )

    def store(sets: str, client: str) -> None:
        code = write.format(
            section=helpers._php_str(f"{SECTION}/config"),
            sets=helpers._php_str(sets),
            bypass=helpers._php_str(BYPASS),
            client=helpers._php_str(client),
        )
        result = helpers.php_eval(smoke_vm, code)
        assert result.returncode == 0 and "OK" in result.stdout, result.stderr

    try:
        store(sets, client)
        yield
    finally:
        store("[]", former)


@pytest.mark.parametrize("stand_ins", [True, False])
def test_the_export_downloads_without_secrets(webui: WebUI, seeded: None, stand_ins: bool) -> None:
    page = webui.get(PAGE)
    fields = scrape_form_fields(page.text) | {"export": "Export"}
    assert fields["stand_ins"] == "on", "the stand-ins are the default"
    if not stand_ins:
        del fields["stand_ins"]
    response = webui.session.post(webui.url(PAGE), data=fields, verify=webui._verify, timeout=120.0)
    assert response.headers.get("Content-Disposition") == 'attachment; filename="pfblockerng-config-sanitized.xml"', (
        response.text[:1500]
    )
    assert "no-store" in response.headers["Cache-Control"]
    text = response.text
    assert SECRET not in text and base64.b64encode(SECRET.encode()).decode() not in text
    assert (CLIENT in text) is not stand_ins

    root = ElementTree.fromstring(text)  # noqa: S314 - our own page's answer
    assert root.get("stand-ins") == ("on" if stand_ins else "off")
    assert [e.text for e in root.iterfind("pfblockerngcredentials/config/id")] == ["smokeset"]
    assert root.findtext("pfblockerngcredentials/config/item/value") == "REDACTED"
    assert root.find("pfblockerngsync") is None
    core = json.loads(root.findtext("core") or "null")
    assert core is not None, f"Core's settings are missing: {root.find('core').attrib}"  # type: ignore[union-attr]
    assert isinstance(core["projections"]["maintenance"]["enabled"], bool)
