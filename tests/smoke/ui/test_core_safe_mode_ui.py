"""Tier-A ``ui_render`` coverage for issue #4451: the General tab shows Core's crash-loop safe mode and resets it.

The crash file is what the Outpost and the General tab share: written as the Outpost writes it in safe mode, the tab
shows the safe-mode box with Core's last exit (escaped) and its reset button. The button's POST removes the file and
restarts the service, and the tab renders without the box. The reset's oracle is the crash file read over SSH.
"""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING

import pytest

from ..test_smoke_core_api import await_core_up
from .render_oracle import PhpErrorLogGuard, evaluate_render

if TYPE_CHECKING:
    from ..conftest import SmokeVM
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

PAGE = "/pfblockerng/pfblockerng_general.php"
CRASH_FILE = "/var/run/pfb_core.crashes"
BOX = "pfBlockerNG Core is in safe mode since"
LAST = "exit status 3 <b>"


def test_the_general_tab_shows_safe_mode_and_its_button_resets_it(smoke_vm: SmokeVM, webui: WebUI) -> None:
    """Given the crash file in safe mode, the tab shows the box with Core's last exit; its reset removes both."""
    vm = smoke_vm
    await_core_up(vm)
    guard = PhpErrorLogGuard(vm)
    guard.snapshot()
    response = webui.get(PAGE)
    assert BOX not in response.text, "before-state: no safe-mode box while Core runs"

    crashes = {"exits": [1, 2, 3, 4, int(time.time())], "last": LAST, "safe": int(time.time())}
    assert vm.ssh(f"/bin/sh -c 'cat > {CRASH_FILE}' <<'EOF'\n{json.dumps(crashes)}\nEOF", timeout=30).returncode == 0
    try:
        response = webui.get(PAGE)
        rendered = evaluate_render(
            PAGE, response.status_code, response.text, (BOX, "exit status 3 &lt;b&gt;", "Reset safe mode")
        )
        assert rendered.ok, f"General page GET in safe mode: {rendered.detail}"
        for marker in (BOX, "exit status 3 &lt;b&gt;", "Reset safe mode", 'name="core_safe_mode_reset"'):
            assert marker in response.text, f"the safe-mode box lacks {marker!r}"
        assert LAST not in response.text, "Core's last exit reached the page unescaped"

        reset = webui.post(PAGE, {}, submit=("core_safe_mode_reset", "Reset safe mode"))
        assert reset.status_code == 200, reset.status_code
        assert vm.ssh(f"test -e {CRASH_FILE}", timeout=30).returncode != 0, "the reset left the crash file"
        await_core_up(vm)
        response = webui.get(PAGE)
        rendered = evaluate_render(PAGE, response.status_code, response.text, ("pfBlockerNG",))
        assert rendered.ok, f"General page GET after the reset: {rendered.detail}"
        assert BOX not in response.text, "the safe-mode box stayed after the reset"
    finally:
        vm.ssh(f"rm -f {CRASH_FILE}", timeout=30)
    guard.assert_no_growth()
