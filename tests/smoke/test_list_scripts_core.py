"""issue #4454: Core keeps the list scripts, on a real pfSense box.

* The package resync's import (``pfb_list_scripts_import()``) moves a script 4.0 kept in the package folder into Core:
  the file is gone, and Core lists and reads it under its bare name.
* A list whose saved ``script_pre`` names that script by its bare name, on the group as 4.0 saved it, still runs it in
  an Update: the feed row the script drops is not in the pf table.
* Core's built-ins (of the shipped feeds bundle) are listed as built-in, so one is found without any folder flag.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM
from .test_smoke_core_api import await_core_up

pytestmark = pytest.mark.smoke

# Where 4.0 kept an admin's list scripts (the package folder); pfb_list_scripts_import() reads it.
PKG_DIR = "/usr/local/pkg/pfblockerng"
UPDATE_WATCHDOG = 600.0


@pytest.fixture(scope="module")
def scripts_vm(smoke_vm: SmokeVM) -> Iterator[SmokeVM]:
    """The branch package deployed once, and Core answering."""
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    await_core_up(smoke_vm)
    try:
        yield smoke_vm
    finally:
        h.collect_host_diagnostics(smoke_vm)


def listed(vm: SmokeVM) -> dict[str, bool]:
    reply = h.core_call(vm, "ListListScripts", {})
    assert reply["status"] == 200, f"ListListScripts: {reply}"
    return {s["name"]: s["builtin"] for s in reply["body"]["scripts"]}


def test_an_upgraded_script_reference_runs_from_core(scripts_vm: SmokeVM) -> None:
    """Given a 4.0 IP pre-script in the package folder and a list naming it by its bare name,
    When the resync's import runs and then an Update,
    Then Core holds the script, the folder no longer does, and the Update ran it: the row it drops is not in the table.
    """
    vm = scripts_vm
    token = uuid.uuid4().hex[:8]
    name = f"ip_pre_smoke{token}.sh"
    body = '#!/bin/sh\nsed -e \'/192.0.2.41/d\' "$1" > "$1.tmp" && mv "$1.tmp" "$1"\n'
    case = h.IpCase(
        aliasname=f"smokels{token}",
        header=f"smokels{token}",
        family="v4",
        feed_url=h.write_local_feed(vm, f"smoke_list_script_{token}.txt", "192.0.2.40/32\n192.0.2.41/32\n"),
    )
    h.inject(vm, case)
    try:
        path = f"{PKG_DIR}/{name}"
        former = f"{h._ip_list_php(case)} + array('script_pre' => '{name}')"  # 4.0 had the script at the group
        snippet = "\n".join(
            (
                h.replace_groups_php({h.CFG_IP_V4_LISTS: f"array({former})"}),
                "write_config('pfBlockerNG smoke: list script reference');",
                f"file_put_contents('{path}', {h._php_str(body)});",
                f"chmod('{path}', 0755);",
                "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');",
                "pfb_list_scripts_import();",
                "echo 'OK';",
            )
        )
        wrote = h.php_eval(vm, snippet)
        assert "OK" in wrote.stdout, f"the import snippet did not run: {wrote.stdout!r} {wrote.stderr!r}"

        gone = vm.ssh("/bin/test", "-e", path).returncode != 0
        assert gone, "the 4.0 script is still in the package folder"
        assert listed(vm).get(name) is False, f"Core does not list {name} as the admin's: {listed(vm)}"
        read = h.core_call(vm, "ReadListScript", {"name": name})
        assert read["status"] == 200 and read["body"]["content"] == body, f"ReadListScript {name}: {read}"

        before = h.core_update_view(vm)["update"]
        reply = h.core_call(vm, "StartUpdate", {"trigger": "manual", "scope": "ip", "forceDownload": "scheduled"})
        assert reply["status"] == 200, f"StartUpdate was not admitted: {reply}"
        view = h.await_core_update_end(vm, before=before, watchdog=UPDATE_WATCHDOG)
        assert view["update"]["result"] == "success", f"the Update did not succeed: {view['update']}"
        members = h.pfctl_table_members(vm, case.alias)
        assert "192.0.2.40" in members and "192.0.2.41" not in members, (
            f"the saved script did not run: {case.alias} holds {members}, want 192.0.2.40 without 192.0.2.41\n"
            f"{h.core_update_log(vm)[-3000:]}"
        )
    finally:
        h.core_call(vm, "DeleteListScript", {"requestId": uuid.uuid4().hex, "name": name})
        vm.ssh("/bin/rm", "-f", f"{PKG_DIR}/{name}")


def test_cores_shipped_scripts_are_listed_as_built_in(scripts_vm: SmokeVM) -> None:
    """Given the package installed, Then Core lists the AWS region pre-scripts it ships as built-in, and reads them."""
    scripts = listed(scripts_vm)
    assert scripts.get("ip_pre_pfB_AWS_EU.star") is True, (
        f"ip_pre_pfB_AWS_EU.star is not a built-in Core lists: {scripts}"
    )
    read = h.core_call(scripts_vm, "ReadListScript", {"name": "ip_pre_pfB_AWS_EU.star"})
    assert read["status"] == 200 and "def transform" in read["body"]["content"], f"ReadListScript: {read}"
