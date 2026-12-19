# ruff: noqa: E501
"""Throwaway probe for issue #5051; never lands."""

import pytest

from . import helpers as h
from .conftest import SmokeVM
from .test_smoke_tick import deployed_vm as deployed_vm

pytestmark = [pytest.mark.reboot, pytest.mark.timeout(2400)]

_MON = r"""
boot=$(sysctl -n kern.boottime | sed 's/.*sec = \([0-9]*\),.*/\1/')
prev=; done_at=; i=0
while [ $i -lt 240 ]; do
  i=$((i+1)); now=$(date +%s); up=$((now-boot))
  be=$(bectl list -H 2>/dev/null | awk '{printf "%s=%s ", $1, $2}')
  bflag=no; [ -e /var/run/booting ] && bflag=yes
  rc=no; pgrep -f 'pfSense-rc' >/dev/null && rc=yes
  sp=no; pgrep -f 'fcgicli -f /etc/rc.start_package[s]' >/dev/null && sp=yes
  md=no; pgrep -f 'rc.update_pkg_metadat[a]' >/dev/null && md=yes
  core=no; pgrep -x pfb-core >/dev/null && core=yes
  sock=no; [ -S /var/run/pfb_core/api.sock ] && sock=yes
  line="be=[$be] booting=$bflag pfSense-rc=$rc start_packages=$sp pkg_metadata=$md pfb-core=$core api.sock=$sock"
  if [ "$line" != "$prev" ]; then echo "up=${up}s $line"; prev=$line; fi
  if [ $rc = no ]; then [ -n "$done_at" ] || done_at=$now; [ $((now-done_at)) -ge 15 ] && break; fi
  sleep 1
done
echo "--- monitor ended at up=$(( $(date +%s) - boot ))s"
date -r $boot
echo '--- system.log'; grep -E 'Bootup complete|erification|Starting all packages|Sync terminated|pfblocker|pfBlocker|boot env' /var/log/system.log | tail -25
echo '--- pfblockerng.log'; tail -25 /var/log/pfblockerng/pfblockerng.log
echo '--- core.log'; tail -8 /var/log/pfblockerng/core.log
"""


def _say(title: str, vm: SmokeVM, cmd: str, out: list[str]) -> None:
    r = vm.ssh(cmd, timeout=400)
    out.append(f"\n######## {title} rc={r.returncode}\n{r.stdout}\n{r.stderr}")


def test_probe_5051(deployed_vm: SmokeVM) -> None:  # noqa: F811
    vm = deployed_vm
    out: list[str] = []
    try:
        _say(
            "pfSense-rc end",
            vm,
            "cat /etc/version; grep -n 'varrunpath/booting' /etc/pfSense-rc; sed -n '/^# Start packages/,$p' /etc/pfSense-rc",
            out,
        )
        _say("start_packages", vm, "sed -n '/Restarting.Starting all/,$p' /etc/rc.start_packages", out)
        _say(
            "who verifies",
            vm,
            "grep -rnIl 'boot verification' /etc /usr/local/etc /usr/local/sbin /usr/local/libexec /usr/local/share/pfSense 2>/dev/null | head; grep -rnI -A12 'function be_verif\\|boot verification' /etc/inc /etc/pfSense-rc /etc/rc.* /usr/local/sbin 2>/dev/null | head -120",
            out,
        )
        _say(
            "platform_booting",
            vm,
            "grep -rn -A14 'function platform_booting' /etc/inc; grep -rn -A6 'function is_platform_booting' /etc/inc",
            out,
        )
        h.set_ramdisk(vm, True)
        h.reload(vm, "update")
        _say("BE before", vm, "bectl list", out)
        h.reboot_vm(vm)
        _say("A: shipped package, RAM disk, nobody reboots", vm, _MON, out)
        inc = "/usr/local/pkg/pfblockerng/pfblockerng.inc"
        _say(
            "patch",
            vm,
            f"sed -i '' 's/^const PFB_RESYNC_START_TRIES = 50;/const PFB_RESYNC_START_TRIES = 1;/' {inc}; grep -n 'const PFB_RESYNC_START_TRIES' {inc}",
            out,
        )
        h.reboot_vm(vm)
        _say("B: resync asks Core once, RAM disk", vm, _MON, out)
        _say(
            "unpatch",
            vm,
            f"sed -i '' 's/^const PFB_RESYNC_START_TRIES = 1;/const PFB_RESYNC_START_TRIES = 50;/' {inc}; grep -n 'const PFB_RESYNC_START_TRIES' {inc}",
            out,
        )
        h.set_ramdisk(vm, False)
        h.reload(vm, "update")
        h.reboot_vm(vm)
        _say("C: shipped package, no RAM disk", vm, _MON, out)
    finally:
        text = "\n".join(out)
    pytest.fail("PROBE OUTPUT\n" + text, pytrace=False)
