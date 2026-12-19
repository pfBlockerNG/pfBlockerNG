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


_STATE = r"""
echo "up=$(( $(date +%s) - $(sysctl -n kern.boottime | sed 's/.*sec = \([0-9]*\),.*/\1/') ))"
pgrep -lf 'rc.start_package[s]'; pgrep -lf 'bootonce_verif[y]'
grep -c 'Bootup complete' /var/log/system.log
bectl list -H
zpool get -H bootfs
zfs get -H -d 1 -t filesystem -o name,property,value,source all pfSense/ROOT | grep -i 'pfsense:'
zfsbootcfg -p 2>&1; zfsbootcfg 2>&1
ls -la /var/run | grep -i 'boot\|verif'; ls -la /cf/conf /conf 2>/dev/null | grep -i boot
"""


def test_probe_5051(deployed_vm: SmokeVM) -> None:  # noqa: F811
    vm = deployed_vm
    out: list[str] = []
    try:
        _say("pfSense-rc head", vm, "sed -n '60,300p' /etc/pfSense-rc", out)
        _say("rc.bootonce_verify", vm, "cat /etc/rc.bootonce_verify", out)
        _say(
            "who uses failed",
            vm,
            "grep -rnI 'pfsense:failed\\|pfsense:prevboot\\|be_activate\\|nextboot\\|bootonce' /etc/rc* /etc/pfSense-rc* /etc/inc /boot/lua /boot/*.conf /usr/local/share/pfSense /usr/local/sbin /usr/local/libexec 2>/dev/null | cut -c1-220 | head -150",
            out,
        )
        _say("rc.reboot", vm, "cat /etc/rc.reboot; cat /etc/rc.shutdown | tail -60", out)
        _say(
            "be funcs",
            vm,
            "grep -rnI -A22 '^be_activate()\\|^be_set_prop()\\|^be_reset\\|^be_get_previous\\|^be_temp_activate' /etc/pfSense-rc* /etc/rc.* /usr/local/libexec /usr/local/share 2>/dev/null | head -200",
            out,
        )
        _say("state before", vm, _STATE, out)
        h.reboot_vm(vm)
        _say("state right after reboot_vm returns", vm, _STATE, out)
        vm.ssh(
            "i=0; while [ $i -lt 120 ] && pgrep -f 'rc.start_package[s]' >/dev/null; do sleep 1; i=$((i+1)); done; sleep 5",
            timeout=150,
        )
        _say("state once the boot ended", vm, _STATE, out)
    finally:
        text = "\n".join(out)
    pytest.fail("PROBE OUTPUT\n" + text, pytrace=False)
