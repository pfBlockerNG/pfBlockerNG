"""Throwaway probe for issue #6819 (not for devel): three ways to hold the DNSBL names, each as Core's own binary."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from . import helpers as h
from .test_smoke_dns_gateway import go_toolchain as go_toolchain

if TYPE_CHECKING:
    from .conftest import SmokeVM, _StubDnsServer
    from .test_smoke_dns_gateway import GoToolchain

pytestmark = [pytest.mark.smoke, pytest.mark.timeout(7200)]
ROOT = Path(__file__).resolve().parents[2]
PROBE = Path(__file__).parent / "probe6819"
RSS = "/root/p6819.rss"
SIZE = 6_000_000 if int(os.environ.get("SMOKE_VM_MEM", "0")) > 4000 else 1_000_000
ORDERS = ("AV", "VA", "AV", "VA")


def say(what: str, /, **kw: Any) -> None:
    print(f"P6819 {what} {json.dumps(kw, sort_keys=True, default=str)}", flush=True)


def sh(vm: SmokeVM, cmd: str, timeout: float = 120.0) -> str:
    r = vm.ssh(cmd, timeout=timeout)
    assert r.returncode == 0, f"{cmd!r}: rc={r.returncode} {r.stdout[-800:]!r} {r.stderr[-800:]!r}"
    return r.stdout.strip()


def put(vm: SmokeVM, src: Path, dest: str) -> None:
    with src.open("rb") as fh:
        subprocess.run(vm.ssh_argv(f"cat > {dest} && chmod 755 {dest}"), stdin=fh, check=True, timeout=300)


def serving(vm: SmokeVM) -> dict[str, Any]:
    last: dict[str, Any] = {}

    def ok() -> bool:
        s = h.dns_status(vm)
        last.clear()
        last.update(s or {})
        return bool(s) and s["snapshot"] not in ("loading",) and s["outcome"]["state"] != "starting"

    h.wait_until(ok, timeout=180, interval=0.5, what=f"pfB-DNS serves ({last})")
    return last


def rss(vm: SmokeVM) -> float:
    return round(int(sh(vm, f"ps -o rss= -p {h.pfb_core_pid(vm)}")) / 1024, 1)


def hwm(vm: SmokeVM) -> float:
    """The most memory that Core has used since it started, in MiB."""
    line = next(x for x in sh(vm, f"procstat -r {h.pfb_core_pid(vm)}").splitlines() if "maximum RSS" in x)
    return round(int(line.split()[-2]) / 1024, 1)


def cpu(vm: SmokeVM) -> float:
    """Seconds of processor time that Core has used."""
    total = 0.0
    for line in sh(vm, f"procstat -r {h.pfb_core_pid(vm)}").splitlines():
        if "user time" in line or "system time" in line:
            hh, mm, ss = line.split()[-1].split(":")
            total += int(hh) * 3600 + int(mm) * 60 + float(ss)
    return total


def sampler(vm: SmokeVM, on: bool) -> None:
    if on:
        sh(
            vm,
            f"rm -f {RSS}; touch {RSS}.on; (while [ -f {RSS}.on ]; do ps -axo pid,rss,args | grep '[p]fb-core'; "
            f"sleep 0.2; done) >{RSS} 2>/dev/null </dev/null & true",
        )
    else:
        sh(vm, f"rm -f {RSS}.on; sleep 1")


def peaks(vm: SmokeVM) -> dict[str, float]:
    """The highest RSS of Core, and of the largest other pfb-core process (the Update's worker), in MiB."""
    core = h.pfb_core_pid(vm)
    out = {"core": 0.0, "worker": 0.0}
    raw = sh(vm, f"awk '{{if ($2>m[$1]) m[$1]=$2}} END {{for (p in m) print p, m[p]}}' {RSS}")
    for line in raw.splitlines():
        pid, kb = line.split()
        who = "core" if pid == core else "worker"
        out[who] = max(out[who], round(int(kb) / 1024, 1))
    return out


def test_probe_6819(
    smoke_vm: SmokeVM,
    stub_dns: _StubDnsServer,
    go_toolchain: GoToolchain,  # noqa: F811 -- the fixture imported above
    tmp_path: Path,
) -> None:
    vm = smoke_vm
    h.deploy(vm)
    env = {**go_toolchain.env, "GOOS": "freebsd", "GOARCH": "amd64"}

    def build(cwd: Path, package: str, out: Path, ldflags: str) -> None:
        r = subprocess.run(
            [
                str(go_toolchain.go),
                "build",
                "-buildvcs=false",
                "-trimpath",
                f"-ldflags={ldflags}",
                "-o",
                str(out),
                package,
            ],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=900,
            check=False,
        )
        assert r.returncode == 0, r.stderr[-3000:]

    say("guest", version=sh(vm, "cat /etc/version; uname -r; sysctl -n hw.physmem hw.ncpu hw.model").split("\n"))
    version = sh(vm, "pkg query -x '%v' pfBlockerNG").split()[0]
    for v in "AV":
        tree = tmp_path / f"go{v}"
        shutil.copytree(ROOT / "go", tree, ignore=shutil.ignore_patterns("vendor"))
        if v == "A":  # the devel of today; the repository itself is V
            (tree / "pfb_core/dns/decider/name_tables.go").unlink()
            for f in (PROBE / v).iterdir():
                shutil.copy(f, tree / "pfb_core/dns/decider" / f.stem)
        build(tree, "./pfb_core", tmp_path / v, f"-s -w -X main.packageVersion={version}")
        put(vm, tmp_path / v, f"/root/p6819.{v}")
    load_dir = tmp_path / "load"
    load_dir.mkdir()
    shutil.copy(PROBE / "load.go.txt", load_dir / "main.go")
    (load_dir / "go.mod").write_text("module load\n\ngo 1.24\n")
    build(load_dir, ".", tmp_path / "loadgen", "-s -w")
    put(vm, tmp_path / "loadgen", "/root/p6819.load")
    installed = sh(vm, "pkg info -lx pfBlockerNG | grep '/pfb-core$' | head -1")
    sh(vm, f"cp -p {installed} /root/p6819.installed")
    running = ""

    def swap(v: str) -> None:
        nonlocal running
        old = h.pfb_core_pid(vm)
        sh(vm, f"{h.PFB_CORE_RC} stop", timeout=180)
        sh(vm, f"cat /root/p6819.{v} > {installed}")
        t0 = time.monotonic()
        sh(vm, f"{h.PFB_CORE_RC} start", timeout=180)
        h.wait_core_api(vm, timeout=180, interval=0.5)
        st = serving(vm)
        start_s = round(time.monotonic() - t0, 1)
        h.settled_core_update(vm)
        assert h.pfb_core_pid(vm) != old
        assert sh(vm, f"sha256 -q /root/p6819.{v}") == sh(vm, f"sha256 -q {installed}")
        running = v
        say(
            "swap",
            v=v,
            start_s=start_s,
            hwm=hwm(vm),
            snapshot=st["snapshot"],
            entries=(st["dnsbl"] or {}).get("entries"),
        )

    def ask(kind: str, count: int, workers: int) -> dict[str, Any]:
        before = cpu(vm)
        out = json.loads(sh(vm, f"/root/p6819.load 127.0.0.1:53 {kind} {count} {workers}", timeout=600))
        out["core_cpu_us"] = round((cpu(vm) - before) / count * 1e6, 2)
        return out

    try:
        # A million names: one half exact, the other half wildcards.
        big = {"exact": f"{h.PFB_DBDIR}/p6819_exact.txt", "wild": f"{h.PFB_DBDIR}/p6819_wild.txt"}
        for kind, path in big.items():
            fmt = '"e%07x.stats%d.com\\n"' if kind == "exact" else '"||w%07x.stats%d.com^\\n"'
            sh(vm, f"awk 'BEGIN{{for(i=0;i<{SIZE // 2};i++) printf {fmt}, i*7, i%9973}}' > {path}", timeout=600)
        h.inject_dnsbl_lists(
            vm,
            [(h.DnsblCase(aliasname=f"p6819{k}", feed_url=p, header=f"p6819{k}feed"), "Deny") for k, p in big.items()],
        )
        h.use_system_dns_upstream(vm)
        swap("A")
        h.reload(vm, "update", data_path=True, timeout=1500)
        st = serving(vm)
        say("first_update", entries=(st["dnsbl"] or {}).get("entries"))

        for n, order in enumerate(ORDERS):
            for v in order:
                swap(v)
                time.sleep(3)
                row: dict[str, Any] = {"v": v, "round": n, "rss_start": rss(vm)}
                # one at a time for the latency, then many at once for the rate; no name is asked twice of one Core
                row["listed"] = ask("exact", 20000, 1)
                row["wildcard"] = ask("wild", 20000, 1)
                row["listed_many"] = ask("exact2", 150000, 16)
                row["wildcard_many"] = ask("wild2", 150000, 16)
                row["unlisted"] = ask("none", 5000, 1)
                row["rss_after_queries"] = rss(vm)
                say("round", **row)

        for n, order in enumerate(ORDERS[:4]):
            for v in order:
                swap(v)
                line = f"more{n}{v.lower()}.p6819change.com"
                sh(vm, f"echo {line} >> {big['exact']}")
                h.force_dnsbl_refetch(vm, "p6819exactfeed")
                before = rss(vm)
                sampler(vm, True)
                t0 = time.monotonic()
                h.reload(vm, "update", data_path=True, timeout=1500)
                serving(vm)
                took = round(time.monotonic() - t0, 1)
                sampler(vm, False)
                blocked = h.is_null_ip(h.dns_probe(vm, line, "A"))
                say(
                    "update",
                    v=v,
                    round=n,
                    seconds=took,
                    rss_before=before,
                    rss_after=rss(vm),
                    new_name_blocked=blocked,
                    **peaks(vm),
                )
                assert blocked, f"{v}: the changed list does not block"
    finally:
        sampler(vm, False)
        sh(vm, f"{h.PFB_CORE_RC} stop", timeout=180)
        sh(vm, f"cat /root/p6819.installed > {installed}")
        sh(vm, f"{h.PFB_CORE_RC} start", timeout=180)
        h.wait_core_api(vm, timeout=180)
        sh(vm, f"rm -f /root/p6819.* {h.PFB_DBDIR}/p6819_*")
        h.reset(vm)
    say("result", ok=True)
