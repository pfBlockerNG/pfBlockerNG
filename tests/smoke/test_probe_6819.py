"""Throwaway probe for issue #6819 (not for devel): three ways to hold the DNSBL names, each as Core's own binary."""

from __future__ import annotations

import json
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
RSS = "/root/p6819.rss"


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
            f'rm -f {RSS}; touch {RSS}.on; (n=0; while [ -f {RSS}.on ] && [ "$n" -lt 2500 ]; do '
            "n=$((n+1)); ps -axo pid,rss,args | grep '[p]fb-core'; "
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
    refs = {
        "A": "b5a5071bf46d1c131a669b077f7795c4bb709300",
        "V": "29aac7cdc",
        "F": "72ca4109cf756cd5d3e3f05204cbc88aded8d838",
    }
    for v, ref in refs.items():
        if v != "V":
            subprocess.run(["git", "fetch", "-q", "origin", ref], cwd=ROOT, timeout=120, check=True)
        checkout = tmp_path / f"src-{v}"
        checkout.mkdir()
        archive = tmp_path / f"go-{v}.tar"
        with archive.open("wb") as out:
            subprocess.run(["git", "archive", ref, "go"], cwd=ROOT, stdout=out, check=True, timeout=60)
        subprocess.run(["tar", "-xf", str(archive), "-C", str(checkout)], check=True, timeout=60)
        archive.unlink()
        build(checkout / "go", "./pfb_core", tmp_path / v, f"-s -w -X main.packageVersion={version}")
        put(vm, tmp_path / v, f"/root/p6819.{v}")
    installed = sh(vm, "pkg info -lx pfBlockerNG | grep '/pfb-core$' | head -1")
    sh(vm, f"cp -p {installed} /root/p6819.installed")
    snap = "/usr/local/etc/pfb_core/dnsbl.snapshot"

    def swap(v: str, size: int, data: str = "", *, upgrade: bool = False) -> dict[str, Any]:
        t0 = time.monotonic()
        sh(vm, f"{h.PFB_CORE_RC} stop", timeout=60)
        if data:
            sh(vm, f"cat /root/p6819.{data} > {snap}")
        sh(vm, f"cat /root/p6819.{v} > {installed}")
        start = time.monotonic()
        sh(vm, f"{h.PFB_CORE_RC} start", timeout=180)
        h.wait_core_api(vm, timeout=180, interval=0.25)
        st = serving(vm)
        first_answer = time.monotonic()
        count = (st["dnsbl"] or {}).get("entries")
        if size:
            assert st["snapshot"] == "served" and count >= size, st
            assert h.is_null_ip(h.dns_probe(vm, "e0000000.stats0.com", "A")), st
        row = dict(
            v=v,
            size=size,
            entries=count,
            start_s=round(first_answer - start, 2),
            stop_to_answer_s=round(time.monotonic() - t0, 2),
            rss=rss(vm),
            hwm=hwm(vm),
            upgrade=upgrade,
        )
        if size:
            row["file_bytes"] = int(sh(vm, f"stat -f %z {snap}"))
        say("start", **row)
        return row

    def update(v: str, size: int) -> None:
        sampler(vm, True)
        start = time.monotonic()
        try:
            h.reload(vm, "update", data_path=True, timeout=420)
            st = serving(vm)
            took = time.monotonic() - start
        finally:
            sampler(vm, False)
        assert st["snapshot"] == "served" and (st["dnsbl"] or {}).get("entries", 0) >= size, st
        say("update", v=v, size=size, seconds=round(took, 2), **peaks(vm))

    try:
        paths = {kind: f"{h.PFB_DBDIR}/p6819_{kind}.txt" for kind in ("exact", "wild")}
        swap("A", 0)
        for size in (1_000_000, 6_000_000):
            for kind, path in paths.items():
                fmt = '"e%07x.stats%d.com\\n"' if kind == "exact" else '"||w%07x.stats%d.com^\\n"'
                sh(vm, f"awk 'BEGIN{{for(i=0;i<{size // 2};i++) printf {fmt}, i*7, i%9973}}' > {path}", timeout=120)
            if size == 1_000_000:
                h.inject_dnsbl_lists(
                    vm,
                    [
                        (h.DnsblCase(aliasname=f"p6819{k}", feed_url=p, header=f"p6819{k}feed"), "Deny")
                        for k, p in paths.items()
                    ],
                )
                h.use_system_dns_upstream(vm)
            else:
                swap("A", 1_000_000, "v1")
                for kind in paths:
                    h.force_dnsbl_refetch(vm, f"p6819{kind}feed")
            update("A", size)
            sh(vm, f"cp -p {snap} /root/p6819.v1")
            swap("F", size, upgrade=True)
            sh(vm, f"cp -p {snap} /root/p6819.v2")
            for order in ("AVF", "VFA", "FAV"):
                for v in order:
                    swap(v, size, "v2" if v == "F" else "v1")
            swap("F", size, "v2")
            sh(vm, f"echo more{size}.p6819change.com >> {paths['exact']}")
            h.force_dnsbl_refetch(vm, "p6819exactfeed")
            update("F", size)
    finally:
        sampler(vm, False)
        sh(vm, f"{h.PFB_CORE_RC} stop", timeout=180)
        sh(vm, f"cat /root/p6819.installed > {installed}")
        sh(vm, f"{h.PFB_CORE_RC} start", timeout=180)
        h.wait_core_api(vm, timeout=180)
        sh(vm, f"rm -f /root/p6819.* {h.PFB_DBDIR}/p6819_*")
        h.reset(vm)
    say("result", ok=True)
