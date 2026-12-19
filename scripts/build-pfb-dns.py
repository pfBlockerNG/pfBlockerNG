#!/usr/bin/env python3
# build-pfb-dns.py — cross-compile pfb-core (pfB-DNS and the CrowdSec bouncer run in it since #4303) for both
# FreeBSD architectures.
#
# usage: build-pfb-dns.py --source-root DIR --out-dir DIR --freebsd-major N [--go GO] [--vendored]
#                         [--modules-txt FILE] [--package-version VERSION]
#
#   --source-root  a source tree holding go/go.mod (the one Go module, #4303, with its committed go.sum) and its
#                  main package go/pfb_core (a go/go.mod without it exits 1). A tree
#                  without go/go.mod is a legacy source: nothing is built, nothing is written, no Go is needed, and
#                  the program's targets are {} (`"pfb_core"`).
#                  A tree of the three-module layout that predates #4303 (go/pfb_dns_gateway/go.mod) exits 1: this
#                  builder no longer builds it.
#   --out-dir      receives freebsd-<arch>/pfb-core and pfb-outpost (#4303) for
#                  amd64 and arm64 (each mtime = go/go.mod's, so the bytes and stamps are a function of the source
#                  alone). Relative paths are taken from the caller's directory; a directory inside go/ is refused.
#   --go           the Go toolchain to run (default: `go` on PATH); a relative path is resolved from the
#                  caller's directory.
#   --vendored     build the module in place from its ready-made vendor/ tree (a ports recipe's
#                  GH_TUPLE extraction). Default: copy the module without vendor/ to a scratch
#                  directory under --out-dir and let `go mod vendor` fill it (go.sum verifies every
#                  dependency; needs the module cache or network).
#   --modules-txt  the vendor/modules.txt the caller expects (a ports recipe's files/modules.txt).
#                  With --vendored and no vendor/modules.txt it is installed there; otherwise the
#                  module's vendor/modules.txt must be byte-equal to it. Either way a mismatch
#                  exits 1 before Go compiles anything.
#   --package-version  the version of the package pfb-core ships in, without a leading "v" (#4978): linked into
#                  pfb-core's main.packageVersion, which a source older than that variable ignores. Without it
#                  pfb-core answers what Go recorded. A value that is not a package version exits 2.
#   --freebsd-major  N, the FreeBSD major the binaries are built for (a CI leg's ABI, a port's
#                  ${OSREL:R}). Required: the ELF checks below fail closed against it.
#
# stdout: one JSON object, {"go": "go1.x.y", "freebsd_major": N, "modules_txt_sha256": "<hex>" or
# null when the module vendors nothing, "pfb_core": {"freebsd-amd64": {"goarch", "path", "sha256", "size",
# "freebsd_abi_note"}, ...} for pfb-core}, built from the
# one module and its one vendor/ tree. Everything else goes to stderr.
# Exit 1, with every output it wrote removed (a modules.txt installed into a --vendored tree stays: it is
# that tree's state), when Go is missing or older than go.mod requires, a compile fails, or an output
# fails a check: ELF64 little-endian, OS/ABI FreeBSD, ET_EXEC, the architecture's e_machine; static
# (no PT_INTERP, no PT_DYNAMIC); a FreeBSD ABI-tag note whose __FreeBSD_version // 100000 is at
# most N; and `go version -m` showing GOOS=freebsd, GOARCH, CGO_ENABLED=0 and GOAMD64=v1 or
# GOARM64=v8.0.
#
# The build is hermetic: CGO off, -mod=vendor (the vendor tree is Go's own or checked against
# modules.txt), -trimpath, -buildvcs=false, stripped, GOTOOLCHAIN=local (never downloads a
# compiler), the CPU baseline pinned (GOAMD64=v1, GOARM64=v8.0). Ambient Go settings other than the
# module/build cache and proxy locations are dropped, so GOFLAGS, GOOS, GOAMD64 and friends cannot
# change what is built.
#
# Called by build-pkg-portable.py after it has acquired the immutable source; also usable by hand.
# Stdlib only.

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

MODULE = Path("go")
# The three-module layout #4303 replaced: its gateway module's go.mod.
LEGACY_GATEWAY_GO_MOD = MODULE / "pfb_dns_gateway" / "go.mod"
# (main package under go/, binary, record key) of each program the module builds: Core, and the Outpost that runs it
# (#4303).
PROGRAMS = (("pfb_core", "pfb-core", "pfb_core"), ("pfb_outpost", "pfb-outpost", "pfb_outpost"))
# install-layout directory -> (GOARCH, ELF e_machine)
TARGETS = {"freebsd-amd64": ("amd64", 62), "freebsd-arm64": ("arm64", 183)}
ELFOSABI_FREEBSD = 9
ET_EXEC = 2
PT_DYNAMIC, PT_INTERP, PT_NOTE = 2, 3, 4
NT_FREEBSD_ABI_TAG = 1
_PHDR_SIZE = 56
# GOARCH -> (the GO<ARCH> setting, its baseline): pinned in the build environment, then read back
# from `go version -m`.
_LEVELS = {"amd64": ("GOAMD64", "v1"), "arm64": ("GOARM64", "v8.0")}
# The only ambient Go settings honoured: where the caches and the module proxy live.
_KEPT_GO_ENV = frozenset(
    {"GOPATH", "GOMODCACHE", "GOCACHE", "GOTMPDIR", "GOPROXY", "GOSUMDB", "GONOSUMDB", "GOPRIVATE", "GONOPROXY"}
)
# What a package version is made of. Go splits -ldflags at spaces and quotes, so none may pass (#4978).
_PACKAGE_VERSION = re.compile(r"[0-9][0-9A-Za-z.+_,]*")


class BuildError(Exception):
    pass


def _go_env(goarch: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in _KEPT_GO_ENV or not k.startswith(("GO", "CGO_"))}
    env.update(
        CGO_ENABLED="0",
        GO111MODULE="on",
        GOARCH=goarch,
        GOENV="off",
        GOOS="freebsd",
        GOTOOLCHAIN="local",
        GOWORK="off",
    )
    env.update(_LEVELS.values())
    return env


def _run_go(go: str, args: list[str], module: Path, goarch: str, what: str) -> str:
    try:
        result = subprocess.run([go, *args], cwd=module, env=_go_env(goarch), capture_output=True, text=True)
    except OSError as exc:
        raise BuildError(f"{what}: cannot run Go toolchain {go!r}: {exc}") from None
    if result.returncode != 0:
        raise BuildError(f"{what} failed ({go} {' '.join(args)}):\n{result.stderr.strip() or result.stdout.strip()}")
    return result.stdout.strip()


def _require_go(go: str, module: Path) -> str:
    found = shutil.which(go)
    if found is None:
        directive = re.search(r"^go (\S+)$", (module / "go.mod").read_text(encoding="utf-8"), re.MULTILINE)
        needed = f" >= {directive.group(1)}" if directive else ""
        raise BuildError(f"Go toolchain not found: {go!r} is not an executable (pfB-DNS needs Go{needed})")
    return os.path.abspath(found)  # Go runs in the module's directory: a path relative to the caller would not resolve


def _abi_tags(notes: bytes) -> list[int]:
    """The __FreeBSD_version of every FreeBSD ABI-tag note in one PT_NOTE segment's bytes."""
    tags: list[int] = []
    position = 0
    while position + 12 <= len(notes):
        namesz, descsz, kind = struct.unpack_from("<III", notes, position)
        desc = position + 12 + (namesz + 3) // 4 * 4
        if desc + descsz > len(notes):
            break
        named = notes[position + 12 : position + 12 + namesz] == b"FreeBSD\x00"
        if named and kind == NT_FREEBSD_ABI_TAG and descsz == 4:
            tags.append(struct.unpack_from("<I", notes, desc)[0])
        position = desc + (descsz + 3) // 4 * 4
    return tags


def _check_elf(path: Path, data: bytes, target: str, machine: int, major: int) -> int:
    """Fail closed unless ``data`` is a static FreeBSD ET_EXEC for ``machine`` linked for FreeBSD ``major``
    or older; returns its ABI tag (__FreeBSD_version)."""
    head = data[:20]
    ok = (
        len(data) >= 64
        and head[:4] == b"\x7fELF"
        and head[4:6] == b"\x02\x01"  # ELF64, little-endian
        and head[7] == ELFOSABI_FREEBSD
        and struct.unpack_from("<H", head, 18)[0] == machine
    )
    if not ok:
        raise BuildError(f"{target}: {path} is not a FreeBSD ELF for this architecture (header {head.hex()})")
    (e_type,) = struct.unpack_from("<H", data, 16)
    if e_type != ET_EXEC:
        raise BuildError(f"{target}: {path} is not an ET_EXEC executable (e_type {e_type})")
    (phoff,) = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    if phentsize != _PHDR_SIZE or phoff + phnum * _PHDR_SIZE > len(data):
        raise BuildError(f"{target}: {path} has a program header table that is not inside the file")
    segments = [struct.unpack_from("<IIQQQQQQ", data, phoff + i * _PHDR_SIZE) for i in range(phnum)]
    for kind, name in ((PT_INTERP, "PT_INTERP"), (PT_DYNAMIC, "PT_DYNAMIC")):
        if any(segment[0] == kind for segment in segments):
            raise BuildError(f"{target}: {path} is not static: it has a {name} segment")
    tags = [tag for s in segments if s[0] == PT_NOTE for tag in _abi_tags(data[s[2] : s[2] + s[5]])]
    if not tags:
        raise BuildError(f"{target}: {path} has no FreeBSD ABI tag note")
    newest = max(tags)
    if newest // 100000 > major:
        raise BuildError(
            f"{target}: {path} carries ABI tag {newest} (FreeBSD {newest // 100000}), "
            f"newer than the target FreeBSD {major}"
        )
    return newest


def _check_build_settings(go: str, binary: Path, tree: Path, target: str, goarch: str) -> None:
    """`go version -m` must show the pinned build: GOOS=freebsd, this GOARCH, CGO off, the baseline CPU level."""
    shown = _run_go(go, ["version", "-m", str(binary)], tree, goarch, f"{target} go version -m")
    settings: dict[str, str] = {}
    for line in shown.splitlines():
        kind, _, setting = line.strip().partition("\t")
        if kind == "build":
            key, _, value = setting.partition("=")
            settings[key] = value
    level, baseline = _LEVELS[goarch]
    for key, wanted in (("GOOS", "freebsd"), ("GOARCH", goarch), ("CGO_ENABLED", "0"), (level, baseline)):
        if settings.get(key) != wanted:
            raise BuildError(f"{target}: go version -m shows {key}={settings.get(key)!r}, not {wanted!r}")


def _read_modules_txt(path: Path | None) -> bytes | None:
    if path is None:
        return None
    if not path.is_file():
        raise BuildError(f"--modules-txt {path} is not a file")
    return path.read_bytes()


def _vendor_copy(go: str, module: Path, scratch: Path) -> Path:
    """A copy of ``module`` without its own vendor/, vendored by Go from go.mod and go.sum."""
    copy = scratch / MODULE.name
    shutil.copytree(module, copy, ignore=lambda src, names: ["vendor"] if src == os.fspath(module) else [])
    _run_go(go, ["mod", "vendor"], copy, "amd64", "go mod vendor")  # a module with no require: "no dependencies"
    return copy


def _settle_modules_txt(tree: Path, wanted: bytes | None, *, install: bool) -> str | None:
    """The sha256 of the vendor/modules.txt Go will build from, once it equals ``wanted`` (if given)."""
    path = tree / "vendor" / "modules.txt"
    have = path.read_bytes() if path.is_file() else None
    if wanted is not None and have is None and install and path.parent.is_dir():
        path.write_bytes(wanted)
        have = wanted
    if wanted is not None and have != wanted:
        shown = hashlib.sha256(have).hexdigest() if have is not None else "none"
        raise BuildError(
            f"the expected modules.txt (sha256 {hashlib.sha256(wanted).hexdigest()}) is not the "
            f"source's vendor/modules.txt (sha256 {shown})"
        )
    return hashlib.sha256(have).hexdigest() if have is not None else None


def _build_one(
    go: str,
    tree: Path,
    package: str,
    dest: Path,
    target: str,
    goarch: str,
    machine: int,
    major: int,
    stamp: int,
    ldflags: str,
) -> dict[str, object]:
    """Build the main package ``package`` of the module at ``tree`` into ``dest`` for one target with ``ldflags``, check
    the output, and describe it."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    _run_go(
        go,
        [
            "build",
            "-mod=vendor",
            "-buildvcs=false",
            "-trimpath",
            f"-ldflags={ldflags}",
            "-o",
            str(dest),
            f"./{package}",
        ],
        tree,
        goarch,
        f"{dest.name} {target} build",
    )
    data = dest.read_bytes()
    abi_tag = _check_elf(dest, data, target, machine, major)
    _check_build_settings(go, dest, tree, target, goarch)
    os.utime(dest, (stamp, stamp))
    return {
        "goarch": goarch,
        "path": str(dest),
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "freebsd_abi_note": abi_tag,
    }


def build_pfb_dns(
    source_root: Path,
    out_dir: Path,
    go: str = "go",
    *,
    freebsd_major: int,
    vendored: bool = False,
    modules_txt: Path | None = None,
    targets: tuple[str, ...] = tuple(TARGETS),
    package_version: str | None = None,
) -> dict[str, object]:
    module = source_root / MODULE
    if not (module / "go.mod").is_file():
        if (source_root / LEGACY_GATEWAY_GO_MOD).is_file():
            raise BuildError(
                f"the source has {LEGACY_GATEWAY_GO_MOD} but no {MODULE}/go.mod: its three-module layout predates "
                "#4303, and this builder builds only the one module"
            )
        return {key: {} for _package, _binary, key in PROGRAMS}
    missing = [package for package, _binary, _key in PROGRAMS if not (module / package).is_dir()]
    if missing:
        raise BuildError(f"{MODULE}/go.mod has no main package {', '.join(f'{MODULE}/{m}' for m in missing)}")
    go = _require_go(go, module)
    wanted = _read_modules_txt(modules_txt)
    out_dir = out_dir.resolve()  # Go runs inside the module: a relative path would land in the source tree
    if out_dir.is_relative_to(module.resolve()):
        raise BuildError(f"--out-dir {out_dir} is inside the module being built")
    stamp = int((module / "go.mod").stat().st_mtime)
    records: dict[str, dict[str, dict[str, object]]] = {key: {} for _package, _binary, key in PROGRAMS}
    out_dir.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix=".vendor-", dir=out_dir))
    try:
        tree = module if vendored else _vendor_copy(go, module, scratch)
        modules_sha256 = _settle_modules_txt(tree, wanted, install=vendored)
        version = _run_go(go, ["env", "GOVERSION"], tree, "amd64", "reading the Go version")
        for target in targets:
            goarch, machine = TARGETS[target]
            for package, binary, key in PROGRAMS:
                ldflags = "-s -w"
                if package_version is not None and key == "pfb_core":
                    ldflags += f" -X main.packageVersion={package_version}"
                dest = out_dir / target / binary
                done = _build_one(go, tree, package, dest, target, goarch, machine, freebsd_major, stamp, ldflags)
                records[key][target] = done
                sys.stderr.write(f"==> {binary} {target}: sha256={done['sha256']} ({done['size']} bytes, {version})\n")
    except BaseException:
        for target in targets:
            shutil.rmtree(out_dir / target, ignore_errors=True)
        raise
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return {"go": version, "freebsd_major": freebsd_major, "modules_txt_sha256": modules_sha256, **records}


def _positive_int(text: str) -> int:
    if not (text.isascii() and text.isdecimal() and int(text) >= 1):
        raise argparse.ArgumentTypeError(f"{text!r} is not a positive integer")
    return int(text)


def _package_version(text: str) -> str:
    if not _PACKAGE_VERSION.fullmatch(text):
        raise argparse.ArgumentTypeError(f"{text!r} is not a package version")
    return text


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="build-pfb-dns.py",
        description="Cross-compile pfb-core (pfB-DNS, the CrowdSec bouncer) for FreeBSD amd64 and arm64.",
    )
    ap.add_argument("--source-root", type=Path, required=True, help="source tree holding go/go.mod")
    ap.add_argument("--out-dir", type=Path, required=True, help="receives freebsd-<arch>/pfb-core and pfb-outpost")
    ap.add_argument("--go", default="go", help="Go toolchain to run (default: go on PATH)")
    ap.add_argument("--vendored", action="store_true", help="build in place from the module's ready-made vendor/")
    ap.add_argument("--modules-txt", type=Path, help="the vendor/modules.txt the module must carry (or be given)")
    ap.add_argument(
        "--freebsd-major", type=_positive_int, required=True, metavar="N", help="the FreeBSD major to build for"
    )
    ap.add_argument(
        "--package-version",
        type=_package_version,
        metavar="VERSION",
        help="the version of the package pfb-core ships in",
    )
    ap.add_argument("--target", choices=TARGETS, help="build only this architecture (default: every one)")
    args = ap.parse_args(argv)
    try:
        record = build_pfb_dns(
            args.source_root,
            args.out_dir,
            args.go,
            freebsd_major=args.freebsd_major,
            vendored=args.vendored,
            modules_txt=args.modules_txt,
            targets=(args.target,) if args.target else tuple(TARGETS),
            package_version=args.package_version,
        )
    except BuildError as exc:
        sys.stderr.write(f"build-pfb-dns: {exc}\n")
        return 1
    print(json.dumps(record, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
