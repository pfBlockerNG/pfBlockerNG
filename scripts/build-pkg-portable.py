#!/usr/bin/env python3
# build-pkg-portable.py — build a pfSense-installable FreeBSD .pkg for the
# pfBlockerNG port WITHOUT a FreeBSD host or the ports framework.
#
# pfBlockerNG's ports compile almost nothing: the channel ports are NO_BUILD, except the go recipe
# (nightly), whose do-build compiles only pfb-dns. "Building" the package is
# just (a) laying the production files out at their install paths, (b) doing the
# port's textual substitutions, (c) building pfb-dns where the recipe says so, and (d) emitting a
# libpkg-format archive with the right manifest. This tool replicates exactly that, portably
# (Linux + macOS), by *executing the port's own do-extract/post-extract/do-build/do-install recipe* and
# consuming either its static pkg-plist or its staged dynamic plist — never a
# hardcoded, pfBlockerNG-specific file list. So when the port gains files or
# changes dependencies, this tool keeps up with the real `make package` inputs.
#
# A source carrying go/go.mod also ships pfb-core (hosting pfB-DNS and the CrowdSec bouncer), cross-compiled for FreeBSD
# amd64 and arm64 by build-pfb-dns.py, the package staying NO_ARCH. A port whose recipe has a
# `do-build` (the go recipe: GH_TUPLE vendor tree, files/modules.txt, INSTALL_PROGRAM) builds it
# there: run_do_build emulates that one line. A recipe without `do-build` gets the binaries from
# stage_pfb_dns. See docs/build-pkg-portable.md.
#
# It supports both source layouts used by the four static native recipes:
#   * USE_GITHUB: source fetched from GitHub into ${WRKSRC}
#     (= <project>-<ver>/src); do-install copies thence.
#   * embedded files: source is in the port's files/ directory (${FILESDIR}).
# It picks the right layout from the Makefile (USE_GITHUB present or not). For
# USE_GITHUB, --local-src builds from a local pfBlockerNG working tree instead
# of fetching a tag. Native output keeps the recipe identity; a validated
# --build-record makes the portable builder emit only pfSense-pkg-pfBlockerNG.
#
# The result is a real libpkg archive: zstd-compressed tar with +COMPACT_MANIFEST
# and +MANIFEST first, then payload files at their absolute paths. `pkg add` on
# pfSense registers it and runs the POST-INSTALL hook (rc.packages), same as a
# port-built .pkg. Dependencies are RUN_DEPENDS/LIB_DEPENDS plus the ones USES
# injects (USES=php + USE_PHP -> php<XY>[-ext]), which `make package` also
# records; their exact versions can be pinned from a repo catalogue
# (--repo-catalogue). pfBlockerNG has no Python runtime dependency (#4322).
#
# Fidelity: the output was diffed field-by-field against a real `make package`
# build for the same commit and matches it (metadata, files+checksums+perms,
# directories, scripts, dep names/origins). The only values not derivable from
# the port files are file mtime (the install clock) and a few dep versions that
# make package reads from the build host's installed packages.
#
# Requires: python3 (stdlib only) + a zstd encoder (the `zstd` binary, or the
# python `zstandard` module). `--compression xz` needs neither (stdlib lzma). Go is
# needed only for a source that carries go/go.mod.
#
# This is a developer tool (not shipped in release archives). See --help.

from __future__ import annotations

import argparse
import glob
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pfb_pkg import (
    CANONICAL_EMITTED_IDENTITY,
    PFB_BUILD_RECORD_KEY,
    PkgError,
    load_build_record,
    validate_build_record,
    validate_project_pkg,
    zstd_compress,
)
from release_version import validate_nightly_version

# --------------------------------------------------------------------------- #
# Small FreeBSD-ports Makefile evaluator
#
# Just enough of bsd.port.mk's variable semantics to read a pfSense pkg port:
# =/?=/+=/:= assignments, line continuations, # comments, ${VAR}/$(VAR) and a
# couple of :modifiers. .include lines are ignored — we seed the framework
# variables the port relies on (PREFIX, DATADIR, PYTHON_*, install macros, …) —
# while a conditional/loop directive (.if/.for/…) is a hard error: the evaluator
# has no branch logic, so skipping one would silently drop port logic. Dep-port
# mining passes lenient_directives (see _read_dep_port). Target recipes
# (do-install, post-extract, …) are captured verbatim, joined on
# backslash-continuation, and run later by the recipe interpreter.
# --------------------------------------------------------------------------- #


class Makefile:
    _ASSIGN = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*(\?=|\+=|:=|=)\s*(.*)$")
    _BRANCH_DIRECTIVE = re.compile(r"^\.\s*(if\w*|elif\w*|else|endif|for|endfor)\b")

    def __init__(self, path: Path, seed: dict[str, str], *, lenient_directives: bool = False):
        self.vars: dict[str, str] = dict(seed)
        # Assignment order matters for ?= (only set if unset). Keep raw values;
        # expand lazily so later-defined vars are visible (ports are order-tolerant
        # for our reads because we expand at access time).
        self.recipes: dict[str, list[str]] = {}
        self._raw: dict[str, tuple[str, str]] = {}  # name -> (op, value) last write
        self._lenient_directives = lenient_directives
        self._parse(path)

    def _parse(self, path: Path) -> None:
        lines = path.read_text().splitlines()
        # Join backslash continuations into logical lines, but keep recipe lines
        # (TAB-indented) separate from assignments.
        i = 0
        cur_target: str | None = None
        logical: list[tuple[bool, str]] = []  # (is_recipe, text)
        while i < len(lines):
            raw = lines[i]
            # Recipe line: starts with a literal TAB.
            is_recipe = raw.startswith("\t")
            text = raw
            # Gather continuations (backslash-newline collapses to a single space,
            # like make: drop the trailing space before the backslash too).
            while text.rstrip().endswith("\\"):
                text = text.rstrip()[:-1].rstrip()
                i += 1
                if i < len(lines):
                    text += " " + lines[i].strip() if not is_recipe else " " + lines[i].lstrip("\t")
            logical.append((is_recipe, text))
            i += 1

        for is_recipe, text in logical:
            if is_recipe:
                if cur_target is not None:
                    body = text[1:] if text.startswith("\t") else text
                    if body.strip():
                        self.recipes.setdefault(cur_target, []).append(body)
                continue
            stripped = text.strip()
            if not stripped or stripped.startswith("#"):
                cur_target = None
                continue
            if stripped.startswith("."):
                # .include <bsd.port.mk> is deliberately ignored (the framework
                # vars are seeded). A conditional/loop would silently lose the
                # logic it guards if skipped — fail loud instead. Dep-port
                # mining (best-effort PKGBASE/PORTVERSION reads over real ports
                # tree Makefiles, which routinely carry .if blocks) stays
                # lenient — the guard protects the port actually being built.
                if not self._lenient_directives and self._BRANCH_DIRECTIVE.match(stripped):
                    raise BuildError(
                        f"unsupported Makefile directive {stripped.split()[0]!r} — the evaluator has no "
                        f"conditional/loop support; teach build-pkg-portable.py (line: {stripped!r})"
                    )
                cur_target = None
                continue
            # Target header:  name:  (possibly with deps after the colon)
            m_t = re.match(r"^([A-Za-z0-9_\-./]+):(?!=)\s*(.*)$", stripped)
            m_a = self._ASSIGN.match(stripped)
            if m_a:
                cur_target = None
                name, op, val = m_a.group(1), m_a.group(2), m_a.group(3)
                val = self._strip_comment(val).strip()
                self._assign(name, op, val)
            elif m_t:
                cur_target = m_t.group(1)
                self.recipes.setdefault(cur_target, [])
            else:
                cur_target = None

    @staticmethod
    def _strip_comment(val: str) -> str:
        # Strip an unescaped trailing # comment (e.g. `DISTFILES= # empty`).
        out = []
        prev = ""
        for ch in val:
            if ch == "#" and prev != "\\":
                break
            out.append(ch)
            prev = ch
        return "".join(out)

    def _assign(self, name: str, op: str, val: str) -> None:
        if op == "?=":
            if name not in self._raw and name not in self.vars:
                self._raw[name] = ("=", val)
        elif op == "+=":
            old = self._raw.get(name, ("=", self.vars.get(name, "")))[1]
            self._raw[name] = ("=", (old + " " + val).strip())
        else:  # = or :=
            self._raw[name] = ("=", val)

    def _lookup(self, name: str) -> str | None:
        if name in self._raw:
            return self._raw[name][1]
        return self.vars.get(name)

    def expand(self, s: str, _depth: int = 0) -> str:
        if _depth > 40 or "$" not in s:
            return s
        out = []
        i = 0
        while i < len(s):
            ch = s[i]
            if ch == "$" and i + 1 < len(s) and s[i + 1] in "{(":
                close = "}" if s[i + 1] == "{" else ")"
                depth = 1
                j = i + 2
                while j < len(s) and depth:
                    if s[j] == s[i + 1]:
                        depth += 1
                    elif s[j] == close:
                        depth -= 1
                    if depth:
                        j += 1
                inner = s[i + 2 : j]
                out.append(self._expand_ref(inner, _depth))
                i = j + 1
            else:
                out.append(ch)
                i += 1
        return "".join(out)

    def _expand_ref(self, inner: str, depth: int) -> str:
        # Support  NAME  and  NAME:modifier...  (only the modifiers ports here use).
        inner = self.expand(inner, depth + 1)
        if ":" in inner:
            name, _, mods = inner.partition(":")
            val = self._lookup(name)
            val = self.expand(val, depth + 1) if val is not None else ""
            return self._apply_mods(val, mods)
        val = self._lookup(inner)
        if val is None:
            return ""
        return self.expand(val, depth + 1)

    @staticmethod
    def _split_mods(mods: str) -> list[str]:
        # Split a :modifier chain on ':', keeping an :S<delim>old<delim>new<delim>[flags]
        # group intact even when its body contains ':' (e.g. a URL) — a blind
        # split(':') would mangle it silently. Backslash escapes protect the
        # group-boundary scan only; escape CONTENT is rejected in _apply_mods
        # (its old/new split does not interpret escapes — fail loud, not wrong).
        out: list[str] = []
        i = 0
        n = len(mods)
        while i < n:
            if mods[i] == "S" and i + 1 < n:
                delim = mods[i + 1]
                j = i + 2
                seen = 0
                while j < n and seen < 2:
                    if mods[j] == "\\":
                        j += 2
                        continue
                    if mods[j] == delim:
                        seen += 1
                    j += 1
                while j < n and mods[j] != ":":  # trailing [1g] flags
                    j += 1
                out.append(mods[i:j])
                i = j + 1
            else:
                j = mods.find(":", i)
                if j < 0:
                    out.append(mods[i:])
                    return out
                out.append(mods[i:j])
                i = j + 1
        return out

    @staticmethod
    def _apply_mods(val: str, mods: str) -> str:
        # Minimal :H (dirname), :T (basename), :R (root), :E (ext), and :S/old/new/[g]
        # (string substitution — used to strip the pfSense-pkg- prefix for the info.xml
        # registration <name>). Enough for the recipes we run; extend if a port needs more.
        for mod in Makefile._split_mods(mods):
            if mod == "H":
                val = os.path.dirname(val)
            elif mod == "T":
                val = os.path.basename(val)
            elif mod == "R":
                val = os.path.splitext(val)[0]
            elif mod == "E":
                val = os.path.splitext(val)[1].lstrip(".")
            elif mod.startswith("S") and len(mod) >= 4:
                # :S<delim>old<delim>new<delim>[1g]  (make string substitution). Supports
                # a leading ^ / trailing $ anchor in <old> and the g (global) flag.
                delim = mod[1]
                body = mod[2:]
                # The old/new split below does not interpret backslash escapes —
                # an escaped delimiter would silently misparse; fail loud instead.
                if "\\" in body:
                    raise BuildError(
                        f"unsupported escape in :S modifier (the parser does not interpret "
                        f"backslashes; teach build-pkg-portable.py): {mod!r}"
                    )
                parts = body.split(delim)
                if len(parts) < 2:
                    raise BuildError(f"malformed :S modifier (unterminated?): {mod!r}")
                old, new = parts[0], parts[1]
                flags = parts[2] if len(parts) > 2 else ""
                anchor_start, anchor_end = old.startswith("^"), old.endswith("$")
                pat = old[1:] if anchor_start else old
                pat = pat[:-1] if anchor_end else pat
                if not pat:
                    pass
                elif "g" in flags and not (anchor_start or anchor_end):
                    val = val.replace(pat, new)
                elif anchor_start and val.startswith(pat):
                    val = new + val[len(pat) :]
                elif anchor_end and val.endswith(pat):
                    val = val[: -len(pat)] + new
                elif not (anchor_start or anchor_end):
                    val = val.replace(pat, new, 1)
        return val

    def get(self, name: str, default: str = "") -> str:
        v = self._lookup(name)
        return self.expand(v) if v is not None else default


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #


@dataclass
class Dep:
    name: str
    origin: str
    version: str


@dataclass
class StagedFile:
    install_path: str  # absolute, e.g. /usr/local/pkg/pfblockerng/pfblockerng.inc
    src_in_stage: Path  # actual file under STAGEDIR
    perm: str  # "0644" (INSTALL_DATA) / "0555" (INSTALL_SCRIPT)


@dataclass
class Build:
    portname: str
    pkgversion: str
    origin: str
    comment: str
    maintainer: str
    categories: list[str]
    licenses: list[str]
    www: str
    desc: str
    prefix: str
    abi: str
    arch: str
    deps: list[Dep] = field(default_factory=list)
    files: list[StagedFile] = field(default_factory=list)
    directories: list[str] = field(default_factory=list)
    scripts: dict[str, str] = field(default_factory=dict)
    annotations: dict[str, str] = field(default_factory=dict)

    @property
    def pkgname(self) -> str:
        return f"{self.portname}-{self.pkgversion}"


# --------------------------------------------------------------------------- #
# Recipe interpreter
#
# Runs the port's do-extract/post-extract/do-install recipe with a tiny command
# vocabulary. Every command maps to a real filesystem effect into a controlled
# WRKDIR/STAGEDIR — exactly what `make` would do, minus the shell. An unknown
# command is a hard error (rather than a silently broken package): that is the
# signal that the port changed in a way the tool must be taught.
# --------------------------------------------------------------------------- #


class Recipe:
    SED_S = re.compile(r"^s(.)(.*)$")

    def __init__(self, mk: Makefile | None, stagedir: Path | None = None):
        self.mk = mk
        # Record (install_path -> perm) as INSTALL_DATA/INSTALL_SCRIPT run, so the
        # manifest knows each file's mode (the plist does not encode it).
        self.modes: dict[str, str] = {}
        # The packaging/ build stages with these commands but runs no Makefile recipe.
        self.stagedir = stagedir if stagedir is not None else Path(mk.get("STAGEDIR"))

    def run(self, target: str) -> None:
        for line in self.mk.recipes.get(target, []):
            self._exec(line)

    def _exec(self, line: str) -> None:
        line = line.strip()
        while line[:1] in ("@", "-"):
            line = line[1:].lstrip()
        if not line:
            return
        copytree = re.fullmatch(
            r"\(cd\s+(.+?)\s+&&\s+\$\{COPYTREE_SHARE\}\s+\.\s+(\S+)\)",
            line,
        )
        if copytree:
            args = [self.mk.expand(copytree.group(1)), self.mk.expand(copytree.group(2))]
            self._cmd_copytree_share(args)
            return
        # A dynamic plist's FIND|SED pipeline only describes the staged files.
        # The portable builder derives that same manifest directly from STAGEDIR.
        if line.startswith("${FIND} ") and "${SED}" in line and "${TMPPLIST}" in line and ">>" in line:
            return
        # A recipe command is either a ${MACRO} (e.g. ${INSTALL_DATA}) or a bare
        # command word (e.g. post-extract's literal `mv`). Both map to _cmd_<name>.
        m = re.match(r"^\$[{(]([A-Za-z_][A-Za-z0-9_]*)[})]\s*(.*)$", line)
        if m:
            cmd, rest = m.group(1), m.group(2)
        else:
            parts = line.split(None, 1)
            cmd = parts[0]
            rest = parts[1] if len(parts) > 1 else ""
            if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", cmd):
                raise BuildError(f"recipe line is neither a ${{MACRO}} nor a bare command: {line!r}")
        rest = self.mk.expand(rest)
        args = shlex.split(rest)
        handler = getattr(self, f"_cmd_{cmd.lower()}", None)
        if handler is None:
            raise BuildError(
                f"unsupported recipe command ${{{cmd}}} — teach build-pkg-portable.py this command (line: {line!r})"
            )
        handler(args)

    # --- commands ---------------------------------------------------------- #

    def _cmd_mkdir(self, args: list[str]) -> None:
        for a in args:
            if a == "-p":
                continue
            Path(a).mkdir(parents=True, exist_ok=True)

    def _install(self, args: list[str], default_perm: str) -> None:
        perm = default_perm
        i = 0
        positional: list[str] = []
        while i < len(args):
            a = args[i]
            if a == "-m":
                perm = self._normperm(args[i + 1])
                i += 2
                continue
            if a in ("-o", "-g"):  # owner/group flags: irrelevant, files go in as root
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            positional.append(a)
            i += 1
        if len(positional) < 2:
            raise BuildError(f"INSTALL with too few paths: {args!r}")
        dest = positional[-1]
        srcs: list[str] = []
        for source in positional[:-1]:
            matches = glob.glob(source)
            if glob.has_magic(source):
                if not matches:
                    raise BuildError(f"install source glob matched nothing: {source}")
                srcs.extend(matches)
            else:
                srcs.append(source)
        dest_p = Path(dest)
        dest_is_dir = dest_p.is_dir() or dest.endswith("/") or len(srcs) > 1
        for s in srcs:
            sp = Path(s)
            if not sp.exists():
                raise BuildError(f"install source missing: {s}")
            target = dest_p / sp.name if dest_is_dir else dest_p
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists():
                target.unlink()
            # copy2, not copyfile: the source mtime rides into the stage, and from there
            # into the package (see _staged_mtime). The mode is set explicitly below.
            shutil.copy2(sp, target)
            os.chmod(target, int(perm, 8))
            self.modes[self._install_path(target)] = perm

    def _cmd_install_data(self, args: list[str]) -> None:
        self._install(args, "0644")

    def _cmd_install_script(self, args: list[str]) -> None:
        # INSTALL_SCRIPT installs with ${BINMODE}, which is 0555 on FreeBSD
        # (installed scripts/binaries are not writable) — NOT 0755.
        self._install(args, "0555")

    def _cmd_install_program(self, args: list[str]) -> None:
        # INSTALL_PROGRAM also installs with ${BINMODE} (0555); the go recipe sets STRIP=, so no strip step is lost.
        self._install(args, "0555")

    def _cmd_copytree_share(self, args: list[str]) -> None:
        if len(args) != 2:
            raise BuildError(f"COPYTREE_SHARE expects source and destination: {args!r}")
        source, destination = (Path(arg) for arg in args)
        if not source.is_dir():
            raise BuildError(f"COPYTREE_SHARE source is not a directory: {source}")
        for item in source.rglob("*"):
            if item.is_symlink():
                raise BuildError(f"COPYTREE_SHARE symlinks are not supported: {item}")
            relative = item.relative_to(source)
            target = destination / relative
            if item.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                os.chmod(target, 0o755)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target)  # keep the source mtime; mode is set explicitly
            os.chmod(target, 0o644)
            self.modes[self._install_path(target)] = "0644"

    def _cmd_mv(self, args: list[str]) -> None:
        # Drop flags (e.g. -f), then split into (sources, dest).
        paths = [a for a in args if not a.startswith("-")]
        if len(paths) < 2:
            raise BuildError(f"mv with too few paths: {args!r}")
        for s in paths[:-1]:
            shutil.move(s, paths[-1])

    # NB: cp / ln / rm are intentionally NOT implemented. The pfBlockerNG port Makefiles drive only
    # MKDIR / INSTALL_DATA / INSTALL_SCRIPT / INSTALL_PROGRAM / SED / REINPLACE_CMD (plus MV, handled
    # above); an unknown ${MACRO} is a hard error (see _exec), so re-add a command the day a port
    # actually needs it.

    def _cmd_reinplace_cmd(self, args: list[str]) -> None:
        # bsd.port.mk: REINPLACE_ARGS?= -i.bak — only a recipe's own -i '' drops the backup.
        self._sed_inplace(args, ".bak")

    def _cmd_sed(self, args: list[str]) -> None:
        self._sed_inplace(args, "")

    def _sed_inplace(self, args: list[str], backup: str) -> None:
        # REINPLACE_CMD == `sed -i.bak`. Parse: -i [suffix], -e EXPR (repeatable) or
        # a bare leading EXPR, then file(s). Only the `s` command is implemented —
        # which is all the pfSense pkg ports use (placeholder substitution). A later
        # -i overrides an earlier one, so -i '' selects no backup.
        exprs: list[str] = []
        files: list[str] = []
        i = 0
        seen_expr = False
        while i < len(args):
            a = args[i]
            if a == "-i":
                # FreeBSD sed: -i takes a (possibly empty) backup suffix argument.
                if i + 1 < len(args) and (args[i + 1] == "" or args[i + 1].startswith(".")) and not seen_expr:
                    backup = args[i + 1]
                    i += 2
                    continue
                i += 1
                continue
            if a.startswith("-i"):
                backup = a[2:]
                i += 1
                continue
            if a == "-e":
                exprs.append(args[i + 1])
                seen_expr = True
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            if not seen_expr and not exprs:
                exprs.append(a)
                seen_expr = True
                i += 1
                continue
            files.append(a)
            i += 1
        for f in files:
            self._apply_sed(Path(f), exprs, backup)

    def _apply_sed(self, path: Path, exprs: list[str], backup: str) -> None:
        if not path.exists():
            raise BuildError(f"sed target missing: {path}")
        text = path.read_text()
        for expr in exprs:
            text = self._sed_s(text, expr)
        if backup:
            shutil.copy2(path, path.with_name(path.name + backup))
        # Like sed -i: temp file + rename, so a 0555 staged script is rewritable by a non-root
        # builder, keeps its mode, and a hard link to it is untouched. The source mtime is kept
        # so identical builds stay byte-identical.
        original = path.stat()
        fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
        os.close(fd)
        temp = Path(name)
        try:
            temp.write_text(text)
            os.chmod(temp, stat.S_IMODE(original.st_mode))
            os.utime(temp, (original.st_atime, original.st_mtime))
            os.replace(temp, path)
        except BaseException:
            temp.unlink(missing_ok=True)
            raise

    def _sed_s(self, text: str, expr: str) -> str:
        m = self.SED_S.match(expr)
        if not m:
            raise BuildError(f"unsupported sed expression (only s/// is handled): {expr!r}")
        delim = m.group(1)
        body = m.group(2)
        parts = _split_unescaped(body, delim)
        if len(parts) < 2:
            raise BuildError(f"malformed sed s expression: {expr!r}")
        pattern, repl = parts[0], parts[1]
        flags = parts[2] if len(parts) > 2 else ""
        # The pfSense ports only substitute literal %%TOKEN%% placeholders, so a
        # literal replace is faithful and avoids BRE/ERE ambiguity. Guard that
        # assumption: a pattern with regex metachars, or a replacement using
        # sed's & / \N backreferences, would be applied wrongly — fail loud.
        # Allowed pattern chars are only those that mean themselves in every sed
        # dialect (BRE/ERE) — notably NO '.', which would silently match any char.
        if not re.fullmatch(r"[A-Za-z0-9_% /-]+", pattern):
            raise BuildError(
                f"sed pattern {pattern!r} is not literal-safe — the emulation does literal "
                f"replacement only; teach build-pkg-portable.py real regex support"
            )
        if "&" in repl or re.search(r"\\\d", repl):
            raise BuildError(
                f"sed replacement {repl!r} uses & or a \\N backreference — the emulation does "
                f"literal replacement only; teach build-pkg-portable.py real regex support"
            )
        # 'g' => all.
        if "g" in flags:
            return text.replace(pattern, repl)
        out = []
        for ln in text.splitlines(keepends=True):
            out.append(ln.replace(pattern, repl, 1))
        return "".join(out)

    # --- helpers ----------------------------------------------------------- #

    def _install_path(self, staged: Path) -> str:
        rel = os.path.relpath(staged, self.stagedir)
        return "/" + rel

    @staticmethod
    def _normperm(p: str) -> str:
        p = p.strip()
        if not p.startswith("0"):
            p = "0" + p
        return p


def _split_unescaped(s: str, delim: str) -> list[str]:
    out, cur, esc = [], [], False
    for ch in s:
        if esc:
            cur.append(ch)
            esc = False
        elif ch == "\\":
            esc = True
            cur.append(ch)
        elif ch == delim:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur))
    return out


class BuildError(Exception):
    pass


# --------------------------------------------------------------------------- #
# pkg-plist + pkg-descr parsing
# --------------------------------------------------------------------------- #


def parse_plist(text: str, plist_sub: dict[str, str], prefix: str) -> tuple[list[str], list[str]]:
    """Return (file install paths absolute, directory paths absolute) from a plist.

    Entries are PREFIX-relative unless they start with '/'. %%TOKEN%% are PLIST_SUB
    substitutions; @dir gives an explicit owned directory. An unknown @keyword
    (@mode, @sample, @owner, …) aborts the build — like an unknown recipe command,
    silently dropping it would emit a subtly wrong package instead of forcing the
    tool to be taught the keyword.
    """
    files: list[str] = []
    dirs: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        line = _sub_tokens(line, plist_sub)
        if "%%" in line:
            raise BuildError(f"unresolved %%token%% in pkg-plist: {raw!r}")
        if line.startswith("@"):
            kw, _, arg = line[1:].partition(" ")
            arg = arg.strip()
            if kw == "dir":
                dirs.append(_abspath(arg, prefix))
            elif kw == "comment":
                continue
            else:
                raise BuildError(f"unsupported pkg-plist keyword @{kw} (teach the tool to handle it): {raw!r}")
            continue
        files.append(_abspath(line, prefix))
    return files, dirs


def _abspath(p: str, prefix: str) -> str:
    if p.startswith("/"):
        return os.path.normpath(p)
    return os.path.normpath(prefix.rstrip("/") + "/" + p)


def _sub_tokens(s: str, sub: dict[str, str]) -> str:
    def repl(m: re.Match) -> str:
        key = m.group(1)
        return sub.get(key, m.group(0))

    return re.sub(r"%%([A-Za-z0-9_]+)%%", repl, s)


def parse_descr(text: str) -> tuple[str, str]:
    """Return (desc, www_from_descr). Modern `make package` records the pkg-descr
    VERBATIM as `desc` (trailing whitespace trimmed) — it no longer strips the
    `WWW:` line. The `WWW:` line is parsed only as a *fallback* www source (the
    Makefile WWW / USE_GITHUB default takes precedence; see resolve_www)."""
    www = ""
    for line in text.splitlines():
        m = re.match(r"^WWW:\s*(\S+)", line.strip())
        if m:
            www = m.group(1)
    return text.rstrip(), www


# --------------------------------------------------------------------------- #
# Dependency resolution (offline, from the ports tree)
# --------------------------------------------------------------------------- #

_VEROP = re.compile(r"(>=|<=|>|<|=|!=)")


def resolve_deps(mk: Makefile, ports_root: Path, seed: dict[str, str]) -> list[Dep]:
    entries: list[str] = []
    for var in ("LIB_DEPENDS", "RUN_DEPENDS"):
        raw = mk.get(var)
        if raw.strip():
            entries.extend(raw.split())
    deps: dict[str, Dep] = {}
    for ent in entries:
        lhs, _, origin_spec = ent.partition(":")
        if not origin_spec:
            continue
        # A dep spec is origin[@flavor]; the flavor (already var-expanded, e.g.
        # net/rsync@python or databases/py-sqlite3@py311) selects which flavored
        # package name to record. No @flavor => the port's default flavor.
        origin, _, flavor = origin_spec.partition("@")
        name, ver = _dep_name_version(lhs, origin, flavor, ports_root, seed)
        if name and name not in deps:
            deps[name] = Dep(name=name, origin=origin, version=ver or "0")
    return list(deps.values())


def _dep_name_version(lhs: str, origin: str, flavor: str, ports_root: Path, seed: dict[str, str]) -> tuple[str, str]:
    # If the LHS carries a version operator it is a package-name dependency
    # (e.g. py311-sqlite3>0); the name is the part before the operator.
    op = _VEROP.search(lhs)
    name_from_lhs = ""
    if op and not lhs.startswith("/") and "${" not in lhs[: op.start()]:
        name_from_lhs = lhs[: op.start()].strip()
    # Resolve the dep port's PKGBASE + PORTVERSION from the ports tree when present;
    # that yields the real recorded version and the canonical name for file-exists
    # dependencies (e.g. ${LOCALBASE}/bin/ggrep -> gnugrep, not the path basename),
    # honouring the selected flavor (net/rsync default -> rsync, @python -> rsync-python).
    pkgbase, portver = _read_dep_port(ports_root / origin / "Makefile", flavor, seed)
    name = name_from_lhs or pkgbase
    if not name:
        # Last resort: basename of origin (rarely correct, but better than empty).
        name = origin.split("/")[-1]
    return name, portver


def _read_dep_port(makefile: Path, flavor: str, seed: dict[str, str]) -> tuple[str, str]:
    if not makefile.is_file():
        return "", ""
    try:
        # Real ports-tree dep Makefiles routinely carry .if/.for blocks; this is
        # a best-effort PKGBASE/PORTVERSION read (exact versions come from
        # --repo-catalogue), so directives stay ignored here — the hard
        # directive guard protects only the port actually being built.
        mk = Makefile(makefile, seed, lenient_directives=True)
    except Exception:
        return "", ""
    portname = mk.get("PORTNAME")
    if not portname:
        return "", ""
    # Flavored ports build PKGBASE from per-flavor name parts (FLAVORS_SUB): the
    # chosen flavor's ${flavor}_PKGNAMEPREFIX is prepended and ${flavor}_PKGNAMESUFFIX
    # appended to the base prefix/suffix. Default flavor = first in FLAVORS.
    flavors = mk.get("FLAVORS").split()
    fl = flavor or (flavors[0] if flavors else "")
    prefix = mk.get("PKGNAMEPREFIX")
    suffix = mk.get("PKGNAMESUFFIX")
    if fl:
        prefix = mk.get(f"{fl}_PKGNAMEPREFIX") + prefix
        suffix = suffix + mk.get(f"{fl}_PKGNAMESUFFIX")
    pkgbase = prefix + portname + suffix
    # PKGVERSION = PORTVERSION[_PORTREVISION][,PORTEPOCH] — same as the package
    # records (e.g. grepcidr 2.0_1). Note: the version make package ACTUALLY
    # records is the installed BINARY package's, which tracks the build host's
    # repo and can be newer than the ports tree (e.g. rsync 3.4.3 vs tree 3.4.1_6);
    # this is the best the port files alone can give. Use a repo catalogue for exact.
    ver = compute_pkgversion(mk) if (mk.get("PORTVERSION") or mk.get("DISTVERSION")) else ""
    return pkgbase, ver


def resolve_www(mk: Makefile, descr_www: str) -> str:
    """Manifest www: the Makefile's WWW, else the USE_GITHUB default
    (https://github.com/<acct>/<proj>/), else the pkg-descr WWW: line."""
    w = mk.get("WWW")
    if w:
        return w
    if _truthy(mk.get("USE_GITHUB")):
        return f"https://github.com/{mk.get('GH_ACCOUNT')}/{mk.get('GH_PROJECT')}/"
    return descr_www


def synthesize_uses_deps(mk: Makefile, ports_root: Path, php_ver: str, seed: dict[str, str]) -> list[Dep]:
    """Dependencies injected by USES that `make package` records but that are not
    in RUN_DEPENDS: USES=php (+USE_PHP=<exts>) -> php<XY> and php<XY>-<ext>. Versions
    are best-effort from the ports tree. USES=python is a build need only: pfBlockerNG
    has no Python runtime dependency (#4322)."""
    bases = {u.split(":")[0] for u in mk.get("USES").split()}
    out: list[Dep] = []
    if "php" in bases:
        phpv = php_ver.replace(".", "")
        php_origin = f"lang/php{phpv}"
        _, phpver = _read_dep_port(ports_root / php_origin / "Makefile", "", seed)
        phpver = phpver or "0"
        out.append(Dep(f"php{phpv}", php_origin, phpver))
        for tok in mk.get("USE_PHP").split():
            ext = tok.split(":")[0]
            name = f"php{phpv}-{ext}"
            origin = _glob_origin(ports_root, name)
            ver = ""
            if origin:
                _, ver = _read_dep_port(ports_root / origin / "Makefile", "", seed)
            # A php extension's version tracks the php base port — fall back to it.
            out.append(Dep(name, origin or f"lang/{name}", ver or phpver))
    return out


def _glob_origin(ports_root: Path, pkgdir: str) -> str:
    """Find a port's <category>/<pkgdir> origin by globbing the ports tree (php
    extensions live in assorted categories, e.g. devel/php83-intl).

    Falls back to ``git ls-files`` when the filesystem glob finds nothing AND the
    ports_root is a git working tree — this works on a blobless/sparse clone where
    only some Makefiles are checked out but git still knows all paths from the trees.
    """
    for p in ports_root.glob(f"*/{pkgdir}/Makefile"):
        return f"{p.parent.parent.name}/{p.parent.name}"
    # Blobless+sparse clone: filesystem glob yields nothing, but git knows all paths.
    if (ports_root / ".git").exists():
        try:
            r = subprocess.run(
                ["git", "-C", str(ports_root), "ls-files", f"*/{pkgdir}/Makefile"],
                capture_output=True,
                text=True,
                check=True,
            )
            for line in r.stdout.splitlines():
                parts = line.strip().split("/")
                if len(parts) >= 3:
                    return f"{parts[0]}/{parts[1]}"
        except subprocess.CalledProcessError:
            pass
    return ""


def _resolve_variant_deps(php_version: str) -> list[tuple[str, str]]:
    """Return the variant guard RUN_DEPENDS as ``(name, origin)`` pairs.

    Derives the PHP dep from ``php_version`` (``"8.3"`` → ``php83`` / ``lang/php83``),
    the SAME name + origin ``make package`` records for a ``USES=php`` port, so when the
    port already synthesises it the guard de-dups cleanly. The exact PHP version differs
    between CE and Plus — this is the variant guard that prevents a wrong-variant package
    from silently installing. pfBlockerNG has no Python runtime dependency, so the
    Python flavor adds no guard (#4322).

    A non-empty ``origin`` is REQUIRED: libpkg's ``pkg repo`` asserts every dep has
    one (``pkg_adddep_chain``), so an empty origin aborts a real FreeBSD catalog build.

    Pure function: no I/O, no side effects.  Testable without a ports tree.
    """
    if not php_version:
        return []
    phpv = php_version.replace(".", "")
    return [(f"php{phpv}", f"lang/php{phpv}")]


def apply_repo_catalogue(deps: list[Dep], source: str, abi: str) -> None:
    """Pin each dep's version/origin to the binary repo's — the exact source
    `make package` records (the INSTALLED package versions). `source` is a path to
    a packagesite.yaml or packagesite.pkg/.txz, a URL to one, or 'auto' to fetch
    FreeBSD.org's repo for the ABI. Mutates `deps` in place."""
    wanted = {d.name for d in deps}
    cat = load_catalogue(source, abi, wanted)
    for d in deps:
        hit = cat.get(d.name)
        if not hit:
            sys.stderr.write(f"warning: dep {d.name} not in repo catalogue; keeping version {d.version!r}\n")
            continue
        origin, version = hit
        if version:
            d.version = version
        if origin and origin != d.origin:
            sys.stderr.write(f"warning: catalogue origin {origin} != {d.origin} for {d.name}; keeping {d.origin}\n")


def load_catalogue(source: str, abi: str, wanted: set[str]) -> dict[str, tuple[str, str]]:
    if source == "auto":
        source = f"https://pkg.freebsd.org/{abi}/latest/packagesite.pkg"
    if source.startswith(("http://", "https://")):
        try:
            with _urlopen(source) as r:
                raw = r.read()
        except OSError as e:
            raise BuildError(f"failed to fetch repo catalogue {source}: {e}") from None
    else:
        if not Path(source).is_file():
            raise BuildError(f"--repo-catalogue file not found: {source}")
        raw = Path(source).read_bytes()
    text = _catalogue_text(raw, source)
    out: dict[str, tuple[str, str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        name = obj.get("name")
        if name in wanted:
            out[name] = (obj.get("origin", ""), obj.get("version", ""))
            if len(out) == len(wanted):
                break
    return out


def _catalogue_text(raw: bytes, source: str) -> str:
    # A bare packagesite.yaml (newline-delimited JSON), else a tar (packagesite.pkg
    # = tar.zst, .txz = tar.xz, .tgz = tar.gz) containing packagesite.yaml.
    if source.endswith((".yaml", ".json")) or raw[:1] in (b"{", b"["):
        return raw.decode("utf-8", "replace")
    tar_bytes = _decompress(raw)
    with tarfile.open(fileobj=io.BytesIO(tar_bytes)) as tf:
        # extractfile() returns None for a non-regular member (dir/symlink) and
        # raises KeyError for a missing name — fall back to the first regular file.
        try:
            fobj = tf.extractfile("packagesite.yaml")
        except KeyError:
            fobj = None
        if fobj is None:
            for m in tf.getmembers():
                if m.isfile():
                    fobj = tf.extractfile(m)
                    if fobj is not None:
                        break
        if fobj is None:
            raise BuildError("no readable packagesite file in the repo catalogue archive")
        data = fobj.read()
    return data.decode("utf-8", "replace")


def _decompress(data: bytes) -> bytes:
    if data[:4] == b"\x28\xb5\x2f\xfd":  # zstd
        try:
            import zstandard

            return zstandard.ZstdDecompressor().stream_reader(io.BytesIO(data)).read()
        except ImportError:
            zstd = shutil.which("zstd")
            if not zstd:
                raise BuildError("repo catalogue is zstd; install `zstd` or the python `zstandard` module") from None
            return subprocess.run([zstd, "-dc"], input=data, stdout=subprocess.PIPE, check=True).stdout
    if data[:6] == b"\xfd7zXZ\x00":  # xz
        import lzma

        return lzma.decompress(data)
    if data[:2] == b"\x1f\x8b":  # gzip
        import gzip

        return gzip.decompress(data)
    return data  # already an uncompressed tar


# --------------------------------------------------------------------------- #
# Source acquisition
# --------------------------------------------------------------------------- #


def acquire_source(mk: Makefile, workdir: Path, args: argparse.Namespace) -> Path | None:
    """Populate ${WRKSRC} for a USE_GITHUB port; return None for an embedded-files port."""
    if not _truthy(mk.get("USE_GITHUB")):
        return None

    wrksrc = Path(mk.get("WRKSRC"))
    wrksrc.parent.mkdir(parents=True, exist_ok=True)

    if args.local_src:
        _copy_local_src(args, wrksrc)
        return wrksrc

    account = mk.get("GH_ACCOUNT")
    project = mk.get("GH_PROJECT")
    tagname = args.gh_tagname or mk.get("GH_TAGNAME")
    url = f"https://codeload.github.com/{account}/{project}/tar.gz/{tagname}"
    sys.stderr.write(f"==> source: fetching {url}\n")
    tgz = workdir / "src.tar.gz"
    _download(url, tgz)
    extract_root = workdir / "gh-extract"
    extract_root.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tgz, "r:gz") as tf:
        _safe_extract(tf, extract_root)
    tops = [p for p in extract_root.iterdir() if p.is_dir()]
    if len(tops) != 1:
        raise BuildError(f"unexpected GitHub tarball layout: {[p.name for p in tops]}")
    fetched_src = tops[0] / "src"
    if not fetched_src.is_dir():
        raise BuildError(f"fetched tarball has no src/ dir under {tops[0].name}")
    shutil.copytree(fetched_src, wrksrc, dirs_exist_ok=True)
    args._source_tree = tops[0]
    return wrksrc


def _copy_local_src(args: argparse.Namespace, wrksrc: Path) -> None:
    """Copy --local-src's src/ tree (or the attested snapshot of it) into ``wrksrc``; record the source tree."""
    local = Path(getattr(args, "_source_snapshot", args.local_src)).resolve()
    src_root = local / "src" if (local / "src").is_dir() else local
    if not (src_root / "usr").is_dir():
        raise BuildError(
            f"--local-src {local} does not look like a pfBlockerNG checkout (expected a src/ tree containing usr/)"
        )
    # Copy into WRKSRC so post-extract's sed/mv never mutate the working tree.
    shutil.copytree(
        src_root,
        wrksrc,
        dirs_exist_ok=True,
        ignore=shutil.ignore_patterns(".DS_Store", "*.pyc", "__pycache__"),
    )
    sys.stderr.write(f"==> source: local working tree {src_root}\n")
    args._source_tree = local


# The tracked top-level dir holding the one Go module build-pfb-dns.py builds from (go/go.mod, #4303).
_GO_MODULE = Path("go")
_PFB_DNS_HELPER = Path(__file__).resolve().with_name("build-pfb-dns.py")
_PKG_DIR = "pkg/pfblockerng"
_CORE_DIR = "core"  # pkg/pfblockerng/core: pfb-core's bin/<target>/, or bin/ alone in a one-architecture package
# The Go target that builds pfb-core for each package ABI word (#4322); pfb_pkg.ARCH_TRIPLETS names the same CPUs.
_GO_TARGETS = {"amd64": "freebsd-amd64", "aarch64": "freebsd-arm64"}


def _run_pfb_dns_helper(
    source_tree: Path,
    out_dir: Path,
    freebsd_major: str,
    pkgversion: str,
    modules_txt: Path | None = None,
    target: str | None = None,
) -> dict[str, Any]:
    """Run this checkout's build-pfb-dns.py (never the source's) on the acquired source; returns its record."""
    argv = [
        sys.executable,
        str(_PFB_DNS_HELPER),
        "--source-root", str(source_tree),
        "--out-dir", str(out_dir),
        "--freebsd-major", freebsd_major,
        "--package-version", pkgversion,
    ]  # fmt: skip
    if modules_txt is not None:
        argv += ["--modules-txt", str(modules_txt)]
    if target is not None:
        argv += ["--target", target]
    result = subprocess.run(argv, stdout=subprocess.PIPE, text=True, check=False)  # stderr streams through
    if result.returncode != 0:
        raise BuildError("pfB-DNS cross-build failed")
    record: dict[str, Any] = json.loads(result.stdout)
    return record


def stage_pfb_dns(
    recipe: Recipe,
    pkg_dir: Path,
    source_tree: Path | None,
    workdir: Path,
    freebsd_major: str,
    pkgversion: str,
    target: str | None = None,
) -> None:
    """Cross-build the one Go module from the acquired source and stage its binaries under ``pkg_dir``.

    Both pfb-core binaries (which host pfB-DNS and the CrowdSec bouncer since #4303) are staged under core/bin
    (issue #3841).

    For a port whose recipe has no `do-build` (it builds and installs nothing of pfB-DNS itself). The
    package stays NO_ARCH and every architecture's binary ships under core/bin/<target>/, the layout of a release
    line's own runtime (release lines build from their own branch, #4322). With ``target``
    (a one-architecture nightly, #4322), only that binary is built and it lands at core/bin/pfb-core. The
    binaries are built here, never read from the source, so a tree that already carries a bin/ fails.
    A port that installs no pfblockerng package dir, or a legacy source without the Go module, gets none.
    The leg's ``freebsd_major`` goes to the helper, which refuses a binary linked for a newer FreeBSD,
    and ``pkgversion`` too, which pfb-core answers as its version (#4978).
    """
    core_bin = pkg_dir / _CORE_DIR / "bin"
    if core_bin.exists():
        raise BuildError(
            f"the source ships {core_bin.relative_to(recipe.stagedir)}: "
            "pfb-core binaries are built by the package builder, never committed"
        )
    if source_tree is None or not pkg_dir.is_dir():
        return
    record = _run_pfb_dns_helper(source_tree, workdir, freebsd_major, pkgversion, target=target)
    for key in ("pfb_core", "pfb_outpost"):  # #4303: pfb-outpost, which owns the API socket and runs Core, beside it
        for built_target, built in record[key].items():
            recipe._cmd_install_script([built["path"], f"{core_bin if target else core_bin / built_target}/"])


# The one `do-build` line of the go recipe (FreeBSD-ports), flag for flag: the helper that runs is the
# builder's trusted copy, so only --out-dir and --modules-txt are read from it, and only as make
# variables and path characters (a `;`, `&&` or space would be a second command or argument in `make`).
_DO_BUILD_LINE = re.compile(
    r"\(cd \$\{WRKSRC:H\} && \$\{SETENVI\} \$\{WRK_ENV\} \$\{GO_ENV\} \$\{PYTHON_CMD\} scripts/build-pfb-dns\.py "
    r"--source-root \. --out-dir (?P<out>[\w${}:./-]+) --go \$\{GO_CMD\} --vendored "
    r"(?:--modules-txt (?P<modules>[\w${}:./-]+) )?--freebsd-major \$\{OSREL:R\}\)"
)
_VENDOR_PREFIX = "../go/vendor/"
# Go's three pseudo-version forms: vX.0.0-<ts>-<rev>, vX.Y.Z-0.<ts>-<rev>, vX.Y.Z-pre.0.<ts>-<rev> (any rev).
_PSEUDO_VERSION = re.compile(r"^v\d+\.(?:0\.0-|\d+\.\d+-(?:[^+]*\.)?0\.)\d{14}-[0-9A-Za-z]+(?:\+.*)?$")
# Owner decision (#3511/#3779): the only modules GL_TUPLE may supply (their `go-import` is gitlab.com/cznic/<project>)
# and the modules of the vendor/ whose untagged pseudo-version a GH_TUPLE may name (by revision); owner
# decision 2026-11-24 (#4036) adds github.com/zeebo/xxh3 (at a tag since #4620), and #4033's
# go4.org/netipx, once Core's own vendor/, joins them with the one module (#4303); go.starlark.net (owner, 2026-12-02,
# #4365) runs .star list scripts; github.com/google/nftables (owner, #5115) fills the nftables Outpost's sets, at an
# untagged commit as its last release lacks fixes the Outpost needs.
# Widening either is an owner call. Only the vendor/ destination names the module: a vanity path needs no table.
_GITLAB_MODULE_HOSTS = frozenset({"modernc.org"})  # first path element of a module GL_TUPLE may fetch
_PSEUDO_VERSION_MODULES = frozenset(
    {
        "github.com/google/nftables",
        "github.com/remyoudompheng/bigfft",
        "github.com/zeebo/xxh3",
        "go.starlark.net",
        "go4.org/netipx",
    }
)
_GITLAB_SITE = "https://gitlab.com:"
_COMMIT = re.compile(r"[0-9a-f]{40}")
_REVISION = re.compile(r"[0-9a-f]{12}")


def _names_revision(pseudo_version: str, tag: str) -> bool:
    """Whether ``tag`` is the 12-hex revision a pseudo-version ends in, or a full commit starting with it."""
    revision = pseudo_version.partition("+")[0].rsplit("-", 1)[1]
    accepted = tag == revision or (_COMMIT.fullmatch(tag) and tag.startswith(revision))
    return bool(_REVISION.fullmatch(revision) and accepted)


def _parse_do_build(mk: Makefile) -> tuple[Path, Path | None]:
    """The (--out-dir, --modules-txt) of the port's do-build, which must be exactly the line this builder emulates."""
    lines = [line for line in (line.strip().lstrip("@-").strip() for line in mk.recipes["do-build"]) if line]
    match = _DO_BUILD_LINE.fullmatch(lines[0]) if len(lines) == 1 else None
    if match is None:
        raise BuildError(
            "unsupported do-build: the only recipe this builder follows is the single "
            "`(cd ${WRKSRC:H} && ... scripts/build-pfb-dns.py ...)` line; "
            f"teach build-pkg-portable.py (got {lines!r})"
        )
    wrkdir = Path(os.path.normpath(mk.get("WRKDIR")))
    out_dir = Path(os.path.normpath(mk.expand(match["out"])))
    if not out_dir.is_relative_to(wrkdir):
        raise BuildError(f"unsupported do-build: --out-dir {out_dir} is not under ${{WRKDIR}} ({wrkdir})")
    return out_dir, Path(mk.expand(match["modules"])) if match["modules"] else None


def _read_modules_txt(path: Path | None) -> str:
    if path is None:
        return ""
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise BuildError(f"cannot read the recipe's modules.txt {path}: {exc}") from None


def _check_gh_tuple_parity(mk: Makefile, modules_txt: Path | None) -> None:
    """GH_TUPLE and GL_TUPLE (what the port unpacks into go/vendor/) must name exactly the modules of modules.txt.

    GH_TUPLE names a tag, so the versions agree; a GL_TUPLE commit cannot be checked against a tag offline, so only its
    shape is and the module counts at the version modules.txt lists. An allowlisted pseudo-version module is named by
    the revision its version ends in.
    """
    listed: dict[str, str] = {}
    for line in _read_modules_txt(modules_txt).splitlines():
        if not line.startswith("# "):
            continue
        fields = line[2:].split()
        if len(fields) != 2:  # also every `# path version => replacement` line: no tuple entry can supply it
            raise BuildError(f"{modules_txt}: unsupported module line {line!r}")
        if _PSEUDO_VERSION.search(fields[1]) and fields[0] not in _PSEUDO_VERSION_MODULES:
            raise BuildError(f"{modules_txt}: {fields[1]} is a pseudo-version, which no GH_TUPLE tag can name")
        if fields[0] in listed:
            raise BuildError(f"{modules_txt}: {fields[0]} is listed twice ({listed[fields[0]]} and {fields[1]})")
        listed[fields[0]] = fields[1]
    unpacked: dict[tuple[str, str], str] = {}  # (path, version) -> the variable that unpacks it
    for variable in ("GH_TUPLE", "GL_TUPLE"):
        try:
            entries = shlex.split(mk.get(variable))
        except ValueError as exc:
            raise BuildError(f"{variable} is not a list of words ({exc})") from None
        for entry in entries:
            parts = entry.removeprefix(_GITLAB_SITE if variable == "GL_TUPLE" else "").split(":", 3)
            if len(parts) != 4:
                raise BuildError(f"{variable} entry {entry!r} is not account:project:tag:group/subdir")
            _group, _, subdir = parts[3].partition("/")
            if not subdir.startswith(_VENDOR_PREFIX):
                raise BuildError(
                    f"{variable} entry {entry!r} does not unpack under {_VENDOR_PREFIX} (the module's vendor/)"
                )
            path, tag = subdir[len(_VENDOR_PREFIX) :], parts[2]
            if variable == "GL_TUPLE":
                if not _COMMIT.fullmatch(tag):
                    raise BuildError(f"GL_TUPLE entry {entry!r} does not name a 40-hex lowercase commit")
                host, _, rest = path.partition("/")
                if host not in _GITLAB_MODULE_HOSTS or not rest:
                    hosts = " or ".join(sorted(_GITLAB_MODULE_HOSTS))
                    raise BuildError(f"GL_TUPLE entry {entry!r} is not a {hosts} module")
                if path not in listed:
                    raise BuildError(f"GL_TUPLE entry {entry!r} names {path}, which modules.txt does not list")
                tag = listed[path]
            elif path in _PSEUDO_VERSION_MODULES and _PSEUDO_VERSION.search(listed.get(path, "")):
                if not _names_revision(listed[path], tag):
                    raise BuildError(f"GH_TUPLE entry {entry!r} is not the revision of {path} {listed[path]}")
                tag = listed[path]
            unpacked[path, tag] = variable
    modules = set(listed.items())
    if unpacked.keys() != modules:
        differences = [f"{unpacked[key]} only: {key[0]} {key[1]}" for key in sorted(unpacked.keys() - modules)]
        differences += [f"modules.txt only: {path} {version}" for path, version in sorted(modules - unpacked.keys())]
        raise BuildError("GH_TUPLE/GL_TUPLE and the recipe's modules.txt disagree:\n  " + "\n  ".join(differences))


def _refuse_committed_binaries(wrksrc: Path) -> None:
    patterns = ("dns_proxy/bin", f"pfblockerng/{_CORE_DIR}/bin")
    found = next((hit for pattern in patterns for hit in wrksrc.rglob(pattern)), None)
    if found is not None:
        raise BuildError(
            f"the source ships {found.relative_to(wrksrc)}: "
            "pfB-DNS and pfb-core binaries are built by the package builder, never committed"
        )


def run_do_build(mk: Makefile, source_tree: Path | None, freebsd_major: str, pkgversion: str) -> None:
    """Emulate the go recipe's `do-build`: build pfb-dns into its ${WRKDIR}/pfb-dns, as `make` would.

    The recipe runs the source's `build-pfb-dns.py --vendored` over GH_TUPLE's vendor tree; here the
    builder's own copy builds the same module from go.mod, and the shared checks (modules.txt, the
    leg's FreeBSD, the ELF facts) hold either way. The recipe's tuples must agree with modules.txt first.
    pfb-core is given ``pkgversion``, which the recipe's own line does not pass yet (#4978).
    """
    out_dir, modules_txt = _parse_do_build(mk)
    _check_gh_tuple_parity(mk, modules_txt)
    if source_tree is None or not (source_tree / _GO_MODULE / "go.mod").is_file():
        raise BuildError(
            f"this FreeBSD-ports recipe builds pfb-dns, but the source has no {_GO_MODULE}/go.mod "
            "(it predates the one Go module, #4303): rebase onto a commit that carries it"
        )
    record = _run_pfb_dns_helper(source_tree, out_dir, freebsd_major, pkgversion, modules_txt)
    if modules_txt is None and record.get("modules_txt_sha256") is not None:
        raise BuildError(
            "the source vendors modules, but the recipe's do-build names no --modules-txt: "
            "the port cannot supply them, and real `make` would fail in `go build -mod=vendor`"
        )


def _download(url: str, dest: Path) -> None:
    try:
        with _urlopen(url) as r, open(dest, "wb") as f:
            shutil.copyfileobj(r, f)
    except OSError as e:
        raise BuildError(f"failed to fetch {url}: {e}") from None


def _urlopen(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": "build-pkg-portable"})
    return urllib.request.urlopen(req)


def _safe_extract(tf: tarfile.TarFile, dest: Path) -> None:
    # Use the stdlib 'data' filter (PEP 706, Python 3.11.4+): it rejects absolute
    # paths, parent-dir traversal, AND symlinks/hardlinks that escape dest — the
    # link-based escapes a manual path-prefix check (str.startswith) silently lets
    # through.
    try:
        tf.extractall(dest, filter="data")
    except tarfile.FilterError as e:
        raise BuildError(f"unsafe member in fetched tarball: {e}") from None


# --------------------------------------------------------------------------- #
# Scripts (pkg-install / pkg-deinstall -> manifest scripts)
# --------------------------------------------------------------------------- #

# How ports' SUB_FILES script names map to libpkg manifest script keys. pfSense's
# pkg-install checks $2 (PRE-INSTALL/POST-INSTALL) -> the combined `install`
# script libpkg runs at both phases; likewise pkg-deinstall -> `deinstall`.
_SCRIPT_KEYS = {
    "pkg-install": "install",
    "pkg-deinstall": "deinstall",
    "pkg-pre-install": "pre-install",
    "pkg-post-install": "post-install",
    "pkg-pre-deinstall": "pre-deinstall",
    "pkg-post-deinstall": "post-deinstall",
}


def build_scripts(mk: Makefile, filesdir: Path) -> dict[str, str]:
    sub_files = mk.get("SUB_FILES").split()
    sub_list = _parse_sub_list(mk)
    scripts: dict[str, str] = {}
    for name in sub_files:
        key = _SCRIPT_KEYS.get(name)
        if key is None:
            # A real `make package` would process it (e.g. pkg-message -> the
            # +DISPLAY message, pkg-*.lua -> lua_scripts) — shipping without it
            # would be a silently incomplete package.
            raise BuildError(
                f"SUB_FILES names {name!r}, which is not a pkg script this tool models "
                f"(known: {', '.join(sorted(_SCRIPT_KEYS))}) — teach build-pkg-portable.py"
            )
        src = filesdir / f"{name}.in"
        if not src.is_file():
            raise BuildError(f"SUB_FILES references {name} but {src} is missing")
        body = src.read_text()
        body = _sub_tokens(body, sub_list)
        if "%%" in body:
            bad = next(ln for ln in body.splitlines() if "%%" in ln)
            raise BuildError(f"unresolved %%token%% in {name}.in after SUB_LIST substitution: {bad.strip()!r}")
        # pkg create embeds the script without its trailing newline.
        scripts[key] = body.rstrip("\n")
    return scripts


def _parse_sub_list(mk: Makefile) -> dict[str, str]:
    # The framework seeds SUB_LIST with PREFIX/LOCALBASE/DATADIR plus DOCSDIR/
    # EXAMPLESDIR/WWWDIR/ETCDIR (bsd.port.mk); the dir values are seeded in
    # seed_vars. PORTNAME/PORTVERSION ride along for the pfSense scripts.
    sub: dict[str, str] = {
        "PREFIX": mk.get("PREFIX"),
        "LOCALBASE": mk.get("LOCALBASE"),
        "DATADIR": mk.get("DATADIR"),
        "DOCSDIR": mk.get("DOCSDIR"),
        "EXAMPLESDIR": mk.get("EXAMPLESDIR"),
        "WWWDIR": mk.get("WWWDIR"),
        "ETCDIR": mk.get("ETCDIR"),
        "PORTNAME": mk.get("PORTNAME"),
        "PORTVERSION": mk.get("PORTVERSION"),
    }
    for tok in mk.get("SUB_LIST").split():
        if "=" in tok:
            k, _, v = tok.partition("=")
            sub[k] = mk.expand(v)
    return sub


# --------------------------------------------------------------------------- #
# Manifest + archive emission
# --------------------------------------------------------------------------- #


def make_manifest(b: Build, *, compact: bool) -> dict:
    m: dict = {
        "name": b.portname,
        "origin": b.origin,
        "version": b.pkgversion,
        "comment": b.comment,
        "maintainer": b.maintainer,
        "www": b.www,
        "abi": b.abi,
        "arch": b.arch,
        "prefix": b.prefix,
        "flatsize": sum(f.src_in_stage.stat().st_size for f in b.files),
        "licenselogic": "single" if len(b.licenses) <= 1 else "and",
        "licenses": b.licenses,
        "desc": b.desc,
        "categories": b.categories,
    }
    if b.deps:
        m["deps"] = {d.name: {"origin": d.origin, "version": d.version} for d in sorted(b.deps, key=lambda d: d.name)}
    # annotations appear in BOTH manifests (real `make package` emits at least
    # {"FreeBSD_version": <__FreeBSD_version of the build host>}).
    if b.annotations:
        m["annotations"] = b.annotations
    # A recipe CONFLICTS line deliberately does NOT surface here (issue #2259):
    # real `make package` never embeds it (Netgate's 2.8.1 catalog has zero
    # `conflicts` keys), and guest libpkg dies registering a conflict against a
    # not-installed package (NOT NULL pkg_conflicts.conflict_id). Channel
    # exclusivity rides pkg's file-path conflict detection instead.
    if compact:
        return m
    # `fflags: 0` matches `pkg create` (no file flags set). mtime is the staged file's
    # own mtime, as real pkg records it: it lands on the installed file, so a constant
    # would freeze every asset at that instant. Epoch 0 in particular breaks HTTP cache
    # invalidation for the shipped web assets — `Last-Modified: Thu, 01 Jan 1970` buys a
    # multi-year heuristic freshness window, and `filemtime()` cache-busters render a
    # constant `?v=0` for every release (issue #1845).
    m["files"] = {}
    for f in sorted(b.files, key=lambda x: x.install_path):
        digest = _sha256(f.src_in_stage)
        m["files"][f.install_path] = {
            "sum": f"1${digest}",
            "uname": "root",
            "gname": "wheel",
            "perm": f.perm,
            "fflags": 0,
            "mtime": _staged_mtime(f),
        }
    if b.directories:
        m["directories"] = {
            d: {"uname": "root", "gname": "wheel", "perm": "0755", "fflags": 0}
            for d in sorted(b.directories, key=len, reverse=True)
        }
    if b.scripts:
        m["scripts"] = b.scripts
    return m


# The ustar mtime field holds 11 octal digits plus a terminator, unsigned — anything
# outside this range surfaces as tarfile's "overflow in number field" from inside the
# writer, long after the manifest is built.
_USTAR_MAX_MTIME = 0o77777777777


def _staged_mtime(f: StagedFile) -> int:
    """The mtime pkg records and installs: the staged file's own, whole seconds.

    Staging preserves the source file's mtime, so the value travels from the source tree
    rather than the build clock and identical inputs still build to identical bytes.
    `SOURCE_DATE_EPOCH` overrides it outright for callers that want one fixed stamp.
    """
    raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if raw:
        try:
            epoch = int(raw)
        except ValueError:
            raise BuildError(f"SOURCE_DATE_EPOCH must be an integer of seconds, got {raw!r}") from None
        return _checked_mtime(epoch, "SOURCE_DATE_EPOCH")
    return _checked_mtime(int(f.src_in_stage.stat().st_mtime), f"mtime of {f.install_path}")


def _checked_mtime(value: int, what: str) -> int:
    """Reject an mtime the archive format cannot carry, wherever it came from."""
    if not 0 <= value <= _USTAR_MAX_MTIME:
        raise BuildError(f"{what} must be between 0 and {_USTAR_MAX_MTIME}, got {value}")
    return value


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _ucl_dump(manifest: dict) -> bytes:
    # libpkg reads UCL; JSON is valid UCL. Compact, stable key order.
    return json.dumps(manifest, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"


def write_pkg(b: Build, out_path: Path, compression: str) -> None:
    compact = _ucl_dump(make_manifest(b, compact=True))
    full = _ucl_dump(make_manifest(b, compact=False))

    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        _add_meta(tf, "+COMPACT_MANIFEST", compact)
        _add_meta(tf, "+MANIFEST", full)
        for f in sorted(b.files, key=lambda x: x.install_path):
            ti = tarfile.TarInfo(name=f.install_path)  # leading-slash, as libpkg stores
            data = f.src_in_stage.read_bytes()
            ti.size = len(data)
            ti.mode = int(f.perm, 8)
            ti.uid = ti.gid = 0
            ti.uname, ti.gname = "root", "wheel"
            ti.mtime = _staged_mtime(f)
            ti.type = tarfile.REGTYPE
            tf.addfile(ti, io.BytesIO(data))
    tar_bytes = raw.getvalue()

    if compression == "xz":
        import lzma

        out_path.write_bytes(lzma.compress(tar_bytes, preset=6))
    else:
        out_path.write_bytes(
            zstd_compress(
                tar_bytes,
                BuildError,
                "zstd compression needs the `zstd` binary or the python `zstandard` "
                "module (brew install zstd / apt install zstd), or pass --compression xz",
            )
        )


def _install_output_no_clobber(temp_path: Path, final_path: Path) -> None:
    """Install a validated package atomically without following or replacing a target."""
    try:
        mode = final_path.lstat().st_mode
    except FileNotFoundError:
        try:
            os.link(temp_path, final_path)
        except FileExistsError:
            return _install_output_no_clobber(temp_path, final_path)
        temp_path.unlink()
        return
    if not stat.S_ISREG(mode):
        raise BuildError(f"output path exists and is not a regular file: {final_path}")
    if final_path.read_bytes() == temp_path.read_bytes():
        temp_path.unlink()
        return
    raise BuildError(f"output path already contains different bytes: {final_path}")


def _reject_symlink_components(path: Path) -> None:
    absolute = path.absolute()
    current = Path(absolute.anchor)
    for component in absolute.parts[1:]:
        current /= component
        try:
            mode = current.lstat().st_mode
        except (FileNotFoundError, NotADirectoryError):
            break
        if stat.S_ISLNK(mode):
            trusted_aliases = {
                Path("/tmp"): Path("/private/tmp"),
                Path("/var"): Path("/private/var"),
            }
            if current in trusted_aliases and current.resolve() == trusted_aliases[current]:
                continue
            raise BuildError(f"output path component must not be a symlink: {current}")


def _add_meta(tf: tarfile.TarFile, name: str, data: bytes) -> None:
    ti = tarfile.TarInfo(name=name)
    ti.size = len(data)
    ti.mode = 0o644
    ti.uid = ti.gid = 0
    ti.uname, ti.gname = "root", "wheel"
    ti.mtime = 0
    tf.addfile(ti, io.BytesIO(data))


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #


def _truthy(v: str) -> bool:
    return v.strip().lower() in ("yes", "true", "1", "on")


def _ask_or_die(flag: str, question: str, examples: str) -> str:
    """Honour 'if not provided, ask': prompt on a TTY, else fail telling the user
    to pass the flag. Never guesses a version."""
    if sys.stdin.isatty() and sys.stderr.isatty():
        sys.stderr.write(f"{question}\n  ({examples})\n{flag} = ")
        sys.stderr.flush()
        ans = sys.stdin.readline().strip()
        if ans:
            return ans
    raise BuildError(f"{flag} not provided and no value to ask for — pass {flag}. {examples}")


def abi_to_arch(abi: str) -> str:
    # FreeBSD:15:amd64 -> freebsd:15:x86:64  (the manifest's `arch` triplet).
    cpu_map = {
        "amd64": "x86:64",
        "i386": "x86:32",
        "aarch64": "aarch64:64",
        # Triplets per machine_arch_translation[] in libpkg/pkg_abi.c.
        "armv7": "armv7:32:el:eabi:hardfp",
        "powerpc64": "powerpc:64:eb",
        "powerpc64le": "powerpc:64:el",
    }
    parts = abi.split(":")
    if len(parts) != 3:
        raise BuildError(f"--abi must look like FreeBSD:15:amd64, got {abi!r}")
    _os, major, cpu = parts
    return f"{_os.lower()}:{major}:{cpu_map.get(cpu, cpu)}"


def compute_pkgversion(mk: Makefile) -> str:
    ver = mk.get("PORTVERSION") or mk.get("DISTVERSION")
    # bsd.port.mk: PKGVERSION = ${PORTVERSION:C/[-_,]/./g}… — the framework maps
    # '-'/'_'/',' in PORTVERSION to '.' before appending revision/epoch.
    ver = re.sub(r"[-_,]", ".", ver)
    rev = mk.get("PORTREVISION").strip()
    epoch = mk.get("PORTEPOCH").strip()
    if rev and rev != "0":
        ver += f"_{rev}"
    if epoch and epoch != "0":
        ver += f",{epoch}"
    return ver


def validate_pkgversion(ver: str) -> str:
    """Validate an explicit `--pkgversion` override.

    `pkg` orders versions component-wise on `.`/`_`/`,`. Nightly carries a UTC
    timestamp plus source SHA; channel-specific callers apply
    that grammar before building. A `-` is the pkg name/version separator
    (`<name>-<version>.pkg`), so it MUST NOT appear in the version — the commit /
    pretty string rides the annotation + comment.
    """
    ver = ver.strip()
    if not ver:
        raise BuildError("--pkgversion was empty")
    if "-" in ver:
        raise BuildError(f"--pkgversion must not contain '-' (the pkg name/version separator): {ver!r}")
    return ver


def parse_annotations(items: list[str]) -> dict[str, str]:
    """Parse repeatable `--annotate K=V` items into an ordered {K: V} dict.

    Each item is `K=V` (V may itself contain `=`); a later K wins. Used to MERGE
    into the manifest `annotations` and to append `K=V` tokens to `comment`.
    """
    out: dict[str, str] = {}
    for item in items:
        key, sep, value = item.partition("=")
        key = key.strip()
        if not sep or not key:
            raise BuildError(f"--annotate must be K=V (got {item!r})")
        out[key] = value.strip()
    return out


def seed_vars(portdir: Path, workdir: Path, py_flavor: str) -> dict[str, str]:
    prefix = "/usr/local"
    stagedir = str(workdir / "stage")
    py_prefix = f"{py_flavor}-" if py_flavor else ""
    return {
        "PREFIX": prefix,
        "LOCALBASE": prefix,
        "DATADIR": "${PREFIX}/share/${PORTNAME}",
        # Framework dir defaults the SUB_LIST seeds reference (bsd.port.mk).
        "DOCSDIR": "${PREFIX}/share/doc/${PORTNAME}",
        "EXAMPLESDIR": "${PREFIX}/share/examples/${PORTNAME}",
        "WWWDIR": "${PREFIX}/www/${PORTNAME}",
        "ETCDIR": "${PREFIX}/etc/${PORTNAME}",
        "FILESDIR": str(portdir / "files"),
        "WRKDIR": str(workdir / "work"),
        "WRKSRC": "${WRKDIR}/${DISTNAME}",
        "DISTNAME": "${PORTNAME}-${DISTVERSION}",
        "DISTVERSION": "${PORTVERSION}",
        "STAGEDIR": stagedir,
        "PORTREVISION": "0",
        "PORTEPOCH": "0",
        "PYTHON_PKGNAMEPREFIX": py_prefix,
        "PY_FLAVOR": py_flavor,
        "PYTHON_SUFFIX": py_flavor[2:] if py_flavor.startswith("py") else py_flavor,
        "PYTHON_CMD": "python3",
    }


_CHANNEL_PORT_SUB = {
    "stable": "pfSense-pkg-pfBlockerNG",
    "testing": "pfSense-pkg-pfBlockerNG-testing",
    "edge": "pfSense-pkg-pfBlockerNG-edge",
    "nightly": "pfSense-pkg-pfBlockerNG-nightly",
}


def _git_probe(path: Path, *args: str) -> str:
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_SYSTEM"] = os.devnull
    try:
        result = subprocess.run(
            ["git", "-C", str(path), *args],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        detail = exc.stderr.strip() if isinstance(exc, subprocess.CalledProcessError) else str(exc)
        raise BuildError(f"git probe failed for {path}: {detail}") from None
    return result.stdout.strip()


def _reject_index_overrides(path: Path, label: str) -> None:
    for entry in _git_probe(path, "ls-files", "-v", "-z").split("\0"):
        if len(entry) < 3 or entry[1] != " ":
            continue
        marker, relative = entry[0], entry[2:]
        if marker.islower():
            raise BuildError(f"{label} checkout has assume-unchanged path: {relative}")
        if marker == "S" and (path / relative).exists():
            raise BuildError(f"{label} checkout has materialized skip-worktree path: {relative}")


def _reject_payload_symlinks(payload_root: Path, label: str) -> None:
    payload_root = payload_root.absolute()
    for root, dirs, files in os.walk(payload_root, followlinks=False):
        for name in (*dirs, *files):
            link = Path(root) / name
            if not link.is_symlink():
                continue
            relative = link.relative_to(payload_root)
            raise BuildError(f"{label} checkout payload symlink is not allowed: {relative}")


def _attest_checkout(
    path: Path,
    expected_sha: str,
    label: str,
    *,
    source_tag: str | None = None,
    payload_root: Path | None = None,
) -> None:
    path = path.resolve()
    if not (path / ".git").exists():
        raise BuildError(f"{label} checkout is missing .git: {path}")
    _reject_index_overrides(path, label)
    status = _git_probe(path, "status", "--porcelain", "--untracked-files=all")
    if status:
        raise BuildError(f"{label} checkout is dirty: {path}")
    head = _git_probe(path, "rev-parse", "HEAD")
    if head != expected_sha:
        raise BuildError(f"{label} checkout HEAD {head!r} does not match record {expected_sha!r}")
    if source_tag is not None:
        try:
            tag_sha = _git_probe(path, "rev-parse", "--verify", f"refs/tags/{source_tag}^{{commit}}")
        except BuildError:
            raise BuildError(f"{label} checkout is missing source tag {source_tag!r}") from None
        if tag_sha != expected_sha:
            raise BuildError(f"{label} source tag {source_tag!r} resolves to {tag_sha!r}, not {expected_sha!r}")
    if payload_root is not None:
        try:
            if stat.S_ISLNK(payload_root.lstat().st_mode):
                raise BuildError(f"{label} checkout payload root must not be a symlink: {payload_root}")
        except FileNotFoundError:
            raise BuildError(f"{label} checkout payload root is missing: {payload_root}") from None
        payload_target = payload_root.resolve(strict=False)
        if not payload_target.is_relative_to(path):
            raise BuildError(f"{label} checkout payload root escapes source tree: {payload_root}")
        _reject_payload_symlinks(payload_root, label)


def _snapshot_checkout(
    path: Path, commit: str, dest: Path, payload_root: Path | None = None, extra_roots: tuple[Path, ...] = ()
) -> Path:
    """Materialize tracked source bytes from an attested Git object."""
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_SYSTEM"] = os.devnull
    command = ["git", "-C", str(path), "archive", "--format=tar", commit]
    for root in (payload_root, *extra_roots):
        if root is None:
            continue
        try:
            command.append(str(root.relative_to(path)))
        except ValueError:
            raise BuildError(f"source snapshot payload root escapes checkout: {root}") from None
    try:
        result = subprocess.run(
            command,
            env=env,
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        detail = (
            exc.stderr.decode("utf-8", "replace").strip()
            if isinstance(exc, subprocess.CalledProcessError)
            else str(exc)
        )
        raise BuildError(f"git snapshot failed for {path}: {detail}") from None
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(result.stdout), mode="r:") as tf:
        _safe_extract(tf, dest)
    _reject_payload_symlinks(dest, "source snapshot")
    return dest


def _validate_nightly_version(version: str) -> str:
    version = validate_pkgversion(version)
    try:
        return validate_nightly_version(version)
    except ValueError as exc:
        raise BuildError(str(exc)) from None


def _record_annotation(record: dict[str, object]) -> str:
    return json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def print_build_origins(args: argparse.Namespace) -> int:
    """Print (one per line) every ports-tree origin dir the build will read for
    the given --channel / --php / --py-flavor, then exit 0.  Does NOT build.

    The set is: the pfBlockerNG port's own origin; every DEPENDS origin from its
    Makefile; ``lang/python{pyv}`` and ``lang/php{phpv}``; and each php extension's
    origin resolved via ``_glob_origin`` (filesystem first, git ls-files fallback
    for blobless/sparse clones).

    Requires only the pfBlockerNG port Makefile to be present — dep dirs need not
    be checked out.
    """
    ports_root = Path(args.ports).resolve()
    if args.port_dir:
        portdir = Path(args.port_dir).resolve()
    else:
        portdir = ports_root / "net" / _CHANNEL_PORT_SUB[args.channel]
    makefile = portdir / "Makefile"
    if not makefile.is_file():
        sys.stderr.write(f"build-pkg-portable: port Makefile not found: {makefile}\n")
        return 1

    # Minimal seed — no workdir, no stage, no WRKSRC expansion needed.
    seed: dict[str, str] = {
        "PREFIX": "/usr/local",
        "LOCALBASE": "/usr/local",
        "DATADIR": "${PREFIX}/share/${PORTNAME}",
        "FILESDIR": str(portdir / "files"),
        "PORTREVISION": "0",
        "PORTEPOCH": "0",
    }
    py_flavor = args.py_flavor or ""
    if py_flavor:
        seed["PYTHON_PKGNAMEPREFIX"] = f"{py_flavor}-"
        seed["PY_FLAVOR"] = py_flavor
    mk = Makefile(makefile, seed)

    origins: set[str] = set()

    # 1. The pfBlockerNG port's own origin.
    categories = mk.get("CATEGORIES").split()
    portname = mk.get("PORTNAME")
    if categories and portname:
        origins.add(f"{categories[0]}/{portname}")

    # 2. Every RUN_DEPENDS / LIB_DEPENDS origin (strip @flavor).
    for var in ("LIB_DEPENDS", "RUN_DEPENDS"):
        for ent in mk.get(var).split():
            _, _, origin_spec = ent.partition(":")
            if origin_spec:
                origin, _, _ = origin_spec.partition("@")
                if origin:
                    origins.add(origin)

    # 3. USES-injected lang ports.
    uses_bases = {u.split(":")[0] for u in mk.get("USES").split()}
    if "python" in uses_bases and py_flavor:
        pyv = py_flavor[2:] if py_flavor.startswith("py") else py_flavor
        origins.add(f"lang/python{pyv}")
    if "php" in uses_bases:
        php_ver = args.php or ""
        if php_ver:
            phpv = php_ver.replace(".", "")
            origins.add(f"lang/php{phpv}")
            # 4. Each php extension's category-qualified origin.
            for tok in mk.get("USE_PHP").split():
                ext = tok.split(":")[0]
                origin = _glob_origin(ports_root, f"php{phpv}-{ext}")
                origins.add(origin if origin else f"lang/php{phpv}-{ext}")

    for o in sorted(origins):
        print(o)
    return 0


def print_deps(args: argparse.Namespace, *, from_packaging: bool) -> int:
    """Print ``name origin`` for each dependency the channel's package declares, sorted, without building it.

    A ports recipe is built by its release line's own builder, which records the target's PHP and Python as well.
    """
    if from_packaging:
        definition, _ = _read_packaging_definition(Path(args.local_src).resolve() / _PACKAGING_DEFINITION)
        deps = _packaging_deps(definition, args.php)
    else:
        ports_root = Path(args.ports).resolve()
        portdir = (
            Path(args.port_dir).resolve() if args.port_dir else ports_root / "net" / _CHANNEL_PORT_SUB[args.channel]
        )
        makefile = portdir / "Makefile"
        if not makefile.is_file():
            raise BuildError(f"port Makefile not found: {makefile}")
        seed = seed_vars(portdir, Path("/nonexistent"), args.py_flavor)
        mk = Makefile(makefile, seed)
        deps = resolve_deps(mk, ports_root, seed) + synthesize_uses_deps(mk, ports_root, args.php, seed)
        python = f"python{args.py_flavor.removeprefix('py')}"
        guards = [*_resolve_variant_deps(args.php), (python, f"lang/{python}")]
        deps += [Dep(name, origin, "0") for name, origin in guards]
    for line in sorted({f"{d.name} {d.origin}" for d in deps}):
        print(line)
    return 0


def _load_project_record(args: argparse.Namespace) -> dict[str, object] | None:
    """Load --build-record, refusing the options whose provenance the record carries instead."""
    if not args.build_record:
        return None
    try:
        record = load_build_record(args.build_record)
    except PkgError as exc:
        raise BuildError(str(exc)) from None
    if args.annotate:
        raise BuildError("project builds cannot use --annotate; provenance is carried by --build-record")
    if args.freebsd_version:
        raise BuildError("project builds cannot use --freebsd-version; provenance is carried by --build-record")
    if args.repo_catalogue:
        raise BuildError("project builds cannot use --repo-catalogue; dependency versions are record-bound")
    return record


def _check_project_record(
    args: argparse.Namespace, record: dict[str, object], *, abi: str, py_flavor: str, native_portname: str
) -> tuple[dict[str, object], str, str]:
    """Validate the record against this build; return it with the manifest abi and arch it fixes."""
    try:
        record = validate_build_record(record, abi=abi, php_version=args.php, py_flavor=py_flavor)
    except PkgError as exc:
        raise BuildError(str(exc)) from None
    if "SOURCE_DATE_EPOCH" in os.environ:
        ambient = os.environ["SOURCE_DATE_EPOCH"].strip()
        try:
            ambient_epoch = int(ambient)
        except ValueError:
            raise BuildError("project SOURCE_DATE_EPOCH must match build record source_date_epoch") from None
        if ambient_epoch != record["source_date_epoch"]:
            raise BuildError("project SOURCE_DATE_EPOCH must match build record source_date_epoch")
    row = record["matrix_row"]
    if args.variant != row["variant"]:
        raise BuildError(f"--variant {args.variant!r} does not match record matrix row {row['variant']!r}")
    if record["channel"] != args.channel:
        raise BuildError("build record channel does not match --channel")
    if record["native_recipe_identity"] != native_portname:
        raise BuildError("build record native recipe identity does not match the Makefile PORTNAME")
    cpu = row.get("arch")  # a one-architecture build (#4322); else NO_ARCH
    expected_abi = f"FreeBSD:{row['freebsd_major']}:{cpu or '*'}"
    if cpu and abi != expected_abi:
        raise BuildError(f"--abi {abi} does not match the build record's architecture {cpu!r}")
    expected_arch = abi_to_arch(expected_abi) if cpu else f"freebsd:{row['freebsd_major']}:*"
    if args.arch and args.arch != expected_arch:
        raise BuildError(f"project build requires --arch {expected_arch!r}")
    return record, expected_abi, expected_arch


def _project_pkgversion(args: argparse.Namespace, record: dict[str, object]) -> str:
    if not args.pkgversion:
        raise BuildError("project build requires explicit --pkgversion")
    pkgversion = validate_pkgversion(args.pkgversion)
    if pkgversion != record["canonical_package_version"]:
        raise BuildError("--pkgversion does not match build record canonical_package_version")
    return pkgversion


def _nightly_pkgversion(args: argparse.Namespace) -> str:
    if not args.pkgversion:
        raise BuildError("nightly builds require explicit --pkgversion")
    return _validate_nightly_version(args.pkgversion)


def _snapshot_project_source(args: argparse.Namespace, record: dict[str, object], workdir: Path) -> None:
    """Attest --local-src at the record's commit and snapshot src/, plus go/ and packaging/ when tracked."""
    local_src = Path(args.local_src).resolve()
    source_root = local_src / "src" if (local_src / "src").is_dir() else local_src
    _attest_checkout(
        local_src,
        record["source_sha"],
        "source",
        source_tag=record["source_tag"],
        payload_root=source_root,
    )
    # The Go module and the package definition sit beside src/: snapshot them from the same attested commit.
    tracked = _git_probe(
        local_src, "ls-tree", "--name-only", record["source_sha"], "--", str(_GO_MODULE), str(_PACKAGING_ROOT)
    ).split()
    args._source_snapshot = _snapshot_checkout(
        local_src,
        record["source_sha"],
        workdir / "source-snapshot",
        source_root,
        tuple(local_src / name for name in tracked),
    )


def _stamp_project_mtimes(stagedir: Path, record: dict[str, object]) -> None:
    epoch = _checked_mtime(record["source_date_epoch"], "build record source_date_epoch")
    for staged_file in stagedir.rglob("*"):
        if staged_file.is_file():
            os.utime(staged_file, (epoch, epoch))


def run_build(args: argparse.Namespace) -> Build:
    ports_root = Path(args.ports).resolve()
    if args.build_record:
        portdir = ports_root / "net" / _CHANNEL_PORT_SUB[args.channel]
    elif args.port_dir:
        portdir = Path(args.port_dir).resolve()
    else:
        portdir = ports_root / "net" / _CHANNEL_PORT_SUB[args.channel]
    makefile = portdir / "Makefile"
    if not makefile.is_file():
        raise BuildError(f"port Makefile not found: {makefile}")

    # Version-dependent TARGET facts. These are properties of the target pfSense
    # edition+version, NOT of the --ports checkout: that fork tree is a single
    # snapshot whose default versions (e.g. PHP 8.4) need not match what a given
    # pfSense release ships. So never derive them from the tree — take them
    # explicitly (from the ci-metadata version matrix, supported-versions.json)
    # and ask if missing. docs/misc/pfSense_versions.md mirrors the same facts.
    #
    # Three such facts affect this tool's output: the ABI (manifest abi/arch), the
    # Python flavor (the py3xx- dependency names), and the PHP version. `make package`
    # records more deps than RUN_DEPENDS: USES=php + USE_PHP=intl inject php<XY> +
    # php<XY>-intl (verified against a real make-package .pkg). Those carry the
    # TARGET's php version, which is NOT the ports tree default (build-pkg.sh pins
    # php=8.3 though the fork tree defaults to 8.4) — so php is asked for too (only
    # when USES=php).
    abi = args.abi or _ask_or_die(
        "--abi",
        "Which target ABI? (FreeBSD major differs per pfSense edition/version)",
        "e.g. FreeBSD:15:amd64 (CE 2.8) or FreeBSD:16:amd64 (Plus) — see docs/misc/pfSense_versions.md",
    )
    arch = args.arch or abi_to_arch(abi)
    py_flavor = args.py_flavor or _ask_or_die(
        "--py-flavor",
        "Which Python flavor? (sets the py3xx- dep names; tracks the target's base Python, not the ports tree)",
        "e.g. py311 for pfSense CE 2.8 (Python 3.11) — see docs/misc/pfSense_versions.md",
    )

    workdir = Path(tempfile.mkdtemp(prefix="pfbng-pkg-"))
    args._workdir = workdir
    seed = seed_vars(portdir, workdir, py_flavor)
    mk = Makefile(makefile, seed)
    native_portname = mk.get("PORTNAME")
    project_record = _load_project_record(args)
    if (
        project_record is None
        and getattr(args, "_channel_explicit", False)
        and native_portname != _CHANNEL_PORT_SUB[args.channel]
    ):
        raise BuildError(
            f"--channel {args.channel} requires native recipe identity {_CHANNEL_PORT_SUB[args.channel]!r}; "
            f"got {native_portname!r}"
        )

    # NO_ARCH (issue #1806): a real Netgate noarch package's manifest stamps a
    # CPU-wildcarded abi/arch (e.g. "FreeBSD:15:*" / "freebsd:15:*") — probed
    # live — because the package works on every arch of that FreeBSD major.
    # `abi`/`arch` above stay CONCRETE (still needed verbatim for
    # --repo-catalogue's pkg.freebsd.org lookup below); only the MANIFEST
    # fields are wildcarded here. --arch's existing override precedence is
    # preserved: an explicit --arch is never wildcarded, only the derived default is.
    manifest_abi, manifest_arch = abi, arch
    if _truthy(mk.get("NO_ARCH")):
        major = abi.split(":")[1]
        manifest_abi = f"FreeBSD:{major}:*"
        if not args.arch:
            manifest_arch = f"freebsd:{major}:*"

    prefix = mk.get("PREFIX")
    if project_record:
        if not _truthy(mk.get("USE_GITHUB")):
            raise BuildError("project builds require a USE_GITHUB recipe")
        project_record, manifest_abi, manifest_arch = _check_project_record(
            args, project_record, abi=abi, py_flavor=py_flavor, native_portname=native_portname
        )
        try:
            portdir.relative_to(ports_root)
        except ValueError:
            raise BuildError("project build --port-dir must be inside --ports") from None
        _attest_checkout(
            ports_root,
            project_record["freebsd_ports_sha"],
            "FreeBSD-ports",
            payload_root=ports_root,
        )
        pkgversion = _project_pkgversion(args, project_record)
    elif args.channel == "nightly":
        pkgversion = _nightly_pkgversion(args)
    else:
        # The version is computed from the Makefile by default. A nightly build must
        # always provide its explicit comparable calendar version above.
        pkgversion = validate_pkgversion(args.pkgversion) if args.pkgversion else compute_pkgversion(mk)
    portname = native_portname
    if project_record:
        mk._raw["PORTNAME"] = ("=", CANONICAL_EMITTED_IDENTITY)
        portname = CANONICAL_EMITTED_IDENTITY
    # PKGVERSION/PKGNAME are framework-derived, not assigned in the Makefile, but
    # the recipe references them (e.g. the info.xml %%PKGVERSION%% reinplace). Seed
    # them so they expand to real values instead of empty.
    mk.vars["PKGVERSION"] = pkgversion
    mk.vars["PKGNAME"] = f"{portname}-{pkgversion}"
    categories = mk.get("CATEGORIES").split()
    origin = f"{categories[0]}/{portname}" if categories else portname

    # PHP version is a target fact, asked only when the port USES php.
    uses_bases = {u.split(":")[0] for u in mk.get("USES").split()}
    php_ver = ""
    if "php" in uses_bases:
        php_ver = args.php or _ask_or_die(
            "--php",
            "Which target PHP version? (USES=php injects a php<XY>[-ext] dep)",
            "e.g. 8.3 for pfSense CE 2.8 — see docs/misc/pfSense_versions.md",
        )

    descr_path = portdir / "pkg-descr"
    desc, descr_www = parse_descr(descr_path.read_text()) if descr_path.is_file() else ("", "")
    www = resolve_www(mk, descr_www)

    # Nightly provenance: `--annotate K=V` merges into the manifest `annotations`
    # AND appends `(K=V, …)` to the comment, so both `pkg info` and `pkg info -A`
    # surface it (e.g. commit=<sha>). Default empty -> release build unchanged.
    extra_annotations = parse_annotations(args.annotate)
    if PFB_BUILD_RECORD_KEY in extra_annotations:
        raise BuildError(f"--annotate {PFB_BUILD_RECORD_KEY}=... is reserved")
    comment = mk.get("COMMENT")
    if extra_annotations:
        comment += " (" + ", ".join(f"{k}={v}" for k, v in extra_annotations.items()) + ")"

    b = Build(
        portname=portname,
        pkgversion=pkgversion,
        origin=origin,
        comment=comment,
        maintainer=mk.get("MAINTAINER"),
        categories=categories,
        licenses=mk.get("LICENSE").split() or [],
        www=www,
        desc=desc,
        prefix=prefix,
        abi=manifest_abi,
        arch=manifest_arch,
    )
    if project_record:
        b.annotations[PFB_BUILD_RECORD_KEY] = _record_annotation(project_record)

    # --- source + recipe -------------------------------------------------- #
    Path(seed["STAGEDIR"]).mkdir(parents=True, exist_ok=True)
    Path(mk.get("WRKDIR")).mkdir(parents=True, exist_ok=True)
    if project_record and _truthy(mk.get("USE_GITHUB")):
        if args.local_src and args.gh_tagname:
            raise BuildError("project USE_GITHUB build cannot combine --local-src and --gh-tagname")
        if args.local_src:
            _snapshot_project_source(args, project_record, workdir)
        elif args.gh_tagname:
            raise BuildError("project build requires --local-src for source tag attestation")
        else:
            raise BuildError("project USE_GITHUB build requires --local-src or explicit --gh-tagname")
    acquire_source(mk, workdir, args)

    recipe = Recipe(mk)
    # do-extract only matters for an embedded-files port (mkdir WRKSRC); harmless for GH.
    if "do-extract" in mk.recipes and not _truthy(mk.get("USE_GITHUB")):
        recipe.run("do-extract")
    if "post-extract" in mk.recipes:
        recipe.run("post-extract")
    freebsd_major = str(project_record["matrix_row"]["freebsd_major"]) if project_record else abi.split(":")[1]
    source_tree = getattr(args, "_source_tree", None)
    if "do-build" in mk.recipes:
        _refuse_committed_binaries(Path(mk.get("WRKSRC")))
        run_do_build(mk, source_tree, freebsd_major, pkgversion)
    if "do-install" not in mk.recipes:
        raise BuildError("port has no do-install target — unexpected for a pfSense pkg port")
    recipe.run("do-install")
    if "post-install" in mk.recipes:
        recipe.run("post-install")
    if "do-build" not in mk.recipes:
        stage_pfb_dns(
            recipe,
            Path(seed["STAGEDIR"]) / prefix.lstrip("/") / _PKG_DIR,
            source_tree,
            workdir / "pfb-dns",
            freebsd_major,
            pkgversion,
        )

    if project_record:
        _stamp_project_mtimes(Path(seed["STAGEDIR"]), project_record)

    # --- collect staged files, validate against the plist ----------------- #
    stagedir = Path(seed["STAGEDIR"])
    staged_paths = {"/" + os.path.relpath(p, stagedir): p for p in stagedir.rglob("*") if p.is_file()}

    staged_set = set(staged_paths)
    plist_path = portdir / "pkg-plist"
    if plist_path.is_file():
        plist_sub = {
            "DATADIR": "share/" + portname,
            "PORTNAME": portname,
            "PORTVERSION": mk.get("PORTVERSION"),
        }
        plist_files, plist_dirs = parse_plist(plist_path.read_text(), plist_sub, prefix)
        plist_set = set(plist_files)
        missing = plist_set - staged_set
        extra = staged_set - plist_set
        if missing:
            raise BuildError("plist lists files the recipe did not stage:\n  " + "\n  ".join(sorted(missing)))
        if extra:
            raise BuildError("recipe staged files not in the plist:\n  " + "\n  ".join(sorted(extra)))
    else:
        plist_set = staged_set
        plist_dirs = [_abspath(path, prefix) for path in shlex.split(mk.get("PLIST_DIRS"))]

    for ip in sorted(plist_set):
        perm = recipe.modes.get(ip, "0644")
        if ip not in recipe.modes:
            sys.stderr.write(f"warning: no mode recorded for {ip}; defaulting 0644\n")
        b.files.append(StagedFile(install_path=ip, src_in_stage=staged_paths[ip], perm=perm))

    b.directories = plist_dirs
    b.scripts = build_scripts(mk, portdir / "files")
    # Declared RUN_DEPENDS/LIB_DEPENDS + the deps USES injects (php/python), as
    # `make package` records them. Dedup by name (declared win).
    deps: dict[str, Dep] = {}
    for d in resolve_deps(mk, ports_root, seed) + synthesize_uses_deps(mk, ports_root, php_ver, seed):
        deps.setdefault(d.name, d)
    # Inject the variant guard RUN_DEPENDS derived from --php. It ensures `pkg add`
    # rejects a wrong-variant .pkg (CE php83 won't satisfy a Plus php85 dep). The dep
    # name is derived — not hardcoded — so a CE/Plus PHP bump is just a ci-metadata edit.
    # (ADR-20: the builder is dumb — it stamps no variant; the guard is purely the
    # versioned php dep the requested --php implies.) Keyed on the CLI arg, NOT the
    # USES-derived php_ver: the guard is independent of whether the port itself USES=php.
    for dep_name, dep_origin in _resolve_variant_deps(args.php):
        # The guard augments (never overrides) USES-synthesised deps. A real origin is
        # mandatory — libpkg's `pkg repo` aborts on an empty dep origin.
        deps.setdefault(dep_name, Dep(name=dep_name, origin=dep_origin, version="0"))
    b.deps = list(deps.values())
    # Best-effort dep versions come from the ports tree; the version make package
    # actually records is the INSTALLED binary package's. Pin those exactly from
    # the target repo catalogue when asked.
    if args.repo_catalogue:
        sys.stderr.write(f"==> pinning dep versions from repo catalogue ({args.repo_catalogue})\n")
        apply_repo_catalogue(b.deps, args.repo_catalogue, abi)
    if args.freebsd_version:
        b.annotations["FreeBSD_version"] = args.freebsd_version
    # `--annotate K=V` merges on top (e.g. commit=<sha>); release build adds nothing.
    b.annotations.update(extra_annotations)
    if project_record:
        args._build_record = project_record
    return b


# The nightly package's own definition (#4322): read from the built source tree, never this checkout.
_PACKAGING_ROOT = Path("packaging")
_PACKAGING_DEFINITION = _PACKAGING_ROOT / "nightly"
_DEFINITION_KEYS = frozenset(
    {"name", "comment", "maintainer", "licenses", "categories", "www", "deps", "directories", "executables"}
)
_SOURCE_SHARE = "usr/local/share/pfSense-pkg-pfBlockerNG"


def _read_packaging_definition(directory: Path) -> tuple[dict[str, Any], dict[str, str]]:
    """Return packaging/nightly's package.json and the text of its pkg-descr and pkg-*.in files."""
    try:
        definition = json.loads((directory / "package.json").read_text())
        texts = {name: (directory / name).read_text() for name in ("pkg-descr", "pkg-install.in", "pkg-deinstall.in")}
        missing = sorted(_DEFINITION_KEYS - set(definition))
    except (OSError, ValueError, TypeError) as exc:
        raise BuildError(f"cannot read the package definition {_PACKAGING_DEFINITION}: {exc}") from None
    if missing:
        raise BuildError(f"{_PACKAGING_DEFINITION}/package.json lacks {', '.join(missing)}")
    return definition, texts


def _packaging_deps(definition: dict, php: str) -> list[Dep]:
    tokens = {"PHP": php.replace(".", "")}
    deps = [
        Dep(_sub_tokens(name, tokens), _sub_tokens(origin, tokens), "0") for name, origin in definition["deps"].items()
    ]
    if any("%%" in dep.name + dep.origin for dep in deps):
        raise BuildError(f"unresolved %%token%% in a {_PACKAGING_DEFINITION}/package.json dependency")
    return deps


def run_packaging_build(args: argparse.Namespace) -> Build:
    """Build the nightly package from the source's packaging/nightly definition, with no FreeBSD-ports tree.

    It stages what the nightly recipe stages: src/ at 0644, the definition's executables at 0555, the
    recipe's info.xml substitutions and share-dir rename, and the --abi CPU's pfb-core binary. Dependencies are
    named by package and origin only; pkg resolves their versions at install time.
    """
    if not args.local_src:
        raise BuildError("a nightly build without --ports builds from packaging/ and requires --local-src")
    if args.repo_catalogue or args.freebsd_version:
        raise BuildError(
            "a build from packaging/ records every dependency at version 0: no --repo-catalogue or --freebsd-version"
        )
    abi = args.abi or _ask_or_die(
        "--abi",
        "Which target ABI? (FreeBSD major differs per pfSense edition/version)",
        "e.g. FreeBSD:15:amd64 (CE 2.8) or FreeBSD:16:amd64 (Plus) — see docs/misc/pfSense_versions.md",
    )
    php = args.php or _ask_or_die(
        "--php",
        "Which target PHP version? (names the php<XY> dependencies)",
        "e.g. 8.3 for pfSense CE 2.8 — see docs/misc/pfSense_versions.md",
    )
    major = abi_to_arch(abi).split(":")[1]  # validates the --abi shape
    cpu = abi.split(":")[2]
    if cpu not in _GO_TARGETS:
        raise BuildError(f"no pfb-core build for {abi}: the CPU must be one of {', '.join(_GO_TARGETS)}")
    workdir = Path(tempfile.mkdtemp(prefix="pfbng-pkg-"))
    args._workdir = workdir

    project_record = _load_project_record(args)
    source = Path(args.local_src).resolve()
    if project_record:
        _snapshot_project_source(args, project_record, workdir)
        source = args._source_snapshot
    definition, texts = _read_packaging_definition(source / _PACKAGING_DEFINITION)
    native_portname = definition["name"]
    # One architecture per nightly package (#4322): the manifest carries the concrete --abi and its arch.
    manifest_abi, manifest_arch = abi, args.arch or abi_to_arch(abi)
    portname = native_portname
    if project_record:
        project_record, manifest_abi, manifest_arch = _check_project_record(
            args, project_record, abi=abi, py_flavor=args.py_flavor, native_portname=native_portname
        )
        if "arch" not in project_record["matrix_row"]:
            raise BuildError("a nightly build record must name its architecture (matrix_row.arch)")
        pkgversion = _project_pkgversion(args, project_record)
        portname = CANONICAL_EMITTED_IDENTITY
    else:
        pkgversion = _nightly_pkgversion(args)

    # post-extract: the info.xml <name> is the pfSense registration name (the prefix-stripped package
    # name), and the share dir is renamed to the package name.
    wrksrc = workdir / "src"
    _copy_local_src(args, wrksrc)
    stagedir = workdir / "stage"
    recipe = Recipe(None, stagedir=stagedir)
    short_name = portname.removeprefix("pfSense-pkg-")
    recipe._apply_sed(wrksrc / _SOURCE_SHARE / "info.xml", [f"s|%%PKGNAME%%|{short_name}|g"], "")
    share = wrksrc / "usr/local/share" / portname
    if share != wrksrc / _SOURCE_SHARE:
        (wrksrc / _SOURCE_SHARE).rename(share)
    # do-install: the whole tree at 0644, then the recipe's INSTALL_SCRIPT files at 0555.
    recipe._cmd_copytree_share([str(wrksrc), str(stagedir)])
    for pattern in definition["executables"]:
        matches = sorted(stagedir.glob(pattern))
        if not matches:
            raise BuildError(f"{_PACKAGING_DEFINITION}/package.json executable {pattern!r} matches no source file")
        for path in matches:
            os.chmod(path, 0o555)
            recipe.modes[recipe._install_path(path)] = "0555"
    staged_share = stagedir / "usr/local/share" / portname
    recipe._apply_sed(staged_share / "info.xml", [f"s|%%PKGVERSION%%|{pkgversion}|"], "")
    pkg_dir = stagedir / "usr/local" / _PKG_DIR
    stage_pfb_dns(recipe, pkg_dir, args._source_tree, workdir / "pfb-dns", major, pkgversion, _GO_TARGETS[cpu])
    if project_record:
        _stamp_project_mtimes(stagedir, project_record)

    extra_annotations = parse_annotations(args.annotate)
    if PFB_BUILD_RECORD_KEY in extra_annotations:
        raise BuildError(f"--annotate {PFB_BUILD_RECORD_KEY}=... is reserved")
    comment = definition["comment"]
    if extra_annotations:
        comment += " (" + ", ".join(f"{k}={v}" for k, v in extra_annotations.items()) + ")"
    categories = definition["categories"]
    deps = _packaging_deps(definition, php)
    b = Build(
        portname=portname,
        pkgversion=pkgversion,
        origin=f"{categories[0]}/{portname}",
        comment=comment,
        maintainer=definition["maintainer"],
        categories=categories,
        licenses=definition["licenses"],
        www=definition["www"],
        desc=texts["pkg-descr"].rstrip(),
        prefix="/usr/local",
        abi=manifest_abi,
        arch=manifest_arch,
        deps=deps,
        files=[
            StagedFile("/" + str(path.relative_to(stagedir)), path, recipe.modes[recipe._install_path(path)])
            for path in sorted(stagedir.rglob("*"))
            if path.is_file()
        ],
        directories=list(definition["directories"]),
    )
    for name in ("pkg-install", "pkg-deinstall"):
        body = _sub_tokens(texts[f"{name}.in"], {"PORTNAME": portname})
        if "%%" in body:
            raise BuildError(f"unresolved %%token%% in {_PACKAGING_DEFINITION}/{name}.in")
        b.scripts[_SCRIPT_KEYS[name]] = body.rstrip("\n")  # pkg create embeds the script without its trailing newline
    b.annotations.update(extra_annotations)
    if project_record:
        b.annotations[PFB_BUILD_RECORD_KEY] = _record_annotation(project_record)
        args._build_record = project_record
    return b


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="build-pkg-portable.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Build a pfSense-installable pfBlockerNG .pkg off-FreeBSD, from the FreeBSD ports files.",
        epilog=(
            "examples:\n"
            "  # build from a local working tree, targeting pfSense CE 2.8\n"
            "  build-pkg-portable.py --ports ../FreeBSD-ports --local-src . \\\n"
            "      --abi FreeBSD:15:amd64 --py-flavor py311 --php 8.3 --out /tmp\n\n"
            "  # build a specific commit (with a src/ tree) and pin exact dep versions\n"
            "  build-pkg-portable.py --ports ../FreeBSD-ports --gh-tagname <sha> \\\n"
            "      --abi FreeBSD:15:amd64 --py-flavor py311 --php 8.3 --repo-catalogue auto\n\n"
            "  # inspect the plan without writing a .pkg\n"
            "  build-pkg-portable.py --ports ../FreeBSD-ports --local-src . \\\n"
            "      --abi FreeBSD:15:amd64 --py-flavor py311 --php 8.3 --dry-run\n\n"
            "See docs/build-pkg-portable.md for the full reference."
        ),
    )
    ap.add_argument(
        "--ports",
        default=None,
        help=(
            "FreeBSD-ports checkout (contains one of the stable/testing/edge/nightly recipes); "
            "not required for --print-port-origin"
        ),
    )

    g_port = ap.add_argument_group("port selection")
    g_port.add_argument(
        "--channel",
        choices=("stable", "testing", "edge", "nightly"),
        default="testing",
        help="which port: stable, testing, edge, or nightly (default: testing)",
    )
    g_port.add_argument("--port-dir", help="explicit port directory (overrides --channel)")
    g_port.add_argument("--variant", default="", help="matrix variant for a project build record")

    g_target = ap.add_argument_group(
        "target facts (version-dependent; asked if omitted — never read from the ports tree)"
    )
    g_target.add_argument(
        "--abi", default="", help="target ABI, e.g. FreeBSD:15:amd64 (CE 2.8) or FreeBSD:16:amd64 (Plus)"
    )
    g_target.add_argument("--arch", default="", help="manifest arch triplet (default: derived from --abi)")
    g_target.add_argument("--py-flavor", default="", help="py3xx- flavor for dep names, e.g. py311 (CE 2.8)")
    g_target.add_argument(
        "--php", default="", help="PHP version for the USES=php dep, e.g. 8.3 (asked only if USES php)"
    )
    g_target.add_argument(
        "--freebsd-version", default="", help="build host __FreeBSD_version for annotations, e.g. 1500068 (optional)"
    )

    g_snap = ap.add_argument_group("version and normalized project record (default off)")
    g_snap.add_argument(
        "--pkgversion",
        default="",
        help=(
            "set the explicit package version (required with --build-record; Nightly uses "
            "YYYYMMDDHHMMSS.<7-character source SHA>; must not contain '-')."
        ),
    )
    g_snap.add_argument("--build-record", default="", help="normalized build record as JSON text or a JSON file path")
    g_snap.add_argument(
        "--annotate",
        action="append",
        default=[],
        metavar="K=V",
        help=(
            "add a manifest annotation K=V (repeatable; e.g. --annotate commit=<sha>). "
            "Merged into `annotations` and appended to `comment` (surfaced by pkg info -A)."
        ),
    )

    g_src = ap.add_argument_group("source (USE_GITHUB ports)")
    g_src.add_argument(
        "--local-src", help="build from this local pfBlockerNG checkout instead of fetching the GitHub tag"
    )
    g_src.add_argument(
        "--gh-tagname", help="override GH_TAGNAME (commit/tag) when fetching (default: the Makefile's v${PORTVERSION})"
    )

    g_deps = ap.add_argument_group("dependency versions")
    g_deps.add_argument(
        "--repo-catalogue",
        default="",
        help="pin exact dep versions from a repo packagesite (.yaml/.pkg path/URL, or 'auto')",
    )

    g_out = ap.add_argument_group("output")
    g_out.add_argument("--out", default=".", help="output directory for the .pkg (default: cwd)")
    g_out.add_argument(
        "--compression", choices=("zstd", "xz"), default="zstd", help="output compression (default: zstd)"
    )
    g_out.add_argument("--keep-work", action="store_true", help="keep the temporary work/staging dir")
    g_out.add_argument("--dry-run", action="store_true", help="print the build plan; do not write a .pkg")
    g_out.add_argument(
        "--print-build-origins",
        action="store_true",
        help=(
            "print (one per line) every ports-tree origin dir the build will read "
            "for the given --channel/--php/--py-flavor, then exit 0 without building. "
            "Used by scripts/sparse-clone-ports.sh to derive the sparse-checkout set."
        ),
    )
    g_out.add_argument(
        "--print-deps",
        action="store_true",
        help=(
            "print (one `name origin` per line) every dependency the --channel package declares "
            "for --php/--py-flavor, then exit 0 without building. "
            "Used by scripts/lib/dep-reconcile.sh to know what a smoke image needs."
        ),
    )
    g_out.add_argument(
        "--print-port-origin",
        action="store_true",
        help=(
            "print the port origin dir (e.g. net/pfSense-pkg-pfBlockerNG-testing) for "
            "--channel, then exit 0.  No --ports tree required.  Single source of truth "
            "for the channel→origin mapping; used by scripts/sparse-clone-ports.sh."
        ),
    )

    args = ap.parse_args(argv)
    args._channel_explicit = any(arg == "--channel" or arg.startswith("--channel=") for arg in argv)

    if args.print_port_origin:
        channel = args.channel
        if channel not in _CHANNEL_PORT_SUB:
            sys.stderr.write(f"build-pkg-portable: unknown channel: {channel!r}\n")
            return 1
        print(f"net/{_CHANNEL_PORT_SUB[channel]}")
        return 0

    # Nightly builds from the source's packaging/ definition unless a ports recipe is named (#4322).
    from_packaging = args.channel == "nightly" and not args.ports and not args.port_dir
    if not args.ports and (not from_packaging or args.print_build_origins):
        ap.error("--ports is required")

    if args.print_build_origins:
        return print_build_origins(args)

    if args.print_deps:
        if not args.php or not args.py_flavor:
            ap.error("--print-deps requires --php and --py-flavor")
        if from_packaging and not args.local_src:
            ap.error("--print-deps without --ports requires --local-src")
        try:
            return print_deps(args, from_packaging=from_packaging)
        except BuildError as e:
            sys.stderr.write(f"build-pkg-portable: {e}\n")
            return 1

    try:
        try:
            b = run_packaging_build(args) if from_packaging else run_build(args)
        except BuildError as e:
            sys.stderr.write(f"build-pkg-portable: {e}\n")
            return 1
        if args.dry_run:
            _print_plan(b)
            return 0
        try:
            out_input = Path(args.out)
            _reject_symlink_components(out_input)
            out_dir = out_input.resolve()
            out_dir.mkdir(parents=True, exist_ok=True)
        except (BuildError, OSError) as exc:
            sys.stderr.write(f"build-pkg-portable: {exc}\n")
            return 1
        out_path = out_dir / f"{b.pkgname}.pkg"
        temp_path: Path | None = None
        temp_dir: Path | None = None
        try:
            try:
                temp_dir = Path(tempfile.mkdtemp(prefix=f".{b.pkgname}.", dir=out_dir))
            except OSError as exc:
                sys.stderr.write(f"build-pkg-portable: {exc}\n")
                return 1
            temp_path = temp_dir / out_path.name
            try:
                temp_path.touch(mode=0o600)
            except OSError as exc:
                sys.stderr.write(f"build-pkg-portable: {exc}\n")
                return 1
            if not stat.S_ISREG(temp_path.lstat().st_mode):
                raise BuildError(f"temporary output path is not a regular file: {temp_path}")
            write_pkg(b, temp_path, args.compression)
            if getattr(args, "_build_record", None) is not None:
                try:
                    validate_project_pkg(
                        temp_path, args._build_record, expected_manifest=make_manifest(b, compact=False)
                    )
                except PkgError as exc:
                    sys.stderr.write(f"build-pkg-portable: project package validation failed: {exc}\n")
                    return 1
            try:
                _install_output_no_clobber(temp_path, out_path)
            except BuildError as exc:
                sys.stderr.write(f"build-pkg-portable: {exc}\n")
                return 1
            temp_path = None
        finally:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)
            if temp_dir is not None:
                shutil.rmtree(temp_dir, ignore_errors=True)
        sys.stderr.write(f"==> wrote {out_path}  ({out_path.stat().st_size} bytes, {len(b.files)} files)\n")
        print(out_path)
        return 0
    finally:
        workdir = getattr(args, "_workdir", None)  # set once the build creates it, so a failed build has it too
        if workdir and not args.keep_work:
            shutil.rmtree(workdir, ignore_errors=True)
        elif workdir:
            sys.stderr.write(f"==> kept work dir {workdir}\n")


def _print_plan(b: Build) -> None:
    print(f"name        {b.portname}")
    print(f"version     {b.pkgversion}")
    print(f"origin      {b.origin}")
    print(f"abi/arch    {b.abi}  /  {b.arch}")
    print(f"comment     {b.comment}")
    print(f"www         {b.www}")
    print(f"licenses    {b.licenses} ({'single' if len(b.licenses) <= 1 else 'and'})")
    print(f"files       {len(b.files)}")
    print(f"directories {b.directories}")
    print(f"scripts     {sorted(b.scripts)}")
    print(f"flatsize    {sum(f.src_in_stage.stat().st_size for f in b.files)} bytes")
    print(f"deps        {len(b.deps)}")
    for d in sorted(b.deps, key=lambda x: x.name):
        print(f"  - {d.name:24s} {d.origin:28s} {d.version}")
    print("sample files (path  perm):")
    for f in sorted(b.files, key=lambda x: x.install_path)[:8]:
        print(f"  {f.perm}  {f.install_path}")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
