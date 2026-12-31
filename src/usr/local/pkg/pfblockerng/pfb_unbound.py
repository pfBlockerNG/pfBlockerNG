# pfb_unbound.py
# pfBlockerNG - Unbound resolver python integration

# part of pfSense (https://www.pfsense.org)
# Copyright (c) 2015-2026 Rubicon Communications, LLC (Netgate)
# Copyright (c) 2015-2024 BBcan177@gmail.com
# All rights reserved.

# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at

# http://www.apache.org/licenses/LICENSE-2.0

# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from __future__ import annotations

import base64
import csv
import errno
import hashlib
import io
import itertools
import json
import logging
import logging.handlers
import mmap
import os
import re
import select
import stat
import sys
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from collections.abc import Set as AbstractSet
from contextlib import nullcontext
from dataclasses import dataclass, field, replace
from datetime import datetime
from enum import Enum
from typing import TYPE_CHECKING, Any

# CPython 3.11+ internal regex AST parser used by the literal-prefilter to extract
# a required substring from a compiled pattern.  The import is best-effort: if the
# private module is absent (non-CPython, future rename) the prefilter degrades
# gracefully to always-run (no correctness impact, only a performance one).
try:
    import re._parser as _sre_parse  # type: ignore[attr-defined]
except Exception:
    _sre_parse = None  # type: ignore[assignment]

# issue #1765: single source of the DNSBL regex admission rules, shared with the
# save-time probe (pfb_dnsbl_regex_validation_errors() in pfblockerng_extra.inc).
from pfb_dnsbl_regex_rules import (
    REGEX_FLAGS,
    REGEX_STATIC_LEN_CAP,
    pfb_regex_admission,
    pfb_regex_excerpt,
    pfb_split_regex_line,
)

if TYPE_CHECKING:
    # Symbols injected by Unbound's embedded Python interpreter (pythonmod) into
    # this script's globals at runtime. They are imported here only so static
    # type checkers can resolve them; the import is never executed at runtime.
    from unboundmodule import (  # noqa: F401
        MODULE_ERROR,
        MODULE_EVENT_MODDONE,
        MODULE_EVENT_NEW,
        MODULE_EVENT_PASS,
        MODULE_FINISHED,
        MODULE_RESTART_NEXT,
        MODULE_WAIT_MODULE,
        MODULE_WAIT_SUBQUERY,
        PKT_QR,
        PKT_RA,
        PKT_RD,
        RCODE_NOERROR,
        RCODE_NXDOMAIN,
        RR_CLASS_IN,
        RR_TYPE_A,
        RR_TYPE_AAAA,
        RR_TYPE_ANY,
        RR_TYPE_TXT,
        DNSMessage,
        log_err,
        log_info,
        log_warn,
        module_env,
        module_qstate,
        query_info,
        register_inplace_cb_query_response,
        register_inplace_cb_reply,
        register_inplace_cb_reply_cache,
        register_inplace_cb_reply_local,
        register_inplace_cb_reply_servfail,
        reply_info,
        sec_status_indeterminate,
        sec_status_insecure,
    )

global pfb
pfb: dict[str, Any] = {}


@dataclass(frozen=True)
class PslRules:
    """Ordered, normalized PSL rules split by section and syntax."""

    icann_exact: tuple[str, ...] = ()
    icann_wildcard: tuple[str, ...] = ()
    icann_exception: tuple[str, ...] = ()
    private_exact: tuple[str, ...] = ()
    private_wildcard: tuple[str, ...] = ()
    private_exception: tuple[str, ...] = ()
    # Membership sets, built on first use and held on the instance. compare=False
    # keeps value equality (and the hash) a function of the rules alone; init=False
    # keeps a foreign index out of the constructor and makes dataclasses.replace
    # rebuild rather than carry the previous rules' sets.
    _index: tuple[_PslSets, _PslSets] | None = field(default=None, compare=False, repr=False, init=False)

    def index(self) -> tuple[_PslSets, _PslSets]:
        """(ICANN-only, ICANN+PRIVATE) membership sets for this rule set.

        Built once per instance. Do NOT reintroduce an lru_cache keyed on this
        dataclass: computing that key hashes all six rule tuples on every call,
        and CPython does not cache tuple hashes, so the key costs more than the
        scan the cache exists to avoid (issue #3046).

        Hand-rolled rather than functools.cached_property because on 3.11 that
        descriptor takes a lock shared across all instances, serialising the first
        build across worker threads; this check-then-set is unlocked on purpose, so
        racing threads each build an equal value and the cost is one wasted build
        per racing thread.
        """
        idx = self._index
        if idx is None:
            idx = _psl_build_index(self)
            object.__setattr__(self, "_index", idx)
        return idx


@dataclass(frozen=True)
class PslResolution:
    """Public suffix resolution for one normalized DNS name."""

    icann_suffix: str
    public_suffix: str
    registrable_domain: str
    private_active: bool


_PSL_ICANN_BEGIN = "// ===BEGIN ICANN DOMAINS==="
_PSL_ICANN_END = "// ===END ICANN DOMAINS==="
_PSL_PRIVATE_BEGIN = "// ===BEGIN PRIVATE DOMAINS==="
_PSL_PRIVATE_END = "// ===END PRIVATE DOMAINS==="
_PSL_LABEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


def _psl_normalize_name(name: str) -> str:
    labels = name.split(".")
    if not name or any(not label for label in labels) or len(name.encode("utf-8")) > 253:
        raise ValueError("invalid DNS name")
    normalized: list[str] = []
    for label in labels:
        if "*" in label or "!" in label:
            raise ValueError("invalid DNS label")
        if label.isascii() and not label.lower().startswith("xn--"):
            # Plain-ASCII fast path (the overwhelming hot-path case): the idna
            # codec accepts any non-empty ASCII label up to 63 octets, so the
            # charset/length/hyphen checks below reproduce codec+checks exactly.
            encoded = label.lower()
        else:
            if any(char.isspace() or unicodedata.category(char) in {"Cc", "Cf", "Cn"} for char in label):
                raise ValueError("invalid DNS label")
            try:
                encoded = label.encode("idna").decode("ascii").lower()
                if encoded.startswith("xn--"):
                    canonical = encoded.encode("ascii").decode("idna").encode("idna").decode("ascii").lower()
                    if canonical != encoded:
                        raise UnicodeError("non-canonical IDNA label")
            except UnicodeError as exc:
                raise ValueError("invalid IDNA label") from exc
        if (
            not encoded
            or len(encoded.encode("ascii")) > 63
            or encoded[0] == "-"
            or encoded[-1] == "-"
            or not _PSL_LABEL_CHARS.issuperset(encoded)
        ):
            raise ValueError("invalid DNS label")
        normalized.append(encoded)
    result = ".".join(normalized)
    if len(result.encode("ascii")) > 253:
        raise ValueError("invalid DNS name")
    return result


def _psl_rule_token(raw: str) -> tuple[str, str]:
    token = raw.strip().split(None, 1)[0] if raw.strip() else ""
    if not token or token.startswith("#") or token.startswith("//"):
        raise ValueError("not a rule")
    kind = "exact"
    if token.startswith("!"):
        kind, token = "exception", token[1:]
    elif token.startswith("*."):
        kind, token = "wildcard", token[2:]
    elif "*" in token or "!" in token:
        raise ValueError("invalid PSL rule")
    if not token or token.startswith(".") or token.endswith(".") or ".." in token:
        raise ValueError("invalid PSL rule")
    return kind, _psl_normalize_name(token)


def _psl_section(lines: list[str]) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    exact: list[str] = []
    wildcard: list[str] = []
    exception: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue
        kind, token = _psl_rule_token(stripped)
        if kind == "exact":
            exact.append(token)
        elif kind == "wildcard":
            wildcard.append(token)
        else:
            exception.append(token)
    wildcard_set = set(wildcard)
    if any("." not in rule or ".".join(rule.split(".")[1:]) not in wildcard_set for rule in exception):
        raise ValueError("PSL exception has no wildcard family")
    return tuple(exact), tuple(wildcard), tuple(exception)


def parse_psl_rules(text: str) -> PslRules:
    """Parse the self-describing PSL authority, retaining source order."""
    lines = text.splitlines()
    marker_values = (_PSL_ICANN_BEGIN, _PSL_ICANN_END, _PSL_PRIVATE_BEGIN, _PSL_PRIVATE_END)
    positions: list[int] = []
    for marker in marker_values:
        found = [index for index, line in enumerate(lines) if line.strip() == marker]
        if len(found) != 1:
            raise ValueError("PSL authority markers missing or duplicated")
        positions.append(found[0])
    begin, end, private_begin, private_end = positions
    if not begin < end < private_begin < private_end:
        raise ValueError("PSL authority markers out of order")
    icann = _psl_section(lines[begin + 1 : end])
    private = _psl_section(lines[private_begin + 1 : private_end])
    return PslRules(*icann, *private)


_PslSets = tuple[frozenset[str], frozenset[str], frozenset[str]]


def _psl_build_index(rules: PslRules) -> tuple[_PslSets, _PslSets]:
    """Build the (ICANN-only, ICANN+PRIVATE) (exact, wildcard, exception) sets.

    Called once per PslRules via PslRules.index(), which holds the result on the
    instance, so each resolution costs O(name labels) rather than a scan over the
    ~10k shipped rules -- the classifier runs per feed entry at build time and
    TLD-Allow runs on the live DNS query path.
    """
    icann: _PslSets = (
        frozenset(rules.icann_exact),
        frozenset(rules.icann_wildcard),
        frozenset(rules.icann_exception),
    )
    combined: _PslSets = (
        frozenset(rules.icann_exact + rules.private_exact),
        frozenset(rules.icann_wildcard + rules.private_wildcard),
        frozenset(rules.icann_exception + rules.private_exception),
    )
    return icann, combined


def _psl_prevailing(
    labels: list[str],
    icann_sets: _PslSets,
    combined_sets: _PslSets,
) -> tuple[str, str]:
    """The (ICANN-only, ICANN+PRIVATE) prevailing suffixes from ONE walk of ``labels``.

    Both are always needed -- ``private_active`` is their comparison and TLD-Allow
    reads both -- so the sections share one walk instead of taking one each
    (issue #3061): the label tails are built once and matched against both.

    An exception rule beats an ordinary match at ANY depth, so its carve-out is
    tracked alongside the ordinary match instead of resolved in a phase of its own.
    The combined exception set contains the ICANN one, so a name with no exception
    at all pays one set lookup per tail and never a second walk.
    """
    # Every dotted suffix of ``labels``, longest first (``tails[i]`` == labels[i:]),
    # grown one label at a time from the right so no slice is ever re-joined.
    tails = [labels[-1]]
    for index in range(len(labels) - 2, -1, -1):
        tails.append(labels[index] + "." + tails[-1])
    tails.reverse()
    count = len(tails)
    icann_exact, icann_wildcard, icann_exception = icann_sets
    public_exact, public_wildcard, public_exception = combined_sets
    icann_suffix: str | None = None
    public_suffix: str | None = None
    icann_carved = public_carved = False
    for start, tail in enumerate(tails):
        if tail in public_exception:
            # Exception output drops the rule's leftmost label. Longest-first makes
            # the first hit the longest, so later ones are ignored.
            carved = tails[start + 1] if start + 1 < count else ""
            if not public_carved:
                public_suffix, public_carved = carved, True
            if not icann_carved and tail in icann_exception:
                icann_suffix, icann_carved = carved, True
        # Longest surviving suffix wins. A wildcard base at ``start`` yields the
        # suffix labels[start-1:], one label longer than an exact rule at ``start``
        # and the SAME string an exact rule at ``start-1`` would yield -- so the
        # longest-first walk needs no cross-kind tie-breaking.
        if icann_suffix is None:
            if start > 0 and tail in icann_wildcard:
                icann_suffix = tails[start - 1]
            elif tail in icann_exact:
                icann_suffix = tail
        if public_suffix is None:
            if start > 0 and tail in public_wildcard:
                public_suffix = tails[start - 1]
            elif tail in public_exact:
                public_suffix = tail
    if icann_suffix is None:
        icann_suffix = tails[-1]
    if public_suffix is None:
        public_suffix = tails[-1]
    return icann_suffix, public_suffix


def resolve_public_suffix(name: str, rules: PslRules) -> PslResolution:
    """Apply PSL prevailing-rule semantics for ICANN and combined sections."""
    return _psl_resolve_labels(_psl_normalize_name(name).split("."), rules)


def _psl_resolve_labels(labels: list[str], rules: PslRules) -> PslResolution:
    """``resolve_public_suffix`` of a label list with no empty label; the labels are not normalized."""
    icann_suffix, public_suffix = _psl_prevailing(labels, *rules.index())
    suffix_labels = public_suffix.split(".")
    registrable = ".".join(labels[-len(suffix_labels) - 1 :]) if len(labels) > len(suffix_labels) else ""
    return PslResolution(
        icann_suffix=icann_suffix,
        public_suffix=public_suffix,
        registrable_domain=registrable,
        private_active=len(suffix_labels) > len(icann_suffix.split(".")),
    )


def _load_psl_authority(path: str, *, enabled: bool) -> PslRules:
    """Load one shipped PSL authority, or return empty rules while disabled."""
    if not enabled:
        return PslRules()
    try:
        info = os.stat(path)
        if not stat.S_ISREG(info.st_mode) or not os.access(path, os.R_OK):
            raise ValueError("authority is not a readable regular file")
        with open(path, "rb") as authority:
            text = authority.read().decode("utf-8", errors="strict")
        if "\x00" in text:
            raise ValueError("authority contains NUL")
        return parse_psl_rules(text)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise ValueError("PSL authority '{}': {}".format(path, exc)) from exc


# ADR-08: stdlib unicodedata backs the inlined IDN homoglyph analyzer below (script_of).
import unicodedata
from collections import OrderedDict, defaultdict
from configparser import ConfigParser

# Module-level globals populated by init_standard() at runtime. Declared here
# without assignment (PEP 526) so type checkers can resolve them across the
# functions that reference them via `global`; no runtime object is created.
rcodeDB: dict[int, str]
gpListDB: defaultdict[str, Any]
gpNetDB: list[ipaddress.IPv4Network | ipaddress.IPv6Network]
# issue #6070: bypassed AAAA name -> deadline. DNS64's own A has no client and arrives only at MODDONE.
# A second bypassed AAAA of that name, or a pop from another thread, can drop the deadline early: that A
# is then blocked. The answer is not cached, so a filtered client cannot read the mapped address.
_dns64_aaaa: dict[str, float] = {}
noAAAADB: defaultdict[str, Any]
decisionDB: _LruCache
_dnsbl_last_event: Any = None
safeSearchDB: defaultdict[str, Any]
maxmindReader: Any

# ADR-10: the single module-level reference to the current immutable matcher
# snapshot. init_standard builds it from the loaded strata and assigns it ONCE
# (replacing the per-global query-time read); operate() captures this ONE ref per
# query and reads every matcher field off it. A future zero-downtime reload rebinds
# this ref atomically (GIL-atomic STORE), so a query sees the whole old or the whole
# new snapshot, never a torn mix. Declared without assignment (PEP 526); the runtime
# object is created in init_standard.
_snapshot: Snapshot

# Background I/O worker (file + sqlite writes off the DNS response path)
pfb_task_queue: queue.Queue
pfb_worker_thread: Any
pfb_db_queue: queue.Queue
pfb_db_worker_thread: Any
pfb_log_queue: queue.Queue
pfb_log_listener: Any
pfb_loggers: dict[str, Any] = {}

# ADR-10: the reload-watcher daemon thread + its stop handle (a threading.Event).
# The watcher waits on the reload sentinel's DIRECTORY and runs rebuild_and_swap() off
# the query threads on a generation-id advance. Declared here; created in init_standard
# (gated on pfb["mod_threading"]) and joined in deinit.
pfb_reload_watcher_thread: Any
pfb_reload_stop: Any

# PFBL-03: the DNSBL-control command-channel reader daemon + its stop handle. The
# watcher waits on the control file's DIRECTORY (mirroring the reload watcher) and routes
# a fresh command through pfb_apply_control_command() OFF the query threads. Declared
# here; created in init_standard (gated on pfb["mod_threading"]) and joined in deinit.
pfb_control_watcher_thread: Any
pfb_control_stop: Any

# ADR-65: the always-on, read-only DNSBL decision query channel reader daemon + its
# stop handle. Mirrors the control watcher's directory-watch shape, but is stateless
# (no seq/baseline) and gated on ``pfb["mod_threading"]`` ONLY -- no feature toggle
# (ADR.md SS2.1 "always-on"). Declared here; created in init_standard and joined in
# deinit.
pfb_query_watcher_thread: Any
pfb_query_stop: Any

if TYPE_CHECKING:
    # Modules imported defensively in the try/except guards below. Declared here
    # unconditionally so static checkers treat them as always bound (the runtime
    # guards leave them possibly-unbound). This block never executes at runtime.
    import ipaddress
    import queue
    import sqlite3
    import threading

# Import additional python modules
try:
    import queue  # noqa: F811
    import threading  # noqa: F811

    pfb["mod_threading"] = True
except Exception as e:
    pfb["mod_threading"] = False
    pfb["mod_threading_e"] = e
    pass

try:
    import ipaddress  # noqa: F811

    pfb["mod_ipaddress"] = True
except Exception as e:
    pfb["mod_ipaddress"] = False
    pfb["mod_ipaddress_e"] = e
    pass

try:
    # open_country_db() reads the GeoIP column's database; the installed module still turns the column on (#5215).
    import maxminddb  # noqa: F401

    pfb["mod_maxminddb"] = True
except Exception as e:
    pfb["mod_maxminddb"] = False
    pfb["mod_maxminddb_e"] = e
    pass

try:
    import sqlite3  # noqa: F811

    pfb["mod_sqlite3"] = True
except Exception as e:
    pfb["mod_sqlite3"] = False
    pfb["mod_sqlite3_e"] = e
    pass


PFB_QUEUE_MAXSIZE = 5000


def pfb_async_worker() -> None:
    # Single background consumer for file/sqlite I/O. FIFO order is preserved so
    # query counters and log lines stay consistent and chronological.
    while True:
        task = pfb_task_queue.get()
        try:
            if task is None:
                break
            func, args = task
            func(*args)
        except Exception as e:
            err = sys.__stderr__
            if err is not None:
                try:
                    err.write("[pfBlockerNG]: async I/O worker error: {}\n".format(e))
                except Exception:
                    pass
        finally:
            pfb_task_queue.task_done()


def pfb_async(func: Callable[..., Any], *args: Any) -> None:
    # Enqueue file/sqlite I/O for the background worker. Falls back to
    # synchronous execution when the worker is not running (during init, in the
    # test suite, or when threading is unavailable). Drops the task if the
    # bounded queue is saturated, so the DNS response path is never blocked.
    if pfb.get("async_worker"):
        try:
            pfb_task_queue.put_nowait((func, args))
            return
        except queue.Full:
            pfb["async_dropped"] = pfb.get("async_dropped", 0) + 1
            return
    func(*args)


# --------------------------------------------------------------------------- #
# ADR-10: zero-downtime reload-watcher daemon (gated on pfb["mod_threading"]).
# Watches a generation-id sentinel PHP/shell advance after an atomic publish;
# on advance, rebuild_and_swap() builds off the query threads and swaps in
# the new snapshot via one GIL-atomic ref rebind (old snapshot serves until
# then; single-flight). Watch is kqueue EVFILT_VNODE on the sentinel's
# directory where available, else a low-frequency mtime poll. RAM-gated:
# declines the swap fail-closed if the OLD+NEW-resident build would not fit.
# Pinned by tests/test_adr10_watcher.py, tests/test_adr10_swap.py.
# --------------------------------------------------------------------------- #

# The reload RAM gate charges below are mirrored by PHP's PFB_UNBOUND_PY_* constants.
# Bytes charged per plain matcher entry. The 4.0 decider measured 294-302 B traced and
# 305-313 B of RSS per plain entry; 320 B sits above the highest reading. Used to PROJECT the
# both-resident transient of an in-process build.
RELOAD_BYTES_PER_ENTRY = 320
# The build cost of one ABP rule line (parse_abp's Rule on top of the entry).
# Measured on this decider at ~700 B traced peak / ~585 B RSS per ``||host^`` line; charged 828.
RELOAD_BYTES_PER_ABP_LINE = 828
# Lines longer than this are not classified; the file's byte size covers them.
RELOAD_LINE_CLASSIFY_BYTES = 65536
# Headroom kept free above the projected transient so the build does not drive the box
# to the OOM edge (Unbound's own C message cache, the OS, PHP/cron also need RAM).
RELOAD_RAM_HEADROOM_BYTES = 64 * 1024 * 1024
# issue #4106: bytes per read of a list file. A read gives up the GIL and takes it straight back, which restarts the
# 5 ms wait of a query thread for it, so a build that reads every few ms keeps the queries waiting until it ends.
RELOAD_READ_BYTES = 1024 * 1024
# Low-frequency poll cadence for the mtime fallback (and the kqueue wait timeout, so the
# stop Event is observed promptly). Best-effort -- a small delay is acceptable by design.
RELOAD_POLL_INTERVAL = 2.0

# issue #3222: RFC 2308 Type-2 NODATA for intercepted non-address qtypes
# (HTTPS/SVCB/MX/…). MNAME/RNAME are RFC 2606 .invalid; MINIMUM is the
# negative-cache TTL. There is no zone SOA to borrow — pfBlockerNG is not
# authoritative for listed names.
DNSBL_NODATA_SOA_RDATA = "pfb.invalid. nobody.invalid. 1 3600 1200 604800 3600"
# Service binding types (RFC 9460): their ipv4hint/ipv6hint carry a name's addresses.
RR_TYPES_SERVICE_BINDING = (64, 65)  # SVCB, HTTPS


def _reload_total_ram_bytes() -> int | None:
    """Best-effort TOTAL physical RAM in bytes, stdlib only.

    ``os.sysconf('SC_PHYS_PAGES')`` x ``SC_PAGE_SIZE`` (present on FreeBSD and Linux).
    This is the watcher's COARSE OOM-impossibility backstop: it asks only "could the ~2x
    transient build ever fit in this box's RAM at all?", consistent with PHP's primary
    ``hw.usermem`` gate (also total). PHP's gate is the authoritative pre-flip decision;
    the watcher deliberately does NOT second-guess it on free-page tightness -- a healthy
    cache-heavy box runs with little FREE but ample reclaimable RAM, so a free-page gate
    here (the old ``SC_AVPHYS_PAGES``) spuriously DECLINED a PHP-approved swap and forced
    a needless restart. Returns ``None`` when the platform cannot report it (the caller
    then DECLINES -- fail-closed)."""
    try:
        names = os.sysconf_names  # type: ignore[attr-defined]
        if "SC_PHYS_PAGES" in names and "SC_PAGE_SIZE" in names:
            total_pages = os.sysconf("SC_PHYS_PAGES")
            page_size = os.sysconf("SC_PAGE_SIZE")
            if total_pages >= 0 and page_size > 0:
                return total_pages * page_size
    except (ValueError, OSError, AttributeError):
        pass
    return None


def _reload_ram_gate_ok(
    entry_count: int,
    *,
    incoming_bytes: int | None = None,
    total_ram: Callable[[], int | None] | None = None,
) -> bool:
    """True iff an in-process rebuild could fit in RAM beside the live set of ``entry_count`` entries.

    Coarse OOM-impossibility backstop for PHP's pre-flip gate, on the same projection: the live
    set stays resident while the new one is built, so it charges
    ``entry_count x RELOAD_BYTES_PER_ENTRY`` for the live set plus ``incoming_bytes`` for the
    new one (``_reload_incoming_bytes``; the live set's size again when omitted), and requires
    TOTAL physical RAM to cover that plus ``RELOAD_RAM_HEADROOM_BYTES``. Gating on total (not
    free) keeps it consistent with PHP and avoids spuriously declining a PHP-approved swap on a
    cache-heavy box. ``total_ram`` is injectable for testing; when omitted it resolves the
    module probe at CALL time. Fail-closed: if total RAM is unknown, the gate DECLINES."""
    probe = total_ram if total_ram is not None else _reload_total_ram_bytes
    total = probe()
    if total is None:
        return False
    resident = max(entry_count, 0) * RELOAD_BYTES_PER_ENTRY
    incoming = resident if incoming_bytes is None else max(incoming_bytes, 0)
    return total >= resident + incoming + RELOAD_RAM_HEADROOM_BYTES


def _reload_read_generation(sentinel_path: str) -> int | None:
    """Read the generation id from the sentinel, or ``None`` if absent/unreadable.

    The generation is a monotonically-advancing base-10 integer on the FIRST line of
    the sentinel file (PHP/shell write it after the atomic manifest publish). A missing
    or unparseable sentinel yields ``None`` (treated as "no advance" -- best-effort)."""
    try:
        with open(sentinel_path, encoding="utf-8") as fh:
            line = fh.readline().strip()
    except (OSError, ValueError):
        return None
    if not line:
        return None
    try:
        return int(line)
    except ValueError:
        return None


def _reload_write_applied(gen: int) -> None:
    """Publish ``gen`` as the APPLIED-generation marker (atomic temp + ``os.replace``).

    Written by the watcher after a successful swap (and once at startup with the
    baseline). PHP polls it to learn the live generation -- the readiness handshake that
    replaces "wait for the Unbound restart" for a no-restart data update. Best-effort: a
    write failure is logged (to py_error.log via the redirected stderr) and the swap
    still stands; PHP's wait then times out and falls back to the restart (fail-safe)."""
    path = pfb.get("pfb_py_reload_applied")
    if not path:
        return
    tmp = "{}.tmp".format(path)
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write("{}\n".format(int(gen)))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except OSError as e:
        sys.stderr.write("[pfBlockerNG]: failed to write applied-generation marker [ {} ]: {}\n".format(path, e))
        try:
            os.unlink(tmp)
        except OSError:
            pass


# issue #3125: the in-process code pair, in the order PHP's $pfb['unbound_py_module_src']
# hashes it -- the marker below must digest the same files in the same order.
PFB_MODULE_CODE_FILES = ("pfb_unbound.py", "pfb_dnsbl_regex_rules.py")


def _module_fingerprint(paths: Sequence[str]) -> str | None:
    """issue #3125: md5(first) ++ md5(second), lowercase hex, no separator -- must
    match PHP's pfb_unbound_py_module_fingerprint(). ``None`` if any file is unreadable."""
    parts = []
    for path in paths:
        try:
            with open(path, "rb") as fh:
                parts.append(hashlib.md5(fh.read()).hexdigest())
        except OSError:
            return None
    return "".join(parts)


def _module_write_applied(marker_path: str, fingerprint: str) -> bool:
    """issue #3125: publish ``fingerprint`` as the module-applied marker (atomic temp +
    ``os.replace``). Best-effort: ``False`` plus one stderr line on OSError, never raises --
    PHP reads an absent/stale marker as drift, so a failed write must never look like success."""
    tmp = "{}.tmp".format(marker_path)
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write("{}\n".format(fingerprint))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, marker_path)
    except OSError as e:
        sys.stderr.write("[pfBlockerNG]: failed to write module fingerprint marker [ {} ]: {}\n".format(marker_path, e))
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return False
    return True


# ADR-61: Python's OWN structured status ledger (``pfb_py_status.json``, chroot-relative
# alongside ``pfb_py_reload``) -- Python writes it, PHP only ever reads it (a read-only
# merge helper lives in pfblockerng_extra.inc). Entries are ``{facility, item, stage,
# message, first_seen, last_seen}``, the same shape as PHP's own pfb_sync_status.json for
# display consistency, but a SEPARATE file (the two-file boundary is load-bearing, not
# incidental -- see the ADR's cross-process-boundary section). Every entry here uses
# facility="dnsbl", stage="parse" (Python owns only the DNSBL parse-stage signal; the
# apply-stage entries for the SAME facility are PHP-owned under a different key).


def _pfb_py_status_read_all() -> list[dict[str, Any]]:
    """Read the full ledger. Absent file, unreadable file, or corrupt/wrong-shape
    JSON all degrade to an empty list (fail-open), never raise."""
    path = pfb.get("pfb_py_status")
    if not path:
        return []
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    return [entry for entry in data if isinstance(entry, dict)]


def _pfb_py_status_write_all(entries: list[dict[str, Any]]) -> None:
    """Atomically persist the full ledger (temp write + fsync + ``os.replace``),
    mirroring ``_reload_write_applied()``'s idiom. A write failure is a silent
    no-op -- the ledger is a display-only signal, never worth raising over."""
    path = pfb.get("pfb_py_status")
    if not path:
        return
    tmp = "{}.tmp".format(path)
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(entries, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass


# init_standard() runs once per Unbound worker thread (same shared interpreter/globals
# as decisionDB's _LruCache above), so a read-modify-write span here needs the same
# lock-protects-the-whole-span treatment -- two threads' open()/close() calls can
# otherwise interleave their _pfb_py_status_read_all()/_write_all() and silently drop
# one thread's update (the classic lost-update race).
_pfb_py_status_lock: Any = threading.Lock() if pfb.get("mod_threading") else nullcontext()


def pfb_py_status_open(
    facility: str, item: str, stage: str, message: str, clock_fn: Callable[[], int] | None = None
) -> None:
    """Open (or refresh) one ``{facility, item, stage}`` entry.

    Idempotent by key: refreshing an already-open key updates ``message``/
    ``last_seen`` in place and preserves the original ``first_seen`` -- never
    duplicates the entry."""
    now = clock_fn() if clock_fn is not None else int(time.time())
    with _pfb_py_status_lock:
        entries = _pfb_py_status_read_all()
        for entry in entries:
            if entry.get("facility") == facility and entry.get("item") == item and entry.get("stage") == stage:
                entry["message"] = message
                entry["last_seen"] = now
                _pfb_py_status_write_all(entries)
                return
        entries.append(
            {
                "facility": facility,
                "item": item,
                "stage": stage,
                "message": message,
                "first_seen": now,
                "last_seen": now,
            }
        )
        _pfb_py_status_write_all(entries)


def pfb_py_status_close(facility: str, item: str, stage: str) -> None:
    """Clear one ``{facility, item, stage}`` entry. Closing an absent key is a
    safe no-op -- no write."""
    with _pfb_py_status_lock:
        entries = _pfb_py_status_read_all()
        filtered = [
            entry
            for entry in entries
            if not (entry.get("facility") == facility and entry.get("item") == item and entry.get("stage") == stage)
        ]
        if len(filtered) == len(entries):
            return
        _pfb_py_status_write_all(filtered)


def _build_swap_snapshot() -> Snapshot | None:
    """The background reload builder: re-read the manifest, rebuild every matcher
    stratum into FRESH dicts (mutating NO live dict), and return a new Snapshot -- or
    ``None`` to fail-closed (rebuild_and_swap then keeps the live snapshot).

    Reproduces init's DNSBL load off fresh local dicts so the swapped snapshot is
    decision-identical to a fresh init load:
      * dnsbl_build_from_manifest() -> data/zone/feedGroupIndex/white + FEED block-regex
        + @@/re/ allow-regex + USER (Custom_List) block/allow regex + the important_rules
        fast-path flag + the loaded count. ``None`` (absent/unparseable manifest, build
        error) -> the whole swap is a no-op.
      * USER REGEX-ini patterns loaded into the user block-regex container ahead of the
        Custom_List ones (band PRIO_USER_BLOCK, sovereign over feed allows), after the
        shared admission gate and opt-in length cap.
      * hstsDB reloaded from pfb_py_hsts.txt (watch-out (b): hstsDB is NOT in the
        manifest; omitting it would ship an empty hsts_db and silently flip HSTS NULL-vs-
        VIP behaviour)."""
    build_result = dnsbl_build_from_manifest(pfb["pfb_py_sources"])
    if build_result is None:
        return None

    data_db = build_result.data_db
    zone_db = build_result.zone_db
    feed_group_index_db = build_result.feed_group_index_db
    white_db = build_result.white_db
    regex_db = build_result.regex_db
    allow_regex_db = build_result.allow_regex_db
    user_allow_regex_db = build_result.user_allow_regex_db
    user_regex_db: dict[str, Any] = {}

    # USER regex patterns from MAIN.regex_list, through the same admission gate and opt-in
    # length cap as init's load; the Custom_List rows of the manifest follow them.
    if os.path.isfile(pfb["pfb_unbound.ini"]):
        config = ConfigParser()
        try:
            config.read(pfb["pfb_unbound.ini"], encoding="utf-8")
            user_regex_db.update(_dnsbl_compile_user_regex(_load_user_regex_entries(config), pfb["regex_cap"]))
        except Exception as e:
            sys.stderr.write("[pfBlockerNG]: reload: failed to load user REGEX ini: {}".format(e))
    user_regex_db.update(build_result.user_regex_db)

    # HSTS reloaded from the static file (watch-out b -- not in the manifest).
    hsts_db: dict[str, Any] = {}
    if pfb["python_hsts"] and os.path.isfile(pfb["pfb_py_hsts"]):
        try:
            with open(pfb["pfb_py_hsts"], encoding="utf-8", errors="replace") as hsts:
                for line in hsts:
                    # PSL parser skips comment/whitespace-only lines; '0' stays valid.
                    key = line.strip()
                    if not key or key.startswith("#"):
                        continue
                    hsts_db[key] = 0
        except Exception as e:
            sys.stderr.write("[pfBlockerNG]: reload: failed to load {}: {}".format(pfb["pfb_py_hsts"], e))

    return Snapshot(
        group_epochs=_db_group_epochs(
            _dnsbl_stats_wanted()
            or bool(data_db or zone_db or regex_db or allow_regex_db or user_regex_db or user_allow_regex_db),
            feed_group_index_db,
            data_db,
            zone_db,
            regex_db,
            user_regex_db,
        ),
        data_db=data_db,
        zone_db=zone_db,
        white_db=white_db,
        regex_db=regex_db,
        allow_regex_db=allow_regex_db,
        user_regex_db=user_regex_db,
        user_allow_regex_db=user_allow_regex_db,
        feed_group_index_db=feed_group_index_db,
        hsts_db=hsts_db,
        important_rules=bool(build_result.important_rules or user_regex_db),
        counts=len(data_db) + len(zone_db),
        regex_count=len(regex_db) + len(allow_regex_db) + len(user_regex_db) + len(user_allow_regex_db),
        rejects=build_result.rejects,
        psl_rules=build_result.psl_rules,
        tld_allow_roots=_selected_tld_roots(pfb.get("tld_allow_list", ())),
        psl_include_private=bool(pfb.get("psl_include_private", True)),
        psl_allow_private=bool(pfb.get("psl_allow_private", False)),
        psl_feed_private_policy=str(pfb.get("psl_feed_private_policy", "honor")),
        psl_feed_icann_policy=str(pfb.get("psl_feed_icann_policy", "honor")),
        builtin_log_flag=build_result.builtin_log_flag,
        top1m_count=build_result.top1m_count,
    )


def _psl_rule_count(rules: PslRules) -> int:
    """How many PSL rules ``rules`` holds, both sections and every syntax."""
    return (
        len(rules.icann_exact)
        + len(rules.icann_wildcard)
        + len(rules.icann_exception)
        + len(rules.private_exact)
        + len(rules.private_wildcard)
        + len(rules.private_exception)
    )


def _snapshot_resident_entries(snap: Snapshot) -> int:
    """The entries ``snap`` keeps resident beside its feed lists -- the whitelist (user
    whitelist and unlock), the HSTS list, the PSL rules and the TOP1M names. The module emits it as
    ``pfb_py_resident_count`` for PHP's pre-flip gate."""
    return len(snap.white_db) + len(snap.hsts_db) + _psl_rule_count(snap.psl_rules) + snap.top1m_count


def _psl_authority_enabled() -> bool:
    """Does the build read the PSL authority? Any PSL gate on: TLD Wildcard, TLD Allow, or a feed
    PSL policy other than ``honor``."""
    return bool(
        pfb.get("python_tld_wildcard", False)
        or pfb.get("tld_allow", False)
        or str(pfb.get("psl_feed_private_policy", "honor")) != "honor"
        or str(pfb.get("psl_feed_icann_policy", "honor")) != "honor"
    )


def _reload_resident_files() -> list[str]:
    """The shipped files the next build reads besides the manifest -- the HSTS list while HSTS is
    on and the file is there (the build skips a missing one), and the PSL authority while the build
    reads it (``_psl_authority_enabled``). PHP's ``pfb_unbound_py_resident_files()`` reads the same
    switches from the ini."""
    files = []
    hsts = pfb.get("pfb_py_hsts", "")
    if pfb.get("python_hsts") and hsts and os.path.isfile(hsts):
        files.append(hsts)
    if _psl_authority_enabled():
        files.append(pfb.get("pfb_py_psl", ""))
    return files


def _reload_abp_line_is_built(line: str) -> bool:
    """Is ``line`` (stripped) charged as an ABP rule? Any captured line (``_dnsbl_is_abp_rule_line``)
    except element hiding, which ``parse_abp()`` drops. A rule whose ``$`` options the build drops
    is still charged as one: an over-charge of 508 B a line, against a parser twin. Mirrored by
    PHP's ``pfb_unbound_py_abp_line_is_built()``."""
    return _dnsbl_is_abp_rule_line(line) and not any(marker in line for marker in _DNSBL_ELEMENT_HIDING_MARKERS)


def _reload_incoming_bytes(manifest_path: str) -> int | None:
    """What the next build reads, charged as PHP's ``pfb_unbound_py_incoming_bytes()`` charges
    it: every raw file the manifest names (each file once), the TOP1M sidecar when it is on and
    the HSTS and PSL files (``_reload_resident_files``), each at its line charges or its size in
    bytes, whichever is larger; plus the manifest's whitelist and unlock entries. A line is charged
    ``RELOAD_BYTES_PER_ABP_LINE`` when ``_reload_abp_line_is_built`` says it is charged as an ABP
    rule, else ``RELOAD_BYTES_PER_ENTRY``; an unterminated last line is
    a line, and a line longer than ``RELOAD_LINE_CLASSIFY_BYTES`` is not classified. An inline
    TOP1M list costs ``RELOAD_BYTES_PER_ENTRY`` per name. ``None`` when the manifest or a file
    cannot be read; the build then fails closed on the same manifest.

    Known limit: a name listed by several feeds is charged once per file, though the build keeps
    it once, so overlapping feeds are over-charged. The swap gate may over-charge, since its
    decline keeps the live set and PHP sends the update to the restart; a check that REFUSES an
    update must not use this figure."""
    try:
        with open(manifest_path, encoding="utf-8") as fh:
            manifest = json.load(fh)
        base_dir = os.path.dirname(os.path.abspath(manifest_path))
        _dnsbl_validate_manifest_raws(manifest, base_dir)
        paths = {os.path.join(base_dir, row["raw"]) for row in manifest["feeds"]}
        paths.update(_reload_resident_files())
        config = manifest["config"]
        charged = 0
        if config.get("top1m_enabled") is True:
            if config.get("top1m_list") is not None:
                charged += len(config["top1m_list"]) * RELOAD_BYTES_PER_ENTRY
            else:
                paths.add(os.path.join(base_dir, "pfb_py_top1m.txt"))
        # The validator above holds both to lists of strings when present.
        charged += (
            len(config.get("user_whitelist") or ()) + len(config.get("user_unlock") or ())
        ) * RELOAD_BYTES_PER_ENTRY
        for path in paths:
            lines = size = 0
            at_start = True
            with open(path, "rb", buffering=RELOAD_READ_BYTES) as raw:
                for piece in iter(lambda: raw.readline(RELOAD_LINE_CLASSIFY_BYTES), b""):
                    size += len(piece)
                    if at_start:
                        whole = piece.endswith(b"\n") or len(piece) < RELOAD_LINE_CLASSIFY_BYTES
                        abp = whole and _reload_abp_line_is_built(piece.strip().decode("utf-8", "replace"))
                        lines += RELOAD_BYTES_PER_ABP_LINE if abp else RELOAD_BYTES_PER_ENTRY
                    at_start = piece.endswith(b"\n")
            charged += max(lines, size)
        return charged
    except (OSError, ValueError, KeyError, TypeError, _DnsblGenerationError):
        return None


def _reload_run_swap(builder: Callable[[], Snapshot | None]) -> bool:
    """Run ONE RAM-gated rebuild_and_swap() for the watcher (off the query threads).

    Projects the build's transient as the live snapshot (its feed lists, regex and resident maps)
    plus the lists about to be built (the live set again when the manifest cannot be read), the
    projection PHP's pre-flip gate uses, and consults the RAM gate FIRST; if the box cannot fit it, DECLINE
    fail-closed -- the old snapshot stays live. Otherwise delegate to the fail-closed
    rebuild_and_swap (default emit_counts=True so the UI counts refresh without a restart).

    Returns ``True`` iff the snapshot was actually swapped in (the caller then advances
    the applied-generation marker); ``False`` on a RAM decline OR a failed/empty build
    (the marker is NOT advanced; PHP's wait ends with the swap still in flight)."""
    snap = _snapshot
    entry_count = snap.counts + snap.regex_count + _snapshot_resident_entries(snap) if snap is not None else 0
    incoming = _reload_incoming_bytes(pfb.get("pfb_py_sources", ""))
    if incoming is None:
        incoming = entry_count * RELOAD_BYTES_PER_ENTRY
    if not _reload_ram_gate_ok(entry_count, incoming_bytes=incoming):
        log_info(
            "[pfBlockerNG]: DNSBL reload DECLINED -- RAM-constrained box (projected ~{} MiB "
            "for {} live entries plus the new lists would not fit total RAM); keeping current "
            "lists".format((entry_count * RELOAD_BYTES_PER_ENTRY + incoming) // (1024 * 1024), entry_count)
        )
        return False
    if rebuild_and_swap(builder):
        log_info("[pfBlockerNG]: DNSBL lists reloaded with no restart (zero-downtime swap)")
        return True
    return False


def pfb_reload_watcher(last_gen: int | None, builder: Callable[[], Snapshot | None] = _build_swap_snapshot) -> None:
    """Daemon body: wait on the reload sentinel and run a single-flight, RAM-gated swap
    on every generation ADVANCE, until the stop Event is set.

    ``last_gen`` is the generation init read before it loaded the lists.
    ``builder`` is injectable (the production default rebuilds from the manifest; tests
    pass a stub). The function reads the sentinel's generation, swaps on an advance, then
    waits for the next change via kqueue EVFILT_VNODE on the sentinel's DIRECTORY (or the
    mtime-poll fallback), re-checking the generation after each wake AND after each build
    (single-flight coalescing: a trigger during a build is folded into one more build iff
    the generation advanced)."""
    sentinel = pfb["pfb_py_reload"]
    watch_dir = os.path.dirname(os.path.abspath(sentinel)) or "."

    # Baseline: adopt init's generation WITHOUT building (init already loaded the lists
    # synchronously -- the watcher only acts on an advance past it). Publish that
    # baseline as the applied generation so PHP's first wait-for-apply (after a flip)
    # has a floor to compare against and never blocks on a stale/absent marker.
    if last_gen is not None:
        _reload_write_applied(last_gen)

    def drain_and_swap() -> None:
        # Single-flight: build for the latest generation, then re-check; if it advanced
        # again during the build, build once more. Loops until stable or stop is set.
        nonlocal last_gen
        while not pfb_reload_stop.is_set():
            cur = _reload_read_generation(sentinel)
            if cur is None or (last_gen is not None and cur <= last_gen):
                return
            last_gen = cur
            # Advance the applied marker ONLY on a real swap -- a RAM decline / failed
            # build returns False, leaving the marker behind; PHP's wait then ends with
            # the swap still in flight and the previous lists serving.
            if _reload_run_swap(builder):
                _reload_write_applied(cur)

    waiter = _ReloadKqueueWaiter(watch_dir) if hasattr(select, "kqueue") else None
    if waiter is not None and not waiter.is_active():
        # kqueue setup failed -> its wait() returns immediately, which would hot-spin
        # this loop. Drop to the mtime-poll fallback (the stop-Event wait) instead.
        waiter.close()
        waiter = None
    try:
        while not pfb_reload_stop.is_set():
            # Act on any advance already pending (covers the gap between baseline and the
            # first wait, and the poll-fallback path).
            drain_and_swap()
            if pfb_reload_stop.is_set():
                break
            if waiter is not None:
                waiter.wait(RELOAD_POLL_INTERVAL)
            else:
                # mtime-poll fallback (kqueue unavailable, e.g. Linux/CI): sleep on the
                # stop Event so deinit wakes us immediately; the generation re-check on
                # the next loop is what actually drives the swap.
                pfb_reload_stop.wait(RELOAD_POLL_INTERVAL)
    except Exception as e:
        err = sys.__stderr__
        if err is not None:
            try:
                err.write("[pfBlockerNG]: reload watcher error: {}\n".format(e))
            except Exception:
                pass
    finally:
        if waiter is not None:
            waiter.close()


class _ReloadKqueueWaiter:
    """A select.kqueue EVFILT_VNODE waiter on a DIRECTORY fd (FreeBSD).

    Watching the directory -- not the sentinel file fd -- survives an atomic rename/
    replace of the sentinel (the file inode changes; the dir is notified WRITE/RENAME).
    ``wait(timeout)`` blocks until a vnode event OR the timeout (so the stop Event is
    seen promptly). Best-effort: any kqueue error degrades to a timed wait."""

    def __init__(self, watch_dir: str) -> None:
        self._kq: Any = None
        self._fd: int = -1
        try:
            self._fd = os.open(watch_dir, os.O_RDONLY)
            self._kq = select.kqueue()
            ev = select.kevent(
                self._fd,
                filter=select.KQ_FILTER_VNODE,
                flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR,
                fflags=(
                    select.KQ_NOTE_WRITE
                    | select.KQ_NOTE_EXTEND
                    | select.KQ_NOTE_RENAME
                    | select.KQ_NOTE_DELETE
                    | select.KQ_NOTE_ATTRIB
                ),
            )
            self._kq.control([ev], 0, 0)
        except OSError as e:
            sys.stderr.write("[pfBlockerNG]: reload watcher kqueue setup failed, polling instead: {}".format(e))
            self.close()

    def is_active(self) -> bool:
        """True iff kqueue set up successfully; False ⇒ caller should mtime-poll instead."""
        return self._kq is not None

    def wait(self, timeout: float) -> None:
        if self._kq is None:
            return
        try:
            self._kq.control(None, 1, timeout)
        except OSError as e:
            if e.errno != errno.EINTR:
                sys.stderr.write("[pfBlockerNG]: reload watcher kqueue wait error: {}".format(e))

    def close(self) -> None:
        if self._kq is not None:
            try:
                self._kq.close()
            except OSError:
                pass
            self._kq = None
        if self._fd >= 0:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = -1


# --------------------------------------------------------------------------- #
# PFBL-03: the local privileged DNSBL-control command channel (reader daemon).
# Mirrors the ADR-10 reload watcher: waits on the control file's directory
# (kqueue EVFILT_VNODE, mtime-poll fallback); on change, reads a JSON record
# carrying a monotonic SEQUENCE and ignores any seq <= last-applied (exactly-
# once + replay safety). A fresh record routes through the shared
# pfb_apply_control_command() handler; runs off the query threads.
# --------------------------------------------------------------------------- #


def _control_read_record(path: str) -> dict[str, Any] | None:
    """Read + parse the control channel's JSON record, or ``None`` if absent/unreadable/
    malformed. Best-effort: any read or JSON error yields ``None`` (treated as "no
    command")."""
    try:
        with open(path, encoding="utf-8") as fh:
            raw = fh.read()
    except (OSError, ValueError):
        return None
    if not raw.strip():
        return None
    try:
        record = json.loads(raw)
    except (ValueError, TypeError):
        return None
    if not isinstance(record, dict):
        return None
    return record


def _control_write_applied(seq: int) -> None:
    """Publish ``seq`` as the APPLIED-sequence marker (atomic temp + ``os.replace``).

    Written by the watcher after it consumes a record so the writer can confirm the
    command ran. Best-effort: a write failure is logged and the command still stands."""
    path = pfb.get("pfb_py_control_applied")
    if not path:
        return
    tmp = "{}.tmp".format(path)
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write("{}\n".format(int(seq)))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except OSError as e:
        sys.stderr.write("[pfBlockerNG]: failed to write control applied marker [ {} ]: {}\n".format(path, e))
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _control_record_to_command(record: dict[str, Any]) -> list[str] | None:
    """Translate a control JSON record into the dot-split token list the shared handler
    consumes (mirroring the DNS-TXT q_name split), or ``None`` when the command is
    unknown / the required fields are absent. The shared handler re-validates the IP and
    duration; this only assembles the tokens.

    Record shape: ``{"seq": int, "cmd": "disable|enable|addbypass|removebypass",
    "ip": "<v4/v6>", "duration": <int>, "ts": <epoch>}`` -- ``ip``/``duration`` present
    only for the commands that take them."""
    cmd = record.get("cmd")
    if cmd not in ("disable", "enable", "addbypass", "removebypass"):
        return None

    command = ["python_control", cmd]
    if cmd in ("addbypass", "removebypass"):
        ip = record.get("ip")
        if not isinstance(ip, str) or ip == "":
            return None
        # The shared handler un-maps '-' to '.' (the DNS-TXT transport encoding); the
        # channel carries the IP verbatim, so a dotted IPv4 passes through unchanged.
        command.append(ip)
    elif cmd == "disable":
        # disable carries an optional duration as the 3rd token (validated downstream).
        if "duration" in record:
            command.append("{}".format(record.get("duration")))
        return command

    # addbypass takes an optional duration as the 4th token.
    if cmd == "addbypass" and "duration" in record:
        command.append("{}".format(record.get("duration")))

    return command


def pfb_control_watcher(last_seq: int) -> None:
    """Daemon body: wait on the control channel and apply each FRESH command (seq advance)
    until the stop Event is set.

    ``last_seq`` is the seq init read before it loaded the lists: that record is from a
    prior run and is not replayed. Publishes it as the applied baseline, then on every
    change reads the record, applies it iff its seq strictly advances, and republishes
    the applied seq. Single-flight by construction (one record at a time, latest seq wins)."""
    channel = pfb["pfb_py_control"]
    watch_dir = os.path.dirname(os.path.abspath(channel)) or "."

    _control_write_applied(last_seq)

    def drain_and_apply() -> None:
        nonlocal last_seq
        while not pfb_control_stop.is_set():
            rec = _control_read_record(channel)
            if rec is None:
                return
            seq = rec.get("seq")
            if not isinstance(seq, int) or seq <= last_seq:
                return
            last_seq = seq
            command = _control_record_to_command(rec)
            if command is not None:
                try:
                    applied, msg = pfb_apply_control_command(command)
                    if msg:
                        log_info("[pfBlockerNG]: {}".format(msg))
                except Exception as e:
                    err = sys.__stderr__
                    if err is not None:
                        try:
                            err.write("[pfBlockerNG]: control command failed: {}\n".format(e))
                        except Exception:
                            pass
            # Advance the applied marker on every consumed record (advance or rejection),
            # so the writer's wait never blocks on a record the reader already saw.
            _control_write_applied(seq)

    waiter = _ReloadKqueueWaiter(watch_dir) if hasattr(select, "kqueue") else None
    if waiter is not None and not waiter.is_active():
        waiter.close()
        waiter = None
    try:
        while not pfb_control_stop.is_set():
            drain_and_apply()
            if pfb_control_stop.is_set():
                break
            if waiter is not None:
                waiter.wait(RELOAD_POLL_INTERVAL)
            else:
                pfb_control_stop.wait(RELOAD_POLL_INTERVAL)
    except Exception as e:
        err = sys.__stderr__
        if err is not None:
            try:
                err.write("[pfBlockerNG]: control watcher error: {}\n".format(e))
            except Exception:
                pass
    finally:
        if waiter is not None:
            waiter.close()


# --------------------------------------------------------------------------- #
# ADR-65: the always-on, read-only DNSBL decision query channel (reader daemon).
# Mirrors the control watcher's directory-watch shape, but is STATELESS (no seq/
# baseline -- a request already on disk at startup IS answered) and unconditionally
# started (no feature gate). A fresh request is answered via dnsbl_query_answer(),
# the SAME live matcher operate() uses, with no counter/log/cache side effects.
# --------------------------------------------------------------------------- #


def _pfb_write_query_reply(reply: dict[str, Any]) -> None:
    """Publish ``reply`` as the query channel's JSON reply (atomic temp + ``os.replace``,
    mirrors ``_control_write_applied``). Mode 0640: Python owns this file (unlike the
    request, which is the writer's to create/perm). Best-effort: a write failure is
    logged; the watcher stays alive."""
    path = pfb.get("pfb_py_query_reply")
    if not path:
        return
    tmp = "{}.tmp".format(path)
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(reply))
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o640)
        os.replace(tmp, path)
    except OSError as e:
        sys.stderr.write("[pfBlockerNG]: failed to write query reply [ {} ]: {}\n".format(path, e))
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _pfb_answer_query_request(rec: dict[str, Any]) -> None:
    """Validate one query-channel request and, when correlatable, write its reply.

    ``id`` must be a non-empty str -- else there is nothing to correlate a reply to,
    so none is written. ``domain`` must be a non-empty str (after stripping a
    trailing root dot), else a deterministic miss-shaped reply (blocked=false, every
    attribution field empty) is written."""
    req_id = rec.get("id")
    if not isinstance(req_id, str) or req_id == "":
        return
    domain = rec.get("domain")
    if not isinstance(domain, str) or domain.rstrip(".").strip() == "":
        _pfb_write_query_reply(
            {
                "id": req_id,
                "blocked": False,
                "b_type": "",
                "group": "",
                "b_eval": "",
                "feed": "",
                "p_type": "",
                "group_owner": "",
                "group_origin": "",
                "group_epoch": "",
            }
        )
        return
    answer = dnsbl_query_answer(domain, rec.get("qtype"))
    answer["id"] = req_id
    _pfb_write_query_reply(answer)


def pfb_query_watcher() -> None:
    """Daemon body: answer each request on the query channel until the stop Event is set.

    Stateless (no seq/baseline, unlike the control watcher) -- a request already on
    disk at startup IS answered. The last-answered record is remembered so the reply
    write's own directory event (both files share a dir) does not re-answer an
    unchanged request; a changed record (even same id) is answered again."""
    channel = pfb["pfb_py_query"]
    watch_dir = os.path.dirname(os.path.abspath(channel)) or "."

    last_record: dict[str, Any] | None = None

    def drain_and_answer() -> None:
        nonlocal last_record
        while not pfb_query_stop.is_set():
            rec = _control_read_record(channel)
            if rec is None or rec == last_record:
                return
            last_record = rec
            # Isolate per-request failures: evaluate_domain over an externally-supplied
            # domain is a far larger surface than the control/reload watchers this
            # mirrors, and one raising request must not kill the answering thread for
            # the rest of the process (init never restarts it).
            try:
                _pfb_answer_query_request(rec)
            except Exception as e:
                sys.stderr.write("[pfBlockerNG]: query watcher failed to answer a request: {}\n".format(e))

    waiter = _ReloadKqueueWaiter(watch_dir) if hasattr(select, "kqueue") else None
    if waiter is not None and not waiter.is_active():
        waiter.close()
        waiter = None
    try:
        while not pfb_query_stop.is_set():
            drain_and_answer()
            if pfb_query_stop.is_set():
                break
            if waiter is not None:
                waiter.wait(RELOAD_POLL_INTERVAL)
            else:
                pfb_query_stop.wait(RELOAD_POLL_INTERVAL)
    except Exception as e:
        err = sys.__stderr__
        if err is not None:
            try:
                err.write("[pfBlockerNG]: query watcher error: {}\n".format(e))
            except Exception:
                pass
    finally:
        if waiter is not None:
            waiter.close()


def parse_tld_allow(raw: str) -> list[str]:
    """Parse the MAIN-ini ``tld_allow_list`` value into a cleaned TLD-Allow list.

    issue #713: the previous unconditional ``raw.split(",")`` left a degenerate value
    (absent/empty ini key -- "") as ``['']`` -- a non-empty LIST holding one blank
    entry. That fed a buggy ``!= ""`` guard (a list is never equal to a str, so it was
    ALWAYS True) which force-enabled the TLD-Allow blacklist even with no TLDs
    configured -- "empty TLD-Allow blocks all". Splitting, stripping, and dropping
    blank entries here makes an empty/whitespace-only value parse to ``[]`` (falsy),
    so the caller's plain truthiness guard (``if tld_allow and tld_allow_list:``) behaves
    correctly.

    issue #720: entries are lowercased too. The GUI's TLD checkboxes are lowercase,
    but the value also splices in the SYSTEM DOMAIN's TLD (``system/domain`` -- a
    case-preserved free-text field), and the TLD-Allow membership test compares
    against the lowercased qname label (RFC 4343) -- so normalise the config side
    at the same read boundary.
    """
    return [t.lower() for t in (part.strip() for part in raw.split(",")) if t]


def _selected_tld_roots(values: Iterable[str]) -> tuple[str, ...]:
    """Freeze configured TLD-Allow selections for one matcher snapshot."""
    roots: list[str] = []
    for value in values:
        root = value.strip().strip(".").lower()
        if root and root not in roots:
            roots.append(root)
    return tuple(roots)


def _parse_ini_int(config: ConfigParser, section: str, option: str) -> int | None:
    """Parse an integer MAIN-ini option; ``None`` on a malformed (non-integer) value.

    issue #713: ``ConfigParser.getint()`` raises ``ValueError`` on a non-integer ini
    value. Mirrors the existing ``regex_warn_ms`` try/except-ValueError
    guard (a few lines below the callers in ``init_standard``) so a malformed
    ``python_tld_seg``/``decisiondb_max`` value can no longer throw out of module init
    and take the whole Unbound Python module down. The caller keeps its own current
    value on a ``None`` return instead of crashing.
    """
    try:
        return config.getint(section, option)
    except ValueError:
        return None


def warn_if_legacy_control_enabled(enabled: bool) -> None:
    """PFBL-03: log a one-time deprecation warning at module load when the legacy
    DNS-TXT control transport is enabled. Neutral wording -- the path is deprecated
    and less secure than the CLI, and will be removed in a future release."""
    if enabled:
        log_warn(
            "[pfBlockerNG]: DNSBL Control legacy DNS-TXT transport is enabled. It is "
            "deprecated and less secure than the CLI and will be removed in a future "
            "release; migrate CRON/Scheduler tasks to the 'pfblockerng dnsbl-control' CLI."
        )


def _load_hsts_db() -> dict[str, Any]:
    """Parse the HSTS preload file (``pfb["pfb_py_hsts"]``) and return its names --
    gated on ``pfb["python_hsts"]`` (not on the ADR-06 manifest: hstsDB is NOT
    part of the manifest build). Extracted out of init_standard for unit-testability."""
    hsts_db: dict[str, Any] = {}
    if not (pfb["python_hsts"] and os.path.isfile(pfb["pfb_py_hsts"])):
        pfb_py_status_close("dnsbl", pfb["pfb_py_hsts"], "parse")
        return hsts_db
    try:
        with open(pfb["pfb_py_hsts"], encoding="utf-8", errors="replace") as hsts:
            for line in hsts:
                # PSL parser skips comment/whitespace-only lines; '0' stays valid.
                key = line.strip()
                if not key or key.startswith("#"):
                    continue
                hsts_db[key] = 0
            pfb["hstsDB"] = True
        pfb_py_status_close("dnsbl", pfb["pfb_py_hsts"], "parse")
    except Exception as e:
        sys.stderr.write("[pfBlockerNG]: Failed to load: {}: {}".format(pfb["pfb_py_hsts"], e))
        pfb_py_status_open("dnsbl", pfb["pfb_py_hsts"], "parse", "Failed to load: {}: {}".format(pfb["pfb_py_hsts"], e))
    return hsts_db


def _load_zone_and_data_dbs(dnsbl_built: bool, feed_group_db: defaultdict[str, int], feed_group_index: int) -> int:
    """ADR-65: the legacy zone/data CSV loaders are RETIRED (fail loud, no stale
    fallback) -- this only closes parse-stage entries a pre-ADR-65 init could have
    left open (issue #1049 orphan class); ``feed_group_index`` passes through."""
    pfb_py_status_close("dnsbl", pfb["pfb_py_zone"], "parse")
    pfb_py_status_close("dnsbl", pfb["pfb_py_data"], "parse")
    return feed_group_index


def _load_whitelist_and_hsts_dbs(dnsbl_built: bool) -> dict[str, Any]:
    """ADR-65: the legacy whitelist CSV loader is RETIRED -- close its parse-stage
    entry unconditionally. HSTS is INDEPENDENT of the manifest/blacklist gate
    (Semantic 4): ``_load_hsts_db`` self-gates on ``python_hsts`` + file presence.
    Returns the HSTS names."""
    pfb_py_status_close("dnsbl", pfb["pfb_py_whitelist"], "parse")
    return _load_hsts_db()


def _close_dnsbl_loader_entries_when_disabled() -> None:
    """python_enable OFF skips every DNSBL loader this pass -- close every
    parse-stage entry a prior init could have left open (issue #1049)."""
    for item in (
        pfb["pfb_py_sources"],
        pfb["pfb_py_zone"],
        pfb["pfb_py_data"],
        pfb["pfb_py_whitelist"],
        pfb["pfb_py_hsts"],
        pfb["pfb_py_ss"],
    ):
        pfb_py_status_close("dnsbl", item, "parse")


def _load_ini_config() -> ConfigParser | None:
    """Parse ``pfb["pfb_unbound.ini"]`` -- extracted out of ``init_standard`` (same
    extraction rationale as the other _load_* helpers) so the load -- and its failure
    diagnostic -- are unit-testable. Returns ``None`` when the ini file is absent
    (caller's existing "ini file missing" fallback applies unchanged). On a parse
    failure, still returns the (empty) ConfigParser -- behaviour-preserving fall-
    through into the caller's ``has_section()`` checks, exactly as the original
    inline try/except (no early return on the read failure)."""
    if not os.path.isfile(pfb["pfb_unbound.ini"]):
        pfb_py_status_close("dnsbl", pfb["pfb_unbound.ini"], "parse")
        return None
    # issue #4108: the writer copies stored values as they are, so a '%' in one is only a character.
    config = ConfigParser(interpolation=None)
    try:
        config.read(pfb["pfb_unbound.ini"], encoding="utf-8")
        pfb_py_status_close("dnsbl", pfb["pfb_unbound.ini"], "parse")
    except Exception as e:
        sys.stderr.write("[pfBlockerNG]: Failed to load ini configuration: {}".format(e))
        pfb_py_status_open("dnsbl", pfb["pfb_unbound.ini"], "parse", "Failed to load ini configuration: {}".format(e))
    return config


def _load_gp_bypass_list(config: ConfigParser) -> None:
    """Load ``[GP_Bypass_List]``. A full-length entry (bare IP, /32, /128) is an exact
    ``gpListDB`` key -- the one structure runtime add/removebypass edits -- and a shorter
    prefix is a ``gpNetDB`` network. An unparseable row is reported and skipped, never
    aborting the rest of the load."""
    if not config.has_section("GP_Bypass_List"):
        return
    # raw: a link-local zone id ('fe80::1%em0') is not a '%' interpolation.
    for key, line in config.items("GP_Bypass_List", raw=True):
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError:
            sys.stderr.write("[pfBlockerNG]: Failed to parse: GP_Bypass_List: row:{} line:{}".format(key, line))
            continue
        if net.prefixlen == net.max_prefixlen:
            gpListDB[str(net.network_address)] = 0
        else:
            gpNetDB.append(net)

    if gpListDB or gpNetDB:
        pfb["gpListDB"] = True


def _gp_net_match(q_ip: str) -> bool:
    """True when client address ``q_ip`` lies inside a configured ``gpNetDB`` network."""
    try:
        addr = ipaddress.ip_address(q_ip)
    except ValueError:
        return False
    # shortcut: linear scan; fine for an admin-sized list, use a prefix trie if it reaches thousands.
    return any(addr in net for net in gpNetDB)


def _dns64_uncache(qstate: module_qstate) -> None:
    """Stop DNS64 caching the AAAA it maps from this A. The wire TTL stays in ``rr_ttl``."""
    msg = getattr(qstate, "return_msg", None)
    rep = getattr(msg, "rep", None) if msg is not None else None
    if rep is None:
        return
    rep.ttl = 0
    for i in range(0, getattr(rep, "an_numrrsets", 0) or 0):
        rep.rrsets[i].entry.data.ttl = 0


def _gp_bypassed(qstate: module_qstate) -> bool:
    """True when every mesh client is on the Group Policy bypass list (exact IP or CIDR)."""
    if not pfb["gpListDB"]:
        return False
    # One answer reaches every client Unbound joined onto this query (issue #6074).
    # No query_reply, or an empty or unreadable address, cannot be confirmed bypassed.
    try:
        node, seen = qstate.mesh_info.reply_list, False
        checked: set[str] = set()  # one gpNetDB scan per distinct bypassed address
        while node:
            try:
                reply = node.query_reply
            except Exception:
                return False
            node = node.next
            if not reply:
                return False
            try:
                q_ip = reply.addr
            except Exception:
                return False
            if not q_ip:
                return False
            if q_ip in checked:
                seen = True
                continue
            if not (gpListDB.get(q_ip) is not None or (bool(gpNetDB) and _gp_net_match(q_ip))):
                return False
            checked.add(q_ip)
            seen = True
        return seen
    except Exception:
        return False


def _load_user_regex_entries(config: ConfigParser) -> list[tuple[str, str]]:
    """Load normalized user regex rows from MAIN.regex_list."""
    if config.has_option("MAIN", "regex_list"):
        encoded = config.get("MAIN", "regex_list", raw=True)
        try:
            text = base64.b64decode(encoded.encode("ascii"), validate=True).decode("utf-8")
        except (UnicodeError, ValueError) as e:
            sys.stderr.write("[pfBlockerNG]: Failed to decode MAIN.regex_list: {}".format(e))
            return []

        entries: list[tuple[str, str]] = []
        names: set[str] = set()
        row_number = 0
        for line in re.split(r"[\r\n]+", text):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            row_number += 1
            pattern, description = pfb_split_regex_line(line)
            pattern = pattern.rstrip()
            if not pattern:
                continue
            if description is not None:
                description = pfb_split_regex_line(description)[0]
                name = re.sub(r"\W", "", description.strip().replace(" ", "_"), flags=re.ASCII)
            else:
                name = "Regex_{}".format(row_number)
            name = name.lower()
            # A renamed row may meet a later description's name: append until free (#5154).
            while name in names:
                name = "{}_{}".format(name, row_number)
            names.add(name)
            entries.append((name, pattern))
        return entries

    return []


def init_standard(id: int, env: module_env) -> bool:
    global \
        pfb, \
        rcodeDB, \
        decisionDB, \
        _dnsbl_last_event, \
        noAAAADB, \
        gpListDB, \
        gpNetDB, \
        safeSearchDB, \
        maxmindReader, \
        pfb_task_queue, \
        pfb_worker_thread, \
        pfb_db_queue, \
        pfb_db_worker_thread, \
        pfb_reload_watcher_thread, \
        pfb_reload_stop, \
        pfb_control_watcher_thread, \
        pfb_control_stop, \
        pfb_query_watcher_thread, \
        pfb_query_stop

    # issue #3058: build duration, reported on the "script loaded" line below.
    init_started = time.monotonic()

    if not register_inplace_cb_reply(inplace_cb_reply, env, id):
        log_info("[pfBlockerNG]: Failed register_inplace_cb_reply")
        return False

    if not register_inplace_cb_reply_cache(inplace_cb_reply_cache, env, id):
        log_info("[pfBlockerNG]: Failed register_inplace_cb_reply_cache")
        return False

    if not register_inplace_cb_reply_local(inplace_cb_reply_local, env, id):
        log_info("[pfBlockerNG]: Failed register_inplace_cb_reply_local")
        return False

    if not register_inplace_cb_reply_servfail(inplace_cb_reply_servfail, env, id):
        log_info("[pfBlockerNG]: Failed register_inplace_cb_reply_servfail")
        return False

    # Issue #267: register the upstream-facing query_response callback. It fires on the
    # raw server response BEFORE Unbound builds the client reply, preserving the upstream
    # RA/AA bits + EDNS options (including EDE). Registered defensively: a failure (or
    # an Unbound too old to expose this callback) must not break module init.
    try:
        if not register_inplace_cb_query_response(inplace_cb_query_response, env, id):
            log_info("[pfBlockerNG]: Failed register_inplace_cb_query_response")
    except Exception as _e:
        sys.stderr.write("[pfBlockerNG] register_inplace_cb_query_response: {}\n".format(_e))

    # Store previous error message to avoid repeating
    pfb["p_err"] = ""

    # Log stderr to file
    class log_stderr(object):
        def __init__(self, logger: logging.Logger) -> None:
            self.logger = logger
            self.linebuf = ""

        def write(self, msg: str) -> None:
            if msg != pfb["p_err"]:
                pfb_async(self.logger.log, logging.ERROR, msg.rstrip())
            pfb["p_err"] = msg

    # The log folder is root's: root makes py_error.log, dnsbl.log and dns_reply.log for this
    # account before Unbound loads the module, which can rename, remove or create nothing there.
    logfile = "/var/log/pfblockerng/py_error.log"
    log_format = "%(asctime)s|%(levelname)s| %(message)s"
    log_error = None
    try:
        logging.basicConfig(format=log_format, filename=logfile, filemode="a")
    except OSError as e:
        # No py_error.log (a failed mount, a folder the hook skipped): the module still loads, and
        # its messages go to the stderr Unbound gave it, never back through this logger.
        # Only the text: the exception would hold this frame, and with it the loaded lists.
        log_error = str(e)
        logging.basicConfig(format=log_format, stream=sys.stderr)
    sys.stderr = log_stderr(logging.getLogger("pfb_stderr"))
    if log_error is not None:
        sys.stderr.write("[pfBlockerNG]: Cannot write {}: {}".format(logfile, log_error))

    for l_file in ("dnsbl", "dns_reply"):
        lfile = "/var/log/pfblockerng/" + l_file + ".log"
        if os.path.isfile(lfile) and not os.access(lfile, os.W_OK):
            sys.stderr.write("[pfBlockerNG]: Cannot write {}: not writable by this account".format(lfile))

    if not pfb["mod_threading"]:
        sys.stderr.write("[pfBlockerNG]: Failed to load python module 'threading': {}".format(pfb["mod_threading_e"]))

    if not pfb["mod_ipaddress"]:
        sys.stderr.write("[pfBlockerNG]: Failed to load python module 'ipaddress': {}".format(pfb["mod_ipaddress_e"]))

    if not pfb["mod_maxminddb"]:
        sys.stderr.write("[pfBlockerNG]: Failed to load python module 'maxminddb': {}".format(pfb["mod_maxminddb_e"]))

    if not pfb["mod_sqlite3"]:
        sys.stderr.write("[pfBlockerNG]: Failed to load python module 'sqlite3': {}".format(pfb["mod_sqlite3_e"]))

    # Initialize default settings
    pfb["dnsbl_ipv4"] = ""
    pfb["dnsbl_ipv6"] = ""
    pfb["dataDB"] = False
    pfb["zoneDB"] = False
    pfb["hstsDB"] = False
    pfb["whiteDB"] = False
    pfb["regexDB"] = False
    # ADR-07: allow-regex container (@@/re/) and the $important/$badfilter fast-path
    # flag. Both are inert today (no ABP rule is parsed yet) -- the matcher keeps its
    # existing early-exit path while important_rules is False (behaviour-preserving).
    pfb["allowRegexDB"] = False
    pfb["important_rules"] = False
    # ADR-07 regex-safety defaults: opt-in length cap OFF; shared admission gate
    # and the runtime slow-match warning are always active. MAIN ini may override
    # regex_cap and regex_warn_ms; it cannot disable the admission gate.
    pfb["regex_cap"] = False
    pfb["regex_warn_ms"] = REGEX_WARN_MS_DEFAULT
    pfb["gpListDB"] = False
    pfb["noAAAADB"] = False
    pfb["python_idn"] = False
    # ADR-08: the IDN-feature mode, derived from python_idn (see idn_mode_from_legacy).
    # Default OFF; the ini load below recomputes it from the loaded python_idn.
    pfb["idn_mode"] = IdnMode.Off
    # ADR-08: the two Confusable-mode sub-toggles. block_malicious is DEFAULT-ON
    # (a cross-script confusable homograph blocks unless the operator disables it);
    # escalate_suspicious is OPT-IN (a suspicious/flagged anomaly only alerts unless the
    # operator escalates it to a block). Both only act in IDN_MODE_CONFUSABLE.
    pfb["python_idn_block_malicious"] = True
    pfb["python_idn_escalate_suspicious"] = False
    # TLD-Allow defaults. The PHP ini writer always emits these three MAIN keys, so
    # the config.has_option() loads below normally populate them -- but default them
    # here too so a hand-edited/corrupted ini that drops the keys can't KeyError on
    # the unconditional reads (TLD-Allow check + manifest cfg). ``tld_allow_list`` is a
    # list (the ini load below populates it via ``parse_tld_allow()``, issue #713);
    # evaluate_domain's TLD-Allow arm requires a non-empty ``cfg["tld_allow_list"]`` before
    # testing ``tld not in cfg["tld_allow_list"]``, so the empty-list default here is a
    # no-op rather than a block-everything trap.
    pfb["tld_allow"] = False
    pfb["tld_allow_list"] = []
    pfb["psl_include_private"] = True
    pfb["psl_allow_private"] = False
    # issue #2371: feed-at-suffix PSL policy, per PSL section. Default "honor" -- the
    # ini load below recomputes this from the loaded value, validated against
    # {"ignore", "apex", "honor"}, else "honor"; build() enforces it on FEED entries
    # at suffix boundaries.
    pfb["psl_feed_private_policy"] = "honor"
    pfb["psl_feed_icann_policy"] = "honor"
    pfb["python_tld_seg"] = 0
    # issue #1255: DNSBL Wildcard Blocking (TLD) -- a DIFFERENT feature from
    # tld_allow ("TLD Allow") above. Gates the public-suffix oracle exactly like
    # python_hsts/pfb_py_hsts below (shipped file + ini enable flag).
    pfb["python_tld_wildcard"] = False
    # Max entries in the per-domain decision cache (LRU). WebUI-configurable.
    pfb["decisiondb_max"] = _DECISIONDB_MAX_DEFAULT
    pfb["python_hsts"] = False
    pfb["python_reply"] = False
    pfb["python_cname"] = False
    pfb["safeSearchDB"] = False
    pfb["group_policy"] = False
    pfb["python_enable"] = False
    pfb["python_nolog"] = False
    pfb["metrics_client_ip"] = False
    pfb["metrics_privacy_epochs"] = {}
    pfb["python_control"] = False
    # PFBL-03: the legacy DNS-TXT control transport is OFF by default and gated behind
    # this separate opt-in. DNSBL control is CLI-driven (pfblockerng dnsbl-control ...) via
    # the local privileged command file; the DNS-TXT path is deprecated and less secure,
    # and will be removed in a future release (no fixed version). A startup warning is
    # logged when it is enabled (see the config ingest in init_standard).
    pfb["python_control_legacy"] = False
    pfb["python_maxmind"] = False
    pfb["python_blocking"] = False
    pfb["python_blacklist"] = False
    pfb["sqlite3_dnsbl_con"] = False
    pfb["sqlite3_resolver_con"] = False
    pfb["async_worker"] = False
    pfb["reload_watcher"] = False
    pfb["control_watcher"] = False
    pfb["query_watcher"] = False
    pfb["forwarding"] = False
    # Above this module the mapped answer never comes back here to be judged.
    _module_conf = getattr(getattr(env, "cfg", None), "module_conf", "")
    _module_words = _module_conf.split() if isinstance(_module_conf, str) else ()
    pfb["dns64"] = "python" in _module_words and "dns64" in _module_words[_module_words.index("python") + 1 :]
    _dns64_aaaa.clear()

    # DNSBL Python files
    pfb["pfb_unbound.ini"] = "pfb_unbound.ini"
    pfb["pfb_py_whitelist"] = "pfb_py_whitelist.txt"
    pfb["pfb_py_zone"] = "pfb_py_zone.txt"
    pfb["pfb_py_data"] = "pfb_py_data.txt"
    pfb["pfb_py_hsts"] = "pfb_py_hsts.txt"
    pfb["pfb_py_top1m"] = "pfb_py_top1m.txt"
    # issue #1255: shipped TLD-Wildcard public-suffix oracle -- staged by
    # dnsbl_cache_stage() exactly like pfb_py_hsts above.
    pfb["pfb_py_psl"] = "dnsbl_psl"
    pfb["pfb_py_ss"] = "pfb_py_ss.txt"
    # ADR-65: the per-feed manifest is the sole DNSBL source. Init builds matcher
    # structures from its raw feed snapshots; a missing/invalid manifest fails loud
    # and leaves them empty. Python emits the loaded entry count separately.
    pfb["pfb_py_sources"] = "pfb_py_sources.json"
    # ADR-10: the zero-downtime RELOAD SENTINEL. Path is chroot-relative (Unbound
    # is chrooted at /var/unbound, the module's CWD) -- so the in-chroot absolute path
    # PHP/shell must write is /var/unbound/pfb_py_reload. PHP atomically publishes the
    # new manifest + per-feed raw, then writes a monotonically-advancing GENERATION ID
    # (a base-10 integer, first line) into this file; the reload-watcher thread wakes on
    # the directory change, reads the generation, and on an ADVANCE runs
    # rebuild_and_swap() off the query threads. Correctness rides on the atomic publish
    # + the generation compare, NOT on notify latency (a missed event only delays).
    pfb["pfb_py_reload"] = "pfb_py_reload"
    # issue #5498: read before the lists are, so a reload published while they are built is an advance for the watcher.
    reload_baseline = _reload_read_generation(pfb["pfb_py_reload"])
    # ADR-10: the APPLIED-generation marker. After the watcher successfully swaps in the
    # snapshot for generation N it writes N here (atomic temp+rename, first line). PHP's
    # data fast path waits (bounded) for this to reach the generation it just flipped
    # before returning, so the reload call returns only once the new lists are LIVE --
    # restoring the "lists live on return" invariant the restart had (the ADR-12 post
    # hook + the #51 alert page + the smoke suite then observe the new state, not a
    # pending swap). Host path /var/unbound/pfb_py_reload.applied; chroot-relative here.
    pfb["pfb_py_reload_applied"] = "pfb_py_reload.applied"
    # PFBL-03: the local privileged DNSBL-control command channel. PHP/shell (root only)
    # atomically publishes a small JSON record carrying a monotonically-advancing
    # sequence + the command; the control-watcher thread wakes on the directory change,
    # ignores any record whose seq <= the last applied (exactly-once + replay safety),
    # and routes a fresh one through pfb_apply_control_command(). Chroot-relative
    # (Unbound's CWD is /var/unbound) -> host path /var/unbound/pfb_py_control. The
    # writer keeps owner root, group unbound, mode 0640: root WRITES, unbound READS via
    # group -- authorization is "only root may write" (no group/other write).
    pfb["pfb_py_control"] = "pfb_py_control"
    # issue #5559: read before the lists are, so a command sent while they are built is an advance for the watcher.
    control_baseline = (_control_read_record(pfb["pfb_py_control"]) or {}).get("seq")
    if not isinstance(control_baseline, int):
        control_baseline = 0
    # PFBL-03: the APPLIED-sequence marker (mirrors pfb_py_reload.applied). After the
    # control-watcher applies a record with seq N it writes N here (atomic temp+rename),
    # so the writer can confirm execution. Host path /var/unbound/pfb_py_control.applied.
    pfb["pfb_py_control_applied"] = "pfb_py_control.applied"
    # issue #3125: fingerprint the staged shipped modules so PHP can restart the Resolver
    # iff their code differs from what THIS init loaded. Best-effort: a failure must
    # never abort init -- an absent marker simply reads as drift in PHP.
    pfb["pfb_py_module_applied"] = "pfb_py_module.applied"
    fp = _module_fingerprint(PFB_MODULE_CODE_FILES)
    if fp is not None:
        _module_write_applied(pfb["pfb_py_module_applied"], fp)
    # ADR-65: the read-only DNSBL decision query channel. A local consumer writes a
    # JSON request here; the query watcher answers into the reply path below. Chroot-
    # relative, same reasoning as pfb_py_control above.
    pfb["pfb_py_query"] = "pfb_py_query"
    pfb["pfb_py_query_reply"] = "pfb_py_query.reply"
    pfb["pfb_py_count"] = "pfb_py_count"
    # ADR-07: admitted feed + user regex count consumed by sync_package_pfblockerng().
    pfb["pfb_py_regex_count"] = "pfb_py_regex_count"
    # The resident maps' entry total (whitelist, HSTS, PSL, TOP1M) for PHP's RAM gate.
    pfb["pfb_py_resident_count"] = "pfb_py_resident_count"
    # ADR-48 (issue #789): the per-entry reject tally artifact (BuildResult.rejects,
    # a JSON array of nonzero-total {feed, group, shape, wire_cap} rows) -- PHP reads
    # it after a DNSBL run and emits the canonical stage=entries line. Chroot-relative
    # bare name, exactly like pfb_py_count above (the manifest-boundary discipline).
    pfb["pfb_py_reject_stats"] = "pfb_py_reject_stats.json"
    # ADR-61: Python's OWN parse-stage status ledger (chroot-relative, alongside
    # pfb_py_reload) -- written/cleared by pfb_py_status_open()/close(); PHP only reads it.
    pfb["pfb_py_status"] = "pfb_py_status.json"
    pfb["pfb_py_dnsbl"] = "pfb_py_dnsbl.sqlite"
    pfb["pfb_py_resolver"] = "pfb_py_resolver.sqlite"
    pfb["maxminddb"] = "/usr/local/share/GeoIP/GeoLite2-Country.mmdb"

    # Issue #1349: the unconsumed reports cache is retired. Sweep the exact legacy
    # SQLite family at startup so upgrades do not strand a base/WAL/SHM sidecar.
    for stale in ("pfb_py_cache.sqlite", "pfb_py_cache.sqlite-wal", "pfb_py_cache.sqlite-shm"):
        try:
            os.remove(stale)
        except OSError:
            pass

    # List of HSTS preload TLDs
    pfb["hsts_tlds"] = (
        "android",
        "app",
        "bank",
        "chrome",
        "dev",
        "foo",
        "gle",
        "gmail",
        "google",
        "hangout",
        "insurance",
        "meet",
        "new",
        "page",
        "play",
        "search",
        "youtube",
    )

    # Initialize dicts/lists. The maps the snapshot holds are locals: a module global would keep the
    # lists loaded here in memory after a reload replaces the snapshot (issue #5499).
    dataDB: dict[str, Any] = {}
    zoneDB: dict[str, Any] = {}
    # Built with the preset cap; the configured value (read from the ini below) is
    # applied to .maxsize while the cache is still empty.
    decisionDB = _LruCache(pfb["decisiondb_max"])
    _dnsbl_last_event = None
    safeSearchDB = defaultdict(list)
    feedGroupIndexDB: dict[int, Any] = {}

    regexDB: dict[str, Any] = {}
    allowRegexDB: dict[str, Any] = {}
    userRegexDB: dict[str, Any] = {}
    userAllowRegexDB: dict[str, Any] = {}
    psl_rules = PslRules()
    top1m_count = 0
    builtin_log_flag = "0"
    # ADR-07: clear the runtime warn rate-limit on a (re)load so a fresh regex set
    # starts with clean warn bookkeeping.
    _regex_warned.clear()
    # Drop the literal-prefilter index caches so a fresh build occurs on the next
    # query (the new regex dicts are different objects; the identity check would
    # catch this anyway, but releasing the slot here avoids holding the old DB).
    global _block_regex_index, _allow_regex_index, _user_block_regex_index, _user_allow_regex_index
    _block_regex_index = None
    _allow_regex_index = None
    _user_block_regex_index = None
    _user_allow_regex_index = None
    whiteDB: dict[str, Any] = {}
    hstsDB: dict[str, Any] = {}
    gpListDB = defaultdict(str)
    # issue #5951: a timer started before this load no longer owns a removal.
    with _gp_bypass_timer_lock:
        _gp_bypass_timer.clear()
    gpNetDB = []
    noAAAADB = defaultdict(str)
    feedGroupDB: defaultdict[str, Any] = defaultdict(str)

    # Read pfb_unbound.ini settings
    config = _load_ini_config()
    if config is not None:
        if config.has_section("MAIN"):
            if config.has_option("MAIN", "metrics_client_ip"):
                pfb["metrics_client_ip"] = config.getboolean("MAIN", "metrics_client_ip")
            if config.has_option("MAIN", "python_enable"):
                pfb["python_enable"] = config.getboolean("MAIN", "python_enable")
            if config.has_option("MAIN", "python_reply"):
                pfb["python_reply"] = config.getboolean("MAIN", "python_reply")
            if config.has_option("MAIN", "python_blocking"):
                pfb["python_blocking"] = config.getboolean("MAIN", "python_blocking")
            if config.has_option("MAIN", "python_hsts"):
                pfb["python_hsts"] = config.getboolean("MAIN", "python_hsts")
            if config.has_option("MAIN", "python_tld_wildcard"):
                pfb["python_tld_wildcard"] = config.getboolean("MAIN", "python_tld_wildcard")
            if config.has_option("MAIN", "python_idn"):
                pfb["python_idn"] = config.getboolean("MAIN", "python_idn")
            # ADR-08: the IDN mode. The PHP ini writer emits idn_mode = ''|on|confusable;
            # honour it when present, else fall
            # back to the legacy derivation ('on'->All-IDN, off->Off) for a config
            # written before the key existed.
            if config.has_option("MAIN", "idn_mode"):
                _raw_idn = config.get("MAIN", "idn_mode").strip().lower()
                if _raw_idn == "":
                    pfb["idn_mode"] = IdnMode.Off
                elif _raw_idn in (IDN_MODE_OFF, IDN_MODE_ALL, IDN_MODE_CONFUSABLE):
                    pfb["idn_mode"] = IdnMode(_raw_idn)
                else:
                    pfb["idn_mode"] = idn_mode_from_legacy(pfb["python_idn"])
            else:
                pfb["idn_mode"] = idn_mode_from_legacy(pfb["python_idn"])
            # ADR-08: the two Confusable sub-toggles. Read the MAIN keys when the
            # PHP ini writer emits them, else keep the defaults (block_malicious
            # ON, escalate OFF).
            if config.has_option("MAIN", "python_idn_block_malicious"):
                pfb["python_idn_block_malicious"] = config.getboolean("MAIN", "python_idn_block_malicious")
            if config.has_option("MAIN", "python_idn_escalate_suspicious"):
                pfb["python_idn_escalate_suspicious"] = config.getboolean("MAIN", "python_idn_escalate_suspicious")
            # issue #713: config.getint() raises ValueError on a non-integer ini value.
            # Unlike the regex_warn_ms getfloat read above (already guarded), these
            # two getint reads were UNGUARDED -- a malformed
            # python_tld_seg/decisiondb_max value threw out of module init and took the
            # whole Unbound Python module down. _parse_ini_int() mirrors the regex_*
            # try/except-ValueError guard; keep the current default on a parse failure,
            # and only touch decisionDB.maxsize when the parse actually succeeded.
            if config.has_option("MAIN", "python_tld_seg"):
                parsed_tld_seg = _parse_ini_int(config, "MAIN", "python_tld_seg")
                if parsed_tld_seg is not None:
                    pfb["python_tld_seg"] = parsed_tld_seg
            if config.has_option("MAIN", "decisiondb_max"):
                parsed_decisiondb_max = _parse_ini_int(config, "MAIN", "decisiondb_max")
                if parsed_decisiondb_max is not None:
                    pfb["decisiondb_max"] = parsed_decisiondb_max
                    decisionDB.maxsize = pfb["decisiondb_max"]
            if config.has_option("MAIN", "tld_allow"):
                pfb["tld_allow"] = config.getboolean("MAIN", "tld_allow")
            if config.has_option("MAIN", "tld_allow_list"):
                pfb["tld_allow_list"] = parse_tld_allow(config.get("MAIN", "tld_allow_list"))
            if config.has_option("MAIN", "psl_include_private"):
                pfb["psl_include_private"] = config.getboolean("MAIN", "psl_include_private")
            if config.has_option("MAIN", "psl_allow_private"):
                pfb["psl_allow_private"] = config.getboolean("MAIN", "psl_allow_private")
            # issue #2371: feed-at-suffix PSL policy. Validate against the recognised
            # vocabulary; a missing option, an empty value, or an unrecognised token all
            # keep the "honor" default set above (mirrors the idn_mode read above).
            if config.has_option("MAIN", "psl_feed_private_policy"):
                _raw_feed_private_policy = config.get("MAIN", "psl_feed_private_policy").strip().lower()
                if _raw_feed_private_policy in ("ignore", "apex", "honor"):
                    pfb["psl_feed_private_policy"] = _raw_feed_private_policy
                else:
                    pfb["psl_feed_private_policy"] = "honor"
            if config.has_option("MAIN", "psl_feed_icann_policy"):
                _raw_feed_icann_policy = config.get("MAIN", "psl_feed_icann_policy").strip().lower()
                if _raw_feed_icann_policy in ("ignore", "apex", "honor"):
                    pfb["psl_feed_icann_policy"] = _raw_feed_icann_policy
                else:
                    pfb["psl_feed_icann_policy"] = "honor"
            if config.has_option("MAIN", "dnsbl_ipv4"):
                pfb["dnsbl_ipv4"] = config.get("MAIN", "dnsbl_ipv4")
            if config.has_option("MAIN", "dnsbl_ipv6"):
                pfb["dnsbl_ipv6"] = config.get("MAIN", "dnsbl_ipv6")
            if config.has_option("MAIN", "python_nolog"):
                pfb["python_nolog"] = config.getboolean("MAIN", "python_nolog")
            if config.has_option("MAIN", "python_cname"):
                pfb["python_cname"] = config.getboolean("MAIN", "python_cname")
            if config.has_option("MAIN", "python_control"):
                pfb["python_control"] = config.getboolean("MAIN", "python_control")
            if config.has_option("MAIN", "python_control_legacy"):
                pfb["python_control_legacy"] = config.getboolean("MAIN", "python_control_legacy")
            warn_if_legacy_control_enabled(pfb["python_control_legacy"])

            if config.has_option("MAIN", "forwarding"):
                pfb["forwarding"] = config.getboolean("MAIN", "forwarding")

            # ADR-07: ``regex_cap`` is the opt-in length cap for feed and user patterns;
            # the shared admission gate and the runtime slow-match warning are always on.
            # Missing settings use cap OFF and the measured runtime defaults.
            if config.has_option("MAIN", "regex_cap"):
                pfb["regex_cap"] = config.getboolean("MAIN", "regex_cap")
            if config.has_option("MAIN", "regex_warn_ms"):
                try:
                    pfb["regex_warn_ms"] = config.getfloat("MAIN", "regex_warn_ms")
                except ValueError:
                    pass

            if pfb["dnsbl_ipv6"] == "":
                pfb["dnsbl_ipv6"] = "::"

            # List of DNS R_CODES
            rcodeDB = dict(_RCODE_NAMES)

        if pfb["python_enable"]:
            # Enable the Blacklist functions (IDN). ADR-08: ANY active IDN mode (All-IDN
            # via the legacy python_idn flag, OR Confusable) needs the blacklist machinery
            # (whitelist load + stats) -- the Confusable matcher feeds is_found like a feed.
            if pfb["python_idn"] or pfb["idn_mode"] is not IdnMode.Off:
                pfb["python_blacklist"] = True

            # Enable the Blacklist functions (TLD Allow). issue #713: tld_allow_list is a
            # LIST (parse_tld_allow()'s output) -- `!= ""` compares a list to a str,
            # which is ALWAYS True, so an empty/degenerate TLD-Allow value used to force
            # this on regardless of content. Plain truthiness is the correct guard: an
            # empty list (no configured TLDs) must NOT enable the blacklist gate.
            if pfb["tld_allow"] and pfb["tld_allow_list"]:
                pfb["python_blacklist"] = True

            # Collect user-defined Regex patterns: the always-on admission gate and the
            # opt-in length cap apply to this un-vetted list; the list has no rule limit.
            user_regex = _dnsbl_compile_user_regex(_load_user_regex_entries(config), pfb["regex_cap"])
            if user_regex:
                userRegexDB.update(user_regex)
                pfb["python_blacklist"] = True

            # Collect user-defined no AAAA domains
            if config.has_section("noAAAA"):
                noaaaa_config = config.items("noAAAA")
                if noaaaa_config:
                    try:
                        for key, line in noaaaa_config:
                            data = line.rstrip("\r\n").split(",")
                            if data and len(data) == 2:
                                if data[1] == "1":
                                    wildcard = True
                                else:
                                    wildcard = False
                                noAAAADB[data[0]] = wildcard
                            else:
                                sys.stderr.write(
                                    "[pfBlockerNG]: Failed to parse: noAAAA: row:{} line:{}".format(key, line)
                                )

                        pfb["noAAAADB"] = True
                    except Exception as e:
                        sys.stderr.write("[pfBlockerNG]: Failed to load no AAAA domain list: {}".format(e))
                        pass

            # Collect user-defined Group Policy Global Bypass List
            _load_gp_bypass_list(config)

            # Collect SafeSearch Redirection list
            _load_safesearch_db()

            # ADR-65: the manifest is the SOLE DNSBL source -- an absent/unparseable/
            # unbuildable manifest leaves dataDB/zoneDB/whiteDB EMPTY (no fallback);
            # the loud ledger entry opened below signals the failure instead.
            dnsbl_built = False
            build_result = dnsbl_build_from_manifest(pfb["pfb_py_sources"])
            if build_result is not None:
                # The freshly-built structures; the snapshot below takes them.
                dataDB = build_result.data_db
                zoneDB = build_result.zone_db
                feedGroupIndexDB = build_result.feed_group_index_db
                whiteDB = build_result.white_db
                psl_rules = build_result.psl_rules
                top1m_count = build_result.top1m_count
                builtin_log_flag = build_result.builtin_log_flag

                # ADR-07: load the feed block-regex into regexDB and the @@/re/ allow-regex
                # into allowRegexDB (feed regex carry an explicit band + $important), and the
                # Custom_List /re/ and @@/re/ rows into userRegexDB / userAllowRegexDB behind
                # the MAIN.regex_list patterns compiled above (user regex are the {re, band}
                # payloads PRIO_USER_BLOCK (5) / PRIO_USER_ALLOW (6), sovereign over feed allows).
                regexDB.update(build_result.regex_db)
                allowRegexDB.update(build_result.allow_regex_db)
                userRegexDB.update(build_result.user_regex_db)
                userAllowRegexDB.update(build_result.user_allow_regex_db)

                pfb["zoneDB"] = bool(zoneDB)
                pfb["dataDB"] = bool(dataDB)
                pfb["whiteDB"] = bool(whiteDB)
                pfb["regexDB"] = bool(regexDB)
                pfb["allowRegexDB"] = bool(allowRegexDB)
                # The fast path stays byte-identical while important_rules is False; it
                # flips True only when an ABP $important / feed @@ / feed regex / user regex (Regex List
                # or Custom_List) loaded.
                pfb["important_rules"] = bool(build_result.important_rules or userRegexDB)
                if dataDB or zoneDB or regexDB or allowRegexDB or userRegexDB or userAllowRegexDB:
                    pfb["python_blacklist"] = True

                # Emit pfb_py_count (the LOADED total) that pfb_update_unbound() reads for the UI.
                dnsbl_emit_count(pfb["pfb_py_count"], build_result.counts)
                # ADR-48 (issue #789): emit the per-entry reject tally artifact
                # alongside the count -- PHP reads it after this run and emits
                # stage=entries for any feed with a nonzero bucket.
                dnsbl_emit_reject_stats(pfb["pfb_py_reject_stats"], build_result.rejects)
                dnsbl_built = True

            # ADR-65: seed the pass-through index for the retired CSV loader's close-only compatibility call.
            feedGroup_index = 0

            # Zone/Data dicts -- or close their entries when the manifest built them.
            feedGroup_index = _load_zone_and_data_dbs(dnsbl_built, feedGroupDB, feedGroup_index)

            # Clear temporary Feed/Group/Index list
            feedGroupDB.clear()

            # Whitelist/HSTS dicts -- or close their entries when the blacklist gate is off.
            hstsDB = _load_whitelist_and_hsts_dbs(dnsbl_built)

            # Emit the admitted regex total (feed and user, block and allow) for PHP's
            # DNSBL_Regex alias, even when only feed regex is enabled.
            dnsbl_emit_count(
                pfb["pfb_py_regex_count"],
                len(regexDB) + len(allowRegexDB) + len(userRegexDB) + len(userAllowRegexDB),
            )
            # And the resident maps' entry total, for PHP's pre-flip RAM gate.
            dnsbl_emit_count(
                pfb["pfb_py_resident_count"],
                len(whiteDB) + len(hstsDB) + _psl_rule_count(psl_rules) + top1m_count,
            )

            # Validate SQLite3 database connections. A False validate (issue #900)
            # is the corrupt/broken-DB case -- _validate_db_with_recovery deletes
            # the file and retries once; still False just leaves the flag off (no
            # crash, no infinite retry) and is logged loudly.
            if pfb["mod_sqlite3"]:
                # Enable Resolver query statistics
                if _validate_db_with_recovery(DB_RESOLVER):
                    pfb["sqlite3_resolver_con"] = True
                else:
                    sys.stderr.write("[pfBlockerNG]: Failed to open pfb_py_resolver.sqlite database\n")

                # Enable DNSBL statistics -- forwarding-gated too, not just
                # blacklist-gated (issue #860; see _dnsbl_stats_wanted).
                if _dnsbl_stats_wanted():
                    if _validate_db_with_recovery(DB_DNSBL):
                        pfb["sqlite3_dnsbl_con"] = True
                    else:
                        sys.stderr.write("[pfBlockerNG]: Failed to open pfb_py_dnsbl.sqlite database\n")

            # Open MaxMind db reader for DNS Reply GeoIP logging
            if pfb["mod_maxminddb"] and pfb["python_reply"] and os.path.isfile(pfb["maxminddb"]):
                try:
                    maxmindReader = open_country_db(pfb["maxminddb"])
                    pfb["python_maxmind"] = True
                except Exception as e:
                    sys.stderr.write("[pfBlockerNG]: Failed to open MaxMind DB: {}".format(e))
                    pass
        else:
            # issue #1049: python_enable OFF skips every DNSBL loader above --
            # close their parse-stage entries instead of stranding them open.
            _close_dnsbl_loader_entries_when_disabled()
    else:
        log_info("[pfBlockerNG]: Failed to load ini configuration. Ini file missing.")

    # ADR-10: BUNDLE the loaded matcher strata into ONE immutable Snapshot and
    # install it through the shared fail-closed rebuild_and_swap(). Up to here init
    # populated the scratch locals (dataDB/zoneDB/whiteDB/regexDB/allowRegexDB/userRegexDB/
    # userAllowRegexDB/feedGroupIndexDB/hstsDB) exactly as before -- from the manifest build(), plus
    # the user REGEX ini and the HSTS file; the
    # ``important_rules`` fast-path gate sits in pfb["important_rules"]. The builder
    # closure wraps those SAME dict objects into a fresh Snapshot (no copy, no shape
    # change), and rebuild_and_swap is the SINGLE place the ``_snapshot`` ref is bound
    # (one GIL-atomic store; the zero-downtime reload-watcher reuses this same point). It
    # runs on BOTH the python_enable and the else (empty dicts) paths, so a
    # snapshot is always present for operate(). Decision-identical to the old per-global
    # read -- the same dict objects, just bundled (pinned by the retained ADR-06/07
    # oracles). Net init behaviour is UNCHANGED: this builder never returns None (so the
    # swap always succeeds at init), the decisionDB.clear() is a no-op on the cache init
    # just re-created empty, and
    # ``emit_counts=False`` keeps init's existing path-specific inline count emits
    # (pfb_py_count after a successful manifest build + pfb_py_regex_count on the
    # enabled path) -- the swap must NOT re-emit here or the manifest-failure/disabled
    # paths would gain count writes they do not make today. The background reload-watcher
    # caller uses the default emit_counts=True.
    def _init_build_snapshot() -> Snapshot:
        return Snapshot(
            group_epochs=_db_group_epochs(
                _dnsbl_stats_wanted(),
                feedGroupIndexDB,
                dataDB,
                zoneDB,
                regexDB,
                userRegexDB,
            ),
            data_db=dataDB,
            zone_db=zoneDB,
            white_db=whiteDB,
            regex_db=regexDB,
            allow_regex_db=allowRegexDB,
            user_regex_db=userRegexDB,
            user_allow_regex_db=userAllowRegexDB,
            feed_group_index_db=feedGroupIndexDB,
            hsts_db=hstsDB,
            important_rules=bool(pfb["important_rules"]),
            counts=len(dataDB) + len(zoneDB),
            regex_count=len(regexDB) + len(allowRegexDB) + len(userRegexDB) + len(userAllowRegexDB),
            psl_rules=psl_rules,
            top1m_count=top1m_count,
            tld_allow_roots=_selected_tld_roots(pfb.get("tld_allow_list", ())),
            psl_include_private=bool(pfb.get("psl_include_private", True)),
            psl_allow_private=bool(pfb.get("psl_allow_private", False)),
            psl_feed_private_policy=str(pfb.get("psl_feed_private_policy", "honor")),
            psl_feed_icann_policy=str(pfb.get("psl_feed_icann_policy", "honor")),
            builtin_log_flag=builtin_log_flag,
        )

    rebuild_and_swap(_init_build_snapshot, emit_counts=False)
    _db_capture_privacy_epochs()

    # Start background DB-write worker (persistent sqlite connection, batched)
    if pfb["mod_threading"] and not pfb.get("db_worker"):
        try:
            pfb_db_queue = queue.Queue(maxsize=PFB_DB_QUEUE_MAXSIZE)
            pfb_db_worker_thread = threading.Thread(name="pfb_db_io", target=pfb_db_worker, daemon=True)
            pfb_db_worker_thread.start()
            pfb["db_worker"] = True
        except Exception as e:
            pfb["db_worker"] = False
            sys.stderr.write("[pfBlockerNG]: Failed to start DB I/O worker: {}".format(e))

    # Start background I/O worker (off-loads file/sqlite writes from the DNS path)
    if pfb["mod_threading"] and not pfb.get("async_worker"):
        try:
            pfb_task_queue = queue.Queue(maxsize=PFB_QUEUE_MAXSIZE)
            pfb_worker_thread = threading.Thread(name="pfb_async_io", target=pfb_async_worker, daemon=True)
            pfb_worker_thread.start()
            pfb["async_worker"] = True
        except Exception as e:
            pfb["async_worker"] = False
            sys.stderr.write("[pfBlockerNG]: Failed to start async I/O worker: {}".format(e))

    # ADR-10: start the zero-downtime reload-watcher (daemon). It waits on the reload
    # sentinel and runs a single-flight, RAM-gated rebuild_and_swap() off the query
    # threads on a generation advance -- no Unbound restart for a DNSBL-data update.
    if pfb["mod_threading"] and not pfb.get("reload_watcher"):
        try:
            pfb_reload_stop = threading.Event()
            pfb_reload_watcher_thread = threading.Thread(
                name="pfb_reload_watcher", target=pfb_reload_watcher, args=(reload_baseline,), daemon=True
            )
            pfb_reload_watcher_thread.start()
            pfb["reload_watcher"] = True
        except Exception as e:
            pfb["reload_watcher"] = False
            sys.stderr.write("[pfBlockerNG]: Failed to start reload watcher: {}".format(e))

    # PFBL-03: start the DNSBL-control command-channel reader (daemon) when the feature is
    # enabled. It waits on the control channel and routes a fresh command through the
    # shared handler off the query threads -- the local privileged transport that replaces
    # the DNS-TXT path.
    if pfb["mod_threading"] and pfb["python_control"] and not pfb.get("control_watcher"):
        try:
            pfb_control_stop = threading.Event()
            pfb_control_watcher_thread = threading.Thread(
                name="pfb_control_watcher", target=pfb_control_watcher, args=(control_baseline,), daemon=True
            )
            pfb_control_watcher_thread.start()
            pfb["control_watcher"] = True
        except Exception as e:
            pfb["control_watcher"] = False
            sys.stderr.write("[pfBlockerNG]: Failed to start control watcher: {}".format(e))

    # ADR-65: start the read-only DNSBL decision query channel (daemon), always-on --
    # gated on ``mod_threading`` only, no feature toggle (unlike the control watcher
    # above). It answers a local consumer's request with the live matcher's verdict,
    # off the query threads, with no counter/log/cache side effects.
    if pfb["mod_threading"] and not pfb.get("query_watcher"):
        try:
            pfb_query_stop = threading.Event()
            pfb_query_watcher_thread = threading.Thread(name="pfb_query_watcher", target=pfb_query_watcher, daemon=True)
            pfb_query_watcher_thread.start()
            pfb["query_watcher"] = True
        except Exception as e:
            pfb["query_watcher"] = False
            sys.stderr.write("[pfBlockerNG]: Failed to start query watcher: {}".format(e))

    pfb_setup_logging()

    # issue #3058: prefix kept verbatim (greps key on it). Each structure is named
    # rather than summed into one "entries" figure -- dnsbl and regex mirror the two
    # counts the product already publishes (pfb_py_count, pfb_py_regex_count), so the
    # log and the UI cannot disagree; whitelist is loaded but published nowhere else.
    log_info(
        "[pfBlockerNG]: init_standard script loaded in {:.1f}s (dnsbl {}, regex {}, whitelist {})".format(
            time.monotonic() - init_started,
            len(dataDB) + len(zoneDB),
            len(regexDB) + len(allowRegexDB) + len(userRegexDB) + len(userAllowRegexDB),
            len(whiteDB),
        )
    )
    return True


# ADR-08: IDN-feature mode selector (ADR-28 shared vocabulary 'on'/'confusable'/'off'
# across config.xml, py_unbound.ini, and this enum). IDN_MODE_OFF: the IDN feed never
# fires. IDN_MODE_ALL: block every xn-- query as feed="IDN" (prefix match only, no
# punycode decode); token "on" is the legacy value. IDN_MODE_CONFUSABLE: the TR39
# mixed-script analyzer tier. A config predating idn_mode (only python_idn=on|off)
# maps via idn_mode_from_legacy(): on->All, off/absent->Off.
IDN_MODE_OFF = "off"
IDN_MODE_ALL = "on"
IDN_MODE_CONFUSABLE = "confusable"


# ---------------------------------------------------------------------------
# ADR-28 §2.2 — IdnMode enum (the only Python runtime enum; pfb_unbound reads
# all toggles as bools via config.getboolean, so toggle/lenient enums have no
# Python consumer and live in PHP only).
#
# Rule: py_unbound.ini stored values NEVER change.  IdnMode is an INTERNAL
# runtime representation only; conversion at the READ boundary (pfb_global).
# The backing value equals the canonical ini string — byte-identical on write.
# ---------------------------------------------------------------------------


class IdnMode(Enum):
    """IDN-feature mode selector (ADR-08 §2.2, backed by canonical stored string).

    The backing values are the single shared vocabulary used by config.xml, py_unbound.ini,
    and the PHP PfbIdnMode enum: All reuses the legacy 'on' token (block-all-IDN), so a
    pre-4.0.0 install round-trips with no migration.
    """

    All = "on"
    Confusable = "confusable"
    Off = "off"

    @classmethod
    def default(cls) -> IdnMode:
        return cls.Off


def idn_mode_from_legacy(python_idn: bool) -> IdnMode:
    """Map the legacy on/off ``python_idn`` flag to an IDN mode.

    True ('on') -> IdnMode.All (today's block-all-IDN behaviour); False -> IdnMode.Off.
    The Confusable value cannot arise from the legacy flag -- it reaches Python only
    once the PHP UI emits it.
    """
    return IdnMode.All if python_idn else IdnMode.Off


def is_idn_domain(q_name: str) -> bool:
    return q_name.startswith("xn--") or ".xn--" in q_name


def idn_mode_decision(q_name: str, idn_mode: IdnMode) -> bool:
    """Pure IDN feed decision: should this query be blocked by the All-IDN feed?

    Returns True only in IdnMode.All on an xn-- query. IdnMode.Off and
    IdnMode.Confusable return False here -- the Confusable tier is decided by
    ``idn_confusable_action`` instead, not this gate. No punycode decode, no
    script work. Pinned by tests/test_adr08_mode_baseline.py.
    """
    return idn_mode is IdnMode.All and is_idn_domain(q_name)


# --------------------------------------------------------------------------- #
# ADR-08: TR39 cross-script IDN homoglyph analyzer (stdlib only). Each xn-- label
# is punycode-decoded, each code point's script read from unicodedata.name(), and
# a severity assigned PER LABEL (never unioned across the dot). Decode-safe: a
# malformed label is FLAGGED, never raised into operate(). Graded against the
# reference oracle + corpus in tests/test_adr08_*.
# --------------------------------------------------------------------------- #

SEV_LEGIT = "legit"
SEV_SUSPICIOUS = "suspicious"
SEV_MALICIOUS = "malicious"
SEV_FLAGGED = "flagged"

LEVEL_ASCII = "ascii_only"
LEVEL_SINGLE = "single_script"
LEVEL_HIGHLY_RESTRICTIVE = "highly_restrictive"
LEVEL_NON_RESTRICTIVE = "non_restrictive"

# >=2 of the mutually-confusable trio in ONE label -> malicious (incl. Cyrillic+Greek).
# UTS#39 Highly Restrictive allow-set: single script, OR Latin + a CJK companion
# {Han, Hiragana, Katakana, Hangul, Bopomofo}.
CONFUSABLE_SET = frozenset({"Latin", "Cyrillic", "Greek"})
_HIGHLY_RESTRICTIVE_SET = frozenset({"Latin", "Han", "Hiragana", "Katakana", "Hangul", "Bopomofo"})
# ADR-08 Section 2: digits + hyphen are the EURid-exempt, letter-less "Common-only mix"
# -- legitimate and never touched in Confusable mode, even though they resolve to NO
# letter-script (same as an empty/control-char/emoji label, which stays flagged; #720).
_DIGIT_HYPHEN_CHARS = frozenset("0123456789-")
# #5319: a plain ASCII service label (_443, _25 of a TLSA/SRV name) is digits/hyphens after its underscore.
_SERVICE_LABEL_PREFIX = "_"
_SEV_ORDER = {SEV_LEGIT: 0, SEV_FLAGGED: 1, SEV_SUSPICIOUS: 2, SEV_MALICIOUS: 3}
_DECODE_ERRORS = (UnicodeDecodeError, UnicodeError, ValueError)
# unicodedata.name() leading token -> script; CJK ideographs name themselves "CJK".
_NAME_PREFIX_TO_SCRIPT = {"CJK": "Han"}
# Common ideographic Lo marks name() would misattribute (Lm marks drop out by category).
_COMMON_LO_MARKS = frozenset({0x3006, 0x303C})


def decode_idn_label(label: str) -> str:
    """Raw stdlib 'punycode' decode of one label (NOT 'idna'); MAY raise on malformed input."""
    if not label.startswith("xn--"):
        return label
    return label[4:].encode("ascii").decode("punycode")


def script_of(codepoint: int) -> tuple[str, ...]:
    """Script of a code point from its unicodedata.name() leading token; () for a transparent
    point (non-letter, Lm modifier mark, Common Lo mark, or unnamed -- contributes no script)."""
    ch = chr(codepoint)
    cat = unicodedata.category(ch)
    if cat[0] != "L" or cat == "Lm" or codepoint in _COMMON_LO_MARKS:
        return ()
    name = unicodedata.name(ch, "")
    if not name:
        return ()
    token = name.split(" ", 1)[0]
    return (_NAME_PREFIX_TO_SCRIPT.get(token, token.capitalize()),)


def resolved_script_set(text: str) -> set[str]:
    """Distinct scripts in ONE decoded label (Common/Inherited transparent; never unions)."""
    out: set[str] = set()
    for ch in text:
        out.update(script_of(ord(ch)))
    return out


def restriction_level(scripts: set[str], *, ascii_only: bool = False) -> str:
    """UTS#39 restriction level for a resolved script set (the documented intermediate)."""
    if ascii_only:
        return LEVEL_ASCII
    if len(scripts) == 1:
        return LEVEL_SINGLE
    if scripts and len(scripts) >= 2 and scripts <= _HIGHLY_RESTRICTIVE_SET:
        return LEVEL_HIGHLY_RESTRICTIVE
    return LEVEL_NON_RESTRICTIVE


def severity_of(text: str) -> str:
    """legit | suspicious | malicious | flagged for ONE decoded label (never unions across the dot)."""
    scripts = resolved_script_set(text)
    if len(scripts & CONFUSABLE_SET) >= 2:
        return SEV_MALICIOUS
    if not scripts:
        # A digits/hyphen-only label is the ADR-08 Section 2 Common-only carve-out --
        # legit, not flagged -- and so is a plain ASCII service label (_443). Every OTHER
        # scriptless label (empty, control-char, emoji, combining-marks-alone) stays
        # flagged (the decision-table's borderline call: "no letter-script -> flagged").
        body = text.removeprefix(_SERVICE_LABEL_PREFIX)
        return SEV_LEGIT if body and set(body) <= _DIGIT_HYPHEN_CHARS else SEV_FLAGGED
    if restriction_level(scripts) in (LEVEL_SINGLE, LEVEL_HIGHLY_RESTRICTIVE):
        return SEV_LEGIT
    return SEV_SUSPICIOUS


@dataclass(frozen=True)
class LabelVerdict:
    """Decode-safe analysis of ONE label; ``offending`` = the scripts to surface in the log."""

    a_label: str
    decoded: str | None
    scripts: frozenset[str]
    severity: str
    offending: frozenset[str]
    decode_error: str | None


@dataclass(frozen=True)
class NameVerdict:
    """Per-label analysis of a whole name.

    ``classify_idn`` takes the name's level and scripts from the most severe label;
    ``idn_confusable_action`` may return a copy narrowed to the label that decided a block.
    """

    a_name: str
    labels: tuple[LabelVerdict, ...]
    severity: str
    offending: frozenset[str]


def _offending_scripts(scripts: frozenset[str], severity: str) -> frozenset[str]:
    """The script(s) explaining a non-legit verdict (for the dual-form log line)."""
    if severity == SEV_MALICIOUS:
        return frozenset(scripts & CONFUSABLE_SET)
    if severity == SEV_SUSPICIOUS:
        return scripts
    return frozenset()


def classify_label(a_label: str) -> LabelVerdict:
    """Decode + classify ONE label, NEVER raising (a punycode decode error -> FLAGGED)."""
    try:
        decoded = decode_idn_label(a_label)
    except _DECODE_ERRORS as exc:
        return LabelVerdict(a_label, None, frozenset(), SEV_FLAGGED, frozenset(), type(exc).__name__)
    scripts = frozenset(resolved_script_set(decoded))
    sev = severity_of(decoded)
    return LabelVerdict(a_label, decoded, scripts, sev, _offending_scripts(scripts, sev), None)


def classify_idn(q_name: str) -> NameVerdict:
    """Classify a whole name PER LABEL; most-severe label wins, never unions across the dot."""
    verdicts = tuple(classify_label(lbl) for lbl in q_name.split("."))
    worst = verdicts[0]
    for v in verdicts[1:]:
        if _SEV_ORDER[v.severity] > _SEV_ORDER[worst.severity]:
            worst = v
    return NameVerdict(q_name, verdicts, worst.severity, worst.offending)


# ADR-08: the Confusable tier. Distinct feed/group labels so a homoglyph block
# is attributed apart from the blunt All-IDN feed ("IDN"/"DNSBL_IDN") and the alerts
# page / Reports can break it out. Malicious -> the Homoglyph feed; the suspicious/
# flagged (non-malicious anomaly) tier -> the Suspect feed.
IDN_FEED_MALICIOUS = "Homoglyph"
IDN_GROUP_MALICIOUS = "DNSBL_Homoglyph"
IDN_FEED_SUSPECT = "Homoglyph_Suspect"
IDN_GROUP_SUSPECT = "DNSBL_Homoglyph_Suspect"

# The three matcher actions the analyzer's severity maps to (mirrors the reference
# oracle's ACT_NONE/ACT_ALERT/ACT_BLOCK under the two sub-toggles).
IDN_ACT_NONE = "none"
IDN_ACT_ALERT = "alert"
IDN_ACT_BLOCK = "block"

# Issue #267: RFC 8914 Extended DNS Error info-codes that signal an upstream block.
EDE_BLOCKED = 15  # INFO-CODE 15: Blocked
EDE_FILTERED = 17  # INFO-CODE 17: Filtered
# EDNS option code 15 carries RFC 8914 EDE data (distinct from the INFO-codes above).
EDNS_OPT_CODE_EDE = 15


@dataclass(frozen=True)
class UpstreamBlock:
    """Result of classifying a forwarded DNS reply as an upstream/external block.

    Mirrors Pi-hole's external-block detection (NXRA / EDE15 / EDE17 signals).
    """

    signal: str  # "NXRA" | "EDE15" | "EDE17"
    label: str  # human detail, e.g. "NXRA", "EDE15 (Blocked)", "EDE17 (Filtered)"
    provider: str  # EDE EXTRA-TEXT if the response carried one, else "" (generic)


def classify_upstream_block(
    rcode: int,
    ra_available: bool,
    aa_authoritative: bool = False,
    ede: list[tuple[int, str]] | None = None,
) -> UpstreamBlock | None:
    """Decide whether a forwarded DNS reply is an upstream/external block (Pi-hole parity).

    Args:
        rcode: the reply RCODE (compare against RCODE_NXDOMAIN).
        ra_available: True if the reply's RA (Recursion Available) header bit is SET.
        aa_authoritative: True if the reply's AA (Authoritative Answer) bit is SET.
            An authoritative NXDOMAIN (AA=1) is a real NXDOMAIN from the zone owner,
            not a filtering block — excluded from NXRA detection.
        ede: parsed RFC 8914 Extended DNS Error options as (info_code, extra_text) pairs,
             or None/empty if the reply carried none.

    Returns an UpstreamBlock if the reply matches a known upstream-block signal, else None.
    Precedence: a recognised EDE (15 Blocked / 17 Filtered) is the stronger, standardised
    signal and wins (and carries its EXTRA-TEXT as ``provider``); otherwise NXRA
    (rcode == NXDOMAIN AND NOT ra_available AND NOT aa_authoritative). A natural recursive
    NXDOMAIN (RA set), an authoritative NXDOMAIN (AA set), and a non-NXDOMAIN with no
    recognised EDE are NOT blocks (return None).
    """
    if ede:
        ede15_extra: str | None = None
        ede17_extra: str | None = None
        for info_code, extra_text in ede:
            if info_code == EDE_BLOCKED and ede15_extra is None:
                ede15_extra = extra_text
            elif info_code == EDE_FILTERED and ede17_extra is None:
                ede17_extra = extra_text
        if ede15_extra is not None:
            return UpstreamBlock("EDE15", "EDE15 (Blocked)", ede15_extra.strip())
        if ede17_extra is not None:
            return UpstreamBlock("EDE17", "EDE17 (Filtered)", ede17_extra.strip())
    if rcode == RCODE_NXDOMAIN and not ra_available and not aa_authoritative:
        return UpstreamBlock("NXRA", "NXRA", "")
    return None


def _parse_ede_options(opts: Iterable[tuple[int, bytes]]) -> list[tuple[int, str]]:
    """Parse raw EDNS option pairs into RFC 8914 EDE (info_code, extra_text) tuples.

    Pure / unit-testable -- no Unbound API calls.  For each ``(opt_code, opt_data)``
    pair: if ``opt_code == EDNS_OPT_CODE_EDE`` and the data is at least 2 bytes, the
    first 2 bytes are the big-endian INFO-CODE and the remainder (if any) is the
    UTF-8 EXTRA-TEXT.  Pairs whose opt_code is not 15 or whose data is shorter than 2
    bytes are silently skipped (not EDE / malformed).
    """
    result: list[tuple[int, str]] = []
    for opt_code, opt_data in opts:
        if opt_code != EDNS_OPT_CODE_EDE:
            continue
        if len(opt_data) < 2:
            continue
        info_code = int.from_bytes(opt_data[:2], "big")
        extra_text = opt_data[2:].decode("utf-8", "replace")
        result.append((info_code, extra_text))
    return result


def _idn_dual_form(verdict: NameVerdict) -> str:
    """Actionable dual-form description of the offending label, for the log line.

    ``xn--pple-43d [аpple] Cyrillic`` -- the A-label, the decoded Unicode in brackets,
    and the offending script(s) -- mirroring the alerts page's existing ``idn_to_utf8``
    "domain [decoded]" display so a homoglyph block/alert is human-readable. The label
    shown is the first whose level equals the verdict's: the most severe label, or the
    label that decided the block when ``idn_confusable_action`` narrowed the verdict to it;
    fall back to the whole name if none matches (defensive).
    """
    worst = next((lbl for lbl in verdict.labels if lbl.severity == verdict.severity), None)
    if worst is None:
        return verdict.a_name
    a_label = worst.a_label
    scripts = " ".join(sorted(verdict.offending)) if verdict.offending else ""
    if worst.decoded is None:
        # FLAGGED via a caught decode error -- no decoded form to show; name the failure.
        detail = "decode-error:{}".format(worst.decode_error or "unknown")
        return "{} [{}]".format(a_label, detail)
    decoded = worst.decoded
    if scripts:
        return "{} [{}] {}".format(a_label, decoded, scripts)
    return "{} [{}]".format(a_label, decoded)


def idn_confusable_action(
    q_name: str,
    *,
    block_malicious: bool,
    escalate_suspicious: bool,
) -> tuple[str, NameVerdict | None]:
    """Confusable-mode action for one query name + the verdict that drove it.

    Gated by ``is_idn_domain`` (a non-xn-- query pays NOTHING -- no decode, no script
    work, returns ``(IDN_ACT_NONE, None)``). On an xn-- query it classifies the name
    PER-LABEL via the pure analyzer (``classify_idn`` never raises -- a malformed label
    is FLAGGED, the resolver never crashes). Each tier maps to an action exactly like the
    reference oracle's ``action(...)`` under the two sub-toggles:

      * MALICIOUS  -> block  when ``block_malicious`` (default-ON); alert when disabled.
      * SUSPICIOUS / FLAGGED -> alert by default; block when ``escalate_suspicious`` (opt-in).
      * LEGIT      -> none (resolve untouched -- single-script, Latin+CJK, Common-mix).

    A name takes the strongest action any of its labels earns. That is the action of its
    most severe label in every setting but one: with ``block_malicious`` off and
    ``escalate_suspicious`` on, a Latin+Cyrillic/Greek label beside a SUSPICIOUS or
    FLAGGED one blocks, and the returned verdict names that label (the Suspect feed is
    credited and the log shows that label).
    """
    if not is_idn_domain(q_name):
        return IDN_ACT_NONE, None
    verdict = classify_idn(q_name)
    sev = verdict.severity
    if sev == SEV_LEGIT:
        return IDN_ACT_NONE, verdict
    if sev == SEV_MALICIOUS:
        if block_malicious:
            return IDN_ACT_BLOCK, verdict
        lower = [lbl for lbl in verdict.labels if lbl.severity in (SEV_SUSPICIOUS, SEV_FLAGGED)]
        if escalate_suspicious and lower:
            worst = max(lower, key=lambda lbl: _SEV_ORDER[lbl.severity])
            return IDN_ACT_BLOCK, replace(verdict, severity=worst.severity, offending=worst.offending)
        return IDN_ACT_ALERT, verdict
    # SUSPICIOUS or FLAGGED: alert by default, escalatable to block via the opt-in.
    return (IDN_ACT_BLOCK if escalate_suspicious else IDN_ACT_ALERT), verdict


def get_q_name_qstate(qstate: module_qstate | None) -> str:
    q_name = ""
    try:
        name = qstate.qinfo.qname_str if qstate and qstate.qinfo else None
        if not (name and name.strip()) and qstate and qstate.return_msg and qstate.return_msg.qinfo:
            name = qstate.return_msg.qinfo.qname_str
        if name and name.strip():
            q_name = name.rstrip(".")
    except Exception as e:
        sys.stderr.write("[pfBlockerNG]: Failed get_q_name_qstate: {}".format(e))
        pass
    return is_unknown(q_name)


def get_q_name_qinfo(qinfo: query_info | None) -> str:
    q_name = ""
    try:
        name = qinfo.qname_str if qinfo else None
        if name and name.strip():
            q_name = name.rstrip(".")
    except Exception as e:
        sys.stderr.write("[pfBlockerNG]: Failed get_q_name_qinfo: {}".format(e))
        pass
    return is_unknown(q_name)


def get_q_ip(qstate: module_qstate) -> str:
    q_ip = ""

    try:
        if qstate and qstate.mesh_info.reply_list:
            reply_list = qstate.mesh_info.reply_list
            while reply_list:
                if reply_list.query_reply:
                    q_ip = reply_list.query_reply.addr
                    break
                reply_list = reply_list.next
    except Exception as e:
        sys.stderr.write("[pfBlockerNG]: Failed get_q_ip: {}".format(e))
        pass
    return is_unknown(q_ip)


def get_q_ip_comm(kwargs: dict[str, Any] | None) -> str:
    q_ip = ""

    try:
        if kwargs and kwargs is not None and ("pfb_addr" in kwargs):
            q_ip = kwargs["pfb_addr"]
        elif kwargs and kwargs is not None and kwargs["repinfo"] and kwargs["repinfo"].addr:
            q_ip = kwargs["repinfo"].addr
    except Exception as e:
        for a in e.args:
            sys.stderr.write("[pfBlockerNG]: Failed get_q_ip_comm: {}".format(a))
        pass
    return is_unknown(q_ip)


def get_q_type(qstate: module_qstate | None, qinfo: query_info | None) -> str:
    q_type = ""
    if qstate and qstate.qinfo.qtype_str:
        q_type = qstate.qinfo.qtype_str
    elif qinfo and qinfo.qtype_str:
        q_type = qinfo.qtype_str
    return is_unknown(q_type)


# #5065: a name stays a name. TYPE<n> below 256 and for 256-266, 61440, 32768 and 32769
# (IANA registry of 2026-12-07); every other number is OTHER. One label set holds at most 271.
_METRIC_ASSIGNED_QTYPES = frozenset(range(256, 267)) | frozenset({61440, 32768, 32769})


def _metric_qtype(qstate: module_qstate | None, qinfo: query_info | None, q_type: str) -> str:
    if q_type != "Unknown":
        digits = q_type[4:] if q_type.startswith("TYPE") else ""
        # A TYPE name with ASCII digits is bounded by its number; other digits are a name.
        if not (digits.isascii() and digits.isdigit()):
            return q_type
        number = int(digits)
    else:
        number = None
        for info in (getattr(qstate, "qinfo", None), qinfo):
            candidate = getattr(info, "qtype", None)
            if isinstance(candidate, int) and 0 <= candidate <= 65535:
                number = candidate
                break
        if number is None:
            return ""
    if number < 256 or number in _METRIC_ASSIGNED_QTYPES:
        return "TYPE{}".format(number)
    return "OTHER"


def get_o_type(qstate: module_qstate | None, rep: reply_info | None) -> str:
    o_type = ""
    if qstate:
        if (
            qstate.return_msg
            and qstate.return_msg.rep
            and qstate.return_msg.rep.rrsets[0]
            and qstate.return_msg.rep.rrsets[0].rk
        ):
            o_type = qstate.return_msg.rep.rrsets[0].rk.type_str
        elif qstate.qinfo.qtype_str:
            o_type = qstate.qinfo.qtype_str
        elif rep is not None and rep.rrsets[0] is not None and rep.rrsets[0].rk is not None:
            o_type = rep.rrsets[0].rk.type_str
    return is_unknown(o_type)


def get_rep_ttl(rep: reply_info | None) -> str:
    # Presence, not truthiness: TTL 0 is a valid value (RFC 2181 s8 -- deliverable,
    # non-cacheable), only a missing reply/TTL is unknown. Bypasses is_unknown(),
    # whose falsy check would swallow 0 (#723).
    if rep and rep.ttl is not None:
        return str(rep.ttl)
    return "Unk"


def get_tld(qstate: module_qstate) -> str:
    tld = ""
    try:
        if qstate and qstate.qinfo and len(qstate.qinfo.qname_list) > 1:
            # RFC 4343: DNS name comparison is case-insensitive, but production Unbound's
            # qname_list preserves the client's wire case (e.g. dns0x20). tld_allow_list /
            # hsts_tlds are stored lowercase-only, so lowercase here at the source rather
            # than at every membership-test call site (#720).
            tld = qstate.qinfo.qname_list[-2].lower()
    except Exception:
        # A label that is not UTF-8 raises here on every query of it; a row per query would fill
        # py_error.log (#5064). The printed name still ends in the TLD (issue #5736).
        name = getattr(qstate.qinfo, "qname_str", None) or ""
        tld = name.rstrip(".").rsplit(".", 1)[-1].lower()
    return tld


def get_tld_from_name(q_name: str) -> str:
    # The TLD get_tld() reads from qstate.qinfo.qname_list, but derived from a name
    # STRING -- for a CNAME target evaluated mid-chain, whose TLD differs from the
    # original query's. evaluate_domain() uses it for the TLD-Allow and HSTS checks,
    # so each evaluated name must be checked against its own TLD.
    #
    # This must match get_tld(): production Unbound's qname_list carries the trailing
    # root label "" (pythonmod GetNameAsLabelList counts the zero-length root), so
    # qname_list[-2] is the TLD (e.g. "com" for "sub.example.com."). From a string the
    # equivalent is the LAST label of the dot-split name -- parts[-1], NOT parts[-2]
    # (which is the second-level label / SLD). The prior parts[-2] yielded the SLD, so a
    # CNAME target's TLD-Allow check ran against the wrong label: a target whose real TLD
    # is allowed was falsely blocked, and `tld in hsts_tlds` never fired for a CNAME
    # target (VIP instead of NULL). (#706)
    #
    # Lowercased for the same reason as get_tld() (RFC 4343 case-insensitive compare
    # against the lowercase-only tld_allow_list/hsts_tlds; #720). The current caller
    # already passes a lowercased q_name, so this is a no-op there -- it keeps the
    # pair's contract (both always return a lowercase TLD) consistent for any future
    # caller that doesn't pre-lowercase.
    parts = q_name.rstrip(".").split(".")
    return parts[-1].lower() if len(parts) > 1 else ""


def convert_ipv4(x: Any) -> str:
    ipv4 = ""
    if x and len(x) >= 6:
        ipv4 = "{}.{}.{}.{}".format(x[2], x[3], x[4], x[5])
    return is_unknown(ipv4)


def convert_ipv6(x: Any) -> str:
    ipv6 = ""
    if x and len(x) >= 18:
        ipv6 = (
            "{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}"
        ).format(x[2], x[3], x[4], x[5], x[6], x[7], x[8], x[9], x[10], x[11], x[12], x[13], x[14], x[15], x[16], x[17])
    return is_unknown(ipv6)


def convert_other(x: Any) -> str:
    """Decode an rr_data payload shaped like an uncompressed RFC 1035 SS3.3.1 wire-format
    domain name: a 2-byte RDATA-length prefix (x[0:2], the same convention as
    convert_ipv4()/convert_ipv6()) followed by one or more labels -- each a 1-63 length
    octet plus that many raw content bytes -- terminated by a zero-length root label.

    Consumers: the DNSBL CNAME walk and the SafeSearch CNAME check (_ss_answer_has_cname_to)
    feed CNAME rdata through this to compare the decoded target against feed/target names;
    the reply logger renders other rrtypes (TXT, MX, ...) through it best-effort for logging.

    A malformed length octet -- >63 (e.g. a DNS compression-pointer marker, invalid in an
    uncompressed dname) or one that would overrun the remaining buffer -- fails safe to the
    "Unknown" sentinel rather than decoding junk; callers that guard on `!= "Unknown"` (the
    CNAME walk) skip it instead of DNSBL-evaluating garbage. A bare root label with no
    preceding labels also decodes to "Unknown" (the empty name).

    Lenient case: a length-prefixed character-string (TXT rdata) carries no root
    terminator, since that terminator is a dname-only construct -- when the buffer is
    exhausted mid-walk with no explicit zero octet, the labels parsed so far are still
    returned joined by ".", not "Unknown".

    Accepted logging-only change (#717): MX/SRV-style rdata carries a leading fixed field
    (e.g. MX's 2-byte preference) before its dname, which this decoder has no way to know
    to skip -- that field's leading zero byte reads as a zero-length root label, so the
    decode is the empty name ("Unknown") rather than the old scrape's accidental
    "foo.com". Only the cosmetic reply logger ever feeds MX/SRV rdata through here; the
    DNSBL CNAME walk only ever passes CNAME rdata, which has no such leading field.
    """
    final = ""
    if x:
        labels = []
        buf = x[2:]
        pos = 0
        malformed = False
        rooted = False
        while pos < len(buf):
            length = buf[pos]
            pos += 1
            if length == 0:
                rooted = True
                break
            if length > 63 or pos + length > len(buf):
                malformed = True
                break
            labels.append(buf[pos : pos + length].decode("latin-1"))
            pos += length
        if not malformed and (labels or rooted):
            final = ".".join(labels)
    return is_unknown(final)


def is_unknown(x: Any) -> Any:
    try:
        if not x or x is None:
            return "Unknown"
    except Exception as e:
        for a in e.args:
            sys.stderr.write("[pfBlockerNG]: Failed is_unknown: {}".format(a))
        pass
    return x


# All connection access is serialized by _db_lock; connections are opened with
# check_same_thread=False so the DB worker and the synchronous fallback (init,
# tests) can share them safely under the lock.
_db_lock: Any = threading.Lock() if pfb.get("mod_threading") else nullcontext()
# Issue #900: serializes corrupt-DB recovery -- _validate_db_with_recovery's whole
# validate -> remove -> revalidate sequence must be atomic across its caller threads
# (init, the ADR-10 swap watcher, the control-channel enable / timed re-enable), or a
# losing racer can delete the winner's freshly rebuilt LIVE DB file. Lock ordering:
# _db_recovery_lock -> _db_lock only (_db_lock is a plain lock acquired solely inside
# _db_run, which pfb_db_validate calls under this lock); no path acquires
# _db_recovery_lock while holding _db_lock, so the ordering never inverts -- no deadlock.
_db_recovery_lock: Any = threading.Lock() if pfb.get("mod_threading") else nullcontext()
_db_conns: dict[int, Any] = {}

PFB_DB_QUEUE_MAXSIZE = 5000
PFB_DB_FLUSH_INTERVAL = 1.0
PFB_DB_MAX_BATCH = 2000

DB_RESOLVER = 1
DB_DNSBL = 2


def _db_file(db: int) -> str:
    if db == DB_RESOLVER:
        return pfb["pfb_py_resolver"]
    if db == DB_DNSBL:
        return pfb["pfb_py_dnsbl"]
    return ""


def _db_seed_upstream_row(cursor: Any) -> None:
    # Issue #285 / #858: seed the synthetic 'Upstream' group row so the per-block
    # counter UPDATE in _db_flush_dnsbl always has a row to increment -- the upstream
    # block is not a feed, so dnsbl_save_stats() never creates it. The single INSERT
    # ... WHERE NOT EXISTS is atomic (vs a check-then-insert): a no-op once the row is
    # present, so it is idempotent and preserves any accumulated counter. Shared by
    # _db_create (seed at connect) and _db_flush_dnsbl (issue #858: self-heal at
    # write -- a mid-connection TABLE REBUILD, e.g. dnsbl_save_stats()'s empty-stats
    # DROP TABLE or pfb_open_sqlite's corrupt-DB recovery, leaves the row absent and
    # the bare counter UPDATE silently no-ops on it until the next Unbound restart
    # re-runs _db_create. A cleardnsbl/report-clear reset is NOT this case -- it only
    # runs UPDATE dnsbl SET counter = 0 and keeps every row).
    cursor.execute(
        "INSERT INTO dnsbl ( groupname, timestamp, entries, counter ) "
        "SELECT 'Upstream', ?, 0, 0 "
        "WHERE NOT EXISTS (SELECT 1 FROM dnsbl WHERE groupname = 'Upstream')",
        (make_timestamp(),),
    )


_DNSBL_BUILTIN_OWNERS = (
    "Upstream",
    "DNSBL_IDN",
    "DNSBL_Homoglyph",
    "DNSBL_Homoglyph_Suspect",
    "DNSBL_TLD_Allow",
    "DNSBL_Regex",
    "DNSBL_TLD",
)


def _db_metric_table(cursor: Any, table: str, labels: tuple[str, ...]) -> None:
    columns = [row[1] for row in cursor.execute("PRAGMA table_info({})".format(table))]
    dimensions = labels + ("listener_ip", "listener_interface", "client_ip")
    if columns and columns != list(dimensions) + ["count"]:
        if columns != list(labels) + ["count"]:
            raise sqlite3.DatabaseError("Unsupported DNS metric schema: " + table)
        cursor.execute("ALTER TABLE {} RENAME TO {}_old".format(table, table))
    cursor.execute(
        "CREATE TABLE IF NOT EXISTS {} ({}, count INTEGER NOT NULL, PRIMARY KEY({}))".format(
            table, ", ".join(label + " TEXT NOT NULL DEFAULT ''" for label in dimensions), ",".join(dimensions)
        )
    )
    if columns == list(labels) + ["count"]:
        cursor.execute(
            "INSERT INTO {} ({},count) SELECT {},count FROM {}_old".format(
                table, ",".join(labels), ",".join(labels), table
            )
        )
        cursor.execute("DROP TABLE {}_old".format(table))


def _db_create(db: int, cursor: Any) -> None:
    cursor.execute("SAVEPOINT dns_metric_schema")
    try:
        _db_create_tables(db, cursor)
        cursor.execute(
            "CREATE TABLE IF NOT EXISTS dns_metric_settings ("
            "row INTEGER PRIMARY KEY, client_ip INTEGER NOT NULL, epoch TEXT NOT NULL)"
        )
        cursor.execute("INSERT OR IGNORE INTO dns_metric_settings VALUES (0,0,lower(hex(randomblob(16))))")
        cursor.execute("RELEASE dns_metric_schema")
    except Exception:
        cursor.execute("ROLLBACK TO dns_metric_schema")
        cursor.execute("RELEASE dns_metric_schema")
        raise


def _db_create_tables(db: int, cursor: Any) -> None:
    if db == DB_RESOLVER:
        cursor.execute("CREATE TABLE IF NOT EXISTS resolver (row integer, totalqueries integer, queries integer)")
        # Seed row 0 atomically (no-op once present) -- same singleton-seed shape as
        # _db_seed_upstream_row: INSERT ... WHERE NOT EXISTS avoids a check-then-insert
        # race and is idempotent (preserves accumulated totals across a re-init/reconnect).
        cursor.execute(
            "INSERT INTO resolver ( row, totalqueries, queries ) "
            "SELECT 0, 0, 0 WHERE NOT EXISTS (SELECT 1 FROM resolver)"
        )
        _db_metric_table(cursor, "dns_metric_queries", ("qtype", "transport"))
    elif db == DB_DNSBL:
        cursor.execute(
            "CREATE TABLE IF NOT EXISTS dnsbl ( groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER )"
        )
        _db_seed_upstream_row(cursor)
        _db_metric_table(cursor, "dns_metric_blocks", ("owner", "origin", "groupname", "qtype", "transport"))
        cursor.execute(
            "CREATE TABLE IF NOT EXISTS dns_metric_totals ("
            "owner TEXT NOT NULL, origin TEXT NOT NULL, groupname TEXT NOT NULL, count INTEGER NOT NULL, "
            "PRIMARY KEY(owner, origin, groupname))"
        )
        cursor.execute(
            "CREATE TABLE IF NOT EXISTS dnsbl_group_epochs ("
            "owner TEXT NOT NULL, origin TEXT NOT NULL, epoch TEXT NOT NULL, PRIMARY KEY(owner, origin))"
        )
        cursor.executemany(
            "INSERT OR IGNORE INTO dnsbl_group_epochs VALUES (?, 'builtin', lower(hex(randomblob(16))))",
            [(owner,) for owner in _DNSBL_BUILTIN_OWNERS],
        )
        # Legacy display names prove custom ownership only outside the synthetic namespace.
        cursor.execute(
            "INSERT OR IGNORE INTO dnsbl_group_epochs "
            "SELECT DISTINCT groupname, 'custom', lower(hex(randomblob(16))) FROM dnsbl "
            "WHERE substr(groupname, 1, 6) = 'DNSBL_' AND groupname NOT IN ({})".format(
                ",".join("?" for _ in _DNSBL_BUILTIN_OWNERS)
            ),
            _DNSBL_BUILTIN_OWNERS,
        )


def _db_private_mode(path: str) -> None:
    # issue #5364: whoever can open a database can lock it. An existing one is not opened here: closing the
    # descriptor would drop this process's SQLite locks. No os.umask: it is process-wide.
    if path == ":memory:":  # SQLite's name for a database without a file
        return
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        for item in (path, path + "-wal", path + "-shm"):
            try:
                if os.stat(item).st_mode & 0o077:
                    os.chmod(item, 0o600)
            except OSError:
                pass
    except OSError:
        return
    else:
        os.close(fd)


def _db_connect(db: int) -> Any:
    _db_private_mode(_db_file(db))
    # sqlite3 timeout is seconds; PRAGMA busy_timeout below is milliseconds.
    con = sqlite3.connect(_db_file(db), timeout=100, check_same_thread=False)
    # A silently-failed PRAGMA leaves the connection on SQLite defaults -- most
    # importantly rollback-journal instead of WAL, where a writer's commit blocks
    # concurrent readers (issue #771). The connection still works, so don't fail
    # the connect -- but the fallback must be visible in the log.
    try:
        # PRAGMA journal_mode=WAL returns the mode actually in effect; a non-'wal'
        # result is a silent downgrade (no exception), so read it back and warn.
        row = con.execute("PRAGMA journal_mode=WAL").fetchone()
        con.execute("PRAGMA busy_timeout=100000")
        con.execute("PRAGMA synchronous=NORMAL")
        mode = str(row[0]).lower() if row else ""
        if mode != "wal":
            sys.stderr.write(
                "[pfBlockerNG]: sqlite journal_mode is '{}' (wanted 'wal') db {}:"
                " concurrent readers may hit 'database is locked'\n".format(mode, _db_file(db))
            )
    except Exception as e:
        sys.stderr.write("[pfBlockerNG]: sqlite PRAGMA setup failed db {}: {}\n".format(_db_file(db), e))
    _db_create(db, con.cursor())
    con.commit()
    return con


def _db_close(db: int) -> None:
    con = _db_conns.pop(db, None)
    if con is not None:
        try:
            con.close()
        except Exception:
            pass


def _db_run(db: int, work: Callable[[Any], None]) -> bool:
    # Run work(con) against the persistent connection and commit. On fault,
    # reconnect (which re-creates the tables) and re-run, bounded retries, so a
    # dequeued write is never silently dropped on a transient error.
    with _db_lock:
        for attempt in range(4):
            try:
                con = _db_conns.get(db)
                if con is None:
                    con = _db_connect(db)
                    _db_conns[db] = con
                work(con)
                con.commit()
                return True
            except Exception as e:
                _db_close(db)
                if attempt == 3:
                    sys.stderr.write("[pfBlockerNG]: sqlite write failed db {}: {}\n".format(_db_file(db), e))
                    return False
                time.sleep(0.25)
        return False


def _db_capture_privacy_epochs() -> None:
    """Only init grants authority; a reload/reconnect cannot authorize old events."""
    epochs: dict[int, str] = {}
    if pfb.get("metrics_client_ip"):
        with _db_lock:
            for db, flag in ((DB_RESOLVER, "sqlite3_resolver_con"), (DB_DNSBL, "sqlite3_dnsbl_con")):
                if not pfb.get(flag):
                    continue
                try:
                    con = _db_conns.get(db)
                    if con is None:
                        con = _db_connect(db)
                        _db_conns[db] = con
                    row = con.execute("SELECT epoch FROM dns_metric_settings WHERE row=0 AND client_ip=1").fetchone()
                    if row:
                        epochs[db] = row[0]
                except Exception as error:
                    sys.stderr.write("[pfBlockerNG]: Client metric authority unavailable: {}\n".format(error))
    pfb["metrics_privacy_epochs"] = epochs


def _metric_client(db: int, q_ip: str) -> tuple[str, str]:
    epoch = pfb.get("metrics_privacy_epochs", {}).get(db, "")
    return (_metric_ip(q_ip), epoch) if epoch else ("", "")


def _db_private_details(con: Any, details: dict[tuple, int]) -> dict[tuple, int]:
    policy = con.execute("SELECT client_ip,epoch FROM dns_metric_settings WHERE row=0").fetchone()
    rows: dict[tuple, int] = {}
    for key, count in details.items():
        client, epoch = key[-2:]
        key = key[:-2] + (client if policy and policy[0] == 1 and epoch == policy[1] else "",)
        rows[key] = rows.get(key, 0) + count
    return rows


def _db_flush_resolver(delta: int, details: dict[tuple, int] | None = None) -> bool:
    if not delta or not pfb["sqlite3_resolver_con"]:
        return True

    def _flush(con: Any) -> None:
        con.execute("BEGIN IMMEDIATE")
        con.execute("UPDATE resolver SET totalqueries = totalqueries + ? WHERE row = 0", (delta,))
        if details:
            con.executemany(
                "INSERT INTO dns_metric_queries (qtype,transport,listener_ip,listener_interface,client_ip,count) "
                "SELECT ?,?,?,?,?,? WHERE EXISTS (SELECT 1 FROM resolver WHERE row = 0) "
                "ON CONFLICT(qtype,transport,listener_ip,listener_interface,client_ip) "
                "DO UPDATE SET count = count + excluded.count",
                [(*key, count) for key, count in _db_private_details(con, details).items()],
            )

    return _db_run(DB_RESOLVER, _flush)


def _db_flush_dnsbl(
    deltas: dict[tuple[str, str, str, str], int],
    details: dict[tuple, int] | None = None,
) -> bool:
    if not deltas or not pfb["sqlite3_dnsbl_con"]:
        return True

    def _flush(con: Any) -> None:
        # Take the writer lock before checking authority; all three counters commit together.
        con.execute("BEGIN IMMEDIATE")
        for (group, owner, origin, epoch), count in deltas.items():
            if (
                origin not in ("custom", "builtin")
                or not con.execute(
                    "SELECT 1 FROM dnsbl_group_epochs WHERE owner=? AND origin=? AND epoch=?",
                    (owner, origin, epoch),
                ).fetchone()
            ):
                continue
            con.execute(
                "INSERT INTO dnsbl SELECT ?, '', 0, 0 WHERE NOT EXISTS (SELECT 1 FROM dnsbl WHERE groupname=?)",
                (group, group),
            )
            con.execute("UPDATE dnsbl SET counter=counter+? WHERE groupname=?", (count, group))
            con.execute(
                "INSERT INTO dns_metric_totals VALUES (?, ?, ?, ?) "
                "ON CONFLICT(owner,origin,groupname) DO UPDATE SET count=count+excluded.count",
                (owner, origin, group, count),
            )
        if details:
            con.executemany(
                "INSERT INTO dns_metric_blocks "
                "(owner,origin,groupname,qtype,transport,listener_ip,listener_interface,client_ip,count) "
                "SELECT ?,?,?,?,?,?,?,?,? WHERE EXISTS "
                "(SELECT 1 FROM dnsbl_group_epochs WHERE owner=? AND origin=? AND epoch=?) "
                "AND ? IN ('custom','builtin') "
                "ON CONFLICT(owner,origin,groupname,qtype,transport,listener_ip,listener_interface,client_ip) "
                "DO UPDATE SET count=count+excluded.count",
                [
                    (owner, origin, group, qtype, transport, ip, interface, client, count, owner, origin, epoch, origin)
                    for (
                        group,
                        owner,
                        origin,
                        epoch,
                        qtype,
                        transport,
                        ip,
                        interface,
                        client,
                    ), count in _db_private_details(con, details).items()
                ],
            )

    return _db_run(DB_DNSBL, _flush)


def _db_group_epochs(
    wanted: bool,
    feed_groups: dict[int, Any],
    *rule_dbs: dict[str, Any],
) -> dict[tuple[str, str], str]:
    """Capture available counter authority without making DNS depend on statistics."""
    if not pfb["sqlite3_dnsbl_con"] and wanted and pfb["mod_sqlite3"]:
        if _validate_db_with_recovery(DB_DNSBL):
            pfb["sqlite3_dnsbl_con"] = True
        else:
            sys.stderr.write("[pfBlockerNG]: Failed to open pfb_py_dnsbl.sqlite database after recovery attempt\n")
    if not pfb["sqlite3_dnsbl_con"]:
        return {}
    with _db_lock:
        try:
            con = _db_conns.get(DB_DNSBL)
            if con is None:
                con = _db_connect(DB_DNSBL)
                _db_conns[DB_DNSBL] = con
            epochs = {
                (owner, origin): epoch
                for owner, origin, epoch in con.execute("SELECT owner, origin, epoch FROM dnsbl_group_epochs")
            }
        except sqlite3.Error as error:
            _db_close(DB_DNSBL)
            pfb["sqlite3_dnsbl_con"] = False
            sys.stderr.write("[pfBlockerNG]: DNSBL accounting unavailable: {}\n".format(error))
            return {}
    missing: set[tuple[str, str]] = set()
    for rules in rule_dbs:
        for top in rules.values():
            # issue #4284: a '.host^' zone also blocks through its nested "apex" payload.
            pending: list[Any] = [top]
            while pending:
                rule = pending.pop()
                if not isinstance(rule, dict):
                    continue
                origin = rule.get("group_origin", "custom")
                owner = rule.get("group_owner")
                if owner is None and "index" in rule:
                    owner = resolve_feed_group(rule["index"], feed_groups)[1]
                if owner and (owner, origin) not in epochs:
                    missing.add((owner, origin))
                pending += [rule.get("top1m_fallback"), rule.get("apex")]
    if missing:
        sys.stderr.write("[pfBlockerNG]: DNSBL accounting unavailable for owners: {}\n".format(sorted(missing)))
    return epochs


def pfb_db_validate(db: int) -> bool:
    # Ensure the database/table exists (used at init to gate statistics).
    return _db_run(db, lambda con: None)


def _validate_db_with_recovery(db: int) -> bool:
    # Issue #900: pfb_db_validate -> _db_run swallows every connect/PRAGMA fault
    # (a corrupt file included) and returns False -- it never raises, so the
    # try/except recovery this replaces was dead code and a corrupt DB was never
    # healed. Treat a False validate as the broken-DB case (usually corruption;
    # disk-full/read-only faults also land here -- acceptable for a stats-only
    # DB): delete the file plus its WAL/SHM sidecars (the DBs run journal_mode=
    # WAL, so a stale -wal/-shm surviving next to a recreated main file must not
    # linger; each remove tolerates a fault, e.g. a read-only dir) and
    # revalidate once -- no infinite retry.
    #
    # The whole validate -> remove -> revalidate sequence holds _db_recovery_lock:
    # without it, two threads recovering the same corrupt DB can both validate
    # False, and the loser's remove then deletes the winner's freshly rebuilt LIVE
    # file while the cached connection in _db_conns keeps writing to the unlinked
    # inode -- counters silently lost again. The first validate inside the lock
    # doubles as the loser's recheck: it succeeds via the winner's cached
    # connection and returns without a second delete. Lock ordering stays
    # _db_recovery_lock -> _db_lock (via pfb_db_validate -> _db_run); see the
    # _db_recovery_lock definition.
    with _db_recovery_lock:
        if pfb_db_validate(db):
            return True
        base = _db_file(db)
        for stale in (base, base + "-wal", base + "-shm"):
            try:
                os.remove(stale)
            except OSError:
                pass  # already gone, or unremovable; the revalidate below reports if still broken
        return pfb_db_validate(db)


def _dnsbl_stats_wanted() -> bool:
    # Issue #860: the Upstream counter (issue #267 forwarding-mode detection) shares
    # the dnsbl stats DB with per-feed blocks. Detection itself is forwarding-gated
    # only (inplace_cb_query_response), so gating the DB open on python_blacklist
    # alone left a forwarding-only install (no DNSBL blacklist loaded) with
    # sqlite3_dnsbl_con permanently False: every upstream block logged its line but
    # the counter enqueue/flush was silently skipped forever. Extracted (rather than
    # inlined) so it's unit-testable -- init_standard itself needs the live Unbound
    # env and can't run off-box.
    return bool(pfb["python_blacklist"] or pfb.get("forwarding"))


def _open_dnsbl_stats_db_if_wanted() -> None:
    # Issue #862 / #870: open the dnsbl stats SQLite DB when stats are newly wanted but
    # init left it closed (a forwarding-off, no-feeds boot skips the open). Shared by
    # every site that flips python_blacklist True AFTER init -- the ADR-10 swap
    # (rebuild_and_swap) and the PFBL-03 control-channel enable / timed re-enable
    # (pfb_apply_control_command, python_control_sleep) -- so all post-init enable paths
    # stay consistent; else _db_flush_dnsbl and _log_upstream_block (both gated on
    # sqlite3_dnsbl_con) silently drop every counter until the next full restart.
    #
    # Idempotent (the not-sqlite3_dnsbl_con guard no-ops when init already opened it).
    # NOT off the DNS fast path under the legacy control transport: pfb_apply_control_command
    # is reachable from operate() (the python_control_legacy branch), so this can run on an
    # Unbound query worker, not just the watcher / control-sleep threads. Issue #900: a
    # corrupt DB is recovered (delete + one revalidate) by _validate_db_with_recovery, shared
    # with init_standard's identical "Enable DNSBL statistics" gate.
    if pfb["mod_sqlite3"] and not pfb["sqlite3_dnsbl_con"] and _dnsbl_stats_wanted():
        if _validate_db_with_recovery(DB_DNSBL):
            pfb["sqlite3_dnsbl_con"] = True
        else:
            sys.stderr.write("[pfBlockerNG]: Failed to open pfb_py_dnsbl.sqlite database after recovery attempt\n")


def _db_apply(task: tuple) -> None:
    # Synchronous fallback when no DB worker is running (init, tests).
    kind = task[0]
    if kind == "resolver":
        _db_flush_resolver(1, {task[1:]: 1})
    elif kind == "dnsbl":
        _db_flush_dnsbl({task[1:5]: 1}, {task[1:]: 1})


def pfb_db_worker() -> None:
    # Batch DB writes off the DNS path. Counter increments accumulate as per-key
    # deltas (commutative). Flush on a timer, on a size threshold, when idle, and
    # on stop.
    resolver_delta = 0
    dnsbl_deltas: dict[tuple[str, str, str, str], int] = {}
    resolver_details: dict[tuple, int] = {}
    dnsbl_details: dict[tuple, int] = {}
    last_flush = time.monotonic()
    stop = False

    def accumulate(t: tuple) -> None:
        nonlocal resolver_delta
        if t[0] == "resolver":
            resolver_delta += 1
            key = t[1:]
            resolver_details[key] = resolver_details.get(key, 0) + 1
        elif t[0] == "dnsbl":
            key = t[1:5]
            dnsbl_deltas[key] = dnsbl_deltas.get(key, 0) + 1
            block_key = t[1:]
            dnsbl_details[block_key] = dnsbl_details.get(block_key, 0) + 1

    def flush() -> None:
        nonlocal resolver_delta, dnsbl_deltas, resolver_details, dnsbl_details, last_flush
        if resolver_delta and _db_flush_resolver(resolver_delta, resolver_details):
            resolver_delta = 0
            resolver_details = {}
        if dnsbl_deltas and _db_flush_dnsbl(dnsbl_deltas, dnsbl_details):
            dnsbl_deltas = {}
            dnsbl_details = {}
        last_flush = time.monotonic()

    while True:
        try:
            task = pfb_db_queue.get(timeout=PFB_DB_FLUSH_INTERVAL)
        except queue.Empty:
            task = None
        try:
            if task is not None:
                if task[0] == "stop":
                    while True:
                        try:
                            t = pfb_db_queue.get_nowait()
                        except queue.Empty:
                            break
                        try:
                            if t is not None and t[0] != "stop":
                                accumulate(t)
                        finally:
                            pfb_db_queue.task_done()
                    stop = True
                else:
                    accumulate(task)
        finally:
            if task is not None:
                pfb_db_queue.task_done()

        if (
            stop
            or task is None
            or (resolver_delta + len(dnsbl_deltas)) >= PFB_DB_MAX_BATCH
            or (time.monotonic() - last_flush) >= PFB_DB_FLUSH_INTERVAL
        ):
            flush()
        if stop:
            break


def pfb_db_enqueue(task: tuple) -> None:
    # Enqueue a DB op for the worker; drop on a saturated queue so the DNS
    # response path is never blocked. Falls back to synchronous execution when
    # no worker is running (init, tests, threading unavailable).
    if pfb.get("db_worker"):
        try:
            pfb_db_queue.put_nowait(task)
            return
        except queue.Full:
            pfb["db_dropped"] = pfb.get("db_dropped", 0) + 1
            return
    _db_apply(task)


def get_q_transport(qstate: Any, kwargs: dict[str, Any] | None) -> str:
    """Original listener transport, never inferred from upstream sockets or client ports."""
    value = getattr(qstate, "pfb_transport", None)
    if value is None and kwargs:
        value = kwargs.get("pfb_transport")
    return value if isinstance(value, str) and value in ("TCP", "UDP", "DoT", "DoH", "DoQ") else "Unknown"


def _metric_ip(value: Any) -> str:
    if not isinstance(value, str) or not value or "%" in value or not pfb.get("mod_ipaddress"):
        return ""
    try:
        address = ipaddress.ip_address(value)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        return "" if address.is_unspecified else str(address)
    except ValueError:
        return ""


def get_q_listener(qstate: Any, kwargs: dict[str, Any] | None) -> tuple[str, str]:
    values = kwargs or {}
    listener_ip = _metric_ip(getattr(qstate, "pfb_listener_ip", values.get("pfb_listener_ip")))
    label = getattr(qstate, "pfb_listener_interface", values.get("pfb_listener_interface", ""))
    if not listener_ip:
        return "", ""
    if not isinstance(label, str) or any(unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp") for c in label):
        return listener_ip, ""
    try:
        label.encode("utf-8")
    except UnicodeError:
        return listener_ip, ""
    return listener_ip, label


# dnsbl.log rows: the Alerts page counts a "-" row on the row above it, so every writer of a row
# chooses its mark (and updates _dnsbl_last_event) and queues the row while holding this lock.
_dnsbl_log_lock: Any = threading.Lock() if pfb.get("mod_threading") else nullcontext()


def _queue_dnsbl_row(csv_line: str) -> None:
    # The caller holds _dnsbl_log_lock. A row the full log queue drops leaves no run open: the
    # next block is a new row instead of a repeat counted on the row written before the dropped one.
    # Only this thread's drops count; other threads' rows (dns_reply.log) share the queue. Without
    # the queue, the row gets one direct append (no waits under the lock), and a failed one is a drop.
    global _dnsbl_last_event
    dropped = getattr(_pfb_log_drops, "count", 0)
    _pfb_log_drops.no_retry = True
    try:
        pfb_log("/var/log/pfblockerng/dnsbl.log", csv_line)
    finally:
        _pfb_log_drops.no_retry = False
    if getattr(_pfb_log_drops, "count", 0) != dropped:
        _dnsbl_last_event = None


def get_details_dnsbl(
    m_type: str,
    qinfo: query_info | None,
    qstate: module_qstate | None,
    kwargs: dict[str, Any] | None,
    dnsbl: Any,  # DnsblDecision operate() served; UNSET is a defensive no-op guard
    group_epoch: str = "",
) -> bool:
    global _dnsbl_last_event

    if qstate and qstate is not None:
        q_name = get_q_name_qstate(qstate)
    elif qinfo and qinfo is not None:
        q_name = get_q_name_qinfo(qinfo)
    else:
        return True

    q_type = get_q_type(qstate, qinfo)
    metric_qtype = _metric_qtype(qstate, qinfo, q_type)
    transport = get_q_transport(qstate, kwargs)
    metric_transport = "" if transport == "Unknown" else transport
    listener_ip, listener_interface = get_q_listener(qstate, kwargs)
    q_ip = get_q_ip_comm(kwargs)

    # Increment totalqueries counter
    if pfb["sqlite3_resolver_con"]:
        pfb_db_enqueue(
            (
                "resolver",
                metric_qtype,
                metric_transport,
                listener_ip,
                listener_interface,
                *_metric_client(DB_RESOLVER, q_ip),
            )
        )

    # issue #1094: the served verdict rides in BY VALUE from operate() -- never
    # re-read the shared decisionDB memo, else a concurrent thread on another
    # snapshot generation can overwrite/clear the entry between serve and log.
    q_name_key = q_name.lower()  # feeds the dedup signature below, not a lookup
    if dnsbl is not UNSET and dnsbl.is_found and not dnsbl.in_whitelist:
        # If logging is disabled, do not log blocked DNSBL events (Utilize DNSBL Webserver)
        # except for Python nullblock events and non-address blocks, which never reach the webserver
        if pfb["python_nolog"] and not dnsbl.null_blocking and q_type in ("A", "AAAA", "ANY"):
            return True

        # Increment dnsblgroup counter
        if pfb["sqlite3_dnsbl_con"] and dnsbl.group != "" and group_epoch:
            pfb_db_enqueue(
                (
                    "dnsbl",
                    dnsbl.group,
                    dnsbl.group_owner,
                    dnsbl.group_origin,
                    group_epoch,
                    metric_qtype,
                    metric_transport,
                    listener_ip,
                    listener_interface,
                    *_metric_client(DB_DNSBL, q_ip),
                )
            )

        # The cached DnsblDecision is both name- and qtype-independent for some block
        # kinds -- two subdomains of one blocked zone share an identical payload (same
        # b_eval=zone) -- so fold BOTH the queried name and q_type into the
        # consecutive-dedup signature and the log line. Without the name, two distinct
        # same-zone blocks compare equal -> the second is wrongly marked a duplicate
        # (zone under-count); the old dnsblDB dict carried a "qname" field that str()
        # folded in implicitly, which DnsblDecision does not. Without q_type, a client's
        # back-to-back A+AAAA of one name collapses (dual-stack under-count) and Reports
        # cannot break down by record type. The decision path stays correct and untouched.

        event_sig = (q_name_key, q_type, dnsbl, transport, q_ip, listener_ip, listener_interface)
        if q_ip == "Unknown":
            q_ip = "127.0.0.1"

        with _dnsbl_log_lock:
            if _dnsbl_last_event is not None and str(_dnsbl_last_event) == str(event_sig):
                dupEntry = "-"
            else:
                dupEntry = "+"
                _dnsbl_last_event = event_sig
            # Silent modes still increment the per-group counter above.
            if dnsbl.log_type in ("2", "4", "6"):
                return True

            csv_line = _csv_row(
                (
                    "DNSBL-python",
                    make_timestamp(),
                    _log_text(q_name),
                    q_ip,
                    dnsbl.p_type,
                    dnsbl.b_type,
                    dnsbl.group,
                    _log_text(dnsbl.b_eval),
                    dnsbl.feed,
                    dupEntry,
                    q_type,
                    transport,
                    listener_ip,
                    listener_interface,
                )
            )
            _queue_dnsbl_row(csv_line)

    return True


def _log_idn_alert(
    q_name: str,
    q_ip: str,
    idn_alert: tuple[Any, Any, str],
    q_type: str,
    transport: str = "Unknown",
    *,
    listener_ip: str = "",
    listener_interface: str = "",
    cname: str = "",
) -> None:
    """Log an ADR-08 Confusable-mode ALERT (the name still resolves) -- same shape as a block.

    A suspicious/flagged homoglyph (or a malicious one with the block sub-toggle disabled)
    is alerted, not blocked: it must be surfaced so an operator can review it, without
    breaking resolution. The line mirrors ``get_details_dnsbl``'s CSV columns so the alerts
    page renders it identically -- with ``b_type`` "Homoglyph_Alert" marking it a non-block
    alert, and ``b_eval`` carrying the dual form (``xn-- [decoded] script``) of a queried name.

    The row is always new (``+``) and ends a run of repeated blocks: the next block is ``+`` too,
    since the Alerts page would count a ``-`` row on this one.

    ``q_name`` is the name the client queried. A non-empty ``cname`` is the CNAME target of the
    reply that drew the alert: ``b_type`` then ends in ``_CNAME`` and ``b_eval`` is the target's
    name, which the Alerts page reads as the name a ``_CNAME`` row's icons act on. A target is
    alerted once per snapshot generation, under the first queried name that led to it.
    """
    global _dnsbl_last_event
    feed, group, b_eval = idn_alert
    b_type = "Homoglyph_Alert"  # distinguishes an alert from a block
    if cname:
        b_type, b_eval = "Homoglyph_Alert_CNAME", cname
    listener_ip, listener_interface = get_q_listener(
        None, {"pfb_listener_ip": listener_ip, "pfb_listener_interface": listener_interface}
    )
    if q_ip == "Unknown":
        q_ip = "127.0.0.1"
    with _dnsbl_log_lock:
        _dnsbl_last_event = None
        csv_line = _csv_row(
            (
                "DNSBL-python",
                make_timestamp(),
                _log_text(q_name),
                q_ip,
                "Python",  # p_type
                b_type,
                group,
                _log_text(b_eval),
                feed,
                "+",  # dupEntry
                q_type,
                get_q_transport(None, {"pfb_transport": transport}),
                listener_ip,
                listener_interface,
            )
        )
        _queue_dnsbl_row(csv_line)


def _log_upstream_block(
    q_name: str,
    q_ip: str,
    result: UpstreamBlock,
    q_type: str,
    transport: str = "Unknown",
    metric_qtype: str | None = None,
    group_epoch: str = "",
    *,
    listener_ip: str = "",
    listener_interface: str = "",
) -> None:
    """Log an issue #267 upstream/external DNS block -- same CSV shape as a DNSBL block.

    Mirrors ``_log_idn_alert``'s structure.  ``b_type`` is ``"Upstream_Block"`` so the
    PHP Reports/Alerts page can filter and render it distinctly (a later PR).
    ``b_eval`` is the classifier label (e.g. ``"NXRA"``); ``feed`` is the provider
    name from EDE EXTRA-TEXT, or ``"External"`` when the reply carried none.
    No consecutive-duplicate suppression for now (noted as a follow-up). Like an alert row, the
    row ends a run of repeated blocks.
    """
    global _dnsbl_last_event
    listener_ip, listener_interface = get_q_listener(
        None, {"pfb_listener_ip": listener_ip, "pfb_listener_interface": listener_interface}
    )
    log_ip = "127.0.0.1" if q_ip == "Unknown" else q_ip
    transport = get_q_transport(None, {"pfb_transport": transport})
    with _dnsbl_log_lock:
        _dnsbl_last_event = None
        csv_line = _csv_row(
            (
                "DNSBL-python",
                make_timestamp(),
                _log_text(q_name),
                log_ip,
                "Python",  # p_type
                "Upstream_Block",  # b_type -- greppable prefix, distinct from feed blocks
                "Upstream",  # group
                _log_text(result.label),  # b_eval, e.g. "NXRA" / "EDE15 (Blocked)"
                _log_text(result.provider) or "External",  # feed -- EDE EXTRA-TEXT is off the wire
                "+",  # dupEntry (dedup follow-up)
                q_type,
                transport,
                listener_ip,
                listener_interface,
            )
        )
        _queue_dnsbl_row(csv_line)
    # Increment the aggregate Upstream group counter (parity with per-feed DNSBL blocks).
    if pfb["sqlite3_dnsbl_con"] and group_epoch:
        pfb_db_enqueue(
            (
                "dnsbl",
                "Upstream",
                "Upstream",
                "builtin",
                group_epoch,
                q_type if metric_qtype is None else metric_qtype,
                "" if transport == "Unknown" else transport,
                listener_ip,
                listener_interface,
                *_metric_client(DB_DNSBL, q_ip),
            )
        )


def make_timestamp() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


_LOG_TEXT_ESCAPE = str.maketrans(
    {
        c: "".join(f"\\{b:03d}" for b in chr(c).encode("latin-1" if c < 0x100 else "utf-8"))
        for c in (
            *range(0x00, 0x20),
            0x22,
            0x26,
            0x27,
            0x3C,
            0x3E,
            0x5C,
            0x7F,
            *range(0x80, 0xA0),
            0x00AD,
            0x061C,
            0x200B,
            0x200E,
            0x200F,
            0x2028,
            0x2029,
            *range(0x202A, 0x202F),
            *range(0x2066, 0x206A),
        )
        if c not in (0x0A, 0x0D)  # CR/LF stay with _csv_row, which folds them to a space
    }
)


def _cap_escaped(text: str, cap: int) -> str:
    """Keep an escaped log field to `cap` characters, never ending inside a \\DDD escape."""
    if len(text) <= cap:
        return text
    return re.sub(r"\\\d{0,2}$", "", text[: cap - 3]) + "..."


def _log_text(v: str) -> str:
    """Escape one attacker-controlled log field before it is written.

    The Alerts/Reports sinks encode these fields on output (pfb_hsc/pfb_js_string),
    which is what closes CVE-2026-78902. This is a second layer, so a new reader that
    forgets to encode, or a non-web consumer such as syslog, cannot be fed markup,
    terminal escapes or a stray quote. It rewrites < > " ' & and backslash, C0/C1
    control characters and DEL, the line/paragraph separators U+2028/U+2029, U+200B,
    the soft hyphen U+00AD and the bidi controls pfb_hsc() strips, using the RFC 1035 presentation escape:
    a code point up to U+00FF becomes one \\DDD of its value, anything above becomes
    the \\DDD of each UTF-8 octet. Backslash is escaped too, so the result reads back
    unambiguously. Commas and CR/LF are left to _csv_row (issue #1648). Other text
    above U+009F, including ZWNJ/ZWJ, is left alone so decoded IDN names stay readable.

    Apply it only to fields that come off the wire or from third parties (query name,
    reply data, evaluated name, EDE text) -- not to admin-set names like feed or group,
    which the Alerts page matches against config.
    """
    return v.translate(_LOG_TEXT_ESCAPE)


def _csv_row(fields: tuple[Any, ...]) -> str:
    """Render one log row as an RFC4180 CSV line (no trailing newline).

    issue #1648: ``q_name`` is attacker-influenced and may legally contain a
    comma (0x2C is isgraph, left unescaped by the sldns presentation
    encoding); a plain ``",".join()`` lets it shift every downstream column
    when the PHP readers (``fgetcsv($h, 0, ',', '"', '')``) parse the line —
    field/attribution forgery in Alerts/Reports. Mirror the PHP writer
    ``pfb_asn_csv_fields()``: the csv "excel" dialect (QUOTE_MINIMAL,
    double-quote doubling, no escape char) is the exact grammar those readers
    parse, and CR/LF is normalized to a space FIRST so a row always stays ONE
    physical line (the fgets/tail -r readers rely on this). Comma-free rows
    are byte-identical to the historical bare-join format.
    """
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\n").writerow(
        "{}".format(v).replace("\r\n", " ").replace("\r", " ").replace("\n", " ") for v in fields
    )
    return buf.getvalue()[:-1]


def _log_entry_direct(line: str, log: str) -> None:
    # Synchronous fallback used when the logging pipeline is not running (during
    # init, in the test suite, or if it failed to start): open/append/close per line.
    # A dnsbl.log row (_queue_dnsbl_row) gets one attempt, and a failed one is recorded as a drop.
    tries = 1 if getattr(_pfb_log_drops, "no_retry", False) else 4
    for i in range(1, tries + 1):
        try:
            with open(log, "a", encoding="utf-8") as append_log:
                append_log.write(line + "\n")
        except Exception as e:
            if i == tries:
                sys.stderr.write("[pfBlockerNG]: log_entry: {}: {}".format(i, e))
            if tries == 1:
                _pfb_log_drops.count = getattr(_pfb_log_drops, "count", 0) + 1
                return
            time.sleep(0.25)
            continue
        break


PFB_LOG_QUEUE_MAXSIZE = 5000

# Longest reply column written to dns_reply.log; an answer carries third-party data of any size.
PFB_REPLY_LOG_MAX = 1000

PFB_LOG_FILES = (
    "/var/log/pfblockerng/dnsbl.log",
    "/var/log/pfblockerng/dns_reply.log",
)


class _PfbLogFilter(logging.Filter):
    # Route each record to exactly one file handler, by logger name.
    def __init__(self, name: str) -> None:
        super().__init__()
        self._name = name

    def filter(self, record: Any) -> bool:
        return record.name == self._name


class _PfbLogDrops:
    # Stands in for threading.local() when the module runs without threads.
    count = 0
    no_retry = False


# Rows the full queue (or a failed direct append) dropped, per thread that logged them (read by
# _queue_dnsbl_row()).
_pfb_log_drops: Any = threading.local() if pfb.get("mod_threading") else _PfbLogDrops()


class _PfbDropQueueHandler(logging.handlers.QueueHandler):
    # Never block the DNS path: drop the record when the bounded queue is full.
    def enqueue(self, record: Any) -> None:
        try:
            self.queue.put_nowait(record)
        except queue.Full:
            pfb["log_dropped"] = pfb.get("log_dropped", 0) + 1
            _pfb_log_drops.count = getattr(_pfb_log_drops, "count", 0) + 1


def _pfb_guard_emit(handler: Any) -> Any:
    # A reopen that fails (the name briefly unopenable) must lose only that record: left to
    # propagate, it ends the QueueListener thread and DNSBL logging stops until a restart.
    # The first failed write is reported in one line, later ones are only counted until a write
    # works again. py_error.log is trimmed to 20000 lines once past the trim margin.
    emit = handler.emit
    lost = [0]

    def failed(record: Any) -> None:
        if lost[0] == 0:
            sys.stderr.write("[pfBlockerNG]: failed to write {}: {}\n".format(handler.baseFilename, sys.exc_info()[1]))
        lost[0] += 1

    def guarded(record: Any) -> None:
        before = lost[0]
        try:
            emit(record)
        except Exception:
            handler.handleError(record)
        if before and lost[0] == before:
            sys.stderr.write(
                "[pfBlockerNG]: {} is written again; {} rows were lost\n".format(handler.baseFilename, before)
            )
            lost[0] = 0

    handler.handleError = failed
    handler.emit = guarded
    return handler


def pfb_setup_logging() -> None:
    # One persistent-handle file logger per app log, written from a single
    # QueueListener thread off the DNS path. WatchedFileHandler reopens the file
    # when it is rotated/truncated externally (the line-cap trim, the viewer clear).
    global pfb_log_queue, pfb_log_listener
    if pfb.get("log_listener"):
        return
    try:
        pfb_log_queue = queue.Queue(maxsize=PFB_LOG_QUEUE_MAXSIZE)
        handlers = []
        for path in PFB_LOG_FILES:
            name = "pfb.applog." + path
            logger = logging.getLogger(name)
            logger.setLevel(logging.INFO)
            logger.propagate = False
            logger.handlers = [_PfbDropQueueHandler(pfb_log_queue)]
            pfb_loggers[path] = logger

            handler = _pfb_guard_emit(logging.handlers.WatchedFileHandler(path, mode="a", encoding="utf-8", delay=True))
            handler.setFormatter(logging.Formatter("%(message)s"))
            handler.addFilter(_PfbLogFilter(name))
            handlers.append(handler)

        pfb_log_listener = logging.handlers.QueueListener(pfb_log_queue, *handlers)
        pfb_log_listener.start()
        pfb["log_listener"] = True
    except Exception as e:
        pfb["log_listener"] = False
        pfb_loggers.clear()
        sys.stderr.write("[pfBlockerNG]: Failed to start log listener: {}".format(e))


def pfb_log(log: str, line: str) -> None:
    # Emit a line to an app log via the async logging pipeline; fall back to a
    # synchronous append when the pipeline is not running (init, tests).
    logger = pfb_loggers.get(log)
    if logger is not None:
        logger.info(line)
    else:
        _log_entry_direct(line, log)


# The DNS Reply row needs one code per reply, and the lookup runs before the answer goes out (#5215). Decoding the
# whole record costs whatever the record holds, so this reader walks the MaxMind DB 2.0 format itself and reads only
# country.iso_code, or continent.code when the record has no country, as the row did before. A lookup reads at most
# _GEOIP_FIELDS_MAX fields and follows one pointer per value; when a key repeats, the first one counts. Past that
# work, or for a code longer than _GEOIP_CODE_MAX bytes, it raises and the row shows unk.
_GEOIP_FIELDS_MAX = 1024
_GEOIP_CODE_MAX = 16
_MMDB_KEY_MAX = 32
_MMDB_MARKER = b"\xab\xcd\xefMaxMind.com"
_MMDB_META_TAIL = 128 * 1024
_MMDB_POINTER, _MMDB_STRING, _MMDB_MAP, _MMDB_ARRAY, _MMDB_BOOLEAN = 1, 2, 7, 11, 14
_MMDB_UINTS = (5, 6, 9)  # uint16, uint32, uint64: the metadata counts
_MMDB_META_KEYS = (b"binary_format_major_version", b"node_count", b"record_size", b"ip_version")
_MMDB_PAYLOAD = frozenset((2, 3, 4, 5, 6, 8, 9, 10, 15))  # types whose size is a byte count


class _CountryDB:
    def __init__(self, mm: mmap.mmap) -> None:
        self._mm = mm
        marker = mm.rfind(_MMDB_MARKER, max(0, len(mm) - _MMDB_META_TAIL))
        if marker < 0:
            raise ValueError("not a MaxMind DB file: no metadata")
        # The metadata is a data section of its own, from the marker to the end of the file.
        self._data = self._lo = marker + len(_MMDB_MARKER)
        self._end = len(mm)
        meta: dict[bytes, int] = {}
        budget = [_GEOIP_FIELDS_MAX]
        for name, at in self._map(self._data, budget):
            if name in _MMDB_META_KEYS and name not in meta:
                kind, size, start, _ = self._resolve(at, budget)
                if kind not in _MMDB_UINTS or size > 8:
                    raise ValueError("MaxMind DB metadata {} is not a count".format(name.decode()))
                meta[name] = int.from_bytes(self._take(start, size), "big")
        self._nodes = meta.get(b"node_count", 0)
        self._record_size = meta.get(b"record_size", 0)
        self._ip_version = meta.get(b"ip_version", 0)
        if meta.get(b"binary_format_major_version") != 2:
            raise ValueError("unsupported MaxMind DB format version")
        if self._nodes < 1 or self._record_size not in (24, 28, 32) or self._ip_version not in (4, 6):
            raise ValueError("unsupported MaxMind DB metadata")
        self._node_bytes = self._record_size // 4
        self._data = self._lo = self._nodes * self._node_bytes + 16
        self._end = marker
        if self._data > self._end:
            raise ValueError("MaxMind DB search tree is larger than the file")
        # An IPv4 address is looked up from the node at ::/96 of an IPv6 tree.
        self._ipv4_start = 0
        if self._ip_version == 6:
            for _ in range(96):
                if self._ipv4_start >= self._nodes:
                    break
                self._ipv4_start = self._record(self._ipv4_start, 0)

    @property
    def closed(self) -> bool:
        return bool(self._mm.closed)

    def close(self) -> None:
        self._mm.close()

    def get(self, addr: str) -> dict[str, dict[str, str]] | None:
        """The record's country iso_code, or its continent code when it has no country, in the record's shape."""
        offset = self._data_offset(addr)
        if offset is None:
            return None
        budget = [_GEOIP_FIELDS_MAX]
        continent = None
        for name, at in self._map(offset, budget):
            if name == b"country":
                code = self._code(at, b"iso_code", budget)
                return {"country": {} if code is None else {"iso_code": code}}
            if name == b"continent" and continent is None:
                continent = at  # read only if no country follows
        if continent is None:
            return None
        code = self._code(continent, b"code", budget)
        return {"continent": {} if code is None else {"code": code}}

    def _data_offset(self, addr: str) -> int | None:
        ip = ipaddress.ip_address(addr)
        if ip.version == 6 and self._ip_version == 4:
            raise ValueError("an IPv6 address in an IPv4-only MaxMind DB")
        packed = ip.packed
        node = self._ipv4_start if ip.version == 4 else 0
        for i in range(len(packed) * 8):
            if node >= self._nodes:
                break
            node = self._record(node, (packed[i >> 3] >> (7 - (i & 7))) & 1)
        if node == self._nodes:
            return None
        if node < self._nodes + 16:
            raise ValueError("invalid MaxMind DB search tree")
        return self._data + node - self._nodes - 16

    def _record(self, node: int, bit: int) -> int:
        raw = self._mm[node * self._node_bytes : (node + 1) * self._node_bytes]
        if self._record_size == 28:
            if bit:
                return ((raw[3] & 0x0F) << 24) | int.from_bytes(raw[4:7], "big")
            return ((raw[3] & 0xF0) << 20) | int.from_bytes(raw[0:3], "big")
        half = self._node_bytes // 2
        return int.from_bytes(raw[half:] if bit else raw[:half], "big")

    def _take(self, offset: int, size: int) -> bytes:
        if offset < self._lo or offset + size > self._end:
            raise ValueError("MaxMind DB read outside its data section")
        return self._mm[offset : offset + size]

    def _field(self, offset: int, budget: list[int]) -> tuple[int, int, int]:
        """(type, size, offset after the field's header); for a pointer, size is its target. One field of the work."""
        budget[0] -= 1
        if budget[0] < 0:
            raise ValueError("MaxMind DB record too large to read")
        ctrl = self._take(offset, 1)[0]
        offset += 1
        kind = ctrl >> 5
        if kind == _MMDB_POINTER:
            psize = (ctrl >> 3) & 3
            value = int.from_bytes(self._take(offset, psize + 1), "big")
            if psize < 3:
                value += (ctrl & 7) << (8 * (psize + 1))
            value += (0, 2048, 526336, 0)[psize]
            return kind, self._data + value, offset + psize + 1
        if kind == 0:
            kind = 7 + self._take(offset, 1)[0]
            offset += 1
        size = ctrl & 0x1F
        if size >= 29:
            extra = size - 28
            size = (29, 285, 65821)[extra - 1] + int.from_bytes(self._take(offset, extra), "big")
            offset += extra
        return kind, size, offset

    def _resolve(self, offset: int, budget: list[int]) -> tuple[int, int, int, int]:
        """_field() with a pointer followed once, plus the offset after the pointer (0 when there is none). A
        pointer to a pointer comes back as a pointer and fails its caller's type check."""
        kind, size, start = self._field(offset, budget)
        if kind != _MMDB_POINTER:
            return kind, size, start, 0
        return (*self._field(size, budget), start)

    def _skip(self, offset: int, budget: list[int]) -> int:
        """The offset after the value at offset, stepped over without following its pointers."""
        pending = 1
        while pending:
            pending -= 1
            kind, size, offset = self._field(offset, budget)
            if kind == _MMDB_MAP:
                pending += 2 * size
            elif kind == _MMDB_ARRAY:
                pending += size
            elif kind in _MMDB_PAYLOAD:
                offset += size
                if offset > self._end:
                    raise ValueError("MaxMind DB value runs past its section")
            elif kind not in (_MMDB_POINTER, _MMDB_BOOLEAN):
                raise ValueError("MaxMind DB field of unknown type {}".format(kind))
        return offset

    def _map(self, offset: int, budget: list[int]) -> Iterator[tuple[bytes, int]]:
        """Each (key, offset of its value) of the map at offset. A key longer than any wanted one is b""."""
        kind, size, offset, _ = self._resolve(offset, budget)
        if kind != _MMDB_MAP:
            raise ValueError("MaxMind DB value is not a map")
        for _ in range(size):
            k_kind, k_size, k_start, after = self._resolve(offset, budget)
            if k_kind != _MMDB_STRING:
                raise ValueError("MaxMind DB map key is not a string")
            after = after or k_start + k_size
            yield (self._take(k_start, k_size) if k_size <= _MMDB_KEY_MAX else b""), after
            offset = self._skip(after, budget)

    def _code(self, offset: int, key: bytes, budget: list[int]) -> str | None:
        for name, at in self._map(offset, budget):
            if name == key:
                kind, size, start, _ = self._resolve(at, budget)
                if kind != _MMDB_STRING:
                    raise ValueError("MaxMind DB {} is not a string".format(key.decode()))
                if size > _GEOIP_CODE_MAX:
                    raise ValueError("MaxMind DB {} is longer than {} bytes".format(key.decode(), _GEOIP_CODE_MAX))
                return self._take(start, size).decode("utf-8")
        return None


def open_country_db(path: str) -> _CountryDB:
    """Open the GeoIP country database for the DNS Reply log's GeoIP column."""
    with open(path, "rb") as handle:
        mm = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
    try:
        return _CountryDB(mm)
    except BaseException:
        mm.close()
        raise


# A MaxMind failure can repeat on every reply. One row per 30s (#5064). The looked-up value is
# cut at 64 bytes on a UTF-8 boundary first, then escaped. The exception text is escaped, then
# cut: a newline is 1 byte before that escape and 4 after. CR and LF become \013 and \010.
_GEOIP_SHOWN_MAX = 64
_GEOIP_FAIL_INTERVAL = 30.0
_geoip_fail_logged = float("-inf")
_geoip_fail_lock: Any = threading.Lock() if pfb.get("mod_threading") else nullcontext()


def _geoip_surrogate(c: int) -> str:
    # U+DC80..U+DCFF is one byte. Any other lone surrogate has none; \\uXXXX still encodes.
    if 0xDC80 <= c <= 0xDCFF:
        return f"\\{c - 0xDC00:03d}"
    return f"\\u{c:04x}"


_GEOIP_SURROGATE = str.maketrans({c: _geoip_surrogate(c) for c in range(0xD800, 0xE000)})


def _geoip_line(text: str) -> str:
    # _log_text leaves CR/LF and lone surrogates. This row is not CSV: escape both after it.
    escaped = _log_text(text).replace("\r", "\\013").replace("\n", "\\010")
    return escaped.translate(_GEOIP_SURROGATE)


def _cut_shown(text: str) -> str:
    # surrogatepass keeps a lone surrogate from raising. Ordinary text is the same length as UTF-8.
    raw = text.encode("utf-8", "surrogatepass")
    if len(raw) <= _GEOIP_SHOWN_MAX:
        return text
    cut = _GEOIP_SHOWN_MAX
    # A continuation byte means the character started earlier; leave that character out whole.
    while cut > 0 and raw[cut] & 0xC0 == 0x80:
        cut -= 1
    return "{}...({} bytes)".format(raw[:cut].decode("utf-8", "surrogatepass"), len(raw))


def _geoip_failure_text(message: str) -> str:
    return _cut_shown(_geoip_line(message))


def _geoip_value(addr: str) -> str:
    return _geoip_line(_cut_shown(addr))


def _log_geoip_failure(exc: BaseException, addr: str) -> None:
    global _geoip_fail_logged
    with _geoip_fail_lock:
        now = time.monotonic()
        # The window is this clock's [logged, logged + interval). A step backwards is outside it.
        if _geoip_fail_logged <= now < _geoip_fail_logged + _GEOIP_FAIL_INTERVAL:
            return
        _geoip_fail_logged = now
    sys.stderr.write(
        "[pfBlockerNG]: MaxMind Reader failed: {}: IP: {}\n".format(_geoip_failure_text(str(exc)), _geoip_value(addr))
    )


# DNS RCODE names, as the DNS Reply log writes them.
_RCODE_NAMES: dict[int, str] = {
    0: "NoError",
    1: "FormErr",
    2: "ServFail",
    3: "NXDOMAIN",
    4: "NotImp",
    5: "Refused",
    6: "YXDomain",
    7: "YXRRSet",
    8: "NXRRSet",
    9: "NotAuth",
    10: "NotZone",
    11: "DSOTYPENI",
    16: "BADVERS",
    17: "BADKEY",
    18: "BADTIME",
    19: "BADMODE",
    20: "BADNAME",
    21: "BADALG",
    22: "BADTRUNC",
    23: "BADCOOKIE",
}
# Values get_details_reply() writes to the Resolved column itself, besides the RCODE names (_RCODE_NAMES) and addresses.
_REPLY_COLUMN_VALUES = frozenset(("DNSSEC", "SOA", "NSEC3", "noAAAA"))
# Both case-folded: the Alerts and Reports filters match the column whatever the case.
_REPLY_STATUS_FOLDED = frozenset(v.casefold() for v in (*_REPLY_COLUMN_VALUES, *_RCODE_NAMES.values()))


def _mark_record_text(text: str) -> str:
    """Start record text with "|" when it is empty or its first part reads as one of the column's own values.

    Those values are an RCODE name, _REPLY_COLUMN_VALUES and an address. Joined record text never starts with "|",
    so a marked value cannot be taken for one of them, and the rewrites and GeoIP lookup that follow do not match it.
    The whole text is tested for an address too, as the GeoIP lookup reads it: a scope id may hold "|" or a blank.
    """
    head = text.split("|", 1)[0].strip()
    if not head or head.casefold() in _REPLY_STATUS_FOLDED:
        return "|" + text
    for candidate in (head, text):
        try:
            ipaddress.ip_address(candidate)
        except Exception:
            continue
        return "|" + text
    return text


def get_details_reply(
    m_type: str,
    qinfo: query_info | None,
    qstate: module_qstate | None,
    rep: reply_info | None,
    kwargs: dict[str, Any] | None,
) -> bool:
    global pfb, rcodeDB, noAAAADB, maxmindReader

    if qstate and qstate is not None:
        q_name = get_q_name_qstate(qstate)
    elif qinfo and qinfo is not None:
        q_name = get_q_name_qinfo(qinfo)
    else:
        return True

    q_ip = get_q_ip_comm(kwargs)
    if q_ip == "Unknown" or q_ip == "127.0.0.1":
        q_ip = "127.0.0.1"
        m_type = "resolver"

    o_type = get_q_type(qstate, qinfo)
    transport = get_q_transport(qstate, kwargs)
    listener_ip, listener_interface = get_q_listener(qstate, kwargs)
    if m_type == "cache" or o_type == "PTR":
        q_type = o_type
    else:
        q_type = get_o_type(qstate, rep)

    # Collect 'python_control' and 'noAAAA' events from inplace_cb_reply
    if m_type == "reply-x":
        is_reply = False
        if q_name.startswith("python_control."):
            is_reply = True
        if not is_reply and q_type == "AAAA" and evaluate_noaaaa(q_name, noAAAADB):
            is_reply = True

        if not is_reply:
            return True
        m_type = "reply"

    # Increment totalqueries counter (Don't include the Resolver DNS requests)
    if pfb["sqlite3_resolver_con"] and q_ip != "127.0.0.1":
        pfb_db_enqueue(
            (
                "resolver",
                _metric_qtype(qstate, qinfo, o_type),
                "" if transport == "Unknown" else transport,
                listener_ip,
                listener_interface,
                *_metric_client(DB_RESOLVER, q_ip),
            )
        )

    # Do not log Replies, if disabled
    if not pfb["python_reply"]:
        return True

    r_addr = ""
    # The parts of the column, joined once with "|" after the walk (#5712).
    r_parts: list[str] = []
    # Set while the column starts with record text rather than an address or DNSSEC.
    text_first = False
    if rep and rep is not None:
        if rep.an_numrrsets and rep.an_numrrsets > 0:
            for i in range(0, rep.an_numrrsets):
                if rep.rrsets[i].rk and rep.rrsets[i].entry.data:
                    e = rep.rrsets[i].rk
                    if e.type_str:
                        d = rep.rrsets[i].entry.data
                        if e.type_str == "CNAME" and d.count > 1:
                            continue

                        for j in range(0, d.count):
                            x = d.rr_data[j]
                            if e.type_str == "A":
                                r_parts = [convert_ipv4(x)]
                                text_first = False
                                break
                            elif e.type_str == "AAAA":
                                if pfb["mod_ipaddress"]:
                                    r_addr = convert_ipv6(x)
                                    text_first = False
                                    # A short record is already Unknown (#5075). Compressing it is not a parse error.
                                    if r_addr != "Unknown":
                                        try:
                                            r_addr = ipaddress.ip_address(r_addr).compressed
                                        except Exception as ex:
                                            sys.stderr.write(
                                                "[pfBlockerNG]: Failed to compress IPv6: {}, {}".format(r_addr, ex)
                                            )
                                            pass
                                    r_parts = [r_addr]
                                break
                            elif e.type_str in ("DNSKEY", "DS"):
                                r_parts = ["DNSSEC"]
                                text_first = False
                                break
                            else:
                                if not r_parts:
                                    text_first = True
                                # The joined text never starts or ends with "|"; a part that is only "|" adds nothing.
                                text = convert_other(x)
                                text = text.rstrip("|") if r_parts else text.strip("|")
                                if text:
                                    r_parts.append(text)

            r_addr = "|".join(r_parts)
            if text_first:
                r_addr = _mark_record_text(r_addr)

        else:
            # No Answer section found
            r_addr = "NXDOMAIN"

    # Collect RCODE for non-NOError codes
    try:
        if qstate and qstate.return_rcode is not None and qstate.return_rcode != 0:
            isrcode = rcodeDB.get(qstate.return_rcode)
            if isrcode is not None:
                r_addr = isrcode
    except Exception as e:
        sys.stderr.write("[pfBlockerNG]: RCODE {}: {}".format(e, q_name))
        pass

    r_addr = is_unknown(r_addr)

    if q_type == "SOA" and r_addr == "NXDOMAIN":
        r_addr = "SOA"

    if q_type == "NSEC3" and r_addr == "NXDOMAIN":
        r_addr = "NSEC3"

    if q_type == "NS" and q_name == "Unknown":
        q_name = "NS"

    # Determine if domain was noAAAA blocked
    if r_addr == "NXDOMAIN" and q_type == "AAAA" and evaluate_noaaaa(q_name, noAAAADB):
        r_addr = "noAAAA"

    if pfb["python_maxmind"] and r_addr not in ("", "Unknown", "NXDOMAIN", "NODATA", "DNSSEC", "SOA", "NS"):
        version: int | str = ""
        try:
            version = ipaddress.ip_address(r_addr).version
        except Exception:
            pass

        if version != "":
            try:
                isPrivate = ipaddress.ip_address(r_addr).is_private
                isLoopback = ipaddress.ip_address(r_addr).is_loopback

                if isPrivate:
                    iso_code = "prv"
                elif isLoopback:
                    iso_code = "l.b."
                else:
                    geoip = maxmindReader.get(r_addr)
                    if geoip:
                        if "country" in geoip:
                            country = geoip["country"]
                            if "iso_code" in country:
                                iso_code = geoip["country"]["iso_code"]
                            else:
                                iso_code = "unk"
                        elif "continent" in geoip:
                            continent = geoip["continent"]
                            if "code" in continent:
                                iso_code = geoip["continent"]["code"]
                            else:
                                iso_code = "unk"
                        else:
                            iso_code = "unk"
                    else:
                        iso_code = "unk"

            except Exception as e:
                _log_geoip_failure(e, r_addr)
                iso_code = "unk"
                pass
        else:
            iso_code = "unk"
    else:
        iso_code = "unk"

    ttl = get_rep_ttl(rep)
    # Cached TTLs are in unix timestamp (time remaining)
    if m_type == "cache":
        if ttl.isdigit() and len(ttl) == 10:
            ttl = str(int(ttl) - int(time.time()))
        else:
            ttl = ""

    timestamp = make_timestamp()

    csv_line = _csv_row(
        (
            "DNS-reply",
            timestamp,
            m_type,
            o_type,
            q_type,
            ttl,
            _log_text(q_name),
            q_ip,
            _cap_escaped(_log_text(r_addr), PFB_REPLY_LOG_MAX),
            iso_code,
            transport,
            listener_ip,
            listener_interface,
        )
    )
    pfb_log("/var/log/pfblockerng/dns_reply.log", csv_line)

    return True


# Is sleep duration valid
def python_control_duration(duration: str) -> int | bool:

    try:
        if duration.isnumeric():
            value = int(duration)
            if 0 < value <= 3600:
                return value
        return False
    except Exception as e:
        sys.stderr.write("[pfBlockerNG] python_control_duration: {}".format(e))
        pass
    return False


# Is thread still active
def python_control_thread(tname: str) -> bool:
    try:
        for t in threading.enumerate():
            if t.name == tname:
                return True
    except Exception as e:
        sys.stderr.write("[pfBlockerNG] python_control_thread: {}".format(e))
        pass
    return False


# Python_control Start Thread
def python_control_start_thread(tname: str, fcall: Callable[..., Any], arg1: Any, arg2: Any) -> bool:
    try:
        t1 = threading.Thread(name=tname, target=fcall, args=(arg1, arg2), daemon=True)
        t1.start()
        return True
    except Exception as e:
        sys.stderr.write("[pfBlockerNG] python_control_start_thread: {}".format(e))
        pass
    return False


# Python_control sleep timer
def python_control_sleep(duration: int, arg: Any) -> bool:
    global pfb

    try:
        time.sleep(duration)
        pfb["python_blacklist"] = True
        # Issue #870: the timed re-enable newly wants DNSBL stats too -- open the DB
        # init skipped, same as the control-channel enable and the ADR-10 swap.
        _open_dnsbl_stats_db_if_wanted()
    except Exception as e:
        sys.stderr.write("[pfBlockerNG] python_control_sleep: {}".format(e))
        pass
    return True


# Token of the timed addbypass that still owns removal of a gpListDB key (#5951).
# A later untimed addbypass, removebypass, or init_standard() drops the entry; the
# timer removes the key only while its own token is still here.
_gp_bypass_timer: dict[str, object] = {}
_gp_bypass_timer_lock: Any = threading.Lock() if pfb.get("mod_threading") else nullcontext()


# Sleep, then remove the exemption this command added. ``b_ip`` is None when the address
# was already exempt (#5152). ``owner`` is (token, gpListDB, key); the key is removed only
# while that token still owns it and gpListDB is still that map (#5951).
def python_control_addbypass(duration: int, b_ip: str | None, owner: tuple[object, Any, str]) -> bool:
    try:
        time.sleep(duration)
        if b_ip is None:
            return False
        token, db, key = owner
        with _gp_bypass_timer_lock:
            if _gp_bypass_timer.get(key) is token and db is gpListDB and gpListDB.get(b_ip) is not None:
                gpListDB.pop(b_ip)
                if _dns64_aaaa:
                    _dns64_aaaa.clear()
                return True
    except Exception as e:
        sys.stderr.write("[pfBlockerNG] python_control_addbypass: {}".format(e))
        pass
    return False


def _gp_bypass_release(token: object, key: str) -> None:
    with _gp_bypass_timer_lock:
        if _gp_bypass_timer.get(key) is token:
            _gp_bypass_timer.pop(key, None)
    # The name a bypassed client was waiting on must not outlive the bypass.
    if _dns64_aaaa:
        _dns64_aaaa.clear()


def _gp_bypass_timer_target(token: object, key: str, db: Any) -> Callable[[int, str | None], bool]:
    # python_control_start_thread passes two arguments. The token and map stay with this command.
    owner = (token, db, key)

    def _run(duration: int, b_ip: str | None) -> bool:
        try:
            return python_control_addbypass(duration, b_ip, owner)
        finally:
            _gp_bypass_release(token, key)

    return _run


# PFBL-03: the SINGLE DNSBL-control command handler. Both transports route
# here -- the legacy DNS-TXT branch (operate()) and the local privileged
# command channel (pfb_control_watcher()) -- so the grammar and its side
# effects have exactly one implementation. ``control_command`` is the
# dot-split token list both build identically; validated here (never
# trusting the transport): a bypass IP via ipaddress.ip_address(), a
# duration via python_control_duration() (1-3600). Returns
# ``(applied, message)``; a refused disable (``applied`` False) leaves DNSBL as it was.
def pfb_apply_control_command(control_command: list[str]) -> tuple[bool, str]:
    global pfb, gpListDB

    control_rcd = False
    control_msg = ""

    if len(control_command) >= 2:
        if control_command[1] == "disable":
            control_rcd = True
            control_msg = "Python_control: DNSBL disabled"

            # If duration specified, disable DNSBL Blocking for specified time in seconds
            if pfb["mod_threading"] and len(control_command) == 3 and control_command[2] != "":
                # Validate Duration argument
                duration = python_control_duration(control_command[2])
                if duration:
                    # Ensure thread is not active
                    if not python_control_thread("sleep"):
                        # Off before the timer starts, so its re-enable comes after; a refused
                        # command leaves the setting as it was (#5155).
                        previous = pfb["python_blacklist"]
                        pfb["python_blacklist"] = False
                        if not python_control_start_thread("sleep", python_control_sleep, duration, None):
                            pfb["python_blacklist"] = previous
                            control_rcd = False
                            control_msg = "Python_control: DNSBL disabled: Thread failed"
                        else:
                            control_msg = "{} for {} second(s)".format(control_msg, duration)
                    else:
                        control_rcd = False
                        control_msg = "Python_control: DNSBL disabled: Previous call still in progress"
                else:
                    control_rcd = False
                    control_msg = "Python_control: DNSBL disabled: duration [ {} ] out of range (1-3600sec)".format(
                        control_command[2]
                    )
            else:
                pfb["python_blacklist"] = False

        elif control_command[1] == "enable":
            control_rcd = True
            control_msg = "Python_control: DNSBL enabled"
            pfb["python_blacklist"] = True
            # Issue #870: enabling via the control channel newly satisfies
            # _dnsbl_stats_wanted(); open the stats DB init skipped at boot (sibling of
            # #862's swap-path open) so per-feed/Upstream counters do not silently no-op.
            _open_dnsbl_stats_db_if_wanted()

        elif control_command[1] == "addbypass" or control_command[1] == "removebypass":
            # PFBL-03: reject a malformed bypass command instead of raising
            if len(control_command) < 3 or control_command[2] == "":
                return False, "Python_control: Missing bypass IP"
            b_ip = (control_command[2]).replace("-", ".")
            try:
                isIPValid = ipaddress.ip_address(b_ip)
            except ValueError:
                return False, "Python_control: Invalid IP: [ {} ]".format(b_ip)

            if isIPValid:
                # gpListDB and the bypass timer are keyed by the canonical text the loader writes and a
                # query looks up, not by the spelling typed; the reply still echoes the text typed.
                key = str(isIPValid)
                if not pfb["gpListDB"]:
                    pfb["gpListDB"] = True

                control_rcd = True
                if control_command[1] == "addbypass":
                    control_msg = "Python_control: Add bypass for IP: [ {} ]".format(b_ip)

                    # If duration specified, disable DNSBL Blocking for specified time in seconds
                    if pfb["mod_threading"] and len(control_command) == 4 and control_command[3] != "":
                        # Validate Duration argument
                        duration = python_control_duration(control_command[3])
                        if duration:
                            # In progress means this key's removal is still owned, not that a
                            # thread of this name is alive: a later command drops the token
                            # while the old thread sleeps out its time (#5951).
                            with _gp_bypass_timer_lock:
                                busy = key in _gp_bypass_timer
                                if not busy:
                                    token = object()
                                    _gp_bypass_timer[key] = token
                            if not busy:
                                added = key if gpListDB.get(key) is None else None
                                if not python_control_start_thread(
                                    "addbypass" + key,
                                    _gp_bypass_timer_target(token, key, gpListDB),
                                    duration,
                                    added,
                                ):
                                    _gp_bypass_release(token, key)
                                    control_rcd = False
                                    control_msg = "Python_control: Add bypass for IP: [ {} ] thread failed".format(b_ip)
                                else:
                                    gpListDB[key] = 0
                                    control_msg = "{} for {} second(s)".format(control_msg, duration)
                            else:
                                control_rcd = False
                                control_msg = (
                                    "Python_control: Add bypass for IP: [ {} ]: Previous call still in progress"
                                ).format(b_ip)
                        else:
                            control_rcd = False
                            control_msg = (
                                "Python_control: Add bypass for IP: [ {} ]: duration [ {} ] out of range (1-3600sec)"
                            ).format(b_ip, control_command[3])
                    else:
                        # Add bypass called without duration. This command now owns the
                        # address, so the timed removal started earlier must not run.
                        if control_rcd:
                            with _gp_bypass_timer_lock:
                                _gp_bypass_timer.pop(key, None)
                                gpListDB[key] = 0

                elif control_command[1] == "removebypass":
                    with _gp_bypass_timer_lock:
                        _gp_bypass_timer.pop(key, None)
                        if gpListDB.get(key) is not None:
                            control_msg = "Python_control: Remove bypass for IP: [ {} ]".format(b_ip)
                            gpListDB.pop(key)
                            if _dns64_aaaa:
                                _dns64_aaaa.clear()
                        else:
                            control_msg = "Python_control: IP not in Group Policy: [ {} ]".format(b_ip)

    return control_rcd, control_msg


def inplace_cb_reply(
    qinfo: query_info,
    qstate: module_qstate,
    rep: reply_info,
    rcode: int,
    edns: Any,
    opt_list_out: Any,
    region: Any,
    **kwargs: Any,
) -> bool:
    get_details_reply("reply-x", qinfo, qstate, rep, kwargs)
    return True


def inplace_cb_reply_cache(
    qinfo: query_info,
    qstate: module_qstate,
    rep: reply_info,
    rcode: int,
    edns: Any,
    opt_list_out: Any,
    region: Any,
    **kwargs: Any,
) -> bool:
    get_details_reply("cache", qinfo, qstate, rep, kwargs)
    return True


def inplace_cb_reply_local(
    qinfo: query_info,
    qstate: module_qstate,
    rep: reply_info,
    rcode: int,
    edns: Any,
    opt_list_out: Any,
    region: Any,
    **kwargs: Any,
) -> bool:
    get_details_reply("local", qinfo, qstate, rep, kwargs)
    return True


def inplace_cb_reply_servfail(
    qinfo: query_info,
    qstate: module_qstate,
    rep: reply_info,
    rcode: int,
    edns: Any,
    opt_list_out: Any,
    region: Any,
    **kwargs: Any,
) -> bool:
    get_details_reply("servfail", qinfo, qstate, rep, kwargs)
    return True


def _upstream_edns_opts(qstate: Any) -> list[tuple[int, bytes]]:
    """Read the upstream's EDNS options from ``qstate.edns_opts_back_in_iter``.

    Returns ``[(opt_code, opt_data_bytes), ...]`` — empty list on any failure.
    Validated live (issue #267, run #158): no option registration needed for EDE (code 15).
    """
    try:
        return [(int(o.code), bytes(o.data)) for o in qstate.edns_opts_back_in_iter]
    except Exception:  # noqa: BLE001
        return []


def _client_ip_from_qstate(qstate: Any) -> str:
    """Best-effort client IP from ``qstate.mesh_info.reply_list``; fallback ``"Unknown"``."""
    try:
        rl = qstate.mesh_info.reply_list
        if rl is not None:
            qr = getattr(rl, "query_reply", None)
            if qr is not None:
                addr = getattr(qr, "addr", None)
                if addr:
                    return str(addr)
    except Exception:  # noqa: BLE001
        pass
    return "Unknown"


def _cname_targets(rep: reply_info) -> list[str]:
    """The target of every CNAME in the answer, lowercase."""
    targets: list[str] = []
    for i in range(0, rep.an_numrrsets):
        rr = rep.rrsets[i]

        if rr.rk.type_str != "CNAME":
            continue

        for j in range(0, rr.entry.data.count):
            # #714 FIX #3: compare the is_unknown() sentinel BEFORE
            # lowering it. convert_other() returns the literal "Unknown"
            # (capital U) on decode failure; lowering first turns it into
            # "unknown", which never equals "Unknown", so the guard became
            # a no-op and the bogus "unknown" string was DNSBL-evaluated.
            domain = convert_other(rr.entry.data.rr_data[j])
            if domain != "Unknown":
                targets.append(domain.lower())
    return targets


def _reaches_blocked_name(response: Any, snap: Snapshot) -> bool:
    """Whether the answer belongs to, or has a CNAME to, a name that is blocked when asked for directly."""
    question = response.qinfo.qname_str.rstrip(".").lower()
    names = _cname_targets(response.rep)
    # Unbound serves every type from a cached CNAME, so the types operate() lets through are exempt only
    # when the answer holds none: PTR (12) under in-addr.arpa, and DS (43) / DNSKEY (48) of a name only
    # an exact entry lists.
    if not names and (
        (question.endswith(".in-addr.arpa") and response.qinfo.qtype == 12)
        or (
            response.qinfo.qtype in (43, 48)
            and _only_exact_entry_blocks(question, get_tld_from_name(question) or question, snap)
        )
    ):
        return False
    names.append(question)
    for name in names:
        dnsbl = _dnsbl_memo(name, snap.gen)
        if dnsbl is UNSET:
            tld = get_tld_from_name(name) or name  # a bare TLD is its own, as in get_tld()
            dnsbl = evaluate_domain(name, name, tld, False, _evaluate_cfg(snap), snap.containers())
            # operate() logs an IDN alert on its first evaluation, so it must still make that one.
            if dnsbl.idn_alert is None:
                _decision_for(name, snap.gen).dnsbl = dnsbl
        if dnsbl.is_found and not dnsbl.in_whitelist:
            return True
    return False


def _reaches_safesearch_name(response: Any) -> bool:
    """Whether the answer belongs to, or has a CNAME to, a name that SafeSearch redirects or blocks."""
    targets = _cname_targets(response.rep)
    for name in [response.qinfo.qname_str.rstrip(".").lower(), *targets]:
        entry = safesearch_entry(name)
        # Unbound uses a cached CNAME for every type: one from an HTTPS answer would decide a later A query.
        if entry is not None and (
            entry["A"] == "nxdomain" or targets or response.qinfo.qtype in (RR_TYPE_A, RR_TYPE_AAAA)
        ):
            return True
    return False


def inplace_cb_query_response(qstate: Any, response: Any, **kwargs: Any) -> bool:
    """Act on the RAW upstream response, before Unbound caches it or builds the client reply.

    Keeps the reply for a blocked or SafeSearch name, and for any chain through it, out of Unbound's cache (issue
    #4659), including an empty one: cache hits are served without operate(), so a stored reply would reach every
    later client. This is the only safe moment. Removing a stored message takes Unbound's cache locks under the GIL
    and deadlocks with a thread that runs inplace_cb_reply_cache for the same entry.

    In forwarding mode (pfb["forwarding"]), also detects and logs an upstream/external DNS block
    (issue #267): the upstream RA/AA bits + EDE survive here (the inplace_cb_reply* hooks do not see them).
    """
    try:
        snap = _snapshot
        rep = getattr(response, "rep", None)
        flags = getattr(rep, "flags", None)  # the upstream's own, whatever replaces its reply below
        keep_back = False
        planted = rep is not None and plant_safesearch_cname(qstate, response)
        if planted:
            rep = response.rep
        # Unbound caches a reply with an answer, and an empty one while its TTL is set. A pfB-DNS
        # report has neither (no records, TTL 0), so nothing is looked up for it.
        cacheable = getattr(rep, "an_numrrsets", 0) or getattr(rep, "ttl", 0)
        if not planted and cacheable and pfb["safeSearchDB"] and _reaches_safesearch_name(response):
            keep_back = True
            # An alias keeps its real answer: it must not go on to the redirect that is cached for the name, nor drop
            # that redirect from the cache, which storing the name's own answer with TTL 0 does. These flags cover
            # the whole query, so an empty reply does not set them.
            if getattr(rep, "an_numrrsets", 0):
                qstate.no_cache_lookup = qstate.no_cache_store = 1
        if cacheable and (keep_back or (pfb.get("python_blacklist") and _reaches_blocked_name(response, snap))):
            # Unbound stores no message with TTL 0, and a chain gets the lowest TTL of its parts. Unlike
            # qstate.no_cache_store, this also binds the dns64 module. The client still gets each record's
            # own TTL (rr_ttl).
            rep.ttl = 0
            for i in range(0, rep.an_numrrsets):
                rep.rrsets[i].entry.data.ttl = 0
        if not pfb.get("forwarding"):
            return True
        if not isinstance(flags, int):
            return True
        rcode = flags & 0x000F
        ra = bool(flags & 0x0080)  # wire RA bit (NOT the runtime PKT_RA=0x20)
        aa = bool(flags & 0x0400)  # wire AA bit
        ede = _parse_ede_options(_upstream_edns_opts(qstate))
        result = classify_upstream_block(rcode, ra, aa, ede)
        if result is None:
            return True
        q_name = get_q_name_qstate(qstate)
        q_type = get_q_type(qstate, None)
        q_ip = _client_ip_from_qstate(qstate)
        listener_ip, listener_interface = get_q_listener(qstate, kwargs)
        _log_upstream_block(
            q_name,
            q_ip,
            result,
            q_type,
            get_q_transport(qstate, kwargs),
            _metric_qtype(qstate, None, q_type),
            snap.group_epochs.get(("Upstream", "builtin"), ""),
            listener_ip=listener_ip,
            listener_interface=listener_interface,
        )
    except Exception as e:
        sys.stderr.write("[pfBlockerNG] inplace_cb_query_response: {}\n".format(e))
    return True


def deinit(id: int) -> bool:
    global \
        pfb, \
        maxmindReader, \
        pfb_task_queue, \
        pfb_worker_thread, \
        pfb_db_queue, \
        pfb_db_worker_thread, \
        pfb_reload_watcher_thread, \
        pfb_reload_stop, \
        pfb_control_watcher_thread, \
        pfb_control_stop, \
        pfb_query_watcher_thread, \
        pfb_query_stop

    _dns64_aaaa.clear()

    if pfb["python_maxmind"]:
        maxmindReader.close()

    # ADR-10: stop the reload-watcher cleanly -- set the stop Event (which also wakes
    # the kqueue/poll wait via its timeout), then join with a timeout so deinit never
    # hangs on a stuck watcher. The thread is a daemon, so a missed join cannot block
    # interpreter shutdown either.
    if pfb.get("reload_watcher"):
        try:
            pfb_reload_stop.set()
            pfb_reload_watcher_thread.join(timeout=5)
        except Exception:
            pass
        pfb["reload_watcher"] = False

    # PFBL-03: stop the control-channel reader cleanly (same pattern as the reload
    # watcher -- set the stop Event to wake the kqueue/poll wait, then a bounded join).
    if pfb.get("control_watcher"):
        try:
            pfb_control_stop.set()
            pfb_control_watcher_thread.join(timeout=5)
        except Exception:
            pass
        pfb["control_watcher"] = False

    # ADR-65: stop the query-channel reader cleanly (same pattern as the control
    # watcher above).
    if pfb.get("query_watcher"):
        try:
            pfb_query_stop.set()
            pfb_query_watcher_thread.join(timeout=5)
        except Exception:
            pass
        pfb["query_watcher"] = False

    # Drain and stop the background DB-write worker, then close connections
    if pfb.get("db_worker"):
        try:
            pfb_db_queue.put(("stop",))
            pfb_db_worker_thread.join(timeout=5)
        except Exception:
            pass
        pfb["db_worker"] = False
    # Close under the lock: if the worker outlived the join timeout it may still be
    # mid-_db_run (which holds _db_lock), so serialize the close to avoid a race.
    with _db_lock:
        for _db in list(_db_conns.keys()):
            _db_close(_db)

    # Stop the logging pipeline (QueueListener flushes queued records on stop)
    if pfb.get("log_listener"):
        try:
            pfb_log_listener.stop()
        except Exception:
            pass
        pfb["log_listener"] = False

    # Drain and stop the background I/O worker
    if pfb.get("async_worker"):
        try:
            pfb_task_queue.put(None)
            pfb_worker_thread.join(timeout=5)
        except Exception:
            pass
        pfb["async_worker"] = False

    log_info("[pfBlockerNG]: pfb_unbound.py script exiting")
    return True


def inform_super(id: int, qstate: module_qstate, superqstate: module_qstate, qdata: Any) -> bool:
    return True


# --------------------------------------------------------------------------- #
# DNSBL build layer (ADR-06) -- pure, stdlib-only, Unbound-symbol-free. Moves
# list preprocessing (parse -> normalise -> classify data/zone -> build dicts)
# out of shell/PHP: the boundary is "shell/PHP fetch + tag; Python parse ->
# normalise -> classify -> build dicts -> emit counts" (ADR.md SS2), wired
# into init() via dnsbl_build_from_manifest().
#
#   * Build-time OPTIMISATIONS are dropped, not reimplemented -- no dedup/
#     collapse/build-time whitelist removal (the dict load dedups keys for
#     free; whitelisting is QUERY-TIME via whiteDB).
#   * Classification (formerly mirrored from PHP's TLD pass; sole classifier
#     since ADR-65): a registrable parent -> wildcard ZONE; a deeper sub-domain
#     under an unknown public suffix, or a TLD-excluded name -> exact DATA; a
#     blacklisted TLD -> a whole-TLD ZONE.
#   * IP extraction is NOT Python's job -- it stays in PHP; the parser SKIPS
#     non-domain lines and never produces firewall input.
#   * build() is REENTRANT (returns a new structure-set, mutates no module
#     global) so a zero-downtime reload can run it off-thread and swap in.
#
# Pinned by tests/test_adr06_build_module.py.
# --------------------------------------------------------------------------- #

# Entry kinds (ABP-ready seam). The ADR-06 plain/hosts/csv path emits ONLY BLOCK;
# the ADR-07 ABP Stage-A parser (``parse_abp``) emits BLOCK *and* ALLOW. ``REGEX``
# here is an entry kind kept for the legacy ParsedEntry seam; the ABP Rule model
# below uses ``RULE_TARGET_*`` to say whether a rule targets a domain or a regex.
DNSBL_KIND_BLOCK = "block"
DNSBL_KIND_ALLOW = "allow"
DNSBL_KIND_REGEX = "regex"

# Classification outcomes for an entry's key.
DNSBL_CLASS_DATA = "data"  # exact match  (loaded into dataDB)
DNSBL_CLASS_ZONE = "zone"  # wildcard-incl-self match (loaded into zoneDB)

# --------------------------------------------------------------------------- #
# ADR-07: the intermediate ABP Rule model. ``parse_abp(line, ...) -> Rule |
# None`` turns one raw ABP line into a typed Rule (or None to skip), agreeing
# on every corpus line with the reference oracle
# (tests/test_adr07_decision_spec.py::parse_abp_line).
#
# A Rule's ``target``: RULE_TARGET_DOMAIN (an exact-or-wildcard domain
# literal, ``wildcard`` says whether subdomains are covered) or
# RULE_TARGET_REGEX (an irreducible pattern stored raw in ``key``, NOT
# compiled here). ``kind`` is DNSBL_KIND_BLOCK (``||``/hosts/plain/``/re/``)
# or DNSBL_KIND_ALLOW (``@@||``/``@@/re/``). ``provenance`` is RULE_PROV_FEED
# (a downloaded feed line) or RULE_PROV_USER (sovereign, $badfilter-immune).
# --------------------------------------------------------------------------- #
RULE_TARGET_DOMAIN = "domain"
RULE_TARGET_REGEX = "regex"

RULE_PROV_USER = "user"
RULE_PROV_FEED = "feed"

# Lower-cased label alphabet for the domain-shape gate (parity with pfb_filter()'s
# PFB_FILTER_DOMAIN case, whose regex allows [a-zA-Z0-9_.-]). Underscore is deliberate:
# DNS labels carry no protocol charset (RFC 2181 s11), underscored names are standardized
# practice (RFC 8552) and appear on real blocklists -- this gates BLOCKLIST names matched
# against QNAMEs, not hostnames, so strict LDH would be a coverage hole (#723).
_DNSBL_LABEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-_")

# The code points pfb_idn_root_dot() (pfblockerng.inc) drops after a root dot: PHP removes them from a feed name, but
# an Adblock rule reaches parse_abp() as written.
_ABP_ROOT_DOT_MARKS = re.compile(
    "\\.[\u034f\u115f-\u1160\u17b4-\u17b5\u180b-\u180f\u3164\ufe00-\ufe0f\uffa0\U000e0100-\U000e01ef]+$"
)


@dataclass(frozen=True)
class Rule:
    """One typed, DNS-only ABP rule (Stage A) -- the output of ``parse_abp``.

    This is the intermediate model the reconcile / precedence stages stand on;
    it carries everything ``$badfilter`` / ``$important`` / provenance
    resolution need, none of which can survive being folded into a domain-keyed
    dict. Mirrors the reference oracle Rule (tests/test_adr07_decision_spec.py).

    Fields:
        kind            DNSBL_KIND_BLOCK (``||`` / hosts / plain / ``/re/``) or
                        DNSBL_KIND_ALLOW (``@@||`` / ``@@/re/``).
        target          RULE_TARGET_DOMAIN (``key_or_pattern`` is a domain literal;
                        ``wildcard`` says whether subdomains are covered) or
                        RULE_TARGET_REGEX (``key_or_pattern`` is the raw inner regex
                        pattern -- NOT compiled here; compile/load is a later phase).
        key_or_pattern  the validated, lower-cased domain (DOMAIN) or the raw regex
                        inner pattern (REGEX).
        wildcard        DOMAIN only: True -> domain + all subdomains (zone); False ->
                        exact (data). Ignored for REGEX.
        apex            DOMAIN only: False for AdGuard's subdomain-only ``.domain^``
                        (issue #4284), which blocks the subdomains and never the domain.
        important       the rule carried ``$important`` (raises its feed band 1/2 ->
                        3/4). Always meaningless for, but recorded on, USER rules
                        (they are sovereign regardless).
        badfilter       the rule carried ``$badfilter`` (feed-only prune key; the
                        rule itself emits no decision -- reconcile() consumes it).
        provenance      RULE_PROV_USER (sovereign, $badfilter-immune, fact 7) or
                        RULE_PROV_FEED.
        feed/group/log  the per-feed manifest row metadata (attached by the caller;
                        ``parse_abp`` plumbs whatever it is given through unchanged).
        signature       the ``$badfilter`` match key:
                        ``(key_or_pattern, tuple(sorted DNS-options)) MINUS $badfilter``,
                        with a REGEX key written ``/pattern/`` and a ``.domain^`` or
                        ``@@|domain^|`` rule marked, so none of these shares one with
                        another or with an anchor (#4284, #4286, #6586); reconcile()
                        also matches on ``kind``.
                        Two rules of the same kind with the same signature are the same
                        target+options (a feed ``$badfilter`` prunes a feed rule with a
                        matching kind and signature during reconcile()).
    """

    kind: str
    target: str
    key_or_pattern: str
    important: bool
    badfilter: bool
    provenance: str
    feed: str
    group: str
    log: str
    signature: tuple[str, tuple[str, ...]]
    wildcard: bool = False
    apex: bool = True


@dataclass
class ParsedEntry:
    """One parsed feed line, pre-normalisation.

    ``kind`` is the ABP-ready tag; this phase only ever sets ``DNSBL_KIND_BLOCK``.
    ``value`` is the raw domain token extracted from the line (not yet validated /
    lower-cased). ``feed`` / ``group`` / ``log`` come from the per-feed manifest row.
    """

    kind: str
    value: str
    feed: str
    group: str
    log: str


@dataclass
class BuildResult:
    """The structure-set build() returns -- decision-equivalent to the loader
    contract. All dicts are FRESH (no module global is mutated), so the
    result is safe to atomically swap in later.

    Shapes (ADR-07 widened payloads). For a non-ABP (plain/hosts/csv) build every
    ``important`` is ``False`` and ``band`` is the feed-block band (1); a line the
    capture guard routes to parse_abp() sets ``important``/``band`` from the
    reconciled rule:
        data_db[domain]          = {"log": <flag>, "index": <int>, "important": bool, "band": int}
                                   (+ "regex": True when a regex line folded to this name)
        zone_db[registrable]     = {"log": <flag>,        "index": <int>, "important": bool, "band": int}
                                   (+ "apex": <payload> | False for a '.host^' zone: the next entry in
                                   rank, resolved the same way for the key itself, or False)
        feed_group_index_db[idx] = {"feed": <str>, "group": <str>}
        white_db[domain]         = {"wildcard": bool, "important": bool, "band": int}
                                   (+ "www_band": int when www.<domain> is allowed at a lower band,
                                   0 = not at all: an exact @@/^domain$/ fold covers only domain)
                                   (+ "wildcard_band": int on a non-wildcard entry — the best band of a
                                   weaker wildcard allow of this same key. Names below the key keep that
                                   band; the key itself keeps ``band``. Absent when the entry is wildcard
                                   or no weaker cover exists. Issue #5920.)
        regex_db[name]           = {"re": <compiled>, "important": bool, "band": int}   (ABP block-regex)
        allow_regex_db[name]     = {"re": <compiled>, "important": bool, "band": int}   (ABP @@/re/ allow-regex)
        user_regex_db[name]      = {"re": <compiled>, "important": bool, "band": int}   (Custom_List /re/)
        user_allow_regex_db[name] = {"re": <compiled>, "important": bool, "band": int}  (Custom_List @@/re/)
    ``important_rules`` is the build-emitted fast-path gate (ADR.md SS2): True iff any
    surviving rule needs the numeric 6-band branch (any $important / feed @@ / feed
    regex / loaded user regex). ``counts`` is the LOADED total (len(data_db) + len(zone_db)); init emits
    it as pfb_py_count (its value legitimately rises -- lists are un-pruned).
    ``regex_count`` is the ADMITTED regex total -- feed and user, block and allow -- for the
    DNSBL_Regex alias (UI).
    ``rejects`` is the ADR-48 (issue #789) per-entry reject tally -- (feed, group)
    -> {'shape': n, 'wire_cap': m} -- for every domain target a normalise-fail (or
    the reconcile() wire-cap fold-drop) rejected; a diagnostic count, not consumed
    by any decision. issue #2371 rides the same tally with two sparse buckets,
    'suffix_drop' and 'suffix_demote' (present only when they fire).
    """

    data_db: dict[str, dict[str, Any]]
    zone_db: dict[str, dict[str, Any]]
    feed_group_index_db: dict[int, dict[str, str]]
    white_db: dict[str, dict[str, Any]]
    counts: int
    user_regex_db: dict[str, dict[str, Any]]
    user_allow_regex_db: dict[str, dict[str, Any]]
    regex_db: dict[str, dict[str, Any]] = field(default_factory=dict)
    allow_regex_db: dict[str, dict[str, Any]] = field(default_factory=dict)
    important_rules: bool = False
    regex_count: int = 0
    rejects: RejectTally = field(default_factory=dict)
    psl_rules: PslRules = field(default_factory=PslRules)
    # issue #3291: the effective global DNSBL mechanism's Python logging flag for
    # built-in blocks (TLD Allow/IDN/regex); issue #3539: "0" (Null Blocking, logged) is the fail-safe.
    builtin_log_flag: str = "0"
    # The TOP1M names the build keeps resident: an entry of a Group that ticks TOP1M Whitelist holds them.
    top1m_count: int = 0


# issue #1074: every built Snapshot gets a unique, monotonically-advancing generation
# so a decisionDB memo can be tied to the snapshot that produced it (id() is unusable:
# a freed old snapshot's id can be reused by the new one).
_snapshot_gen = itertools.count(1)


@dataclass(frozen=True)
class Snapshot:
    """ADR-10: the immutable bundle of every matcher stratum a DNS query reads.

    The matcher once read several independent module globals per query
    (``dataDB``/``zoneDB``/``whiteDB``/``regexDB`` + ADR-07's ``allowRegexDB`` and the
    ``important_rules`` flag, plus ``hstsDB`` and ``feedGroupIndexDB``), each assigned
    one-by-one at init. A background swap that reassigns them individually would let a
    mid-swap query read e.g. new ``dataDB`` + old ``whiteDB`` -- a torn, inconsistent
    decision. Bundling them here behind ONE module reference makes the future
    zero-downtime swap (ADR.md SS2 "Atomic swap shape") consistent-by-construction: a
    query captures the single ref once and reads every field off it, so it resolves
    entirely against one snapshot even if a swap lands mid-query. The swap itself is a
    single ``STORE_NAME`` (GIL-atomic); no lock is taken on the per-query hot path.

    Scope (deliberate): exactly the strata the per-query ``containers`` assembly feeds
    ``evaluate_domain`` (``operate()``), plus the ``important_rules`` fast-path gate and
    the build counts. The ``operate()``-level axes ``noAAAADB``/``safeSearchDB``/
    ``gpListDB``/``gpNetDB`` are NOT here -- they are not read by ``evaluate_domain``/``containers``,
    are not produced by ``build()``/``dnsbl_build_from_manifest`` (loaded from static
    files), and ``gpListDB`` is MUTATED in place per query (a group-policy bypass cache),
    so it is not an immutable swap target. ``rcodeDB``/``maxmindReader`` shape the reply,
    not the block decision, and are likewise out.

    Immutability note: the tuple of fields is frozen and the contained regex dicts are
    never mutated at query time (a slow rule is warned about, never removed), so a cached
    prefilter index over them cannot go stale; a swap replaces the whole snapshot with a
    freshly-compiled set built through the shared admission gates.

    The fields mirror the legacy ``containers`` keys + the ``cfg`` fast-path flag so the
    refactor is byte-for-byte decision-identical (pinned by the retained ADR-06/07
    oracles): ``data_db``->dataDB, ``zone_db``->zoneDB, ``white_db``->whiteDB,
    ``regex_db``->regexDB, ``allow_regex_db``->allowRegexDB, ``user_regex_db``->userRegexDB,
    ``user_allow_regex_db``->userAllowRegexDB,
    ``feed_group_index_db``->feedGroupIndexDB, ``hsts_db``->hstsDB.

    ``rejects`` (ADR-48, issue #789) rides alongside ``counts``/``regex_count`` as
    a build-diagnostic passthrough -- NOT a per-query stratum (absent from
    ``containers()``) -- so a no-restart swap can re-emit the reject-stats artifact
    from the fresh ``BuildResult`` exactly as it re-emits the UI counts.
    """

    data_db: dict[str, Any]
    zone_db: dict[str, Any]
    white_db: dict[str, Any]
    regex_db: dict[str, Any]
    allow_regex_db: dict[str, Any]
    # User regex (MAIN regex_list + Custom_List /re/ and @@/re/), apart from the feed lists above.
    user_regex_db: dict[str, Any]
    user_allow_regex_db: dict[str, Any]
    feed_group_index_db: dict[int, Any]
    hsts_db: dict[str, Any]
    important_rules: bool = False
    counts: int = 0
    regex_count: int = 0
    rejects: RejectTally = field(default_factory=dict)
    group_epochs: dict[tuple[str, str], str] = field(default_factory=dict)
    psl_rules: PslRules = field(default_factory=PslRules)
    # ``None`` marks hand-built legacy fixtures; runtime swaps always capture a
    # tuple (including empty) and therefore never consult mutable pfb selection.
    tld_allow_roots: tuple[str, ...] | None = None
    psl_include_private: bool = True
    psl_allow_private: bool = False
    # issue #2371: feed-at-suffix PSL policy, per PSL section. "honor" default keeps every
    # hand-built legacy Snapshot fixture (this file and its tests) decision-identical
    # without passing these explicitly; build() reads them from the manifest config.
    psl_feed_private_policy: str = "honor"
    psl_feed_icann_policy: str = "honor"
    # issue #3291: the effective global DNSBL mechanism's Python logging flag for
    # built-in blocks (TLD Allow/IDN/regex); issue #3539: "0" (Null Blocking, logged) is the fail-safe.
    builtin_log_flag: str = "0"
    # The TOP1M names this snapshot keeps resident (BuildResult.top1m_count).
    top1m_count: int = 0
    # issue #1074: identity of this snapshot for decisionDB memo stamping; auto-assigned,
    # never passed by builders.
    gen: int = field(default_factory=lambda: next(_snapshot_gen))

    def containers(self) -> dict[str, Any]:
        """The per-query ``containers`` dict ``evaluate_domain`` reads (legacy keys).

        ``operate()`` captures the single live ``Snapshot`` once per query and calls
        this to feed ``evaluate_domain`` -- replacing the old per-query re-assembly from
        separate module globals (the torn-read hazard ADR-10 removes)."""
        return {
            "dataDB": self.data_db,
            "zoneDB": self.zone_db,
            "whiteDB": self.white_db,
            "regexDB": self.regex_db,
            "allowRegexDB": self.allow_regex_db,
            "userRegexDB": self.user_regex_db,
            "userAllowRegexDB": self.user_allow_regex_db,
            "feedGroupIndexDB": self.feed_group_index_db,
            "hstsDB": self.hsts_db,
            "psl_rules": self.psl_rules,
            "tld_allow_roots": self.tld_allow_roots or (),
            "psl_include_private": self.psl_include_private,
            "psl_allow_private": self.psl_allow_private,
            "psl_feed_private_policy": self.psl_feed_private_policy,
            "psl_feed_icann_policy": self.psl_feed_icann_policy,
        }


def _dnsbl_is_ipv4(token: str) -> bool:
    """Mirror is_ipaddrv4: dotted-quad, each octet 0-255, no leading zeros.

    Used only to RECOGNISE and SKIP bare-IP lines (the firewall path stays in PHP);
    Python never emits IPs.
    """
    parts = token.split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        # issue #1071: int() runs only behind an ASCII-decimal test and a length cap —
        # str.isdigit() is True for non-decimal Unicode digits int() rejects, and a >4300
        # digit octet trips CPython's int-conversion limit; either ValueError aborts build().
        if not (p.isascii() and p.isdigit()) or len(p) > 3 or not (0 <= int(p) <= 255) or (len(p) > 1 and p[0] == "0"):
            return False
    return True


def _dnsbl_is_numeric_host(token: str) -> bool:
    """Shape twin of PHP pfb_ipv4_numeric_host() (non-NULL result): WHATWG "ends in a number".

    True when the last label (one trailing empty label dropped) is all ASCII digits or 0x-hex, so
    a client parses the whole host as an IPv4 literal ('0xc0.0xa8.0x1.0x64', '192.168.356').
    Any ':' is False. Such names are never domains; the PHP side owns them. Shared table:
    tests/fixtures/ipv4_numeric_host.json.
    """
    if ":" in token:
        return False
    parts = token.split(".")
    if len(parts) > 1 and parts[-1] == "":
        parts.pop()
    last = parts[-1]
    if last.isascii() and last.isdigit():
        return True
    return last[:2].lower() == "0x" and all(c in "0123456789abcdefABCDEF" for c in last[2:])


# --------------------------------------------------------------------------- #
# ADR-07 Stage-A: DNS-only ABP option / scope classification. A ``$options``
# tail is KEPT only if EVERY option is DNS-relevant ($important / $badfilter).
# Any page-context option ($third-party / $domain= / $script / $image / $csp
# / ...), any non-DNS AdGuard modifier that only rewrites ($dnsrewrite /
# $dnstype / $client / $ctag), or any UNRECOGNISED option puts the whole rule
# out of DNS scope -> skipped (parse_abp returns None).
# --------------------------------------------------------------------------- #
# Options that DO modify a DNS block/allow decision (kept):
_DNSBL_DNS_RELEVANT_OPTS = frozenset({"important", "badfilter"})
# Options that imply a page/element context, never a DNS decision (-> SKIP rule):
_DNSBL_PAGE_CONTEXT_OPTS = frozenset(
    {
        "third-party",
        "~third-party",
        "domain",  # $domain=...
        "script",
        "image",
        "stylesheet",
        "object",
        "subdocument",
        "document",
        "xmlhttprequest",
        "websocket",
        "ping",
        "media",
        "font",
        "popup",
        "csp",
        "elemhide",
        "generichide",
        "genericblock",
        "rewrite",  # $rewrite= (response rewriting, not a DNS decision)
    }
)
# AdGuard DNS modifiers whose ONLY effect is a rewrite, not block/allow (-> SKIP):
_DNSBL_NON_DNS_MODIFIERS = frozenset({"dnsrewrite", "dnstype", "client", "ctag"})


def _dnsbl_opt_name(opt: str) -> str:
    """Bare option name: drop a ``=value`` tail and a leading ``~`` is preserved
    only via the explicit ``~third-party`` membership (we never KEEP a ``~`` opt)."""
    return opt.split("=", 1)[0].strip()


def _dnsbl_classify_options(opts_str: str) -> tuple[tuple[str, ...], bool, bool] | None:
    """Parse the ``$...`` suffix. Return ``(sorted_dns_opts, important, badfilter)``
    if EVERY option is DNS-relevant, else ``None`` (skip the rule).

    ``sorted_dns_opts`` is the sorted tuple of DNS-relevant option NAMES that are
    NOT ``$badfilter`` (i.e. ``("important",)`` or ``()``) -- it feeds the rule's
    $badfilter signature. A page-context option, a non-DNS modifier, or
    an unrecognised option returns None (conservative: never invent a DNS decision
    for a modifier we do not model).
    """
    important = False
    badfilter = False
    kept: list[str] = []
    for raw in opts_str.split(","):
        raw = raw.strip()
        if not raw:
            continue
        name = _dnsbl_opt_name(raw)
        if name in _DNSBL_PAGE_CONTEXT_OPTS or name in _DNSBL_NON_DNS_MODIFIERS:
            return None
        if name == "important":
            important = True
            kept.append(name)
            continue
        if name == "badfilter":
            badfilter = True
            continue  # excluded from the signature by design
        # An unrecognised option -> out of DNS scope (skip the whole rule).
        return None
    return tuple(sorted(kept)), important, badfilter


# Element-hiding / cosmetic marker family (ADR §2 Decision 2) -- shared by
# parse_abp()'s skip check and _dnsbl_is_abp_rule_line()'s capture guard so the
# two never drift apart.
# issue #4272: AdGuard's extended markers are cosmetic too.
_DNSBL_ELEMENT_HIDING_MARKERS = ("##", "#@#", "#?#", "#%#", "#$#", "#$?#", "#@$?#", "#@?#", "#@%#", "#@$#")


def _dnsbl_parse_abp_regex(stripped: str) -> tuple[str, str, str] | None:
    """Recognise a regex rule. Return ``(kind, inner, opts_str)`` for ``/re/`` (block)
    or ``@@/re/`` (allow), with an OPTIONAL ``$options`` suffix after the closing
    slash (``/re/$important``, ``@@/re/$badfilter``); else ``None``. ``inner`` is the
    raw pattern between the slashes (NOT compiled here -- reduction happens in
    reconcile(), compile/load in _dnsbl_compile_regex_rules()); ``opts_str`` is
    the ``$``-suffix (without the ``$``) or "" when absent. The closing slash
    is the last ``/`` of the rule (no options) or
    the ``/`` immediately preceding ``$`` (options) -- so a ``/`` inside the pattern
    body does not end it."""
    if stripped.startswith("@@/"):
        kind, body = DNSBL_KIND_ALLOW, stripped[2:]
    elif stripped.startswith("/"):
        kind, body = DNSBL_KIND_BLOCK, stripped
    else:
        return None
    # body now starts with the opening "/". A regex rule is "/<inner>/" optionally
    # followed by "$<options>". Find the closing slash + options tail.
    if body.endswith("/"):
        inner, opts_str = body[1:-1], ""
    else:
        # options present: the closing slash is the one directly before "/$".
        marker = body.rfind("/$")
        if marker <= 0:
            return None
        inner, opts_str = body[1:marker], body[marker + 2 :]
    if not inner:
        return None
    return kind, inner, opts_str


_DNSBL_ABP_COSMETIC_PREFIX_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._,~*-")

# issue #4284: AdGuard's subdomain-only mask '.host^', optionally with '$options'; twin of
# the pattern in PHP's pfb_dnsbl_is_abp_anchored_rule_line().
_DNSBL_SUBDOMAIN_MASK_RE = re.compile(r"\.[A-Za-z0-9_.-]+\^(?:\$.*)?", re.DOTALL)


def _dnsbl_is_abp_rule_line(line: str) -> bool:
    """Capture guard: should ``build()`` route ``line`` to ``parse_abp()``?

    Mirrors PHP's ``pfb_dnsbl_is_abp_rule_line()`` (pfblockerng.inc, ADR-62)
    row for row -- ``||``/``@@`` anchors, the element-hiding marker family,
    and the ``/regex/`` closing-slash shape (mirroring, not calling,
    ``_dnsbl_parse_abp_regex``: PHP's own predicate is a structural
    length/marker check, not a full parse). NOT a parser: a captured line can
    still make ``parse_abp()`` return ``None`` (e.g. bare ``@@``/``||`` --
    structural capture, not final accept). A bare domain line is deliberately
    FALSE (ADR-62 delta D1). The element-hiding branch requires everything
    before the FIRST marker to be an ABP cosmetic domain-list prefix
    ([A-Za-z0-9._,~*-]; empty = generic rule) so a mid-line `` ## `` inline
    comment, a ``#``-led comment mentioning ``##``, or a CSV row carrying a
    ``#``-fragment URL keeps its plain-path handling. ``//``-led lines are
    comments by feed convention, never ``/re/`` regex rules. A leading ``,``
    is never valid ABP syntax (empty first cosmetic domain-list entry) and
    is excluded up front.

    issue #1276: a marker AT position 0 also needs a non-whitespace char right
    after it -- else a hosts-dialect '## Section' whole-line comment is
    wrongly captured as a rule.
    """
    # issue #1067: a leading comma is never valid ABP syntax (empty first cosmetic
    # domain-list entry) -- a comma-first verbatim capture would collide with the
    # plain CSV dialect downstream.
    if line.startswith(","):
        return False
    if line.startswith("||") or line.startswith("@@"):
        return True
    if _DNSBL_SUBDOMAIN_MASK_RE.fullmatch(line):
        return True
    if "#" in line:
        hits = [(line.find(m), len(m)) for m in _DNSBL_ELEMENT_HIDING_MARKERS]
        hits = [(p, marker_len) for p, marker_len in hits if p != -1]
        if hits:
            first, marker_len = min(hits)
            if first == 0:
                after = line[marker_len : marker_len + 1]
                if after and not after.isspace():
                    return True
            elif all(c in _DNSBL_ABP_COSMETIC_PREFIX_CHARS for c in line[:first]):
                return True
    if line.startswith("/") and not line.startswith("//"):
        if line.endswith("/") and len(line) > 1:
            return True
        marker = line.rfind("/$")
        return marker != -1 and marker > 0
    return False


def parse_abp(
    line: str,
    *,
    provenance: str = RULE_PROV_FEED,
    feed: str = "",
    group: str = "",
    log: str = "",
    tally: RejectTally | None = None,
) -> Rule | None:
    """The full DNS-only ABP Stage-A parser: one raw ABP line -> a typed ``Rule``
    (or ``None`` to skip). PURE -- no Unbound symbol, no side effect. Agrees with
    the reference oracle (tests/test_adr07_decision_spec.py::parse_abp_line) on
    every corpus line.

    KEEP (-> Rule):
        ``||domain^`` (+DNS-options)                 block, domain, wildcard
        ``@@||domain^`` (+DNS-options)               allow, domain, wildcard
        ``@@|domain^|`` (+DNS-options)               allow, domain, exact
        ``.domain^`` (+DNS-options)                  block, domain, wildcard, no apex
        ``<ip> domain`` (hosts)                      block, domain, wildcard
        plain bare ``domain``                        block, domain, wildcard
        ``/re/`` (block) / ``@@/re/`` (allow)        block/allow, regex (raw inner)
    SKIP (-> None):
        comment / control (``!`` / ``[``), plain ``#`` lines, element-hiding
        (``##`` / ``#@#`` / ``#?#`` / ``#%#`` / ``#$#``), path/URL rules (``/`` or
        ``*`` in the anchor), page-context / non-DNS / unrecognised ``$options``,
        and IP-VALUED anchors (``||1.2.3.4^``, hosts ``<ip> <ip>``) -- those are the
        PHP firewall path (no-leak contract, ADR-06 fact 7).

    ``feed`` / ``group`` / ``log`` / ``provenance`` are plumbed through unchanged
    (the caller supplies them from the manifest row). Domain targets pass through
    ``normalise()`` (lower-case + shape gate); an invalid domain -> ``None``.

    ``tally`` (ADR-48, issue #789): optional out-param -- when not ``None``,
    a normalise-fail reject on a domain target (anchor/hosts/bare) is counted into
    it (bucket 'shape' | 'wire_cap', keyed (feed, group)). Left ``None`` (the
    default), this function is BYTE-IDENTICAL to before -- purity is test-pinned.
    """
    s = line.strip()
    if not s:
        return None
    # comment / control headers
    if s.startswith("!") or s.startswith("["):
        return None
    if s.startswith("#"):
        # a plain-feed ``#`` comment (element-hiding needs a ``##`` token, caught next)
        return None
    # element-hiding / cosmetic (``##`` / ``#@#`` / ``#?#`` / ``#%#`` / ``#$#``) -> SKIP
    if "#" in s and any(marker in s for marker in _DNSBL_ELEMENT_HIDING_MARKERS):
        return None

    # ---- regex rules: /re/ (block) or @@/re/ (allow) --------------------- #
    regex_hit = _dnsbl_parse_abp_regex(s)
    if regex_hit is not None:
        kind, inner, opts_str = regex_hit
        if opts_str:
            classified = _dnsbl_classify_options(opts_str)
            if classified is None:
                return None  # page-context / non-DNS / unrecognised -> skip whole rule
            dns_opts, important, badfilter = classified
        else:
            dns_opts, important, badfilter = (), False, False
        return Rule(
            kind=kind,
            target=RULE_TARGET_REGEX,
            key_or_pattern=inner,
            important=important,
            badfilter=badfilter,
            provenance=provenance,
            feed=feed,
            group=group,
            log=log,
            # issue #4286: the slashes keep a regex apart from a domain rule with the same text.
            signature=("/" + inner + "/", dns_opts),
            wildcard=False,
        )

    # ---- network rules: @@||domain^, @@|domain^| (allow) / ||domain^ (block) #
    is_allow = s.startswith("@@|")
    is_exact = is_allow and not s.startswith("@@||")  # issue #6586: '@@|domain^|' allows domain alone
    # issue #4284: AdGuard's '.domain^' blocks the subdomains of domain, never domain itself.
    is_subdomains = _DNSBL_SUBDOMAIN_MASK_RE.fullmatch(s) is not None
    is_block = s.startswith("||") or is_subdomains
    if is_allow or is_block:
        if is_allow:
            rest = s[3:].removeprefix("|")
        elif is_subdomains:
            rest = s[1:]
        else:
            rest = s[2:]
        anchor, _, opts_str = rest.partition("$")
        # issue #6586: a '|' at the end stands for the end of the name, where '||domain^' ends anyway.
        if anchor.endswith("|"):
            anchor = anchor[:-1]
        elif is_exact:
            return None  # the start of a URL ('@@|data:text^')
        # split the anchor at the ABP separator ``^``; reject any path token
        host = _ABP_ROOT_DOT_MARKS.sub(".", anchor.split("^", 1)[0])
        tail = anchor.split("^", 1)[1] if "^" in anchor else ""
        if "/" in host or "*" in host or "/" in tail or tail.strip("^"):
            return None
        if _dnsbl_is_numeric_host(host):
            return None  # IP-anchored (any IPv4 spelling) -> PHP firewall path; Python skips (no leak)
        dom, bucket = _normalise_verdict(host)
        if dom is None:
            if tally is not None and bucket is not None:
                _tally_reject(tally, feed, group, bucket)
            return None
        if opts_str:
            classified = _dnsbl_classify_options(opts_str)
            if classified is None:
                return None
            dns_opts, important, badfilter = classified
        else:
            dns_opts, important, badfilter = (), False, False
        return Rule(
            kind=DNSBL_KIND_ALLOW if is_allow else DNSBL_KIND_BLOCK,
            target=RULE_TARGET_DOMAIN,
            key_or_pattern=dom,
            important=important,
            badfilter=badfilter,
            provenance=provenance,
            feed=feed,
            group=group,
            log=log,
            # A marker no option token can spell keeps '.domain^' and '@@|domain^|' apart from
            # '||domain^' and from a '/domain/' regex in $badfilter pruning.
            signature=(
                dom,
                ("<subdomains>", *dns_opts) if is_subdomains else ("<exact>", *dns_opts) if is_exact else dns_opts,
            ),
            wildcard=not is_exact,  # ||domain^ / @@||domain^ cover the domain + subdomains
            apex=not is_subdomains,
        )

    # ---- hosts: "<ip> <domain>" ----------------------------------------- #
    # Split on ANY whitespace (space OR tab): tab-delimited hosts lines are valid and
    # must not fall through to the bare-domain path and get dropped. ABP network/regex
    # rules are handled above, so a 2-token line here is a hosts line or junk.
    parts = s.split(None, 1)
    if len(parts) == 2:
        first, target = parts[0], parts[1].strip()
        if not _dnsbl_is_ipv4(first):
            return None  # not a hosts line (a real ABP line never has a bare space)
        if _dnsbl_is_numeric_host(target):
            return None  # "<ip> <ip>" -> firewall path
        dom, bucket = _normalise_verdict(target)
        if dom is None:
            if tally is not None and bucket is not None:
                _tally_reject(tally, feed, group, bucket)
            return None
        return Rule(
            kind=DNSBL_KIND_BLOCK,
            target=RULE_TARGET_DOMAIN,
            key_or_pattern=dom,
            important=False,
            badfilter=False,
            provenance=provenance,
            feed=feed,
            group=group,
            log=log,
            signature=(dom, ()),
            wildcard=True,  # plain/hosts cover the domain + subdomains (reference oracle)
        )

    # ---- bare plain domain ---------------------------------------------- #
    if "/" in s or "*" in s:
        return None
    dom, bucket = _normalise_verdict(s)
    if dom is None:
        if tally is not None and bucket is not None:
            _tally_reject(tally, feed, group, bucket)
        return None
    return Rule(
        kind=DNSBL_KIND_BLOCK,
        target=RULE_TARGET_DOMAIN,
        key_or_pattern=dom,
        important=False,
        badfilter=False,
        provenance=provenance,
        feed=feed,
        group=group,
        log=log,
        signature=(dom, ()),
        wildcard=True,
    )


def _dnsbl_strip_hosts_prefix(line: str) -> str:
    """Hosts-format sink-IP strip: ``<sink-ip> <domain>`` -> take the domain token.

    Approximates sync_package_pfblockerng()'s 'Typical Host Feed format' pass,
    which strips per-feed on a Spamhaus-header-detected flag rather than a
    per-line IP test. Handles ``0.0.0.0 domain`` and ``127.0.0.1 domain`` by
    testing the first token instead: an IPv4 first token keeps the remainder;
    anything else keeps the chars before the space. Matches PHP's output for
    both known feed shapes; decided per-line here rather than per-feed.
    """
    if " " in line:
        first, _, rest = line.partition(" ")
        rest = rest.strip()
        if _dnsbl_is_ipv4(first):
            return rest
        return first
    return line


def parse(line: str) -> ParsedEntry | None:
    """Parse one raw hosts/plain feed line into a kind-tagged block entry, or ``None``
    to skip. An ABP-shaped line never reaches here -- build()'s per-line capture guard
    (``_dnsbl_is_abp_rule_line()``) routes it to ``parse_abp()`` first (#1083:
    format_hint's whole-feed dispatch retired, capture guard is the sole ABP router).

    Bare-IP lines are NOT returned here -- IP extraction is a PHP/firewall
    concern; a stray bare IP simply yields ``None`` (and would fail domain
    validation anyway). ``feed`` / ``group`` / ``log`` are attached
    by build() from the manifest row, so parse() only resolves the domain token.

    NOTE: the ABP-ready ``kind`` field is always ``DNSBL_KIND_BLOCK`` in this phase;
    ``@@`` / regex / element / ``$options`` lines are dropped, not emitted as allow /
    regex kinds (that is the future ABP ADR).
    """
    stripped = line.strip()
    if not stripped:
        return None

    if stripped.startswith("#") or stripped.startswith("!"):
        return None
    token = _dnsbl_strip_hosts_prefix(stripped)
    token = token.strip().strip(".")
    if not token:
        return None
    # Bare IP -> firewall path (PHP); skipped from the domain build.
    if _dnsbl_is_ipv4(token):
        return None
    return ParsedEntry(kind=DNSBL_KIND_BLOCK, value=token, feed="", group="", log="")


# ADR-48 (issue #789): the per-entry reject tally build()/parse_abp()/
# reconcile() accumulate into, keyed (feed, group) -> {'shape': n, 'wire_cap': m}.
# issue #2371 rides the same tally with two sparse buckets, 'suffix_drop' and
# 'suffix_demote' -- added to a row only when they actually fire, so the
# pre-#2371 2-key row shape stays byte-identical when they never do.
RejectTally = dict[tuple[str, str], dict[str, int]]


def _tally_reject(tally: RejectTally, feed: str, group: str, bucket: str) -> None:
    """Increment ``bucket`` ('shape' | 'wire_cap' | 'suffix_drop' | 'suffix_demote')
    for (feed, group) in ``tally``, defaulting a fresh {'shape': 0, 'wire_cap': 0}
    row on first hit (a #2371 suffix bucket is added to the row on demand)."""
    counts = tally.setdefault((feed, group), {"shape": 0, "wire_cap": 0})
    counts[bucket] = counts.get(bucket, 0) + 1


def _dnsbl_within_wire_caps(host: str) -> bool:
    """True iff ``host`` can be encoded in a DNS query (#753): <= 253 chars total
    (the RFC 1035 presentation cap, undotted) and every label <= 63. The domain
    charset is ASCII-only, so chars == octets. Shared by ``normalise()`` and the
    ``reconcile()`` regex fold so the caps live in one place."""
    return len(host) <= 253 and all(len(label) <= 63 for label in host.split("."))


def _normalise_verdict(value: str, single_label_ok: bool = False) -> tuple[str | None, str | None]:
    """The classified body of ``normalise()``: returns ``(domain, None)`` on
    accept, or ``(None, bucket)`` on reject where ``bucket`` is ``'shape'`` (no
    dot / empty or hyphen-only label / bad char -- a domain-SHAPE defect) or
    ``'wire_cap'`` (the #753 length caps -- a well-shaped but unqueryable name).
    Split out of ``normalise()`` so callers that need the #789 reject tally
    (``build()`` / ``parse_abp()`` / ``reconcile()``) can bucket it; ``normalise()``
    itself stays a pure ``str | None`` wrapper (public contract unchanged).
    ``single_label_ok`` lifts only the has-a-dot rule (#3378: a user-whitelist wildcard
    such as ``.lan``); charset, hyphen, numeric-label and length checks still apply.
    A hyphen at a label edge is refused in host names only: DNS answers such names (issue #5767).
    """
    host = value.strip().strip(".").lower()
    if ("." not in host and not single_label_ok) or (_dnsbl_is_numeric_host(host) and not _dnsbl_is_ipv4(host)):
        # A numeric last label makes clients parse the name as an IPv4 literal. Canonical quads
        # stay accepted here: parse() owns the bare-IP skip (test_adr06_build_module).
        return None, "shape"
    if not _dnsbl_within_wire_caps(host):
        return None, "wire_cap"
    for label in host.split("."):
        if not label.strip("-"):
            return None, "shape"
        if not _DNSBL_LABEL_CHARS.issuperset(label):
            return None, "shape"
    return host, None


def normalise(value: str) -> str | None:
    """Lower-case + pfb_filter()'s PFB_FILTER_DOMAIN domain-shape gate.

    Returns the validated, lower-cased domain or ``None`` when the token is not a
    valid domain (which is how stray non-domain entries -- including any IP that
    slipped past parse() -- are dropped without ever reaching the dicts).

    Length caps mirror the PHP gate at the queryable bound (#753): every label
    <= 63 chars, whole name <= 253 chars (``_dnsbl_within_wire_caps``; the RFC
    1035 presentation cap, applied after the trailing dot is stripped -- the
    same names PHP's ``strlen < 255`` accepts in dotted form, #752). PHP also
    tolerates a bare 254-char undotted name (an inert sanity-cap artefact,
    pinned by #752); this gate rejects it as unqueryable. Every entry gated
    here becomes an exact or wildcard match key, and a name that cannot be
    encoded in a DNS query could never match a lookup -- rejecting it keeps
    unreachable dead weight out of the block dicts. The ``reconcile()`` regex
    fold applies the same caps to a domain-literal regex key.

    Thin wrapper over ``_normalise_verdict()`` -- see there for the reject-bucket
    classification (ADR-48, issue #789).
    """
    domain, _ = _normalise_verdict(value)
    return domain


def tld_wildcard_classify(
    domain: str,
    rules: PslRules,
    exclusion: set[str],
    *,
    include_private: bool = True,
    blacklist: AbstractSet[str] = frozenset(),
) -> tuple[str, str]:
    """Return ``(DNSBL_CLASS_ZONE, registrable-domain)`` or exact DATA.

    ``blacklist`` is already dot-stripped TLD roots -- the contract ``exclusion``
    also carries -- normalized ONCE by ``build()`` at the config boundary (#3050).
    """
    if not any(
        (
            rules.icann_exact,
            rules.icann_wildcard,
            rules.icann_exception,
            rules.private_exact,
            rules.private_wildcard,
            rules.private_exception,
        )
    ):
        return DNSBL_CLASS_DATA, domain
    try:
        resolution = resolve_public_suffix(domain, rules)
    except ValueError:
        # A name the build accepted but the strict PSL normaliser refuses (an underscore, an IDNA
        # label that fails its round trip) is matched as it stands, so it is still a zone.
        labels = domain.lower().split(".")
        if "" in labels:
            return DNSBL_CLASS_DATA, domain
        resolution = _psl_resolve_labels(labels, rules)
    suffix = resolution.public_suffix if include_private else resolution.icann_suffix
    root = suffix.rsplit(".", 1)[-1]
    if suffix in blacklist or root in blacklist or suffix in exclusion or root in exclusion or domain in exclusion:
        return DNSBL_CLASS_DATA, domain
    labels = domain.split(".")
    suffix_labels = suffix.split(".")
    registrable = ".".join(labels[-len(suffix_labels) - 1 :]) if len(labels) > len(suffix_labels) else ""
    if domain == suffix or not registrable:
        return DNSBL_CLASS_DATA, domain
    if domain == registrable:
        return DNSBL_CLASS_ZONE, domain
    return DNSBL_CLASS_DATA, domain


def _dnsbl_suffix_feed_policy(name: str, rules: PslRules, private_policy: str, icann_policy: str) -> str | None:
    """issue #2371: the feed-at-suffix policy governing ``name``, or ``None``
    when ``name`` is not exactly its own winning public suffix (normal
    handling). Section is PRIVATE iff the winning rule's ``private_active`` is
    True, else ICANN. O(name labels) via the already-indexed
    ``resolve_public_suffix`` -- no per-entry scan over the shipped ruleset.
    """
    try:
        resolution = resolve_public_suffix(name, rules)
    except ValueError:
        return None
    if name != resolution.public_suffix:
        return None
    return private_policy if resolution.private_active else icann_policy


def _dnsbl_feed_allow_suffix(
    name: str,
    wildcard: bool,
    www: bool,
    rules: PslRules,
    private_policy: str,
    icann_policy: str,
) -> tuple[str | None, bool, bool]:
    """``suffix_drop`` / ``suffix_demote`` for a FEED allow exactly at a public suffix, else ``None``.

    ``apex`` narrows only an allow that covers names below the suffix (``wildcard``), to the exact
    name (tallied ``suffix_demote``). An exact allow is kept as written, its ``www`` name included
    when the rule writes it out, and is not counted.
    """
    policy = _dnsbl_suffix_feed_policy(name, rules, private_policy, icann_policy)
    if policy == "ignore":
        return "suffix_drop", wildcard, www
    if policy == "apex" and wildcard:
        return "suffix_demote", False, False
    return None, wildcard, www


# --------------------------------------------------------------------------- #
# ADR-07 Stage-B reconcile: $badfilter prune + regex reduction + data/zone classify +
# priority bands. PURE / reentrant -- consumes the typed ``Rule`` stream from
# Stage-A (parse_abp) into the pre-emit rule sets build() folds in; NEVER
# compiles/executes a regex itself. Reference oracle:
# tests/test_adr07_decision_spec.py (reduce_regex/reconcile/priority/decide),
# legacy/benchmarks/spike_adr07_regex.reduce_pattern; ADR.md SS2.
# --------------------------------------------------------------------------- #

# Regex-reduction grammar (mirrors the reference oracle reduce_regex + the spike
# reduce_pattern). A reducible ``/re/`` decides IDENTICALLY to a domain/wildcard
# rule, so it folds to a domain Rule at zero per-query cost. ``D`` is a domain
# literal: labels of [a-z0-9-] joined by ESCAPED dots (``\.``), no other metachar.
# Case-insensitive (#2099): the runtime compiles every admitted regex with
# IGNORECASE (#2079/#2097), so a mixed-case literal reduces exactly like its
# lowercase twin -- the fold lowercases the extracted literal below so the
# domain key stays canonical (matching how normalise() lowercases a plain
# domain before validating it).
_DNSBL_RX_DOMAIN_LITERAL = re.compile(r"^[A-Za-z0-9_-]+(?:\\\.[A-Za-z0-9_-]+)+$")  # underscore per #723
# Prefixes that mean "domain + all subdomains" (-> wildcard zone after fold):
_DNSBL_RX_WILDCARD_PREFIXES = (r"^(.+\.)?", r"(^|\.)", r"^(?:.+\.)?")
# Prefix that means "exact domain only" (-> exact data after fold):
_DNSBL_RX_EXACT_PREFIXES = (r"^",)
# One ``(www\.)?`` right after ``^`` is exact-with-optional-www -> still exact, for D and www.D (issue #5738).
_DNSBL_RX_WWW_OPT = r"(www\.)?"


def _dnsbl_rx_strip_www_opt(lit: str) -> tuple[bool, str]:
    """``(True, rest)`` when ``lit`` opens with ``(www\\.)?`` (any letter case), else ``(False, lit)``."""
    if lit[: len(_DNSBL_RX_WWW_OPT)].lower() == _DNSBL_RX_WWW_OPT:
        return True, lit[len(_DNSBL_RX_WWW_OPT) :]
    return False, lit


def _dnsbl_rx_exact_covers_www(inner: str) -> bool:
    """Whether an exact-fold pattern (``^D$``) also matches ``www.D``: only as ``^(www\\.)?D$``."""
    return any(
        inner.startswith(pre) and _dnsbl_rx_strip_www_opt(inner[len(pre) :])[0] for pre in _DNSBL_RX_EXACT_PREFIXES
    )


def _dnsbl_reduce_regex(inner: str) -> tuple[bool, str] | None:
    """Return ``(wildcard, domain)`` if a regex inner pattern folds to a
    domain/wildcard rule, else ``None`` (irreducible -- stays a compiled pattern).

    ``wildcard`` True -> domain + subdomains (zone); False -> exact (data). Mirrors
    the reference oracle ``reduce_regex`` + ``spike.reduce_pattern`` exactly (so a
    reducible feed regex == its dict form). Pure; does NOT compile the pattern.
    Per ADR.md SS2 we do NOT expand finite classes (``ad[0-9]\\.x`` stays a regex).
    """
    if not inner.endswith("$"):
        return None
    body = inner[:-1]
    for pre in _DNSBL_RX_WILDCARD_PREFIXES:
        if body.startswith(pre):
            lit = body[len(pre) :]
            if _DNSBL_RX_DOMAIN_LITERAL.match(lit):
                return True, lit.replace("\\.", ".").lower()
            return None
    for pre in _DNSBL_RX_EXACT_PREFIXES:
        if body.startswith(pre):
            lit = body[len(pre) :]
            _, lit = _dnsbl_rx_strip_www_opt(lit)
            if _DNSBL_RX_DOMAIN_LITERAL.match(lit):
                return False, lit.replace("\\.", ".").lower()
            return None
    return None


def _dnsbl_rule_band(rule: Rule) -> int:
    """The numeric priority band (1-6) for a surviving rule (ADR.md SS2 / the
    PRIO_* constants). USER -> band 5/6 (sovereign); FEED -> 1/2, +$important ->
    3/4. ``important`` is meaningless for USER rules (they are always sovereign)."""
    user = rule.provenance == RULE_PROV_USER
    if rule.kind == DNSBL_KIND_ALLOW:
        return _allow_priority(rule.important, user=user)
    return _block_priority(rule.important, user=user)


@dataclass(frozen=True)
class BlockDomainRule:
    """A reconciled domain BLOCK ready to emit into dataDB/zoneDB.

    ``cls`` is DNSBL_CLASS_DATA (exact) or DNSBL_CLASS_ZONE (wildcard); ``key`` is
    the anchor domain itself for a ZONE (ABP ``||host^`` covers subdomains at any
    depth -- no registrable-parent reduction, #718) or the exact domain for DATA
    (an exact fold, or a TLD-exclusion carve-out). ``apex`` False (a ZONE from
    ``.host^``, issue #4284) leaves the key itself unblocked. ``regex`` True: folded
    from a regex line, which keeps blocking DS and DNSKEY (issue #4606) and TOP1M names.
    """

    cls: str
    key: str
    band: int
    important: bool
    provenance: str
    feed: str
    group: str
    log: str
    apex: bool = True
    regex: bool = False


@dataclass(frozen=True)
class AllowDomainRule:
    """A reconciled domain ALLOW ready to emit into whiteDB.

    ``wildcard`` True -> domain + subdomains; False -> exact. ``important`` raises a
    feed allow's band to 4 (and is always effectively sovereign for USER rules).
    ``www`` False: the rule does not cover ``www.<domain>`` (an exact ``@@/^host$/`` fold).
    ``feed`` / ``group`` name the row a suffix-policy tally is charged to."""

    domain: str
    wildcard: bool
    band: int
    important: bool
    provenance: str
    www: bool = True
    feed: str = ""
    group: str = ""


@dataclass(frozen=True)
class RegexRule:
    """A reconciled IRREDUCIBLE regex (block or allow), raw ``pattern`` NOT
    compiled here -- Stage B never executes a regex; ``_dnsbl_compile_regex_rules()``
    compiles it.

    ``kind`` is DNSBL_KIND_BLOCK or DNSBL_KIND_ALLOW. ``band`` is the priority band;
    ``important`` is carried for the 6-band resolution."""

    pattern: str
    kind: str
    band: int
    important: bool
    provenance: str
    feed: str
    group: str
    log: str


@dataclass
class ReconcileResult:
    """The Stage-B pre-emit rule sets (pure return value -- no global is touched).

    build() folds these into the matcher dicts + compiles the irreducible regex:
        block_domains            -> dataDB/zoneDB (+band/important/feed/group/log)
        allow_domains            -> whiteDB ({wildcard, important} + band)
        block_regex_irreducible  -> regexDB / userRegexDB          (compiled by _dnsbl_compile_regex_rules())
        allow_regex_irreducible  -> allowRegexDB / userAllowRegexDB (compiled by _dnsbl_compile_regex_rules())
    (a feed rule goes to the feed container, a ``provenance="user"`` Custom_List rule to the user one)
    ``important_rules`` is the build-emitted fast-path flag (ADR.md SS2 "Query-time
    matcher"): True iff ANY surviving rule would engage the numeric 6-band branch
    (any $important, any feed allow/@@ or feed regex). False keeps today's matcher.
    ``pruned`` / ``reduced`` / ``skipped_badfilter`` are diagnostic counts."""

    block_domains: list[BlockDomainRule] = field(default_factory=list)
    allow_domains: list[AllowDomainRule] = field(default_factory=list)
    block_regex_irreducible: list[RegexRule] = field(default_factory=list)
    allow_regex_irreducible: list[RegexRule] = field(default_factory=list)
    important_rules: bool = False
    pruned: int = 0
    reduced: int = 0
    skipped_badfilter: int = 0


def reconcile(
    rules: Iterable[Rule],
    tlds: dict[str, dict[str, str]],
    exclusion: set[str],
    tally: RejectTally | None = None,
) -> ReconcileResult:
    """Stage-B: reconcile the typed ``Rule`` stream into the pre-emit rule sets.

    PURE + REENTRANT: builds and returns a FRESH ``ReconcileResult``, mutates no
    argument and no module global, never compiles/executes a regex -- two calls on
    equal inputs yield equal results. Steps (ADR.md SS2):

      1. $BADFILTER PRUNE (feed-only): collect the (kind, signature) of FEED rules carrying
         ``$badfilter``; drop every FEED rule with a matching pair; the
         ``$badfilter`` rules themselves emit nothing. USER rules are IMMUNE (never
         collected, never pruned -- sovereignty, fact 7).
      2. REGEX REDUCTION: a reducible regex Rule folds to a domain rule (block ->
         data/zone by its wildcard bit, allow -> whiteDB wildcard); irreducible
         regex passes through into the irreducible set (compiled by build()).
      3. DATA vs ZONE: a wildcard block (``||host^`` / wildcard fold) emits a ZONE
         keyed at the anchor itself -- ABP subdomain coverage at ANY depth (#718);
         a TLD-exclusion domain still forces exact DATA; an exact fold stays DATA.
      4. ASSIGN priority BANDS to every surviving rule (``_dnsbl_rule_band``).

    ``exclusion`` is the TLD-exclusion set (same shape build() uses). ``tlds`` is
    kept for signature stability but no longer consulted: tld_wildcard_classify's
    registrable-parent rule is a plain/hosts-path concept (ADR-06) that must not
    demote an ABP anchor. Matches the reference oracle ``reconcile`` + ``decide``
    precedence.

    ``tally`` (ADR-48, issue #789): optional out-param -- when not ``None``,
    the #753 wire-cap fold-drop (a reducible regex whose folded key is unqueryable)
    is counted into it as 'wire_cap', attributed to the ORIGINATING rule's own
    feed/group (each survivor is reconciled one rule at a time, before any
    same-key merge, so there is no multi-feed key to disambiguate).
    """
    rule_list = list(rules)

    # --- Step 1: feed-only $badfilter prune ------------------------------- #
    # issue #4286: keyed by kind too, so an allow's $badfilter never prunes a block, nor the reverse.
    bad_sigs = {(r.kind, r.signature) for r in rule_list if r.badfilter and r.provenance == RULE_PROV_FEED}
    result = ReconcileResult()
    survivors: list[Rule] = []
    for r in rule_list:
        if r.badfilter:
            result.skipped_badfilter += 1
            continue  # the $badfilter rule itself never emits a decision
        if r.provenance == RULE_PROV_FEED and (r.kind, r.signature) in bad_sigs:
            result.pruned += 1
            continue  # pruned by a feed $badfilter (USER rules are never here)
        survivors.append(r)

    # --- Steps 2-4: reduce, classify, band -------------------------------- #
    for r in survivors:
        # A surviving rule engages the numeric 6-band branch (vs today's fast path)
        # whenever it is $important, or a feed ALLOW (@@), or a feed regex -- i.e.
        # anything beyond a band-1 feed block / a user rule the fast path handles.
        if r.important or (r.provenance == RULE_PROV_FEED and r.kind == DNSBL_KIND_ALLOW):
            result.important_rules = True

        if r.target == RULE_TARGET_REGEX:
            reduced = _dnsbl_reduce_regex(r.key_or_pattern)
            if reduced is None:
                # Irreducible -> hand the RAW pattern through as a compile candidate.
                if r.provenance == RULE_PROV_FEED:
                    result.important_rules = True  # any feed regex engages numeric path
                regex_rule = RegexRule(
                    pattern=r.key_or_pattern,
                    kind=r.kind,
                    band=_dnsbl_rule_band(r),
                    important=r.important,
                    provenance=r.provenance,
                    feed=r.feed,
                    group=r.group,
                    log=r.log,
                )
                if r.kind == DNSBL_KIND_ALLOW:
                    result.allow_regex_irreducible.append(regex_rule)
                else:
                    result.block_regex_irreducible.append(regex_rule)
                continue
            # Reducible -> fold to a domain rule (zero per-query cost).
            wildcard, domain = reduced
            covers_www = wildcard or _dnsbl_rx_exact_covers_www(r.key_or_pattern)
            # #753: the folded literal is an exact/wildcard match KEY -- apply
            # the same wire caps normalise() applies to its ||host^ twin. An
            # over-cap key can never match a queryable qname, so drop the rule
            # outright (keeping it as a compiled regex would pay per-query cost
            # for a pattern that can never match).
            if not _dnsbl_within_wire_caps(domain):
                if tally is not None:
                    _tally_reject(tally, r.feed, r.group, "wire_cap")
                continue
            result.reduced += 1
        elif r.target == RULE_TARGET_DOMAIN:
            wildcard, domain = r.wildcard, r.key_or_pattern
            covers_www = wildcard
        else:  # pragma: no cover - defensive; parse_abp only emits domain/regex
            continue

        band = _dnsbl_rule_band(r)
        if r.kind == DNSBL_KIND_ALLOW:
            result.allow_domains.append(
                AllowDomainRule(
                    domain=domain,
                    wildcard=wildcard,
                    band=band,
                    important=r.important,
                    provenance=r.provenance,
                    www=covers_www,
                    feed=r.feed,
                    group=r.group,
                )
            )
        else:
            # BLOCK domain -> data vs zone. ABP wildcard semantics come from the
            # rule itself: ``||host^`` (and a wildcard-shaped regex fold) covers
            # host + ALL subdomains, so it emits a ZONE keyed at the anchor at any
            # depth (#718) -- tld_wildcard_classify's registrable-parent rule is a
            # plain/hosts path concept and must not demote an ABP anchor. TLD exclusion still
            # opts a domain out of wildcarding (transparent exact DATA), and a
            # wildcard=False fold (exact /^D$/) stays forced to DATA.
            apex = r.apex  # False only for a '.host^' domain rule
            if wildcard and domain not in exclusion:
                cls, key = DNSBL_CLASS_ZONE, domain
            elif not apex:
                continue  # issue #4284: exact DATA would block only the excluded apex
            else:
                cls, key = DNSBL_CLASS_DATA, domain
            block = BlockDomainRule(
                cls=cls,
                key=key,
                band=band,
                important=r.important,
                provenance=r.provenance,
                feed=r.feed,
                group=r.group,
                log=r.log,
                apex=apex,
                regex=r.target == RULE_TARGET_REGEX,
            )
            result.block_domains.append(block)
            # ``^(www\.)?D$`` names www.D too; a www.D over the wire caps can never be queried.
            if block.regex and covers_www and not wildcard and _dnsbl_within_wire_caps(f"www.{key}"):
                result.block_domains.append(replace(block, key=f"www.{key}"))
        # NOTE: a plain user rule alone does NOT force ``important_rules`` -- the fast
        # path already handles a pure user whitelist (important whiteDB) + user
        # blocks. The flag is about the feed $important/@@/regex the fast path cannot
        # resolve; build() also raises it for a loaded user regex, so a user `@@/re/`
        # beats a plain feed block. Once set, the numeric branch sees bands 5/6 too.

    return result


def _dnsbl_normalise_whitelist(
    user_whitelist: Iterable[str],
    tally: RejectTally | None = None,
    source: str = "user-whitelist",
) -> dict[str, dict[str, Any]]:
    """User-whitelist normalisation into the query-time whiteDB shape: case-insensitive
    www-strip; leading-dot -> wildcard True else False; then the domain-shape gate (#3367).
    The GUI path (pfb_text_area_decode()) already lower-cases, strips ``#`` comments and
    punycodes IDN; this normalisation runs again as a failsafe for entries that reach the
    stored configuration by other means (shell edits, imports), and it also handles a
    trailing dot. A wildcard single label (``.lan``, ``.internal``) is kept -- only the
    has-a-dot rule is lifted for it (#3378); a non-wildcard single label is dropped.
    An entry the shape gate (_normalise_verdict) rejects is dropped and, when ``tally`` is given, counted under
    (``source``, "DNSBL") in the ADR-48 reject tally;
    ``source`` holds a hyphen so it can never equal a legal feed name.
    Colliding lines that collapse to one apex widen (broadest wildcard, any important,
    max band) rather than last-wins.

    ADR-07: the whiteDB value widens from a bare ``bool`` (wildcard?) to
    ``{"wildcard": bool, "important": bool}``. The user whitelist loads as
    ``important=True`` (user-intent sovereignty, ADR.md SS2 / fact 7), band 6.
    """
    white_db: dict[str, dict[str, Any]] = {}
    for raw in user_whitelist:
        line = raw.strip()
        if not line:
            continue
        body = line[4:] if line[:4].lower() == "www." else line
        # issue #3367: lower-case + domain-shape gate, like the block-list keys and TOP1M.
        domain, bucket = _normalise_verdict(body, body.startswith("."))
        if domain is None and body is not line:
            # `www.com`: the remainder is one label but the whole name is valid; the query-time
            # lookup matches it exactly, as the pre-#3367 www-strip did via the remainder.
            # `line` starts with "www." here, so it is never a wildcard: no single-label allowance.
            body = line
            domain, bucket = _normalise_verdict(line)
        if domain is None:
            if tally is not None and bucket is not None:
                _tally_reject(tally, source, "DNSBL", bucket)
            continue
        wildcard = body.startswith(".")
        new_entry: dict[str, Any] = {"wildcard": wildcard, "important": True, "band": PRIO_USER_ALLOW}
        existing = white_db.get(domain)
        # issue #3191: colliding `.apex` / `www.apex` / bare apex widen, never last-wins demote.
        white_db[domain] = new_entry if existing is None else _white_widen_entry(existing, new_entry)
    return white_db


def _dnsbl_top1m_names(top1m_lines: Iterable[str]) -> frozenset[str]:
    """The TOP1M list as validated canonical bare domains; retired comma-framed records
    and invalid domains are rejected by normalise() and not tallied."""
    return frozenset(dom for dom in map(normalise, top1m_lines) if dom is not None)


def _top1m_listed(name: str, top1m: AbstractSet[str]) -> bool:
    """Whether TOP1M names ``name``: the listed domain itself or its ``www.`` form, never a
    deeper subdomain (#1542)."""
    return name in top1m or (name.startswith("www.") and name[4:] in top1m)


# ============================================================================ #
# ADR-07: regex safety (always-on admission gate, slow-match warnings, opt-in length cap) #
# ============================================================================ #
# `re` does not release the GIL during a match and a Python thread cannot be
# killed, so a query-time timeout CANNOT interrupt a runaway match. The defence is
# therefore static: the shared admission gate refuses at LOAD every pattern outside
# its bounded grammar, whose bound on backtracking steps (search-tree nodes of one
# match on a name of at most 253 characters) is over REGEX_COST_MAX, or whose bracket
# classes list more than REGEX_CLASS_WIDTH_MAX characters (compile time). A pattern the
# bound counts as anchored only through a leading `.*` / `.+` is compiled behind a written `^`, each
# such run spelled `(?s:.*)` / `(?s:.+)` so that it crosses a newline as an unanchored search does
# (the compile text of pfb_regex_admission), so the engine itself skips every later start position.
# There is NO limit on the number of rules: every rule the gate admits loads, in feed lists
# and in user lists alike, and user regex (MAIN regex_list, Custom_List) live in their own
# containers (userRegexDB / userAllowRegexDB), scanned before the feed ones. The bound counts
# steps, not time: measured at about 11-24 ns per step on a desktop CPU, so one admitted rule
# costs at most ~6 ms there (a slower appliance scales proportionally), and a whole list scan
# costs the sum of its rules: it grows with the rule count and nothing caps it. An uncached
# query on the numeric-precedence path scans the block lists twice (discovery, band re-scan)
# and the allow lists once. At query time each match is timed: a rule over the warn ceiling
# logs ONE line, and a list scan whose rules sum over the ceiling logs ONE line per list, so a
# slow whole-list scan is reported in the resolver log. A rule is never removed from the live
# containers, so a crafted query cannot take one away. The opt-in length cap separately drops
# over-length patterns.
#
# The shared gate and REGEX_STATIC_LEN_CAP live in pfb_dnsbl_regex_rules.py.

# Runtime warn ceiling (milliseconds of per-match thread CPU, and of one list scan in total;
# measured default, ADR.md SS2). Overridable via the pfb_unbound.ini MAIN section
# (regex_warn_ms) -> cfg, so it is not hardcoded magic.
REGEX_WARN_MS_DEFAULT = 10.0

# Per-rule refusal lines are limited: the first REGEX_REFUSAL_LOG_MAX of a list are written,
# the rest are counted into one summary line.
REGEX_REFUSAL_LOG_MAX = 20

# `time.thread_time` is present on CPython/FreeBSD (CLOCK_THREAD_CPUTIME_ID); fall
# back to `time.perf_counter` only where it is absent.
_REGEX_HAVE_THREAD_TIME = hasattr(time, "thread_time")

# Rate-limit the WARN log to one line per rule name and one line per regex list (key
# "list:<label>"; a rule name is "<feed>#<n>" or a user row name). Module-level set mutated
# under the GIL; bounded by the loaded regex count. Cleared on every (re)load.
_regex_warned: set[str] = set()

# Single-slot identity cache for the literal-prefilter index (one per scan
# function).  Each slot is None or (db_ref, buckets, always) where db_ref is the
# exact dict object of the regex DB, buckets maps first-char -> [(name, literal)],
# and always is the list of names whose pattern yielded no required literal.  A
# wholesale snapshot swap changes the dict's identity and triggers a rebuild; the dicts
# are never mutated at query time, so a cached index cannot go stale.
_RegexIndex = tuple[dict[str, Any], dict[str, list[tuple[str, str]]], list[str]]
_block_regex_index: _RegexIndex | None = None
_allow_regex_index: _RegexIndex | None = None
_user_block_regex_index: _RegexIndex | None = None
_user_allow_regex_index: _RegexIndex | None = None


def _required_literal(pattern: str) -> str | None:
    """Return a lowercased substring that MUST appear in every match of ``pattern``,
    or None if none can be proven.

    Backs the per-query regex-rule prefilter: rules are bucketed by this literal's
    first char and only run when it is present in the query; a rule with no literal
    is always-run.  Necessary-condition only -- it never drops a match.  Rationale,
    benchmarks, and the bucket-vs-Aho-Corasick decision live in ADR-28.

    Walks Python's regex AST to find the longest contiguous run of mandatory literal
    characters.  A run is broken by anything that is not a guaranteed-present literal:
    character classes, alternations, optional/unbounded quantifiers, assertions, and
    backrefs all break or contribute nothing.  MAX_REPEAT with min>=1 and SUBPATTERN
    groups recurse.

    Returns the longest run lowercased when its length is >=2, else None.  On any
    parse error (unknown opcode, private-module absent, non-CPython) returns None so
    the rule becomes always-run -- a safe degradation that changes no decision.
    """
    if _sre_parse is None:
        return None

    def _runs(seq: Any) -> Iterator[str]:
        cur: list[str] = []
        for op, av in seq:
            name: str = op.name if hasattr(op, "name") else str(op)
            if name == "LITERAL":
                cur.append(chr(av))
                continue
            if cur:
                yield "".join(cur)
                cur = []
            if name in ("MAX_REPEAT", "MIN_REPEAT"):
                mn, _mx, item = av
                if mn >= 1:
                    yield from _runs(item)
            elif name == "SUBPATTERN":
                yield from _runs(av[-1])
            # BRANCH, IN, ANY, AT, ASSERT, GROUPREF, etc. -> break the run, yield nothing
        if cur:
            yield "".join(cur)

    try:
        parsed = _sre_parse.parse(pattern)
        best = max(_runs(parsed), key=len, default="")
        return best.lower() if len(best) >= 2 else None
    except Exception:
        return None


def _build_regex_index(
    regex_db: dict[str, Any],
) -> tuple[dict[str, list[tuple[str, str]]], list[str]]:
    """Build (buckets, always) for the literal-prefilter over ``regex_db``.

    ``buckets`` maps first-char-of-literal -> list of (name, literal); ``always``
    collects the names whose pattern yielded no required literal (they are always
    candidate for the full re.search).  Both are built once per distinct db object
    and cached by the caller.
    """
    buckets: dict[str, list[tuple[str, str]]] = {}
    always: list[str] = []
    for name, r in regex_db.items():
        raw_pattern: str = r["re"].pattern
        lit = _required_literal(raw_pattern) if raw_pattern else None
        if lit is None:
            always.append(name)
        else:
            ch = lit[0]
            if ch not in buckets:
                buckets[ch] = []
            buckets[ch].append((name, lit))
    return buckets, always


def _regex_candidates(index: _RegexIndex | None, regex_db: dict[str, Any], q_name: str) -> tuple[_RegexIndex, set[str]]:
    """The literal-prefilter slot ``index`` refreshed for ``regex_db`` (rebuilt when it is a
    different dict object) and the names of the rules that can match ``q_name``."""
    if index is None or index[0] is not regex_db:
        buckets, always = _build_regex_index(regex_db)
        index = (regex_db, buckets, always)
    q_lower = q_name.lower()
    candidates: set[str] = set(index[2])
    for char in set(q_lower):
        bucket = index[1].get(char)
        if bucket:
            candidates.update(name for name, literal in bucket if literal in q_lower)
    return index, candidates


def _regex_timed_search(pattern: Any, q_name: str) -> tuple[Any, float]:
    """Run ``pattern.search(q_name)`` and return ``(match, elapsed_ms)`` where
    ``elapsed_ms`` is per-thread CPU time (``time.thread_time``) when available, else
    wall clock (``time.perf_counter``). Thread CPU is jitter-robust: a thread merely
    descheduled under load does not inflate the measurement, so a good pattern is not
    reported as slow. NO timeout is attempted -- a match cannot be interrupted (fact 2);
    this only MEASURES so the caller can warn AFTER the match returns."""
    if _REGEX_HAVE_THREAD_TIME:
        start = time.thread_time()
        match = pattern.search(q_name)
        elapsed_ms = (time.thread_time() - start) * 1000.0
    else:
        start = time.perf_counter()
        match = pattern.search(q_name)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
    return match, elapsed_ms


def _regex_warn_slow(name: str, elapsed_ms: float, warn_ms: float, label: str) -> None:
    """Log ONE warning per rule when a match of rule ``name`` of the list ``label`` took
    ``elapsed_ms``, over ``warn_ms``. Rule names repeat across lists, so a rule is known by its
    list and its name. Warn only: the rule stays loaded, because every admitted rule has a
    static bound on its work and removing one at query time would only let a crafted
    query take that rule away."""
    key = f"{label}:{name}"
    if elapsed_ms <= warn_ms or key in _regex_warned:
        return
    _regex_warned.add(key)
    sys.stderr.write(
        "[pfBlockerNG]: slow {} regex [ {} ] took {:.1f} ms (warn ceiling {:.1f} ms)\n".format(
            label, name, elapsed_ms, warn_ms
        )
    )


class _RegexScan:
    """One pass over one regex list: times every match, warns per slow rule, and ``report``
    writes the ONE per-list line (per load) when the rules of the pass summed over the warn
    ceiling, naming the number of rules timed and the slowest. A pass that stops on its first
    match reports what it timed. ``group`` is the DNSBL group of the list; a user list is
    labelled apart from the feed list of the same group, and warns for its rules apart too."""

    __slots__ = ("label", "rules", "slowest", "slowest_ms", "total_ms", "warn_ms")

    def __init__(self, group: str, warn_ms: float, *, user: bool = False) -> None:
        # The label names the list: it keys the per-rule and the per-list warnings.
        self.label = "user " + group if user else group
        self.warn_ms = warn_ms
        self.rules = 0
        self.total_ms = 0.0
        self.slowest = ""
        self.slowest_ms = 0.0

    def search(self, name: str, rule: Any, q_name: str) -> Any:
        """Time the ``{"re", ...}`` payload ``rule`` on ``q_name``."""
        match, elapsed_ms = _regex_timed_search(rule["re"], q_name)
        _regex_warn_slow(name, elapsed_ms, self.warn_ms, self.label)
        self.rules += 1
        self.total_ms += elapsed_ms
        if elapsed_ms > self.slowest_ms:
            self.slowest, self.slowest_ms = name, elapsed_ms
        return match

    def report(self) -> None:
        key = "list:" + self.label
        if self.total_ms <= self.warn_ms or key in _regex_warned:
            return
        _regex_warned.add(key)
        sys.stderr.write(
            "[pfBlockerNG]: slow {} regex list scan took {:.1f} ms over {} rules (warn ceiling {:.1f} ms); "
            "slowest [ {} ] {:.1f} ms\n".format(
                self.label, self.total_ms, self.rules, self.warn_ms, self.slowest, self.slowest_ms
            )
        )


class _RefusalLog:
    """The refusal lines of one regex list: the first REGEX_REFUSAL_LOG_MAX are written, the rest are
    counted into the one summary line ``summarize`` writes."""

    __slots__ = ("logged", "suppressed")

    def __init__(self) -> None:
        self.logged = 0
        self.suppressed = 0

    def write(self, line: str) -> None:
        if self.logged < REGEX_REFUSAL_LOG_MAX:
            self.logged += 1
            sys.stderr.write(line + "\n")
        else:
            self.suppressed += 1

    def summarize(self, kind: str) -> None:
        if self.suppressed:
            sys.stderr.write("[pfBlockerNG]: {} more refused {} regex rules not logged\n".format(self.suppressed, kind))


def _dnsbl_compile_regex_rules(
    regex_rules: Iterable[RegexRule],
    *,
    static_cap: bool = False,
) -> tuple[dict[str, dict[str, Any]], int]:
    """Compile a list of irreducible ``RegexRule`` into the live regex-DB shape.

    Returns ``(db, admitted)`` where ``db[name] = {"re": <compiled>, "important":
    bool, "band": int}`` and ``admitted`` is the count of patterns that compiled.
    A pattern that fails ``re.compile`` for any reason is logged and skipped (mirrors
    the init REGEX load) -- it never aborts the build. Names are unique per pattern
    occurrence so two feeds carrying the same pattern both load.

    ADR-07: the always-on shared admission gate refuses patterns outside its bounded
    grammar; ``static_cap`` separately enables the opt-in length cap. One call is one
    list, and every rule that passes loads: there is no limit on the number of rules or
    on their summed cost. At most REGEX_REFUSAL_LOG_MAX per-rule refusal lines (gate, length
    cap, compile error) are written per call; the rest are counted into one summary line.
    """
    db: dict[str, dict[str, Any]] = {}
    admitted = 0
    seq = 0
    log = _RefusalLog()
    kind = ""
    for rule in regex_rules:
        kind = rule.kind
        _cost, refusal, compile_text = pfb_regex_admission(rule.pattern)
        failure: str | None = None
        if refusal is not None:
            failure = "[pfBlockerNG]: dropping {} regex feed [ {} ] pattern [ {} ] ({})".format(
                rule.kind, rule.feed, pfb_regex_excerpt(rule.pattern), refusal
            )
        elif static_cap and len(rule.pattern) > REGEX_STATIC_LEN_CAP:
            failure = (
                "[pfBlockerNG]: dropping over-length {} regex feed [ {} ] pattern [ {} ] (static length cap)".format(
                    rule.kind, rule.feed, pfb_regex_excerpt(rule.pattern)
                )
            )
        else:
            try:
                compiled = re.compile(compile_text, REGEX_FLAGS)
            except Exception as e:
                failure = "[pfBlockerNG]: ABP regex compile error feed [ {} ] pattern [ {} ]: {} {}".format(
                    rule.feed, pfb_regex_excerpt(rule.pattern), type(e).__name__, pfb_regex_excerpt(str(e))
                )
            else:
                # Key by feed + a per-build sequence so identical patterns from different
                # feeds (or the same feed) do not collide and each keeps its own warn
                # rate-limit (P7).
                name = "{}#{}".format(rule.feed or "DNSBL", seq)
                seq += 1
                db[name] = {
                    "re": compiled,
                    "important": rule.important,
                    "band": rule.band,
                    "group_owner": rule.group,
                    "group_origin": "custom",
                }
                admitted += 1
        if failure is not None:
            log.write(failure)
    log.summarize(kind)
    return db, admitted


def _dnsbl_compile_user_regex(entries: Iterable[tuple[str, str]], regex_cap: bool) -> dict[str, dict[str, Any]]:
    """Compile admin-owned ``MAIN.regex_list`` rows into band-5 (user block) regex-DB entries.

    Both user-regex load sites (init and the zero-downtime swap) share this: the always-on
    admission gate, then the opt-in length cap (``regex_cap``), then ``re.compile``. A row
    that fails any step is skipped and logged by excerpt with its 1-based row number; like a
    feed list, at most REGEX_REFUSAL_LOG_MAX such lines are written per call and the rest are
    counted into one summary line. There is no limit on the number of rows."""
    db: dict[str, dict[str, Any]] = {}
    log = _RefusalLog()
    for r_count, (name, pattern) in enumerate(entries, start=1):
        _cost, refusal, compile_text = pfb_regex_admission(pattern)
        if refusal is not None:
            log.write(
                "[pfBlockerNG]: dropping user regex [ {} ] pattern [ {} ] on line #{} ({})".format(
                    name, pfb_regex_excerpt(pattern), r_count, refusal
                )
            )
            continue
        if regex_cap and len(pattern) > REGEX_STATIC_LEN_CAP:
            log.write(
                "[pfBlockerNG]: dropping over-length user regex [ {} ] pattern [ {} ] "
                "on line #{} (static length cap)".format(name, pfb_regex_excerpt(pattern), r_count)
            )
            continue
        try:
            # ADR-07: a USER regex is SOVEREIGN -- band 5 (user block), so it beats feed
            # allows and remains user-owned.
            db[name] = {
                "re": re.compile(compile_text, REGEX_FLAGS),
                "important": False,
                "band": PRIO_USER_BLOCK,
                "group_owner": "DNSBL_Regex",
                "group_origin": "builtin",
            }
        except Exception as e:
            log.write(
                "[pfBlockerNG]: Regex [ {} ] compile error pattern [ {} ] on line #{}: {} {}".format(
                    name, pfb_regex_excerpt(pattern), r_count, type(e).__name__, pfb_regex_excerpt(str(e))
                )
            )
    log.summarize("user")
    return db


def build(
    manifest: dict[str, Any],
    config: dict[str, Any],
    *,
    line_reader: Callable[[str], Iterable[str]],
    top1m_enabled: bool = False,
    top1m_lines: Iterable[str] = (),
) -> BuildResult:
    """Pure, reentrant DNSBL build: raw feeds + config -> matcher structure-set.

    ``manifest`` is the per-feed boundary: one row per
    raw feed file mapping it to ``{raw, feed, group, log_flag}``.
    ``config`` carries parsed PSL rules plus classification + whitelist inputs
    (``tld_wildcard_blacklist``, ``tld_wildcard_exclusion``,
    ``user_whitelist``, ``user_unlock``). TOP1M is streamed from the fixed
    ``pfb_py_top1m.txt`` sidecar by ``dnsbl_build_from_manifest``, except for a
    pre-#1542 manifest that predates that sidecar and still carries the retired
    ``config.top1m_list`` -- issue #1841 reads TOP1M from that inline list instead.
    ``line_reader`` yields the raw lines for a feed's ``raw`` reference -- injected so
    this stays pure and side-effect-free (no filesystem coupling, unit-testable; the
    init wiring supplies a file-backed reader).

    Returns a FRESH ``BuildResult`` and mutates no module global -- calling it twice
    yields equal structures (reentrant / zero-downtime-ready). It performs NO dedup,
    NO subdomain collapse and NO build-time whitelist removal: redundant subdomains stay
    because their parent zone still matches them. issue #4294: when rows collide on a key, the
    higher band wins and, within a band, the row the manifest lists first; the winner decides
    the reply (``log``) and the attribution.

    issue #3648: TOP1M is a per-Group list filter, not an allow. A manifest row marked
    ``"top1m": true`` (its Group ticks "TOP1M Whitelist") never blocks a name TOP1M lists
    (``_top1m_listed``): its exact entries for such names are dropped here, and its wildcard
    entries yield for them to the key's best unmarked row (``_zone_entry_for``). Every
    other block -- unmarked rows, built-ins, regex -- and every allow is untouched.

    ADR-48 (issue #789): every domain target a normalise-fail rejects (permit path,
    plain path, both parse_abp() call sites) and the reconcile() wire-cap fold-drop
    are tallied into ``BuildResult.rejects`` (bucket 'shape' | 'wire_cap', keyed
    (feed, group)) -- accounting only, no gate DECISION changes. issue #2371 adds a
    real gate on a FEED block or domain allow whose name is exactly its winning
    public suffix: 'ignore' drops it (tallied 'suffix_drop'); 'apex' keeps the exact
    name only -- a wildcard ZONE becomes exact DATA (tallied 'suffix_demote').
    'apex' narrows only an allow that covers names below the suffix (wildcard),
    tallied 'suffix_demote'. An exact allow is kept as written, its www name
    included when the rule writes it out, and is not counted. USER provenance
    (Custom List, whitelist, Alerts unlock) and irreducible regex are exempt. A
    '.host^' zone (issue #4284) has no exact form, so 'apex' drops it too
    ('suffix_drop').
    """
    # issue #3050: dot-stripped ONCE here; every consumer below reads these as-is.
    blacklist_roots = frozenset(t.strip(".") for t in config.get("tld_wildcard_blacklist", []))
    exclusion = {e.strip(".") for e in config.get("tld_wildcard_exclusion", [])}

    static_cap = bool(config.get("regex_cap", False))

    psl_rules = config.get("psl_rules", PslRules())
    if not isinstance(psl_rules, PslRules):
        raise ValueError("psl_rules must be parsed PslRules")
    psl_classification_rules = psl_rules if bool(config.get("psl_wildcard_enabled", True)) else PslRules()
    # issue #2371: feed-at-suffix policy, keyed off the RAW psl_rules (never the
    # wildcard-gated psl_classification_rules) -- ABP zones exist independently
    # of Wildcard Blocking (#1255), so the policy must apply even when it's OFF.
    psl_feed_private_policy = str(config.get("psl_feed_private_policy", "honor"))
    psl_feed_icann_policy = str(config.get("psl_feed_icann_policy", "honor"))
    psl_feed_policy_active = psl_feed_private_policy != "honor" or psl_feed_icann_policy != "honor"

    data_db: dict[str, dict[str, Any]] = {}
    zone_db: dict[str, dict[str, Any]] = {}
    feed_group_index_db: dict[int, dict[str, str]] = {}
    feed_group_db: dict[tuple[str, str], int] = {}
    next_index = 0
    # ADR-48 (issue #789): the per-entry reject tally this build accumulates.
    rejects: RejectTally = {}
    top1m = _dnsbl_top1m_names(top1m_lines) if top1m_enabled else frozenset()
    top1m_rows = (
        {(row["feed"], row["group"]) for row in manifest.get("feeds", []) if row.get("top1m") is True}
        if top1m
        else set()
    )
    # issue #4294: feed/group index -> its first manifest row; an entry of no row (DNSBL_TLD) comes last.
    feed_rows = manifest.get("feeds", [])
    first_row: dict[tuple[str, str], int] = {}
    for position, row in enumerate(feed_rows):
        first_row.setdefault((row["feed"], row["group"]), position)
    index_row: dict[int, int] = {}

    def index_for(feed: str, group: str) -> int:
        nonlocal next_index
        key = (feed, group)
        idx = feed_group_db.get(key)
        if idx is None:
            idx = next_index
            feed_group_db[key] = idx
            feed_group_index_db[idx] = {"feed": feed, "group": group}
            index_row[idx] = first_row.get(key, len(feed_rows))
            next_index += 1
        return idx

    def outranks(held: dict[str, Any], entry: dict[str, Any]) -> bool:
        if held["band"] != entry["band"]:
            return bool(held["band"] > entry["band"])
        return index_row[held["index"]] < index_row[entry["index"]]

    def add_exact(key: str, entry: dict[str, Any], regex: bool = False) -> None:
        held = data_db.get(key)
        if held is not None:
            regex = regex or "regex" in held
            if outranks(held, entry):
                entry = held
        if regex:
            entry["regex"] = True  # sticks: an exact line does not undo a regex match, whichever wins
        data_db[key] = entry

    # Zone keys that need more than one entry, lowest rank first: a '.host^' or TOP1M-filtered winner
    # leaves names to the next one. Linked once every row is in.
    zone_ranked: dict[str, list[dict[str, Any]]] = {}

    def covers(high: dict[str, Any], low: dict[str, Any]) -> bool:
        return ("apex" not in high or "apex" in low) and ("top1m" not in high or "top1m" in low)

    def add_zone(key: str, entry: dict[str, Any], filtered: bool) -> None:
        if filtered:
            entry["top1m"] = top1m  # one immutable name set, retained by the snapshot
        ranked = zone_ranked.get(key)
        if ranked is None:
            held = zone_db.get(key)
            if held is None:
                zone_db[key] = entry
                return
            ranked = [held]
        at = len(ranked)
        while at and outranks(ranked[at - 1], entry):
            at -= 1
        if any(covers(high, entry) for high in ranked[at:]):
            return
        ranked = [low for low in ranked[:at] if not covers(entry, low)] + [entry] + ranked[at:]
        if len(ranked) == 1:
            zone_ranked.pop(key, None)
            zone_db[key] = entry
        else:
            zone_ranked[key] = ranked

    # Whole-TLD block: a blacklisted TLD becomes a synthetic DNSBL_TLD zone entry
    # (feed/group ``DNSBL_TLD``) carrying the global mechanism flag (issue #3332) --
    # the sole writer of this row shape since ADR-65 retired PHP's own equivalent write.
    # It is the user's own block: a feed exception does not lift it (issue #5895).
    builtin_log_flag = str(config.get("builtin_log_flag", "0"))
    for tld in sorted(blacklist_roots):  # sorted: a set would insert in hash-seed order
        if not tld:
            continue
        idx = index_for("DNSBL_TLD", "DNSBL_TLD")
        zone_db[tld] = {
            "log": builtin_log_flag,
            "index": idx,
            "important": False,
            "band": PRIO_USER_BLOCK,
            "group_owner": "DNSBL_TLD",
            "group_origin": "builtin",
        }

    # ADR-06 (#51): the temporary per-alert Unlock store (config.user_unlock, fed from
    # the pfb_unlock state by the alerts dnsbl_remove handler) loads into whiteDB
    # exactly like the permanent user whitelist -- both are band-6 sovereign user allows
    # (_dnsbl_normalise_whitelist marks every entry important=True / PRIO_USER_ALLOW), so
    # an unlocked domain resolves (its feed / Custom_List block is overridden). A FULL
    # build emits an empty user_unlock (Force/Cron re-lock); only the incremental
    # dnsbl_remove handler populates it.
    white_db = _dnsbl_normalise_whitelist(config.get("user_whitelist", []), rejects)
    # Merge the unlock set WITHOUT narrowing an existing permanent allow: a domain may be
    # a wildcard in user_whitelist (".x" -> covers subdomains) yet exact in user_unlock,
    # and a plain last-wins concat would downgrade the wildcard to exact. Widen on
    # collision instead -- the same monotonic merge the feed @@ allows use below (keep
    # the broadest wildcard/important, highest band; both sides are band-6 user allows).
    for domain, unlock_entry in _dnsbl_normalise_whitelist(
        config.get("user_unlock", []), rejects, "user-unlock"
    ).items():
        existing = white_db.get(domain)
        if existing is None:
            white_db[domain] = unlock_entry
            continue
        white_db[domain] = _white_widen_entry(existing, unlock_entry)

    # ADR-07: an ABP-shaped line (any feed -- #1083 retired the whole-feed
    # format_hint dispatch) is routed by the per-line capture guard to the typed
    # Rule stream (Stage A, parse_abp) and reconciled (Stage B) into the banded
    # pre-emit rule sets; every other line keeps the ADR-06 lite parse() ->
    # block-only path. The reconciled ABP structures (incl. @@/regex/important/
    # badfilter) are emitted below alongside the plain blocks. Each ABP rule
    # carries its manifest-row feed/group/log straight through parse_abp onto
    # the Rule.
    abp_rules: list[Rule] = []
    # ADR-31 §2.2.3: a permit feed that inserts a band-2 allow must engage the numeric
    # band-aware resolution (exactly as any feed @@ allow does via reconcile, line ~4095),
    # so a higher-band block still wins -- a band-5 user/Custom_List block (the headline
    # security case) and equally a band-3 $important feed block. Without it the fast path
    # treats ANY whiteDB hit as an unconditional override -- a fail-open.
    permit_allow_inserted = False

    for feed_row in feed_rows:
        feed = feed_row["feed"]
        group = feed_row["group"]
        log_flag = feed_row["log_flag"]
        # ADR-31: permit-mode feeds — every host line is a band-2 wildcard allow.
        # ``mode`` absent or ``'deny'`` falls through to the existing block build path
        # (backward-safe: older manifests without the field build byte-identically).
        # ``mode='permit'`` routes hosts into whiteDB at PRIO_FEED_ALLOW (band 2),
        # wildcard=True (subdomain-covering, matching @@||host^), important=False.
        # ABP directives (@@, ||, [, !, $options) are ignored in v1 ("every host = allow").
        # Provenance is recorded via index_for(feed, group) so reports can attribute
        # the allow to its DNSWL feed (same convention as block-feed entries).
        if feed_row.get("mode") == "permit":
            for raw_line in line_reader(feed_row["raw"]):
                # Skip ABP/comment control lines — in a permit feed every plain host is
                # an allow; ABP directives are ignored (v1). The skip set matches the
                # plain-block loop's broadened capture below (regex/element-hiding, not
                # just '@@'/'||') so a captured-but-non-host line never becomes an
                # accidental allow (ADR-62 delta D4).
                stripped = raw_line.strip()
                if not stripped or stripped.startswith("!") or stripped.startswith("["):
                    continue
                if _dnsbl_is_abp_rule_line(stripped):
                    continue
                entry = parse(stripped)
                if entry is None:
                    continue
                domain, bucket = _normalise_verdict(entry.value)
                if domain is None:
                    if bucket is not None:
                        _tally_reject(rejects, feed, group, bucket)
                    continue
                # Insert as band-2 wildcard allow (@@||host^ shape) into whiteDB.
                # Monotonic-widen on collision: never downgrade an existing higher band
                # (e.g. a user whitelist entry at band 6 must not be narrowed to band 2).
                # A permit host covers the name, names below it, and www.<host>.
                wildcard = True
                covers_www = True
                if feed_row.get("provenance") != "user" and psl_feed_policy_active:
                    action, wildcard, covers_www = _dnsbl_feed_allow_suffix(
                        domain,
                        wildcard,
                        covers_www,
                        psl_rules,
                        psl_feed_private_policy,
                        psl_feed_icann_policy,
                    )
                    if action is not None:
                        _tally_reject(rejects, feed, group, action)
                        if action == "suffix_drop":
                            continue
                idx = index_for(feed, group)
                new_entry: dict[str, Any] = {
                    "wildcard": wildcard,
                    "important": False,
                    "band": PRIO_FEED_ALLOW,
                    "index": idx,
                }
                # No www_band means www.<host> is allowed at ``band``; 0 means not at all.
                if not covers_www:
                    new_entry["www_band"] = 0
                existing = white_db.get(domain)
                if existing is None:
                    white_db[domain] = new_entry
                    permit_allow_inserted = True
                elif _white_entry_band(existing) < PRIO_FEED_ALLOW:
                    white_db[domain] = new_entry
                    permit_allow_inserted = True
                elif wildcard and not _white_entry_wildcard(existing):
                    # issue #5920: the exact entry stays; this row still covers names below it.
                    # The kept cover has a level; only the band check reads it, so turn it on.
                    _white_note_cover(existing, PRIO_FEED_ALLOW)
                    permit_allow_inserted = True
                # Else keep that entry's band, wildcard cover and www cover. A demoted
                # exact allow must not narrow them, whichever path stored the name first.
            continue
        # ADR-07: a DNSBL Group Custom_List (the {alias}_custom synthetic row, PHP
        # provenance='user') is USER-curated -> SOVEREIGN over feeds: the user is the
        # sovereign and a list (automated) can never override an explicit user choice.
        # So its blocks carry the user-block band (5, == user regex), which beats any
        # feed allow (@@ band 2 / @@$important band 4); only the band-6 whitelist wins.
        # A downloaded feed stays band 1. The ABP path threads provenance into
        # parse_abp -> reconcile (_dnsbl_rule_band scores USER at band 5); the non-ABP
        # plain path bands the entry directly here.
        provenance = RULE_PROV_USER if feed_row.get("provenance") == "user" else RULE_PROV_FEED
        block_band = PRIO_USER_BLOCK if provenance == RULE_PROV_USER else PRIO_FEED_BLOCK
        top1m_row = (feed, group) in top1m_rows
        for raw_line in line_reader(feed_row["raw"]):
            # ADR-62/#1083: per-line ABP detection, broadened from ADR-21's
            # '||'/'@@||' to the full Decision-2 capture shape set (regex, element-
            # hiding) via _dnsbl_is_abp_rule_line() -- a self-identifying ABP entry is
            # invalid in every plain dialect, so it would otherwise be dropped by the
            # plain validator. Route it to the full parse_abp() Stage-A parser -> the
            # abp_rules stream (Stage-B reconcile). parse_abp() returns None for
            # anything it itself skips (path/wildcard/IP anchors, element-hiding,
            # non-DNS $options, malformed anchors) -> silently skipped here too.
            stripped = raw_line.strip()
            if _dnsbl_is_abp_rule_line(stripped):
                rule = parse_abp(stripped, provenance=provenance, feed=feed, group=group, log=log_flag, tally=rejects)
                if rule is not None:
                    abp_rules.append(rule)
                continue
            entry = parse(stripped)
            if entry is None:
                continue
            domain, bucket = _normalise_verdict(entry.value)
            if domain is None:
                if bucket is not None:
                    _tally_reject(rejects, feed, group, bucket)
                continue
            # Only BLOCK is produced by the lite path (ABP-ready seam; module header).
            if entry.kind != DNSBL_KIND_BLOCK:
                continue
            # issue #2371: FEED entry AT a suffix boundary, judged against the
            # FULL PSL (the policy's view is independent of the PRIVATE
            # recognition toggle): 'ignore' -> drop (tallied); 'apex' -> any
            # ZONE the classifier yields is demoted back to an exact apex DATA
            # block (tallied) -- with PRIVATE recognition OFF the ICANN-only
            # classifier sees a PRIVATE apex as a registrable domain and would
            # otherwise blanket the suffix.
            policy = None
            if provenance == RULE_PROV_FEED and psl_feed_policy_active:
                policy = _dnsbl_suffix_feed_policy(domain, psl_rules, psl_feed_private_policy, psl_feed_icann_policy)
                if policy == "ignore":
                    _tally_reject(rejects, feed, group, "suffix_drop")
                    continue
            idx = index_for(feed, group)
            cls, key = tld_wildcard_classify(
                domain,
                psl_classification_rules,
                exclusion,
                include_private=bool(config.get("psl_include_private", True)),
                blacklist=blacklist_roots,
            )
            # Non-ABP block: band 1 (downloaded feed) or 5 (USER Custom_List); never
            # $important (the plain path has no $options grammar).
            payload = {"log": log_flag, "index": idx, "important": False, "band": block_band}
            if cls == DNSBL_CLASS_ZONE and policy == "apex":
                _tally_reject(rejects, feed, group, "suffix_demote")
                if not (top1m_row and _top1m_listed(domain, top1m)):
                    add_exact(domain, payload)
            elif cls == DNSBL_CLASS_ZONE:
                add_zone(key, payload, top1m_row)
            elif not (top1m_row and _top1m_listed(key, top1m)):
                add_exact(key, payload)

    # ---- Stage-B reconcile + Stage-C emit for the ABP rule stream -------------- #
    regex_db: dict[str, dict[str, Any]] = {}
    allow_regex_db: dict[str, dict[str, Any]] = {}
    user_regex_db: dict[str, dict[str, Any]] = {}
    user_allow_regex_db: dict[str, dict[str, Any]] = {}
    important_rules = permit_allow_inserted
    regex_count = 0
    if abp_rules:
        result = reconcile(abp_rules, {}, exclusion, tally=rejects)
        important_rules = important_rules or result.important_rules

        # Domain blocks -> dataDB/zoneDB (carry band + $important). issue #2371:
        # a FEED rule AT a suffix boundary is dropped ('ignore') or demoted from
        # ZONE to DATA at the SAME key ('apex', band/important/log preserved).
        # Domain allows take the same policy in the whiteDB loop below.
        for b in result.block_domains:
            cls = b.cls
            if b.provenance == RULE_PROV_FEED and psl_feed_policy_active:
                policy = _dnsbl_suffix_feed_policy(b.key, psl_rules, psl_feed_private_policy, psl_feed_icann_policy)
                if policy == "ignore":
                    _tally_reject(rejects, b.feed or "DNSBL", b.group or "DNSBL", "suffix_drop")
                    continue
                if policy == "apex" and cls == DNSBL_CLASS_ZONE:
                    if not b.apex:
                        # issue #4284: exact DATA would block only the apex '.host^' excludes.
                        _tally_reject(rejects, b.feed or "DNSBL", b.group or "DNSBL", "suffix_drop")
                        continue
                    _tally_reject(rejects, b.feed or "DNSBL", b.group or "DNSBL", "suffix_demote")
                    cls = DNSBL_CLASS_DATA
            idx = index_for(b.feed or "DNSBL", b.group or "DNSBL")
            # issue #3539: an unset ABP log is Null Blocking ("0"), never VIP.
            payload = {"log": b.log or "0", "index": idx, "important": b.important, "band": b.band}
            # issue #4660: TOP1M filters domain entries, never a regex, folded or not.
            top1m_row = not b.regex and (b.feed, b.group) in top1m_rows
            if cls == DNSBL_CLASS_ZONE:
                if not b.apex:
                    payload["apex"] = False
                add_zone(b.key, payload, top1m_row)
            elif not (top1m_row and _top1m_listed(b.key, top1m)):
                add_exact(b.key, payload, b.regex)

        # Domain allows (@@||domain^, @@|domain^|, reduced @@/re/) -> whiteDB. A user whitelist
        # entry (band 6) must never be downgraded by a feed allow on the SAME key, so
        # only widen when the key is absent or the existing band is lower.
        # issue #5326: ``www_band`` (only when below ``band``) is the best band among the key's
        # allows that also cover www.<key>; an exact @@/^d$/ fold covers only <key> itself.
        # issue #5920: a higher exact keeps a weaker wildcard of the same key on ``wildcard_band``.
        for a in result.allow_domains:
            # issue #6085: narrow or drop a FEED allow before the merge, so an entry
            # already stored for this name keeps its band, wildcard cover and www cover.
            if a.provenance == RULE_PROV_FEED and psl_feed_policy_active:
                action, wildcard, covers_www = _dnsbl_feed_allow_suffix(
                    a.domain,
                    a.wildcard,
                    a.www,
                    psl_rules,
                    psl_feed_private_policy,
                    psl_feed_icann_policy,
                )
                if action is not None:
                    _tally_reject(rejects, a.feed or "DNSBL", a.group or "DNSBL", action)
                    if action == "suffix_drop":
                        continue
                    a = replace(a, wildcard=wildcard, www=covers_www)
            existing = white_db.get(a.domain)
            www_band = a.band if a.www else 0
            if existing is None:
                allow_entry: dict[str, Any] = {"wildcard": a.wildcard, "important": a.important, "band": a.band}
            else:
                existing_band = _white_entry_band(existing)
                existing_www_band = _white_entry_www_band(existing)
                www_band = max(www_band, existing_www_band)
                if existing_band < a.band:
                    allow_entry = {"wildcard": a.wildcard, "important": a.important, "band": a.band}
                    _white_note_cover(allow_entry, _white_entry_cover_band(existing))
                elif existing_band == a.band:
                    # Same key, SAME band: a key can carry both an exact (reduced @@/^d$/)
                    # and a wildcard (@@||d^) allow. The suffix walks cover names below a key
                    # through a wildcard entry (the band walk also through ``wildcard_band``), so
                    # first-writer-wins would silently drop subdomain coverage.
                    # Merge monotonically (widen) -- keep the strongest of each field.
                    allow_entry = {
                        "wildcard": _white_entry_wildcard(existing) or a.wildcard,
                        "important": _white_entry_important(existing) or a.important,
                        "band": a.band,
                    }
                    _white_note_cover(allow_entry, _white_entry_cover_band(existing))
                elif a.wildcard and not _white_entry_wildcard(existing):
                    if www_band == existing_www_band:
                        _white_note_cover(existing, a.band)
                        continue
                    allow_entry = dict(existing)
                    _white_note_cover(allow_entry, a.band)
                elif www_band == existing_www_band:
                    continue
                else:
                    allow_entry = dict(existing)
            if www_band < allow_entry["band"]:
                allow_entry["www_band"] = www_band
            else:
                allow_entry.pop("www_band", None)
            white_db[a.domain] = allow_entry

        # Irreducible regex -> regexDB (feed block) / allowRegexDB (feed allow) and, for a
        # user Custom_List row, userRegexDB / userAllowRegexDB. Compile here;
        # a broken pattern is logged + skipped, mirroring the MAIN.regex_list init load.
        # The runtime slow-match warning (ADR-07) applies later, at query time in
        # evaluate_domain, not during this compile.
        # Iterate over a stable list so the emit order is deterministic.
        feed_block = [rule for rule in result.block_regex_irreducible if rule.provenance != RULE_PROV_USER]
        user_block = [rule for rule in result.block_regex_irreducible if rule.provenance == RULE_PROV_USER]
        feed_allow = [rule for rule in result.allow_regex_irreducible if rule.provenance != RULE_PROV_USER]
        user_allow = [rule for rule in result.allow_regex_irreducible if rule.provenance == RULE_PROV_USER]
        regex_db, feed_block_admitted = _dnsbl_compile_regex_rules(feed_block, static_cap=static_cap)
        allow_regex_db, feed_allow_admitted = _dnsbl_compile_regex_rules(feed_allow, static_cap=static_cap)
        user_regex_db, user_block_admitted = _dnsbl_compile_regex_rules(user_block, static_cap=static_cap)
        user_allow_regex_db, user_allow_admitted = _dnsbl_compile_regex_rules(user_allow, static_cap=static_cap)
        regex_count = feed_block_admitted + feed_allow_admitted + user_block_admitted + user_allow_admitted
        # A loaded user regex needs the numeric precedence path: the fast path never reads the
        # allow-regex lists, so a user `@@/re/` could not override a plain feed block there.
        important_rules = important_rules or bool(user_regex_db) or bool(user_allow_regex_db)

    # Each entry leaves what it does not block to the next lower one: the names TOP1M lists (issue #3648),
    # or the key itself (issue #4284). _zone_entry_for() resolves that one the same way.
    for key, ranked in zone_ranked.items():
        for low, entry in itertools.pairwise(ranked):
            if "top1m" in entry:
                entry["top1m_fallback"] = low
            if "apex" in entry:
                entry["apex"] = low
        zone_db[key] = ranked[-1]
    # The TOP1M names stay resident only while a zone entry, or a '.host^' entry's apex payload, holds them.
    top1m_held = bool(top1m_rows) and any(
        "top1m" in entry or "top1m" in (entry.get("apex") or ()) for entry in zone_db.values()
    )

    return BuildResult(
        data_db=data_db,
        zone_db=zone_db,
        feed_group_index_db=feed_group_index_db,
        white_db=white_db,
        counts=len(data_db) + len(zone_db),
        regex_db=regex_db,
        allow_regex_db=allow_regex_db,
        user_regex_db=user_regex_db,
        user_allow_regex_db=user_allow_regex_db,
        important_rules=important_rules,
        regex_count=regex_count,
        rejects=rejects,
        psl_rules=psl_rules,
        builtin_log_flag=builtin_log_flag,
        top1m_count=len(top1m) if top1m_held else 0,
    )


def _dnsbl_path_within_base(path: str, base_dir: str) -> bool:
    """Containment check: is the resolved real path of ``path`` inside ``base_dir``?

    The manifest is published next to its raw feeds, so every ``raw`` file a row
    references must resolve under the manifest's own directory. A row whose
    resolved path escapes that directory (via ``..`` or an absolute path elsewhere) is
    rejected by the caller -- never opened. Symlinks are resolved (``os.path.realpath``)
    so a link inside ``base_dir`` cannot point outside it.
    """
    real_base = os.path.realpath(base_dir)
    real_path = os.path.realpath(path)
    try:
        return os.path.commonpath([real_base, real_path]) == real_base
    except ValueError:
        return False


class _DnsblGenerationError(Exception):
    """A manifest generation member is invalid or unreadable."""


def _dnsbl_validate_manifest_raws(manifest: dict[str, Any], base_dir: str) -> None:
    if not isinstance(manifest, dict):
        raise _DnsblGenerationError("DNSBL manifest/v1 root must be an object")
    if type(manifest.get("version")) is not int or manifest["version"] != 1:
        raise _DnsblGenerationError("DNSBL manifest/v1 version must be integer 1")

    config = manifest.get("config")
    if not isinstance(config, dict):
        raise _DnsblGenerationError("DNSBL manifest/v1 config must be an object")
    list_fields = (
        "tld_wildcard_blacklist",
        "tld_wildcard_exclusion",
        "user_whitelist",
        "user_unlock",
        # issue #1841: ``top1m_list`` is RETIRED (#1542 moved TOP1M to the sidecar) but a
        # box upgraded across that retirement still has a manifest carrying it until the
        # next full update rewrites one. Rejecting the generation on the retired key left
        # the resolver with NO DNSBL meanwhile, so it is tolerated and read as the TOP1M
        # source of its own vintage (dnsbl_build_from_manifest) -- shape still checked.
        "top1m_list",
    )
    for config_field in list_fields:
        value = config.get(config_field)
        if config_field in config and (not isinstance(value, list) or any(not isinstance(item, str) for item in value)):
            raise _DnsblGenerationError("DNSBL manifest/v1 config.{} must be list[str]".format(config_field))
    for flag_field in ("top1m_enabled", "regex_cap"):
        if flag_field in config and not isinstance(config[flag_field], bool):
            raise _DnsblGenerationError("DNSBL manifest/v1 config.{} must be bool".format(flag_field))
    # issue #3291: the effective global DNSBL mechanism's Python logging flag for
    # built-in blocks (TLD Allow/IDN/regex/TLD Blacklist); issue #3539: absent -> "0" (Null Blocking).
    if "builtin_log_flag" in config and (
        not isinstance(config["builtin_log_flag"], str)
        or config["builtin_log_flag"] not in ("0", "1", "2", "3", "4", "5", "6")
    ):
        raise _DnsblGenerationError('DNSBL manifest/v1 config.builtin_log_flag must be one of "0".."6"')

    feeds = manifest.get("feeds")
    if not isinstance(feeds, list):
        raise _DnsblGenerationError("DNSBL manifest/v1 feeds must be a list")
    required_fields = ("raw", "feed", "group", "log_flag")
    for index, feed in enumerate(feeds):
        prefix = "DNSBL manifest/v1 feeds[{}]".format(index)
        if not isinstance(feed, dict):
            raise _DnsblGenerationError("{} must be an object".format(prefix))
        for row_field in required_fields:
            if row_field not in feed or not isinstance(feed[row_field], str):
                raise _DnsblGenerationError("{}.{} must be a string".format(prefix, row_field))
        for row_field in ("raw", "feed"):
            if not feed[row_field]:
                raise _DnsblGenerationError("{}.{} must be a non-empty string".format(prefix, row_field))
        if "provenance" in feed and (
            not isinstance(feed["provenance"], str) or feed["provenance"] not in {"feed", "user"}
        ):
            raise _DnsblGenerationError("{}.provenance must be feed or user".format(prefix))
        if "mode" in feed and (not isinstance(feed["mode"], str) or feed["mode"] not in {"deny", "permit"}):
            raise _DnsblGenerationError("{}.mode must be deny or permit".format(prefix))
        # issue #3648: the Group's "TOP1M Whitelist" box; absent means the box is cleared.
        if "top1m" in feed and not isinstance(feed["top1m"], bool):
            raise _DnsblGenerationError("{}.top1m must be bool".format(prefix))

    for index, feed in enumerate(feeds):
        raw = feed["raw"]
        path = raw if os.path.isabs(raw) else os.path.join(base_dir, raw)
        if not _dnsbl_path_within_base(path, base_dir):
            raise _DnsblGenerationError(
                "DNSBL manifest/v1 feeds[{}].raw resolves outside manifest base: '{}'".format(index, path)
            )
        if not os.path.isfile(path):
            raise _DnsblGenerationError(
                "DNSBL manifest/v1 feeds[{}].raw is missing or not a regular file: '{}'".format(index, path)
            )


def _dnsbl_file_line_reader(base_dir: str, *, fail_closed: bool = False) -> Callable[[str], Iterable[str]]:
    """A file-backed ``line_reader`` for build(): map a feed_row["raw"] reference to
    its raw lines, streamed lazily so peak RAM stays at the dict floor.

    ``raw`` may be an absolute path or a name relative to ``base_dir`` (the directory
    holding the manifest). LF is the only record delimiter and actual CR characters
    are removed from yielded lines. ``fail_closed`` turns any path/open/read failure into
    a generation error for ``dnsbl_build_from_manifest``; direct diagnostic readers retain
    the historical log-and-yield-nothing behavior.
    """

    def reader(raw: str) -> Iterable[str]:
        path = raw if os.path.isabs(raw) else os.path.join(base_dir, raw)
        if not _dnsbl_path_within_base(path, base_dir):
            message = "Refusing DNSBL feed outside base dir: '{}'".format(path)
            sys.stderr.write("[pfBlockerNG]: {}".format(message))
            if fail_closed:
                raise _DnsblGenerationError(message)
            return
        try:
            fh = open(path, "rb", buffering=RELOAD_READ_BYTES)
        except OSError as e:
            message = "Failed to read DNSBL feed '{}': {}".format(path, e)
            sys.stderr.write("[pfBlockerNG]: {}".format(message))
            if fail_closed:
                raise _DnsblGenerationError(message) from e
            return
        try:
            with fh:
                for line in fh:
                    yield line.decode("utf-8", errors="replace").replace("\r", "").rstrip("\n")
        except OSError as e:
            message = "Failed while reading DNSBL feed '{}': {}".format(path, e)
            sys.stderr.write("[pfBlockerNG]: {}".format(message))
            if fail_closed:
                raise _DnsblGenerationError(message) from e

    return reader


def _dnsbl_fixed_top1m_lines(base_dir: str) -> Iterable[str]:
    """Stream the fixed TOP1M sidecar; any source failure aborts the build."""
    path = os.path.join(base_dir, "pfb_py_top1m.txt")
    nofollow = getattr(os, "O_NOFOLLOW", None)
    if not nofollow:
        raise _DnsblGenerationError("TOP1M sidecar cannot be opened without symlink protection: '{}'".format(path))
    try:
        path_stat = os.lstat(path)
        if not stat.S_ISREG(path_stat.st_mode):
            raise _DnsblGenerationError("TOP1M sidecar is not a regular file: '{}'".format(path))
    except OSError as e:
        raise _DnsblGenerationError("TOP1M sidecar unavailable: '{}'".format(path)) from e

    def opener(file_path: str, flags: int) -> int:
        return os.open(file_path, flags | nofollow | getattr(os, "O_NONBLOCK", 0))

    try:
        handle = open(path, "rb", buffering=RELOAD_READ_BYTES, opener=opener)
    except (OSError, UnicodeError) as e:
        raise _DnsblGenerationError("TOP1M sidecar unavailable: '{}'".format(path)) from e

    try:
        with handle:
            opened = os.fstat(handle.fileno())
            if not stat.S_ISREG(opened.st_mode):
                raise _DnsblGenerationError("TOP1M sidecar is not a regular file: '{}'".format(path))
            if (
                path_stat.st_dev,
                path_stat.st_ino,
                path_stat.st_mode,
                path_stat.st_size,
                path_stat.st_mtime_ns,
            ) != (
                opened.st_dev,
                opened.st_ino,
                opened.st_mode,
                opened.st_size,
                opened.st_mtime_ns,
            ):
                raise _DnsblGenerationError("TOP1M sidecar changed before reading: '{}'".format(path))
            expected_digest = hashlib.md5()
            while chunk := os.read(handle.fileno(), 64 * 1024):
                expected_digest.update(chunk)
            os.lseek(handle.fileno(), 0, os.SEEK_SET)
            consumed_digest = hashlib.md5()
            for raw_line in handle:
                if isinstance(raw_line, str):
                    line_bytes = raw_line.encode("utf-8", errors="strict")
                    line = raw_line
                else:
                    line_bytes = raw_line
                    line = raw_line.decode("utf-8", errors="strict")
                consumed_digest.update(line_bytes)
                yield line.strip()
            consumed = os.lseek(handle.fileno(), 0, os.SEEK_CUR)
            finished = os.fstat(handle.fileno())
            final_digest = hashlib.md5()
            os.lseek(handle.fileno(), 0, os.SEEK_SET)
            while chunk := os.read(handle.fileno(), 64 * 1024):
                final_digest.update(chunk)
            pathname = os.lstat(path)
            pathname_regular = stat.S_ISREG(pathname.st_mode)
            pathname_same = pathname_regular and (pathname.st_dev, pathname.st_ino) == (opened.st_dev, opened.st_ino)
            pathname_replaced = pathname_regular and not pathname_same and finished.st_nlink < opened.st_nlink
            fd_metadata_changed = (finished.st_ctime_ns, finished.st_nlink) != (
                opened.st_ctime_ns,
                opened.st_nlink,
            )
            if (
                consumed != finished.st_size
                or (
                    opened.st_dev,
                    opened.st_ino,
                    opened.st_mode,
                    opened.st_size,
                    opened.st_mtime_ns,
                )
                != (
                    finished.st_dev,
                    finished.st_ino,
                    finished.st_mode,
                    finished.st_size,
                    finished.st_mtime_ns,
                )
                or consumed_digest.digest() != expected_digest.digest()
                or final_digest.digest() != expected_digest.digest()
                or not (pathname_same or pathname_replaced)
                or (fd_metadata_changed and not pathname_replaced)
            ):
                raise _DnsblGenerationError("TOP1M sidecar changed while reading: '{}'".format(path))
    except _DnsblGenerationError:
        raise
    except (AttributeError, OSError, UnicodeError, ValueError) as e:
        raise _DnsblGenerationError("TOP1M sidecar read failed: '{}'".format(path)) from e


def _dnsbl_config_from_manifest(manifest: dict[str, Any], base_dir: str) -> dict[str, Any]:
    """Shape the manifest's ``config`` block into the build() config blob.

    The public-suffix oracle is not part of the manifest: a shipped ``dnsbl_psl``
    file (``pfb["pfb_py_psl"]``)
    gated by ``pfb["python_tld_wildcard"]`` or TLD-Allow, mirroring
    ``pfb["pfb_py_hsts"]``/``pfb["python_hsts"]``. A manifest ``config.tld_master`` key (a stale pre-#1255
    shape) is ignored entirely. issue #2371 adds a THIRD gate: either
    ``psl_feed_private_policy`` or ``psl_feed_icann_policy`` != "honor" also
    requires the authority (ABP zones exist independently of Wildcard
    Blocking, #1255). With any gate ON, a missing/corrupt authority raises
    (fail-closed, no silent empty rule set); with all OFF it is never opened.
    ``tld_wildcard_blacklist`` / ``tld_wildcard_exclusion`` / ``user_whitelist`` /
    ``user_unlock`` are passed through as lists. Missing keys
    within the required ``config`` object default empty.
    """
    config = manifest.get("config", {})

    private_policy = str(pfb.get("psl_feed_private_policy", "honor"))
    icann_policy = str(pfb.get("psl_feed_icann_policy", "honor"))
    psl_path = pfb.get("pfb_py_psl", "")
    psl_rules = _load_psl_authority(psl_path, enabled=_psl_authority_enabled())

    # ADR-07: the static-cap flag reaches build() via the ini-derived pfb setting
    # (the cap setting lives in pfb_unbound.ini MAIN, not the manifest); a manifest
    # ``config.regex_cap`` (if present) takes precedence so the build stays a pure
    # function of (manifest+config) in tests that inject it directly.
    regex_cap = bool(config.get("regex_cap", pfb.get("regex_cap", False)))

    return {
        "psl_rules": psl_rules,
        "psl_wildcard_enabled": bool(pfb.get("python_tld_wildcard", False)),
        "psl_include_private": bool(pfb.get("psl_include_private", True)),
        "psl_feed_private_policy": private_policy,
        "psl_feed_icann_policy": icann_policy,
        "tld_wildcard_blacklist": list(config.get("tld_wildcard_blacklist", [])),
        "tld_wildcard_exclusion": list(config.get("tld_wildcard_exclusion", [])),
        "user_whitelist": list(config.get("user_whitelist", [])),
        # ADR-06 (#51): the temporary per-alert unlock set -> band-6 whiteDB allows.
        "user_unlock": list(config.get("user_unlock", [])),
        "regex_cap": regex_cap,
        "builtin_log_flag": config.get("builtin_log_flag", "0"),
    }


def dnsbl_build_from_manifest(manifest_path: str) -> BuildResult | None:
    """Read the per-feed manifest JSON and BUILD the DNSBL structure-set from raw.

    This is the ADR-06 init swap point: a pure ``(manifest+raw) -> BuildResult``
    step (build() mutates no global) that a future zero-downtime reload can run on a
    background thread and atomically swap in. This phase only calls it synchronously
    at init, which puts the result into the first snapshot -- no background/restart-
    free behaviour is added here.

    The manifest carries ``feeds`` (one row per raw feed file) and a ``config`` block.
    ``top1m_enabled`` is taken from ``config["top1m_enabled"]``. Returns ``None`` when
    the manifest is absent or cannot be parsed -- ADR-65: init then leaves
    dataDB/zoneDB/whiteDB EMPTY (no fallback); the open ledger entry is the signal.
    """
    if not os.path.isfile(manifest_path):
        # ADR-65: fail LOUD, never stale-serve -- open (never close-only) so the
        # missing manifest surfaces via the ledger instead of silently doing nothing.
        pfb_py_status_open(
            "dnsbl", manifest_path, "parse", "DNSBL manifest absent: {} -- DNSBL not loaded".format(manifest_path)
        )
        return None

    try:
        with open(manifest_path, encoding="utf-8") as fh:
            manifest = json.load(fh)
    except (OSError, ValueError) as e:
        sys.stderr.write("[pfBlockerNG]: Failed to load DNSBL manifest '{}': {}".format(manifest_path, e))
        pfb_py_status_open(
            "dnsbl", manifest_path, "parse", "Failed to load DNSBL manifest '{}': {}".format(manifest_path, e)
        )
        return None

    try:
        if not isinstance(manifest, dict):
            raise _DnsblGenerationError("DNSBL manifest/v1 root must be an object")
        base_dir = os.path.dirname(os.path.abspath(manifest_path))
        _dnsbl_validate_manifest_raws(manifest, base_dir)
        manifest_config = manifest["config"]
        config = _dnsbl_config_from_manifest(manifest, base_dir)
        top1m_enabled = bool(manifest_config.get("top1m_enabled", False))
        # issue #1841: a manifest still carrying the retired inline TOP1M list predates
        # the sidecar (#1542), which therefore does not exist on that box yet -- read the
        # list the manifest itself ships so an upgrade keeps the DNSBL it had, and warn
        # so the retirement stays visible until the next full update rewrites the manifest.
        legacy_top1m = manifest_config.get("top1m_list")
        if legacy_top1m is not None:
            sys.stderr.write(
                "[pfBlockerNG]: DNSBL manifest '{}' still carries the retired "
                "config.top1m_list -- {} until the next full update rewrites the manifest".format(
                    manifest_path,
                    "reading TOP1M from it" if top1m_enabled else "ignoring it (TOP1M is disabled)",
                )
            )
        if not top1m_enabled:
            top1m_lines: Iterable[str] = ()
        elif legacy_top1m is not None:
            top1m_lines = list(legacy_top1m)
        else:
            top1m_lines = _dnsbl_fixed_top1m_lines(base_dir)
        result = build(
            manifest,
            config,
            line_reader=_dnsbl_file_line_reader(base_dir, fail_closed=True),
            top1m_enabled=top1m_enabled,
            top1m_lines=top1m_lines,
        )
    except Exception as e:
        sys.stderr.write("[pfBlockerNG]: Failed to build DNSBL structures from raw: {}".format(e))
        pfb_py_status_open("dnsbl", manifest_path, "parse", "Failed to build DNSBL structures from raw: {}".format(e))
        return None

    pfb_py_status_close("dnsbl", manifest_path, "parse")
    return result


def dnsbl_emit_count(count_path: str, count: int) -> bool:
    """Write the Python-emitted entry total to ``pfb_py_count``, which
    pfb_update_unbound() reads for the UI.

    ADR-06 redefines ``pfb_py_count`` to the LOADED entry total (len(dataDB)+len(
    zoneDB)); its value legitimately differs from the raw feed line count because
    the lists are no longer dedup/collapse/whitelist-pruned (only a TOP1M-filtered
    Group's exact TOP1M entries are dropped, issue #3648). PHP's old
    subtract-and-compare sync-check no longer applies -- pfb_update_unbound() now
    just reports both numbers for visibility. Returns True on success.
    """
    try:
        with open(count_path, "w", encoding="utf-8") as fh:
            fh.write("{}\n".format(count))
        return True
    except OSError as e:
        sys.stderr.write("[pfBlockerNG]: Failed to write DNSBL count '{}': {}".format(count_path, e))
        return False


def dnsbl_emit_reject_stats(stats_path: str, rejects: RejectTally) -> bool:
    """Write the ADR-48 (issue #789) per-entry reject tally to ``pfb_py_reject_stats``
    as a JSON array of ``{"feed", "group", "shape", "wire_cap"}`` rows (issue #2371
    adds ``"suffix_drop"``/``"suffix_demote"``, present only on a row that actually
    tallied one), one per (feed, group) with a NONZERO bucket -- PHP reads it after a
    DNSBL run and emits the canonical ``stage=entries`` line per nonzero bucket
    (Python never logs the line itself; sinks stay PHP-only). An empty ``rejects``
    still writes ``"[]"`` so PHP can tell "ran, zero rejects" from "no artifact"
    (fresh boot / an old python module that predates this file). Atomic temp +
    ``os.replace`` (mirrors ``_reload_write_applied``): a partial write can never
    leave PHP reading a truncated/corrupt artifact. Returns True on success.
    """
    entries = []
    for (feed, group), counts in sorted(rejects.items()):
        row = {"feed": feed, "group": group, "shape": counts["shape"], "wire_cap": counts["wire_cap"]}
        for bucket in ("suffix_drop", "suffix_demote"):
            if counts.get(bucket):
                row[bucket] = counts[bucket]
        if row["shape"] or row["wire_cap"] or "suffix_drop" in row or "suffix_demote" in row:
            entries.append(row)
    tmp = "{}.tmp".format(stats_path)
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(entries, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, stats_path)
        return True
    except OSError as e:
        sys.stderr.write("[pfBlockerNG]: Failed to write DNSBL reject stats '{}': {}".format(stats_path, e))
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return False


def rebuild_and_swap(build_snapshot: Callable[[], Snapshot | None], *, emit_counts: bool = True) -> bool:
    """ADR-10: the single fail-closed build -> atomic-swap + memo-reset step.

    ``build_snapshot`` is a zero-arg builder that produces a BRAND-NEW ``Snapshot`` off
    the live one (the pure ``build()``/``dnsbl_build_from_manifest()`` layer plus the
    HSTS file load -- it must mutate NO live dict; build-new-then-rebind, never mutate
    the live snapshot's dicts as a swap mechanism). It returns ``None`` (or raises) to
    signal a failed/empty build.

    On SUCCESS (a non-None Snapshot):
      1. atomically rebind the single module ``_snapshot`` ref (one GIL-atomic STORE --
         shared __main__ dict + GIL, so the new snapshot is visible to every query
         worker without a lock on the hot path);
      2. ``decisionDB.clear()`` -- the unified per-name LRU query memo (#67/#70/#72).
         It is otherwise reset only by ``init`` re-creating it, so a no-restart swap
         MUST clear it or ``operate()`` re-serves a STALE block/allow verdict on a cache
         miss (a newly-added name would stay unblocked, a newly-removed name blocked).
         The clear alone is NOT sufficient (issue #1074): a query thread that captured
         the OLD snapshot can memoize its verdict AFTER this clear, so every memo is
         also stamped with its ``Snapshot.gen`` and a reader rejects a foreign-
         generation entry -- the clear remains as eager eviction, the stamp is the
         correctness guard;
      3. drop the four regex prefilter indexes, which hold the lists they were built from
         (best effort: a query still on the old snapshot can store one again);
      4. re-emit ``pfb_py_count`` / ``pfb_py_regex_count`` (the ``DNSBL_Regex`` UI alias)
         from the NEW snapshot so the UI reflects the live lists without a restart --
         skipped when ``emit_counts=False`` (init opts out: it keeps its own existing
         path-specific inline emits to stay byte-identical -- see the call site).

    On FAILURE (builder returns ``None`` or raises): keep the OLD ``_snapshot``, touch
    the decisionDB memo untouched, log, and return
    ``False`` -- fail-closed, mirroring init's ``build_result is not None`` guard. The
    swap NEVER installs an empty/partial set on a build error; the resolver keeps
    serving the last good snapshot (the background reload-watcher relies on exactly
    this so a failed reload is a no-op, not an outage).

    ``init_standard`` calls it SYNCHRONOUSLY (net init behaviour unchanged: the same
    snapshot, a no-op decisionDB clear on the fresh empty cache, and -- with
    ``emit_counts=False`` -- init's own
    unchanged inline count emits). The background reload-watcher thread calls this
    same function with the default ``emit_counts=True``.
    """
    global _snapshot, _block_regex_index, _allow_regex_index, _user_block_regex_index, _user_allow_regex_index

    try:
        new_snapshot = build_snapshot()
    except Exception as e:
        # Fail-closed: a raising build leaves the live snapshot + decision memo intact.
        err = sys.stderr
        if err is not None:
            try:
                err.write("[pfBlockerNG]: DNSBL rebuild failed, keeping current snapshot: {}".format(e))
            except OSError:
                pass
        return False

    if new_snapshot is None:
        # Fail-closed: a None build (absent/unparseable manifest, build error) is a
        # no-op -- the old snapshot keeps serving, no cache is reset.
        return False

    # SUCCESS: install the new snapshot with one GIL-atomic store, then reset the
    # query memo and re-emit the UI counts off the NEW snapshot.
    _snapshot = new_snapshot
    decisionDB.clear()
    # #714 FIX #2: a swap installs a brand-new regex_db/allow_regex_db, so the runtime
    # warn-suppression bookkeeping keyed on pattern NAME must not survive it -- a name
    # reused across reloads (a re-added or edited rule) would otherwise inherit stale
    # suppression from the OLD pattern object. Mirrors the init_standard clear (ADR-07)
    # so a no-restart swap resets the same state a restart would.
    _regex_warned.clear()
    # issue #5499: a prefilter index holds the regex list it was built from, and a list without
    # rules is never scanned, so without this a removed list stays in memory.
    _block_regex_index = _allow_regex_index = _user_block_regex_index = _user_allow_regex_index = None
    # ADR-10: refresh the MASTER DNSBL gate from the new snapshot, parity with init
    # (init sets pfb["python_blacklist"] True when any blocking stratum loaded -- line
    # ~1061). operate() gates ALL DNSBL evaluation on this flag; it is otherwise written
    # only at init, so a swap that loads lists into a previously-empty module (e.g. a
    # regex-ONLY feed when the last init had no lists) would leave the gate False and the
    # newly-swapped lists would never block. Mirror init: enable when the new snapshot has
    # any block/allow stratum. (A python_control runtime disable re-clears it afterwards;
    # a reload that brings lists legitimately re-enables blocking, exactly as init does.)
    if (
        new_snapshot.data_db
        or new_snapshot.zone_db
        or new_snapshot.regex_db
        or new_snapshot.allow_regex_db
        or new_snapshot.user_regex_db
        or new_snapshot.user_allow_regex_db
    ):
        pfb["python_blacklist"] = True
    # Issue #862 (sibling of #860): a swap that NEWLY satisfies _dnsbl_stats_wanted()
    # -- python_blacklist just flipped True above (feeds added post-boot, no Unbound
    # restart) -- must open the stats DB init skipped at boot, or every per-feed and
    # Upstream counter increment silently no-ops until the next restart. Shared with the
    # PFBL-03 control-channel enable path (issue #870); see _open_dnsbl_stats_db_if_wanted().
    _open_dnsbl_stats_db_if_wanted()
    if emit_counts:
        dnsbl_emit_count(pfb["pfb_py_count"], new_snapshot.counts)
        dnsbl_emit_count(pfb["pfb_py_regex_count"], new_snapshot.regex_count)
        # The resident maps, for PHP's pre-flip RAM gate. ``.get()``: unit tests
        # build a bare ``pfb`` without this key.
        resident_count_path = pfb.get("pfb_py_resident_count")
        if resident_count_path:
            dnsbl_emit_count(resident_count_path, _snapshot_resident_entries(new_snapshot))
        # ADR-48 (issue #789): re-emit the reject-stats artifact from the new
        # snapshot on a no-restart swap too, exactly like the UI counts above.
        # ``.get()`` (not a bare index): unit tests build a bare ``pfb`` dict
        # without this key and must not KeyError on an unrelated code path.
        reject_stats_path = pfb.get("pfb_py_reject_stats")
        if reject_stats_path:
            dnsbl_emit_reject_stats(reject_stats_path, new_snapshot.rejects)
    return True


def iter_domain_suffixes(name: str) -> Iterator[str]:
    q = name
    for _ in range(name.count(".") + 1, 0, -1):
        yield q
        q = q.split(".", 1)[-1]


def _zone_entry_for(q_name: str, key: str, entry: dict[str, Any]) -> dict[str, Any] | None:
    """The zone payload at ``key`` that blocks ``q_name`` (issue #3648): a key won by a
    TOP1M-filtered Group yields, for a name TOP1M lists, to the key's best unfiltered entry --
    or blocks nothing when there is none. All filtered zones share one immutable name set.
    issue #4284: a ``.host^`` entry blocks ``key`` itself only through its ``"apex"`` payload,
    the next in rank (``False`` when there is none). That one can be a ``.host^`` or filtered
    too, so it is resolved like the entry."""
    top1m = entry.get("top1m")
    if top1m is not None and _top1m_listed(q_name, top1m):
        # A '.host^' apex payload's fallback can carry a TOP1M filter of its own.
        fallback: dict[str, Any] | None = entry.get("top1m_fallback")
        return None if fallback is None else _zone_entry_for(q_name, key, fallback)
    if key != q_name or "apex" not in entry:
        return entry
    apex = entry["apex"]
    return _zone_entry_for(q_name, key, apex) if apex else None


def find_zone_match(q_name: str, zone_db: dict[str, Any]) -> tuple[str, dict] | tuple[None, None]:
    for q in iter_domain_suffixes(q_name):
        entry = zone_db.get(q)
        if entry is not None:
            entry = _zone_entry_for(q_name, q, entry)
            if entry is not None:
                return q, entry
    return None, None


def find_noaaaa_wildcard_parent(q_name: str, noaaaa_db: dict[str, Any]) -> str | None:
    q = q_name.split(".", 1)[-1]
    for _ in range(q.count(".") + 1, 0, -1):  # to the last label: a row can be '.lan' (issue #4094)
        if noaaaa_db.get(q):
            return q
        q = q.split(".", 1)[-1]
    return None


def _white_entry_wildcard(entry: Any) -> bool:
    """Wildcard flag of a whiteDB value, tolerant of both shapes.

    ADR-07 widens whiteDB values from a bare ``bool`` (wildcard?) to
    ``{"wildcard": bool, "important": bool}``. Existing callers/tests still seed bare
    bools (e.g. ``add_white`` and the retained ADR-06 oracle), so the matcher accepts
    either: a dict reads ``["wildcard"]``; a bare bool IS the wildcard flag.
    """
    if isinstance(entry, dict):
        return bool(entry.get("wildcard", False))
    return bool(entry)


def _white_entry_important(entry: Any) -> bool:
    """Sovereignty flag of a whiteDB value (ADR-07). Bare-bool legacy entries are
    treated as not-important (False); only the new dict shape can carry it. Consulted
    solely by the numeric 6-band branch (unreachable while important_rules is False)."""
    if isinstance(entry, dict):
        return bool(entry.get("important", False))
    return False


def _white_entry_band(entry: Any) -> int:
    """Numeric band of a whiteDB value (ADR-07). A dict entry carries an explicit
    ``band`` (feed allow 2/4, user allow 6); else it is derived from ``important``
    (an important entry is a user allow -> band 6, a bare-bool/legacy feed allow ->
    band 2). Consulted only by the numeric 6-band branch."""
    if isinstance(entry, dict):
        band = entry.get("band")
        if isinstance(band, int):
            return band
        return PRIO_USER_ALLOW if entry.get("important", False) else PRIO_FEED_ALLOW
    return PRIO_FEED_ALLOW


def _white_entry_www_band(entry: Any) -> int:
    """Band with which a whiteDB value allows ``www.<key>`` (issue #5326): its ``www_band`` when
    set (0 = not at all), else its own band -- a whitelist line or unlock covers both names."""
    if isinstance(entry, dict):
        www_band = entry.get("www_band")
        if isinstance(www_band, int):
            return www_band
    return _white_entry_band(entry)


def _white_entry_cover_band(entry: Any) -> int:
    """Band this entry gives names below its key (issue #5920).

    A wildcard entry covers them at its own band. A non-wildcard entry covers them only at
    ``wildcard_band`` (the best weaker wildcard allow of that same key), else not at all.
    """
    if _white_entry_wildcard(entry):
        return _white_entry_band(entry)
    if isinstance(entry, dict):
        cover = entry.get("wildcard_band")
        if isinstance(cover, int):
            return cover
    return 0


def _white_note_cover(entry: dict[str, Any], cover: int) -> None:
    """Remember ``cover`` as the best weaker wildcard band. No-op for 0 or a wildcard entry."""
    if cover <= 0 or _white_entry_wildcard(entry):
        return
    prev = entry.get("wildcard_band")
    if isinstance(prev, int) and prev >= cover:
        return
    entry["wildcard_band"] = cover


def _white_widen_entry(existing: Any, new: Any) -> dict[str, Any]:
    """User-allow collision merge: broadest wildcard, any important, max band.

    Drops feed ``index``; permit/ABP insert paths keep their own band-monotonic merge.
    """
    return {
        "wildcard": _white_entry_wildcard(existing) or _white_entry_wildcard(new),
        "important": _white_entry_important(existing) or _white_entry_important(new),
        "band": max(_white_entry_band(existing), _white_entry_band(new)),
    }


def whitelist_lookup_domain(name: str, white_db: dict[str, Any], tld_seg: int) -> tuple[bool, bool]:
    """Resolve a whitelist hit to ``(matched, important)``.

    Same match algorithm as the historical ``whitelist_check_domain`` (exact, then
    ``www.``-strip, then a parent-suffix walk gated by ``tld_seg`` that only honours
    WILDCARD entries), but also returns the matched entry's ``important`` flag so the
    numeric 6-band resolution can place a user allow in band 6. The ``www.``-strip
    skips an entry whose allows do not cover ``www.<key>`` (an exact ``@@/^host$/`` fold).
    """
    entry = white_db.get(name)
    if entry is not None:
        return True, _white_entry_important(entry)
    if name.startswith("www."):
        entry = white_db.get(name[4:])
        if entry is not None and _white_entry_www_band(entry) > 0:
            return True, _white_entry_important(entry)
    q = name.split(".", 1)[-1]
    for x in range(q.count(".") + 1, 0, -1):
        if x >= tld_seg:
            entry = white_db.get(q)
            if entry is not None and _white_entry_wildcard(entry):
                return True, _white_entry_important(entry)
        q = q.split(".", 1)[-1]
    return False, False


def whitelist_check_domain(name: str, white_db: dict[str, Any], tld_seg: int) -> bool:
    matched, _ = whitelist_lookup_domain(name, white_db, tld_seg)
    return matched


def resolve_feed_group(index: Any, feed_group_index_db: dict[int, Any]) -> tuple[Any, Any]:
    feedGroup = feed_group_index_db.get(index)
    if feedGroup is not None:
        return feedGroup["feed"], feedGroup["group"]
    return "Unknown", "Unknown"


def hsts_check_domain(
    name: str,
    hsts_db: dict[str, Any],
    hsts_tlds: tuple[str, ...] | list[str],
    tld: str,
) -> tuple[bool, str]:
    if tld in hsts_tlds:
        return True, "HSTS_TLD"
    q = name
    # issue #713: this walk must check EVERY parent suffix (stride -1) -- a stride of
    # -2 skips every other suffix level, so a name whose HSTS parent sits at a skipped
    # level would fall through to "Python" (VIP block) instead of "HSTS" (NULL block),
    # serving the block page over the wrong cert for an HSTS-preloaded parent.
    for _ in range(q.count(".") + 1, 0, -1):
        if hsts_db.get(q) is not None:
            return True, "HSTS"
        q = q.split(".", 1)[-1]
    return False, "Python"


@dataclass(slots=True)
class DnsblDecision:
    is_found: bool
    in_whitelist: bool
    in_hsts: bool
    null_blocking: bool
    # issue #31: NXDOMAIN block shape (log_type "3"/"4"). Distinct from null_blocking
    # (0.0.0.0/::) and VIP -- operate() returns a bare NXDOMAIN rcode with no answer
    # records, so HSTS's null-override is irrelevant (no TLS handshake to guard).
    nxdomain: bool
    log_type: Any
    b_type: str
    p_type: str
    feed: Any
    group: Any
    b_eval: str
    # ADR-08: a Confusable-mode ALERT (suspicious/flagged, or malicious with
    # block disabled) does NOT block -- the name resolves (is_found stays False) -- but
    # the anomaly must be surfaced. When an alert fired this carries its
    # (feed, group, b_eval) so operate() emits a dnsbl.log line in the same shape as a
    # block; None means no IDN alert. Default None so a block/allow verdict (and every
    # pre-ADR construction site) is unchanged.
    idn_alert: Any = None
    group_owner: str = ""
    group_origin: str = ""


class _Unset:
    # Sentinel: a Decision axis has not been evaluated yet for this name -- distinct
    # from an evaluated allow/no-match (dnsbl.is_found False / noaaaa False /
    # safesearch None). One shared immutable instance, UNSET, below.
    __slots__ = ()


UNSET: Any = _Unset()


@dataclass(slots=True)
class Decision:
    # The single per-domain verdict across every axis operate() decides. Each axis is
    # filled lazily (its check runs at a different point in operate(): noAAAA + SafeSearch
    # pre-resolution on q_name_original, DNSBL post-resolution on the chain) and cached
    # in decisionDB, so repeat queries skip re-evaluation. This replaces the separate
    # dnsblDB/excludeDB (Stage 1) AND excludeAAAADB/excludeSS/noAAAADB-memo (Stage 2).
    dnsbl: Any = UNSET  # DnsblDecision once the DNSBL stratum evaluated the name
    noaaaa: Any = UNSET  # bool (AAAA-only): True = block, False = allow
    safesearch: Any = UNSET  # matched safeSearchDB {A,AAAA} entry, or None = no match
    # issue #1074: Snapshot.gen this Decision was computed against. 0 (no real
    # generation) never matches, so an unstamped entry always reads as stale.
    snap_gen: int = 0


def _decision_for(name: str, snap_gen: int) -> Decision:
    # Get-or-create the one Decision entry for a name; axes are filled in by the caller.
    # issue #1074: a memo is only valid for the generation that produced it -- a
    # foreign-generation entry is replaced, never extended.
    dec = decisionDB.get(name)
    if dec is not None and dec.snap_gen > snap_gen:
        # An older-generation straggler neither evicts the newer entry nor extends it:
        # it writes into a throwaway Decision no reader will ever see (gen advances
        # monotonically, so its verdict can never become current again).
        return Decision(snap_gen=snap_gen)
    if dec is None or dec.snap_gen != snap_gen:
        dec = Decision(snap_gen=snap_gen)
        decisionDB[name] = dec
    return dec


def _dnsbl_memo(name: str, snap_gen: int) -> Any:
    # The name's memoized DnsblDecision, or UNSET.
    # issue #1074: a foreign-generation memo is stale -- a thread racing
    # rebuild_and_swap's clear() can re-insert an old-snapshot verdict after
    # the swap, so the stamp, not mere presence, decides validity.
    dec = decisionDB.get(name)
    return dec.dnsbl if dec is not None and dec.snap_gen == snap_gen else UNSET


# Decision-cache size when none is configured; also the bound for a maximum of 0 or below (issue #4607).
_DECISIONDB_MAX_DEFAULT = 10000


class _LruCache:
    # Bounded, LRU-evicting, dict-compatible store for decisionDB. Recency is bumped on
    # both get and set, so frequently-queried names stay resident while the
    # least-recently-used entry is evicted once maxsize is exceeded (maxsize <= 0 ->
    # _DECISIONDB_MAX_DEFAULT; never unbounded). Mutating and recency operations are serialized
    # by a per-instance lock: operate() runs on several Unbound worker threads and a
    # get()+move_to_end() is compound (a lock-free version races -> KeyError / over-evict).
    # The lock is uncontended (the GIL already serializes Python), so the cost is a few
    # brief acquires per query.
    def __init__(self, maxsize: int = 0) -> None:
        self.maxsize = maxsize
        self._d: OrderedDict[str, Any] = OrderedDict()
        self._lock: Any = threading.Lock() if pfb.get("mod_threading") else nullcontext()

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            if key in self._d:
                self._d.move_to_end(key)
                return self._d[key]
            return default

    def __getitem__(self, key: str) -> Any:
        with self._lock:
            self._d.move_to_end(key)
            return self._d[key]

    def __setitem__(self, key: str, value: Any) -> None:
        with self._lock:
            self._d[key] = value
            self._d.move_to_end(key)
            if len(self._d) > (self.maxsize if self.maxsize > 0 else _DECISIONDB_MAX_DEFAULT):
                self._d.popitem(last=False)

    def __contains__(self, key: str) -> bool:
        with self._lock:
            return key in self._d

    def __delitem__(self, key: str) -> None:
        with self._lock:
            del self._d[key]

    def __len__(self) -> int:
        with self._lock:
            return len(self._d)

    def clear(self) -> None:
        with self._lock:
            self._d.clear()


# ADR-07: the 6-band precedence scale (ADR.md SS2). Highest wins;
# a block wins iff block_prio > allow_prio (no ties: block in {1,3,5}, allow in {2,4,6}).
#   6 user allow   5 user block   4 feed allow+important
#   3 feed block+important   2 feed allow (@@)   1 feed block (||)
# The numeric resolution engages whenever important_rules is True: a feed @@ allow
# (reconcile, ~line 4095), a feed regex, a loaded user regex, or a permit-feed allow insertion (ADR-31 §2.2.3,
# permit_allow_inserted in build()). Otherwise the fast path runs (any whiteDB hit
# overrides any block). Band 5 is the user's own block (Custom List, Regex List,
# TLD Blacklist, TLD Allow, IDN Always, and a name Confusable blocks).
# A feed block stays band 1, or 3 with $important.
PRIO_FEED_BLOCK = 1
PRIO_FEED_ALLOW = 2
PRIO_FEED_BLOCK_IMPORTANT = 3
PRIO_FEED_ALLOW_IMPORTANT = 4
PRIO_USER_BLOCK = 5
PRIO_USER_ALLOW = 6


def _block_priority(important: bool, *, user: bool = False) -> int:
    """Band of a matched BLOCK. ``user`` is reserved for a later provenance-tagging
    phase; production blocks are feed-sourced today (band 1, or 3 with $important)."""
    if user:
        return PRIO_USER_BLOCK
    return PRIO_FEED_BLOCK_IMPORTANT if important else PRIO_FEED_BLOCK


def _allow_priority(important: bool, *, user: bool = False) -> int:
    """Band of a matched ALLOW. A user allow (whiteDB ``important`` entry / settings
    whitelist) is band 6; a feed allow (@@/allow-regex) is band 2, or 4 with
    $important."""
    if user:
        return PRIO_USER_ALLOW
    return PRIO_FEED_ALLOW_IMPORTANT if important else PRIO_FEED_ALLOW


def _block_entry_band(entry: dict[str, Any]) -> int:
    """Numeric band of a block payload (dataDB / zoneDB / regexDB value): its ``band``
    (ABP feed/user block, 1/3/5)."""
    band: int = entry["band"]
    return band


def _best_block_regex(
    regex_db: dict[str, Any],
    candidates: Iterable[str],
    q_name: str,
    scan: _RegexScan,
    best: int,
    best_meta: dict[str, Any] | None,
) -> tuple[int, dict[str, Any] | None]:
    """Fold the matching rules among ``candidates`` of one block-regex list into
    ``(best, best_meta)``: a rule replaces the holder only with a strictly higher band."""
    for key in candidates:
        rule = regex_db[key]
        if scan.search(key, rule, q_name):
            band = _block_entry_band(rule)
            if band > best:
                best, best_meta = band, {"kind": "regex", "key": key, "entry": rule}
    scan.report()
    return best, best_meta


def _best_allow_regex(
    allow_regex_db: dict[str, Any], candidates: Iterable[str], q_name: str, scan: _RegexScan, best: int
) -> int:
    """The highest allow band among the matching rules of ``candidates`` of one allow-regex
    list and ``best``."""
    for key in candidates:
        rule = allow_regex_db[key]
        if scan.search(key, rule, q_name):
            best = max(best, rule["band"])
    scan.report()
    return best


def _scan_block_band(
    q_name: str,
    cfg: dict[str, Any],
    data_db: dict[str, Any],
    zone_db: dict[str, Any],
    regex_db: dict[str, Any],
    user_regex_db: dict[str, Any],
) -> tuple[int, dict[str, Any] | None]:
    """Highest block band that matches ``q_name`` across dataDB (exact), zoneDB (the
    suffix walk) and the block-regex DBs (the user list, then the feed list), AND the
    winning entry that carries it.

    Returns ``(best_band, best_meta)``: ``best_band`` is the max matching band (0 if
    none match), and ``best_meta`` describes the entry whose band IS that max so the
    caller can RE-ATTRIBUTE feed/group/log_type/b_type/b_eval to the rule that
    actually won (issue #47). Returning only the band lost that identity, so a
    higher-band rule decided correctly but the response was shaped/reported from the
    first-discovered entry. ``best_meta`` is one of:

    * ``{"kind": "data", "entry": <payload>}`` -> b_type "DNSBL", b_eval q_name
    * ``{"kind": "zone", "entry": <payload>, "matched": <suffix>}`` -> b_type "TLD"
    * ``{"kind": "regex", "key": <name>}`` -> feed=key, group "DNSBL_Regex"

    ``None`` when nothing matched. The numeric 6-band resolution takes the max block
    band (decide() semantics) -- the fast-path discovery short-circuits on the first
    hit, which is wrong for the max. On a tie the first scanned kind (data -> zone ->
    regex) holds best_meta -- the user regex list before the feed one -- but the caller only
    re-attributes when this band strictly exceeds the discovered one, so a tie never disturbs
    the discovered attribution."""
    best = 0
    best_meta: dict[str, Any] | None = None
    if cfg.get("dataDB"):
        entry = data_db.get(q_name)
        if entry is not None:
            band = _block_entry_band(entry)
            if band > best:
                best, best_meta = band, {"kind": "data", "entry": entry}
    if cfg.get("zoneDB"):
        for q in iter_domain_suffixes(q_name):
            entry = zone_db.get(q)
            if entry is not None:
                entry = _zone_entry_for(q_name, q, entry)
                if entry is not None:
                    band = _block_entry_band(entry)
                    if band > best:
                        best, best_meta = band, {"kind": "zone", "entry": entry, "matched": q}
    if q_name:
        # Literal-prefilter: build (or reuse) a first-char bucket index so only rules
        # whose required literal substring is present in the query reach re.search.
        # A necessary-condition guard -- a rule whose literal is absent cannot match,
        # so skipping its re.search changes no decision.  Rules with no extractable
        # literal (pure alternation, complex anchors) are always-run.  The full
        # re.search still runs on the ORIGINAL q_name (not the lowercased form used
        # for the membership test), so case handling is unchanged.  The slow-match
        # warning is unaffected: a slow rule is still timed on the queries where it
        # actually runs.
        global _block_regex_index, _user_block_regex_index
        # Time each match (ADR-07): a rule over the warn ceiling logs once, a list over it in
        # total logs once, the same policy as the fast-path discovery scan; no rule is removed
        # from the live DBs.
        warn_ms = cfg.get("regex_warn_ms", REGEX_WARN_MS_DEFAULT)
        if cfg["userRegexDB"]:
            _user_block_regex_index, candidates = _regex_candidates(_user_block_regex_index, user_regex_db, q_name)
            best, best_meta = _best_block_regex(
                user_regex_db, candidates, q_name, _RegexScan("DNSBL_Regex", warn_ms, user=True), best, best_meta
            )
        if cfg["regexDB"]:
            _block_regex_index, candidates = _regex_candidates(_block_regex_index, regex_db, q_name)
            best, best_meta = _best_block_regex(
                regex_db, candidates, q_name, _RegexScan("DNSBL_Regex", warn_ms), best, best_meta
            )
    return best, best_meta


def _scan_allow_regex_band(
    q_name: str,
    allow_regex_db: dict[str, Any],
    user_allow_regex_db: dict[str, Any],
    warn_ms: float = REGEX_WARN_MS_DEFAULT,
) -> int:
    """Highest allow band over the allow-regex (@@/re/) entries -- the user list, then the feed
    list -- that match ``q_name``; 0 if none match. Every value is a {"re", "important",
    "band"} payload. TIMES each match (ADR-07): over the warn ceiling logs once, and so does a
    list over it in total; no rule is ever removed from the live allow-regex DBs."""
    if not q_name:
        return 0
    # Literal-prefilter: same necessary-condition guard as _scan_block_band (see
    # that function's comment).  Separate cache slots keyed to each list's dict identity.
    global _allow_regex_index, _user_allow_regex_index
    best = 0
    if user_allow_regex_db:
        _user_allow_regex_index, candidates = _regex_candidates(_user_allow_regex_index, user_allow_regex_db, q_name)
        best = _best_allow_regex(
            user_allow_regex_db, candidates, q_name, _RegexScan("DNSBL_AllowRegex", warn_ms, user=True), best
        )
    if allow_regex_db:
        _allow_regex_index, candidates = _regex_candidates(_allow_regex_index, allow_regex_db, q_name)
        best = _best_allow_regex(allow_regex_db, candidates, q_name, _RegexScan("DNSBL_AllowRegex", warn_ms), best)
    return best


def whitelist_lookup_band(name: str, white_db: dict[str, Any], tld_seg: int) -> int:
    """Highest whiteDB allow band that matches ``name`` (exact, ``www.``-strip at the key's
    ``www_band``, then the suffix walk gated by ``tld_seg``); 0 if no whitelist entry matches.
    The walk uses a wildcard entry's own band, or ``wildcard_band`` on an exact entry (issue #5920).
    A user whitelist entry is band 6; a feed @@/reduced-allow entry carries
    its reconciled band (2 or 4). All matching entries compete, so an exact feed
    allow cannot hide a higher-band user wildcard (#3648)."""
    best = 0
    entry = white_db.get(name)
    if entry is not None:
        best = _white_entry_band(entry)
        if best == PRIO_USER_ALLOW:
            return best
    if name.startswith("www."):
        entry = white_db.get(name[4:])
        if entry is not None:
            best = max(best, _white_entry_www_band(entry))
            if best == PRIO_USER_ALLOW:
                return best
    q = name.split(".", 1)[-1]
    for x in range(q.count(".") + 1, 0, -1):
        if x >= tld_seg:
            entry = white_db.get(q)
            if entry is not None:
                best = max(best, _white_entry_cover_band(entry))
        q = q.split(".", 1)[-1]
    return best


def _first_regex_match(regex_db: dict[str, Any], q_name: str, scan: _RegexScan) -> tuple[str, Any] | None:
    """The first rule of one block-regex list that matches ``q_name`` as ``(name, payload)``,
    or ``None``. The pass is timed through ``scan`` and reports what it timed even when it
    stops on the match."""
    found = None
    for key, rule in regex_db.items():
        if scan.search(key, rule, q_name):
            found = (key, rule)
            break
    scan.report()
    return found


def _resolve_numeric_allow(
    q_name: str,
    q_name_original: str,
    is_cname: bool,
    cfg: dict[str, Any],
    white_db: dict[str, Any],
    allow_regex_db: dict[str, Any],
    user_allow_regex_db: dict[str, Any],
    block_band: int,
) -> bool:
    """Numeric 6-band resolution (ADR.md SS2): return True iff an ALLOW overrides the
    matched BLOCK (i.e. the name resolves) -- mapped onto ``in_whitelist`` so the
    downstream hsts/null-blocking logic is shared with the fast path.

    A block always matched here (the caller gates on ``is_found``); ``block_band`` is
    its highest matching band (computed by the caller over data/zone/user + feed block-regex).
    Blocked iff ``block_band > allow_band``; with no allow match ``allow_band`` is 0
    so the block stands. Engaged only when ``important_rules`` is True (an ABP
    $important / feed @@ / feed regex / user regex was loaded); proven against the 6-band precedence
    table by synthetic-payload unit tests and the production ABP equivalence tests.
    """
    allow_band = 0
    names = [q_name] + ([q_name_original] if is_cname else [])
    if cfg["whiteDB"]:
        for n in names:
            allow_band = max(allow_band, whitelist_lookup_band(n, white_db, cfg["python_tld_seg"]))

    if cfg["userAllowRegexDB"] or cfg["allowRegexDB"]:
        warn_ms = cfg.get("regex_warn_ms", REGEX_WARN_MS_DEFAULT)
        for n in names:
            allow_band = max(
                allow_band,
                _scan_allow_regex_band(n, allow_regex_db, user_allow_regex_db, warn_ms),
            )
            if allow_band >= block_band:
                break

    return allow_band >= block_band


def _psl_normalize_query(name: str) -> list[str]:
    """Lenient label normalization for LIVE QUERY names (the TLD-Allow check).

    Rules are strictly validated at parse time; queries are whatever the
    resolver was actually asked -- underscore service labels (``_dmarc.*``,
    ``_sip._tcp.*``, ``_acme-challenge.*``) are legitimate DNS names whose
    suffix must still be judged. Lowercase each label, best-effort IDNA for
    non-ASCII; a label the codec refuses stays lowercased raw and simply never
    matches a (strictly validated) rule label. Only structural emptiness raises.
    """
    labels = name.split(".")
    if not name or any(not label for label in labels):
        raise ValueError("invalid DNS name")
    normalized: list[str] = []
    for label in labels:
        if label.isascii():
            normalized.append(label.lower())
            continue
        try:
            normalized.append(label.encode("idna").decode("ascii").lower())
        except UnicodeError:
            normalized.append(label.lower())
    return normalized


def _tld_allow_blocks(
    q_name: str,
    tld: str,
    cfg: dict[str, Any],
    containers: dict[str, Any],
) -> bool:
    """Return whether PSL-aware TLD-Allow should create its synthetic block."""
    if not cfg.get("tld_allow"):
        return False
    selected = cfg.get("tld_allow_list") or containers.get("tld_allow_roots", ())
    roots = _selected_tld_roots(selected)
    if not roots or not tld:
        return False
    # The allow toggle stands alone: PRIVATE recognition (psl_include_private)
    # gates wildcard CLASSIFICATION only, never TLD-Allow precision.
    allow_private = bool(containers.get("psl_allow_private", cfg.get("psl_allow_private", False)))
    rules = containers.get("psl_rules", cfg.get("psl_rules", PslRules()))
    try:
        labels = _psl_normalize_query(q_name.rstrip("."))
    except (AttributeError, TypeError, ValueError):
        # Structurally invalid names cannot be matched safely; fail closed.
        return True
    icann_suffix, public_suffix = _psl_prevailing(labels, *rules.index())
    suffix_roots = {
        icann_suffix,
        public_suffix,
        icann_suffix.rsplit(".", 1)[-1],
        public_suffix.rsplit(".", 1)[-1],
    }
    if suffix_roots.intersection(roots):
        return False
    if allow_private and len(public_suffix.split(".")) > len(icann_suffix.split(".")):
        return False
    return True


def _cfg_idn_mode(cfg: dict[str, Any]) -> IdnMode:
    # ADR-08: the IDN feed. ``idn_mode`` is the three-valued selector (IdnMode enum
    # internally); derive it from the legacy cfg["python_idn"] when a cfg predates the
    # key (legacy callers/tests still pass only python_idn -- True->All-IDN).  The
    # explicit None check is REQUIRED: IdnMode.Off is truthy so an ``or`` idiom would
    # ignore a stored Off (ADR-28 landmine fix).
    _raw = cfg.get("idn_mode")
    if isinstance(_raw, IdnMode):
        idn_mode = _raw
    elif isinstance(_raw, str) and _raw in (IDN_MODE_OFF, IDN_MODE_ALL, IDN_MODE_CONFUSABLE):
        idn_mode = IdnMode(_raw)
    else:
        # None (key absent) or unrecognised string -> legacy fallback preserving
        # the pre-ADR-08 behaviour (python_idn=True -> All-IDN, False -> Off).
        idn_mode = idn_mode_from_legacy(cfg.get("python_idn", False))
    return idn_mode


@dataclass(frozen=True, slots=True)
class _BuiltinRule:
    """What one of the user's built-in checks says about a name.

    ``shown`` is the log text Confusable makes of the name; the other checks log the name itself.
    ``blocks`` is False for a name Confusable only reports.
    """

    feed: str
    group: str
    shown: str | None = None
    blocks: bool = True


def _user_builtin_rule(
    q_name: str,
    tld: str,
    cfg: dict[str, Any],
    containers: dict[str, Any],
    idn_mode: IdnMode,
) -> _BuiltinRule | None:
    """The first of TLD Allow, IDN Always and IDN Confusable that matches the name, else None."""
    if q_name not in (cfg["dnsbl_ipv4"], cfg["dnsbl_ipv6"]) and _tld_allow_blocks(q_name, tld, cfg, containers):
        return _BuiltinRule("TLD_Allow", "DNSBL_TLD_Allow")
    # All-IDN blocks an xn-- query. Confusable is decided below; Off does neither.
    if idn_mode_decision(q_name, idn_mode):
        return _BuiltinRule("IDN", "DNSBL_IDN")
    if idn_mode is not IdnMode.Confusable:
        return None
    action, verdict = idn_confusable_action(
        q_name,
        block_malicious=cfg.get("python_idn_block_malicious", True),
        escalate_suspicious=cfg.get("python_idn_escalate_suspicious", False),
    )
    if action == IDN_ACT_NONE or verdict is None:
        return None
    if verdict.severity == SEV_MALICIOUS:
        feed, group = IDN_FEED_MALICIOUS, IDN_GROUP_MALICIOUS
    else:
        feed, group = IDN_FEED_SUSPECT, IDN_GROUP_SUSPECT
    return _BuiltinRule(feed, group, _idn_dual_form(verdict), blocks=action == IDN_ACT_BLOCK)


def evaluate_domain(
    q_name: str,
    q_name_original: str,
    tld: str,
    is_cname: bool,
    cfg: dict[str, Any],
    containers: dict[str, Any],
) -> DnsblDecision:
    is_found = False
    log_type: Any = False
    in_whitelist = False
    in_hsts = False
    null_blocking = True
    nxdomain = False
    b_type = "Python"
    p_type = "Python"
    feed: Any = "Unknown"
    group: Any = "Unknown"
    group_owner = ""
    group_origin = ""
    b_eval = ""
    # ADR-08: a Confusable-mode ALERT (non-blocking) records its attribution here
    # so operate() can log it while the name still resolves; None on the common path.
    idn_alert: Any = None
    # The dual-form description of a Confusable BLOCK (xn-- [decoded] script), captured in
    # the IDN branch and written into b_eval AFTER the generic "b_eval = q_name" below, so
    # the log line is actionable instead of the bare A-label.
    idn_block_b_eval: str | None = None

    # ``block_band`` carries the discovered block's numeric band (1-5) into the numeric
    # resolution below; it stays at the feed-block default on the fast path. The fast
    # path never reads it (the historical "allow overrides block" early-exit).
    block_band = 0

    data_db: dict[str, Any] = containers["dataDB"]
    zone_db: dict[str, Any] = containers["zoneDB"]
    white_db: dict[str, Any] = containers["whiteDB"]
    regex_db: dict[str, Any] = containers["regexDB"]
    allow_regex_db: dict[str, Any] = containers["allowRegexDB"]
    user_regex_db: dict[str, Any] = containers["userRegexDB"]
    user_allow_regex_db: dict[str, Any] = containers["userAllowRegexDB"]
    feed_group_index_db: dict[int, Any] = containers["feedGroupIndexDB"]
    hsts_db: dict[str, Any] = containers["hstsDB"]

    # STEP A/B/C strata (ADR.md SS2): user-allow / user-block / feed rules. Provenance
    # is not tagged on loaded entries yet, so today's discovery is structurally the
    # feed stratum -- data (exact) -> zone (wildcard) -> tld-allow -> idn -> block-regex.
    if cfg["python_blocking"]:
        if cfg["dataDB"]:
            data_entry = data_db.get(q_name)
            if data_entry is not None:
                is_found = True
                log_type = data_entry["log"]
                feed, group = resolve_feed_group(data_entry["index"], feed_group_index_db)
                group_owner, group_origin = group, "custom"
                b_type = "DNSBL"
                b_eval = q_name
                block_band = _block_entry_band(data_entry)

        if not is_found and cfg["zoneDB"]:
            matched_q, zone_entry = find_zone_match(q_name, zone_db)
            if matched_q is not None and zone_entry is not None:
                is_found = True
                log_type = zone_entry["log"]
                feed, group = resolve_feed_group(zone_entry["index"], feed_group_index_db)
                group_owner = zone_entry.get("group_owner", group)
                group_origin = zone_entry.get("group_origin", "custom")
                b_type = "TLD"
                b_eval = matched_q
                block_band = _block_entry_band(zone_entry)

    listed = is_found
    idn_mode = cfg.get("idn_mode")
    if not isinstance(idn_mode, IdnMode):
        idn_mode = _cfg_idn_mode(cfg)
    if not is_found:
        builtin = _user_builtin_rule(q_name, tld, cfg, containers, idn_mode)
        if builtin is not None and builtin.blocks:
            is_found = True
            feed, group = builtin.feed, builtin.group
            group_owner, group_origin = group, "builtin"
            # User-block band. Band 0 would let every allow win
            # (_resolve_numeric_allow: blocked iff block_band > allow_band).
            block_band = PRIO_USER_BLOCK
            idn_block_b_eval = builtin.shown
        elif builtin is not None:
            # The name still resolves. operate() logs the alert in the block-line shape.
            idn_alert = (builtin.feed, builtin.group, builtin.shown)

        if not is_found and q_name:
            # User block-regex first, then the feed list. Each match is TIMED (per-thread CPU);
            # a pattern over the warn ceiling logs once, and so does a list over it in total.
            # Every admitted rule has a static bound on its work, so a slow measurement is
            # reported and never acted on: no rule is removed from the live DB.
            warn_ms = cfg.get("regex_warn_ms", REGEX_WARN_MS_DEFAULT)
            # Every list value is a {"re", "important", "band"} payload (feed or Custom_List
            # block-regex, or a MAIN regex_list row).
            for regex_list, loaded, is_user in (
                (user_regex_db, cfg["userRegexDB"], True),
                (regex_db, cfg["regexDB"], False),
            ):
                if not loaded:
                    continue
                hit = _first_regex_match(regex_list, q_name, _RegexScan("DNSBL_Regex", warn_ms, user=is_user))
                if hit is not None:
                    is_found = True
                    feed = hit[0]
                    group = "DNSBL_Regex"
                    block_band = _block_entry_band(hit[1])
                    group_owner = hit[1].get("group_owner", "")
                    group_origin = hit[1].get("group_origin", "")
                    break

        if is_found:
            b_eval = q_name
            log_type = cfg.get("builtin_log_flag", "0")  # issue #3291: built-ins inherit the global mechanism
            # ADR-08: a Confusable BLOCK reports the dual-form (xn-- [decoded] script)
            # instead of the bare A-label, so the dnsbl.log line / alerts page are
            # actionable. Only set on the homoglyph block path; the All-IDN feed and every
            # other stratum keep b_eval = q_name untouched. A CNAME target's block keeps its
            # name (issue #5302): the Alerts page acts on b_eval of a _CNAME row.
            if idn_block_b_eval is not None and not is_cname:
                b_eval = idn_block_b_eval

    # Resolution stratum. FAST PATH (important_rules False): the historical "a block is
    # found, then an allow overrides it" -- whiteDB checked as a plain override,
    # byte-for-byte the pre-ABP matcher; this is the path when no ABP @@/regex/$important
    # is loaded. The numeric 6-band resolution is the important_rules==True branch -- it
    # IS reached in production once an ABP feed (or user regex / Custom_List) loads a
    # feed @@ / $important / feed-regex (ADR-07 wired it; not just synthetic tests).
    if is_found:
        if not cfg.get("important_rules", False):
            if cfg["whiteDB"]:
                names = [q_name] + ([q_name_original] if is_cname else [])
                in_whitelist = any(whitelist_check_domain(n, white_db, cfg["python_tld_seg"]) for n in names)
        else:
            # NUMERIC 6-band path (an ABP $important / feed @@ / feed regex / user regex is loaded).
            # decide() resolves by the HIGHEST matching block band vs the highest
            # matching allow band, so augment the first-discovered block's band with a
            # full scan over every matching block (data/zone-suffix/block-regex) -- the
            # discovery above short-circuits on the first hit (right for metadata, but
            # the resolution needs the max band). When a STRICTLY higher band wins,
            # re-attribute feed/group/log_type/b_type/b_eval to that entry (issue #47):
            # the band decides priority, but reporting AND the response shape (log_type
            # -> null_blocking below) must follow the rule that actually won, not the
            # first discovered. A tie keeps the discovered attribution (block bands are
            # distinct odds, so a tie is the same entry / same priority).
            scan_band, scan_meta = _scan_block_band(
                q_name, cfg, data_db, zone_db, regex_db, user_regex_db=user_regex_db
            )
            if scan_meta is not None and scan_band > block_band:
                block_band = scan_band
                if scan_meta["kind"] == "regex":
                    feed = scan_meta["key"]
                    group = "DNSBL_Regex"
                    group_owner = scan_meta["entry"].get("group_owner", "")
                    group_origin = scan_meta["entry"].get("group_origin", "")
                    log_type = cfg.get("builtin_log_flag", "0")  # issue #3291
                    b_type = "Python"
                    b_eval = q_name
                else:
                    entry = scan_meta["entry"]
                    log_type = entry["log"]
                    feed, group = resolve_feed_group(entry["index"], feed_group_index_db)
                    group_owner = entry.get("group_owner", group)
                    group_origin = entry.get("group_origin", "custom")
                    if scan_meta["kind"] == "zone":
                        b_type = "TLD"
                        b_eval = scan_meta["matched"]
                    else:  # data
                        b_type = "DNSBL"
                        b_eval = q_name
            # A list entry matched first, so TLD Allow, IDN Always, and a Confusable
            # block were not asked yet. A Confusable alert does not change a listed name.
            if listed and block_band < PRIO_USER_BLOCK and (cfg.get("tld_allow") or idn_mode is not IdnMode.Off):
                builtin = _user_builtin_rule(q_name, tld, cfg, containers, idn_mode)
                if builtin is not None and builtin.blocks:
                    feed, group = builtin.feed, builtin.group
                    group_owner, group_origin = group, "builtin"
                    log_type = cfg.get("builtin_log_flag", "0")  # issue #3291
                    b_type = "Python"
                    b_eval = q_name if is_cname or builtin.shown is None else builtin.shown
                    block_band = PRIO_USER_BLOCK
            in_whitelist = _resolve_numeric_allow(
                q_name,
                q_name_original,
                is_cname,
                cfg,
                white_db,
                allow_regex_db,
                user_allow_regex_db,
                block_band,
            )

    if is_found and not in_whitelist:
        if cfg["hstsDB"]:
            in_hsts, p_type = hsts_check_domain(q_name, hsts_db, cfg["hsts_tlds"], tld)

        if log_type == "1" and not in_hsts:
            null_blocking = False
        # NXDOMAIN and NODATA bypass address replies; HSTS did not cause the block.
        elif log_type in ("3", "4", "5", "6"):
            in_hsts = False
            p_type = "Python"
            nxdomain = log_type in ("3", "4")

        if is_cname:
            b_type = b_type + "_CNAME"

    return DnsblDecision(
        is_found=is_found,
        in_whitelist=in_whitelist,
        in_hsts=in_hsts,
        null_blocking=null_blocking,
        nxdomain=nxdomain,
        log_type=log_type,
        b_type=b_type,
        p_type=p_type,
        feed=feed,
        group=group,
        b_eval=b_eval,
        idn_alert=idn_alert,
        group_owner=group_owner,
        group_origin=group_origin,
    )


def _only_exact_entry_blocks(q_name: str, tld: str, snap: Snapshot) -> bool:
    """Whether exact-match entries are all that match ``q_name``: no zone entry, TLD Allow, IDN
    or regex rule does, a regex folded to an exact entry included. Discovery stops at the exact
    entry, so the verdict of a normal evaluation cannot tell (issue #4606)."""
    entry = snap.data_db.get(q_name)
    if entry is None or entry.get("regex"):
        return False
    cfg = _evaluate_cfg(snap) | {"dataDB": False}
    return not evaluate_domain(q_name, q_name, tld, False, cfg, snap.containers()).is_found


def _evaluate_cfg(snap: Snapshot) -> dict[str, Any]:
    # ADR-65: operate()'s per-query cfg assembly, extracted so it and the query
    # channel (dnsbl_query_answer) share ONE copy -- a future new key can no longer
    # drift between two hand-kept duplicates.
    #
    # ADR-10: the per-stratum presence gates + the ``important_rules`` fast-path flag
    # MUST come from the captured snapshot ``snap`` -- NOT from the ``pfb[...]``
    # booleans, which are written ONLY in init_standard and are NOT refreshed by a
    # background swap. Reading them from ``pfb`` froze the gate at the last restart's
    # state: a zero-downtime swap that introduced a NEW stratum (e.g. feed/user regex,
    # or data/zone when the prior init had none) left its gate False, so
    # evaluate_domain skipped that stratum and the newly-swapped block never applied.
    # Deriving them from ``snap`` (the same object the dicts come from) keeps the gate
    # consistent with the live
    # lists on every swap, and is decision-identical at idle (init sets snapshot + pfb
    # flags together, so bool(snap.data_db) == pfb["dataDB"], etc.). The remaining keys
    # are genuine config (not list-presence) and correctly stay sourced from ``pfb``.
    return {
        "python_blocking": pfb["python_blocking"],
        "dataDB": bool(snap.data_db),
        "zoneDB": bool(snap.zone_db),
        "tld_allow": pfb["tld_allow"],
        "tld_allow_list": (
            snap.tld_allow_roots
            if snap.tld_allow_roots is not None
            else _selected_tld_roots(pfb.get("tld_allow_list", ()))
        ),
        "psl_rules": snap.psl_rules,
        "psl_include_private": snap.psl_include_private,
        "psl_allow_private": snap.psl_allow_private,
        "dnsbl_ipv4": pfb["dnsbl_ipv4"],
        "dnsbl_ipv6": pfb["dnsbl_ipv6"],
        "python_idn": pfb["python_idn"],
        # ADR-08: derive defensively so a pfb that predates the key (a
        # hand-edited ini, or a test seeding only python_idn) still resolves
        # to today's mode rather than KeyError-ing.
        "idn_mode": pfb.get("idn_mode") or idn_mode_from_legacy(pfb.get("python_idn", False)),
        # ADR-08: the Confusable sub-toggles (only read in IDN_MODE_CONFUSABLE).
        # Default-ON malicious block, opt-in suspicious escalation.
        "python_idn_block_malicious": pfb.get("python_idn_block_malicious", True),
        "python_idn_escalate_suspicious": pfb.get("python_idn_escalate_suspicious", False),
        "regexDB": bool(snap.regex_db),
        "whiteDB": bool(snap.white_db),
        "allowRegexDB": bool(snap.allow_regex_db),
        "userRegexDB": bool(snap.user_regex_db),
        "userAllowRegexDB": bool(snap.user_allow_regex_db),
        "important_rules": bool(snap.important_rules),
        "regex_warn_ms": pfb["regex_warn_ms"],
        "python_tld_seg": pfb["python_tld_seg"],
        "hstsDB": bool(snap.hsts_db),
        "hsts_tlds": pfb["hsts_tlds"],
        "builtin_log_flag": snap.builtin_log_flag,
    }


def dnsbl_query_answer(domain: str, qtype: Any) -> dict[str, Any]:
    """ADR-65: pure, read-only DNSBL verdict for the local query channel.

    The SAME live matcher operate() uses (its :6692-6755 per-name evaluation), with
    NONE of its side effects except the decisionDB LRU memo (the ONE allowed write --
    mirrors operate()'s own memoize call). A verdict that carries an IDN alert is
    not memoized, so the next DNS query still logs its one Homoglyph_Alert row.
    Never calls operate()/get_details_dnsbl, so no counter/log/cache sink is
    reachable from here. ``qtype`` is accepted but ignored: evaluate_domain has
    no qtype axis.
    """
    snap = _snapshot
    # Parity with operate(): get_q_name_qstate rstrips "." before lowering (:2206);
    # no CNAME chain on the channel, so q_name_original == q_name, is_cname == False.
    q_name = domain.rstrip(".").lower()
    tld = get_tld_from_name(q_name)
    cfg = _evaluate_cfg(snap)
    dnsbl = evaluate_domain(q_name, q_name, tld, False, cfg, snap.containers())
    # issue #6005: an IDN alert is logged once, on the first real query. Memoizing
    # it here would make that query a cache hit and drop the Homoglyph_Alert row.
    if dnsbl.idn_alert is None:
        _decision_for(q_name, snap.gen).dnsbl = dnsbl

    if not (dnsbl.is_found and not dnsbl.in_whitelist):
        return {
            "blocked": False,
            "b_type": "",
            "group": "",
            "b_eval": "",
            "feed": "",
            "p_type": "",
            "group_owner": "",
            "group_origin": "",
            "group_epoch": "",
        }
    # Same "{}".format(v) str-coercion csv_line uses for these fields (:2829-2843).
    return {
        "blocked": True,
        "b_type": "{}".format(dnsbl.b_type),
        "group": "{}".format(dnsbl.group),
        "group_owner": dnsbl.group_owner,
        "group_origin": dnsbl.group_origin,
        "group_epoch": snap.group_epochs.get((dnsbl.group_owner, dnsbl.group_origin), ""),
        "b_eval": "{}".format(dnsbl.b_eval),
        "feed": "{}".format(dnsbl.feed),
        "p_type": "{}".format(dnsbl.p_type),
    }


def evaluate_noaaaa(q_name: str, noaaaa_db: dict[str, Any]) -> bool:
    if noaaaa_db.get(q_name) is not None:
        return True
    return find_noaaaa_wildcard_parent(q_name, noaaaa_db) is not None


def _load_safesearch_db() -> None:
    """Parse the SafeSearch Redirection CSV (``pfb["pfb_py_ss"]``) into ``safeSearchDB``.

    Extracted out of ``init_standard`` (#714 FIX #6) so the load -- and its failure
    diagnostic -- are unit-testable without the full Unbound ``env``/``id`` init rig.
    Behaviour-preserving: same parse rules, same ``pfb["safeSearchDB"]`` flag.
    """
    if os.path.isfile(pfb["pfb_py_ss"]):
        try:
            with open(pfb["pfb_py_ss"], encoding="utf-8", errors="replace") as csv_file:
                csv_reader = csv.reader(csv_file, delimiter=",")
                for row in csv_reader:
                    # 3 cols: domain,A,AAAA (A/AAAA rewrite or nxdomain).
                    # 5 cols: domain,cname,target,baked_v4,baked_v6 -- a CNAME
                    # redirect (issue #149); v4/v6 are the #2 baked fallback IPs.
                    if row and len(row) == 3:
                        safeSearchDB[row[0]] = {"A": row[1], "AAAA": row[2]}
                    elif row and len(row) == 5:
                        safeSearchDB[row[0]] = {"A": row[1], "AAAA": row[2], "v4": row[3], "v6": row[4]}
                    else:
                        sys.stderr.write("[pfBlockerNG]: Failed to parse: {}: {}".format(pfb["pfb_py_ss"], row))

                pfb["safeSearchDB"] = True
            pfb_py_status_close("dnsbl", pfb["pfb_py_ss"], "parse")
        except Exception as e:
            # #714 FIX #6: name the SafeSearch source (pfb_py_ss), not pfb_py_zone -- a
            # copy-paste leftover from the zone-list loader below sent a real SafeSearch
            # load failure diagnostic at the wrong file.
            sys.stderr.write("[pfBlockerNG]: Failed to load: {}: {}".format(pfb["pfb_py_ss"], e))
            pfb_py_status_open("dnsbl", pfb["pfb_py_ss"], "parse", "Failed to load: {}: {}".format(pfb["pfb_py_ss"], e))
    else:
        pfb_py_status_close("dnsbl", pfb["pfb_py_ss"], "parse")


def safesearch_entry(q_name_original: str) -> Any:
    """Look up (and memoize on the Decision) the SafeSearch entry for a name.

    Returns the matched ``{A, AAAA, ...}`` dict, or ``None`` for no match. The
    verdict is memoized on the name's Decision (safesearch axis): ``UNSET`` = not
    yet evaluated, the dict = rewrite, ``None`` = no match (the old excludeSS
    negative memo). Shared by the pre-resolution (NEW) and post-resolution
    (MODDONE, CNAME redirect) passes so both agree on the same memoized verdict.
    """
    dec = _decision_for(q_name_original, _snapshot.gen)
    if dec.safesearch is UNSET:
        entry = safeSearchDB.get(q_name_original)
        # Validate 'www.' Domains
        if entry is None and not q_name_original.startswith("www."):
            entry = safeSearchDB.get("www." + q_name_original)
        dec.safesearch = entry
    return dec.safesearch


def _ss_answer_has_cname_to(qstate: module_qstate, target: str) -> bool:
    """True if the resolved answer carries a CNAME pointing at ``target``.

    Identifies the redirected answer of a SafeSearch CNAME name: the
    iterator has chased the ``orig -> CNAME -> target`` we planted, so
    the answer now contains that CNAME. A genuine answer for the original name
    would not CNAME to our SafeSearch target.
    """
    rm = getattr(qstate, "return_msg", None)
    if rm is None or getattr(rm, "rep", None) is None:
        return False
    rep = rm.rep
    target = target.rstrip(".").lower()
    for i in range(0, rep.an_numrrsets or 0):
        rr = rep.rrsets[i]
        if rr.rk.type_str != "CNAME":
            continue
        for j in range(0, rr.entry.data.count):
            if convert_other(rr.entry.data.rr_data[j]).rstrip(".").lower() == target:
                return True
    return False


def _ss_answer_has_address(qstate: module_qstate) -> bool:
    """True if the resolved answer carries at least one A/AAAA RRset.

    On a redirected answer this means the iterator successfully chased the
    CNAME to the target's address (the #1 live path); its absence means the
    chase produced only a bare CNAME and the #2 baked fallback must answer.
    """
    rm = getattr(qstate, "return_msg", None)
    if rm is None or getattr(rm, "rep", None) is None:
        return False
    rep = rm.rep
    for i in range(0, rep.an_numrrsets or 0):
        if rep.rrsets[i].rk.type_str in ("A", "AAAA"):
            return True
    return False


def _safesearch_baked_fallback(id: int, qstate: module_qstate, q_type: Any, isSafeSearch: Any) -> bool:
    """#2 fallback: answer a SafeSearch CNAME name with the baked target IP.

    Used when the #1 live chase yields no address (the target
    failed to resolve, or no upstream replied). The baked v4/v6 are
    resolved by PHP at list-build and kept ~15-min-fresh by the freshness cron.
    Returns True if it answered (caller must ``return True``), False to fall
    through (no baked IP available for this qtype).
    """
    ip = isSafeSearch.get("v4") if q_type == RR_TYPE_A else isSafeSearch.get("v6")
    if not ip:
        return False
    rrtype = "A" if q_type == RR_TYPE_A else "AAAA"
    qname = qstate.qinfo.qname_str
    msg = DNSMessage(qname, q_type, RR_CLASS_IN, PKT_QR | PKT_RA)
    msg.answer.append("{} 300 IN {} {}".format(qname, rrtype, ip))
    if not msg.set_return_msg(qstate):
        qstate.ext_state[id] = MODULE_ERROR
        return True
    qstate.return_rcode = RCODE_NOERROR
    # Synthesized, deliberately unsigned -> stop the validator marking it bogus.
    qstate.return_msg.rep.security = sec_status_insecure
    qstate.ext_state[id] = MODULE_FINISHED
    return True


def _is_referral(rep: reply_info) -> bool:
    """Whether the reply only names the servers to ask next."""
    if rep.flags & 0x000F or rep.an_numrrsets or not rep.ns_numrrsets:
        return False
    return all(rep.rrsets[i].rk.type_str != "SOA" for i in range(0, rep.ns_numrrsets))


def plant_safesearch_cname(qstate: Any, response: Any) -> bool:
    """Swap an upstream A/AAAA reply for a SafeSearch CNAME name (duckduckgo.com) for a CNAME to its safe variant.

    Only when the client asked for that name: an alias of it can be another service, which the safe address does not
    serve.

    Unbound will not chase a CNAME a module answers with (NLnetLabs/unbound #976), but its iterator chases this one
    as if the upstream had sent it, and stores the result itself. Storing it from Python would wait for Unbound's
    cache locks while holding the GIL, which deadlocks with a thread that runs inplace_cb_reply_cache (issue #4663).
    The built message is also left in qstate.return_msg. Returns True if the reply was swapped.
    """
    if not pfb["safeSearchDB"]:
        return False
    qname, q_type = response.qinfo.qname_str, response.qinfo.qtype
    if q_type not in (RR_TYPE_A, RR_TYPE_AAAA) or qname.lower() != qstate.qinfo.qname_str.lower():
        return False
    if qstate.qinfo.qtype not in (RR_TYPE_A, RR_TYPE_AAAA):
        # The A probe qname minimisation sends for another type (issue #4686): Unbound takes a CNAME in its reply as
        # the question's own. That is the redirect for AAAA, and the wrong answer for any other type.
        return False
    entry = safesearch_entry(qname.rstrip(".").lower())
    if entry is None or entry["A"] != "cname" or not entry["AAAA"]:
        return False
    if _is_referral(response.rep):
        return False  # a parent zone's: the name's own servers reply next
    msg = DNSMessage(qname, q_type, RR_CLASS_IN, PKT_QR | PKT_RD | PKT_RA)
    msg.answer.append("{} 3600 IN CNAME {}".format(qname, entry["AAAA"]))
    if not msg.set_return_msg(qstate):
        return False
    response.rep = qstate.return_msg.rep
    return True


def safesearch_cname_redirect(id: int, qstate: module_qstate, q_type: Any, isSafeSearch: Any) -> bool:
    """Finish a SafeSearch CNAME redirect after resolution: the chased answer, or else the baked target IP.

    Runs only for A/AAAA queries. Returns True if it took over the query (caller
    must ``return True``), False to let normal processing continue.
    """
    target = isSafeSearch.get("AAAA")
    if not target or q_type not in (RR_TYPE_A, RR_TYPE_AAAA):
        return False

    planted = _ss_answer_has_cname_to(qstate, target)
    if planted and _ss_answer_has_address(qstate):
        qstate.return_rcode = RCODE_NOERROR
        # The orig->target hop is synthesized (unsigned); without this the
        # validator marks a signed original zone bogus -> SERVFAIL (issue #149).
        qstate.return_msg.rep.security = sec_status_insecure
        qstate.ext_state[id] = MODULE_FINISHED
        return True
    if not planted and getattr(qstate, "chases_on_restart", False):  # pfB-DNS: it has no iterator
        if plant_safesearch_cname(qstate, qstate.return_msg):
            qstate.ext_state[id] = MODULE_RESTART_NEXT
            return True
    if _safesearch_baked_fallback(id, qstate, q_type, isSafeSearch):
        return True
    if planted:
        return False
    # Not the redirected answer: no upstream replied, or it is the real one. Only the safe variant may go out.
    qstate.ext_state[id] = MODULE_ERROR
    return True


def operate(id: int, event: int, qstate: module_qstate, qdata: Any) -> bool:
    global pfb, decisionDB
    global noAAAADB, gpListDB, safeSearchDB

    qstate_valid = False
    q_type: Any = None
    q_name_original = ""
    q_ip = ""
    q_is_root = False
    try:
        if qstate is not None and qstate.qinfo.qtype is not None:
            qstate_valid = True
            q_type = qstate.qinfo.qtype
            q_name_original = get_q_name_qstate(qstate).lower()
            q_ip = get_q_ip(qstate)
            # The DNS root has no name to look up in a list: q_name_original holds the placeholder "unknown" for it.
            q_is_root = qstate.qinfo.qname_str == "."
        else:
            sys.stderr.write("[pfBlockerNG] qstate is not None and qstate.qinfo.qtype is not None")
    except Exception as e:
        sys.stderr.write("[pfBlockerNG] qstate_valid: {}: {}".format(event, e))
        pass

    if (event == MODULE_EVENT_NEW) or (event == MODULE_EVENT_PASS):
        # no AAAA validation. The verdict is memoized on the name's Decision (noaaaa
        # axis): UNSET = not yet evaluated, True = block, False = allow (the old
        # excludeAAAADB negative memo). No separate excludeAAAADB / noAAAADB-memo.
        if qstate_valid and q_type == RR_TYPE_AAAA and pfb["noAAAADB"] and not q_is_root:
            dec = _decision_for(q_name_original, _snapshot.gen)
            if dec.noaaaa is UNSET:
                dec.noaaaa = evaluate_noaaaa(q_name_original, noAAAADB)

            # Create FQDN Reply Message (AAAA -> A)
            if dec.noaaaa:
                msg = DNSMessage(qstate.qinfo.qname_str, RR_TYPE_A, RR_CLASS_IN, PKT_QR | PKT_RA)
                # issue #3224: empty answer -> RFC 2308 Type-2 NODATA (SOA in AUTHORITY).
                msg.authority.append("{}. 3600 IN SOA {}".format(q_name_original, DNSBL_NODATA_SOA_RDATA))
                if msg is None or not msg.set_return_msg(qstate):
                    qstate.ext_state[id] = MODULE_ERROR
                    return True

                qstate.return_rcode = RCODE_NOERROR
                qstate.return_msg.rep.security = 2
                qstate.ext_state[id] = MODULE_FINISHED
                return True

        # SafeSearch Redirection validation
        if qstate_valid and pfb["safeSearchDB"]:
            isSafeSearch = safesearch_entry(q_name_original)

            if isSafeSearch is not None:
                ss_found = False
                msg = None
                if isSafeSearch["A"] == "nxdomain":
                    qstate.return_rcode = RCODE_NXDOMAIN
                    qstate.ext_state[id] = MODULE_FINISHED
                    return True

                # CNAME redirect (duckduckgo.com / pixabay.com): Unbound will not chase a
                # CNAME we hand it here (issue #149 / unbound #976), so it goes in place of
                # the upstream's reply (plant_safesearch_cname). inplace_cb_query_response keeps
                # the name's real answer out of the cache, so the query does reach the upstream.
                if q_type in RR_TYPES_SERVICE_BINDING:
                    # The real record's address hints would lead past the safe address of any row: NODATA
                    # (issues #4686 and #4682).
                    msg = DNSMessage(qstate.qinfo.qname_str, q_type, RR_CLASS_IN, PKT_QR | PKT_RA)
                    msg.authority.append("{}. 3600 IN SOA {}".format(q_name_original, DNSBL_NODATA_SOA_RDATA))
                    ss_found = True
                elif isSafeSearch["A"] == "cname" and q_type not in (RR_TYPE_A, RR_TYPE_AAAA):
                    # Unbound answers every type from a cached CNAME: the redirect would replace the name's own
                    # MX, TXT and other records (issue #4686). Only A and AAAA are redirected.
                    qstate.no_cache_lookup = qstate.no_cache_store = 1
                elif isSafeSearch["A"] != "cname":
                    if q_type == RR_TYPE_A and isSafeSearch["A"] != "":
                        msg = DNSMessage(qstate.qinfo.qname_str, RR_TYPE_A, RR_CLASS_IN, PKT_QR | PKT_RA)
                        msg.answer.append("{} 300 IN {} {}".format(qstate.qinfo.qname_str, "A", isSafeSearch["A"]))
                        ss_found = True
                    elif q_type == RR_TYPE_AAAA and isSafeSearch["AAAA"] == "":
                        # A row without IPv6 answers AAAA with NODATA (issue #4679): no address, not the real one.
                        msg = DNSMessage(qstate.qinfo.qname_str, RR_TYPE_AAAA, RR_CLASS_IN, PKT_QR | PKT_RA)
                        msg.authority.append("{}. 3600 IN SOA {}".format(q_name_original, DNSBL_NODATA_SOA_RDATA))
                        ss_found = True
                    elif q_type == RR_TYPE_AAAA and isSafeSearch["AAAA"] != "":
                        msg = DNSMessage(qstate.qinfo.qname_str, RR_TYPE_AAAA, RR_CLASS_IN, PKT_QR | PKT_RA)
                        msg.answer.append(
                            "{} 300 IN {} {}".format(qstate.qinfo.qname_str, "AAAA", isSafeSearch["AAAA"])
                        )
                        ss_found = True

                if ss_found:
                    if msg is None or not msg.set_return_msg(qstate):
                        qstate.ext_state[id] = MODULE_ERROR
                        return True

                    qstate.return_rcode = RCODE_NOERROR
                    qstate.return_msg.rep.security = 2
                    qstate.ext_state[id] = MODULE_FINISHED
                    return True

        # Python_control - Receive TXT commands from pfSense local IP
        # PFBL-03: DEPRECATED legacy DNS-TXT control transport. Inert unless the operator
        # explicitly opts back in via ``python_control_legacy``; OFF by default, no DNSBL
        # control command is honoured over DNS-TXT. DNSBL control is CLI-driven
        # (pfblockerng dnsbl-control ...) over the local privileged command file. This whole
        # branch is deprecated and will be removed in a future release.
        if (
            pfb["python_control_legacy"]
            and qstate_valid
            and q_type == RR_TYPE_TXT
            and q_name_original.startswith("python_control.")
        ):
            control_rcd = False
            control_msg = ""
            # PFBL-03: accept the loopback address over either family (the old check was IPv4-only).
            # The firewall asks over plain DNS; an encrypted query from loopback is a client's, through a proxy here.
            if (
                pfb["python_control"]
                and q_ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1")
                and get_q_transport(qstate, None) not in ("DoT", "DoH", "DoQ")
            ):
                control_command = q_name_original.split(".")
                # PFBL-03: route to the SINGLE shared handler (also used by the local
                # privileged command channel) -- one implementation of the grammar.
                control_rcd, control_msg = pfb_apply_control_command(control_command)

                if control_rcd:
                    q_reply = "python_control"
                else:
                    if control_msg == "":
                        control_msg = "Python_control: Command not authorized! [ {} ]".format(q_name_original)
                    q_reply = "python_control_fail"

                txt_msg = DNSMessage(qstate.qinfo.qname_str, RR_TYPE_TXT, RR_CLASS_IN, PKT_QR | PKT_RA)
                txt_msg.answer.append('{}. 0 IN TXT "{}"'.format(q_reply, control_msg))

                if txt_msg is None or not txt_msg.set_return_msg(qstate):
                    qstate.ext_state[id] = MODULE_ERROR
                    return True

                qstate.return_rcode = RCODE_NOERROR
                qstate.return_msg.rep.security = 2
                qstate.ext_state[id] = MODULE_FINISHED
                return True

    # DNSBL validation for every record type: the client picks the type.
    if qstate_valid and pfb["python_blacklist"]:
        # Group Policy - Bypass DNSBL Validation
        bypass_dnsbl = _gp_bypassed(qstate)
        if pfb.get("dns64"):
            if q_type == RR_TYPE_AAAA and event in (MODULE_EVENT_NEW, MODULE_EVENT_PASS) and bypass_dnsbl:
                if len(_dns64_aaaa) >= 1000:
                    now = time.monotonic()
                    for stale in [n for n, deadline in _dns64_aaaa.copy().items() if deadline <= now]:
                        _dns64_aaaa.pop(stale, None)
                if len(_dns64_aaaa) < 1000:
                    _dns64_aaaa[q_name_original] = time.monotonic() + 30
            elif _dns64_aaaa and event == MODULE_EVENT_MODDONE and q_type == RR_TYPE_AAAA:
                _dns64_aaaa.pop(q_name_original, None)
            elif _dns64_aaaa and event == MODULE_EVENT_MODDONE and q_type == RR_TYPE_A:
                # A mesh with no client is DNS64's own A. Any node, even one with no readable address, is a real client.
                try:
                    no_client = qstate.mesh_info.reply_list is None
                except Exception:
                    no_client = False
                if no_client and _dns64_aaaa.get(q_name_original, 0.0) > time.monotonic():
                    bypass_dnsbl = True

        # Cache hits are served before operate() runs: a bypassed answer must never reach
        # other clients through the shared cache (issue #3508).
        if bypass_dnsbl:
            qstate.no_cache_store = 1
            # no_cache_store does not bind DNS64. A zero cache TTL does; each record keeps its wire TTL.
            if pfb.get("dns64") and q_type == RR_TYPE_A:
                _dns64_uncache(qstate)

        # ADR-10: capture the ONE live matcher snapshot ref for this query. Every
        # name in this query (the original + any CNAME-chain targets) is evaluated
        # against this single immutable snapshot, so a swap that rebinds ``_snapshot``
        # mid-query never tears a decision across names (ADR.md SS2 atomic-swap shape).
        snap = _snapshot

        # Create list of Domain/CNAMES to be evaluated
        validate = []

        # Skip the DNS root (issue #4646), a PTR (12) under in-addr.arpa (issue #5999), and the DS
        # (43) and DNSKEY (48) of a name only exact-match entries list: the names below it are not
        # listed, and validating them needs both (issue #4606).
        if (
            not q_is_root
            and not (q_name_original.endswith(".in-addr.arpa") and q_type == 12)
            and not bypass_dnsbl
            and not (q_type in (43, 48) and _only_exact_entry_blocks(q_name_original, get_tld(qstate), snap))
        ):
            validate.append(q_name_original)

            # A lone CNAME is left alone for reverse lookups, for DS and DNSKEY, which a validating
            # client needs, and for a SafeSearch name: a block is remembered for every type of a
            # name and would end its redirect (issue #6071).
            an_numrrsets = qstate.return_msg.rep.an_numrrsets if qstate.return_msg else 0
            if pfb["python_cname"] and (
                an_numrrsets > 1
                or (
                    an_numrrsets == 1
                    and q_type not in (12, 43, 48)
                    and not (pfb["safeSearchDB"] and safesearch_entry(q_name_original))
                )
            ):
                validate.extend(_cname_targets(qstate.return_msg.rep))

        # The validator's own lookup (is_valrec, no client on the mesh state): DS (43),
        # DNSKEY (48), or NULL (10, its RFC 8145 key-tag signal; any clientless validator NULL).
        chain_of_trust = q_type in (10, 43, 48) and q_ip == "Unknown" and qstate.is_valrec

        isCNAME = False
        for val_counter, q_name in enumerate(validate, start=1):
            if val_counter > 1:
                isCNAME = True

            # One coherent verdict per name in decisionDB: a block, OR an allow
            # ("let Unbound resolve it" / whitelisted) -- both are decisions, both
            # are memoized. A repeat query (including a CNAME-blocked name, keyed on
            # the original) short-circuits here without re-resolving or re-evaluating.
            dnsbl = _dnsbl_memo(q_name, snap.gen)
            if dnsbl is UNSET:
                # The original query's TLD comes from qstate; a CNAME target (isCNAME)
                # has its own TLD, so derive it from the target name being evaluated --
                # else the TLD-Allow / HSTS checks use the wrong TLD for the target.
                tld = get_tld_from_name(q_name) if isCNAME else get_tld(qstate)
                # ADR-65: shared with the query channel (dnsbl_query_answer) -- one
                # copy so a future new key cannot drift between two duplicates.
                cfg = _evaluate_cfg(snap)
                # ADR-10: read every matcher stratum off the ONE captured snapshot
                # ref (``snap``, taken once at the top of this per-name loop) instead of
                # re-assembling ``containers`` from separate module globals. ``snap`` is
                # immutable for this query, so a swap that rebinds ``_snapshot`` mid-query
                # cannot tear this decision (consistent-by-construction, ADR.md SS2).
                containers = snap.containers()
                dnsbl = evaluate_domain(q_name, q_name_original, tld, isCNAME, cfg, containers)

                # A block found via a CNAME chain is recorded against the ORIGINAL
                # queried name, so a later query for it short-circuits on this entry.
                if dnsbl.is_found and not dnsbl.in_whitelist and isCNAME:
                    q_name = q_name_original

                # Memoize the DNSBL verdict on the name's Decision (block OR allow), so
                # this name is decided once; the other axes share the same entry. The
                # memo is stamped with THIS query's snapshot generation (issue #1074).
                # An IDN alert the validator's own lookup leaves unlogged is not memoized,
                # so the first client query still evaluates the name and logs it (issue #4606).
                if not (chain_of_trust and dnsbl.idn_alert is not None):
                    memo = dnsbl
                    if isCNAME and dnsbl.in_whitelist:
                        # The alias's whitelist may have allowed this target, so remember the
                        # target's own verdict: a direct query for it must stay blocked (issue #4659).
                        memo = evaluate_domain(q_name, q_name, tld, False, cfg, containers)
                    _decision_for(q_name, snap.gen).dnsbl = memo

                # ADR-08: a Confusable-mode ALERT (suspicious/flagged, or malicious with
                # block disabled) does NOT block -- the name resolves -- but the anomaly is
                # surfaced once, here on the fresh evaluation, in the same dnsbl.log shape as
                # a block (b_eval: the dual form, or a CNAME target's name). A repeat query reuses the
                # cached decision and is not re-logged (the name resolves normally).
                # issue #1349: preserve block/alert exclusivity after cache retirement.
                # The validator's own lookup has no client to blame (issue #4606).
                if (
                    dnsbl.idn_alert is not None
                    and not chain_of_trust
                    and not (dnsbl.is_found and not dnsbl.in_whitelist)
                ):
                    # Like a block of a CNAME target, its alert is logged under the queried name.
                    listener_ip, listener_interface = get_q_listener(qstate, None)
                    _log_idn_alert(
                        q_name_original,
                        q_ip,
                        dnsbl.idn_alert,
                        get_q_type(qstate, None),
                        get_q_transport(qstate, None),
                        listener_ip=listener_ip,
                        listener_interface=listener_interface,
                        cname=q_name if isCNAME else "",
                    )
            elif isCNAME and dnsbl.is_found and not dnsbl.in_whitelist:
                # Memo hit on the CNAME *target*: re-evaluate in the original
                # QNAME's CNAME-chain context so orig's whitelist still applies
                # (issue #3222). Then answer in orig's bailiwick only if that
                # context is still a block.
                cfg = _evaluate_cfg(snap)
                dnsbl = evaluate_domain(
                    q_name, q_name_original, get_tld_from_name(q_name), True, cfg, snap.containers()
                )
                if dnsbl.is_found and not dnsbl.in_whitelist:
                    q_name = q_name_original
                    _decision_for(q_name_original, snap.gen).dnsbl = dnsbl

            # Block iff found and not whitelisted; an allow decision falls through to
            # the resolver (the WAIT_MODULE below).
            if dnsbl.is_found and not dnsbl.in_whitelist:
                # Let the validator resolve a listed zone's DS/DNSKEY so names below it still
                # validate; this state's answer is not cached. The iterator's own DNSKEY
                # prefetch never reaches this module, so it is not covered.
                if chain_of_trust:
                    qstate.no_cache_store = 1
                    break

                # issue #31: NXDOMAIN block shape ("3" logged / "4" silent). Return a
                # bare NXDOMAIN rcode with NO answer records -- no DNSMessage, no
                # sinkhole IP, no DNSBL webserver redirect. Still attributed and logged
                # via get_details_dnsbl (which internally drops the log line for "4");
                # not cached, for the same #43 reasons as the VIP/null path below.
                if dnsbl.nxdomain:
                    get_details_dnsbl(
                        "dnsbl",
                        None,
                        qstate,
                        {"pfb_addr": q_ip},
                        dnsbl,
                        snap.group_epochs.get((dnsbl.group_owner, dnsbl.group_origin), ""),
                    )
                    qstate.return_rcode = RCODE_NXDOMAIN
                    qstate.no_cache_store = 1
                    # issue #6070: DNS64 can map and cache the real A this branch leaves in return_msg.
                    if pfb.get("dns64") and q_type == RR_TYPE_A:
                        _dns64_uncache(qstate)
                    qstate.ext_state[id] = MODULE_FINISHED
                    return True

                # Create FQDN Reply Message (IN class even for a CH/ANY-class query: nothing is forwarded)
                msg = DNSMessage(qstate.qinfo.qname_str, q_type, RR_CLASS_IN, PKT_QR | PKT_RA)

                if dnsbl.log_type not in ("5", "6"):
                    if q_type == RR_TYPE_A or q_type == RR_TYPE_ANY:
                        msg.answer.append(
                            "{}. 3600 IN A {}".format(q_name, "0.0.0.0" if dnsbl.null_blocking else pfb["dnsbl_ipv4"])
                        )
                    if q_type == RR_TYPE_AAAA or q_type == RR_TYPE_ANY:
                        msg.answer.append(
                            "{}. 3600 IN AAAA {}".format(q_name, "::" if dnsbl.null_blocking else pfb["dnsbl_ipv6"])
                        )
                # issue #3222: empty answer → RFC 2308 Type-2 NODATA (SOA in AUTHORITY).
                if not msg.answer:
                    msg.authority.append("{}. 3600 IN SOA {}".format(q_name, DNSBL_NODATA_SOA_RDATA))

                if msg is None or not msg.set_return_msg(qstate):
                    qstate.ext_state[id] = MODULE_ERROR
                    return True

                # Log entry
                kwargs = {"pfb_addr": q_ip}
                get_details_dnsbl(
                    "dnsbl",
                    None,
                    qstate,
                    kwargs,
                    dnsbl,
                    snap.group_epochs.get((dnsbl.group_owner, dnsbl.group_origin), ""),
                )

                qstate.return_rcode = RCODE_NOERROR
                qstate.return_msg.rep.security = 2
                # Do not store the synthetic block reply in Unbound's C message cache
                # (#43). A cached block is served ahead of this module, so repeat queries
                # skip operate() -> the feed-attributed logger (get_details_dnsbl:
                # dnsbl.log + per-group counter) never runs and per-feed block stats
                # under-count; the cache-hit path logs only an unattributed DNS-reply. It
                # also keeps a cached 0.0.0.0/VIP serving for up to the TTL after a name is
                # removed from a list (block->allow staleness). The reply is synthetic, so
                # not caching it costs only the ~1us in-process matcher re-run (the
                # decisionDB memo still short-circuits re-evaluation), never an upstream
                # round-trip.
                qstate.no_cache_store = 1
                # issue #6070: DNS64 maps a blocked A into an AAAA and can store that. A cache TTL of 0
                # stops it for a clientless subquery and for a filtered client that joined one.
                if pfb.get("dns64") and q_type == RR_TYPE_A:
                    _dns64_uncache(qstate)
                qstate.ext_state[id] = MODULE_FINISHED
                return True

    if (event == MODULE_EVENT_NEW) or (event == MODULE_EVENT_PASS):
        qstate.ext_state[id] = MODULE_WAIT_MODULE
        return True

    if event == MODULE_EVENT_MODDONE:
        # SafeSearch CNAME redirect (duckduckgo.com / pixabay.com).
        if qstate_valid and pfb["safeSearchDB"]:
            isSafeSearch = safesearch_entry(q_name_original)
            if isSafeSearch is not None and isSafeSearch["A"] == "cname":
                if safesearch_cname_redirect(id, qstate, q_type, isSafeSearch):
                    return True

        # Log entry. An exception here would make Unbound fail the query (issue #4942)
        try:
            if qstate_valid and qstate.return_msg:
                kwargs = {"pfb_addr": q_ip}
                get_details_reply("reply", None, qstate, qstate.return_msg.rep, kwargs)
            else:
                get_details_reply("reply", None, qstate, None, None)
        except Exception as e:
            sys.stderr.write("[pfBlockerNG]: Failed to log reply: {}".format(e))

        qstate.ext_state[id] = MODULE_FINISHED
        return True

    log_err("[pfBlockerNG]: BAD event")
    qstate.ext_state[id] = MODULE_ERROR
    return True


log_info("[pfBlockerNG]: pfb_unbound.py script loaded")
