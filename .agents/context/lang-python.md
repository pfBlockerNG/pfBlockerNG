# Python — language context

Scope: writing or changing Python. Load when: any touched `*.py` file.

- Indent **4 spaces**; target Python 3.11+; `from __future__ import annotations`. Type-hint
  new functions; no bare `except:` (`except Exception` minimum).
- `dns_proxy/pfb_upstream_observer.py` runs in Unbound's Python loader — **stdlib only, no external deps**.
- **No Python ON the appliance.** Package install no Python (#4322); no `python`/`python3`
  symlink exist. Drive box via PHP (`php`/`pfSsh.php`/`h.php_eval`), pfb-core, or POSIX sh.
  A user's `.py` hook runs through interpreter its own `#!` line name.
  Enforced by `scripts/check_appliance_python.py` (pre-commit + CI). Bare `python3` in
  dev/CI tooling under `scripts/` fine — names developer's interpreter.
- **Content hashing:** Python side use `hashlib.md5` for own self-comparisons only,
  never cross-language digest (PHP/shell use `xxh128`) — ADR-42 policy; see
  architecture-notes "Change detection / content hashing".
- **No fixed-time waits to coordinate concurrency (issue #456).** Use synchronisation
  primitive (`threading.Event`/`Condition`/`Semaphore`, `queue.Queue`); timeout is
  deadlock guard only, must **raise loudly**, never return silently. Poll = last resort
  against unsignalable production code.
- Unbound inject API symbols (`log_warn`, `MODULE_*`, …) are runtime globals; the ones the
  upstream observer uses are declared once in `stubs/python/unboundmodule.py`, a type-checking
  stand-in only (nothing copies it onto `builtins`). Add a new injected symbol there.
