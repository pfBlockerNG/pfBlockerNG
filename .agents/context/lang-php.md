# PHP — language context

Scope: writing or changing PHP (`*.php`/`*.inc`). Load when: any touched PHP file.

- Indent **tabs** (`.editorconfig`); target PHP 8.3 (pfSense CE 2.8).
- pfSense-injected functions declared in `stubs/pfsense/` — no `require_once` pfSense files in tests.
- No `die()`/`exit()` in library code; return or throw.
- Web UI help text (`tests/php/HelpTextHouseStyleTest.php` pins the first two rules on some pages):
  - Visible help: one or two short sentences, saying what the setting does, its default, and any warning to read before using it. Everything longer goes in `<div class="infoblock">`.
  - No internals the administrator cannot act on: sockets, chroots, data structures, internal paths, which process does the work, raw library errors.
  - More than two enumerated items: a list (`<ul>`, or `<ol>` for steps), never prose.
  - `<strong>` for UI names, `<code>` for literals; match neighbouring wording.
  - Every text a person sees has a key in `pkg/pfblockerng/i18n/en.json`, never a literal in PHP or JS; translations are optional in a PR: `docs/misc/interface-texts.md`.

## Writing config.xml (issue #5330)

- Last writer wins, with the whole file: `write_config()` writes this process's whole copy and holds pfSense's `lock('config')` only around the file write.
- A GUI request reads config.xml at its start: the pfSense bootstrap reads it, and `pfb_global()` takes a cached read at the start of every page. Every writer changes that copy and calls `write_config()`, as pfSense's own pages do.
- pfBlockerNG writers take no lock of their own and make no fresh read before writing. A writer that runs without `pfb_global()` takes the same pair first: `pfb_config_own_copy()`, then `config_read_file(FALSE, TRUE)`. A save is not retried; a background writer applies its change again on its next run.
- One exception: a save that changes the client-IP metrics setting (`pfb_metrics_client_save()`, from the General page and Core's settings adapter) takes the metrics lock (`$pfb['metrics_lock']`). The lock orders the change against a metrics publish, so a publish under way cannot write client addresses after an opt-out purged them. It is held across the purge or grant and the `write_config()` call. The wait for it is bounded: 10 s on the General page, `PFB_CORE_SETTINGS_METRICS_LOCK_WAIT` (2 s) in the adapter; a save that does not get it is refused.
- Check the answer with `pfb_dns_config_write_failed()` (FALSE or -1 means not written) and report it: an input error on a page, a log line in a background writer. Two writes on a page only undo the change and tell the administrator nothing: the first-load listener seed (DNS > General tries it again at the next load) and the setup wizard's "Do Not Show This Again" (the wizard then skips for that session only).

## Resolving pfSense-provided PHP functions from upstream

pfSense function missing, ambiguous, or maybe implicated in bug and not stubbed yet? No guess workaround. Open source: <https://github.com/pfsense/pfSense>. Behaviour differ across releases, so check full source tree at each relevant ref:

1. **Minimum supported CE** — youngest commit ≤ our min CE launch date (currently **2.8.0**).
2. **Each CE release** since oldest supported — youngest commit ≤ its launch date.
3. **Each pfSense Plus release** since our oldest supported CE — youngest commit ≤ its date.
4. **`master`** — current tip.

Resolve refs at investigation time (no hardcode hashes): take youngest commit at/before release date (`git log --before="<date>" -1 <branch>`, or dated GitHub commits view). Public mirror may lack release branches/tags (no `RELENG_2_8_0`), so dated commits are reliable handle. **Prefer stubbing real function over exception** (a `phpstan-baseline.neon` suppression, an `undefinedFunctions` entry, or code workaround) — stubs encode reality, keep PHPStan/Intelephense honest. By-hand counterpart to bulk generator in `scripts/update-pfsense-stubs.py`.
