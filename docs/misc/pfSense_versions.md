# pfSense version notes

Dev-only reference (not shipped — release archives hold only `src/`). Per-version facts about pfSense CE/Plus affecting pfBlockerNG packaging, deps, ADR-04 smoke-test base image.

How obtained (re-verify — see `.agents/context/pfsense-live.md`): on live box, `pkg info` (installed set), `pkg info -d <pkg>` (declared deps), `php -v` / `python --version`. Authoritative dep list = port Makefile `RUN_DEPENDS` (`net/pfSense-pkg-pfBlockerNG-nightly`, channel devel branch builds — `-devel` recipe retired from ports tree, issue #2166); tables below hand-maintained mirror — confirm against port (or built `.pkg`) when baking image.

## 2.8.x (CE)

### Base facts

Observed on CE **2.8.1** box; 2.8.0 shares same base toolchain.

| Aspect | 2.8.x |
| --- | --- |
| FreeBSD base | 15.0-RELEASE (`FreeBSD:15:amd64` pkg ABI) |
| PHP | 8.3 (`php83`) |
| Python | 3.11 (`python311`) |
| pkg | 1.21.x |
| Unbound | 1.24.x |

> **FreeBSD base + PHP row above also encoded in supported-version matrix.**
> `supported-versions.json` on `ci-metadata` orphan ref = **single source of
> truth**: carries `(freebsd_version, php_version)` pair per pfSense version,
> read at runtime by every workflow, including `resolve-version` job in
> `.github/workflows/build-image.yml` (hard-fails on unmapped version —
> reject-unknown contract from issue #22 preserved). Adding new supported CE
> version: add entry to `supported-versions.json` on `ci-metadata` **and**
> update table here. No workflow edit needed.
>
> **These values must never be restated as literals** in `src/`, `scripts/`, or
> `.github/workflows/` — read from matrix at runtime/generation time
> (`scripts/read-version-matrix.sh`). `scripts/check_version_literals.py`
> (pre-commit + CI) enforces; escape genuine one-off with inline
> `# version-literal-ok: <reason>` comment.
>
> **`arch` retired from matrix (issue #1806).** Every
> `pfSense-pkg-pfBlockerNG` port is `NO_ARCH`, so one wildcard-ABI `.pkg`
> build serves every CPU arch of FreeBSD major — `supported-versions.json`
> entries carry no `arch` field at all (stray one on old row
> tolerated-ignored, never resurrected as default). BUILD matrix
> (`read-version-matrix.sh --print-build`) dedupes to one row per exact
> runtime tuple `(freebsd_major, php_version, py_flavor)` (issue #2926 —
> same-major rows with a differing php/py stay separate rows), gains
> `extra_pkgs` — see below.
>
> **`status` decides whether row may VETO A RELEASE (issue #1855).** Enum is
> `beta | active | GA` (`GA` = legacy alias for `active`). Row gates release
> **iff status is released pfSense version** — `active` or `GA`. Every other
> value non-blocking: `beta` today, anything added later (rc, dev, eol, …), and
> absent or unrecognized status alike. Non-blocking leg **still runs, still
> reports** in release run; just cannot fail it, and each demotion emits loud
> `::warning::` naming row + status so coverage cannot erode silently.
> Predicate lives in exactly one place —
> `scripts/resolve-legs.sh` (`RELEASE_GATE_INPUT=true`, set only by `release.yml`
> via suites' `release_gate` input, and by `pkg-tagged-ingest.yml`,
> where a failed beta install cannot stop publication but does turn the run red)
> — so PR-gate and nightly runs unaffected: there, every `ci:true` row still vetoes. Prompted by v4.0.0.alpha.24, which
> Plus 26.07 (`status: beta`, auto-activated to `ci: true` by reconcile
> automation) vetoed over real 26.07-only defect (#1856).

### pfBlockerNG runtime dependencies (port `RUN_DEPENDS`)

Must be present for pfBlockerNG to work. By convention ADR-04 smoke image **bakes** them so harness `pkg add` of branch `.pkg` resolves them from local pkg db **offline**. Missing dep = `pkg add` "Missing dependency" = bad image, re-bake.

`scripts/image-upgrade.sh` installs them on the upgraded box and keeps no list of its own (#5370): `scripts/lib/dep-reconcile.sh` takes what every package still built for that pfSense version declares (the Stable, Testing and Edge recipes and `packaging/nightly/`; a line that `last_line` excludes does not count), for the PHP and Python of that version's matrix row, minus that row's own `extra_pkgs`. It refuses to publish the image when one is missing. To seed an image by hand, print the list in `sh` from the repository root and `pkg install` it on the box (as root):

```sh
SCRIPT_DIR=$PWD/scripts; . scripts/lib/dep-reconcile.sh
pfb_dep_needed pfsense-ce 2.9 "$(mktemp -d)"   # image name, pfSense version, where to clone the recipes
```

For the nightly package, these = port's explicit `RUN_DEPENDS` (1 package), which the nightly package now declares in `packaging/nightly/package.json` (#4322).

> **Built `.pkg` records 3 dependencies, not 1.** Besides this one, the
> nightly package (built from `packaging/nightly/`, #4322) records `php83`
> (`lang/php83`) and `php83-intl` (`devel/php83-intl`) on 2.8.x, as
> `USES=php` (`USE_PHP=intl`) does for a ports build. It declares no Python
> dependency. pfSense already ships PHP/Python, so no extra baking needed —
> but table below = **explicit run-deps**, not package's full dep set.

| Package (origin) | Binary probed | Purpose |
| --- | --- | --- |
| `net/rsync` | `bin/rsync` | **rsync-format feed lists** (Core's feed fetcher execs it); also rsync-overlay deploy transport |

Notes:

- The two notes below are about the nightly package: Stable, Testing and Edge packages
  still declare most of these, so never remove them from an image.
- **The port dropped `jq` and `iprange`** (issue #4365: the AWS pre-scripts
  are Starlark, which Core runs), `libmaxminddb`, `gnugrep` and `grepcidr` (issue #4322:
  Core does the GeoIP/ASN lookups and the dedup) and `lighttpd` (issue
  #4053). An upgrade leaves them installed; remove them with `pkg delete`
  when nothing else needs them.
- **No Python package is a run-dep any more (issue #4307).** No Python file
  the package ships imports `sqlite3`, `maxminddb` or `charset_normalizer`, so
  the port dropped `py-sqlite3`, `py-maxminddb` and `py-charset-normalizer`.
  An upgrade leaves those three installed on a box that has them; remove
  them with `pkg delete` when nothing else needs them.
- **`rsync` IS hard run-dep** (not merely deploy transport): port declares
  `net/rsync` and pfBlockerNG shells out to it for rsync-format feeds. Bake it
  like rest.
- **PHP and Python interpreter ship with pfSense, not in `RUN_DEPENDS`**,
  but built `.pkg` still depends on `php83` + `php83-intl` (see note above);
  it no longer declares `python311` (#4322). Unbound is base component, not
  package dep at all.
- **`extra_pkgs` (issue #1806)** lists ports an edition's own pkg repo does not
  carry; `scripts/build-dep-pkg-portable.py` builds each as reproducible
  NO_ARCH `.pkg` from the Ports-pinned sdist and locked Python toolchain, and
  `build-repo-portable.py --dep-pkgs` folds the result into release/nightly
  catalogs of every matching FreeBSD major. Its only entry, CE's
  `textproc/py-charset-normalizer`, is no longer a RUN_DEPENDS of the nightly package
  (#4307), but the 4.0 package still declares it.
