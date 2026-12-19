# `build-pkg-portable.py` — off-FreeBSD `.pkg` builder

Build a pfSense-installable FreeBSD package (`.pkg`) for the pfBlockerNG port on
**Linux or macOS, with no FreeBSD host and no ports framework**. It is the **sole**
`.pkg` builder for both CI and releases — it reproduces the port's `make package`
off-box, so the FreeBSD VM build it once cross-checked against has been retired.

It exists because pfBlockerNG's ports compile almost nothing: the channel ports are
`NO_BUILD`, except the go recipe (nightly), whose `do-build` compiles only pfb-dns (see
[Ports recipe for pfB-DNS](#ports-recipe-for-pfb-dns)). The nightly package does not need a
FreeBSD-ports checkout at all: it builds from this repository's own definition (see
[Nightly from `packaging/`](#nightly-from-packaging)).
"Building" the package is just (a) laying the production files out at their
install paths, (b) applying the port's textual substitutions, (c) building pfb-dns
where the recipe says so, and (d) emitting a libpkg-format archive with the right
manifest. This tool does exactly that.

**Dev-only.** Like the rest of `scripts/`, it is not shipped — release archives
contain only `src/`.

## Contents

- [How it works](#how-it-works)
- [Nightly from `packaging/`](#nightly-from-packaging)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Options reference](#options-reference)
- [The two port layouts](#the-two-port-layouts)
- [Target facts (ABI / Python / PHP)](#target-facts-abi--python--php)
- [Dependency resolution](#dependency-resolution)
- [pfB-DNS binaries (dual-architecture payload)](#pfb-dns-binaries-dual-architecture-payload)
- [Ports recipe for pfB-DNS](#ports-recipe-for-pfb-dns)
- [Fidelity vs `make package`](#fidelity-vs-make-package)
- [Output format](#output-format)
- [Exit status and output streams](#exit-status-and-output-streams)
- [Examples](#examples)
- [Troubleshooting](#troubleshooting)
- [See also](#see-also)

## How it works

The tool reads the **same files the real `make package` reads** and replays the
port's own build steps — it does **not** hardcode pfBlockerNG's current file list
or dependencies, so it tracks changes to the port automatically:

1. **Evaluate the port `Makefile`.** A small FreeBSD-ports variable evaluator
   handles `=` / `?=` / `+=` / `:=`, line continuations, `#` comments,
   `${VAR}`/`$(VAR)` expansion and a couple of `:modifiers`. Framework variables
   the port relies on (`PREFIX`, `DATADIR`, `WRKSRC`, `FILESDIR`, the install
   macros, the Python prefix, …) are seeded; `.include <bsd.port.mk>` is ignored.
   A conditional/loop directive (`.if` / `.for` / …) in the port Makefile is a
   **hard error** — the evaluator has no branch logic, and skipping one would
   silently drop the logic it guards. (Dependency-port Makefiles, read only for
   best-effort name/version mining, are exempt: real tree ports routinely carry
   `.if` blocks.)
2. **Acquire the source** (USE_GITHUB ports): fetch the GitHub tarball for
   `GH_TAGNAME`, or use a local checkout (`--local-src`). Embedded-files recipes
   install from their `files/` directory, so nothing is fetched.
3. **Replay the recipe.** The tool interprets the port's `do-extract`,
   `post-extract`, `do-build` and `do-install` targets with a small command vocabulary
   (`MKDIR`, `INSTALL_DATA`, `INSTALL_SCRIPT`, `INSTALL_PROGRAM`, `MV`,
   `REINPLACE_CMD`/`SED` — `CP`/`LN`/`RM` were deliberately dropped, #502, as no port
   recipe uses them; `do-build` is accepted in exactly one shape, see
   [Ports recipe for pfB-DNS](#ports-recipe-for-pfb-dns)) into a controlled staging directory — the
   same effect `make` would have, minus the shell. `REINPLACE_CMD` keeps the
   `<file>.bak` backup `bsd.port.mk` defaults to unless the recipe passes
   `-i ''`, so a stray backup is staged (or fails the plist check) exactly as
   in `make`. An **unknown recipe command
   is a hard error** (a signal that the port changed in a way the tool must be
   taught — rather than silently producing a broken package).
4. **Validate against `pkg-plist`.** The staged file set must equal the plist's
   file set (a mismatch aborts the build); the plist's `@dir` entries become the
   manifest's directories.
5. **Build the manifest and archive.** Emit `+COMPACT_MANIFEST` and `+MANIFEST`
   (UCL/JSON) plus the payload, as a zstd- (or xz-) compressed tar — a real
   libpkg `.pkg` that `pkg add` installs and registers on pfSense, running the
   package's POST-INSTALL hook just like a port-built `.pkg`.

### Channel identity and normalized build records

Native mode follows the selected Ports recipe and keeps its identity. The four
static native identities are:

| Channel | Native recipe identity |
| --- | --- |
| `stable` | `pfSense-pkg-pfBlockerNG` |
| `testing` | `pfSense-pkg-pfBlockerNG-testing` |
| `edge` | `pfSense-pkg-pfBlockerNG-edge` |
| `nightly` | `pfSense-pkg-pfBlockerNG-nightly` |

Pass `--build-record JSON|PATH` for a project build. The builder validates one
normalized record carrying `channel`, `release_line`, `classification`,
`source_tag`, `source_sha`, `canonical_package_version`, native and emitted
identities, the complete row emitted by `read-version-matrix.sh --print-build`,
FreeBSD-ports SHA (required for Stable, Testing, and Edge; optional for Nightly, whose
`packaging/` build does not read it, issue #4322), route, `source_date_epoch`, the dependency-builder
Python/backend/zstd/uv-lock identity, and a deterministic build-input digest.
It then emits exactly
`pfSense-pkg-pfBlockerNG` regardless of the native recipe. A tagged record's source
channel must match its canonical tag: prereleases targeting `X.Y.0` are Edge;
prereleases targeting `X.Y.Z` with `Z != 0` are Testing; a Nightly record has no tag.
The record's source tag (when it has one) and SHA and, for a ports-recipe build, its
Ports SHA must resolve in clean Git checkouts with no hidden index flags or escaping
tracked symlinks. Project mode therefore requires `--local-src`, and a ports-recipe
project build also requires a `USE_GITHUB` recipe; embedded recipes and remote-only
source fetches remain native-only. `SOURCE_DATE_EPOCH` (when set) must equal the
record. Nightly project versions must be explicitly validated
`YYYYMMDDHHMMSS.<7-character source SHA>` values — never the static recipe version.

After writing a project package, the builder re-inspects the complete identity
cascade (manifest and filename, PKGBASE/origin, share path, `info.xml`, hooks,
dependencies, scripts, annotations, ABI/arch, payload inventory/checksums,
source, channel, and route). Output is first validated under its canonical
basename in a private temporary directory, then installed without following or
replacing an existing path. An existing byte-identical package is accepted;
different bytes or a non-regular destination fail closed and leave the prior
output untouched. This tool does not publish packages or start
repository/workflow/catalogue jobs.

## Nightly from `packaging/`

`--channel nightly` with neither `--ports` nor `--port-dir` builds the nightly package from
`packaging/nightly/` in the `--local-src` checkout (issue #4322). A project build reads it from the
attested source snapshot, so the definition is always the one at the source commit being built.

- `package.json` carries the identity and metadata (name, comment, maintainer, licenses,
  categories, www), the plist directories, the runtime dependencies by package name and origin,
  and the glob patterns of the files installed at 0555. `%%PHP%%` in a dependency name or origin
  becomes the `--php` version's digits; every dependency is recorded at version `0`, and `pkg`
  resolves it from the pfSense repositories at install time.
- `pkg-descr` is the package description; `pkg-install.in` and `pkg-deinstall.in` are the
  install and deinstall scripts, with `%%PORTNAME%%` substituted.

The builder stages what the nightly recipe stages: the whole `src/` tree at 0644, the
`executables` patterns at 0555 (a pattern that matches nothing fails the build), the `info.xml`
`%%PKGNAME%%` and `%%PKGVERSION%%` substitutions and share-directory rename, and the pfb-core
binary of the `--abi` CPU. The manifest carries that concrete ABI and arch (one architecture per
package, issue #4322), not `NO_ARCH`. Passing `--ports` (as `build-prev-pkg.sh` does for an older
commit) keeps building nightly from the FreeBSD-ports recipe instead.

## Requirements

- **Python 3.11+** (standard library only — no third-party Python packages).
- A **zstd encoder** for the default output compression: either the `zstd`
  binary (`brew install zstd` / `apt install zstd`) or the Python `zstandard`
  module. `--compression xz` uses the standard-library `lzma` and needs neither.
- Network access only when fetching from GitHub (no `--local-src`) or when using
  `--repo-catalogue` with a URL or `auto`.
- **Go** (only for a source that carries `go/go.mod`, see
  [pfB-DNS binaries](#pfb-dns-binaries-dual-architecture-payload)): a toolchain on
  `PATH` at least as new as the module's `go` directive. CI jobs run in the `ci` image, which
  bakes the pinned Go (`GO_VERSION` in `.github/docker/Dockerfile`); a leased smoke box gets it from
  [`scripts/go_toolchain.py`](../scripts/go_toolchain.py) (the same pin, sha256-checked). A legacy source without the
  module needs no Go.

A clone of [`pfsense/FreeBSD-ports`](https://github.com/pfsense/FreeBSD-ports)
(or the fork carrying the port under test) is required — passed via `--ports`.
It supplies the port directory **and** the dependency ports used to resolve
dependency names/origins.

## Quick start

```sh
# from the pfBlockerNG repo root, building the working tree for pfSense CE 2.8
python3 scripts/build-pkg-portable.py \
    --ports ../FreeBSD-ports \
    --local-src . \
    --abi FreeBSD:15:amd64 \
    --py-flavor py311 \
    --php 8.3 \
    --out /tmp
# -> /tmp/pfSense-pkg-pfBlockerNG-testing-<version>.pkg
```

The built path is printed to stdout; progress goes to stderr. Add `--dry-run` to
print the build plan (files, modes, dependencies) without writing an archive.

## Options reference

### Required

| Option | Description |
| --- | --- |
| `--ports PATH` | FreeBSD-ports checkout. Must contain the selected stable/testing/edge/nightly recipe and dependency ports (e.g. `textproc/jq`, `lang/php83`) used to resolve dependency names. Not needed for `--channel nightly`, which builds from [`packaging/`](#nightly-from-packaging). |

### Port selection

| Option | Default | Description |
| --- | --- | --- |
| `--channel stable\|testing\|edge\|nightly` | `testing` | Which static native recipe to build. |
| `--port-dir PATH` | — | Build an explicit port directory instead, overriding `--channel`. |
| `--variant CE\|Plus` | — | Required in project mode; must match the normalized BUILD row exactly. |
| `--build-record JSON\|PATH` | — | Validate and carry the normalized project record; switches emitted identity to exactly `pfSense-pkg-pfBlockerNG`. Requires `--local-src`; `--annotate`, `--freebsd-version`, and `--repo-catalogue` are rejected because they would add inputs outside the record. |
| `--pkgversion VERSION` | — | Explicit canonical package version. Required in project mode; Nightly accepts only `YYYYMMDDHHMMSS.<7-character source SHA>`. |

### Target facts (version-dependent; asked if omitted)

These describe the **target pfSense edition/version**, not the ports checkout.
They are never inferred from the ports tree (see
[Target facts](#target-facts-abi--python--php)). If omitted and the terminal is
interactive, the tool prompts; otherwise it exits with an error naming the flag.

| Option | Example | Description |
| --- | --- | --- |
| `--abi ABI` | `FreeBSD:15:amd64` | The package ABI (`FreeBSD:<major>:<arch>`), from the target version's entry in the ci-metadata version matrix (`supported-versions.json`). Sets the manifest `abi`. |
| `--arch TRIPLET` | `freebsd:15:x86:64` | The manifest `arch` triplet. Default: derived from `--abi` (`amd64` → `x86:64`, etc.). |
| `--py-flavor FLAVOR` | `py311` | The Python flavor used in dependency names (`py311-sqlite3`, …), the `python<XY>` dep, and any `PYTHON_SUFFIX` substitution the recipe makes. |
| `--php VERSION` | `8.3` | The PHP version for the `USES=php` dependency (`php83`, `php83-intl`). Asked **only** when the port uses PHP. |
| `--freebsd-version N` | `1500068` | Native mode only: the build host's `__FreeBSD_version`, written to the manifest `annotations` block. Optional; the block is omitted if unset. |

For a port with a truthy `NO_ARCH` value (all active pfBlockerNG ports;
issue #1806), the manifest ABI is CPU-wildcarded to `FreeBSD:<major>:*` and
its derived manifest arch becomes `freebsd:<major>:*`. In native mode an
explicit `--arch` remains verbatim; project mode requires the record's wildcard
triplet.

### Source (USE_GITHUB ports)

| Option | Description |
| --- | --- |
| `--local-src PATH` | Build from a local pfBlockerNG checkout (its `src/` tree) instead of fetching the GitHub tag. Required in project mode so HEAD and the literal source tag can both be attested. The working tree is never modified. |
| `--gh-tagname REF` | Native mode only: override `GH_TAGNAME` and fetch this commit SHA, tag, or branch from GitHub. Default: the Makefile's `v${PORTVERSION}`. |

### Dependency versions

| Option | Description |
| --- | --- |
| `--repo-catalogue SRC` | Native mode only: pin exact dependency versions from a binary-repo `packagesite`. `SRC` may be a path or URL to a `packagesite.yaml` or `packagesite.pkg`/`.txz`, or the literal `auto` to fetch FreeBSD.org's catalogue for `--abi`. See [Dependency resolution](#dependency-resolution). |

### Output

| Option | Default | Description |
| --- | --- | --- |
| `--out DIR` | `.` | Directory to write `<pkgname>.pkg` into (created if needed). |
| `--compression zstd\|xz` | `zstd` | Archive compression. `zstd` is the native pkg format; `xz` uses the Python standard library (no external encoder). `pkg add` accepts either regardless of the `.pkg` extension. |
| `--keep-work` | off | Keep the temporary work/staging directory (printed on exit) for inspection. |
| `--dry-run` | off | Print the build plan (metadata, dependency list, file count and sample modes) and exit without writing a `.pkg`. |

## The two port layouts

Native builds can use either source shape; the tool detects which from the
`Makefile` and handles both. Project builds require the `USE_GITHUB` layout so
source tag/SHA provenance can be attested:

| Layout | Branch | Source of files | Build source |
| --- | --- | --- | --- |
| `USE_GITHUB` | recipe-defined source ref | fetched from GitHub (`GH_ACCOUNT`/`GH_PROJECT`/`GH_TAGNAME`), `WRKSRC = <project>-<ver>/src` | the fetched tag, or `--local-src` |
| embedded-files | recipe-defined source files | embedded in the port's `files/` directory (`${FILESDIR}`) | the ports checkout itself |

For the `USE_GITHUB` layout, `--local-src` substitutes a local checkout for the
GitHub fetch — useful to package code under test without cutting a tag.
`--local-src` does not apply to the embedded-files layout (its source is the embedded
`files/`).

## Target facts (ABI / Python / PHP)

The ABI, Python flavor and PHP version are properties of the **target pfSense
release**, not of the ports checkout. They are taken from the command line (or
asked for) and are **never** read from the ports tree's
`Mk/bsd.default-versions.mk`, because that is a single snapshot whose defaults
can differ from what a given pfSense release actually ships — e.g. the fork tree
may default to `PHP_DEFAULT=8.4` while pfSense CE 2.8 ships PHP 8.3, and
`build-pkg.sh` pins `php=8.3` for exactly that reason.

The per-version facts (FreeBSD major / PHP / Python for each pfSense edition) are
recorded in [`misc/pfSense_versions.md`](misc/pfSense_versions.md). Pass the
values for the edition you are targeting.

## Dependency resolution

The manifest's dependencies are what `make package` records, in two parts:

1. **Declared dependencies** — the port's `RUN_DEPENDS` and `LIB_DEPENDS`. Each
   `target:origin[@flavor]` entry is resolved to a package **name** and
   **origin**:
   - A name-form left side (`py311-sqlite3>0`) yields the name directly.
   - A file-form left side (`${LOCALBASE}/bin/ggrep`) is resolved against the
     dependency port's `Makefile` in the ports tree
     (`PKGNAMEPREFIX` + `PORTNAME` + `PKGNAMESUFFIX`) — e.g.
     `textproc/gnugrep` → `gnugrep`, not `grep`.
   - **Flavors** are honoured: the dependency spec's `@flavor` (or the port's
     default `FLAVORS:[1]`) selects the flavored name — `net/rsync` default →
     `rsync`, `net/rsync@python` → `rsync-python`.
2. **`USES`-injected dependencies** — those the ports framework adds and the
   built package records even though they are not in `RUN_DEPENDS`:
   - `USES=python` → `python<XY>` (`lang/python<XY>`).
   - `USES=php` with `USE_PHP=<ext> …` → `php<XY>` (`lang/php<XY>`) and one
     `php<XY>-<ext>` per extension (origin found by globbing the ports tree,
     e.g. `devel/php83-intl`).

### Dependency versions

The version `make package` records for a dependency is the version of the
**installed binary package** on the build host — which tracks the build host's
repo, not the ports tree (the tree may even be behind, e.g. `rsync 3.4.1_6` in
the tree vs `3.4.3` installed). Therefore:

- **Names and origins are always exact** (derived from the port files).
- **Versions are best-effort** from the ports tree by default (correct for most
  ports, including the `PORTREVISION`, e.g. `grepcidr 2.0_1`).
- For **exact** versions, pass `--repo-catalogue` — the tool reads each
  dependency's version (and origin) from the repo `packagesite`, the same source
  `pkg` installs from. `auto` fetches FreeBSD.org's catalogue for `--abi`.

Note that `pkg add` checks that a dependency is **present**, not its exact
version, so dependency versions do not affect installability — they affect
manifest fidelity only.

## pfB-DNS binaries (dual-architecture payload)

pfBlockerNG stays one architecture-independent (`NO_ARCH`) package. When the acquired
source carries the `go/go.mod` module (one module for all three binaries since #4303) **and** the port installs the DNS proxy
payload (`usr/local/pkg/pfblockerng/dns_proxy/`), the builder cross-compiles the gateway
for FreeBSD amd64 and arm64 and stages both binaries, uncompressed (the `.pkg` already
compresses its payload), mode `0555`:

| Staged file | Runs when `uname -p` is |
| ----------- | ----------------------- |
| `/usr/local/pkg/pfblockerng/dns_proxy/bin/freebsd-amd64/pfb-dns` | `amd64` |
| `/usr/local/pkg/pfblockerng/dns_proxy/bin/freebsd-arm64/pfb-dns` | `aarch64` (or `arm64`) |

`dns_proxy/pfb_dns.sh` picks the right one at runtime. Invoke it as
`/bin/sh /usr/local/pkg/pfblockerng/dns_proxy/pfb_dns.sh [pfb-dns arguments...]`; it
`exec`s the binary, so the binary's exit status is the caller's. It never runs another
architecture's binary. Exit status `3` means no payload is installed at all; status `1`
means a payload is installed but unusable on this machine (unknown machine, or its binary
is missing or not executable). Each says why on stderr. pfB-DNS has no other front end, so
the caller must not fall back to anything: the supervisor starts the wrapper again, no ready
marker is ever published, and the activation's readiness wait fails with the Resolver left moved (the startup notice says why).

**pfb-core** (issue #3841, the Core API daemon). Since #4303 it also runs pfB-DNS and the CrowdSec bouncer
(issue #4069, `docs/specs/crowdsec-integration.md`, the library package `go/pfb_core/crowdsec`) in its own process;
there is no separate bouncer binary. It is the module's main package `go/pfb_core`, built by the helper from the
`vendor/` tree with the flags and checks below into `freebsd-<arch>/pfb-core` (`--target` builds one); the helper records it under
`pfb_core` and refuses a `go/go.mod` without that package. Which modules it may link is not the build's rule but the
boundary test's (`go/pfb_core/boundary_test.go`). A source of the three-module layout #4303 replaced
(`go/pfb_dns_gateway/go.mod` and no `go/go.mod`) fails the build. A recipe without `do-build` has the builder stage
it at `/usr/local/pkg/pfblockerng/core/bin/freebsd-<arch>/pfb-core`, mode `0555`. The go recipe ships it only
when the port's `do-install` installs it and its `NO_ARCH_IGNORE` names it (pfBlockerNG/FreeBSD-ports); its
`do-build` builds it either way. A Nightly package (issue #4322, built from `packaging/` without the ports tree) is
built for one architecture: its build record names the CPU (`matrix_row.arch`), its ABI is `FreeBSD:<major>:<cpu>`,
and it ships that CPU's one binary at `/usr/local/pkg/pfblockerng/core/bin/pfb-core`, the only path the runtime
runs (`pfb_core_binary()`).

- **Source.** Project builds compile the `go/` tree of the attested commit (the same
  `git archive` snapshot as `src/`), never the working tree. Native builds read the live
  tree like every other file; `--gh-tagname` builds read `go/` from the downloaded tarball.
- **Build.** [`scripts/build-pfb-dns.py`](../scripts/build-pfb-dns.py) copies the module
  without any `vendor/`, vendors it with `go mod vendor` (go.sum verifies every
  dependency), and runs `go build -mod=vendor -trimpath -buildvcs=false -ldflags "-s -w"`
  with CGO off, `GOAMD64=v1`, `GOARM64=v8.0` and `GOTOOLCHAIN=local` (it never downloads
  a compiler), after dropping every ambient Go setting but the cache and proxy locations.
- **Version.** The builder passes the version the package carries as `--package-version`
  (issue #4978), which adds `-X main.packageVersion=<version>` to pfb-core's `-ldflags`, so
  Core answers it without the package list. A source older than that variable ignores it. A value with any
  other character than `0-9A-Za-z.+_,`, or without a digit first, is refused. The `do-build` line of the
  [ports recipe](#ports-recipe-for-pfb-dns) does not pass it yet: under real `make` Core's version is `v??`.
- **Target FreeBSD.** Every leg passes its FreeBSD major as `--freebsd-major`: the `--abi`
  major, or the build record's matrix row in a project build. Each binary is checked
  against it before it is kept: ELF64 little-endian, OS ABI FreeBSD, `ET_EXEC`, the target
  CPU; static (no `PT_INTERP`, no `PT_DYNAMIC`); a FreeBSD ABI-tag note whose
  `__FreeBSD_version` names a major no newer than the leg's; and `go version -m` showing
  `GOOS=freebsd`, the `GOARCH`, `CGO_ENABLED=0` and `GOAMD64=v1` or `GOARM64=v8.0`. Go
  missing or too old, a compile error, or any failed check aborts the build: no package is
  written and no binary is left behind. Go stamps FreeBSD 12.3 and links no FreeBSD
  library, so one set of bytes serves every leg from 12 up; the check refuses a toolchain
  that ever stamps newer.
- **Never committed.** The builder reads no binary from the source: a tree that already
  carries `dns_proxy/bin` or `pfblockerng/core/bin` fails the build, and both
  paths are gitignored. A dirty or untracked tree still fails project attestation.
- **Provenance.** Each binary's sha256 is the file checksum in `+MANIFEST`; in project
  mode the build record's `source_sha` pins the source. The same source and toolchain give
  the same bytes (file mtime is `go.mod`'s, or the record's `source_date_epoch`).
- **Skipped.** A port that installs no `dns_proxy` payload (the static-plist channels)
  builds nothing and needs no Go. A legacy source without the module is skipped only by a
  recipe without `do-build`; with the [ports recipe](#ports-recipe-for-pfb-dns) it fails,
  naming the rebase it needs.
- **Which step builds.** A recipe with a `do-build` target builds the binaries itself and
  the builder follows it. A recipe without one builds nothing, and the builder stages
  the binaries from this script (the transitional path for channels whose ports have not
  adopted the recipe).
- **Parity with `make package`.** The port compiles with the Go of its own `USES=go`
  (the fork's `lang/go127`), the builder with the toolchain pinned in
  [`scripts/go_toolchain.py`](../scripts/go_toolchain.py). Byte parity between the two is
  **not required**; what both share is the source, the build flags, the vendored modules
  (`files/modules.txt`) and the ELF and ABI checks above.
- **Measured against a real `make package`.** One manual run, not a gate: FreeBSD
  15.0-RELEASE-p14, `make package stage-qa` of the nightly recipe (FreeBSD-ports
  `c4c922fdec57`, source `fb840986e`), passed.
  - The run set `GH_TAGNAME` in the Makefile (a command-line value replaces the
    `GH_TUPLE` tags), `NO_DEPENDS=yes` and `DEFAULT_VERSIONS=php=8.3`.
  - `stage-qa` is clean only because of `NO_ARCH_IGNORE=pfb-dns`: with it emptied, both
    binaries are flagged.
  - With the same Go (1.26.9) the binaries are byte-identical to the ones this script
    builds on Linux. Against the builder's pinned toolchain they differ only by Go version.
  - Of the 96 paths the real package and the builder's package share, 93 are
    byte-identical. The other three are `info.xml` (the version string) and the two Go
    binaries (Go version). Real `make` also ships three license files the builder does not
    (issue #3530).

## Ports recipe for pfB-DNS

A FreeBSD-ports recipe that builds pfB-DNS itself (nightly now; edge once its release
line carries `go/`) has these parts:

- `USES=go:1.27+,modules,no_targets` (x/net picks its IDNA tables by compiler: go1.27
  selects Unicode 17, which Core's feed corpus and pfb-dns assume, #3982; the modules'
  `go 1.27.5` refuses an older Go, one without every reachable standard-library fix), `NO_ARCH_IGNORE=pfb-core` (`qa.sh` flags every
  FreeBSD ELF in a `NO_ARCH` package otherwise) and an empty `STRIP=` (Go linked the
  binaries stripped already; `INSTALL_PROGRAM` must not rewrite the bytes `do-build` checked).
- `GH_TUPLE`: one entry per module `go/go.mod` vendors, each unpacked to
  `../go/vendor/<module path>` (the module sits beside `src/`, which is `WRKSRC`). Before #4303 the gateway and Core
  had a vendor tree each (`../go/pfb_dns_gateway/vendor/`, `../go/pfb_core/vendor/`); the builder refuses both now.
- `files/modules.txt`: Go's own `vendor/modules.txt` for that tree. GH_TUPLE alone does
  not build, because Go 1.23 and later refuse a vendor tree without it.
- `do-build`, exactly this one line (its continuation lines are indented with tabs in the
  port):

  ```make
  do-build:
      (cd ${WRKSRC:H} && ${SETENVI} ${WRK_ENV} ${GO_ENV} ${PYTHON_CMD} scripts/build-pfb-dns.py \
          --source-root . --out-dir ${WRKDIR}/pfb-dns --go ${GO_CMD} --vendored \
          --modules-txt ${FILESDIR}/modules.txt --freebsd-major ${OSREL:R})
  ```

- `do-install`: the `COPYTREE_SHARE` of the tree, then one `INSTALL_PROGRAM` (mode `0555`)
  per `${WRKDIR}/pfb-dns/freebsd-<arch>/pfb-dns` into
  `${PREFIX}/pkg/pfblockerng/dns_proxy/bin/freebsd-<arch>/`. Never an `INSTALL` line for
  `dns_proxy/pfb_dns.sh`: it stays `0644` and runs as `/bin/sh`.

The builder follows that recipe instead of re-deriving it. It accepts only that `do-build`
line, flag for flag and in that order (any other shape, flag or value is an error that says to
teach the builder), refuses a source tree that already carries `dns_proxy/bin`, and builds the
attested source with its own copy of `build-pfb-dns.py` (never the source's), with the same
`--modules-txt` and the leg's FreeBSD major. Before any Go runs it checks that `GH_TUPLE`,
`GL_TUPLE` and `files/modules.txt` name the same modules at the same versions: every entry
unpacks under `../go/vendor/`; `=>` replace lines and pseudo-versions (which no
tag can name) are refused, and so are a tuple without a `modules.txt` line and the reverse. Two
narrow exceptions, both allowlists in the builder (`_GITLAB_MODULE_HOSTS`,
`_PSEUDO_VERSION_MODULES`; changing either is an owner decision):

- `GL_TUPLE` (`[https://gitlab.com:]account:project:<40 lower-case hex commit>:group/subdir`) may supply
  modules under `modernc.org/` only (the first path element, never the bare host). A module listed twice in `modules.txt` is refused. A commit cannot be compared with a tag offline, so only its
  shape is checked, and the module counts at the version `modules.txt` lists.
- `github.com/remyoudompheng/bigfft`, `go4.org/netipx` (#4033) and `go.starlark.net` (#4365) have no tags, and
  `github.com/zeebo/xxh3` may be pinned to an untagged upstream commit (owner decision 2026-11-24, #4036; it is at a tag
  since #4620): the `GH_TUPLE` entry of one pinned to a pseudo-version names the 12-hex revision that version ends in
  (or the full commit that starts with it).

A `do-build` without `--modules-txt` is refused when the source vendors modules, because a real
`make` would have no vendor tree to build from.

The check compares each module's path and tag (for `GL_TUPLE`, the commit's shape), not the
repository a tuple fetches: whoever reviews the ports PR confirms that every `GH_TUPLE` and
`GL_TUPLE` account and project is the module's own.

### Regenerating GH_TUPLE, GL_TUPLE and modules.txt

Do this whenever `go/go.mod` or `go/go.sum` changes:

1. `cd go`
2. `go mod vendor -o "$VENDOR"` (any empty directory)
3. `modules2tuple "$VENDOR/modules.txt"` prints the `GH_TUPLE` and `GL_TUPLE` lines; prefix
   each subdirectory with `../go/` (`vendor/<path>` becomes `../go/vendor/<path>`).
4. `cp "$VENDOR/modules.txt" <port>/files/modules.txt`
5. Edge only: re-pin the changed tuples in its `distinfo` (`make makesum`, or the `SHA256` and
   `SIZE` of each tarball fetched from its `GH_TUPLE` URL). Nightly carries no `distinfo`: its own
   tarball is the local devel source, which no tag serves, so `make checksum` cannot run there.

### Paired-PR rule

A change to `go.mod` or `go.sum` needs a paired FreeBSD-ports PR that updates `GH_TUPLE` and
`files/modules.txt` of every recipe that tracks that source: nightly for `devel`, edge for its
release line. Until both repositories agree the builder fails closed. The nightly package itself
builds from `packaging/` and no longer reads the recipe (#4322), but the check below still holds
`devel` to it.
A devel PR that changes `go/go.mod`, `go/go.sum` or a `.go` file under `go/` runs
`ports-modules-txt.yml`, which fails until the nightly recipe's `files/modules.txt` equals the PR's
`go mod vendor` output and its tuples pass the builder's tuple check against that modules.txt
(`scripts/check_nightly_tuples.py`, #4007).
`release-published.yml` bumps only `PORTVERSION` (and re-pins the edge port's own tarball in its
`distinfo`), so a release whose
`go.mod` differs from the edge recipe fails at build time, before anything is published.
Check the pair before either lands by dispatching a release-channel build with
`ports_ref=<the ports PR branch>`; a nightly build ignores the ports inputs.

## Fidelity vs `make package`

The output has been diffed field-by-field against a real `make package` build
(on a FreeBSD CI VM) for the **same commit**. Everything derivable from the port
files matches exactly:

- scalar metadata: `name`, `origin`, `version`, `comment`, `maintainer`, `www`,
  `abi`, `arch`, `prefix`, `flatsize`, `licenselogic`, `licenses`, `categories`,
  `desc`, `annotations`;
- every payload file: path, `sha256` checksum, and **permissions**
  (`INSTALL_DATA` → `0644`, `INSTALL_SCRIPT` and `INSTALL_PROGRAM` → `0555` — FreeBSD
  `BINMODE`);
- `directories`; the `install` and `deinstall` scripts (byte-identical, with the
  trailing newline stripped as `pkg create` does);
- the full dependency set: **names and origins**.

Two values are **not derivable from the port files** and so will not match a
specific past build:

1. **File `mtime`** — the install clock. It differs between any two real builds;
   the tool records `0`.
2. **A few dependency versions** — read from the build host's installed binary
   packages (see [above](#dependency-versions)). `--repo-catalogue` pins them.

### Known benign divergences vs current pkg

The field-by-field diff above was a one-time validation; libpkg has since moved.
These divergences are deliberate, interop-safe, and would show up in a fresh
diff (re-run per the runbook step in
[`misc/version-bump-runbook.md`](misc/version-bump-runbook.md) on min-CE bumps /
ports-framework moves):

- **File checksum type**: the tool writes `1$<sha256hex>`; modern `pkg create`
  writes `2$<blake2b-zbase32>`. Type `1` is a registered type the validator
  dispatches on (`pkg_checksum_validate_fileat` parses the `N$` prefix), so
  installs verify fine — but a fresh byte-diff will differ on every `sum`.
- **Tar flavor**: libpkg writes pax-restricted tar; the tool writes plain ustar.
  Identical bytes for short paths; an install path over ustar's 100/155-char
  limits makes Python's `tarfile` raise — loud, and no port path comes close.
- **Payload tar uid/gid**: libpkg on FreeBSD stamps `65534`, the tool `0`.
- **Recipe `CONFLICTS` is deliberately not replayed** (issue #2259). libpkg's
  manifest schema does parse a `conflicts` field, but real `make package` never
  emits it — Netgate's own `pfSense-pkg-pfBlockerNG` artifact carries no
  `conflicts` key in either manifest despite its port declaring `CONFLICTS=`
  (probed from the upstream repo, 2026-08-09) — and guest libpkg aborts
  `pkg add` registering a manifest conflict against a package that is not
  installed (`NOT NULL constraint failed: pkg_conflicts.conflict_id`). Channel
  mutual exclusion rides pkg's file-path collision detection instead.
  Extraction uses the manifest's `uname`/`gname` (`root`/`wheel`) either way.
- **`licenselogic`**: the tool guesses `"and"` for >1 license; the framework
  emits `LICENSE_COMB` verbatim (`dual`/`multi`). No port has >1 license today.
- **`FreeBSD_version` annotation**: a real `make package` always records the
  build host's `__FreeBSD_version`; no CI caller passes `--freebsd-version`, so
  the annotation is absent from CI/release packages. Verified against libpkg
  source (`utils.c` `is_valid_os_version`): with the annotation absent, pkg's
  os-version sanity check is **skipped entirely** (returns valid), not fatal.
  Acceptable — the ADR-20 versioned php/python variant deps are the real guard
  against wrong-edition installs.

## Output format

A `.pkg` is a compressed tar archive (zstd by default; `pkg add` sniffs the
format regardless of extension). Member order matters and is reproduced exactly:

```text
+COMPACT_MANIFEST     # UCL/JSON: metadata only (no files/dirs/scripts)
+MANIFEST             # UCL/JSON: full manifest
/etc/inc/priv/...     # payload files, at absolute paths, root:wheel
/usr/local/pkg/...
...
```

File entries carry `sum` (`1$<sha256hex>`), `uname`/`gname` (`root`/`wheel`),
`perm`, `fflags` and `mtime`; directories carry `uname`/`gname`/`perm`/`fflags`.
The output filename is `<PORTNAME>-<PKGVERSION>.pkg`, where `PKGVERSION` is
`PORTVERSION[_PORTREVISION][,PORTEPOCH]`.

`PORTREVISION` is read directly from the port's Makefile and appended as `_N` when
non-zero (e.g. `4.0.0_2`). A recipe change committed on the ports fork bumps it; the
release automation (`release-published.yml` `sync-ports-fork` job) only drops it when
it moves `PORTVERSION` to a new version, and leaves a rerun of the same version untouched.

## Exit status and output streams

- **stdout**: on success, the absolute path of the written `.pkg` (nothing else),
  so it is safe to capture in a script (`PKG=$(build-pkg-portable.py …)`). With
  `--dry-run`, stdout carries the plan instead.
- **stderr**: progress (`==> …`) and warnings.
- **exit code**: `0` on success; `1` on a build error (with a
  `build-pkg-portable: <reason>` message on stderr); `2` on bad command-line
  arguments.

## Examples

The `--abi` / `--py-flavor` / `--php` values below are the current matrix values for
the version each example targets — always take them from the ci-metadata version
matrix (`supported-versions.json`), never treat them as fixed per edition.

```sh
# 1) Build the local working tree for CE 2.8 (testing channel), into /tmp.
python3 scripts/build-pkg-portable.py --ports ../FreeBSD-ports --local-src . \
    --channel testing --abi FreeBSD:15:amd64 --py-flavor py311 --php 8.3 --out /tmp

# 2) Build the stable channel from the FreeBSD-ports embedded files (embedded-files
#    layout — no --local-src needed; the ports tree carries the code).
python3 scripts/build-pkg-portable.py --ports ../FreeBSD-ports --channel stable \
    --abi FreeBSD:15:amd64 --py-flavor py311 --php 8.3

# 3) Build a specific commit (must have a src/ tree) and pin exact dep versions
#    from FreeBSD.org's repo for the ABI.
python3 scripts/build-pkg-portable.py --ports ../FreeBSD-ports \
    --gh-tagname 3b4b27eb18c12a371d0b80366b8d3f20d201d1d1 \
    --abi FreeBSD:15:amd64 --py-flavor py311 --php 8.3 --repo-catalogue auto

# 4) Target pfSense Plus 26.03, xz compression, keep the work dir.
python3 scripts/build-pkg-portable.py --ports ../FreeBSD-ports --local-src . \
    --abi FreeBSD:16:amd64 --py-flavor py311 --php 8.5 \
    --compression xz --keep-work

# 5) Just inspect the plan.
python3 scripts/build-pkg-portable.py --ports ../FreeBSD-ports --local-src . \
    --abi FreeBSD:15:amd64 --py-flavor py311 --php 8.3 --dry-run
```

## Troubleshooting

- **`fetched tarball has no src/ dir under <project>-<ref>`** — the fetched ref
  predates the `src/` reorganization (e.g. the `v3.2.x` release tags). Fetch a
  ref that has `src/` (`--gh-tagname <branch-or-commit>`) or build from a working
  tree with `--local-src`.
- **`plist lists files the recipe did not stage` / `recipe staged files not in
  the plist`** — the port's `pkg-plist` and `do-install` disagree (drift). Fix
  the port so the two match; the tool deliberately refuses to guess.
- **`unsupported recipe command ${X}`** — the port's recipe uses a command the
  interpreter does not model yet. Add a handler for it (`_cmd_<x>`); do not work
  around it, so the staging stays faithful.
- **`--abi`/`--py-flavor`/`--php not provided`** in a non-interactive context —
  pass the flag; see [`misc/pfSense_versions.md`](misc/pfSense_versions.md) for
  the right value per target.
- **`repo catalogue is zstd; install zstd …`** — a `packagesite.pkg` is
  zstd-compressed; install the `zstd` binary or the Python `zstandard` module, or
  point `--repo-catalogue` at a plain `packagesite.yaml`.

## Use in CI

The ADR-04 smoke gate builds the branch `.pkg` with this tool on a plain Linux
runner — `.github/workflows/build-pkg-linux.yml` builds the **nightly** package by default
from [`packaging/`](#nightly-from-packaging), with no FreeBSD-ports checkout (`devel` pairs with
`pfSense-pkg-pfBlockerNG-nightly`; a release line clones the ports tree for its `edge` recipe).
`scripts/build-leg.sh` stamps the Nightly version from the checkout:

```sh
python3 scripts/build-pkg-portable.py \
  --channel nightly --local-src . \
  --pkgversion "$(sh scripts/nightly-pkgversion.sh "$(git rev-parse HEAD)")" \
  --abi FreeBSD:15:amd64 --py-flavor py311 --php 8.3 --out out
```

It publishes the same `pfBlockerNG-pkg` artifact (`out/*.pkg`) that `smoke-single.yml`
installs, with no FreeBSD VM / KVM / image cache — so it is far faster than the
FreeBSD build it replaced. Because `pkg add` checks a dependency is *present* (not
its version), the portable `.pkg` installs on the baked-deps smoke image
identically to a `make package` one. This tool is the **sole** `.pkg` builder for
both CI and releases — the FreeBSD `make package` workflow (`build-pkg.yml` /
`scripts/build-pkg.sh`) was retired, since the one thing a port compiles, pfb-dns in the
go recipe's `do-build`, is built here by the same `scripts/build-pfb-dns.py` the recipe runs.

## See also

- [`.github/workflows/build-pkg-linux.yml`](../.github/workflows/build-pkg-linux.yml)
  — the Linux build that drives this tool (smoke, UI, and release artifacts).
- [`scripts/README.md`](../scripts/README.md) — overview of the dev scripts and
  the two install paths (rsync overlay vs `.pkg`).
- [`misc/pfSense_versions.md`](misc/pfSense_versions.md) — per-version base facts
  (FreeBSD major, PHP, Python) and the runtime dependencies.
- `tests/test_build_pkg_portable.py` — unit tests for the evaluator, recipe
  interpreter, dependency resolution, and archive emission.
