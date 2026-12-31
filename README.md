<div align="center">

<img src="docs/assets/logo.svg" alt="pfBlockerNG logo" width="150">

<h1>pfBlockerNG</h1>

<p><strong>This is the OFFICIAL repository for pfBlockerNG</strong></p>
<p>pfBlockerNG is created by <a href="https://github.com/BBcan177">BBcan177</a>, who designs, supports and maintains it with <a href="https://github.com/andrebrait">André Brait</a>.</p>
<p>
  <a href="https://github.com/pfBlockerNG/pfBlockerNG/actions/workflows/test.yml"><img src="https://img.shields.io/github/actions/workflow/status/pfBlockerNG/pfBlockerNG/test.yml?branch=devel&label=tests" alt="Tests"></a>
  <a href="https://github.com/pfBlockerNG/pfBlockerNG/releases"><img src="https://img.shields.io/github/v/release/pfBlockerNG/pfBlockerNG?label=release&color=blue" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/pfBlockerNG/pfBlockerNG?color=green" alt="License: Apache-2.0"></a>
</p>

</div>

pfBlockerNG downloads curated IP and domain feeds and turns them into live
firewall and DNS policy: IP feeds become firewall rules, GeoIP lets you block
or permit by country, and DNSBL enforces domain blocklists in front of the
Unbound resolver. It adds reports, alerts, a dashboard widget, and HA/CARP
sync on top.

> [!NOTE]
> For day-to-day usage and configuration, start with the
> [official pfBlockerNG documentation](https://pfblockerng.com/).

## Features

- **IP blocking** — IPv4/IPv6 feeds become firewall rules (Deny / Permit /
  Match, inbound/outbound), with dedup, CIDR aggregation, and Exempt groups that
  take addresses out of the block lists.
- **GeoIP** — block or permit by continent or country (MaxMind GeoLite2, IPinfo Lite or IP2Location LITE).
- **DNSBL** — domain blocklists enforced in front of the Unbound resolver;
  Null (`0.0.0.0` / `::`), NXDOMAIN or NODATA responses, SafeSearch enforcement, and per-name reports.
- **Adblock Plus / EasyList feeds** — full ABP syntax: allow (`@@`) exceptions,
  regex rules, and `$important` / `$badfilter` precedence.
- **IDN homoglyph protection** — blocks deceptive cross-script look-alike
  domains, e.g. a Cyrillic `аpple`.
- **Zero-downtime DNSBL updates** — updates swap the blocklist without
  restarting Unbound; queries keep flowing.
- **Aggregated ("Uber") aliases** — opt-in aliases holding the combined,
  CIDR-aggregated set of a whole action type, for use by your own rules or an
  external service such as HAProxy.
- **Update Hooks** — run your own `pre`/`post` scripts on each update pass.

> [!WARNING]
> **The `pfB_` alias prefix is reserved.** pfBlockerNG recognizes its own
> firewall aliases by the `pfB_` prefix and deletes any `pfB_`-named alias it
> does not currently manage. Never give your own aliases a `pfB_` name; they
> can still reference `pfB_*` aliases as members.

## Installation

> [!TIP]
> The package repository's landing page —
> **[pkg.pfblockerng.com](https://pkg.pfblockerng.com)** — is the
> main installation page: current versions, ready-to-copy commands, and older
> releases, per pfSense edition.

Run this **on the firewall** over SSH (as root), picking the channel you want:

```sh
fetch -qo - https://pkg.pfblockerng.com/install.sh | sh -s -- --channel stable
```

One command from **any** starting state: a fresh firewall, an existing Netgate
Package Manager install, a legacy `pfSense-pkg-pfBlockerNG-devel` install, or an
install already on a different channel. It subscribes the firewall to the
channel, installs or moves the package onto it, and is safe to re-run — a
firewall already converged performs no changes.

The script detects your pfSense edition and version, configures the matching
package catalog, and keeps it correct automatically across pfSense OS upgrades.
The repository takes precedence over the Netgate catalog, so the
webConfigurator's **Install**/**Update** buttons pick up its builds too.

Scripts and configuration management should use the form below instead of the
one-liner. It exits non-zero when the download fails or comes back empty, which
the piped form cannot report:

```sh
t=$(mktemp "${TMPDIR:-/tmp}/pfb-install.XXXXXX") && fetch -T 60 -o "$t" https://pkg.pfblockerng.com/install.sh && [ -s "$t" ] && /bin/sh "$t" --channel stable; e=$?; [ -n "$t" ] && rm -f "$t"; (exit $e)
```

Four channels are available, selected with `--channel`. They all publish the
**same** package name — `pfSense-pkg-pfBlockerNG` — from separate catalogs, so
a firewall subscribes to **exactly one** channel and the script removes any
other pfBlockerNG repository it finds:

| Channel | `--channel` | For |
|---------|-------------|-----|
| **Stable** | `stable` | Production use |
| **Testing** | `testing` | Prereleases validating the next stable |
| **Edge** | `edge` | Prereleases opening the next release family |
| **Nightly** | `nightly` | Bleeding edge, not for daily use: snapshot builds of the development tip |

Choose **stable** unless you specifically want to track prerelease builds.

pfBlockerNG may also be available from pfSense's built-in Package Manager
(**System ▸ Package Manager ▸ Available Packages**) — see
[Other installation methods](#other-installation-methods).

Once installed, the interface lives in the webConfigurator under
**Firewall ▸ pfBlockerNG**.

### Switching channels

Run the same one-liner as [Installation](#installation), just with a
different `--channel`:

```sh
fetch -qo - https://pkg.pfblockerng.com/install.sh | sh -s -- --channel edge
```

It moves the subscription, moves the installed package onto it, replaces a
legacy suffixed install (`pfSense-pkg-pfBlockerNG-devel`, `-nightly`) with the
canonical package, and verifies the result — identity, source repository,
version, installed files, and your pfBlockerNG configuration — before
reporting success. It refuses to touch anything it cannot verify, and going
**back** to a slower channel works the same way (that direction is a
downgrade, which is exactly the operation it performs). Moving **across**
release families (not just channels) prints a warning and proceeds — older
builds may not understand configuration state a newer build wrote.

> [!CAUTION]
> Back up the pfSense configuration (**Diagnostics ▸ Backup & Restore**) before
> moving to an older version. Older package artifacts remain available, but may
> not understand state written by a newer package; configuration or enforcement
> may fail. Recover by restoring that pre-move backup.

## Version upgrades

The **Software** tab shows your channel and installed version against the
repository's latest, and can check for and install updates for you. Upgrades
stay **within the channel you are subscribed to**; to move to a different one,
see [Switching channels](#switching-channels). A background check, at most once
an hour, also raises a pfSense notification — once per new version — when a
newer build is available; a checkbox on the tab turns it off.

Upgrading from the command line works too:

```sh
pkg upgrade pfSense-pkg-pfBlockerNG
```

> [!NOTE]
> On an install from the Netgate catalog the Software tab is absent —
> pfSense's own update badge already covers those installs.

### Updates run in pfBlockerNG Core

Since issue #3977, pfBlockerNG Core (`pfb-core`) runs
every Update: it downloads and parses the feeds, runs the per-feed scripts and
the Update hooks, and builds the DNSBL and IP data; the package then applies
the result to pfSense. What changes for you:

- **Hooks** keep the variables listed under [Update Hooks](#update-hooks),
  `PFB_TRIGGER` included, with the same values. Their output now
  appears in the Update log while they run.
- **A saved change waits for an Update.** A message on the settings pages
  names the pages the waiting changes are from, and **Run Now** on **Update**
  applies them at once. With a manual XMLRPC sync, the other nodes get them with
  that Update too.
- **Turning pfBlockerNG or pfB-DNS on or off** asks Core for an Update when you
  save, which applies the waiting changes too. If one is already running, the page
  says so and the change stays pending until a later Update applies it.
- **How a service runs applies when you save:** the ports, certificate, addresses,
  DNS servers and limits of pfB-DNS, DNS Reply Logging, DNSBL Control and SPOA.
- **CrowdSec** is independent of Updates. Its page applies a change when you save
  and, with a manual XMLRPC sync of scope "Policy", sends the whole policy to the
  other nodes, with the changes that still wait here.
- **Temporary DNSBL unlocks** from the Alerts page are held by Core and take
  effect within about 10 seconds, when pfB-DNS next reads them.
- **Removed command-line verbs:** `pfblockerng.php dc`, `dcc`, `bu`, `al`,
  `asn`, `asn_shell`, `bl`, `bls`, `uc`, `gc` and `ugc`. Core downloads GeoIP, ASN, TOP1M
  and the Blacklist categories in the Update that needs them, and converts the
  GeoIP lists again after a MaxMind locale change. `pfblockerng.php cron`,
  `update`, `updateip` and `updatednsbl` still work but are deprecated: each
  starts an Update through Core.
- The **Clear Resolver Cache** DNSBL setting is removed.

## Usage

The [official documentation](https://pfblockerng.com/) is the
general configuration reference. Two additions are worth calling out.

### Update Hooks

Run your own script before (`pre`) or after (`post`) every Update — for
example, to reload a downstream service when the blocklist changes. Hooks are
started by pfBlockerNG Core (`pfb-core`), which runs every Update; a `post` hook runs once the firewall and DNSBL changes have been
applied. Create
the script on the Update page's **Edit Hooks** tab, or place it on the firewall
in `/usr/local/pkg/pfblockerng/hooks/`, named `hook_pre_<name>.star` or
`hook_post_<name>.star`, then enable it on the **Hooks** tab. A Starlark hook runs as the unprivileged `_pfblockerng` account,
which must be able to read the file (`chgrp _pfblockerng` and `chmod 0640`); a shell or Python hook runs
as root. Every hook has a timeout; a failing hook is logged and never aborts
the update.

A Starlark hook (`.star`) needs no interpreter on the box: pfBlockerNG Core
calls its `hook(ctx)`, where `ctx` holds the values below, keyed in lower case
without `PFB_` (`ctx["trigger"]`); the flags are booleans and the changed
aliases and groups are lists. Besides `print()`, `json`, `csv` and `load()`, a hook
gets `http.get(url, headers = {}, timeout = 30, follow_redirects = False)` and
`http.post(url, body, headers = {}, timeout = 30, follow_redirects = False)`, which
return `{"status", "body"}`. A redirect fails the request unless the hook gives
`follow_redirects = True`. The new address, which can be on another host, then gets
the hook's headers (`Authorization` and `Cookie` only on the same host or a subdomain
of it). A `307` or `308` redirect sends it the same request with its body; any other
turns a `POST` into a `GET` without the body. A redirect from HTTPS to HTTP always
fails. A `Host` header is sent in place of the address's host and port. An HTTPS
certificate must still match the address, a redirect to a full URL drops the header,
and an HTTP proxy sends an `http://` request to the host in the header. A Starlark
hook cannot start a program: a shell or Python hook can.
Shell (`.sh`) and Python (`.py`) hooks are deprecated: they need a
`#!` line and the execute bit, and pfBlockerNG provides no Python.
Every Starlark script, a hook or a list pre or post script, runs in a child that is stopped once it
holds more than a quarter of the box's physical memory, at most 2 GiB (a sampled threshold, checked
every few milliseconds, so one large allocation can pass it before the child stops); a list script
reads at most 128 MiB of input, and `json.decode()` refuses a document of more than 2,000,000 arrays
and objects or 20,000,000 values (and one nested more than 100 levels). That refusal is an error even when `json.decode()` is given a
`default=`: the default stands only for text that is not valid JSON.
`csv.read_row(line)` returns the fields of one line of CSV as a list of strings, `[]` for an empty line. Text of more
than one line is an error, so call it for each line. A damaged line, such as one with a quote that has no end, can have
fewer fields than the others.

A Starlark hook can use credential sets (**Feeds > Credentials**): select them
in the hook's **Credential Sets** column on the **Hooks** tab. The hook reads a
value as `ctx["secrets"]["<set>"]["<field>"]`, a string; `ctx["secrets"]` holds
the selected sets alone, and is empty without one. The values reach the hook on
a channel of its own, never on a command line or in the environment.
pfBlockerNG writes them as `[redacted]` wherever the hook's output goes (Core's
output, the main log and the Update's log), also in the URL of a failed
request: as typed, without the spaces around them, and URL-encoded. A value of
under six bytes, or one the script changes in another way, it cannot recognize.
A hook whose set does not exist on the firewall, or has a field without a
value, does not run; the log names the set, and the field without a value, and
the Update goes on. For example, a `post` hook that sends a message with the
token of the set `telegram`:

```python
def hook(ctx):
    telegram = ctx["secrets"]["telegram"]
    http.post(
        "https://api.telegram.org/bot" + telegram["token"] + "/sendMessage",
        json.encode({"chat_id": telegram["chat"], "text": "pfBlockerNG updated"}),
        headers={"Content-Type": "application/json"},
    )
```

A secret written into the script itself is the administrator's own
responsibility: pfBlockerNG does not know it, and it can reach the logs.

A shell or Python hook receives what changed in environment variables:

| Variable | Value |
| --- | --- |
| `PFB_WHEN` | `pre` or `post` |
| `PFB_TRIGGER` | `update` for **Run Now** with nothing forced, or an automatic Update that only applies saved settings; `force-reload` for **Run Now** with only **Process Again**; `cron` for a scheduled Update or a retry, which also apply saved settings that wait, or **Run Now** with a **Force Download** other than **None** |
| `PFB_IP_CHANGED` | `1` if a firewall **rule** changed in this Update — a content-only alias refresh leaves it `0` |
| `PFB_DNSBL_CHANGED` | `1` if DNSBL data changed in this Update |
| `PFB_CHANGED_IP_ALIASES` | space-separated IP aliases (`pfB_*`) whose contents changed (empty when none) |
| `PFB_CHANGED_DNSBL_GROUPS` | space-separated DNSBL groups (`DNSBL_*`) updated (empty when none) |
| `PFB_STATUS` | reserved — currently always `ok` |
| `PFB_POST_INSTALL` | `1` in the Update that follows an install or upgrade, else `0` |
| `PFB_PRE_UNINSTALL` | `1` when the hooks run for the pre-uninstall teardown, else `0` |
| `PFB_PKG_OP` | package-manager operation behind the run — `install`, `upgrade`, `reinstall`, `delete`, or empty on a normal scheduled or manual Update |

> [!TIP]
> To act when the blocklist **data** changed, guard on a **non-empty**
> `PFB_CHANGED_IP_ALIASES`, not `PFB_IP_CHANGED=1` — the latter fires only on
> a rule change and misses content-only feed refreshes.

For a worked example — a `post` hook that reloads HAProxy when pfBlockerNG's
aggregated aliases change — see
[this gist](https://gist.github.com/andrebrait/ee3a39dac388db0f2581be3a19449a7c).

### DNSBL Control (CLI)

When **DNSBL Control** is enabled (DNSBL settings), DNSBL can be driven at
runtime from the local root CLI — manually or from CRON/Scheduler tasks; all
events are logged to the Reports tab:

```sh
pfblockerng dnsbl-control disable [seconds]   # seconds: 1-3600
pfblockerng dnsbl-control enable
pfblockerng dnsbl-control addbypass <ip> [seconds]
pfblockerng dnsbl-control removebypass <ip>
```

> [!IMPORTANT]
> The older DNS-TXT transport (`drill TXT python_control.*`) is **deprecated**,
> off by default, and will be removed in a future release — switch any
> scheduled task to the CLI above.

## Other installation methods

### pfSense Package Manager

pfBlockerNG may also be available from pfSense's built-in package catalog:
in the webConfigurator go to **System ▸ Package Manager ▸ Available
Packages** and search for `pfBlockerNG`. Netgate controls whether — and
which version of — the canonical `pfSense-pkg-pfBlockerNG` that catalog
carries, and it generally lags this repository's releases.

### Migrating a legacy install

Installs made before the four-channel catalogs carry a suffixed package name —
`pfSense-pkg-pfBlockerNG-devel` or `pfSense-pkg-pfBlockerNG-nightly`. Those
names are no longer published, so they receive no further updates. Move one onto
a channel with the same one-liner as [Installation](#installation): it removes
the legacy package, installs the canonical `pfSense-pkg-pfBlockerNG` from the
channel you named, and verifies your configuration survived.

### Retained package versions

Each channel catalog keeps several recent versions, and a faster channel also
keeps everything its slower channels still carry — so an older build stays
available in the catalog you are already subscribed to. The
[repository landing page](https://pkg.pfblockerng.com) lists the retained
versions per pfSense edition, with their commit and date. Moving to one of them
is a channel-style downgrade; see the caution under
[Switching channels](#switching-channels).

### Building from the FreeBSD ports tree

On a FreeBSD machine with the ports tree available, the package can be built
directly — `make package` in `net/pfSense-pkg-pfBlockerNG` (stable) or the
channel recipe you want, e.g. `net/pfSense-pkg-pfBlockerNG-nightly` (the line the
`devel` branch builds); the resulting `.pkg` lands in `work/pkg/`.

## Documentation

- **Using pfBlockerNG:**
  [official user documentation](https://pfblockerng.com/).
- **pfB-DNS encrypted DNS discovery:**
  [Kea DNR, Android DoT, certificates, and public-address DDR](docs/user/pfb-dns/encrypted-dns-discovery.md).
- **CrowdSec bouncer:**
  [setup, rules, status, metrics, HA sync, and migration from the CrowdSec package](docs/user/crowdsec/bouncer.md).
- **Installing project builds:**
  [package repository](https://pkg.pfblockerng.com).
- **Developing, testing, and releasing this package:**
  [CONTRIBUTING.md](CONTRIBUTING.md).

## License & credits

Licensed under the **Apache License, Version 2.0**.

- Created by: [BBcan177](https://github.com/BBcan177).
- Copyright © 2015–2026 Rubicon Communications, LLC (Netgate) and contributors.
- GeoIP data by MaxMind Inc. (GeoLite2), IPinfo (IPinfo Lite) or [IP2Location LITE](https://lite.ip2location.com).
- ASN data by IPinfo (IPinfo Lite) or [IP2Location LITE](https://lite.ip2location.com).
