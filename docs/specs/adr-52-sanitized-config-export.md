# Spec: sanitized configuration export (Diagnostics page)

Migrated from `legacy/ADRs/ADR_52_Sanitized_Config_Export/` (Proposed, never implemented) under
wayfinder map [#1383](https://github.com/pfBlockerNG/pfBlockerNG/issues/1383), spec ticket
[#1441](https://github.com/pfBlockerNG/pfBlockerNG/issues/1441). Requirements and rationale
migrate; the ADR's phase plan and phase-prompt files are obsolete under the fresh-session
workflow and do not. All of the ADR's open forks were resolved with the owner in #1441.

**Rescope (owner, 2026-12-11, [#1485](https://github.com/pfBlockerNG/pfBlockerNG/issues/1485#issuecomment-7624543136)).**
The spec predates Core. The export now has two parts: pfBlockerNG's own settings in the
pfSense `config.xml`, and every Core setting. Secrets and sensitive information are
redacted from both. Diagnosing the Outpost and the platform drivers needs the settings as
pfSense stores them beside the settings Core holds. The sections below carry this change.

**Privacy option (owner, 2026-12-24).** Secrets are always removed. The names and addresses of
users and devices are not secrets, but the file is made to be attached to public issues. A
checkbox on the page, on by default, replaces them with stand-ins; a user who turns it off
gets the real ones, except for MAC addresses, which are always replaced. The same revision closes four leaks that the older text left open:
credential sets, feed request headers, keys in the path of a feed URL, and settings stored
as encoded text.

## Goal

Give users a one-click, read-only **"Export sanitized configuration"** action on a new
top-level **Diagnostics** page. The export emits, with secrets and private data removed, as
one downloadable file safe to attach to a bug report:

- **pfSense part:** pfBlockerNG's own settings in `config.xml`: the
  `installedpackages/pfblockerng*` sections.
- **Core part:** every Core setting, as Core's `GetSettings` answers it.

Today the bug-report template asks users to redact `config.xml` by hand — error-prone, and the direct cause of thin bug reports.

## Fixed constraints

- PHP 8.3 (pfSense CE 2.8). No Python, no shell on the appliance.
- **Read-only**: the export reads `/conf/config.xml`, the feeds catalog and Core's settings, mutates nothing,
  writes nothing, triggers no reload.
- **Scope**: only the `installedpackages/pfblockerng*` sections of `config.xml` and Core's
  settings are ever emitted — nothing else from `config.xml` (interfaces, VPN, certs, users,
  other packages, and the aliases, rules, NAT rules and VIPs pfBlockerNG manages).
- **Core unreachable**: the export still emits the pfSense part and states in the file that
  the Core part is missing and why.
- **Under-redaction is the reject criterion**: if a known secret class cannot be reliably
  removed (neither pattern-redacted nor safely dropped wholesale) without gutting the
  export's usefulness, the button does not ship — a leaky "sanitized" export is worse than
  none. Fall back to the issue-template manual-redaction guidance.
- Config access: the whole-section structural read of `installedpackages` is a
  section-level read, not a registered `pfblockerng*` scalar — no registered scalar may be
  touched through a raw `config_*_path` (see `docs/misc/config-gateway.md`).
- Engine code (`.inc`) returns/throws — no `die()`/`exit()`; the page may `exit` after
  streaming, as the log page does.
- New shipped files need no packaging change: the package is built from `packaging/nightly`,
  which takes all of `src/` (the ports on the `pfBlockerNG/FreeBSD-ports` fork list none of the
  files added since 4.0).
- Front-end change ⇒ Tier A UI coverage; the download+content assertion is observable only
  in Tier B ⇒ Tier B required for it.
- Cite symbols, not line numbers, in derived work — line drift in `pfblockerng.inc` is
  universal.

## Decisions

### Engine

- New engine `pfblockerng_diagnostics.inc` (under `src/usr/local/pkg/pfblockerng/`), which
  keeps the logic out of the package's main file: the class `PfbDiagExport`, one object an
  export, made with the state of the checkbox and the feeds catalog.
  - `export(string $file): string` selects the `installedpackages/pfblockerng*` nodes of the
    **stored XML text** by DOM/XPath (no config-array round-trip), applies the wholesale drops,
    adds the Core part, sanitizes both, and answers one document with the root
    `<pfblockerng_sanitized_export>`.
  - `classOf(array $path): ?string` answers the class of a setting; NULL for an unknown one.
- **Core part**: read through `pfb_core_call('GetSettings')` and written as JSON text in one
  `<core>` element of the same document. Core already reads a field its schema marks `Secret`
  back only as set or unset. The export keeps that and applies the rules below to the Core
  part too, since some fields that can hold a secret are not marked (`headers[].value`,
  `basicPassword`, `basicUser`, `proxyUser`, `maxmindAccount`).

### Redaction model: every setting has a class

One table in the engine gives each known setting of both parts a class. **A setting that the
table does not name is written as `REDACTED`**, so a new or forgotten field cannot leak. In
the Core part this is about text: a switch or a number keeps its value. The table goes by the
name of a setting, and by its parent's name too where its own says too little (`name`, `id`,
`value`).

| Class | Holds | Stand-ins on (default) | Stand-ins off |
|---|---|---|---|
| plain | switches, numbers, choices, names of feeds, feed groups and aliases, public domains | kept | kept |
| secret | anything that signs in somewhere | `REDACTED` | `REDACTED` |
| URL | feed sources and service addresses | see URLs | see URLs |
| personal | names and addresses of users and devices | stand-in | kept |
| a MAC address in any of these | an identifier of a user, or a note | stand-in | stand-in |
| free text | descriptions, and the comments in lists | `REDACTED` when not empty | kept |

- **Wholesale drops** (before anything else): the entire `pfblockerngsync` node (sync
  password and peer firewall addresses) and the `hooks` subtree under `pfblockerng/config`.
- **DOM walk, never a regex over serialized text**: the engine walks the `DOMDocument` and
  replaces an element's text **and CDATA** children. pfSense's `$cdata_fields` form
  (`<password><![CDATA[…]]></password>`) survives a `(<tag>)[^<]*` pattern.
- **Word pass on top of the table**: an element or JSON field whose name ends in one of the
  harness scrubber's `_SENSITIVE_TAG_WORDS` (`tests/smoke/helpers.py`; any case, optional
  plural `s`) is `REDACTED`, whatever the table says. The harness list is the floor. The one
  exception is a feed's `credential`, which only names a credential set.
- **Always secret, though the names do not say so**: `maxmind_account`, the user names of
  proxies, feeds and category providers, every `value` of a credential set
  (`pfblockerngcredentials`), and every `value` of a feed's request header. The names of the
  sets, of their values and of the headers stay.
- **Encoded text**: a setting stored as base64 (custom lists, suppression lists, the
  whitelist, the regex list, `pfb_client_policies`) is decoded, treated line by line or as
  JSON, and written as readable text. One that cannot be decoded is `REDACTED`.
- **URLs**: an address that the feeds catalog holds stays as it is: it has a field's name where
  a key goes. In any other, userinfo becomes `REDACTED@`, the entire query string `?REDACTED`,
  with no list of parameter names to keep current, and the path `/REDACTED`, since some
  providers put the key there. The host stays, unless it is personal (below). A URL with an
  `@` after its host is `REDACTED` whole: its login has a `/`, `?` or `#` of its own. So is a
  source that is no URL, such as an rsync module or a local file, unless it is an AS number, a
  country, a continent, a domain or a file of the GeoIP database. The name of a custom DNS server is `REDACTED`: some providers put the
  account's id into it. So is the server's IPv6 address, for the same reason.

### Stand-ins

A stand-in is a **fake but valid value of the same kind**, so the file still reads, and
parses, like real settings. One value gets one stand-in in the whole file, in both parts.

- **Which values**: every value of a personal setting (users and their identifiers, User
  Groups and Group Policies with their ids, the schedules they name, networks, the Group Policy bypass list, the box's
  own addresses, the proxy's host, the pfB-DNS name). Beyond those settings: every private
  address and every local host name found in a kept value, also one escaped for a regular
  expression. A public address that a personal setting holds, or that is in a network it holds,
  is replaced wherever it appears; so is a public IPv6 address made from a MAC address. A
  public name of the box, its proxy or its CrowdSec server is replaced the same way. A public
  network around such an address, or a neighbour in it, stays unless a personal setting holds
  the network: nothing says how large the user's network is. A regular expression that writes a
  dot in another way than `\.` keeps what it names.
- **A local host name** is under the box's own domain, or ends in `.local`, `.localdomain`,
  `.lan`, `.internal`, `.fritz.box`, `.home.arpa`, `.in-addr.arpa` or `.ip6.arpa`. The host of a URL is local
  without a dot too. The engine reads `system/domain` for this test alone and
  never writes it.
- **Private IP addresses** (RFC 1918, 100.64.0.0/10, link-local, IPv6 ULA) get another address
  of the same private range. The mapping keeps shared prefixes: two addresses that share their
  first n bits still share exactly n after it. A client stays inside its network, and a network
  keeps its prefix length. Each bit after the range's own prefix is flipped or not by an HMAC of
  the bits before it, under a random key made for each export and never written. A whole private
  range, such as `10.0.0.0/8`, loopback and the unspecified address stay as they are.
- **Public IP addresses** get one of `198.18.0.0/15` or `2001:db8::/32` by the same mapping. A
  public network as wide as these, or wider, stays: it names nobody.
  With hundreds of public clients from all over the Internet, two of them can get one address:
  the range for tests has 131,072.
- **MAC addresses** get `02:00:00:00:00:01` and on (locally administered, so no vendor's) in
  **both** states of the checkbox: which user has one matters for a diagnosis, the address
  itself does not. With the checkbox off, an IPv6 address made from a MAC address stays, as
  every IP address does.
- **Names**: `user-1`, `user-group-1`, `policy-1`, `schedule-1`, `host-1.home.arpa`.
- **Limits**, stated on the page: a name typed into the name of a feed or an alias stays, and an
  address range keeps its ends in order but not its size. Two exports of one box have different
  stand-ins, so they cannot be compared address by address.

The document's root carries `stand-ins="on"` or `"off"`, so that a reader knows whether the
addresses are real.

### Inventory test (fork resolved in #1441: adopted)

A CI test walks `pfb_cfg_registry()` (`pfblockerng_extra.inc`), the other known
`installedpackages/pfblockerng*` keys and Core's schema (`GetSettingsSchema`), and **fails when
the engine's table does not name a setting**, or when it calls a field plain, personal, URL or
free text that Core marks `Secret`. At run time such a setting is only `REDACTED`; the test
makes the author classify it when it is added, one line each.

### Page, tab, ACL, download

- **Top-level Diagnostics tab** (fork resolved in #1441: confirmed): new page
  `pfblockerng_diagnostics.php` (under `src/usr/local/www/pfblockerng/`); the tab is added
  to every page's `$tab_array` (the bar is per-page — no shared tab list). The export is
  the page's first card; the ADR-34 triangulator and the #364 rule-lookup later add cards
  to this page and reconcile to this location (ADR-34's "under Reports" draft is
  superseded). #4301 adds its card here too; whichever lands first adds the page.
- **Checkbox** "Replace the names and addresses of users and devices", checked on every load
  and not stored. Its help says what is replaced, that secrets and MAC addresses are removed either way, and to
  look through the file before attaching it.
- **Download**: POST handler streams the string using the existing `pfblockerng_log.php`
  attachment pattern (`Content-Type: application/octet-stream` + `Content-Length` +
  `Content-Disposition: attachment`); filename `pfblockerng-config-sanitized.xml`.
- **ACL**: no new priv — the page path is added to the existing
  `page-firewall-pfblockerng` `match[]` list in `pfblockerng.priv.inc`.

## Acceptance criteria

1. The Diagnostics page renders: Tier A 200, page marker present, no new `php_error.log`
   line; the Diagnostics tab is present on the pages that render the bar.
2. The Export action returns a downloadable XML file
   (`Content-Disposition: attachment`, filename `pfblockerng-config-sanitized.xml`).
3. **Adversarial fixture (PHPUnit, red→green, branch-covered)**: against a config fixture
   seeding every known secret — `maxmind_key`, `maxmind_account`, `asn_token`, a credential
   set, a feed's request header, basic-auth fields, a feed `<url>` with `?token=…`, with
   userinfo and with a key in its path, `varsyncpassword`, a hook, and generic
   `<password>`/`<secret>`/`<apikey>`/`<…token>` tags — each seeded in **both** plain
   entity-escaped text AND the CDATA form, and the same for the Core part, **no secret value
   appears in the output**, in either state of the checkbox. Every expected non-secret is
   present (feed alias names, formats, actions, list and mode settings, `maxmind_locale`, the
   host of each public feed). Each rule has a positive case AND a kept near-miss
   (`maxmind_locale` kept, `maxmind_account` redacted; a catalog feed's path kept, another
   path hidden). The dropped sections are wholly absent.
4. **Parity test**: the shipped word set is a superset of the harness
   `_SENSITIVE_TAG_WORDS` (Python test parsing the `.inc`), so the product never redacts
   less than the smoke diagnostics already do.
5. **Inventory test**: green, and demonstrably red when a setting of `pfb_cfg_registry()` or of
   Core's schema is missing from the table. An unknown setting reads `REDACTED`.
   **Stand-in tests**: with the checkbox on, no seeded name, address, MAC address or local host
   name appears in either part, encoded lists included. One value has one stand-in in both
   parts, two clients share none (public ones: within the limit above), a client stays inside its network, and a public address
   in a custom list stays. With it off, the real values are there, but
   for the MAC addresses, which stay stand-ins.
6. The export reads `/conf/config.xml`, the feeds catalog and Core's settings only, and emits only
   the `installedpackages/pfblockerng*` sections and Core's settings. The Core part carries
   every Core setting, no secret value, and a clear marker when Core cannot be reached.
7. Access is governed by the existing `page-firewall-pfblockerng` priv.
8. Green CE+Plus Tier A fan-out; Tier B POSTs the export and asserts the attachment header,
   a seeded non-secret present, and a seeded secret absent from the downloaded body. It does so
   in both states of the checkbox, and finds a seeded client address only with it off.
9. The package that CI builds holds both new files (the Tier A and Tier B runs install it).

Out-of-CI confirmation (documented, not an acceptance gate): on a real box with a MaxMind
key, a token-bearing feed URL, a configured sync peer, and an update hook — export, open
the file, confirm all secrets gone and the feed lists/settings present and useful.

## Out of scope

- The Block Triangulator (#294 / ADR-34) and the rule-lookup (#364) — the page is shaped
  to host them later, not built here.
- Centralizing the per-page tab bar (future tools add cards, not tabs — the tab sweep is
  paid exactly once, here).
- A whole-system sanitized export (pfSense core already scrubs+dumps the whole config;
  this stays pfBlockerNG-scoped).
- `config.xml` schema changes or migrations.
- Import/restore of a sanitized export (lossy by design).

## Open forks

None. The three forks recorded in the migration matrix (feed-URL strip granularity,
registry-walk inventory test, Diagnostics tab placement) were resolved with the owner in
[#1441](https://github.com/pfBlockerNG/pfBlockerNG/issues/1441).
