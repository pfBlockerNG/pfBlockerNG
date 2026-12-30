# Config gateway (PfbConfig) — reference

Scope: PfbConfig gateway contract, storage adapters, field inventory. Load when:
touching config fields, `PfbConfig`, or forward-upgrade behaviour.

Deep reference for ADR-28/29 config-storage adapters and `PfbConfig` gateway: gateway contract,
storage adapter rule, mechanics needed when adding field, preserving behaviour through upgrade,
or checking foreign-key exclusions.

## Gateway contract (ADR-29)

`PfbConfig` (`pfblockerng_extra.inc`) = **single access point for every registered
`installedpackages/pfblockerng*` scalar field**:

- **Read/write/delete via `PfbConfig::read/write/delete($key)`** — never direct
  `config_*_path` on registered key (enforced by
  `PfBlockerNG.Config.RequireConfigGateway` sniff; add registered key ⇒ also add to
  sniff's `$registeredPaths`).
- **Path addressing (issue #1931):** registry keys = `'<alias>/<config-key>'` path
  strings — `'gen/pfb_keep'`, `'ip/suppression'` — alias resolved through
  `PFB_SECTIONS` map (`gen`/`dnsbl`/`ss`/`ip`/`rep`, plus `global`/`sync` since
  issue #2123, `dns` since issue #3515, `dns_shared` since issue #3649, and `crowdsec` since issue #4071), single home of real section paths. Same-named keys in different
  sections cannot collide — which is what lets #2123 register the DNSBL page's
  `dnsbl/auto*` scalars while the identically named per-feed-row and per-continent keys
  stay foreign. Bare-name lookups throw (`InvalidArgumentException`) — no dual
  addressing. Entries carry no `section` attribute; key prefix outside `PFB_SECTIONS`
  fails `CfgGatewayTest`'s alias gate. Pre-change tuple parity pinned by
  `tests/php/fixtures/cfg_registry_pre1931_parity.json`.
  `global` (`installedpackages/pfblockerngglobal`) and `sync`
  (`installedpackages/pfblockerngsync/config/0`) each hold ONE registered key beside
  otherwise-foreign siblings — the same arrangement `rep` has: an unregistered sibling
  passes a section write through byte-identical, and adding an alias does not register
  the section.
- Section helpers (`readSection`/`writeSection`/`deleteSection`) for whole-section,
  non-per-field access. Unregistered key → `InvalidArgumentException`.
- **No `write_config()` inside gateway** — caller decide when to flush. Registry
  (`pfb_cfg_registry()`) read-only after boot.
- **A set is this process's own until `write_config()`** (issue #5148). pfSense 26.10 makes `config_set_path()` live for
  every process at once, and `config_read_file()` does not take it back. `pfb_global()` asks for the older behaviour
  (`pfb_config_own_copy()`): run it before the first set. A writer reached without it (the settings adapter, the
  Resolver hook and VIP upkeep, a removal's registration recovery) calls `pfb_config_own_copy()` and then `config_read_file(FALSE, TRUE)` itself, as `pfb_global()` does (issue #5330). Test snippets that set
  without writing call `config_provider_force_local(TRUE)` themselves when it exists.
- **Read the stored configuration again with `config_read_file(FALSE, pfb_config_own_copy())`**, never
  `config_read_file(FALSE, FALSE)`: on 26.10 that also drops what another process has set and not written yet.

### Sync ownership (issue #3450)

Every registry entry carries `'sync' => 'policy'|'local'`, with no default, so a new field
cannot inherit a scope silently. `tests/php/SyncPolicyOwnershipTest.php` fails the suite on
a missing or unknown value and pins the local set by name.

- `policy` entries sync in policy scope; `local` entries never leave the node. Local means an
  interface, VIP, listener port, gateway, filesystem or script reference, credential,
  runtime or one-shot marker, log, display, or per-node performance tuning value.
- The settings sections (`gen`, `ip`, `dnsbl`) are an **allowlist**: a key syncs if and only
  if its registry entry says `policy`. An unregistered key there (`dnsbl_webpage`, the
  retired markers, the `hooks` subtree) never syncs.
- Every other synced section is a **deny list**: `pfb_sync_local_paths()`, beside the
  registry, names the row leaves, section paths and `pfblockerngglobal` prefixes that stay
  local, and everything else is policy. `pfb_sync_policy_projection()` applies both rules to
  stored sections; `pfb_sync_policy_digest()` hashes the result.
- Credentials are local: `ip/maxmind_account`, `ip/maxmind_key`, `ip/asn_token`, `ip/ip2location_token`,
  `dnsbl/top1m_token`, the Blacklist rows' `item/*/username` and `item/*/password`, and the credential
  sets of feeds (`installedpackages/pfblockerngcredentials`).

`pfb_sync_policy_merge($incoming, $current)` (issue #3451) is the pure receive side: it
validates both bare-section-keyed snapshots whole, throwing `InvalidArgumentException` before
computing anything, then takes the receiver's policy leaves from the payload (`[]` stored as
`''`, an absent policy key deleted) and keeps every local and unknown leaf. A payload key that is
not a lower-case XML element name (`^[a-z_][a-z0-9_.-]*$`; a list position takes only digits) is
ignored at every depth (core lower-cases element names on reload and writes them unescaped). Group rows
match by `aliasname` (the editor's rule: not `0`, word characters, at most 24 for IPv4/IPv6) and
Blacklist `item` rows by `xml` (`pfb_blacklist_identity_valid()`, no comma); a new row gets the
editor's local defaults (and `''` credentials), and a removed row takes its local leaves with it.
A refusal message carries integer path segments only. It writes nothing and closes no ledger:
the receive hook diffs the returned aliases for that.

Spec: `docs/specs/xmlrpc-per-field-sync.md`, "Ownership classification" and "Receive merge".

## Write authorization (issue #1895)

Authorization = property of **write**, not call site (generalises
`pfblockerng_hook_edit.inc` GATE 1 precedent):

- Every registry entry may carry optional `write_priv` — page whose privilege the
  write re-asserts via `isAllowedPage()`. Absent means `PfbConfig::WRITE_PRIV_DEFAULT`
  (`pfblockerng/pfblockerng_general.php`, package page — pfSense grants all
  pfBlockerNG pages through one privilege entry, so finer per-page defaults meaningless).
  Explicit overrides: `pfb_software_check` → `pkg_mgr_installed.php` (#485
  Software-page secondary gate) — the control lives on the Software page;
  `syncscope` → `system_hasync.php` — the Sync page's Save carries the same gate, as pfSense requires for its own XMLRPC sync targets. The target rows are foreign (`row/*`) and carry no registry gate: they are guarded by the page check only (`isAllowedPage('system_hasync.php')`).
- `PfbConfig::write()` / `writeSection()` enforce **fail-closed**: undefined
  `isAllowedPage()` (no web session — `priv.inc` only in web auth include chain)
  or FALSE return throws `RuntimeException`. `writeSection()` checks every registered
  field of section present in `$data` before any mutation. Loud throw deliberate:
  silent-FALSE alternative = exactly the CLI trap #1895 documents.
- `PfbConfig::writeSystem()` / `writeSectionSystem()` skip check — sanctioned
  path for cron, install/deinstall hooks, migrations, CLI, pfSense-core hooks
  (`pfb_alias_rename_followup()` runs from `firewall_aliases_edit` pre-write hook
  under firewall-alias-only privilege, so enforcement there breaks supported
  path). Bypass visible at call site, mechanically confined:
  `RequireConfigGatewaySniff` (`SystemWriteInWww`) refuses `*System()` variants in
  any file under `src/usr/local/www/`.
- `delete()` / `deleteSection()` carry no privilege check (outside #1895 scope).
- **`writeSection()`'s gate delta-aware** (issue #1895 addendum, found reviewing
  composition against `pfblockerng_general.php`'s whole-section readSection → modify one
  field → writeSection() save): registered field present in `$data` asserts its
  `write_priv` only when canonical incoming value differs from canonical
  currently-stored value (both sides run same read/write-adapter
  round-trip); unchanged read-modify-write pass-through (e.g. `pfb_software_check`
  riding along untouched while General page saves unrelated field) is not
  authorization event, silently skipped. `PfbConfig::write()` stays **strict** —
  explicit single-key write always authorization event, changed or not, since
  no read-modify-write section saver behind it.
- Coverage: `tests/php/CfgWriteAuthorizationTest.php` (deny/allow per entry point,
  per-field override, priv.inc-loaded CLI-trap regression, write/writeSystem
  parity, delta-aware pass-through/real-change/absent-vs-default rows) + sniff
  fixtures in `tests/php/RequireConfigGatewaySniffTest.php`.

## Storage adapter rule (ADR-28 §2.2)

- **Storage NOT frozen — forward-upgrade compatible where practical, not byte-for-byte.**
  No versioned migration routine. New options add new stored strings; read-boundary adapters
  absorb legacy tokens, writes emit canonical token (may differ from legacy one
  when behaviour-equivalent). Goal: preserve *behaviour* on upgrade, not bytes.
- **Forward-compat (upgrade) has two cases:** existing config with key absent reads to
  value that **preserves that user's prior behaviour**; brand-new config gets new
  default. When those differ, registry entry carries `grandfather` map (issue #1921)
  applied by one-pass registry reconciliation for existing installs at upgrade (bespoke
  `pfb_rdns_seed_value` cross-section seed = exception, stays hand-written),
  so absent-default never silently changes existing user's behaviour.
- **Canonical current storage.** Read adapters accept legacy tokens needed by supported forward
  upgrades; writes emit current canonical token. They do not constrain new storage to what
  older package understands.
- **Adapter presence owns empty-string semantics (issue #2120).** Genuinely absent/`NULL`
  value resolves to registry default before every read adapter. Stored `''` reaches
  adapter-bearing entry's read adapter, while plain scalar still treats `''` as not configured
  and resolves to registry default. `PfbConfig::read()` never exposes absence. Writing
  `NULL` to adapter-bearing entry deletes that key (section write omits it), so absence
  stays truthful instead of materialising default; plain-scalar behaviour unchanged.
- **`zero_reads_default` (issue #3450):** optional registry entry key `'zero_reads_default' => TRUE`
  makes a stored `'0'` read as the registered default, as the retired `$stored ?: <default>`
  expressions did; set on exactly the 18 IP/DNSBL scalars #3450 registered whose old read was `?:`
  (not the two interface lists, where `'0'` is a real CSV entry), applied before any read adapter.
  Every other plain scalar still passes a stored `'0'` through. Writing `'0'` to such a field
  therefore stores the default, like the `''` write on any plain scalar.
- Enums/booleans = **internal runtime representation**; conversion at boundary:
  stored string → enum on read; enum → canonical stored string on write.
- **Enum owns its stored-value semantics** via `PfbStoredEnum` interface +
  `PfbStoredEnumAdapter` trait: `EnumClass::fromStored($raw)` (read) and `$enum->toStored()`
  (write). Per-field **absent default** = registry's `$entry['default']` (applied by
  `PfbConfig::read()` *before* adapter); enum's `default()` only
  **parse-fallback** for unknown/non-scalar tokens, never absent-default. Field's `''`
  vs `'off'` off-value handled by its own enum.
- **Round-trip pinned by tests** (`CfgAdaptersTest`): every canonical
  token round-trips (`write(read(v)) == v`); legacy token reads to right runtime value
  and writes to its behaviour-equivalent canonical token.
- **Explicitly out of scope (ADR-28 §2.4):** `config.xml` versioned schema/migrations;
  `py_unbound.ini` and any manifest/serialized/wire value read by Python or shell; ADR-26
  locale prefixes; genuine boolean predicates (return `bool`, not enum); mass realignment
  of untouched lines; `stubs/`, generated artifacts, vendored code.
- Per-field adapter inventory, field-vocabulary table, forward-upgrade invariants: sections below.

## Adapter inventory (field → enum)

- **PHP adapters / enums** (`PfbToggle`, `PfbIdnMode` + thin `pfb_cfg_*_read/write`
  delegations) in `src/usr/local/pkg/pfblockerng/pfblockerng_extra.inc`:
  - Every ADAPTER-CARRYING checkbox field → `PfbToggle` (issue #1887 merged former
    `PfbLenient` into it). Read deliberately narrow and case-insensitive: `on` in any
    case = `On`; every other present token (`''`, legacy `'off'`, junk) = `Off`.
    Only genuine absence consults field's registered default. Writes emit `'on'` for
    `On` and canonical `''` for `Off`; `'off'` accepted forever but never written
    (issue #2120, deliberately reversing #1887's explicit-`'off'` writer). Enum's
    `Off = 'off'` backing value remains its internal/render identity. Runtime `$pfb[]`
    toggle mirrors carry
    enum itself (never `->value`), so consumers compare `=== PfbToggle::On`.
    The seven `dnsbl/{top1m_enable,pfb_regex,pfb_cname,tld_allow,pfb_py_nolog,`
    `pfb_noaaaa,pfb_gp}` fields also use this adapter pair (issue #3137; issue #4053
    later removed `pfb_py_nolog`, and issue #6162 `pfb_regex`).
    Since issue #4036, `pfb_noaaaa` and `pfb_gp` and their text areas
    (`dnsbl/pfb_noaaaa_list`, `dnsbl/pfb_gp_bypass_list`) are also Core's `settings/dns`
    fields `noAaaa`, `noAaaaList`, `groupPolicy` and `groupPolicyBypassList`. The settings
    adapter reads them through the gateway (`pfb_core_dns_settings()`) and writes them with
    `PfbConfig::writeSystem()`; a list is merged into its text area, so comment lines and
    lines Core does not hold stay as they are. A write adds only a noAAAA entry the DNSBL
    page would save.
    `dnsbl/pfb_client_policies` (issue #1621) is one JSON document in base64: Core's
    `settings/policy/clients`. The adapter compares and stores it whole.
    Page checkbox rendering accepts either the enum from GET or raw POST redisplay
    through the same adapter; TOP1M comparison snapshots use `toStored()` to keep
    both sides scalar (`''`, not the enum's backing `'off'`).
    Registered checkbox fields still on `NULL`/`NULL` adapters, such as
    `tld_wildcard`, keep raw storage until all their consumers adopt the pair.
  - **The fifteen remaining #2123 relocations** (`sync/syncinterfaces` was replaced in #3452, below;
    `ip/database_cc` was removed in #5907). `PFB_FILTER_ON_OFF` save sites whose default,
    stored vocabulary and render comparison were still declared in the page (the 3.2
    arrangement) now read through the registry: `ip/{enable_dup,enable_agg,enable_log,`
    `enable_rdns,enable_float,killstates}`,
    `dnsbl/auto{addrnot,ports,addr,not}_{in,out}` (the DNSBL page's two Advanced
    Firewall Rule panels), and `global/alertrefresh`. Fourteen
    default `''`; `alertrefresh` defaults `'on'`, so absence reads On while an
    operator's stored `''` reads Off — the same shape as the nine below. Each save site
    keeps its `pfb_filter(…, PFB_FILTER_ON_OFF, …) ?: ''` (transport normalisation of a
    POST-absent checkbox, re-normalised by `writeSection()`); what moved is the READ
    default. Regrowth blocked by `scripts/check_toggle_registry.py` (below).
    Issue #2817 completed the runtime side: the seven IP consumers and the DNSBL
    settings-section `auto*` branch use `PfbConfig::read()`. Identically named
    per-feed-row and per-continent fields remain foreign; their direct reads pass
    through `pfb_dnsbl_toggle_enabled()` so they share the registered vocabulary.
  - **`sync/syncscope` (issue #3452).** The Sync page's opt-out checkbox became a plain-string
    select, `policy2` (`PFB_SYNC_POLICY`; `policy` until issue #6119) | `all` | `lists`, default `policy2`, `sync => 'local'`. Migration
    `issue3452-sync-scope-migrate` maps a stored `syncinterfaces` (toggle read: a case variant
    of `on` → `lists`, anything else or absent → `all`) and deletes it; a node with no saved
    Sync section takes the default. Both send transports read the stored leaf, never the
    default: an unstored or unknown value sends nothing.
  - **Eight adapter-bearing toggles default On:** `pfb_keep`, `pfb_software_check`,
    `pfb_feed_internal_filter`, `pfb_syntax_highlight`, `pfb_py_reply`,
    `pfb_idn_block_malicious`, ip-section `suppression`, and (since #2123)
    `global/alertrefresh`. For all eight,
    absence reads On while stored `''` reads Off. Six former `'' => 'off'`
    grandfather arms (`pfb_keep`, `pfb_cache`, `pfb_py_reply`, `pfb_hsts`,
    `pfb_idn_block_malicious`, `suppression`; `pfb_hsts` itself went with #4053) retired by #2120 because runtime
    adapter now preserves that legacy uncheck and canonical writes use `''`; separate
    `pfb_keep` absent → `'on'` grandfather remains. `pfb_py_reply`
    additionally gets `issue1907-python-gated-toggles`
    migration: stored `'on'` beside pre-upgrade `dnsbl_mode` that is present and not
    `'dnsbl_python'` was inert (python-gated in 3.2) and is disabled
    before ADR-02 python force would otherwise activate it.
  - **`dnsbl/pfb_py_reply` is read in both DNS modes** (issue #3515): it stays the DNSBL-section key,
    with the same default, grandfathering and `local` sync, but it is edited on **DNS > General**
    (the **Save DNS settings** save writes it through `PfbConfig::write()`, in one `write_config()` with the pfB-DNS settings;
    the DNSBL save no longer assigns it). With
    DNSBL off, Core's configuration turns it into `ReplyLog` (`dnsConfigOf()`).
  - **`pfb_cache_flush` retired (issue #3977):** pfB-DNS takes DNSBL data from Core with no
    applied-generation handshake, so the option had nothing to follow; the migration deletes it
    with `pfb_cache`.
  - **`pfb_cache` retired (issue #3701):** the Resolver cache backup/restore option,
    runtime mirror and reload argument are removed. The migration deletes only the current
    DNSBL preference; saved settings-family snapshots, including 3.3, remain unchanged.
  - **`dnsbl/pfb_py_cache_max` range (issue #4607):** the decision-cache maximum accepts a whole number
    from 1000 to 5000000, or blank for the 10000 default; there is no "unlimited" 0. The
    `issue4607-decision-cache-max-range` migration resets a stored value outside that range to `10000`, and the
    page shows such a value (a restored pre-fix backup skips the migration) as `10000`.
  - **`dns/pfb_dns` → `PfbToggle`** (issue #3515, pfB-DNS, mirror `$pfb['pfb_dns']`; section `dns` =
    `installedpackages/pfblockerngdns/config/0`, the pfB-DNS settings' own, on **DNS > General**): default Off, sync `policy` (the only `dns` key that syncs, #3770); opt-in,
    pfBlockerNG DNS proxy in front of the DNS Resolver. DNSBL runs only through it, so DNSBL
    requires it (issue #3770). Migration `issue3770-pfb-dns-for-dnsbl` stores On where `dnsbl/pfb_dnsbl` is On
    and changes no other key; it runs once per install base (marker `dns/pfb_dns_dnsbl_migrated`, next bullet), so a
    pfB-DNS Off the administrator saves afterwards survives every reinstall and upgrade. There is no grandfather map,
    because it cannot see the DNSBL section. No migration from the DNSBL-section key it started as
    (`dnsbl/pfb_dns_proxy`, retired without an alias): absent with DNSBL off reads Off = no proxy.
  - **`dns/pfb_dns_dnsbl_migrated` → `PfbToggle`** (issue #3770, the run-once marker of `issue3770-pfb-dns-for-dnsbl`, same
    section): default Off (absent = not run yet), sync `local`, so it never projects in any sync scope. Only the migration
    writes it, raw, on its first run on a node: also when DNSBL is off or the install is fresh, because the marker, not
    section emptiness, is the run-once record. That run turns pfB-DNS on over any stored value where DNSBL is on; every
    later run returns without a write. `pfb_registry_pass()` keeps a stored marker as it keeps a stored `dns/pfb_dns`.
    New key, no grandfather.
  - **`gen/pfb_dns_listen_vip_only` → `PfbToggle`** (issue #3699): default Off, sync `policy`,
    beside the Resolver VIP policy fields. Explicit opt-in restricts pfB-DNS client-facing
    listeners to active selected Resolver VIPs and answers the DNS Name with their address
    pair, including internal loopback. Dormant when pfB-DNS is off; standalone Unbound is
    unchanged. Activation validates prospective families and rejects administrator-owned
    or unknown-interface DHCP/RA DNS lists, before any write.
    No migration, backup state or lease deletion; absent preserves interface-compatible behavior.
  - **`dns/pfb_dns_saved` retired (issue #4303):** the base64 JSON snapshot of the Resolver's `active_interface`, `enablessl` and
    `custom_options` that an earlier version took before it moved the Resolver in config.xml. pfB-DNS now moves the Resolver at
    runtime only, so the key is unregistered (registry and the `RequireConfigGateway` sniff). The one-time migration
    `issue4303-resolver-runtime-takeover` (`pfb_dns_resolver_unmove_migrate()`, sections `dns` and `unbound`) puts a moved Resolver
    back: a valid snapshot restores the three keys exactly (a key it recorded absent is unset); with no valid snapshot only
    pfBlockerNG's marked clause (`# pfBlockerNG DNS proxy` ... `# end pfBlockerNG DNS proxy`) is cut from `custom_options`. It also
    empties an `unbound/python_script` of `pfb_core` (the retired boot hook) and deletes the key. A box that never moved the Resolver
    is left untouched.
  - **`dns_shared/pfb_dns_doh` / `dns_shared/pfb_dns_doq` → `PfbToggle`** (issue #3513, the pfB-DNS section): default Off, sync
    `local`; serve DoH / DoQ from pfB-DNS through the Go binary, with or without DNSBL. New keys, no grandfather:
    absent reads Off = pre-feature behaviour. They never lived anywhere else in a release: the first version kept them
    on the DNSBL page as `dnsbl/pfb_dns_proxy_doh` and `_doq`, which are retired without an alias or a migration.
  - **`dns_shared/pfb_dns_doh_port` / `dns_shared/pfb_dns_doq_port`** (issue #3513, plain strings): defaults `'4443'` / `'853'`,
    sync `local`; the page validates a whole number 1-65535 and stores it without leading zeros. New keys, no
    grandfather.
  - **`dns/pfb_dns_doh_interface` / `dns/pfb_dns_doq_interface`** (issue #3513, plain strings): comma-joined
    configured interface names, default `''` = not seeded yet, filled from `dns/pfb_dns_interface` by
    `pfb_dns_proxy_seed()`, sync `local`. New keys, no grandfather.
  - **`dns_shared/pfb_dns_doh_trusted`** (issue #3513, plain string): space-joined IPs/CIDRs of front ends trusted to
    send PROXY protocol v2 / X-Forwarded-For, default `''`, sync `local`. New key, no grandfather. These seven and the
    five #3538 keys below are written by the Save DNS settings save (`pfb_dns_proxy_listeners_stored()`, in
    the write beside the toggle), read through `PfbConfig::read()` by the settings projection Core takes (`pfb_dns_proxy_setting()`).
  - **`dns/pfb_dns_interface` / `dns_shared/pfb_dns_dot` / `dns_shared/pfb_dns_dot_port` / `dns/pfb_dns_dot_interface` /
    `dns/pfb_dns_sslcertref`** (issue #3538, pfB-DNS's own listener settings): defaults `''` (interface, DoT
    interface, certificate), Off (`dns_shared/pfb_dns_dot`, a `PfbToggle`) and `'853'` (DoT port), sync `local`. New keys,
    no grandfather. `pfb_dns_proxy_seed()` fills each one not seeded yet, from the DNS Resolver as config.xml keeps it
    (issue #4303: config.xml never holds it moved). The seed is keyed on
    `dns/pfb_dns_interface` being `''`. Shared DoT enable/port keys are left absent by the registry pass until this seed;
    existing explicit values (including received Off/empty choices) are never replaced. **DNS > General** seeds on load and shows a
    setting through `pfb_dns_proxy_setting()`, so a seed the lock refused still shows; its save writes all twelve and the DDR keys below.
  - **`dns_shared/pfb_dns_ddr` → `PfbToggle`** (issue #3583, pfB-DNS's DDR answers, RFC 9462): default
    Off, sync `local`. New key, no grandfather: absent reads Off = pre-feature behaviour (the gateway does not touch
    `resolver.arpa.`). Written by the Save DNS settings save (`pfb_dns_proxy_listeners_stored()`) and read by Core's configuration
    (`dnsConfigOf()`) for `DDR`, which needs a DNS Name.
  - **`dns/pfb_zta_mode`** (issue #5744, plain string): `off`, `tag` (tag each new connection), `monitor` (also log the denied ones) or `enforce` (reject and log them); default
    `off`, and anything else reads as `off` in Core. Sync `local`, as the interfaces below. New key, no grandfather. Written by DNS > DNSBL, which
    refuses one other than `off` without a Protected interface (`pfb_validate_zta_baseline_post()`), read by Core's
    configuration. It is the mode of the clients without a Group Policy that sets one (`ztaMode` in `dnsbl/pfb_client_policies`).
  - **`dns/pfb_zta_interfaces`** (issue #5744, plain string): the interface tokens whose clients pfB-ZTA protects, comma-joined; default `''` =
    none, sync `local` (per node: only the node that answered a client knows its pinholes). New key, no grandfather. Written by DNS > General, which
    refuses to leave none under a mode other than `off` (`pfb_validate_zta_interfaces_post()`). Read by Core's configuration (`dnsFacts.protection()`).
  - **`dns/pfb_zta_exempt`** (issue #5744, plain string): the Host or Network alias whose addresses are never tagged as denied; default `''` =
    none, sync `local`, as the interfaces it goes with. New key, no grandfather. Written by DNS > DNSBL, which takes an alias it offers, or the
    stored one when that is gone (`pfb_validate_zta_baseline_post()`). Read by Core's configuration (`dnsFacts.protection()`), with the members from
    the platform document; an alias that is gone exempts nothing.
  - **`dns/pfb_dns_ddr_doh_443_interfaces`** (issue #3694, plain string): the interface tokens (and Resolver VIP ids the operator chose)
    DDR advertises DoH on port 443 for, comma-joined; default `''` = nothing advertised, sync `local` (per node, beside the DoH interface list
    it is drawn from). New key, no grandfather. Written by the page's save (each entry must be an option of the posted DoH list,
    `pfb_dns_proxy_ddr_doh_443_options()`; a text that is no array stores `''`), read by Core's configuration
    (`dnsConfigOf()`) for the DDR DoH 443 addresses. **Retired locations:** `dns_shared/pfb_dns_ddr_doh_443` and
    `dns_shared/pfb_dns_ddr_doh_443_6` (#3583, the IPv4 and IPv6 "Advertise DoH on port 443" toggles) are not registered, not `old_name`
    slots and not migrated: they were Nightly-only, so they are ignored, and a box that had one On starts with an empty selection and no notice.
    The lock the page had (`pfb_dns_proxy_ddr_doh_443_locked()`) is `pfb_dns_proxy_doh_port_443()` now: it only says whether the stored DoH port of a family is 443.
  - **`dns/pfb_dns_name`** (issue #3694, plain string): the DNS Name, DDR's target name and the name pfB-DNS answers `A` and `AAAA` for;
    default `''` = no name, sync `local` (per node like the certificate, which must list it as a DNS SAN; not one of
    `PFB_DNS_SHARED_FIELDS`). New key, no grandfather, never seeded: a box that had DDR On before the key existed reads `''` and
    stops answering DDR until a name is entered. Written by the Save DNS settings save (`pfb_dns_proxy_listeners_stored()`, trailing dot
    stripped, case kept; the save refuses DDR On with no name), read by Core's configuration
    (`dnsConfigOf()`) for the DNS name, DDR and the name answers of each listen address, and through `PfbConfig::read()` by `pfb_dns_proxy_ddr_warnings()`. A stored
    text that is no valid name (`pfb_dns_proxy_name_normalized()`) counts as `''` and is logged.
  - **pfB-DNS legacy sync split (issue #3649).** `dns_shared` resolves to
    `installedpackages/pfblockerngdnssettings/config/0`. Its fields are the DoT/DoH/DoQ toggles
    and ports (IPv4 and IPv6), trusted DoH front ends and DDR (the two DoH-on-443 toggles it held are retired, issue #3694). Registry `sync: local` means
    excluded from **Policy and lists**; **All settings (legacy)** alone sends this whole section
    on either transport. **Lists and global settings only (legacy)** excludes it. All four interface/address lists (VIPs included), and certificate reference
    stay in `dns` and are never transmitted. Since #3770 **All settings (legacy)** also carries the node enable, as the one `dns/pfb_dns` leaf, over the pfSense HA sync only: the XMLRPC replication targets use core's `merge_installedpackages_section`, which replaces a section wholesale and calls no hook, so they never send `pfblockerngdns`. The legacy receive sets only that key. The legacy wire methods/receive merge are otherwise unchanged.
    Migration `issue3649-dns-settings-split` moves raw values before registry writeback, retains
    all node-local fields, and removes only the nine retired locations. An exception preserves
    first-load inheritance: if old `pfb_dns_interface` is absent or empty, old DoT enable/port
    values were ignored installer defaults, so they are removed rather than promoted to shared
    choices. Already-received explicit new values still win, including Off/empty; seeded old
    explicit choices migrate unchanged. A second run writes nothing. The registry pass preserves
    migrated/received choices even when its pre-migration section mode was NEWCFG.
    A pre-split configuration backup restored onto this package bypasses the migration. Until
    the next migration run moves them, `PfbConfig::read()` reads each absent `dns_shared` field
    from its old `dns` location by the same rule (`pfb_dns_legacy_shared_value()`), so restored
    encrypted listeners stay on; a value stored in `dns_shared` always wins.
    An old manual receiver stores the new section inertly; an old automatic receiver ignores it.
    Neither receives the sender's node enable. If an old manual receiver's
    administrator edits the old UI after receiving a new section, those later old-key edits still
    lose to the previously received new values at upgrade. Review and reapply intended transport
    changes in the upgraded UI; the approved received-wins rule does not track edit chronology.
    Legacy receives store configuration only, without marking changes pending. The receiving
    node applies transport changes at its next manual or scheduled Update; use **Run Now** on
    **Update** there to apply them without waiting. Whole-section semantics also mean that an
    unseeded sender's absent DoT fields clear the receiver's explicit choices; an already-seeded
    receiver then reads Off/default port. Configure the sender's DoT choices before syncing if
    the receiver must retain a particular choice.
    Package downgrade remains unsupported: an older package cannot consume the new shared section,
    but retains its own snapshot and node-local settings. Restore the pre-upgrade configuration
    backup or reinstall the current package; never copy another node's snapshot or erase one to downgrade.
  - **`crowdsec/*`** (issue #4071, the Settings of IP > CrowdSec, section `installedpackages/pfblockerngcrowdsec/config/0`; spec
    `docs/specs/crowdsec-integration.md` D2): `enable`, `rules_all_interfaces`, `rules_log`, `rule_v4` and `rule_v6` are
    `PfbToggle` (defaults Off, On, Off, On, On); `lapi_url`, `api_key`, `log_level` (default `info`), `rules_interfaces`
    (comma-joined interface names), `rules_tag`, `appsec_url`, `appsec_timeout` (default `500ms`),
    `appsec_failure_action` (default `passthrough`), and `captcha_provider`, `captcha_site_key` and `captcha_secret` (#4767,
    default empty) are plain strings. Sync: `api_key`, `captcha_secret`, `log_level`, `appsec_timeout` and the
    two interface fields are `local`, the rest `policy`; the section is a settings section of `pfb_sync_policy_sections()` (allowlist) and
    of no legacy scope. All new keys, no grandfather: absent keeps the bouncer off. The Settings page writes the section
    through `pfb_crowdsec_save()`; neither the key nor the captcha secret is rendered back, and an empty field keeps either, the
    secret only while the captcha provider stays the same. A received policy that changes the provider clears this node's
    secret too (#4813).
  - **`enable_rep`/`enable_pdup`/`enable_dedup` → `PfbToggle`** (issue #1896, Reputation
    "Max"/"pMax"/"dMax" toggles): default Off. Section
    (`pfblockerngreputation/config/0`) also holds unregistered scalars (`p24_*_var`,
    `ccwhite`/`ccblack`/`ccexclude`, `et_update`, `et_header`/`etblock`/`etmatch`) — only
    these three toggles registered; Reputation settings page's read/write routes
    through `PfbConfig::readSection()`/`writeSection()` so the three normalise while rest
    pass through byte-identical (direct section-level reads elsewhere stay legal —
    sniff gates exact key paths only).
  - **`pfb_alias_delta_mode` → `PfbAliasDeltaMode`** (ADR-40, registry adapters
    `pfb_cfg_alias_delta_mode_read/write`): tokens `'auto'` (new-install default) / `'delta'` /
    `'replace'`. Unknown or absent token reads as `Auto`. **Grandfather:** already-configured
    install pinned to `'replace'` (pre-ADR-40 full `-T replace`) by registry entry's
    `grandfather => [PFB_GF_ABSENT => 'replace']` map, applied once by registry pass at
    install/upgrade — so only brand-new install takes `'auto'` absent-default;
    upgrade keeps full replace.
    `pfb_alias_delta_batch` (plain string, `NULL`/`NULL` adapters) = batch-size companion
    field; stored value is decimal integer string, clamped to `[64, 4096]` at read time by
    `pfb_alias_delta_batch_clamp()`.
  - **`pfb_reentry_timeout`** (issue #2851, normalized string): the ONE
    global budget (whole seconds) for every nested `pfblockerng.php` re-entry an update pass
    launches — GeoIP, blacklist, TOP1M, ASN alike, no per-subsystem override. Default
    `'1800'` = the budget issue #2016 hardcoded, so an absent key preserves an upgrader's
    wait exactly (hence `no_grandfather`). Both adapters use
    `pfb_cfg_reentry_timeout_adapter()`, which calls the shared
    `pfb_reentry_timeout()` before scalar coercion: whole seconds in `[60, 7200]` pass
    through, everything else — absent, `''`, non-integral, signed, padded, zero, negative,
    out-of-range, 64-bit-overflowing, non-scalar — resolves to `1800`, never to no timeout.
    `pfblockerng_general.php` canonicalizes the POST through the same function, so the
    stored value is always the effective one. `pfblockerng.sh`'s own
    `pfb_reentry_timeout()` mirrors the window and default for the shell seam (it reads the
    key via `read_xml_tag.sh` — shell has no gateway); `ReentryTimeoutSettingTest` pins the
    two windows against each other. Core, which runs the database downloads now, reads the
    key as `extras.passTimeoutSeconds` and bounds each Extras pass with it (issue #6431).
  - **`pfb_dnsbl_parse_mode` → `PfbDnsblParseMode`** (registry adapters
    `pfb_cfg_dnsbl_parse_mode_read/write`, issue #4272): `'strict'`, `'ports'` (Allow Ports, the
    default), `'lenient'`. It replaces ADR-22's `pfb_dnsbl_lenient` checkbox (`old_name`); the read
    adapter reads tokens case-insensitively and also takes that key's tokens, `'on'` as Lenient
    and `''`/`'off'`/junk as Allow Ports.
    The runtime mirror `$pfb['dnsbl_parse_mode']` carries the enum.
  - **`pfb_idn` → `PfbIdnMode`** (registry adapters `pfb_cfg_idn_mode_read/write`): live
    cases `'on'` (= All), `'confusable'`, Off. `All` **reuses original `'on'`** block-all
    token, so current code reading pre-4.0.0 configuration preserves block-all with no
    migration. `PfbConfig::read('dnsbl/pfb_idn')` returns enum;
    `PfbConfig::write()` emits `toStored()`: Off → `''`,
    All → `'on'`, Confusable → `'confusable'`. Reads accept both `''` and legacy `'off'`
    as Off. 4.0.0-alpha-only `'all'` token **not** carried (alpha compatibility
    intentionally not maintained) — like other unrecognised junk, keeps enum's
    existing `default()` fallback to Off. Consumers compare `=== PfbIdnMode::All` /
    `::Confusable`; form rendering uses enum's backing `->value`, not its storage token.
  - **`top1m_source` → `PfbTop1mSource`** (issue #877 review, registry adapters
    `pfb_cfg_top1m_source_read/write`): tokens `'tranco'` (default) / `'cisco'` /
    `'openpagerank'` (#928, replacing ADR-59 P4's `'domcop'`) /
    `'majestic'` (added ADR-59 P4) / `'cloudflare'` (added ADR-59 P5, first
    token-authenticated provider). TWO tokens READ-only, never re-emitted by write —
    `'alexa'` (dead Alexa TOP1M service, #872) coalesces to `Tranco`, and `'domcop'`
    (DomCop TOP1M list's hosting moved to OpenPageRank, #928) coalesces to
    `OpenPageRank`; `fromLegacy()` coalesces any other unknown/absent token to `Tranco`.
    Stored key was `alexa_type` until issue #1898 renamed it (see "Stored-key
    vocabulary" below); legacy *tokens* unaffected by that rename.
  - **`top1m_token`** (ADR-59 P5, plain string — `NULL`/`NULL` adapters): masked,
    write-only credential (currently consumed only by `cloudflare` `top1m_source`,
    ignored by every other provider), sent by Core's TOP1M download (`top1mAuthHeaders()`, `go/pfb_core/feedfetch`)
    and ADR-59 P3 header-auth plumbing (`Authorization: Bearer <token>`). Default `''`.
    Never echoed back on GET (`pfblockerng_dnsbl.php`); blank POST preserves
    existing stored value rather than clearing it — field has no "off" state to
    round-trip, just identity pass-through like any other plain field. Validated on POST
    by `PFB_FILTER_TOKEN` (`pfblockerng.inc`) — base64url/JWT charset
    (`[A-Za-z0-9._~+/=-]`), NOT `PFB_FILTER_WORD` (which would reject real token).
  - **`suppression_cidr` / `suppression_cidr_v6`** (issue #3413, plain strings — `NULL`/`NULL`
    adapters): the IP tab's global CIDR Limit, IPv4 `Disabled` or 1-17 and IPv6
    `Disabled` or 1-64. Default `Disabled`, so an absent key keeps an existing install's behaviour
    (`no_grandfather`); a fresh install is seeded `8` / `32` by `pfb_install_suppression_cidr_seed()`
    (below). `pfb_global()` publishes them as `$pfb['supp_cidr']` / `$pfb['supp_cidr_v6']`, and Core's build of the IP sets
    resolves the limit of each group (`cidrLimitV4`/`V6` of the `ingest` projection, `go/pfb_core/update/ipsets.go`): the
    group's own numeric `suppression_cidr` (a 3.3 per-list IPv4 field, unchanged) wins over the global IPv4
    limit; IPv6 is global only (the devel-only per-list `suppression_cidr_v6` is no longer read, written or
    rendered, and a stale stored key is ignored); a `geoip` row ignores the global limits and the
    list's own. The synthesized DNSBLIP list has no row of its own, so it takes the
    global limits. They apply only while **Private and Reserved Address Filter** (`suppression`) is on, and a changed limit takes effect with the
    next Update that builds the IP lists: no feed is parsed again for it.
- **Gateway decider** (Go, `decider/pfb_unbound_idn.go`): **`IdnMode` enum** keeps internal cases
  `All = 'on'`, `Confusable = 'confusable'`, `Off = 'off'`. It is Core's `idnMode` setting as it is:
  Core's schema admits only those three values. The Toggle enum is a PHP-only adapter: Core holds each toggle as a bool.

## Adding a new registered field

1. Add entry to `pfb_cfg_registry()` keyed `'<alias>/<config-key>'` (alias from
   `PFB_SECTIONS`; config-key part = exact `config.xml` key), with default
   stored string and adapter pair (or `NULL`/`NULL` for plain string).
   Giving EXISTING field an adapter changes what `read()` returns for it (enum, not
   string), so every consumer of that field moves in same commit — stale string
   comparison against enum fails silently in always-false direction (issue #1887).
2. Verify round-trip: `write(read(v)) == v` for every canonical stored vocabulary value.
   When field's owning page carries secondary privilege gate (like Software
   page), set `write_priv` on entry (see "Write authorization" above).
3. Add test in `tests/php/CfgGatewayTest.php` (round-trip + default-absent cases).
4. Update `$inventory` in `testInventoryCompletenessAllKnownKeysAccountedFor()`.
5. Classify grandfathering decision on entry itself — `grandfather` map or
   `no_grandfather` reason (issue #1921; trigger question under "Forward-upgrade
   contract"). `CfgRegistryGrandfatherGateTest` fails suite on unclassified entry.
6. Classify the entry's `sync` ownership: `'policy'` when it decides what is blocked,
   permitted, logged or transformed, `'local'` when it names an interface, VIP, port,
   gateway, path, script, credential, marker, log, display or per-node tuning value (see
   "Sync ownership" above). `SyncPolicyOwnershipTest` fails the suite on an entry with no
   class and pins the local set, so a new local key is added to that list too.

When adding registered key, also add its full path to `$registeredPaths` property in
`tests/phpcs/PfBlockerNG/Sniffs/Config/RequireConfigGatewaySniff.php` (enforcement sniff).

### The toggle-contract gate (issue #2123)

`scripts/check_toggle_registry.py` keeps the on/off contract from growing back into the
pages. Wired into `.github/workflows/test.yml`, `.githooks/pre-commit` and
`scripts/agent/run-gates.sh`; covered by `tests/test_toggle_registry_check.py`.

- **RULE 1** — a `$pfb['<mirror>']['<key>'] = … PFB_FILTER_ON_OFF …` save into a section
  that `PFB_SECTIONS` knows MUST name a registered key. So a new settings checkbox
  cannot land without a registry entry.
- **RULE 2** — a registered field's default MUST NOT be restated by the page:
  `$pfb['<mirror>']['<key>'] ?? ...`, `?: ...`, or an `isset(...) ? ... : ...`
  read must use `PfbConfig::read()`, including call-wrapped, parenthesized, returned,
  array-value, and comparison expressions (issue #3137). Coalescing/Elvis reads cover
  literal single/double-quoted keys and whitespace in `? :`; save-side `??=` stays a write.
  issue #2994 widened this from toggles to every registered key after aligning the
  six page/registry scalar divergences (`pfb_dnsport`/`pfb_dnsport_ssl`/`aliaslog`
  follow the page, and a fresh install now seeds those values; `pfb_dnsbl_rule` keeps
  registry `Disabled`; `pfb_dnsvip4/6` store `''` and map the Form_Select sentinel
  `none` after the gateway read; issue #4053 later retired all five DNSBL web server keys). The matchers require a literal key; a dynamic
  `$pfb['gconfig']['log_max_' . $suffix]` restatement is a documented ceiling, not a
  clean scan of those sites.
- The mirror → alias mapping is DERIVED from each page's own
  `$pfb['<mirror>'] = PfbConfig::readSection('<path>')`, so a new page needs no edit here.
- **Scan set** (issue #3087): every tracked `.php`/`.inc`/`.xml` under `src/usr/local/www`
  and `src/usr/local/pkg` — the same roots `check_noopener.py` took after issue #3075. A
  mirror is declared wherever the contract applies (the dashboard widget, `pfblockerng.inc`,
  `pfblockerng_reputation_page.inc`).
- **Hyphenated keys** (issue #3136): the key group now includes `-`, so the widget's
  `global/widget-*` saves reach the rules; they are classified foreign via
  `FOREIGN_KEY_PREFIXES` (the `rep` arrangement above), not registered.
- **Matcher ceilings** — the checker's docstring records the existing leading-token
  comment and heredoc skip heuristics.
- Fails CLOSED: an unreadable registry, an unparseable `PFB_SECTIONS`, or fewer than 100
  parsed keys exits 2 rather than reporting clean.
- `--self-test` is the red canary — a synthetic violating page must trip BOTH rules — and
  runs before the real scan in every wiring.
- Exemptions live in the checker's `EXEMPT` table, each with a reason;
  `test_every_exempt_row_still_names_a_live_site` fails on a stale row.

`tld_allow_sort` and `tld_allow_{gtld,cctld,itld,bgtld}` remain plain registered scalars
(`NULL`/`NULL` adapters) since issue #1921. The DNSBL page reads each through the
gateway, then converts the CSV buckets to display lists: it reads the four buckets as
one set and shows each suffix in the list that offers it, and shows the default
suffixes only when all four are empty (issue #6533). Section saves still preserve the
stored CSV representation.

## Forward-upgrade contract

Gateway preserves existing behaviour while configurations move forward:

- **Legacy-read invariant** (old store → new code): `PfbConfig::read($key)` on any supported
  legacy stored token returns well-formed runtime value — no crash, correct type, sane default
  for absent. Issue #2120 deliberately reverses #1887's `''`-equals-absence identity for
  adapter-bearing entries only: genuine absence resolves to registered default; stored
  `''` reaches adapter. Plain scalars retain #1887 identity. Shared normalization
  still makes `read()`, `write()`, `writeSection()` agree on same distinction.
- **Grandfather invariant (issue #1921)**: when absent current default — or raw legacy
  stored value — would change established behaviour, registry entry carries
  `grandfather` map: raw stored value → new value, with dedicated `PFB_GF_ABSENT` marker
  keying genuine absence (PHP array literal coerces `NULL` key to `''`, so absence needs
  explicit marker). One-pass registry reconciliation (below) applies map once at
  install/upgrade; unmapped values pass through unchanged. **Trigger is "did the
  behaviour this field controls change for someone upgrading?", never "did this key exist
  before?"** — field introduced in 4.0 to make previously *hardcoded* behaviour
  configurable is highest-risk case, not safe one, because its new-install default is
  chosen for new installs while every upgrader lived under old hardcoded behaviour.
  Shipped maps:

  | Field | Grandfather map | Why |
  | --- | --- | --- |
  | `gen/pfb_keep` | `[ABSENT => 'on']` | #281 upgrade keeps settings; #2120's runtime adapter owns the legacy `''` uncheck |
  | `gen/pfb_alias_delta_mode` | `[ABSENT => 'replace']` | ADR-40 — an upgrade keeps the pre-ADR-40 full replace |
  | `dnsbl/pfb_dnsbl_parse_mode` | `[ABSENT => 'lenient']` | #4272 — renamed from ADR-22's `pfb_dnsbl_lenient` (`old_name`); an upgrade keeps permissive parsing, and the old strict, which kept ports, becomes Allow Ports (the checkbox's `'on'` / `''` / `'off'` reach the read adapter and write back as `'lenient'` / `'ports'` / `'ports'`) |
  | `ip/autorule_suffix` | `[ABSENT => 'standard', '' => 'standard']` | #3450 — the runtime read the raw value with no default, so an absent or `''` suffix generated none; an upgrade keeps that, a fresh install takes the page default `autorule` |

  **Every entry carries its decision.** Exactly one of `grandfather` map or
  `no_grandfather` reason string per registry entry, with two exceptions carrying neither:
  `gen/settings_family` (mode instrument, recorded by `pfb_settings_family_record()`)
  and `dnsbl/pfb_control_legacy` (PFBL-03 cross-key bespoke seed).
  `tests/php/CfgRegistryGrandfatherGateTest.php` enforces partition **totally** — new
  registered field with neither fails suite — plus **fixpoint rule** (no map output
  is also map input; `['on'=>'off','off'=>'on']` would oscillate across reinstalls) and
  `old_name` parity. Issue #1920's one-time 103-row audit thereby a standing gate.

  **Ordering is branch order, not pass order.** Former three-stage hazard (rename
  migration, then grandfather helpers, then seeding pass, mutual order pinned
  by a test) structurally gone: `pfb_registry_pass()` does rename → grandfather-map →
  seed as branch order inside one loop (see "The registry pass" below).
- **Canonical-write invariant**: current code writes current canonical representation.
- **Canonical-name invariant** (issue #1898): registered key's *name* = current domain
  vocabulary too, not frozen historical spelling. Renaming one ships one-time post-install
  migration in `pfb_migration_registry()`; after it runs, current code reads and writes only
  new name — no dual-read, no fallback, no shadow copy (see "Stored-key vocabulary" below).

Package downgrade unsupported. Current normalized state not rewritten for older
package, and adapters need not emit old-package-compatible tokens. Before upgrading, keep
pfSense configuration backup. If older package cannot consume upgraded state, restore
pre-upgrade backup or reinstall current package and continue forward.

### Section writes are normalised too (issue #930)

`PfbConfig::writeSection($section, $data)` applies **same** canonical normalisation
as single-key `PfbConfig::write()` — for every key in `$data` registered to EXACT
target `$section` (same-named key registered to *different* section = foreign data,
left untouched) and carrying **both** read and write adapter, value round-trips
`read_adapter()` then `write_adapter()` before section persisted. Key with no adapter
pair (plain string) or not present in `$data` passes through byte-identical; `writeSection()`
never calls `write_config()`.

A page save (`writeSection()`) throws `InvalidArgumentException` (nothing written) when `$data` carries a non-null, non-scalar value for an adapter-less registered key that differs from the stored value; an unchanged stored array re-saves fine. `writeSectionSystem()` (installer, migrations) does not refuse. Page callers build single values for these keys before the save, so none reaches the refusal; it stops a page that does not from storing a list.

For adapter-bearing key, explicit `NULL` removes that key from section before
section persisted; omitted key remains omitted. Matches single-key `write(NULL)`
deletion. Plain registered scalars retain existing byte-preserving section behavior.

Before this fix, `writeSection()` called `config_set_path($section, $data)` directly, bypassing
every adapter — legacy read-only token (`top1m_source` `'domcop'`/`'alexa'`, `pfb_idn` alpha-only
`'all'`) or hostile/junk value riding **any** section-blob write (`www/` save handler,
install seed, migration) persisted raw into `config.xml` instead of being coalesced to
canonical form. Consequently, legacy token riding `readSection()` → `writeSection()`
round-trip (restored backup, HA sync, hand-edited `config.xml`) coalesces to canonical
on next save — does not perpetually re-emit itself just because write went through
section-level helper instead of per-key one.

Coverage: `tests/php/CfgGatewayTest.php` — property test iterating `pfb_cfg_registry()` itself
(every adapter-bearing field × canonical/legacy/junk sample set, compared against
`PfbConfig::write()` oracle) plus targeted scenario and hostile-input tests (legacy `top1m_source`
tokens, alpha-only `pfb_idn`, non-scalar/`NULL`/enum-instance/int value, unadapted key,
same-named key in foreign section, mixed realistic section blob).

## Stored-key vocabulary (issue #1898)

ADR-29 §5 originally froze registry keys at "the EXACT existing `config.xml` keys (no renames)"
so 4.x code could share `config.xml` with 3.2.x package family. Owner retired that goal
on 2026-07-30 — downgrade safety now comes from settings-family snapshots
(`pfb_settings_family_save()` / `_replace()`), not from perpetuating obsolete spelling. Stored
keys therefore carry **current** domain vocabulary; existing installation carried
forward by one migration.

**The 15 retired names.** Four landed decisions had frozen a stored key while runtime/UI
vocabulary moved on: dead-Alexa TOP1M cluster (#872/#877), ADR-66 §2.1/§2.2's TLD Allow
and TLD Wildcard families, and DNSBL whitelist blob (stored as `suppression` until
issue #1921 renamed it to its true name).

| Old stored key | Current stored key |
| --- | --- |
| `alexa_enable` · `alexa_type` · `alexa_count` · `alexa_inclusion` | `top1m_enable` · `top1m_source` · `top1m_count` · `top1m_inclusion` |
| `filter_alexa` (dynamic `pfblockerngdnsbl/config/{row}`) | `filter_top1m` |
| `pfb_pytld` · `pfb_pytld_sort` · `pfb_pytlds_{gtld,cctld,itld,bgtld}` | `tld_allow` · `tld_allow_sort` · `tld_allow_{gtld,cctld,itld,bgtld}` |
| `pfb_tld` · `tldblacklist` · `tldexclusion` | `tld_wildcard` · `tld_wildcard_blacklist` (until issue #6162) · `tld_wildcard_exclusion` |
| `suppression` (DNSBL settings section) | `whitelist` (until issue #6162) |

Issue #6162 made a Custom Source of `whitelist`, `tld_wildcard_blacklist` and `pfb_regex_list`, so these keys and the switch `pfb_regex` are no
fields any more. `PFB_USER_LISTS` names them for the conversion, which reads the stored section itself, under the old names too, and takes every
one of these keys out, also when the list is empty. With the old and the new name of a list both stored, it converts the newer one and drops the older one.

**Scalar renames are `old_name` slots (issue #1921).** Every retired *scalar* spelling of a field that
is still registered lives as `old_name` slot on its registry entry; rename = first branch of registry
pass (below), so no later branch can ever observe value still under old name. One
per-feed **row** rename (`filter_alexa` → `filter_top1m`) stays a migration —
`PFB_LEGACY_KEY_RENAMES` + `pfb_legacy_key_rename_migrate()`, `issue1898-legacy-key-rename`
entry in `pfb_migration_registry()` — because feed rows are not registered scalars; that
migration keeps original #1898 semantics: per-row preflight, all-or-nothing across rows,
fail-closed on conflicting pair with `file_notice()` naming keys and never values.
`CfgRegistryGrandfatherGateTest`'s `old_name` parity pins retired-spelling set.

## The registry pass (issue #1921)

`pfb_registry_pass()` (`pfblockerng.inc`) replaces rename migration's scalar half,
grandfather helpers, and #1898 seeding pass with **one registry-driven loop**, called at
end of `pfblockerng_install.inc` after `pfb_run_migrations()` and after ADR-53
`pfBlockerNGSuppress` alias conversion (which keys on literal absence of the
former key `v4suppression` of the IP section, so the conversion to Exempt groups leaves that key empty, issue #6162). After restoring the target settings
family, the installer captures each section's mode before migrations via
`pfb_registry_section_modes()` and supplies it to the pass:
`OLDCFG` iff the pre-migration section was non-empty under `pfb_gconfig_operator_view()`
(installer's `settings_family` marker never reads as operator data — #1770/#1771/#1775).
Direct callers that omit the mode map retain the original behavior of computing it from
the pass input. Per key:

- **NEWCFG** — seed registry default (stabilised through entry's own grandfather map
  so seeded value can never be re-mapped by later run).
- **OLDCFG** — rename (`old_name` value moves verbatim, `''` and `'0'` included;
  conflicting pair keeps new name, leaves old in place, raises one
  `file_notice()` naming keys, never values — per-key, not all-or-nothing); then
  grandfather map (`PFB_GF_ABSENT` covers genuine absence; unmapped values identity;
  `''` is stored value and moves/maps as one); then seed default if still absent.

Idempotent by construction: present key short-circuits everything except conflict
warning, and gate's fixpoint rule guarantees map output never a map input. Pass
returns only changed sections; caller persists them via `PfbConfig::writeSectionSystem()`
(pass's output riding adapters deliberate — that is what coalesces renamed key's
legacy token, e.g. `top1m_source` `'alexa'` → `'tranco'`).

**Migrations persist raw.** `pfb_run_migrations()` and every legacy-reshape write earlier in
`pfblockerng_install.inc` persist via `PfbConfig::writeSectionRawSystem()` (direct
`config_set_path()`, no adapter round-trip) — adapter-riding write-back before pass
would canonicalise bystander legacy token (for example `top1m_source = 'alexa'`) before
registry pass can inspect it. Canonicalisation is pass's job. Pinned by
`tests/php/InstallPrePassWriteOrderTest.php` (no `writeSectionSystem` before
pass call in installer) and raw-bystander regression in
`MigrationRegistryTest`.

**What stays outside the loop:**

| Piece | Why | Fate |
| --- | --- | --- |
| PFBL-03 `pfb_control_legacy_seed()` | cross-key: value depends on `pfb_control`, plus its own run-once marker | migration; runs before the pass, which then sees the key present and skips |
| `issue1907-python-gated-toggles` | cross-key: stored `'on'` + pre-upgrade `dnsbl_mode` present and ≠ `'dnsbl_python'` → `'off'` | migration; MUST run before the ADR-02 python force, which overwrites the `dnsbl_mode` evidence |
| ADR-02 python-mode force | not a grandfather — forces unregistered keys regardless of value | migration, after the #1907 exception |
| Row rename `filter_alexa` → `filter_top1m` | feed rows are not registered scalars | the residual `issue1898-legacy-key-rename` migration |
| `gen/settings_family` | the mode instrument, valued by the installing package | recorded by `pfb_settings_family_record()`; the pass skips it entirely |
| Fresh-install CIDR Limit seed (`ip/suppression_cidr`, `ip/suppression_cidr_v6`) | same reason as the PSL feed policy seed: an ABSENT grandfather map is OLDCFG-only, and a seeded IP section would flip the pass's mode for the section's other fields | `pfb_install_suppression_cidr_seed()` (`pfblockerng.inc`), called by the installer after `pfb_install_registry_writeback()` with the installer's pre-migration section modes (a General-tab upgrade is corrected to OLDCFG first, so it is never seeded); the setup wizard writes `8` / `32` itself because it rebuilds the IP section |
| Fresh-install Require Converter Scripts seed (`gen/pfb_require_converter_scripts`) | absence must read as off outside the installer too (a restored backup, a sync from an older version), so the registry default cannot be on | `pfb_install_converter_scripts_seed()` (`pfblockerng.inc`), called right after the CIDR Limit seed with the same modes; the setup wizard writes `on` itself because it rebuilds the General section |

**Consequence for future fields:** after pass, bare `!isset($cfg[$key])` no longer means
"existing install that predates this setting". New grandfather decides from *value*
via its map, or from dedicated one-shot marker (`pfb_control_legacy_seeded`'s shape), never
from key absence. Same applies to whole-section emptiness: `pfb_dnsbl_python_migrate()`
and `pfb_control_legacy_seed()` use `empty($dconfig)` as fresh-install discriminator,
so on install *after* fresh one they fire against seeded section and write their
(vestigial) `dnsbl_mode` / `pfb_py_block` / `pfb_control_legacy_seeded` keys. Behaviour
unchanged — `pfb_control_legacy` still only set when `pfb_control` is `'on'`, which a
seeded section is not — but write is spurious. New run-once logic uses marker, not
emptiness.

Coverage: `tests/php/RegistryPassTest.php` (mode, grandfathers, rename branch, idempotency,
hostile rows), `tests/php/CfgRegistryGrandfatherGateTest.php` (partition totality, fixpoint,
`old_name` parity), `tests/php/MigrationRegistryTest.php` (driver, raw persistence, #1907
ordering), `tests/php/LegacyKeyRenameMigrationTest.php` (row rename).

## Field vocabularies

| Adapter type | Stored vocabulary |
| ------------ | ----------------- |
| `toggle`            | write `{'on', ''}`; case-insensitive `on` read; `''`, legacy `'off'`, and junk → Off; only absence → registered default |
| `idn`               | write `{'on' (=All), 'confusable', '' (=Off)}`; legacy `'off'` → Off; unrecognised `'all'`/junk keep the Off fallback |
| `alias_delta_mode`  | `{'auto', 'delta', 'replace'}` — unknown/absent token reads as `'auto'` (ADR-40, since 4.0.0) |
| `top1m_source`      | write `{'tranco' (default), 'cisco', 'openpagerank', 'majestic', 'cloudflare'}` (majestic ADR-59 P4, cloudflare ADR-59 P5, openpagerank replaced P4's domcop in #928); legacy read `'alexa'`→Tranco (dead service, #872) and `'domcop'`→OpenPageRank (list moved hosting, #928), neither re-emitted |
| `plain`             | identity — any stored value passes through unchanged |

**Excluded fields** — none. `pfb_idn` previously excluded (`NULL`/`NULL` identity adapters);
now adopted as `PfbIdnMode` (see ADR-28 §2.2). `All` reuses legacy `'on'` token, so
adoption migration-free for supported upgrades. `top1m_source` similarly moved off plain-string
read-boundary coalesce onto `PfbTop1mSource` enum (issue #877 review) — same shape, no migration.

## Foreign-key exclusion list (use `config_*_path` directly — NOT via `PfbConfig`)

Following `installedpackages/pfblockerng*` paths **not** registered in `pfb_cfg_registry()`
and stay on direct `config_*_path`. Enforcement sniff does NOT flag them (not in
registered path set). Each annotation committed in relevant source file.

| Section / Key | Reason |
| --- | --- |
| `pfblockernggroupsdnsbl/config/{row}/logging` | Dynamic per-row key, not in registry |
| `pfblockernggroupsdnsbl/config/{row}/filter_top1m` | Dynamic per-row key, not in registry (renamed from `filter_alexa`, issue #1898) |
| `pfblockerngfeeds{v4,v6,dnsbl}` / `pfblockernggroups{v4,v6,dnsbl}` (section-level) | Dynamic lists of feeds and of groups (issue #6119) |
| `pfblockerngsync/config/0/row/*` | Dynamic XMLRPC row blob, not in registry |
| `pfblockerngglobal/widget-*` | Dashboard widget keys, not in registry |
| `pfblockerngblacklist/*` | Entire section is foreign (not in registry) |
| `pfblockerngglobal/feed_*` + `feed_alt_*` | Names from the Feeds page of earlier versions; no page uses them, but XMLRPC sync and the diagnostics report still copy them |
| `pfblockerngglobal` (section-level) | Dynamic feed-key section |
| `pfblockerng_wizard/*` | Wizard temp section, entirely foreign |
| `installedpackages` (bulk blob) | Bulk wizard init write, foreign structure |
| `pfblockerng{continent}/config/0` | Dynamic per-continent structure |
| `pfblockerngdnsblsettings/config/0/dnsbl_webpage` | Out-of-scope foreign key (ADR-29 §2.5); written directly by `pfblockerng_dnsbl.php`, read via `pfb_dnsbl_webpage()` (issue #713 removed the never-written `dnsblwebpage` registry mis-spelling) Removed by issue #4053. |
| `pfblockerngdnsbl` / `pfblockernglistsv4/v6` (section-level reads) | Groups with their feeds as rows, read by the conversion of issue #6119, and by the installer to tell an existing DNSBL setup |
| `aliases/alias`, `filter/rule`, `system/*`, `hasync/*`, `interfaces`, `unbound/*` | pfSense core sections |
| `pfblockernggroupsv4/v6/config/{row}/auto{addrnot,ports,addr,not}_{in,out}` | Dynamic per-row keys (issue #2123: same bare names as the registered `dnsbl/auto*` scalars; `pfblockerng_category_edit.php` writes them at `installedpackages/{$conf_type}/config/{$rowid}/…`, a path no exact-path registry entry can address). Runtime reads stay direct and normalize through `pfb_dnsbl_toggle_enabled()` (#2817). |
| `pfblockerng{continent}/config/0/auto*` | Dynamic per-continent structure (issue #2123: `pfblockerng_geoip_page.inc` writes the same bare names per continent). Runtime reads stay direct and normalize through `pfb_dnsbl_toggle_enabled()` (#2817). |
| `pfblockerngsync/config/0/{varsynconchanges,varsynctimeout}` | Foreign siblings of the registered `sync/syncscope` |
| `pfblockerngglobal/*` except `alertrefresh` | Foreign siblings of the registered `global/alertrefresh` (display prefs, `pfbextdns`, and the dynamic `feed_*`/`widget-*` keys) |

## Sniff file-scope exclusion — `pfblockerng_extra.inc` / `pfblockerng_migrate.inc`

Distinct from per-path foreign-key list above: `RequireConfigGatewaySniff` excludes these two
**whole files** from its scan (see PHPCS sniff entry in `.agents/policy/coding.md` → "Linting"),
originally because `pfblockerng_extra.inc` hosts `PfbConfig` itself (gateway can't call
through itself) and `pfblockerng_migrate.inc` predates registry. `pfblockerng_extra.inc` has
since grown well beyond gateway — also hosts real dispatch/scheduling logic (e.g.
ADR-43 due-ledger API and `pfblockerng_maintenance()`). That code is registered-field-adjacent (reads
fields via `PfbConfig::read()` already) but sniff
cannot enforce it there — any new code landing in this file must self-police `PfbConfig` usage for
registered keys (direct `config_get_path`/`config_set_path` on one is rule violation sniff
will not catch); rely on manual review, not mechanical gate.
