<?php
/*
 * pfblockerng_extra.inc
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2015-2026 Rubicon Communications, LLC (Netgate)
 * Copyright (c) 2015-2024 BBcan177@gmail.com
 * All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// This file is used to 'include functions' not yet merged into pfSense

// ---------------------------------------------------------------------------
// ADR-28 — config field enums (PfbStoredEnum contract): adapter fields use the
// registered default only for an absent key; present empty, legacy, and junk tokens are
// parsed by the enum. Writes use $enum->toStored(), with Off represented by '' on disk.
// Tests: tests/php/CfgAdaptersTest.php.
// ---------------------------------------------------------------------------

enum PfbScheduleTerminalResult: string {
	case Success = 'success';
	case RetryCapReached = 'retry-cap-reached';
}

// PfbStoredEnum — the contract every config-backed enum implements. Reads own raw-token
// fallback; field-aware gateway writes own empty Off storage and absence deletion.
interface PfbStoredEnum
{
	// Parse-fallback for unknown/non-scalar input. NOT the per-field absent default
	// (that is the registry's $entry['default'], applied by PfbConfig::read()).
	public static function default(): static;

	// Stored config value (string, NULL, or non-scalar) -> enum. The enum owns its
	// '' (EMPTY), legacy-alias, and junk handling.
	public static function fromStored(mixed $stored): static;

	// Enum -> the canonical token persisted to config.xml / py_unbound.ini.
	public function toStored(): string;
}

// PfbStoredEnumAdapter — shared fromStored/toStored mechanics. An enum customises
// its semantics by setting default() (fallback) and overriding fromLegacy() (aliases).
trait PfbStoredEnumAdapter
{
	public static function fromStored(mixed $stored): static
	{
		// Idempotency: a value already adapted to this enum (e.g. a PfbConfig::read()
		// result fed back through the read adapter) returns itself. Without this, the
		// non-scalar guard below would collapse a valid enum to default() — a double-apply
		// footgun that silently mis-rendered toggle checkboxes (always-unchecked) on the
		// settings pages.
		if ($stored instanceof static) {
			return $stored;
		}
		if (!is_scalar($stored) && $stored !== NULL) {
			return static::default();		// subtree / non-scalar guard
		}
		// NULL collapses to '' here — a gateway read has already applied the registry
		// per-field default, so NULL only reaches this path from direct callers.
		$raw = (string) ($stored ?? '');
		return self::tryFrom($raw) ?? static::fromLegacy($raw);
	}

	// '' (EMPTY) and any non-canonical token. Override per enum for legacy aliases.
	protected static function fromLegacy(string $raw): static
	{
		return static::default();
	}

	public function toStored(): string
	{
		return $this->value === 'off' ? '' : $this->value;
	}
}

// PfbToggle — the single on/off enum for every checkbox field. The enum keeps 'off' as
// its runtime/backing value while PfbStoredEnumAdapter::toStored() emits '' on disk;
// absent adapter keys alone use the field's registered default.
enum PfbToggle: string implements PfbStoredEnum
{
	use PfbStoredEnumAdapter;

	case On  = 'on';
	case Off = 'off';

	/**
	 * Recognise either token in ANY case before giving up (issue #1887).
	 *
	 * Writes emit canonical 'on'/empty storage, so this only affects legacy or foreign
	 * input: a hand-edited config.xml, a restored backup, an
	 * HA sync, another tool touching installedpackages/*. Without it, 'On' or 'OFF' fell
	 * past tryFrom() into the Off fallback and silently disabled a feature for an
	 * operator who spelled it the obvious way, with nothing logged.
	 *
	 * Deliberately narrow: only a case variant of the recognised 'on'/'off' read tokens is accepted.
	 * 'yes', 'true' and '1' remain junk and still fall back to Off, so a typo cannot
	 * enable something. Pinned in both directions by ToggleCaseInsensitiveTest.
	 */
	protected static function fromLegacy(string $raw): static
	{
		return self::tryFrom(strtolower($raw)) ?? self::default();
	}

	// Parse-fallback ONLY (empty/unknown/non-scalar -> "not On"). NOT the absent default:
	// the gateway substitutes the registry default only for NULL and passes present empty here.
	public static function default(): static
	{
		return self::Off;
	}
}

// PfbIdnMode — ADR-08 IDN-feature mode selector, adopted into the PfbConfig gateway.
// Used by pfb_idn / $pfb['dnsbl_idn']. Canonical tokens (config.xml, py_unbound.ini, and
// the Python IdnMode enum share one vocabulary): 'on' (=All), 'confusable', with '' as
// stored Off; legacy 'off' and unknown values also parse as Off. Reusing 'on' for All keeps existing installs migration-free and
// preserves the established block-all-IDN behaviour.
enum PfbIdnMode: string implements PfbStoredEnum
{
	use PfbStoredEnumAdapter;

	// All reuses the original 'on' token (pre-ADR-08 block-all-IDN) as its backing value:
	// it round-trips with ZERO migration and preserves the established block-all-IDN
	// behaviour. Only Confusable is a genuinely new token (unknown values are
	// treated as off, which is acceptable). The SAME token feeds config.xml, py_unbound.ini,
	// and the Python IdnMode enum — one canonical vocabulary, no per-consumer serialisation.
	case All        = 'on';
	case Confusable = 'confusable';
	case Off        = 'off';

	// Parse-fallback (unknown / '' -> Off via the trait); the per-field absent default is
	// the registry's. No legacy alias: the only other historical token was the 4.0.0-alpha
	// 'all', and breaking alpha-only compatibility is acceptable.
	public static function default(): static
	{
		return self::Off;
	}
}

// PfbDnsblParseMode — issue #4272: how a DNSBL feed line's host is taken. Strict keeps only
// '(<scheme>://)?<domain>/?', Ports also a ':<port>', Lenient cuts the host out (ADR-22).
// Tokens read case-insensitively; the legacy 'pfb_dnsbl_lenient' 'on' reads Lenient; '', 'off', unknown read Ports.
enum PfbDnsblParseMode: string implements PfbStoredEnum
{
	use PfbStoredEnumAdapter;

	case Strict  = 'strict';
	case Ports   = 'ports';
	case Lenient = 'lenient';

	public static function default(): static
	{
		return self::Ports;
	}

	protected static function fromLegacy(string $raw): static
	{
		$token = strtolower(trim($raw));
		return $token === 'on' ? self::Lenient : (self::tryFrom($token) ?? self::default());
	}
}

// PfbFeedSuffixPolicy — issue #2371: per-PSL-section policy governing what a
// FEED-provenance rule may do when its name resolves to a public suffix of that
// section. Ignore (drop), Apex (demote to an exact apex block), Honor (today's
// pre-#2371 behaviour). Absent, present '', and any unknown/junk stored token all
// read as Honor -- fail-safe, same "never silently drop or demote" principle as
// PfbToggle's Off/PfbIdnMode's Off fallback. Step 1 of #2371 registers and plumbs
// this enum only; pfb_unbound.py build() enforces the stored policy.
enum PfbFeedSuffixPolicy: string implements PfbStoredEnum
{
	use PfbStoredEnumAdapter;

	case Ignore = 'ignore';
	case Apex   = 'apex';
	case Honor  = 'honor';

	// Parse-fallback (unknown/non-scalar/'' -> Honor). NOT the absent default (the
	// registry's, also '' -- both paths land on Honor via this same fallback).
	public static function default(): static
	{
		return self::Honor;
	}
}

// issue #3288: Default = groups may inherit the global mechanism; Override =
// every group is forced onto it regardless of its own choice. Neither token
// carries an 'off' backing value, so toStored() emits both literally.
enum PfbDnsblGlobalMode: string implements PfbStoredEnum
{
	use PfbStoredEnumAdapter;

	case Default  = 'default';
	case Override = 'override';

	// Parse-fallback (unknown/non-scalar/absent -> Default, the less forceful
	// policy -- junk must never accidentally force every group onto the global
	// mechanism). NOT the field's registered default, which is also 'default'.
	public static function default(): static
	{
		return self::Default;
	}
}

// PfbAliasDeltaMode — ADR-40 alias-table apply mechanism selector.
//   Auto    ('auto')    — default; delta for small churn (< ~5%), full replace for
//                         initial load / boot / large churn.
//   Delta   ('delta')   — ALWAYS forward delta, no large-churn replace fallback.
//   Replace ('replace') — always full -T replace (pre-ADR-40 behaviour).
// Absent-default 'auto' reaches only brand-new installs; an existing install is
// grandfathered to 'replace' by the registry pass at install/upgrade (issue #1921).
enum PfbAliasDeltaMode: string implements PfbStoredEnum
{
	use PfbStoredEnumAdapter;

	case Auto    = 'auto';
	case Delta   = 'delta';
	case Replace = 'replace';

	public static function default(): static
	{
		return self::Auto;
	}
}

// PfbTop1mSource — TOP1M source selector (top1m_source, issue #877).
// Used by top1m_source (config key) / $pfb['dnsbl_top1m_type'] (runtime). Canonical tokens:
// 'tranco' (default), 'cisco', 'openpagerank' (#928, replacing ADR-59's 'domcop'),
// 'majestic' (ADR-59), 'cloudflare' (ADR-59, token-authenticated). 'alexa' (#872) and
// 'domcop' (#928) are READ-ONLY legacy tokens, coalesced to their replacement on read — the
// write vocabulary only ever emits live canonical tokens.
enum PfbTop1mSource: string implements PfbStoredEnum
{
	use PfbStoredEnumAdapter;

	case Tranco       = 'tranco';
	case Cisco        = 'cisco';
	case OpenPageRank = 'openpagerank';
	case Majestic     = 'majestic';
	case Cloudflare   = 'cloudflare';

	// Legacy 'alexa' (dead service, #872) -> Tranco; legacy 'domcop' (list moved
	// hosting to OpenPageRank, #928) -> OpenPageRank; any other unknown/'' token -> Tranco.
	protected static function fromLegacy(string $raw): static
	{
		return match ($raw) {
			'domcop' => self::OpenPageRank,
			default  => self::Tranco,
		};
	}

	// Parse-fallback ONLY (unknown/non-scalar -> Tranco). NOT the absent default
	// (that is the registry's $entry['default'], also 'tranco').
	public static function default(): static
	{
		return self::Tranco;
	}
}

// TOP1M provider descriptor table (ADR-59). Keyed by PfbTop1mSource::value.
// pfblockerng.php's TOP1M URL selection and pfblockerng_top1m() read
// 'parse'/'header'/'domain_col' to drive the builder; 'container' is INFORMATIONAL ONLY —
// pfb_download() branches on the actually-detected MIME type, not this field, so a mismatch
// (e.g. a zip provider serving an HTML error page) is caught by pfblockerng_top1m()'s
// domain-validity guard instead (#892). 'domain_col' is 0-indexed (str_getcsv() array
// index): Tranco/Cisco/OpenPageRank -> 1, Majestic -> 2, Cloudflare's single 'domain'
// column (no rank) -> 0. 'auth' is read by pfb_download()'s header-auth path via
// pfb_top1m_auth_headers() below: 'none' or {header, scheme} (Cloudflare's Bearer token).
//
// @return array<string, array{url: string, container: string, parse: string, header: bool, domain_col: int, columns: int, auth: string|array{header: string, scheme: string}, label: string, licence: string}>
function pfb_top1m_providers(): array
{
	return array(
		PfbTop1mSource::Tranco->value	=> array(
			'url'		=> 'https://tranco-list.eu/top-1m.csv.zip',
			'container'	=> 'zip',
			'parse'		=> 'rank_domain',
			'header'	=> FALSE,
			'domain_col'	=> 1,
			'columns'	=> 2,
			'auth'		=> 'none',
			'label'		=> 'Tranco',
			'licence'	=> '',
		),
		PfbTop1mSource::Cisco->value	=> array(
			'url'		=> 'https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip',
			'container'	=> 'zip',
			'parse'		=> 'rank_domain',
			'header'	=> FALSE,
			'domain_col'	=> 1,
			'columns'	=> 2,
			'auth'		=> 'none',
			'label'		=> 'Cisco Umbrella',
			'licence'	=> '',
		),
		// OpenPageRank top-10M (registered-domain breadth; formerly hosted by
		// DomCop, #928 -- the DomCop URL froze 2026-03-29 when the list's hosting
		// moved): zipped CSV, unquoted 5-col header
		// (Rank,Domain,Extension,Open Page Rank,Referring Domains), Domain at
		// str_getcsv() index 1.
		PfbTop1mSource::OpenPageRank->value	=> array(
			'url'		=> 'https://openpagerank.keywordseverywhere.com/downloads/top10milliondomains.csv.zip',
			'container'	=> 'zip',
			'parse'		=> 'csv',
			'header'	=> TRUE,
			'domain_col'	=> 1,
			'columns'	=> 5,
			'auth'		=> 'none',
			'label'		=> 'OpenPageRank',
			'licence'	=> '',
		),
		// Majestic Million: PLAIN (uncompressed) CSV, unquoted 12-col header
		// (GlobalRank,TldRank,Domain,TLD,...), Domain at str_getcsv() index 2.
		PfbTop1mSource::Majestic->value	=> array(
			'url'		=> 'https://downloads.majestic.com/majestic_million.csv',
			'container'	=> 'plain',
			'parse'		=> 'csv',
			'header'	=> TRUE,
			'domain_col'	=> 2,
			'columns'	=> 12,
			'auth'		=> 'none',
			'label'		=> 'Majestic Million',
			'licence'	=> 'CC BY 3.0 — attribution required',
		),
		// Cloudflare Radar ranking bucket (ADR-59). VERIFIED against Cloudflare's own
		// current docs (developers.cloudflare.com/radar/investigate/domain-ranking-datasets/,
		// developers.cloudflare.com/api/resources/radar/subresources/datasets/) rather than
		// the ADR's original 2-column guess:
		//   - GET /radar/datasets/{alias} streams the dataset's CSV content directly given a
		//     STABLE alias ('ranking_top_1000000' for the 1,000,000-domain bucket -- id 213,
		//     tags ['GLOBAL','top_1000000']) -- a single request, exactly like every other
		//     provider here, NOT the two/three-call discover-id -> POST /datasets/download ->
		//     fetch-signed-URL flow the ADR worried might be disproportionately complex (§7).
		//   - The body is PLAIN (uncompressed) CSV with a header row reading literally
		//     'domain' and ONE column per row (no rank) -- domain_col is 0, not 1 (the ADR's
		//     guess assumed a 2-column rank,domain shape like Tranco/Cisco).
		//   - Auth: 'Authorization: Bearer <token>' (confirmed on every Radar API page), fed
		//     via pfb_top1m_auth_headers() below + the $feed['headers'] plumbing.
		//   - Licence: CC BY-NC 4.0 (developers.cloudflare.com/radar/ "About" -- confirmed by
		//     web search, non-commercial use, attribution required).
		// Residual verification gap (disclosed, not hidden): no live authenticated request was
		// made (no Cloudflare token available in this environment) to prove the alias/URL end
		// to end -- confirmed via two independent official Cloudflare doc pages instead. A real
		// token on a live box (ADR §7 definition-of-done manual smoke) is the final proof.
		PfbTop1mSource::Cloudflare->value	=> array(
			'url'		=> 'https://api.cloudflare.com/client/v4/radar/datasets/ranking_top_1000000',
			'container'	=> 'plain',
			'parse'		=> 'csv',
			'header'	=> TRUE,
			'domain_col'	=> 0,
			'columns'	=> 1,
			'auth'		=> array('header' => 'Authorization', 'scheme' => 'Bearer'),
			'label'		=> 'Cloudflare Radar',
			'licence'	=> 'CC BY-NC 4.0 — non-commercial use, attribution required',
		),
	);
}

// ADR-59: build the caller header(s) a provider's 'auth' descriptor needs. Pure / no I/O,
// so it is unit-testable and -- because it never logs -- the token only ever reaches
// pfb_download()'s CURLOPT_HTTPHEADER, never a log line. 'auth' is 'none' (keyless) or
// {header, scheme} (Cloudflare's Bearer token); an empty token/keyless provider yields
// array() so pfb_download() sends no Authorization header -- the #886 preserve+warn path
// keeps the previous TOP1M whitelist and warns on a resulting failure.
//
// @return string[] zero or one header line, e.g. ['Authorization: Bearer <token>'].
function pfb_top1m_auth_headers(array $provider, string $token): array
{
	$auth = $provider['auth'] ?? 'none';
	if (!is_array($auth) || empty($auth['header']) || $token === '') {
		return array();
	}
	// Defense-in-depth (#892 review): a token stored via a non-UI path (hand-edited
	// config.xml, HA sync, a restored backup) is not re-validated by PFB_FILTER_TOKEN --
	// strip CR/LF here so it can never inject an extra header/split the request.
	$token  = str_replace(["\r", "\n"], '', $token);
	$scheme = $auth['scheme'] ?? '';
	$value  = ($scheme !== '') ? "{$scheme} {$token}" : $token;
	return array("{$auth['header']}: {$value}");
}

/** Read a PfbAliasDeltaMode from a raw stored value. */
function pfb_cfg_alias_delta_mode_read(mixed $stored): PfbAliasDeltaMode
{
	return PfbAliasDeltaMode::fromStored($stored);
}

/** Write a PfbAliasDeltaMode back to its canonical stored token. */
function pfb_cfg_alias_delta_mode_write(PfbAliasDeltaMode|string $mode): string
{
	return ($mode instanceof PfbAliasDeltaMode ? $mode : PfbAliasDeltaMode::fromStored($mode))->toStored();
}

// Thin delegations to the enum adapters (PfbStoredEnum::fromStored / toStored).
// Kept so the registry callables + the direct www/ callers have a free-function
// handle; all semantics live on the enums.

/**
 * Whether the Advanced Text Editor (CodeMirror 6) is enabled — issue #1887.
 *
 * A named accessor rather than the comparison spelled out at each call site: it was
 * written identically on five pages (General, DNSBL, IP, Category Edit, Edit Hooks),
 * and each copy had to name the config key, know the stored vocabulary and get the
 * enum comparison right. Here the caller asks the question and gets a bool; the key,
 * the registered default and the stored token stay behind the gateway.
 *
 * Reading a toggle is not a privileged operation, so this belongs in the shared file
 * (contrast the write side — see issue #1895).
 */
function pfb_editor_enabled(): bool
{
	return PfbConfig::read('gen/pfb_syntax_highlight') === PfbToggle::On;
}

function pfb_dnsbl_toggle_enabled(mixed $stored): bool
{
	return pfb_cfg_toggle_read($stored) === PfbToggle::On;
}

function pfb_ip_suppression_enabled(mixed $stored): bool
{
	return pfb_cfg_toggle_read($stored) === PfbToggle::On;
}

/** Keep list-editor mounting independent from the row-reorder mode. */
function pfb_editor_mount_lists_for_sort(array $fields, string $sort, bool $enabled): string
{
	return pfb_editor_mount_lists($fields, $enabled);
}

/** Pointer from a toggle to the list section(s) it owns. $hiddenUntilEnabled is for DNSBL JS show/hide. */
function pfb_list_section_help_note(array $sectionTitles, bool $hiddenUntilEnabled): string
{
	$names = [];
	foreach ($sectionTitles as $title) {
		$title = (string) $title;
		if ($title === '') {
			continue;
		}
		$names[] = '<strong>' . htmlspecialchars($title, ENT_QUOTES) . '</strong>';
	}
	if ($names === []) {
		return '';
	}
	if (count($names) === 1) {
		$list = $names[0] . ' section';
		$verb = 'appears';
	} else {
		$last = array_pop($names);
		$list = implode(', ', $names) . ' and ' . $last . ' sections';
		$verb = 'appear';
	}
	$note = 'Entries are managed in the ' . $list . ' below';
	if ($hiddenUntilEnabled) {
		$note .= ', which ' . $verb . ' when this is enabled';
	}
	return $note . '.';
}

/**
 * Theme file head.inc will actually load. User value first (customsettings),
 * then pfSense.css. Missing files do not count: head.inc falls back to the
 * light default, and the Alerts palette must follow.
 *
 * $exists is injectable so tests can simulate a missing theme file.
 */
function pfb_effective_webguicss($user_settings, ?callable $exists = null): string
{
	$exists = $exists ?? 'file_exists';
	$dir = '/usr/local/www/css/';
	$user = '';
	if (is_array($user_settings)) {
		$user = (string) ($user_settings['webgui']['webguicss'] ?? '');
	}
	foreach ([$user, 'pfSense.css'] as $name) {
		$base = basename($name);
		if ($base === '' || $base === '.' || $base === '..') {
			continue;
		}
		if ($exists($dir . $base)) {
			return $base;
		}
	}
	return 'pfSense.css';
}

/** Shared CSS for pfb_form_subhdr(); callers wrap it in a page <style> block. */
function pfb_form_subhdr_css_rules(): string
{
	return '.pfb-subhdr { background-color: rgba(127, 127, 127, .38); border-top: 1px solid rgba(127, 127, 127, .58); text-align: center; padding-top: 3px; }'
		. '.pfb-subhdr > label.control-label { display: none; }'
		. '.pfb-subhdr > div { width: 100%; float: none; }'
		. '.pfb-subhdr p.form-control-static { font-weight: 700; padding: 0; min-height: 0; margin: 0; line-height: 1.2; }';
}

/** Full-width in-section divider. $extraClass is an optional alias (Log Settings keeps pfb-loghdr). */
function pfb_form_subhdr(string $title, string $extraClass = ''): Form_Group
{
	$header = new Form_Group('');
	$header->addClass('pfb-subhdr');
	if ($extraClass !== '') {
		$header->addClass($extraClass);
	}
	$header->add(new Form_StaticText(
		'',
		'<p class="form-control-static">' . htmlspecialchars($title, ENT_QUOTES) . '</p>'
	));
	return $header;
}

/** Label and help rendered for the General-page editor toggle. */
function pfb_editor_toggle_label(): string
{
	return 'Advanced Text Editor';
}

function pfb_editor_toggle_help(): string
{
	return 'Adds line numbers, highlighting and undo to list and script fields; regex and hook fields also show syntax warnings. '
		. 'Turn off for plain text boxes. Syntax warnings appear only in the editor; regex entries are still checked when saved, hook scripts are not.';
}

/** Render one CodeMirror asset tag when the Advanced Text Editor is enabled. */
function pfb_editor_asset(string $asset, bool $enabled): string
{
	if (!$enabled) {
		return '';
	}

	$asset = basename($asset);
	return '<script src="vendor/codemirror/' . htmlspecialchars($asset, ENT_QUOTES, 'UTF-8')
		. '?v=' . pfb_file_mtime('/usr/local/www/pfblockerng/vendor/codemirror/' . $asset)
		. '"></script>';
}

/** Grow a short list textarea until $maxRows, then scroll. No-op if CodeMirror hid the field. */
function pfb_autogrow_textarea_js(string $fieldId, int $maxRows): string
{
	if ($maxRows < 1 || preg_match('/^[A-Za-z_][A-Za-z0-9_-]*$/', $fieldId) !== 1) {
		return '';
	}

	$idJson = json_encode($fieldId, JSON_THROW_ON_ERROR);
	return "var pfbAg = document.getElementById({$idJson});\n"
		. "if (!pfbAg || pfbAg.style.display === 'none') {\n"
		. "} else {\n"
		. "	(function (el, maxRows) {\n"
		. "		function fit() {\n"
		. "			el.rows = maxRows;\n"
		. "			el.style.height = 'auto';\n"
		. "			var cap = el.clientHeight;\n"
		. "			el.rows = 1;\n"
		. "			el.style.height = 'auto';\n"
		. "			var need = el.scrollHeight;\n"
		. "			el.style.height = (need > cap ? cap : need) + 'px';\n"
		. "			el.style.overflowY = need > cap ? 'auto' : 'hidden';\n"
		. "			if (need > cap) { el.scrollTop = el.scrollHeight; }\n"
		. "		}\n"
		. "		el.addEventListener('input', fit);\n"
		. "		fit();\n"
		. "	})(pfbAg, {$maxRows});\n"
		. "}\n";
}

/** Render the shared plain-list CodeMirror mount call. */
function pfb_editor_mount_lists(array $fields, bool $enabled): string
{
	if (!$enabled) {
		return '';
	}

	$fields = array_values(array_map('strval', $fields));
	return "if (window.pfbCM) {\n\twindow.pfbCM.mountLists(" . json_encode($fields, JSON_THROW_ON_ERROR) . ");\n}";
}

/** Render the DNSBL regex-list CodeMirror mount, including live lint options. */
function pfb_editor_mount_regex(bool $enabled): string
{
	if (!$enabled) {
		return '';
	}

	return <<<'JS'
var pfbRegexListEl = document.getElementById('pfb_regex_list');
if (pfbRegexListEl && window.pfbCM) {
	window.pfbCM.fromTextarea(pfbRegexListEl, {
		lintUrl: '/pfblockerng/pfblockerng_lint.php',
		lintExtraParams: function() {
			var capEl = document.getElementById('pfb_regex_cap');
			return { cap: (capEl && capEl.checked) ? '1' : '0' };
		}
	});
}
JS;
}

/** Render the hook editor mount using the server-selected language. */
function pfb_editor_mount_hook(bool $enabled, string $language): string
{
	if (!$enabled) {
		return '';
	}

	$language = json_encode($language, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_THROW_ON_ERROR);
	return "var pfbHookEditorEl = document.getElementById('pfb_hook_editor_content');\n"
		. "if (pfbHookEditorEl && window.pfbHooksCM) {\n"
		. "\twindow.pfbHooksCM.fromTextarea(pfbHookEditorEl, {$language}, {\n"
		. "\t\tlintUrl: '/pfblockerng/pfblockerng_lint.php'\n"
		. "\t});\n"
		. "}";
}

/** Render a shipped JavaScript asset URL with the package mtime cache-buster. */
function pfb_js_asset(string $src, string $path, string $attributes = ''): string
{
	return '<script src="' . htmlspecialchars($src, ENT_QUOTES, 'UTF-8')
		. '?v=' . pfb_file_mtime($path) . '"' . $attributes . '></script>';
}

/** The DNSBL regex-list help shown by the Form_Textarea field. */
function pfb_dnsbl_regex_help_text(): string
{
	return '<p>Enter one pattern per line in <strong>Regex List</strong>. The first unescaped <code>#</code> starts a description; use <code>\#</code> to match a literal hash.</p>'
		. '<ul>'
		. '<li>Patterns use a subset of Python <a target="_blank" rel="noopener noreferrer" href="https://docs.python.org/3/library/re.html#regular-expression-syntax">regular-expression syntax</a>: at most 256 printable ASCII characters, without spaces. <strong>Limit regex length to 200 characters</strong> reduces this to 200.</li>'
		. '<li>No lookarounds, backreferences, named groups, inline flags or numeric escapes.</li>'
		. '<li>Patterns must pass the matching-work and character-class checks.</li>'
		. '<li>Patterns such as <code>ad.*\.example\.com</code> need a leading <code>^</code>.</li>'
		. '</ul>'
		. '<p>Descriptions should be 15 characters or fewer. Invalid patterns are rejected when saved; editor warnings are advisory.</p>';
}

/** Whether regex validation must run for a save request. */
function pfb_dnsbl_regex_validation_required(bool $interpreterUsable, mixed $featureToggle): bool
{
	return $interpreterUsable || $featureToggle === 'on';
}

/** Render the category editor pre-script help and select size for the current feed type. */
function pfb_category_script_pre_settings(string $listPrefix, array $options): array
{
	$help = 'Pre-processing Shell script, run after download and charset normalization: '
		. 'it receives a staged copy of the normalized feed text (UTF-8, control characters stripped, '
		. 'lines right-trimmed) and rewrites that copy in place.<br />'
		. 'Script location: <code>/usr/local/pkg/pfblockerng/list_scripts/</code>, named <code>ip_pre_*.sh</code>, <code>ip_pre_*.py</code>, <code>dnsbl_pre_*.sh</code> or <code>dnsbl_pre_*.py</code>.';
	if ($listPrefix === 'dnsbl') {
		$help .= '<br /><span class="text-danger">Note:</span>&nbsp;'
			. 'A DNSBL pre-process script must not remove IP-shaped or ABP-shaped lines: the '
			. 'DNSBLIP alias is synthesized from addresses extracted out of domain feeds, and '
			. 'removed lines silently shrink it.';
	}

	return [
		'help' => $help,
		'size' => count($options) ?: '1',
	];
}

/** Render the stable anchor/section layout shared by DNSBL, IP, widget, and log pages. */
function pfb_page_anchor_layout(string $page): array
{
	return match ($page) {
		'dnsbl' => [
			'legacy_rows' => [],
			'whitelist' => 'DNSBL_Whitelist_customlist',
		],
		'ip' => [
			'legacy_rows' => [],
			'suppression' => 'IPv4_Suppression_customlist',
		],
		'log' => [
			'legacy_rows' => [],
			'endofpage' => '<div id="endofpage"></div>',
			'outside_form' => TRUE,
		],
		default => throw new InvalidArgumentException("unknown anchor layout: {$page}"),
	};
}

// Page-specific render seams.  Pages keep their request handling and markup here,
// while these small callables let the same shipped wiring be exercised without loading
// a full pfSense request off-appliance.
function pfb_dnsbl_editor_render(bool $enabled): array
{
	return [
		'asset' => pfb_editor_asset('cm-regex.min.js', $enabled),
		'regex' => pfb_editor_mount_regex($enabled),
		'lists' => pfb_editor_mount_lists(['pfb_gp_bypass_list', 'pfb_noaaaa_list', 'whitelist', 'tld_wildcard_exclusion', 'tld_wildcard_blacklist'], $enabled),
	];
}

function pfb_dnsbl_regex_help_render(): string
{
	return pfb_dnsbl_regex_help_text();
}

function pfb_dnsbl_regex_validation_required_page(bool $interpreterUsable, mixed $featureToggle): bool
{
	return pfb_dnsbl_regex_validation_required($interpreterUsable, $featureToggle);
}

function pfb_dnsbl_anchor_layout_render(): array
{
	return pfb_page_anchor_layout('dnsbl');
}

function pfb_dnsbl_js_asset_render(string $path = '/usr/local/www/pfblockerng/pfBlockerNG.js'): string
{
	return pfb_js_asset('pfBlockerNG.js', $path, ' type="text/javascript"');
}

function pfb_ip_editor_render(bool $enabled): array
{
	return [
		'asset' => pfb_editor_asset('cm-regex.min.js', $enabled),
		'lists' => pfb_editor_mount_lists(['v4suppression', 'v6suppression'], $enabled),
	];
}

function pfb_ip_anchor_layout_render(): array
{
	return pfb_page_anchor_layout('ip');
}

function pfb_ip_js_asset_render(string $path = '/usr/local/www/pfblockerng/pfBlockerNG.js'): string
{
	return pfb_js_asset('pfBlockerNG.js', $path, ' type="text/javascript"');
}

function pfb_general_editor_render(bool $enabled): array
{
	return [
		'asset' => pfb_editor_asset('cm-regex.min.js', $enabled),
		'lists' => pfb_editor_mount_lists(['pfb_feed_internal_allowlist'], $enabled),
	];
}

function pfb_general_toggle_label(): string
{
	return pfb_editor_toggle_label();
}

function pfb_general_toggle_help(): string
{
	return pfb_editor_toggle_help();
}

function pfb_category_editor_render(bool $enabled, string $sort): array
{
	return [
		'asset' => pfb_editor_asset('cm-regex.min.js', $enabled),
		'mount' => pfb_editor_mount_lists_for_sort(['custom'], $sort, $enabled),
	];
}

function pfb_category_script_pre_render(string $listPrefix, array $options): array
{
	return pfb_category_script_pre_settings($listPrefix, $options);
}

function pfb_category_edit_js_asset_render(string $path = '/usr/local/www/pfblockerng/pfBlockerNG.js'): string
{
	return pfb_js_asset('pfBlockerNG.js', $path, ' type="text/javascript"');
}

function pfb_hooks_editor_render(bool $enabled, string $language): array
{
	return [
		'asset' => pfb_editor_asset('cm-hooks.min.js', $enabled),
		'mount' => pfb_editor_mount_hook($enabled, $language),
	];
}

function pfb_category_js_asset_render(string $path = '/usr/local/www/pfblockerng/pfBlockerNG.js'): string
{
	return pfb_js_asset('pfBlockerNG.js', $path, ' type="text/javascript"');
}

function pfb_geoip_js_asset_render(string $path = '/usr/local/www/pfblockerng/pfBlockerNG.js'): string
{
	return pfb_js_asset('pfBlockerNG.js', $path, ' type="text/javascript"');
}

function pfb_log_anchor_layout_render(): array
{
	return pfb_page_anchor_layout('log');
}

function pfb_widget_anchor_layout_render(string $page): array
{
	return pfb_page_anchor_layout($page);
}

/** Read a PfbToggle from a raw stored value. */
function pfb_cfg_toggle_read(mixed $stored): PfbToggle
{
	return PfbToggle::fromStored($stored);
}

/** Write a PfbToggle (enum or legacy string) back to its stored string. */
function pfb_cfg_toggle_write(PfbToggle|string $toggle): string
{
	$toggle = $toggle instanceof PfbToggle ? $toggle : PfbToggle::fromStored($toggle);
	return $toggle->toStored();
}

/** Read a PfbIdnMode from a raw stored value (legacy 'on' -> All). */
function pfb_cfg_idn_mode_read(mixed $stored): PfbIdnMode
{
	return PfbIdnMode::fromStored($stored);
}

/**
 * Write a PfbIdnMode (enum or legacy string) back to its canonical stored token
 * ('on' | 'confusable' | ''). All persists as its recognised 'on' token (preserving
 * the prior block-all-IDN behaviour); the 4.0.0-alpha 'all' token falls back to Off.
 */
function pfb_cfg_idn_mode_write(PfbIdnMode|string $mode): string
{
	$mode = $mode instanceof PfbIdnMode ? $mode : PfbIdnMode::fromStored($mode);
	return $mode->toStored();
}

/** Read a PfbDnsblParseMode from a raw stored value (legacy 'on' -> Lenient, ''/'off'/unknown -> Ports). */
function pfb_cfg_dnsbl_parse_mode_read(mixed $stored): PfbDnsblParseMode
{
	return PfbDnsblParseMode::fromStored($stored);
}

/** Write a PfbDnsblParseMode (enum or stored string) as its canonical token: 'strict' | 'ports' | 'lenient'. */
function pfb_cfg_dnsbl_parse_mode_write(PfbDnsblParseMode|string $mode): string
{
	$mode = $mode instanceof PfbDnsblParseMode ? $mode : PfbDnsblParseMode::fromStored($mode);
	return $mode->toStored();
}

/** Read a PfbFeedSuffixPolicy from a raw stored value (absent/''/unknown -> Honor). */
function pfb_cfg_feed_suffix_policy_read(mixed $stored): PfbFeedSuffixPolicy
{
	return PfbFeedSuffixPolicy::fromStored($stored);
}

/** Write a PfbFeedSuffixPolicy (enum or legacy string) back to its stored string. */
function pfb_cfg_feed_suffix_policy_write(PfbFeedSuffixPolicy|string $policy): string
{
	$policy = $policy instanceof PfbFeedSuffixPolicy ? $policy : PfbFeedSuffixPolicy::fromStored($policy);
	return $policy->toStored();
}

/** Read a PfbTop1mSource from a raw stored value (legacy 'alexa' -> Tranco, 'domcop' -> OpenPageRank). */
function pfb_cfg_top1m_source_read(mixed $stored): PfbTop1mSource
{
	return PfbTop1mSource::fromStored($stored);
}

/**
 * Write a PfbTop1mSource (enum or legacy string) back to its canonical stored
 * token ('tranco' | 'cisco' | 'openpagerank' | 'majestic' | 'cloudflare'). The
 * dead legacy 'alexa' token (#872) and the moved legacy 'domcop' token (#928)
 * are never re-emitted — fromStored() already coalesced them to Tranco /
 * OpenPageRank respectively before this runs.
 */
function pfb_cfg_top1m_source_write(PfbTop1mSource|string $source): string
{
	return ($source instanceof PfbTop1mSource ? $source : PfbTop1mSource::fromStored($source))->toStored();
}

/** Normalize the timeout before scalar coercion, retaining the gateway's string API. */
function pfb_cfg_reentry_timeout_adapter(mixed $stored): string
{
	return (string) pfb_reentry_timeout($stored);
}

// ---------------------------------------------------------------------------
// ADR-29 — PfbConfig gateway: the single sanctioned gateway for config.xml reads/writes of
// registered installedpackages/pfblockerng* keys, wrapping config_get/set/del_path with the
// registered default + field adapter (ADR-28) at the boundary.
// CONSTRAINTS (ADR-29 §5, ADR-28 §2.2 + 2026-07-20 amendments): registry keys carry the
// current domain vocabulary; a key rename ships with a one-time post-install migration
// (issue #1898). Adapters accept supported forward-upgrade legacy tokens and write the
// current canonical string; write(read(v)) == v for every canonical value.
// Tests: tests/php/CfgGatewayTest.php (round-trip, default, inventory).
// ---------------------------------------------------------------------------

// Canonical action types supported by aggregate aliases; Native intentionally has no firewall rule.
const PFB_AGGREGATE_TYPES = array('Deny', 'Permit', 'Match', 'Native');

// issue #1931: the one greppable home of every real config.xml section path. Registry
// keys below are '<alias>/<bare-key>'; PfbConfig resolves the alias through this map.
const PFB_SECTIONS = [
	'gen'    => 'installedpackages/pfblockerng/config/0',
	'dnsbl'  => 'installedpackages/pfblockerngdnsblsettings/config/0',
	'ss'     => 'installedpackages/pfblockerngsafesearch',
	'ip'     => 'installedpackages/pfblockerngipsettings/config/0',
	'rep'    => 'installedpackages/pfblockerngreputation/config/0',
	// issue #2123: two sections that already hold static page scalars beside their
	// dynamic/foreign siblings, the same arrangement 'rep' has -- registering one key
	// in them does not make the rest of the section registered, and every unregistered
	// sibling still passes a section write through byte-identical.
	'global' => 'installedpackages/pfblockerngglobal',
	'sync'   => 'installedpackages/pfblockerngsync/config/0',
	// issue #3515: pfB-DNS, the experimental DNS proxy tab. Its own section, so the DNSBL page's section save cannot touch
	// the Resolver snapshot kept beside the toggle; never synced (not one of pfblockerng_sync_sections()).
	'dns'    => 'installedpackages/pfblockerngdns/config/0',
	// issue #3649: shared transport settings, separate from the receiver's Resolver recovery state.
	'dns_shared' => 'installedpackages/pfblockerngdnssettings/config/0',
];

const PFB_DNS_SHARED_FIELDS = [
	'pfb_dns_dot', 'pfb_dns_doh', 'pfb_dns_doq',
	'pfb_dns_dot_port', 'pfb_dns_doh_port', 'pfb_dns_doq_port',
	'pfb_dns_doh_trusted', 'pfb_dns_ddr',
	'pfb_dns_dot_port6', 'pfb_dns_doh_port6', 'pfb_dns_doq_port6',
];

// Listener policy uses the existing policy-settings section, not the node-local Resolver snapshot.
const PFB_DNS_POLICY_FIELDS = [
	'pfb_dns_listen_vip', 'pfb_dns_listen_vip_only', 'pfb_dns_listen_vip4', 'pfb_dns_listen_vip6',
	'pfb_dns_listen_auto4', 'pfb_dns_listen_auto6',
];

/** The registered home of a pfB-DNS page field (issue #3649). */
function pfb_dns_config_key(string $key): string
{
	if (in_array($key, PFB_DNS_POLICY_FIELDS, TRUE)) {
		return 'gen/' . $key;
	}
	return (in_array($key, PFB_DNS_SHARED_FIELDS, TRUE) ? 'dns_shared/' : 'dns/') . $key;
}

// issue #1921: dedicated map key standing for "key genuinely absent" inside a
// 'grandfather' map below -- a PHP array literal coerces a NULL key to '', so absence
// cannot be a map key on its own; NUL can never appear in a stored config scalar, so
// this sentinel is unambiguous wherever it appears as a map key.
const PFB_GF_ABSENT = "\0absent";

/**
 * pfb_cfg_registry — the declarative field registry for all registered
 * installedpackages/pfblockerng* scalar keys.
 *
 * Returns a flat map of path-key => descriptor. A path key is '<alias>/<bare-key>',
 * where <alias> indexes PFB_SECTIONS for the real config.xml section path and
 * <bare-key> is the exact field name used in config.xml.
 *
 * Read adapter: callable(mixed $stored): <enum|string>  — stored string -> runtime value.
 * Write adapter: callable(<enum|string> $value): string — runtime value -> stored string.
 * null adapter = plain string (identity; no conversion).
 *
 * Optional 'write_priv': overrides PfbConfig::WRITE_PRIV_DEFAULT for this field's
 * write-authorization check (issue #1895). Absent for every entry except
 * 'gen/pfb_software_check' (the #485 Software-page secondary gate) and
 * 'sync/syncscope' (the Sync page's HA Sync gate).
 *
 * issue #1921 — grandfathering decisions, carried as declarative slots (data only in
 * this step; the install/upgrade pass that consumes them is a later step):
 * Optional 'old_name': the retired pre-#1898 spelling this key's value migrates from
 * (PFB_LEGACY_KEY_RENAMES). Orthogonal to grandfather/no_grandfather -- a key can carry
 * both.
 * Optional 'grandfather': map raw-stored-value => new-value, applied ONCE by the
 * (upcoming) registry pass at install/upgrade. The PFB_GF_ABSENT key covers genuine
 * absence; every other map key is a literal stored value ('' included). An unmapped
 * stored value passes through unchanged.
 * Optional 'no_grandfather': the recorded reason issue #1920 found no grandfather is
 * needed for this key -- the config-gateway.md "did the behaviour this field controls
 * change for someone upgrading?" trigger question, answered no.
 * Every entry carries exactly one of {'grandfather', 'no_grandfather'}, except the two
 * keys CfgRegistryGrandfatherGateTest::EXCEPTIONS documents (a mode instrument and a
 * cross-key bespoke seed), which carry neither.
 *
 * Required 'sync': `policy` selects policy scope; `local` excludes that scope (issue #3450).
 * Legacy whole-section scopes do not use this classification.
 *
 * Optional 'zero_reads_default' => TRUE (issue #3450): a stored '0' reads the registered
 * default, as the retired `$stored ?: <default>` page/runtime expressions did. Set on exactly
 * the 18 IP/DNSBL scalars registered by #3450 whose old read was `?:`; every other entry (the two
 * interface lists included: "0" is a real CSV entry, #1792) passes a stored '0' through.
 *
 * @return array<string,array{default:string,read_adapter:callable|null,write_adapter:callable|null,sync:'policy'|'local',zero_reads_default?:bool,write_priv?:string,old_name?:string,grandfather?:array<string,string>,no_grandfather?:string}>
 */
function pfb_cfg_registry(): array
{
	static $registry = NULL;
	if ($registry !== NULL) {
		return $registry;
	}

	$registry = [

		// -------------------------------------------------------------------
		// General section (pfblockerng/config/0)
		// -------------------------------------------------------------------

		// Settings snapshot schema marker. Missing markers are the 3.3 family.
		'gen/settings_family' => [
			'default'       => '3.3',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
		],

		// Master enable/disable: 'on' | '' (checkbox).
		'gen/enable_cb' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// Keep blocklists when pfBlockerNG is disabled: 'on' | ''.
		// Default ON — the #281 canonical default; GUI and pfb_global() agree.
		// A present empty unchecked-save is Off; only a never-configured (absent)
		// key uses the registered default On.
		'gen/pfb_keep' => [
			'default'       => 'on',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'grandfather'   => [PFB_GF_ABSENT => 'on'],
		],

		// Issue #2308: quarter-hour schedule master switch; migration maps the
		// retired interval value before registry seeding.
		'gen/pfb_scheduled_feed_updates' => [
			'default'        => 'on',
			'read_adapter'   => 'pfb_cfg_toggle_read',
			'write_adapter'  => 'pfb_cfg_toggle_write',
			'sync'           => 'policy',
			'no_grandfather' => '#2308 upgrade migration maps pfb_interval',
		],
		'gen/pfb_schedule_weekday' => [
			'default'        => '7',
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'policy',
			'no_grandfather' => '#2308 upgrade migration maps legacy schedule controls',
		],
		'gen/pfb_schedule_hour' => [
			'default'        => '0',
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'policy',
			'no_grandfather' => '#2308 upgrade migration maps legacy schedule controls',
		],
		'gen/pfb_schedule_minute' => [
			'default'        => '0',
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'policy',
			'no_grandfather' => '#2308 upgrade migration maps legacy schedule controls',
		],

		// Max daily download failure threshold ('0' = unlimited). Fresh default '3'.
		'gen/skipfeed' => [
			'default'       => '3',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'grandfather'   => [PFB_GF_ABSENT => '0'],
		],

		// ADR-11: CSV of active aggregate alias types (e.g. 'Deny,Permit'). Default ''.
		'gen/pfb_agg_types' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'ADR-11 opt-in aggregate aliases; new 4.0 field, \'\' = feature off = pre-4.0 behaviour',
		],

		// Log rotation limits (all numeric strings; default '20000').
		'gen/log_max_log' => [
			'default'       => '20000',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],
		'gen/log_max_errlog' => [
			'default'       => '20000',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],
		'gen/log_max_extraslog' => [
			'default'       => '20000',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],
		'gen/log_max_ip_blocklog' => [
			'default'       => '20000',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],
		'gen/log_max_ip_permitlog' => [
			'default'       => '20000',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],
		'gen/log_max_ip_matchlog' => [
			'default'       => '20000',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],
		'gen/log_max_ip_parse_err' => [
			'default'       => '20000',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => '#1004 new 4.0 log sink; no pre-4.0 counterpart, default matches siblings',
		],
		'gen/log_max_dnslog' => [
			'default'       => '20000',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],
		'gen/log_max_dnsbl_parse_err' => [
			'default'       => '20000',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],
		'gen/log_max_dnsreplylog' => [
			'default'       => '20000',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],
		'gen/log_max_unilog' => [
			'default'       => '20000',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],
	];

	$log_types = [
		'log', 'errlog', 'extraslog', 'ip_blocklog', 'ip_permitlog',
		'ip_matchlog', 'ip_parse_err', 'dnslog', 'dnsbl_parse_err', 'dnsreplylog', 'unilog',
	];

	// ADR-60: per-log age-based retention cap (days; '0' = off), independent of
	// log_max_<type>'s line-count cap and its 'nolimit' opt-out (S2.2/S2.3 item 3).
	foreach ($log_types as $log_type) {
		$registry['gen/log_max_days_' . $log_type] = [
			'default'        => '0',
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'local',
			'no_grandfather' => 'ADR-60 age cap; new 4.0 field, \'0\' = off = pre-ADR-60 behaviour',
		];
	}

	$registry = $registry + [

		// issue #1109: log-retention trim hysteresis margin percent (global,
		// applies uniformly to both the line-count and age caps). Default '0'.
		'gen/pfb_log_trim_margin_pct' => [
			'default'       => '0',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => '#1109 hysteresis margin; new 4.0 field, \'0\' = exact trim = prior behaviour',
		],

		// issue #2851: the ONE global nested-pass timeout (seconds as string) for every
		// pfblockerng.php re-entry an update pass launches -- GeoIP, blacklist, TOP1M and
		// ASN alike, no per-subsystem override. Default '1800' = the budget issue #2016
		// hardcoded. Normalized to [60, 7200] on read by pfb_reentry_timeout(), which
		// resolves anything else back to 1800, so no stored value can weaken the bound.
		'gen/pfb_reentry_timeout' => [
			'default'       => '1800',
			'read_adapter'  => 'pfb_cfg_reentry_timeout_adapter',
			'write_adapter' => 'pfb_cfg_reentry_timeout_adapter',
			'sync'          => 'local',
			'no_grandfather' => '#2851 exposes #2016\'s hardcoded 1800s budget; the absent default IS that budget, so an upgrade\'s wait is unchanged',
		],

		// Software update check last-seen version (string or null). Default ''.
		// issue #1887: toggle adapter adopted, and the effective ON default moves from
		// the hand-written reader (`!== 'off'`) into the registry where every other
		// toggle keeps its default. Absent behaves exactly as before (enabled).
		'gen/pfb_software_check' => [
			'default'       => 'on',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'local',
			// issue #1895: the #485 Software-page secondary gate -- this field's write
			// authorization is 'pkg_mgr_installed.php', not the package's own general page.
			'write_priv'    => 'pkg_mgr_installed.php',
			'no_grandfather' => 'ADR-19 Software page capability; #1887 relocated the pre-existing ON default into the registry, absent unchanged',
		],

		// Internal-address feed-host filter toggle: 'on'|''. Default 'on'.
		// A present empty token is explicit Off; absent uses the registered default.
		'gen/pfb_feed_internal_filter' => [
			'default'       => 'on',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'legacy absent state now matches the registered default',
		],

		// Allowlist for internal-feed hosts (base64-encoded). Default ''.
		'gen/pfb_feed_internal_allowlist' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => '#1770 companion; \'\' = no exemptions, no pre-4.0 behaviour',
		],

		// ADR-49: opt-in plain-text feed sanity scan. Checkbox 'on'|''(off).
		// Default off (absent = off = today's behaviour: the scan never runs).
		'gen/pfb_feed_sanity' => [
			'default'       => '',                       // absent -> Off (new-install default too)
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'ADR-49 opt-in sanity scan; new 4.0 field, \'\' = off = prior behaviour',
		],

		// Reuse blocklists across updates: 'on' | '' (checkbox). Default ''.
		'gen/pfb_reuse' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'local',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// Prometheus metrics via node_exporter's textfile collector: 'on' | '' (checkbox). Default ''.
		'gen/pfb_metrics_export' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'local',
			'no_grandfather' => 'new #3522 field; \'\' = off = no exporter',
		],

		'gen/pfb_metrics_client_ip' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'local',
			'no_grandfather' => 'new #3757 opt-in exposes client identities; absent is off',
		],

		// ADR-40: alias-table apply mode: 'auto' | 'delta' | 'replace'. New-install default 'auto'.
		// 'auto' = delta for small churn (< ~5%), full replace for initial load / large churn;
		// 'delta' = ALWAYS forward delta, NO large-churn replace fallback (power-user override);
		// 'replace' = always full -T replace (pre-ADR-40 behaviour).
		// Existing installs are grandfather-seeded to 'replace' by the registry pass at
		// install/upgrade (issue #1921); only brand-new installs take the 'auto' default.
		'gen/pfb_alias_delta_mode' => [
			'default'       => 'auto',
			'read_adapter'  => 'pfb_cfg_alias_delta_mode_read',
			'write_adapter' => 'pfb_cfg_alias_delta_mode_write',
			'sync'          => 'local',
			'grandfather'   => [PFB_GF_ABSENT => 'replace'],
		],

		// ADR-40: alias-table delta batch size (integer as string). Default '512'.
		// Clamped to [64, 4096] on read. Batch=512 is optimal for sub-1M tables
		// (zero ICMP stalls at 100k/1k-churn); batch=1024+ for 1M+ tables.
		'gen/pfb_alias_delta_batch' => [
			'default'       => '512',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'ADR-40 companion; delta mode is new in 4.0, grandfathered installs run \'replace\' where batch is inert',
		],

		// issue #1669 slice C / #1888: client-side editor (syntax highlighting, line numbers,
		// linting, undo/redo) for list/script fields
		// (CodeMirror 6), gating asset emission on pfblockerng_dnsbl.php. NEW feature --
		// no prior behaviour to preserve, so both fresh installs and upgraders take the
		// same 'on' absent-default; no grandfather seed is needed (config-gateway.md's
		// two-case forward-compat rule). PfbToggle presence handling preserves a
		// present empty Off while absent resolves to the default. Mirrors pfb_keep.
		'gen/pfb_syntax_highlight' => [
			'default'       => 'on',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'local',
			'no_grandfather' => '#1669 new 4.0 UI editor highlighting, cosmetic only, on-for-all at introduction',
		],

		// -------------------------------------------------------------------
		// DNSBL settings section (pfblockerngdnsblsettings/config/0)
		// -------------------------------------------------------------------

		// DNSBL master enable: 'on' | '' (checkbox).
		'dnsbl/pfb_dnsbl' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// ADR-13: auto-create/remove DNSBL sinkhole VIPs: 'on' | '' (checkbox).
		'dnsbl/pfb_dnsvip_auto' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'local',
			'no_grandfather' => 'ADR-13 opt-in auto-VIP; new 4.0 field, \'\' = manual VIP handling = prior behaviour',
		],

		// [ #381 ] Opt out of automatic DNSBL sinkhole NAT rule generation: 'on' | '' (checkbox).
		// Default '' = NAT generated (current behaviour); 'on' = user manages NAT manually.
		'dnsbl/pfb_dnsbl_nonat' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => '#381 opt-OUT toggle; new 4.0 field, \'\' = NAT rules generated = prior behaviour',
		],

		// VIP interface for DNSBL sinkhole. Default 'lo0'.
		'dnsbl/dnsbl_interface' => [
			'default'       => 'lo0',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// DNSBL IPv4 sinkhole VIP id string. Default ''.
		'dnsbl/pfb_dnsvip4' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// DNSBL IPv6 sinkhole VIP id string. Default ''.
		'dnsbl/pfb_dnsvip6' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// issue #3540: address of this node's auto-created IPv4 sinkhole VIP, synced so a policy receiver provisions at it.
		'dnsbl/pfb_dnsvip_auto4' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => '#3540 new field; absent = no synced auto-VIP address = prior behaviour',
		],

		// issue #3540: address of this node's auto-created IPv6 sinkhole VIP, synced so a policy receiver provisions at it.
		'dnsbl/pfb_dnsvip_auto6' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => '#3540 new field; absent = no synced auto-VIP address = prior behaviour',
		],

		// DNSBL lighttpd HTTP port. Default '8081' (the page/save contract since 3.2).
		// pfb_registry_pass seeds this on a fresh install, so apply no longer hits
		// "DNSBL Ports are not defined" on a never-saved config.
		'dnsbl/pfb_dnsport' => [
			'default'       => '8081',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => '#2994 page/save default 8081 is the operator-visible contract; absent already rendered 8081; a fresh install now seeds it',
		],

		// DNSBL lighttpd HTTPS port. Default '8443' (the page/save contract since 3.2).
		'dnsbl/pfb_dnsport_ssl' => [
			'default'       => '8443',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => '#2994 page/save default 8443 is the operator-visible contract; absent already rendered 8443; a fresh install now seeds it',
		],

		// TOP1M whitelist enable. Default ''.
		'dnsbl/top1m_enable' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'old_name'      => 'alexa_enable',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default (as alexa_enable)',
		],

		// TOP1M type selector: 'tranco' | 'cisco' | 'openpagerank' | 'majestic' | 'cloudflare'.
		// Legacy 'alexa' (dead service, #872) coalesces to 'tranco', and legacy 'domcop'
		// (list moved hosting, #928) coalesces to 'openpagerank', at the read boundary
		// via pfb_cfg_top1m_source_read(). Default 'tranco'.
		'dnsbl/top1m_source' => [
			'default'       => 'tranco',
			'read_adapter'  => 'pfb_cfg_top1m_source_read',
			'write_adapter' => 'pfb_cfg_top1m_source_write',
			'sync'          => 'policy',
			'old_name'      => 'alexa_type',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default (as alexa_type)',
		],

		// TOP1M domain count (numeric string). Default '1000'.
		'dnsbl/top1m_count' => [
			'default'       => '1000',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'old_name'      => 'alexa_count',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default (as alexa_count)',
		],

		// TOP1M TLD inclusions for whitelisting. Default ''.
		'dnsbl/top1m_inclusion' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'old_name'      => 'alexa_inclusion',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default (as alexa_inclusion)',
		],

		// ADR-59: masked, write-only Cloudflare Radar Bearer token -- consumed only
		// when top1m_source == 'cloudflare' (every other provider ignores it), fed to
		// pfb_download() via pfb_top1m_auth_headers() + the header-auth plumbing.
		// Plain string (no adapter): the DNSBL page never echoes the stored value back
		// on GET, and a blank POST preserves the existing value rather than clearing it
		// (pfblockerng_dnsbl.php's save handler) -- see PFB_FILTER_TOKEN (pfblockerng.inc)
		// for the accepted charset. Default ''.
		'dnsbl/top1m_token' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'ADR-59 Cloudflare Radar credential; new 4.0 field, \'\' = none',
		],

		// Full resolver-cache flush after a successful DNSBL data swap. Default off.
		'dnsbl/pfb_cache_flush' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'local',
			'no_grandfather' => 'the post-swap flush exists only in the 4.0 no-reload pipeline; latency delta is the accepted zero-downtime redesign itself, not this default; default-off is a uniform decision at introduction',
		],

		// issue #3288: the selected CONCRETE mechanism -- one of the seven tokens;
		// never '' or 'default' (that's dnsbl/global_log_mode below). Default
		// 'disabled_log' fresh; existing installs grandfather to 'enabled'.
		'dnsbl/global_log' => [
			'default'       => 'disabled_log',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'grandfather'   => [PFB_GF_ABSENT => 'enabled', '' => 'enabled'],
		],

		// issue #3288: Default (groups may inherit the mechanism above) or
		// Override (every group is forced onto it). Existing installs' mode is
		// derived by pfb_dnsbl_policy_migrate() -- a cross-key seed, see EXCEPTIONS.
		'dnsbl/global_log_mode' => [
			'default'       => 'default',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
		],

		// issue #4272: feed-line parsing mode 'strict' | 'ports' | 'lenient' (PfbDnsblParseMode). Absent
		// (pre-ADR-22) -> lenient; the old checkbox's 'on' / '' / 'off' reach the read adapter
		// (Lenient / Ports / Ports -- the old strict kept ports) and write back canonically.
		'dnsbl/pfb_dnsbl_parse_mode' => [
			'default'       => 'ports',
			'read_adapter'  => 'pfb_cfg_dnsbl_parse_mode_read',
			'write_adapter' => 'pfb_cfg_dnsbl_parse_mode_write',
			'sync'          => 'policy',
			'old_name'      => 'pfb_dnsbl_lenient',
			'grandfather'   => [PFB_GF_ABSENT => 'lenient'],
		],

		// Python DNS reply logging. Default on (the de-facto page default since 3.2 --
		// #1907 owner decision). A present empty token is deliberate Off.
		// Bespoke pre-ADR-02 migration (pfb_python_gated_toggles_migrate) additionally
		// disables a stored 'on' that was inert under pre-upgrade Unbound mode.
		'dnsbl/pfb_py_reply' => [
			'default'       => 'on',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'local',
			'no_grandfather' => 'v3.2 deliberate empty checkbox state is preserved by the owner-ruled storage contract',
		],

		// HSTS null-blocking mode: 'on' | ''. Default on (the de-facto page default
		// since 3.2 -- #1907 owner decision). A present empty token is deliberate Off.
		// Bespoke pre-ADR-02 migration (pfb_python_gated_toggles_migrate)
		// additionally disables a stored 'on' that was inert under pre-upgrade Unbound
		// mode.
		'dnsbl/pfb_hsts' => [
			'default'       => 'on',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2 deliberate empty checkbox state is preserved by the owner-ruled storage contract',
		],

		// ADR-08: IDN mode — adopted into the gateway as a PfbIdnMode enum (ADR-28
		// reframe: preserve behaviour on upgrade, not byte-identical storage). Read
		// normalises legacy 'on' -> All; write persists the canonical token
		// ('on'=All | 'confusable' | ''=Off), reusing the pre-4.0.0 'on' token so All
		// round-trips with zero migration. Legacy '' and the 4.0.0-alpha 'all' token
		// read as Off; unknown tokens also fall through to Off.
		// See ADR-28 §2.2 + CfgAdaptersTest.
		'dnsbl/pfb_idn' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_idn_mode_read',
			'write_adapter' => 'pfb_cfg_idn_mode_write',
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// Confusable: block malicious homoglyphs (default on). A present empty token is
		// deliberate Off; only an absent key receives the registered default On.
		'dnsbl/pfb_idn_block_malicious' => [
			'default'       => 'on',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2 deliberate empty checkbox state is preserved by the owner-ruled storage contract',
		],

		// Confusable: escalate suspicious mixed-script to block (opt-in). Default ''.
		'dnsbl/pfb_idn_escalate_suspicious' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'ADR-08 opt-in sub-toggle; homoglyph feature has no 3.2 counterpart, \'\' = no escalation',
		],

		// Python regex: 'on' | ''. Default ''.
		'dnsbl/pfb_regex' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// Python regex list (textarea). Default ''.
		'dnsbl/pfb_regex_list' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// Python opt-in regex length cap ('on'|''). Default ''.
		'dnsbl/pfb_regex_cap' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'ADR-07 opt-in cap; \'\' = uncapped = prior behaviour',
		],

		// CNAME validation. Default ''.
		'dnsbl/pfb_cname' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// TLD Allow option. Default ''.
		'dnsbl/tld_allow' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'old_name'      => 'pfb_pytld',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default (as pfb_pytld)',
		],

		// PSL PRIVATE recognition for wildcard classification. Default ON for new and
		// existing installs; absence is handled by the gateway default without a
		// grandfather migration because no prior stored field existed.
		'dnsbl/pfb_psl_include_private' => [
			'default'        => 'on',
			'read_adapter'   => 'pfb_cfg_toggle_read',
			'write_adapter'  => 'pfb_cfg_toggle_write',
			'sync'           => 'policy',
			'no_grandfather' => 'new PSL PRIVATE policy; absent uses the default ON',
		],

		// PSL PRIVATE precision for TLD-Allow. Opt-in, default OFF.
		'dnsbl/pfb_psl_allow_private' => [
			'default'        => '',
			'read_adapter'   => 'pfb_cfg_toggle_read',
			'write_adapter'  => 'pfb_cfg_toggle_write',
			'sync'           => 'policy',
			'no_grandfather' => 'new PSL PRIVATE TLD-Allow policy; absent uses the default OFF',
		],

		// issue #2371: per-PSL-section policy for FEED-provenance rules landing at a
		// public-suffix boundary (Ignore/Apex/Honor). Default '' so an absent key reads
		// Honor -- today's pre-#2371 behaviour -- via the PfbFeedSuffixPolicy adapter,
		// never via this registry default; a fresh install is instead seeded 'apex' by
		// pfb_psl_feed_policy_is_fresh_install() + pfblockerng_install.inc's post-registry-
		// pass write (owner decision 2026-08-14: apex/apex for new installs, honor/honor
		// grandfathered for existing ones). pfb_unbound.py build() enforces the policy.
		'dnsbl/pfb_psl_feed_private_policy' => [
			'default'        => '',
			'read_adapter'   => 'pfb_cfg_feed_suffix_policy_read',
			'write_adapter'  => 'pfb_cfg_feed_suffix_policy_write',
			'sync'           => 'policy',
			'no_grandfather' => 'new FEED-suffix policy (#2371); absent/empty reads Honor (current pre-#2371 behaviour) on every upgrade -- the fresh-install apex/apex seed is a one-time install-time write (pfb_psl_feed_policy_is_fresh_install()), deliberately NOT a registry grandfather map, since issue #1921\'s ABSENT map is OLDCFG-only and would wrongly also apply to a genuinely-fresh install',
		],

		// issue #2371: ICANN-section sibling of pfb_psl_feed_private_policy above --
		// same vocabulary, same default/seed/grandfather reasoning.
		'dnsbl/pfb_psl_feed_icann_policy' => [
			'default'        => '',
			'read_adapter'   => 'pfb_cfg_feed_suffix_policy_read',
			'write_adapter'  => 'pfb_cfg_feed_suffix_policy_write',
			'sync'           => 'policy',
			'no_grandfather' => 'new FEED-suffix policy (#2371); absent/empty reads Honor (current pre-#2371 behaviour) on every upgrade -- the fresh-install apex/apex seed is a one-time install-time write (pfb_psl_feed_policy_is_fresh_install()), deliberately NOT a registry grandfather map, since issue #1921\'s ABSENT map is OLDCFG-only and would wrongly also apply to a genuinely-fresh install',
		],

		// issue #1921/#3137: TLD Allow sort plus the four CSV buckets below read through
		// their per-key gateways. They remain plain strings; the page applies pfb_csv_list()
		// to each bucket after the registered default has been resolved.
		'dnsbl/tld_allow_sort' => [
			'default'        => '',
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'policy',
			'old_name'       => 'pfb_pytld_sort',
			'no_grandfather' => '3.2-era field; v3.2.16 absent fallback equals default; registered for old_name parity (#1921)',
		],

		// issue #1921: TLD Allow generic-TLD bucket (CSV). Default ''.
		'dnsbl/tld_allow_gtld' => [
			'default'        => '',
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'policy',
			'old_name'       => 'pfb_pytlds_gtld',
			'no_grandfather' => '3.2-era field; v3.2.16 absent fallback equals default; registered for old_name parity (#1921)',
		],

		// issue #1921: TLD Allow country-code TLD bucket (CSV). Default ''.
		'dnsbl/tld_allow_cctld' => [
			'default'        => '',
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'policy',
			'old_name'       => 'pfb_pytlds_cctld',
			'no_grandfather' => '3.2-era field; v3.2.16 absent fallback equals default; registered for old_name parity (#1921)',
		],

		// issue #1921: TLD Allow infrastructure-TLD bucket (CSV). Default ''.
		'dnsbl/tld_allow_itld' => [
			'default'        => '',
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'policy',
			'old_name'       => 'pfb_pytlds_itld',
			'no_grandfather' => '3.2-era field; v3.2.16 absent fallback equals default; registered for old_name parity (#1921)',
		],

		// issue #1921: TLD Allow brand/generic-TLD bucket (CSV). Default ''.
		'dnsbl/tld_allow_bgtld' => [
			'default'        => '',
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'policy',
			'old_name'       => 'pfb_pytlds_bgtld',
			'no_grandfather' => '3.2-era field; v3.2.16 absent fallback equals default; registered for old_name parity (#1921)',
		],

		// Log events via DNSBL Webserver vs python. Default ''.
		'dnsbl/pfb_py_nolog' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'local',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// No AAAA blocking: 'on' | ''. Default ''.
		'dnsbl/pfb_noaaaa' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// No AAAA list (textarea). Default ''.
		'dnsbl/pfb_noaaaa_list' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// DNSBL bypass enable: 'on' | ''. Default ''.
		'dnsbl/pfb_gp' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// DNSBL bypass local IP list (textarea). Default ''.
		'dnsbl/pfb_gp_bypass_list' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// TLD blacklist (textarea). Default ''.
		'dnsbl/tld_wildcard_blacklist' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'old_name'      => 'tldblacklist',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default (as tldblacklist)',
		],

		// TLD exclusion (textarea). Default ''.
		'dnsbl/tld_wildcard_exclusion' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'old_name'      => 'tldexclusion',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default (as tldexclusion)',
		],

		// DNSBL whitelist (base64), stored as 'suppression' until issue #1921. Default ''.
		'dnsbl/whitelist' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'old_name'      => 'suppression',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default (dnsbl-section whitelist blob, as suppression)',
		],

		// DNSBL action for IP blocking. Default 'Disabled'.
		'dnsbl/action' => [
			'default'       => 'Disabled',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// Auto-create floating pass rule. Default 'Disabled'.
		'dnsbl/pfb_dnsbl_rule' => [
			'default'       => 'Disabled',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// Allow-interface for DNSBL (multi-select). Default ''.
		'dnsbl/dnsbl_allow_int' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// Python control integration. Default ''.
		'dnsbl/pfb_control' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// Legacy DNS-TXT control transport (deprecated). Default ''.
		'dnsbl/pfb_control_legacy' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
		],

		// Python cache max (numeric string, 1000 to 5000000). Default '' (10000 entries).
		'dnsbl/pfb_py_cache_max' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'the 10000 cap it bounds is a 4.0-only construct; \'\'/absent resolve to that cap everywhere -- uniform decision at introduction',
		],

		// TLD blocking enable. Default ''.
		'dnsbl/tld_wildcard' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'old_name'      => 'pfb_tld',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default (as pfb_tld)',
		],

		// Aliaslog (logging mode). Default 'enabled' (the page/save/help contract).
		// pfb_registry_pass seeds this on a fresh install, so DNSBLIP firewall-rule
		// logging matches the page Default Enable without a first save.
		'dnsbl/aliaslog' => [
			'default'       => 'enabled',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => '#2994 page select/help/save default enabled; a fresh install now seeds it so apply logs',
		],

		// ADR-36: NAT DNS-redirect enable: 'on' | '' (checkbox). Default '' (off).
		'dnsbl/dnsbl_redir' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'ADR-36 opt-in DNS-redirect feature; \'\' = no redirect rules = prior behaviour',
		],

		// ADR-36: NAT DNS-redirect interface multi-select (comma-joined string). Default ''.
		'dnsbl/dnsbl_redir_int' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'ADR-36 companion; inert while dnsbl_redir is off',
		],

		// ADR-36: NAT DNS-redirect exception alias/IP string. Default ''.
		'dnsbl/dnsbl_redir_exclude' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'ADR-36 companion; inert while dnsbl_redir is off',
		],

		// ADR-37: DoT/DoQ block enable: 'on' | '' (checkbox). Default '' (off).
		'dnsbl/dnsbl_dot_block' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'ADR-37 opt-in DoT/DoQ block feature; \'\' = no block rules = prior behaviour',
		],

		// ADR-37: DoT/DoQ block interface multi-select (comma-joined string). Default ''.
		'dnsbl/dnsbl_dot_block_int' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'ADR-37 companion; inert while dnsbl_dot_block is off',
		],

		// ADR-37: DoT/DoQ block exception alias/IP string. Default ''.
		'dnsbl/dnsbl_dot_block_exclude' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'ADR-37 companion; inert while dnsbl_dot_block is off',
		],

		// ADR-37: DoT/DoQ block rule action: 'reject' (default) | 'block'.
		// Mirrors the IP-settings inbound/outbound Rule Action selector. Reject
		// fast-fails the client (outbound LAN->WAN rule); block silently drops.
		'dnsbl/dnsbl_dot_block_action' => [
			'default'       => 'reject',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'sub-setting of the off-by-default ADR-37 feature; a 3.2 upgrader has the feature off, so \'reject\' cannot change established behaviour',
		],

		// ADR-37: DoT/DoQ block floating mode: 'on' | '' (checkbox). Default '' (off).
		// On = a single floating rule (direction 'in') over the selected interfaces
		// instead of one rule per interface. Off preserves the per-interface default.
		'dnsbl/dnsbl_dot_block_floating' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'ADR-37 companion; inert while dnsbl_dot_block is off',
		],

		// issue #2123 -- the eight "DNSBL IPs - Advanced In/Outbound Firewall Rule
		// Settings" checkboxes. The page renders them with a dynamic field name
		// ('autoaddrnot_' . $advmode) over a STATIC stored key, so each direction is an
		// ordinary dnsbl-section scalar and path addressing keeps it distinct from the
		// per-feed-row and per-continent keys of the same bare name (those live under
		// dynamic config paths and stay on the foreign-key exclusion list). All eight
		// were off-by-default in pfblockerng_dnsbl.php's own `?: ''`, so the registered
		// '' reproduces the page exactly. The registered settings singleton reads through
		// PfbConfig; only per-feed-row and per-continent namesakes remain foreign, with
		// pfb_dnsbl_toggle_enabled() providing the shared runtime vocabulary (#2817).
		'dnsbl/autoaddrnot_in' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => '#2123 relocated pfblockerng_dnsbl.php:111\'s own off default into the registry; absent behaviour unchanged',
		],

		'dnsbl/autoports_in' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => '#2123 relocated pfblockerng_dnsbl.php:112\'s own off default into the registry; absent behaviour unchanged',
		],

		'dnsbl/autoaddr_in' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => '#2123 relocated pfblockerng_dnsbl.php:114\'s own off default into the registry; absent behaviour unchanged',
		],

		'dnsbl/autonot_in' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => '#2123 relocated pfblockerng_dnsbl.php:115\'s own off default into the registry; absent behaviour unchanged',
		],

		'dnsbl/autoaddrnot_out' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => '#2123 relocated pfblockerng_dnsbl.php:120\'s own off default into the registry; absent behaviour unchanged',
		],

		'dnsbl/autoports_out' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => '#2123 relocated pfblockerng_dnsbl.php:121\'s own off default into the registry; absent behaviour unchanged',
		],

		'dnsbl/autoaddr_out' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => '#2123 relocated pfblockerng_dnsbl.php:123\'s own off default into the registry; absent behaviour unchanged',
		],

		'dnsbl/autonot_out' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => '#2123 relocated pfblockerng_dnsbl.php:124\'s own off default into the registry; absent behaviour unchanged',
		],

		// issue #3450: Advanced In/Outbound rule scalars (alias, protocol, gateway). Each default
		// generates the same rule an absent key did; agateway_* never leaves the node.
		'dnsbl/agateway_in' => [
			'default'        => 'default',
			'zero_reads_default' => TRUE,
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'local',
			'no_grandfather' => 'pfb_firewall_rule() treats an absent gateway and \'default\' alike',
		],
		'dnsbl/agateway_out' => [
			'default'        => 'default',
			'zero_reads_default' => TRUE,
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'local',
			'no_grandfather' => 'pfb_firewall_rule() treats an absent gateway and \'default\' alike',
		],
		'dnsbl/aliasaddr_in' => [
			'default'        => '',
			'zero_reads_default' => TRUE,
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'policy',
			'no_grandfather' => 'absence already read as no alias',
		],
		'dnsbl/aliasaddr_out' => [
			'default'        => '',
			'zero_reads_default' => TRUE,
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'policy',
			'no_grandfather' => 'absence already read as no alias',
		],
		'dnsbl/aliasports_in' => [
			'default'        => '',
			'zero_reads_default' => TRUE,
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'policy',
			'no_grandfather' => 'absence already read as no alias',
		],
		'dnsbl/aliasports_out' => [
			'default'        => '',
			'zero_reads_default' => TRUE,
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'policy',
			'no_grandfather' => 'absence already read as no alias',
		],
		'dnsbl/autoproto_in' => [
			'default'        => '',
			'zero_reads_default' => TRUE,
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'policy',
			'no_grandfather' => 'absence already left the rule protocol unset, so pfSense derives proto tcp from a port (filter.inc:4497-4500); \'any\' would not',
		],
		'dnsbl/autoproto_out' => [
			'default'        => '',
			'zero_reads_default' => TRUE,
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'policy',
			'no_grandfather' => 'absence already left the rule protocol unset, so pfSense derives proto tcp from a port (filter.inc:4497-4500); \'any\' would not',
		],

		// -------------------------------------------------------------------
		// ADR-38: syslog export settings (General / Log Settings section, $gen)
		// -------------------------------------------------------------------

		// Master toggle — emit security events to syslog: 'on' | '' (checkbox).
		// Default '' (off) — zero impact on existing installs.
		// ADR-38 Amendment 1: only the master toggle is configurable. The export
		// facility (LOG_LOCAL6) and severity (LOG_INFO) are fixed in
		// pfb_syslog_event() — events route to the dedicated pfblockerng_syslog.log
		// by program name, so facility never affects routing, and every event is
		// the same class of informational record, so a severity picker is moot.
		'gen/log_syslog' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'local',
			'no_grandfather' => 'ADR-38 opt-in syslog export; v3.2.16 had no syslog export, \'\' = off',
		],

		// -------------------------------------------------------------------
		// SafeSearch section (pfblockerngsafesearch — flat, no /config/0)
		// -------------------------------------------------------------------

		// SafeSearch enable mode. Default 'Disable'.
		'ss/safesearch_enable' => [
			'default'       => 'Disable',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// YouTube SafeSearch mode. Default 'Disable'.
		'ss/safesearch_youtube' => [
			'default'       => 'Disable',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// DNS-over-HTTPS blocking mode. Default 'Disable'.
		'ss/safesearch_doh' => [
			'default'       => 'Disable',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// DoH domain exclusion list (CSV). Default ''.
		'ss/safesearch_doh_list' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// -------------------------------------------------------------------
		// IP settings section (pfblockerngipsettings/config/0)
		// -------------------------------------------------------------------

		// ADR-53: IPv4 suppression customlist -- CIDR/host carve-outs from the
		// Deny alias set, stored as a base64-encoded newline-separated list
		// (same shape as the DNSBL 'suppression' blob above). Registered so
		// every call site routes through the gateway; this is a legacy key
		// from the original addon (mirrors the '1.0.0' vintage of the sibling
		// DNSBL blob fields). Default ''.
		'ip/v4suppression' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2.16 textarea decode, absent = empty; ADR-53 conversion keys on literal absence and stays ordered before the registry pass',
		],

		// ADR-53: IPv6 suppression customlist -- the v4 blob's v6 sibling
		// (same base64/newline-separated shape). Default ''.
		'ip/v6suppression' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => '#760 new 4.0 v6 leg; \'\' = empty list, no pre-4.0 v6 suppression existed',
		],

		// issue #1931: IP page "Enable Suppression" toggle -- path-addressed, no longer
		// collides with dnsbl/whitelist. Default on (the de-facto page default since
		// 3.2 -- #1907 owner decision). A present '' remains an explicit uncheck;
		// no grandfather arm is needed.
		'ip/suppression' => [
			'default'       => 'on',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2 deliberate empty checkbox state is preserved by the owner-ruled storage contract',
		],

		// issue #3413: global Suppression CIDR Limit -- IPv4 Disabled or 1-17, IPv6 Disabled or 1-64 -- for the DNSBLIP
		// alias and every IP list without its own IPv4 value, applied only while Suppression is on. Absent reads Disabled
		// (an upgrade's behaviour); a fresh install is seeded 8 / 32 by pfb_install_suppression_cidr_seed().
		'ip/suppression_cidr' => [
			'default'       => 'Disabled',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => '#3413 new global limit; absent = Disabled = no limit, the behaviour every upgrader already has',
		],
		'ip/suppression_cidr_v6' => [
			'default'       => 'Disabled',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => '#3413 new global limit; absent = Disabled = no limit, the behaviour every upgrader already has',
		],

		// issue #2123 -- the seven IP-page checkboxes whose default used to be declared
		// by pfblockerng_ip.php's own `?: ''` at the top of the file and whose stored
		// vocabulary was decided at its save site. All seven were off-by-default there,
		// so the registered '' reproduces the page exactly: absent reads Off, a stored
		// '' reads Off, only 'on' reads On. Their runtime consumers read the ip section
		// blob (pfblockerng_apply.inc's $pfb['ipconfig'] mirrors), which registration
		// leaves untouched.
		'ip/enable_dup' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => '#2123 relocated pfblockerng_ip.php:39\'s own off default into the registry; absent behaviour unchanged',
		],

		'ip/enable_agg' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => '#2123 relocated pfblockerng_ip.php:40\'s own off default into the registry; absent behaviour unchanged',
		],

		'ip/enable_log' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => '#2123 relocated pfblockerng_ip.php:59\'s own off default into the registry; absent behaviour unchanged',
		],

		// Reverse DNS lookups. Off for a new install; an install that predates the
		// setting keeps the historical always-on behaviour through pfb_rdns_seed_value(),
		// a CROSS-SECTION seed (it reads the General section to decide) that the registry
		// pass cannot express as a per-section grandfather map. It stays hand-written in
		// pfblockerng_install.inc, runs BEFORE the pass, and corrects the captured IP mode
		// to OLDCFG -- without that correction the pass's NEWCFG branch would assign this
		// default over the seed. So this default governs new installs only.
		'ip/enable_rdns' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'local',
			'no_grandfather' => '#336 upgrade preservation is the cross-section pfb_rdns_seed_value() seed, ordered before the registry pass and protected by the installer correcting the captured IP mode to OLDCFG; a per-section map cannot see the General section it keys on',
		],

		'ip/database_cc' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => '#2123 relocated pfblockerng_ip.php:65\'s own off default into the registry; absent behaviour unchanged',
		],

		'ip/enable_float' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => '#2123 relocated pfblockerng_ip.php:75\'s own off default into the registry; absent behaviour unchanged',
		],

		// issue #3382: also apply the outbound auto-rules to the firewall's own traffic (a floating
		// 'out' rule from (self) on the Inbound interfaces). Opt-in: default '' (off).
		'ip/fw_self_outbound' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'new opt-in setting (#3382); absent on upgrade reads Off, the behaviour before the setting existed',
		],

		'ip/killstates' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => '#2123 relocated pfblockerng_ip.php:78\'s own off default into the registry; absent behaviour unchanged',
		],

		// issue #3450: IP-page scalars; defaults are the page/save producer defaults.
		// maxmind_key and asn_token stay write-only on the page (masked, never repopulated).
		'ip/ip_placeholder' => [
			'default'        => '127.1.7.7',
			'zero_reads_default' => TRUE,
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'policy',
			'no_grandfather' => 'pfblockerng_ip.php and pfblockerng_apply.inc already resolve absence to 127.1.7.7',
		],
		'ip/maxmind_locale' => [
			'default'        => 'en',
			'zero_reads_default' => TRUE,
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'local',
			'no_grandfather' => 'page and pfb_global() already resolve absence to en',
		],
		'ip/maxmind_account' => [
			'default'        => '',
			'zero_reads_default' => TRUE,
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'local',
			'no_grandfather' => 'absence already read as an empty string',
		],
		'ip/maxmind_key' => [
			'default'        => '',
			'zero_reads_default' => TRUE,
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'local',
			'no_grandfather' => 'absence already read as an empty string',
		],
		'ip/asn_reporting' => [
			'default'        => 'disabled',
			'zero_reads_default' => TRUE,
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'local',
			'no_grandfather' => 'absence already read as disabled',
		],
		'ip/asn_token' => [
			'default'        => '',
			'zero_reads_default' => TRUE,
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'local',
			'no_grandfather' => 'absence already read as an empty string',
		],
		'ip/inbound_interface' => [
			'default'        => '',
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'local',
			'no_grandfather' => 'absence already read as no interface',
		],
		'ip/inbound_deny_action' => [
			'default'        => 'block',
			'zero_reads_default' => TRUE,
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'policy',
			'no_grandfather' => 'absence already read as block',
		],
		'ip/outbound_interface' => [
			'default'        => '',
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'local',
			'no_grandfather' => 'absence already read as no interface',
		],
		'ip/outbound_deny_action' => [
			'default'        => 'reject',
			'zero_reads_default' => TRUE,
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'policy',
			'no_grandfather' => 'absence already read as reject',
		],
		'ip/pass_order' => [
			'default'        => 'order_0',
			'zero_reads_default' => TRUE,
			'read_adapter'   => NULL,
			'write_adapter'  => NULL,
			'sync'           => 'policy',
			'no_grandfather' => 'absence already read as order_0 (issue #532)',
		],
		// Absent or '' generated no suffix before (the 'standard' branch): an upgrade keeps that,
		// a fresh install takes the page default 'autorule'.
		'ip/autorule_suffix' => [
			'default'       => 'autorule',
			'zero_reads_default' => TRUE,
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'grandfather'   => [PFB_GF_ABSENT => 'standard', '' => 'standard'],
		],

		// -------------------------------------------------------------------
		// Reputation section (pfblockerngreputation/config/0)
		// -------------------------------------------------------------------

		// issue #1896: 'Max' per-list Reputation toggle: 'on' | 'off' | ''. Default '' (off).
		'rep/enable_rep' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// issue #1896: 'pMax' collective Reputation toggle (no Country Exclusion):
		// 'on' | 'off' | ''. Default '' (off).
		'rep/enable_pdup' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// issue #1896: 'dMax' collective Reputation toggle (Country Exclusion applied):
		// 'on' | 'off' | ''. Default '' (off).
		'rep/enable_dedup' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'v3.2.16 absent-key fallback equals current default',
		],

		// -------------------------------------------------------------------
		// Alerts display section (pfblockerngglobal — flat, no /config/0)
		// -------------------------------------------------------------------

		// issue #2123: the last toggle still arranged the 3.2 way -- default declared by
		// pfblockerng_alerts.php:41's `isset(...) ? ... : 'on'`, stored vocabulary decided
		// at its save site, comparison written inline at four render sites. Default ON,
		// which is the reason this one mattered: an `isset()` fallback treats a stored ''
		// as SET, so an operator's uncheck read Off while a never-configured install read
		// On. The registry reproduces both -- absence takes this default, a present ''
		// reaches the toggle adapter (issue #2120) -- and getting the default wrong here
		// would invert the Alerts page's auto-refresh for every untouched install.
		// Its dynamic siblings in this section (feed_*, feed_alt_*, widget-*) stay
		// foreign and pass a section write through byte-identical.
		'global/alertrefresh' => [
			'default'       => 'on',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'local',
			'no_grandfather' => '#2123 relocated pfblockerng_alerts.php:41\'s own ON default into the registry; absent still reads On and a stored \'\' still reads Off',
		],

		// -------------------------------------------------------------------
		// XMLRPC sync section (pfblockerngsync/config/0)
		// -------------------------------------------------------------------

		// issue #3452: XMLRPC send scope, 'policy' | 'all' | 'lists' (replaces the issue #2123
		// "Sync interfaces" checkbox). Transports read the stored leaf, never this default.
		// The section's dynamic destination row blob (row/*) and its credentials stay foreign.
		'sync/syncscope' => [
			'default'       => 'policy',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			// Same gate as the Sync page Save: a scope change widens what the targets receive.
			'write_priv'    => 'system_hasync.php',
			'no_grandfather' => 'migration issue3452 runs before the registry pass; absent with no sync section = fresh/never-saved = policy',
		],

		// -------------------------------------------------------------------
		// pfB-DNS local state (dns, #3515) and legacy-shared transport settings (dns_shared, #3649).
		// -------------------------------------------------------------------

		// EXPERIMENTAL DNS proxy on the Resolver's client-facing interfaces, with or without DNSBL. Default off.
		'dns/pfb_dns' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'local',
			'no_grandfather' => 'new key in an unreleased feature, so nothing is migrated; absent reads Off = pre-feature behaviour (no proxy, Resolver untouched)',
		],

		// The Resolver's pre-move active_interface/enablessl/custom_options (base64 JSON, written by
		// pfb_dns_proxy_resolver(), read via pfb_dns_proxy_saved()); '' = not moved.
		'dns/pfb_dns_saved' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key in an unreleased feature, so nothing is migrated; absent reads \'\' = no snapshot = Resolver untouched (pre-feature behaviour); a per-node marker of this node\'s Resolver state, never synced',
		],

		// issue #3513: DoH / DoQ default off; only their interface lists remain node-local (#3649).
		'dns_shared/pfb_dns_doh' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads Off = pre-feature behaviour (no DoH listener)',
		],
		'dns_shared/pfb_dns_doh_port' => [
			'default'       => '4443',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads the 4443 default, which only matters once DoH is turned on',
		],
		'dns/pfb_dns_doh_interface' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; \'\' = not seeded yet, and pfb_dns_proxy_seed() fills it from dns/pfb_dns_interface, only matters once DoH is turned on',
		],
		'dns_shared/pfb_dns_doh_trusted' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads \'\' = no trusted front end (PROXY protocol and X-Forwarded-For ignored)',
		],
		'dns_shared/pfb_dns_doq' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads Off = pre-feature behaviour (no DoQ listener)',
		],
		'dns_shared/pfb_dns_doq_port' => [
			'default'       => '853',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads the 853 default, which only matters once DoQ is turned on',
		],
		'dns/pfb_dns_doq_interface' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; \'\' = not seeded yet, and pfb_dns_proxy_seed() fills it from dns/pfb_dns_interface, only matters once DoQ is turned on',
		],

		// issue #3583: DDR (RFC 9462) answers for resolver.arpa. from pfB-DNS's gateway, applied by the next Update. The option that left the port
		// out of the DoH record is a per-interface selection since issue #3694 (dns/pfb_dns_ddr_doh_443_interfaces, below).
		'dns_shared/pfb_dns_ddr' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads Off = pre-feature behaviour (the gateway does not touch resolver.arpa. names, the DNS Resolver answers them)',
		],

		// issue #3538: pfB-DNS's own listener settings; pfb_dns_proxy_seed() fills each one that is not seeded yet.
		'dns/pfb_dns_interface' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; \'\' = not seeded yet, and pfb_dns_proxy_seed() fills it from the Resolver\'s interfaces (or its snapshot), \'all\' when it had none; shared explicit DoT choices survive reseeding',
		],
		'dns_shared/pfb_dns_dot' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads Off = no DoT listener, and pfb_dns_proxy_seed() fills it once from the Resolver\'s SSL setting',
		],
		'dns_shared/pfb_dns_dot_port' => [
			'default'       => '853',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads the 853 default, and pfb_dns_proxy_seed() fills it once from the Resolver\'s TLS port (853 when that is not a port)',
		],
		'dns/pfb_dns_dot_interface' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; \'\' = not seeded yet, and pfb_dns_proxy_seed() fills it from dns/pfb_dns_interface',
		],
		'dns/pfb_dns_sslcertref' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads \'\' = no certificate, and pfb_dns_proxy_seed() fills it once from the Resolver\'s certificate',
		],
		// issue #3694: DDR's target name and the name pfB-DNS answers A and AAAA for, entered on the pfB-DNS page beside the certificate
		'dns/pfb_dns_name' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads \'\' = no DNS name (no DDR answers, no name answers); per node like the certificate, which it must match',
		],
		// issue #3694: the interfaces (and chosen Resolver VIPs) DDR advertises DoH on port 443 for; replaces the two per-family toggles
		'dns/pfb_dns_ddr_doh_443_interfaces' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; \'\' = nothing advertised on 443 by choice; per node like the DoH interface list it is drawn from; the retired Nightly toggles are not carried over',
		],
	];

	foreach ([...PFB_DNS_POLICY_FIELDS, 'pfb_dns_dot_port6', 'pfb_dns_doh_port6', 'pfb_dns_doq_port6'] as $key) {
		$toggle = in_array($key, ['pfb_dns_listen_vip', 'pfb_dns_listen_vip_only'], TRUE);
		$policy = in_array($key, PFB_DNS_POLICY_FIELDS, TRUE);
		$registry[($policy ? 'gen/' : 'dns_shared/') . $key] = [
			'default' => '',
			'read_adapter' => $toggle ? 'pfb_cfg_toggle_read' : NULL,
			'write_adapter' => $toggle ? 'pfb_cfg_toggle_write' : NULL,
			'sync' => $policy ? 'policy' : 'local',
			'no_grandfather' => '#3688 opt-in listener policy; absent preserves the existing listeners',
		];
	}
	foreach (['pfb_dns_listen_interface' => 'lo0', 'pfb_dns_listen_added' => ''] as $key => $default) {
		$registry["gen/{$key}"] = [
			'default' => $default,
			'read_adapter' => NULL,
			'write_adapter' => NULL,
			'sync' => 'local',
			'no_grandfather' => '#3688 node-local VIP interface and advertisement ownership',
		];
	}

	return $registry;
}

/**
 * pfb_sync_local_paths — the deny-list schema for the synced sections that are NOT settings
 * sections (issue #3450; docs/specs/xmlrpc-per-field-sync.md, "Ownership classification").
 *
 * The settings sections (pfblockerng, pfblockerngipsettings, pfblockerngdnsblsettings) are not
 * in this schema: they are an allowlist, and a key syncs there if and only if its registry
 * entry says 'sync' => 'policy'. Every other synced section is policy except what is listed:
 *
 *   'row'         leaf keys that are local in every group row `config/<N>/<key>`.
 *   'section'     section-relative key paths that are local; '*' matches exactly one path
 *                 segment (any list index). A matching path's whole subtree is local.
 *   'policy_only' section => key prefixes. In that section only top-level keys starting with
 *                 a listed prefix are policy ('feed_' covers 'feed_alt_'); every other key
 *                 is local.
 *
 * @return array{row:list<string>,section:array<string,list<string>>,policy_only:array<string,list<string>>}
 */
function pfb_sync_local_paths(): array
{
	return [
		'row'         => ['srcint', 'script_pre', 'script_post', 'agateway_in', 'agateway_out', 'infolists'],
		'section'     => ['pfblockerngblacklist' => ['item/*/username', 'item/*/password']],
		'policy_only' => ['pfblockerngglobal' => ['feed_']],
	];
}

// Read the configured DNSBL block-page template filename. issue #713: this is a FOREIGN key
// (ADR-29 §2.5 out-of-scope), written directly by pfblockerng_dnsbl.php as 'dnsbl_webpage' —
// so it is read here via a direct config_get_path(), mirroring how the DNSBL settings page
// stores/reads it. config_get_path()'s default arg only substitutes when the key is ABSENT,
// not when present-but-empty (''), so the `?:` coercion below is required — a
// saved-then-cleared 'dnsbl_webpage' must still report 'dnsbl_default.php'. Fixes the dead
// read of the mis-spelled 'dnsblwebpage' key, which always returned ''.
function pfb_dnsbl_webpage(): string
{
	return config_get_path('installedpackages/pfblockerngdnsblsettings/config/0/dnsbl_webpage', 'dnsbl_default.php') ?: 'dnsbl_default.php';
}

// DNSBL block page the settings save accepts: a non-empty file that file(1) calls text/html.
// The picker and the save both use this, so they cannot disagree. Probes quietly (no log line),
// because the picker runs it on every page render.
function pfb_dnsbl_webpage_accepts(string $path): bool
{
	if (!file_exists($path) || @filesize($path) <= 0) {
		return FALSE;
	}
	exec('/usr/bin/file -b --mime-type ' . escapeshellarg($path) . ' 2>&1', $output, $retval);
	return $retval == 0 && ($output[0] ?? '') === 'text/html';
}

// DNSBL block-page picker options: the *.php/*.html pages the save accepts under a name it stores
// (it saves the default page for any other), excluding index.php and dnsbl_active.php (substring match).
function pfb_dnsbl_webpage_options(string $dir = '/usr/local/www/pfblockerng/www'): array
{
	$options = [];
	foreach (glob("{$dir}/*.{php,html}", GLOB_BRACE) ?: [] as $path) {
		$file = basename($path);
		if (strpos($file, 'index.php') !== FALSE || strpos($file, 'dnsbl_active.php') !== FALSE ||
		    preg_match('/^[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+$/D', $file) !== 1 ||	// PFB_FILTER_WORD_DOT, without its log line
		    !pfb_dnsbl_webpage_accepts($path)) {
			continue;
		}
		$options[$file] = $file;
	}
	return $options;
}

/**
 * PfbConfig — the centralized gateway for registered config.xml keys.
 *
 * All reads and writes of registered keys (pfb_cfg_registry()) must flow
 * through this class. Non-registered (foreign) keys continue to use
 * config_get_path / config_set_path / config_del_path directly.
 *
 * API:
 *   PfbConfig::read($key)                          — read one field
 *   PfbConfig::write($key, $value)                 — write one field, gated by the
 *                                                     field's write_priv (issue #1895)
 *   PfbConfig::delete($key)                        — delete one field
 *   PfbConfig::readSection($section)               — read a whole section array
 *   PfbConfig::writeSection($section, $data)       — write a section array, normalising
 *                                                     its registered fields through their
 *                                                     adapters (issue #930), gated per
 *                                                     registered field like write() --
 *                                                     but DELTA-AWARE (issue #1895
 *                                                     addendum): a present field only
 *                                                     asserts its write_priv when its
 *                                                     canonical value actually changes
 *   PfbConfig::deleteSection($section)             — delete a whole section
 *   PfbConfig::writeSystem($key, $value)           — write one field with NO privilege
 *                                                     check, for no-session system callers
 *                                                     (cron/install/migrations/CLI/core
 *                                                     hooks; issue #1895)
 *   PfbConfig::writeSectionSystem($section, $data) — writeSection() with NO privilege check
 *                                                     and no single-value refusal, same
 *                                                     system-caller contract
 *
 * Authorization model (issue #1895): write()/writeSection() enforce a per-field page
 * privilege via isAllowedPage(), fail-closed when that check is undefined or false --
 * a system-context caller with no web session must say so explicitly via the
 * writeSystem()/writeSectionSystem() escape hatch, never rely on a silent pass.
 * writeSection() adds a delta-aware carve-out on top (issue #1895 addendum): a
 * registered field present in the section blob is an authorization event only when
 * its canonical incoming value differs from its canonical currently-stored value --
 * an unchanged read-modify-write pass-through (e.g. the General settings page saving
 * an unrelated field) is not a write of that field. write() has no such carve-out and
 * stays strict -- see assertWriteAllowedOnChange().
 *
 * @see pfb_cfg_registry()
 */
final class PfbConfig
{
	// issue #1895: the package's own general-settings page -- the default write-authorization
	// page privilege for every registered field that does not declare its own 'write_priv'.
	private const WRITE_PRIV_DEFAULT = 'pfblockerng/pfblockerng_general.php';

	/**
	 * Read a single registered field.
	 *
	 * Returns the registered default when the key is absent/null; applies
	 * the registered read adapter (stored string -> runtime enum/string).
	 *
	 * @param  string $key  The registered path-form field key (e.g. 'gen/pfb_keep').
	 * @return mixed        Runtime value (enum or string).
	 * @throws InvalidArgumentException When $key is not in the registry.
	 */
	public static function read(string $key): mixed
	{
		$entry   = self::entry($key);
		$path    = self::sectionPath($key);
		$raw     = config_get_path($path, NULL);
		// issue #3649: a restored pre-split backup bypasses pfb_run_migrations(); its transport settings are still in 'dns'.
		if ($raw === NULL && str_starts_with($key, 'dns_shared/')) {
			$raw = pfb_dns_legacy_shared_value(self::readSection(PFB_SECTIONS['dns']), substr($key, strlen('dns_shared/')));
		}
		$stored  = self::notConfigured($entry, $raw);
		$adapter = $entry['read_adapter'];
		return ($adapter !== NULL) ? $adapter($stored) : (string) $stored;
	}

	/**
	 * Write a single registered field.
	 *
	 * Applies the registered write adapter (runtime value -> exact legacy
	 * stored string) before calling config_set_path. Does NOT call
	 * write_config() — callers must persist when appropriate.
	 *
	 * Enforces the field's write_priv page privilege (issue #1895) — a no-session
	 * system caller (cron/install/migrations/CLI/core hooks) must use writeSystem().
	 *
	 * Unlike writeSection() (see its docblock), this check is STRICT, not delta-aware:
	 * an explicit single-key write() call is always an authorization event, whether or
	 * not the value actually changes, because there is no read-modify-write section
	 * saver behind it that could be carrying an unrelated field's unchanged value along
	 * for the ride. writeSection()'s pass-through carve-out exists specifically for that
	 * read-modify-write case (e.g. the General settings page); write() has no such case
	 * to carve out.
	 *
	 * @param  string $key   The registered path-form field key.
	 * @param  mixed  $value Runtime value (enum or string).
	 * @throws InvalidArgumentException When $key is not in the registry.
	 * @throws RuntimeException         When the caller lacks the field's write_priv.
	 */
	public static function write(string $key, mixed $value): void
	{
		$entry = self::entry($key);
		self::assertWriteAllowed($key, $entry);
		self::writeRaw($key, $value);
	}

	/**
	 * Write a single registered field with NO privilege check.
	 *
	 * For system-context callers with no web session -- cron, the installer,
	 * migrations, CLI tooling, pfSense-core hooks (issue #1895). isAllowedPage()
	 * is unreachable/meaningless in those contexts, so write() would fail-closed
	 * on them; this is the explicit escape hatch for that legitimate case. Never
	 * callable from src/usr/local/www/ (enforced by RequireConfigGatewaySniff).
	 *
	 * @param  string $key   The registered path-form field key.
	 * @param  mixed  $value Runtime value (enum or string).
	 * @throws InvalidArgumentException When $key is not in the registry.
	 */
	public static function writeSystem(string $key, mixed $value): void
	{
		self::writeRaw($key, $value);
	}

	/**
	 * Delete a single registered field.
	 *
	 * @param  string $key  The registered path-form field key.
	 * @throws InvalidArgumentException When $key is not in the registry.
	 */
	public static function delete(string $key): void
	{
		self::entry($key);
		$path = self::sectionPath($key);
		config_del_path($path);
	}

	/**
	 * Read a whole section as a raw array (no per-key adapters applied).
	 *
	 * This is the equivalent of config_get_path($section, []) for callers
	 * (www/ pages, pfb_global) that load an entire section blob at once
	 * and access keys individually.
	 *
	 * @param  string $section  The full config.xml section path (e.g.
	 *                          'installedpackages/pfblockerng/config/0').
	 * @return array            Raw config array (empty when absent).
	 */
	public static function readSection(string $section): array
	{
		$raw = config_get_path($section, []);
		return is_array($raw) ? $raw : [];
	}

	/**
	 * Write a whole section array, normalising every registered field of
	 * $section through its adapter pair before persisting (issue #930).
	 *
	 * For each key in $data that is registered to this EXACT section (a
	 * registered key name living under a DIFFERENT section path is foreign
	 * data and is left untouched) and carries BOTH a read and a write
	 * adapter, a present value is round-tripped read_adapter() then
	 * write_adapter() — coalescing a legacy/read-only token (e.g. top1m_source
	 * 'domcop'/'alexa', pfb_idn 'all'), a non-scalar (a crafted POST array),
	 * or junk input to the field's canonical stored form. NULL omits the
	 * adapter key, exactly as a single-key PfbConfig::write() would. Unregistered keys and
	 * adapter-less (plain-string) registered keys pass through byte-identical, EXCEPT a new
	 * non-null, non-scalar value for one is refused (InvalidArgumentException, nothing written); writeSectionSystem() does not refuse.
	 * Consequence: canonical storage is enforced on section writes too — a
	 * legacy token riding a readSection()->writeSection()
	 * round-trip (a restored backup, an HA sync, a hand-edited config.xml)
	 * is coalesced to canonical on the next save. Does NOT call
	 * write_config() — callers persist.
	 *
	 * Read adapter runs FIRST (mixed -> runtime value; the non-scalar guard
	 * handles arrays/junk and is idempotent on an already-adapted enum
	 * instance), write adapter SECOND (runtime value -> canonical stored
	 * string). NULL is omitted before adapter dispatch, so it cannot reach a
	 * typed write adapter.
	 *
	 * Privilege gate is DELTA-AWARE (issue #1895 addendum): a registered field
	 * present in $data is only an authorization event when its canonical
	 * incoming value differs from the canonical currently-stored value --
	 * see assertWriteAllowedOnChange(). This is what write() does NOT do: a
	 * single-key write() call is always an explicit authorization event, delta
	 * or not, because there is no read-modify-write section saver behind it to
	 * carry an unrelated field's unchanged value along for the ride.
	 *
	 * @param string $section  The full config.xml section path.
	 * @param array  $data     Section data to persist.
	 */
	public static function writeSection(string $section, array $data): void
	{
		// ALL privilege checks run BEFORE any mutation (issue #1895): a section blob can
		// carry several registered fields with different write_priv values, and a later
		// field failing its check must never leave an earlier field's config_set_path
		// already applied. Registered fields only -- a key registered to a DIFFERENT
		// section, or not registered at all, is foreign data and carries no gate here.
		foreach (pfb_cfg_registry() as $reg_key => $entry) {
			[$alias, $bare] = explode('/', $reg_key, 2);
			if ((PFB_SECTIONS[$alias] ?? NULL) !== $section || !array_key_exists($bare, $data)) {
				continue;
			}
			self::assertWriteAllowedOnChange($bare, $entry, $section, $data[$bare]);
			// A plain field stores one value; a new list would become child elements in config.xml
			if (($entry['read_adapter'] === NULL || $entry['write_adapter'] === NULL)
				&& !is_scalar($data[$bare]) && $data[$bare] !== NULL
				&& $data[$bare] !== config_get_path("{$section}/{$bare}", NULL)) {
				$refused ??= $bare;
			}
		}
		if (isset($refused)) {
			throw new InvalidArgumentException("PfbConfig: field '{$refused}' must be a single value.");
		}
		self::writeSectionRaw($section, $data);
	}

	/**
	 * writeSection() with NO privilege check and no single-value refusal — see writeSystem() for the contract.
	 *
	 * @param string $section  The full config.xml section path.
	 * @param array  $data     Section data to persist.
	 */
	public static function writeSectionSystem(string $section, array $data): void
	{
		self::writeSectionRaw($section, $data);
	}

	/**
	 * Write a whole section array with NO adapter canonicalisation and NO privilege
	 * check (issue #1921).
	 *
	 * writeSectionRaw() (writeSection()/writeSectionSystem()'s shared body) is "raw"
	 * only with respect to the privilege check -- it still round-trips every
	 * adapter-bearing registered field present in $data through
	 * write_adapter(read_adapter(...)). A migration transforms RAW config.xml
	 * storage: persisting its result through that round-trip would canonicalise a
	 * still-raw legacy value on a BYSTANDER key (e.g. a stored top1m_source
	 * 'alexa' the migration never touched). pfb_registry_pass() (issue #1921) must
	 * receive exact stored inputs for its rename/grandfather decisions; unrelated
	 * legacy tokens remain read-compatible until an ordinary write canonicalises them.
	 * This method persists $data byte-for-byte via config_set_path().
	 *
	 * System-context, same no-session contract as writeSystem()/writeSectionSystem()
	 * (issue #1895) -- for migrations/install/upgrade callers only, never www/.
	 *
	 * @param string $section  The full config.xml section path.
	 * @param array  $data     Section data to persist, byte-identical.
	 */
	public static function writeSectionRawSystem(string $section, array $data): void
	{
		config_set_path($section, $data);
	}

	/**
	 * Delete a whole section (e.g. during package removal / wipe).
	 *
	 * Equivalent to config_del_path($section).
	 *
	 * @param string $section  The full config.xml section path.
	 */
	public static function deleteSection(string $section): void
	{
		config_del_path($section);
	}

	// -----------------------------------------------------------------------
	// Private helpers
	// -----------------------------------------------------------------------

	/**
	 * Resolve a path-form registry key ('<alias>/<bare-key>') to the real
	 * config.xml field path via PFB_SECTIONS (issue #1931). Defensive only --
	 * unreachable for a registered key (CfgGatewayTest's alias-prefix gate).
	 *
	 * @param  string $key  A registered path-form key (e.g. 'gen/pfb_keep').
	 * @return string       The real config.xml field path.
	 * @throws InvalidArgumentException When $key is malformed or its alias is unknown.
	 */
	private static function sectionPath(string $key): string
	{
		$slash = strpos($key, '/');
		if ($slash === FALSE || !array_key_exists(substr($key, 0, $slash), PFB_SECTIONS)) {
			throw new InvalidArgumentException("PfbConfig: malformed registry key '{$key}'.");
		}
		return PFB_SECTIONS[substr($key, 0, $slash)] . substr($key, $slash);
	}

	/**
	 * write() body proper, with NO privilege check — shared by write() and
	 * writeSystem() (issue #1895).
	 *
	 * @param  string $key   The registered path-form field key.
	 * @param  mixed  $value Runtime value (enum or string).
	 * @throws InvalidArgumentException When $key is not in the registry.
	 */
	private static function writeRaw(string $key, mixed $value): void
	{
		$entry   = self::entry($key);
		$path    = self::sectionPath($key);
		$adapter = $entry['write_adapter'];
		if ($adapter !== NULL && $value === NULL) {
			config_del_path($path);
			return;
		}
		$value   = self::notConfigured($entry, $value);
		$stored  = ($adapter !== NULL) ? $adapter($value) : (string) $value;
		config_set_path($path, $stored);
	}

	/**
	 * writeSection() body proper, with NO privilege check — shared by writeSection()
	 * and writeSectionSystem() (issue #1895).
	 *
	 * @param string $section  The full config.xml section path.
	 * @param array  $data     Section data to persist.
	 */
	private static function writeSectionRaw(string $section, array $data): void
	{
		foreach (pfb_cfg_registry() as $reg_key => $entry) {
			[$alias, $bare] = explode('/', $reg_key, 2);
			if ((PFB_SECTIONS[$alias] ?? NULL) !== $section) {
				continue;
			}
			$read_adapter  = $entry['read_adapter'];
			$write_adapter = $entry['write_adapter'];
			if ($read_adapter === NULL || $write_adapter === NULL) {
				continue;
			}
			if (!array_key_exists($bare, $data)) {
				continue;
			}
			if ($data[$bare] === NULL) {
				unset($data[$bare]);
				continue;
			}
			$data[$bare] = $write_adapter($read_adapter(self::notConfigured($entry, $data[$bare])));
		}
		config_set_path($section, $data);
	}

	/**
	 * Enforce the field's write_priv page privilege (issue #1895).
	 *
	 * Authorization is a property of the WRITE, not the call site: this class is
	 * pulled into essentially every page of the package (and several core hooks)
	 * through pfblockerng_extra.inc, so any code with the include in scope can reach
	 * a registered-field write. A page's own isAllowedPage() gate protects only that
	 * page's request path -- nothing stops a future caller elsewhere from invoking
	 * the writer with no gate at all. Re-asserting the privilege here makes it a
	 * property of the write itself.
	 *
	 * Fails CLOSED when isAllowedPage() is undefined or returns FALSE. priv.inc (the
	 * function's home) is only ever loaded on the web auth include chain, so in a
	 * no-session context (cron, install, migrations, CLI, a pfSense-core hook) the
	 * function is simply absent; treating an undefined check the same as an explicit
	 * refusal is deliberate -- a silent pass (or a silent no-op write) is exactly the
	 * trap issue #1895 documents. A legitimate system-context caller must say so
	 * explicitly, via PfbConfig::writeSystem()/writeSectionSystem().
	 *
	 * @param  string $key    The field key, named in the exception exactly as the caller
	 *                        passed it (path-form from write(); bare from writeSection()).
	 * @param  array  $entry  The registry entry (consulted for its optional 'write_priv').
	 * @throws RuntimeException When the caller lacks the field's required page privilege.
	 */
	private static function assertWriteAllowed(string $key, array $entry): void
	{
		$priv = $entry['write_priv'] ?? self::WRITE_PRIV_DEFAULT;
		if (!function_exists('isAllowedPage') || !isAllowedPage($priv)) {
			throw new RuntimeException(
				"PfbConfig: write of key '{$key}' requires page privilege '{$priv}' "
				. '(isAllowedPage() denied or undefined). System-context callers with no '
				. 'web session (cron/install/migrations/CLI/core hooks) must use '
				. 'PfbConfig::writeSystem()/writeSectionSystem() instead.'
			);
		}
	}

	/**
	 * writeSection()'s delta-aware privilege gate for one registered field (issue #1895
	 * addendum, composition bug found reviewing #1895 against pfblockerng_general.php).
	 *
	 * The General settings page does a whole-section readSection() -> modify one field
	 * -> writeSection() round trip. That carries every OTHER registered field's value
	 * along unchanged. Once assertWriteAllowed() ran unconditionally for every present
	 * field, a field with a write_priv override the current page doesn't hold (e.g.
	 * pfb_software_check, gated to 'pkg_mgr_installed.php') would trip on its own
	 * pass-through value even though nothing about it changed -- a supported save flow
	 * throwing on an unrelated edit. Fix: a present field is an authorization event ONLY
	 * when its canonical incoming value differs from the canonical currently-stored
	 * value. An unchanged pass-through is not a write of that field in any sense an
	 * operator would recognise; a real change still asserts the privilege, still BEFORE
	 * any mutation (self::writeSectionRaw() runs only after every field in the loop has
	 * cleared this gate).
	 *
	 * Both sides are canonicalised through the exact same pipeline write() and
	 * writeSectionRaw() already use, so this can never disagree with what actually gets
	 * stored: adapter NULL carries a deletion sentinel, present empty remains Off, and
	 * other adapter values round-trip write_adapter(read_adapter($value)) (the same
	 * normalisation writeSectionRaw()'s loop applies to the incoming side); a plain
	 * field is cast (string) (matching writeRaw()'s cast). The stored side reads via
	 * config_get_path() directly (bypassing the registry default, then applying it here)
	 * -- adapter absence remains distinct from an explicit registered-default value,
	 * while plain-field absence still canonicalises to its registered default.
	 *
	 * write() has no equivalent carve-out -- an explicit single-key write() call is
	 * always an authorization event, changed or not, because there is no read-modify-
	 * write section saver behind it carrying an unrelated field's value along.
	 *
	 * @param  string $key     The bare field key (named in the exception; $section . '/' .
	 *                         $key must be the real config.xml field path).
	 * @param  array  $entry   The registry entry (consulted for its optional 'write_priv').
	 * @param  string $section The full config.xml section path $key lives under.
	 * @param  mixed  $incoming The incoming (pre-normalisation) value for $key in the section blob.
	 * @throws RuntimeException When the field's canonical value actually changes and the
	 *                          caller lacks its required page privilege.
	 */
	private static function assertWriteAllowedOnChange(string $key, array $entry, string $section, mixed $incoming): void
	{
		$stored_raw = config_get_path($section . '/' . $key, NULL);
		if (self::canonicalize($entry, $stored_raw) === self::canonicalize($entry, $incoming)) {
			return;
		}
		self::assertWriteAllowed($key, $entry);
	}

	/**
	 * Canonicalise a raw or runtime value for one registered field to the exact stored
	 * string it would persist as, for the delta comparison in
	 * assertWriteAllowedOnChange() (issue #1895 addendum).
	 *
	 * Mirrors the two normalisation pipelines already in this class byte-for-byte so the
	 * comparison can never diverge from what an actual write would store:
	 *   - adapter-bearing field (both read_adapter and write_adapter set, always paired
	 *     -- see pfb_cfg_registry()): NULL is a deletion sentinel; other values use
	 *     write_adapter(read_adapter(notConfigured($value))), the same round trip
	 *     writeSectionRaw()'s normalisation loop applies.
	 *   - plain scalar field: (string) notConfigured($value), matching writeRaw()'s cast.
	 *   - plain NON-scalar (a stored array, or an incoming one that a section write
	 *     refuses unless unchanged): compare by SHAPE -- a
	 *     (string) cast would collapse every array to 'Array', making two different
	 *     arrays read "unchanged" (skipping the privilege assert for a value that
	 *     genuinely changes on disk) and emitting an Array-to-string warning.
	 *
	 * @param  array $entry  The registry entry.
	 * @param  mixed $value  Raw stored value (from config_get_path()) or the incoming
	 *                       section-blob value for this key.
	 * @return string        The canonical stored form $value would persist as.
	 */
	private static function canonicalize(array $entry, mixed $value): string
	{
		if ($entry['read_adapter'] !== NULL && $value === NULL) {
			// Keep deletion distinct from an explicit stored default. This makes a
			// section write from default -> NULL an authorization event, while
			// absent -> NULL remains a no-op (both sides carry this sentinel).
			return "\0PfbConfig::delete";
		}
		$value         = self::notConfigured($entry, $value);
		$read_adapter  = $entry['read_adapter'];
		$write_adapter = $entry['write_adapter'];
		if ($read_adapter !== NULL && $write_adapter !== NULL) {
			return $write_adapter($read_adapter($value));
		}
		if (!is_scalar($value)) {
			return 'nonscalar:' . md5(serialize($value));
		}
		return (string) $value;
	}

	/**
	 * Substitute a registered default at the configuration boundary.
	 *
	 * Adapter-backed fields distinguish absence (NULL) from a present empty token:
	 * NULL uses the registered default, while '' remains raw and the adapter parses it
	 * as Off. Plain scalar fields retain their existing NULL/'' defaulting behaviour.
	 * This shared rule is used by read(), write(), writeSection(), and canonicalize().
	 *
	 * @param  array{default:string,read_adapter:callable|null,write_adapter:callable|null,zero_reads_default?:bool} $entry
	 * @param  mixed $value  Raw stored value, or the runtime value on a write path.
	 * @return mixed         Registered default only for the field's not-configured state.
	 */
	private static function notConfigured(array $entry, mixed $value): mixed
	{
		// issue #3450: 18 newly registered scalars were read as `$stored ?: <default>`, so a stored
		// '0' (falsy) took the default; the flag keeps that, for plain and adapter entries alike.
		if (($entry['zero_reads_default'] ?? FALSE) && $value === '0') {
			return $entry['default'];
		}
		if ($entry['read_adapter'] !== NULL) {
			return $value === NULL ? $entry['default'] : $value;
		}
		return ($value === NULL || $value === '') ? $entry['default'] : $value;
	}

	/**
	 * Look up a registry entry by its path-form key, throwing on an unregistered key.
	 *
	 * @param  string $key  A path-form key (e.g. 'gen/pfb_keep').
	 * @return array{default:string,read_adapter:callable|null,write_adapter:callable|null,zero_reads_default?:bool,write_priv?:string}
	 * @throws InvalidArgumentException
	 */
	private static function entry(string $key): array
	{
		$registry = pfb_cfg_registry();
		if (!array_key_exists($key, $registry)) {
			throw new InvalidArgumentException(
				"PfbConfig: key '{$key}' is not in the field registry. "
				. 'Use config_get_path() directly for foreign/unregistered keys.'
			);
		}
		return $registry[$key];
	}
}

// Settings-family snapshots capture only pfBlockerNG-owned installedpackages sections. Foreign
// config remains live while the registered marker records the exact schema family.
const PFB_SETTINGS_FAMILY_RANK = ['3.3' => 0, '4.0' => 1, '4.1' => 2];
const PFB_NIGHTLY_SETTINGS_FAMILY = '4.1';

function pfb_settings_family_from_version(string $version): ?string
{
	// pfb_pkg_ver() prefixes exactly one 'v'; strip that one character before
	// the nightly stamp so POST-INSTALL can map vYYYYMMDDHHMMSS.<sha7> to 4.1.
	$version = trim($version);
	if ($version !== '' && ($version[0] === 'v' || $version[0] === 'V')) {
		$version = substr($version, 1);
	}
	if (preg_match('/^(\d{14})\.[0-9a-f]{7}$/', $version, $match) === 1) {
		$timestamp = $match[1];
		return checkdate((int) substr($timestamp, 4, 2), (int) substr($timestamp, 6, 2), (int) substr($timestamp, 0, 4))
			&& (int) substr($timestamp, 8, 2) < 24
			&& (int) substr($timestamp, 10, 2) < 60
			&& (int) substr($timestamp, 12, 2) < 60
			? PFB_NIGHTLY_SETTINGS_FAMILY
			: NULL;
	}
	if (preg_match('/^(\d+\.\d+)(?:\.\d+)?(?:[.-].*)?$/', $version, $match) !== 1
		|| !isset(PFB_SETTINGS_FAMILY_RANK[$match[1]])) {
		return NULL;
	}
	return $match[1];
}

function pfb_settings_family_current(): ?string
{
	$value = PfbConfig::read('gen/settings_family');
	return is_string($value) && isset(PFB_SETTINGS_FAMILY_RANK[$value]) ? $value : NULL;
}

function pfb_settings_family_owned_sections(): array
{
	$installed = config_get_path('installedpackages', []);
	if (!is_array($installed)) {
		return [];
	}
	$owned = [];
	foreach ($installed as $section => $value) {
		if (str_starts_with((string) $section, 'pfblockerng')) {
			$owned[(string) $section] = $value;
		}
	}
	return $owned;
}

function pfb_settings_family_save(string $family): bool
{
	if (!isset(PFB_SETTINGS_FAMILY_RANK[$family])) {
		return FALSE;
	}
	$owned = pfb_settings_family_owned_sections();
	if ($owned === []) {
		return TRUE;
	}

	global $pfb;
	$root = (string) ($pfb['dbdir'] ?? '/var/db/pfblockerng');
	$effective_owner = function_exists('posix_geteuid') ? posix_geteuid() : 0;
	$expected_owner = ($root === '/var/db/pfblockerng') ? 0 : $effective_owner;
	$root_stat = @lstat($root);
	if ($root_stat !== FALSE && (($root_stat['mode'] & 0170000) !== 0040000 || is_link($root)
		|| (($root_stat['mode'] & 0022) !== 0) || $root_stat['uid'] !== $expected_owner)) {
		return FALSE;
	}
	if ($root_stat === FALSE && !@mkdir($root, 0755, TRUE)) {
		return FALSE;
	}
	$root_stat = @lstat($root);
	if ($root_stat === FALSE || (($root_stat['mode'] & 0170000) !== 0040000) || is_link($root)
		|| (($root_stat['mode'] & 0022) !== 0) || $root_stat['uid'] !== $expected_owner) {
		return FALSE;
	}

	$slot = $root . '/settings-' . $family . '.xml';
	$slot_stat = @lstat($slot);
	if ($slot_stat !== FALSE && (($slot_stat['mode'] & 0170000) !== 0100000 || is_link($slot)
		|| ($slot_stat['mode'] & 07777) !== 0600 || $slot_stat['uid'] !== $expected_owner)) {
		return FALSE;
	}
	$payload = base64_encode(serialize($owned));
	if (function_exists('dump_xml_config')) {
		$xml = dump_xml_config(['family' => $family, 'payload' => $payload], 'pfblockerng-settings');
	} else {
		$doc = new SimpleXMLElement('<pfblockerng-settings/>');
		$doc->addChild('family', $family);
		$doc->addChild('payload', $payload);
		$xml = $doc->asXML();
	}
	if (!is_string($xml) || $xml === '') {
		return FALSE;
	}

	$tmp = @tempnam($root, '.settings-');
	if (!is_string($tmp)) {
		return FALSE;
	}
	$written = @file_put_contents($tmp, $xml, LOCK_EX);
	$exact = ($written === strlen($xml) && @file_get_contents($tmp) === $xml);
	if (!$exact || !@chmod($tmp, 0600)) {
		@unlink($tmp);
		return FALSE;
	}
	$tmp_stat = @lstat($tmp);
	if ($tmp_stat === FALSE
		|| (($tmp_stat['mode'] & 0170000) !== 0100000)
		|| (($tmp_stat['mode'] & 07777) !== 0600)
		|| $tmp_stat['uid'] !== $expected_owner || !@rename($tmp, $slot)) {
		@unlink($tmp);
		return FALSE;
	}
	clearstatcache(TRUE, $slot);
	$slot_stat = @lstat($slot);
	return $slot_stat !== FALSE
		&& (($slot_stat['mode'] & 0170000) === 0100000)
		&& (($slot_stat['mode'] & 07777) === 0600)
		&& $slot_stat['uid'] === $expected_owner
		&& @file_get_contents($slot) === $xml;
}

function pfb_settings_family_replace(string $family): bool
{
	if (!isset(PFB_SETTINGS_FAMILY_RANK[$family])) {
		return FALSE;
	}
	global $pfb;
	$root = (string) ($pfb['dbdir'] ?? '/var/db/pfblockerng');
	$effective_owner = function_exists('posix_geteuid') ? posix_geteuid() : 0;
	$expected_owner = ($root === '/var/db/pfblockerng') ? 0 : $effective_owner;
	$slot = $root . '/settings-' . $family . '.xml';
	$slot_stat = @lstat($slot);
	if ($slot_stat === FALSE) {
		return TRUE;
	}
	$root_stat = @lstat($root);
	if ($root_stat === FALSE || is_link($root) || (($root_stat['mode'] & 0170000) !== 0040000)
		|| (($root_stat['mode'] & 0022) !== 0) || $root_stat['uid'] !== $expected_owner
		|| (($slot_stat['mode'] & 0170000) !== 0100000)
		|| is_link($slot) || (($slot_stat['mode'] & 07777) !== 0600)
		|| $slot_stat['uid'] !== $expected_owner) {
		return FALSE;
	}
	$parsed = NULL;
	if (function_exists('parse_xml_config')) {
		$parsed = parse_xml_config($slot, 'pfblockerng-settings');
	} else {
		$doc = @simplexml_load_file($slot, 'SimpleXMLElement', LIBXML_NONET | LIBXML_NOBLANKS);
		if ($doc !== FALSE && $doc->getName() === 'pfblockerng-settings') {
			$parsed = [
				'family'  => (string) ($doc->family ?? ''),
				'payload' => (string) ($doc->payload ?? ''),
			];
		}
	}
	if (!is_array($parsed)
		|| !isset($parsed['family'], $parsed['payload'])
		|| !is_string($parsed['family'])
		|| $parsed['family'] !== $family
		|| !is_string($parsed['payload'])) {
		return FALSE;
	}
	$encoded = base64_decode($parsed['payload'], TRUE);
	if ($encoded === FALSE) {
		return FALSE;
	}
	try {
		$owned = @unserialize($encoded, ['allowed_classes' => FALSE]);
	} catch (Throwable) {
		return FALSE;
	}
	if (!is_array($owned) || $owned === []) {
		return FALSE;
	}
	foreach ($owned as $section => $_value) {
		if (!is_string($section) || !str_starts_with($section, 'pfblockerng')) {
			return FALSE;
		}
	}
	$validate_value = static function (mixed $value, array &$active_references) use (&$validate_value): bool {
		if (!is_array($value)) {
			return is_scalar($value) || $value === NULL;
		}
		foreach ($value as $key => $nested) {
			$reference = ReflectionReference::fromArrayElement($value, $key);
			if ($reference !== NULL) {
				$reference_id = $reference->getId();
				if (isset($active_references[$reference_id])) {
					return FALSE;
				}
				$active_references[$reference_id] = TRUE;
				$valid = $validate_value($nested, $active_references);
				unset($active_references[$reference_id]);
				if (!$valid) {
					return FALSE;
				}
			} elseif (!$validate_value($nested, $active_references)) {
				return FALSE;
			}
		}
		return TRUE;
	};
	$active_references = [];
	if (!$validate_value($owned, $active_references)) {
		return FALSE;
	}
	$installed = config_get_path('installedpackages', []);
	if (!is_array($installed)) {
		$installed = [];
	}
	$rebuilt = [];
	$owned_sections = array_keys($owned);
	$owned_index = 0;
	foreach ($installed as $section => $value) {
		if (str_starts_with((string) $section, 'pfblockerng')) {
			if (isset($owned_sections[$owned_index])) {
				$owned_section = $owned_sections[$owned_index++];
				$rebuilt[$owned_section] = $owned[$owned_section];
				unset($owned[$owned_section]);
			}
			continue;
		}
		$rebuilt[$section] = $value;
	}
	foreach ($owned as $section => $value) {
		$rebuilt[$section] = $value;
	}
	// Whole-tree write deliberately bypasses field adapters so unknown and empty snapshot values,
	// along with owned-section ordering, are restored exactly.
	config_set_path('installedpackages', $rebuilt);
	write_config('pfBlockerNG: restore settings family');
	return TRUE;
}

function pfb_settings_family_record(string $family): bool
{
	if (!isset(PFB_SETTINGS_FAMILY_RANK[$family])) {
		return FALSE;
	}
	try {
		// issue #1895: called from install/migration/upgrade paths with no web session --
		// a plain write() would silently fail-closed here and this catch would swallow it.
		PfbConfig::writeSystem('gen/settings_family', $family);
		write_config('pfBlockerNG: record settings family');
		return TRUE;
	} catch (Throwable) {
		return FALSE;
	}
}

/**
 * The operator's view of a config section: installer-seeded schema markers
 * stripped, so "is this pre-existing operator configuration?" decisions
 * (install-default grandfathers, migrations, seeds) never fire on the
 * installer's own bookkeeping (issues #1770/#1771/#1775).
 */
function pfb_gconfig_operator_view(array $gconfig): array {
	unset($gconfig['settings_family']);
	return $gconfig;
}

function pfb_settings_downgrade_context_target(string $current_family): ?string
{
	if (!isset(PFB_SETTINGS_FAMILY_RANK[$current_family])) {
		return NULL;
	}
	global $pfb;
	$override = isset($pfb['downgrade_context_path']);
	$path = $override ? (string) $pfb['downgrade_context_path'] : '/var/run/pfblockerng-downgrade-context.json';
	$stat = $path === '' ? FALSE : @lstat($path);
	if ($stat === FALSE || (($stat['mode'] & 0170000) !== 0100000)
		|| (($stat['mode'] & 07777) !== 0600)) {
		return NULL;
	}
	$owner = @fileowner($path);
	if ((!$override && $owner !== 0) || ($override && function_exists('posix_geteuid') && $owner !== posix_geteuid())) {
		return NULL;
	}
	$size = @filesize($path);
	if ($size === FALSE || $size > 512) {
		return NULL;
	}
	$raw = @file_get_contents($path);
	if (!is_string($raw)) {
		return NULL;
	}
	try {
		$context = json_decode($raw, TRUE, 512, JSON_THROW_ON_ERROR);
	} catch (Throwable) {
		return NULL;
	}
	$keys = is_array($context) ? array_keys($context) : [];
	sort($keys);
	if (!is_array($context)
		|| $keys !== ['created_at', 'source_family', 'target_family', 'version']
		|| !isset($context['version'], $context['source_family'], $context['target_family'], $context['created_at'])
		|| $context['version'] !== 1
		|| !is_string($context['source_family'])
		|| !is_string($context['target_family'])
		|| !is_int($context['created_at'])
		|| $context['source_family'] !== $current_family
		|| !isset(PFB_SETTINGS_FAMILY_RANK[$context['source_family']])
		|| !isset(PFB_SETTINGS_FAMILY_RANK[$context['target_family']])) {
		return NULL;
	}
	$now = time();
	if ($context['created_at'] > $now || $now - $context['created_at'] > 300
		|| PFB_SETTINGS_FAMILY_RANK[$context['target_family']]
			>= PFB_SETTINGS_FAMILY_RANK[$context['source_family']]) {
		return NULL;
	}
	return $context['target_family'];
}

function pfb_settings_downgrade_context_consume(): void
{
	global $pfb;
	$path = isset($pfb['downgrade_context_path'])
		? (string) $pfb['downgrade_context_path']
		: '/var/run/pfblockerng-downgrade-context.json';
	$stat = $path === '' ? FALSE : @lstat($path);
	if ($stat !== FALSE && (($stat['mode'] & 0170000) === 0100000)) {
		@unlink($path);
	}
}

function pfb_settings_family_pre_uninstall(): void
{
	$current_family = pfb_settings_family_current();
	if ($current_family === NULL) {
		pfb_settings_downgrade_context_consume();
		throw new RuntimeException('pfBlockerNG: settings-family marker invalid');
	}
	if (!pfb_settings_family_save($current_family)) {
		pfb_settings_downgrade_context_consume();
		throw new RuntimeException('pfBlockerNG: settings-family snapshot failed');
	}
	$restore_family = pfb_settings_downgrade_context_target($current_family);
	if ($restore_family !== NULL && !pfb_settings_family_replace($restore_family)) {
		pfb_settings_downgrade_context_consume();
		throw new RuntimeException('pfBlockerNG: settings-family restore failed');
	}
	pfb_settings_downgrade_context_consume();
}

// ---------------------------------------------------------------------------
// ADR-29 — Migration registry + driver: pfb_migration_registry() is the ordered,
// idempotent, since-version-gated inventory of every upgrade migration (shape below);
// each entry delegates to an existing *_migrate/*_seed helper and carries its original
// write_config() message. 'apply' returns the updated section array to persist, or NULL
// for a no-op (already migrated / fresh install). The pfblockerng_install.inc driver calls
// pfb_run_migrations() to execute all entries in registry order; helper bodies are
// UNCHANGED, this registry only wraps them.
//
// issue #1921 moved the old grandfather/preservation migrations into
// pfb_registry_pass() (pfblockerng.inc), the one registry-driven pass the installer
// runs AFTER this driver; issue #2120 later retired its raw-empty maps while retaining
// the absence maps. What remains here is genuinely cross-key or
// per-row work pfb_registry_pass() cannot express: the dynamic per-feed row rename,
// and two bespoke migrations keyed on ANOTHER field's value (ADR-02, PFBL-03) rather
// than a simple absent/''-map. write-back MUST stay RAW (writeSectionRawSystem(), not
// writeSectionSystem()) -- see pfb_run_migrations()'s inline comment: canonicalising a
// still-raw bystander would mutate a key outside the migration's declared work and hide
// the exact stored input from the later registry pass.
// Tests: tests/php/MigrationRegistryTest.php
// ---------------------------------------------------------------------------

/** Return one quarter-hour slot in the 00:00..06:45 fresh-install range. */
function pfb_schedule_slot_seed(?callable $entropy = NULL): array
{
	$entropy ??= static fn (): int => random_int(0, 27);
	$slot = $entropy();
	if (!is_int($slot) || $slot < 0 || $slot > 27) {
		throw new InvalidArgumentException('schedule slot entropy must select 0..27');
	}
	return [intdiv($slot, 4), ($slot % 4) * 15];
}

/** Parse a canonical unsigned decimal token in one bounded range. */
function pfb_schedule_numeric_token(mixed $value, int $min, int $max): ?string
{
	if (is_int($value)) {
		$raw = (string) $value;
	} elseif (is_string($value)) {
		$raw = $value;
	} else {
		return NULL;
	}
	if (!preg_match('/^(?:0|[1-9][0-9]*)$/D', $raw)) {
		return NULL;
	}
	$number = (int) $raw;
	return ($number >= $min && $number <= $max) ? (string) $number : NULL;
}

/** Parse the exact quarter-hour minute vocabulary. */
function pfb_schedule_minute_token(mixed $value): ?string
{
	$token = pfb_schedule_numeric_token($value, 0, 45);
	return $token !== NULL && in_array($token, ['0', '15', '30', '45'], TRUE) ? $token : NULL;
}

// Accept only actions belonging to the group that stores them. Summary AJAX,
// restored/HA config, and runtime consumers all share this exact boundary.
function pfb_group_action_valid(mixed $action, string $gtype): bool {
	if (!is_string($action)) {
		return FALSE;
	}
	if ($gtype === 'dnsbl') {
		return in_array($action, array('Disabled', 'unbound'), TRUE);
	}
	if (!in_array($gtype, array('ipv4', 'ipv6', 'geoip'), TRUE)) {
		return FALSE;
	}
	return in_array($action, array(
		'Disabled',
		'Deny_Inbound', 'Deny_Outbound', 'Deny_Both',
		'Permit_Inbound', 'Permit_Outbound', 'Permit_Both',
		'Match_Inbound', 'Match_Outbound', 'Match_Both',
		'Alias_Deny', 'Alias_Permit', 'Alias_Match', 'Alias_Native'
	), TRUE);
}

/** Consumers must not read a GeoIP generation interrupted during publication. */
function pfb_geoip_generation_ready(): bool {
	global $pfb;
	return empty($pfb['ccdir']) || !is_file($pfb['ccdir'] . '/.pfb_generation_swapping');
}

/** True when a dynamic group has at least one source row the runtime can process. */
function pfb_schedule_group_active_rows(mixed $rows): bool
{
	if (!is_array($rows)) {
		return FALSE;
	}
	foreach ($rows as $row) {
		if (is_array($row) && !empty($row['url']) && (($row['state'] ?? NULL) !== 'Disabled')) {
			return TRUE;
		}
	}
	return FALSE;
}

/** Issue #2308: seed canonical General schedule and dynamic group overrides. */
function pfb_schedule_migrate(array $sections, ?callable $entropy = NULL): ?array
{
	$gen_path = 'installedpackages/pfblockerng/config/0';
	$group_paths = [
		'installedpackages/pfblockernglistsv4/config' => 'ipv4',
		'installedpackages/pfblockernglistsv6/config' => 'ipv6',
		'installedpackages/pfblockerngdnsbl/config'   => 'dnsbl',
	];
	$gen = $sections[$gen_path] ?? [];
	$gen = is_array($gen) ? $gen : [];
	$is_fresh = empty(pfb_gconfig_operator_view($gen));
	$has_canonical_schedule = array_key_exists('pfb_schedule_weekday', $gen)
		|| array_key_exists('pfb_schedule_hour', $gen)
		|| array_key_exists('pfb_schedule_minute', $gen);
	$changed = FALSE;
	$notice_keys = [];

	if (!array_key_exists('pfb_scheduled_feed_updates', $gen)) {
		$interval = $gen['pfb_interval'] ?? NULL;
		if ($interval === 'Disabled') {
			$gen['pfb_scheduled_feed_updates'] = '';
		} elseif (is_string($interval) && in_array($interval, ['1', '2', '3', '4', '6', '8', '12', '24'], TRUE)) {
			$gen['pfb_scheduled_feed_updates'] = 'on';
		} else {
			$gen['pfb_scheduled_feed_updates'] = 'on';
			if (!$is_fresh) {
				$notice_keys[] = 'pfb_interval';
			}
		}
		$changed = TRUE;
	}

	if (!array_key_exists('pfb_schedule_weekday', $gen)) {
		$gen['pfb_schedule_weekday'] = '7';
		$changed = TRUE;
	}
	if (pfb_schedule_numeric_token($gen['pfb_schedule_weekday'] ?? NULL, 1, 7) === NULL) {
		$gen['pfb_schedule_weekday'] = '7';
		$notice_keys[] = 'pfb_schedule_weekday';
		$changed = TRUE;
	}

	if (!array_key_exists('pfb_schedule_hour', $gen) || !array_key_exists('pfb_schedule_minute', $gen)) {
		$legacy_hour = '0';
		$legacy_minute = '0';
		if (!$has_canonical_schedule) {
			$legacy_hour = pfb_schedule_numeric_token($gen['pfb_dailystart'] ?? NULL, 0, 23);
			$legacy_minute = pfb_schedule_minute_token($gen['pfb_min'] ?? NULL);
			if (!$is_fresh && ($legacy_hour === NULL || $legacy_minute === NULL)
				&& (array_key_exists('pfb_dailystart', $gen) || array_key_exists('pfb_min', $gen))) {
				$notice_keys[] = 'pfb_dailystart';
				$notice_keys[] = 'pfb_min';
			}
			if ($is_fresh || $legacy_hour === NULL || $legacy_minute === NULL) {
				[$hour, $minute] = pfb_schedule_slot_seed($entropy);
				$legacy_hour = (string) $hour;
				$legacy_minute = (string) $minute;
			}
		}
		if (!array_key_exists('pfb_schedule_hour', $gen)) {
			$gen['pfb_schedule_hour'] = $legacy_hour;
			if ($has_canonical_schedule) {
				$notice_keys[] = 'pfb_schedule_hour';
			}
			$changed = TRUE;
		}
		if (!array_key_exists('pfb_schedule_minute', $gen)) {
			$gen['pfb_schedule_minute'] = $legacy_minute;
			if ($has_canonical_schedule) {
				$notice_keys[] = 'pfb_schedule_minute';
			}
			$changed = TRUE;
		}
	}
	if (pfb_schedule_numeric_token($gen['pfb_schedule_hour'] ?? NULL, 0, 23) === NULL) {
		$gen['pfb_schedule_hour'] = '0';
		$notice_keys[] = 'pfb_schedule_hour';
		$changed = TRUE;
	}
	if (pfb_schedule_minute_token($gen['pfb_schedule_minute'] ?? NULL) === NULL) {
		$gen['pfb_schedule_minute'] = '0';
		$notice_keys[] = 'pfb_schedule_minute';
		$changed = TRUE;
	}

	if (!array_key_exists('skipfeed', $gen)) {
		$gen['skipfeed'] = $is_fresh ? '3' : '0';
		$changed = TRUE;
	}
	foreach (['pfb_interval', 'pfb_min', 'pfb_hour', 'pfb_dailystart'] as $legacy_key) {
		if (array_key_exists($legacy_key, $gen)) {
			unset($gen[$legacy_key]);
			$changed = TRUE;
		}
	}
	$sections[$gen_path] = $gen;
	$general_weekday = (string) ($gen['pfb_schedule_weekday'] ?? '7');
	$general_hour = (string) ($gen['pfb_schedule_hour'] ?? '0');
	$general_minute = (string) ($gen['pfb_schedule_minute'] ?? '0');

	foreach ($group_paths as $path => $family) {
		$groups = $sections[$path] ?? [];
		if (!is_array($groups)) {
			continue;
		}
		foreach ($groups as $index => $group) {
			if (!is_array($group)) {
				continue;
			}
			$canonical = array_key_exists('schedule_override', $group)
				&& array_key_exists('schedule_weekday', $group)
				&& array_key_exists('schedule_hour', $group)
				&& array_key_exists('schedule_minute', $group);
			$weekly = (($group['cron'] ?? NULL) === 'Weekly');
			if (!$canonical) {
				$action = $group['action'] ?? NULL;
				$valid_action = pfb_group_action_valid($action, $family);
				$active = $valid_action && $action !== 'Disabled'
					&& (($group['cron'] ?? NULL) !== 'Never')
					&& pfb_schedule_group_active_rows($group['row'] ?? NULL);
				$dow = pfb_schedule_numeric_token($group['dow'] ?? NULL, 1, 7);
				if ($active && $weekly && $dow === NULL) {
					$notice_keys[] = 'dow';
				}
				if (!array_key_exists('schedule_override', $group)) {
					$group['schedule_override'] = ($active && $weekly && $dow !== NULL) ? 'on' : '';
				}
				if (!array_key_exists('schedule_weekday', $group)) {
					$group['schedule_weekday'] = $dow ?? '7';
				}
				if (!array_key_exists('schedule_hour', $group)) {
					$group['schedule_hour'] = $general_hour;
				}
				if (!array_key_exists('schedule_minute', $group)) {
					$group['schedule_minute'] = $general_minute;
				}
				$changed = TRUE;
			}
			$fallbacks = [
				'schedule_weekday' => pfb_schedule_numeric_token($group['schedule_weekday'] ?? NULL, 1, 7) === NULL
					? ($weekly ? '7' : $general_weekday) : NULL,
				'schedule_hour' => pfb_schedule_numeric_token($group['schedule_hour'] ?? NULL, 0, 23) === NULL
					? $general_hour : NULL,
				'schedule_minute' => pfb_schedule_minute_token($group['schedule_minute'] ?? NULL) === NULL
					? $general_minute : NULL,
			];
			if (!is_string($group['schedule_override'] ?? NULL)
				|| !in_array($group['schedule_override'], ['on', ''], TRUE)) {
				$group['schedule_override'] = '';
				$notice_keys[] = 'schedule_override';
				$changed = TRUE;
			}
			foreach ($fallbacks as $key => $fallback) {
				if ($fallback !== NULL) {
					$group[$key] = $fallback;
					$notice_keys[] = $key;
					$changed = TRUE;
				}
			}
			if (array_key_exists('dow', $group)) {
				unset($group['dow']);
				$changed = TRUE;
			}
			$groups[$index] = $group;
		}
		$sections[$path] = $groups;
	}

	if (!empty($notice_keys)) {
		$notice_keys = array_values(array_unique($notice_keys));
		sort($notice_keys);
		file_notice('pfBlockerNG', 'pfBlockerNG schedule migration used safe defaults for keys: ' . implode(', ', $notice_keys), 'pfBlockerNG', '/pfblockerng/pfblockerng_general.php', 2);
	}
	return $changed ? $sections : NULL;
}

/**
 * Issue #3452: map the retired `syncinterfaces` checkbox to `syncscope` and drop it. A case
 * variant of 'on' (the checked box) keeps the lists-only scope; every other stored value and
 * an absent key kept all settings syncing. No saved section means sync was never enabled, so
 * the registry default applies. An existing `syncscope` is never rewritten.
 *
 * @param  array<string,mixed> $cfg the stored Sync section
 * @return array<string,mixed>|null the migrated section, NULL when there is nothing to do
 */
function pfb_sync_scope_migrate(array $cfg): ?array
{
	if ($cfg === [] || array_key_exists('syncscope', $cfg)) {
		return NULL;
	}

	$cfg['syncscope'] = pfb_cfg_toggle_read($cfg['syncinterfaces'] ?? NULL) === PfbToggle::On ? 'lists' : 'all';
	unset($cfg['syncinterfaces']);

	return $cfg;
}

/** Retire only the current DNSBL Resolver cache preference; saved settings families stay intact. */
function pfb_resolver_cache_migrate(array $cfg): ?array
{
	if (!array_key_exists('pfb_cache', $cfg)) {
		return NULL;
	}
	unset($cfg['pfb_cache']);
	return $cfg;
}

/**
 * Issue #4607: whether the stored decision-cache maximum is a whole number from 1000 to 5000000.
 * @param  array<string,mixed> $cfg the stored DNSBL settings section
 */
function pfb_decision_cache_max_in_range(array $cfg): bool
{
	$max = $cfg['pfb_py_cache_max'] ?? '';
	return is_string($max) && ctype_digit($max) && (int) $max >= 1000 && (int) $max <= 5000000;
}

/**
 * Issue #4607: the decision cache has no "unlimited". A saved maximum outside 1000 to 5000000 (0 included) becomes the
 * 10000 default; blank and an absent key already mean that default.
 *
 * @param  array<string,mixed> $cfg the stored DNSBL settings section
 * @return array<string,mixed>|null the migrated section, NULL when there is nothing to do
 */
function pfb_decision_cache_max_migrate(array $cfg): ?array
{
	if (($cfg['pfb_py_cache_max'] ?? '') === '' || pfb_decision_cache_max_in_range($cfg)) {
		return NULL;
	}
	$cfg['pfb_py_cache_max'] = '10000';
	return $cfg;
}

/**
 * pfb_migration_registry — the ordered list of upgrade migrations.
 *
 * Returns an array of migration descriptor maps, in the order they must run.
 * Each entry's 'apply' callable wraps an existing *_migrate / *_seed helper.
 *
 * An entry declares EITHER a single 'section' (apply() takes and returns that
 * section's blob) OR a 'sections' list (issue #1898 — apply() takes and returns a
 * section => blob map, persisted under one write_config()).
 *
 * @return list<array{id:string,section?:string,sections?:list<string>,apply:callable,message:string,since:string}>
 */
function pfb_migration_registry(): array
{
	$dnsbl = 'installedpackages/pfblockerngdnsblsettings/config/0';

	return [
		// 0. issue #3288: fold dnsbl/global_log into the Default/Override policy
		// pair; convert VIP-marked DNSBL groups to 'default'. Runs first --
		// every entry here is fresh-install-inert, so ordering is defensive only.
		[
			'id'       => 'issue3288-dnsbl-policy-migrate',
			'sections' => [$dnsbl, 'installedpackages/pfblockerngdnsbl/config'],
			'apply'    => 'pfb_dnsbl_policy_migrate',
			'message'  => 'pfBlockerNG: migrated DNSBL global logging policy to Default/Override (issue #3288)',
			'since'    => '4.0.0',
		],
		// 1. issue #1898: retire the compatibility-only stored per-row key name. The
		// scalar-section renames now live as registry 'old_name' slots consumed by
		// pfb_registry_pass() (issue #1921); this entry keeps only what that pass
		// cannot reach -- the dynamic per-feed row key. Multi-section ('sections',
		// not 'section') because the spec still names both affected paths.
		[
			'id'       => 'issue1898-legacy-key-rename',
			'sections' => [$dnsbl, 'installedpackages/pfblockerngdnsbl/config'],
			'apply'    => 'pfb_legacy_key_rename_migrate',
			'message'  => 'pfBlockerNG: retire legacy configuration key names (issue #1898)',
			'since'    => '3.2.0',
		],
		// 2. issue #1907: disable pfb_py_reply/pfb_hsts when inert under pre-upgrade
		// Unbound mode. MUST run immediately before adr02-dnsbl-python-mode -- it reads
		// 'dnsbl_mode' as pre-upgrade evidence that the very next entry overwrites.
		[
			'id'      => 'issue1907-python-gated-toggles',
			'section' => $dnsbl,
			'apply'   => 'pfb_python_gated_toggles_migrate',
			'message' => 'pfBlockerNG: disable python-gated DNSBL toggles inert under pre-upgrade Unbound mode (issue #1907)',
			'since'   => '3.2.0',
		],
		// 3. ADR-02: force DNSBL to python-only mode.
		[
			'id'      => 'adr02-dnsbl-python-mode',
			'section' => $dnsbl,
			'apply'   => 'pfb_dnsbl_python_migrate',
			'message' => 'pfBlockerNG: migrated DNSBL to Python-only mode',
			'since'   => '2.0.0',
		],
		// 4. PFBL-03: one-time seed of the deprecated legacy DNS-TXT control toggle --
		// a cross-key bespoke seed keyed on pfb_control's value, not a simple
		// absent/''-map, so pfb_registry_pass() cannot express it either
		// (CfgRegistryGrandfatherGateTest::EXCEPTIONS).
		[
			'id'      => 'pfbl03-control-legacy-seed',
			'section' => $dnsbl,
			'apply'   => 'pfb_control_legacy_seed',
			'message' => 'pfBlockerNG: seeded legacy DNSBL control toggle (PFBL-03)',
			'since'   => '3.2.0',
		],
		// 5. issue #2308: one complete General + dynamic-group schedule image.
		[
			'id'       => 'issue2308-quarter-hour-schedule',
			'sections' => [
				'installedpackages/pfblockerng/config/0',
				'installedpackages/pfblockernglistsv4/config',
				'installedpackages/pfblockernglistsv6/config',
				'installedpackages/pfblockerngdnsbl/config',
			],
			'apply'   => 'pfb_schedule_migrate',
			'message' => 'pfBlockerNG: migrated quarter-hour feed schedule settings (issue #2308)',
			'since'   => '4.0.0',
		],
		// 6. issue #3452: the Sync page's opt-out checkbox becomes the 'policy'|'all'|'lists' select.
		[
			'id'      => 'issue3452-sync-scope-migrate',
			'section' => PFB_SECTIONS['sync'],
			'apply'   => 'pfb_sync_scope_migrate',
			'message' => 'pfBlockerNG: migrated the Sync tab-settings opt-out to the sync scope (issue #3452)',
			'since'   => '4.0.0',
		],
		[
			'id'       => 'issue3649-dns-settings-split',
			'sections' => [PFB_SECTIONS['dns'], PFB_SECTIONS['dns_shared']],
			'apply'    => 'pfb_dns_settings_migrate',
			'message'  => 'pfBlockerNG: separated shared pfB-DNS settings from node-local state (issue #3649)',
			'since'    => '4.0.0',
		],
		[
			'id'      => 'issue3701-resolver-cache-retire',
			'section' => $dnsbl,
			'apply'   => 'pfb_resolver_cache_migrate',
			'message' => 'pfBlockerNG: removed obsolete Resolver cache preference (issue #3701)',
			'since'   => '4.0.0',
		],
		[
			'id'      => 'issue4607-decision-cache-max-range',
			'section' => $dnsbl,
			'apply'   => 'pfb_decision_cache_max_migrate',
			'message' => 'pfBlockerNG: reset an out-of-range DNSBL decision cache maximum to the default (issue #4607)',
			'since'   => '4.0.0',
		],
		[
			'id'      => 'issue5991-apply-window-retire',
			'section' => PFB_SECTIONS['gen'],
			'apply'   => 'pfb_apply_window_migrate',
			'message' => 'pfBlockerNG: removed the retired apply-window setting (issue #5991)',
			'since'   => '4.0.0',
		],
	];
}

/** Retire the apply-window setting (issue #5991); the other General settings stay. */
function pfb_apply_window_migrate(array $cfg): ?array
{
	if (!array_key_exists('pfb_quiet_hours', $cfg)) {
		return NULL;
	}
	unset($cfg['pfb_quiet_hours']);
	return $cfg;
}

/**
 * Move transport settings without canonicalising stored values or touching node-local state.
 * A value already received in the new section wins, including explicit Off/empty/false.
 *
 * @param array<string,mixed> $sections
 * @return array<string,array<string,mixed>>|null
 */
function pfb_dns_settings_migrate(array $sections): ?array
{
	$old_path = PFB_SECTIONS['dns'];
	$new_path = PFB_SECTIONS['dns_shared'];
	$old = is_array($sections[$old_path] ?? NULL) ? $sections[$old_path] : [];
	$new = is_array($sections[$new_path] ?? NULL) ? $sections[$new_path] : [];
	$changed = FALSE;
	foreach (array_keys($old) as $key) {
		if (!in_array($key, PFB_DNS_SHARED_FIELDS, TRUE)) {
			continue;
		}
		$value = pfb_dns_legacy_shared_value($old, $key);
		if ($value !== NULL && !array_key_exists($key, $new)) {
			$new[$key] = $value;
		}
		unset($old[$key]);
		$changed = TRUE;
	}
	return $changed ? [$old_path => $old, $new_path => $new] : NULL;
}

/**
 * A shared transport value still stored in the pfB-DNS section, as the #3649 split moves it; NULL when there is none.
 * Old installer DoT defaults on a node whose interfaces were never seeded were not choices, so they are not carried.
 *
 * @param array<string,mixed> $old
 */
function pfb_dns_legacy_shared_value(array $old, string $key): mixed
{
	if (!array_key_exists($key, $old) || !in_array($key, PFB_DNS_SHARED_FIELDS, TRUE)) {
		return NULL;
	}
	$unseeded = ($old['pfb_dns_interface'] ?? '') === '';
	return ($unseeded && in_array($key, ['pfb_dns_dot', 'pfb_dns_dot_port'], TRUE)) ? NULL : $old[$key];
}

/**
 * pfb_run_migrations — execute all registered upgrade migrations in order.
 *
 * Iterates pfb_migration_registry(). For each entry: reads the registered
 * section, calls apply($cfg), and when the result is non-NULL writes it back
 * and calls write_config() with the entry's message. Each migration's own
 * apply() is responsible for run-once / idempotency (NULL = already done).
 */
function pfb_run_migrations(): void
{
	foreach (pfb_migration_registry() as $migration) {
		// issue #1898: an entry may declare a LIST of sections instead of one. Its apply()
		// then receives, and returns, a section => blob map, and the whole set is persisted
		// under a SINGLE write_config() -- so a migration spanning several sections is
		// all-or-nothing rather than one flush per section.
		if (isset($migration['sections'])) {
			$blobs = [];
			foreach ($migration['sections'] as $section) {
				$raw = config_get_path($section, NULL);
				$blobs[$section] = $raw === NULL ? [] : $raw;
			}
			$result = ($migration['apply'])($blobs);
			if ($result !== NULL) {
				foreach ($result as $section => $data) {
					// issue #1895: upgrade migrations run with no web session in scope.
					// issue #1921: RAW write-back keeps bystander values byte-identical so
					// pfb_registry_pass() receives exact stored inputs for rename/grandfather decisions.
					if (is_array($data)) {
						PfbConfig::writeSectionRawSystem($section, $data);
					} else {
						config_set_path($section, $data);
					}
				}
				write_config($migration['message']);
			}
			continue;
		}
		$cfg    = PfbConfig::readSection($migration['section']);
		$result = ($migration['apply'])($cfg);
		if ($result !== NULL) {
			// issue #1895: upgrade migrations run with no web session in scope.
			// issue #1921: RAW write-back -- see the 'sections' branch above.
			PfbConfig::writeSectionRawSystem($migration['section'], $result);
			write_config($migration['message']);
		}
	}
}

// ---------------------------------------------------------------------------
// Issue #357 — pfSense's alias-rename path (update_alias_name()) rewrites core config
// sections but not installedpackages/*, so the four per-row Advanced Inbound/Outbound
// alias keys (aliasports_in/out, aliasaddr_in/out) go stale after a rename.
// pfb_alias_rename_followup() rewrites them in-memory via PfbConfig; the caller persists
// via write_config().
// ---------------------------------------------------------------------------

/**
 * pfb_alias_rename_followup — follow a firewall-alias rename into
 * pfBlockerNG's stored Advanced Inbound/Outbound references.
 *
 * pfSense's alias rename does not update installedpackages/*, so rewrite
 * the four alias keys everywhere pfBlockerNG stores them: the multi-row IP/
 * DNSBL feed list sections AND the single-config DNSBL-settings and GeoIP
 * continent sections (config/0), through the PfbConfig section gateway. Does
 * NOT persist (write_config is the caller's job). Returns TRUE if anything
 * changed.
 *
 * @param  string $old_name  The alias name before the rename.
 * @param  string $new_name  The alias name after the rename.
 * @return bool              TRUE when at least one key was rewritten.
 */
function pfb_alias_rename_followup(string $old_name, string $new_name): bool
{
	if ($old_name === '' || $new_name === '' || $old_name === $new_name) {
		return FALSE;
	}

	$changed = FALSE;
	$keys    = ['aliasports_in', 'aliasports_out', 'aliasaddr_in', 'aliasaddr_out'];

	// Multi-row list sections: each feed row can carry the four alias keys.
	$list_sections = ['pfblockernglistsv4', 'pfblockernglistsv6', 'pfblockerngdnsbl'];

	foreach ($list_sections as $section) {
		$path = "installedpackages/{$section}/config";
		$rows = PfbConfig::readSection($path);
		if (empty($rows)) {
			continue;
		}

		$section_dirty = FALSE;
		foreach ($rows as $i => $row) {
			foreach ($keys as $key) {
				if (($rows[$i][$key] ?? '') === $old_name) {
					$rows[$i][$key] = $new_name;
					$section_dirty  = TRUE;
					$changed        = TRUE;
				}
			}
		}

		if ($section_dirty) {
			// issue #1895: this function runs from pfSense's firewall_aliases_edit
			// pre_write_config hook, gated only by the core firewall-alias privilege --
			// never a pfBlockerNG page privilege -- so a plain writeSection() here would
			// break that supported path. System-context write is correct, not a workaround.
			PfbConfig::writeSectionSystem($path, $rows);
		}
	}

	// Single-config sections store the same four keys on config/0: the DNSBL
	// settings tab (pfblockerng_dnsbl.php) and every GeoIP continent tab
	// (pfblockerng.php). pfSense's alias rename skips installedpackages/* here
	// too, so the built DNSBL/GeoIP rule would keep the stale name and pfSense
	// would skip the rule (#708). The continent section names
	// are 'pfblockerng' + the continent name lowercased with spaces removed
	// (the $conf_type the GeoIP page derives from $pfb['continents']).
	$cfg0_sections = [
		'pfblockerngdnsblsettings',
		'pfblockerngtopspammers',
		'pfblockerngafrica',
		'pfblockerngantarctica',
		'pfblockerngasia',
		'pfblockerngeurope',
		'pfblockerngnorthamerica',
		'pfblockerngoceania',
		'pfblockerngsouthamerica',
		'pfblockerngproxyandsatellite',
	];

	foreach ($cfg0_sections as $section) {
		$path = "installedpackages/{$section}/config/0";
		$cfg  = PfbConfig::readSection($path);
		if (empty($cfg)) {
			continue;
		}

		$section_dirty = FALSE;
		foreach ($keys as $key) {
			if (($cfg[$key] ?? '') === $old_name) {
				$cfg[$key]     = $new_name;
				$section_dirty = TRUE;
				$changed       = TRUE;
			}
		}

		if ($section_dirty) {
			PfbConfig::writeSectionSystem($path, $cfg);
		}
	}

	return $changed;
}

// ---------------------------------------------------------------------------
// Issue #356 — per-field alias-type validation helper.
//
// The four Advanced Inbound/Outbound alias fields accept different alias
// types: port fields (aliasports_*) require a port-bearing alias
// (port/url_ports/urltable_ports); address fields (aliasaddr_*) require an
// address-bearing alias (host/network/url/urltable). This helper encodes that rule in
// one testable place so the category-edit validation loop and any future caller stay in sync.
// ---------------------------------------------------------------------------

/**
 * pfb_alias_field_type_ok — check whether an alias type is valid for a
 * given Advanced Inbound/Outbound field.
 *
 * Port fields (aliasports_*) require a port-bearing alias (port/url_ports/urltable_ports);
 * address fields (aliasaddr_*) require an address-bearing alias (host/network/url/urltable).
 * Unknown field names return FALSE (fail closed).
 *
 * @param  string $field       One of aliasports_in, aliasports_out,
 *                             aliasaddr_in, aliasaddr_out.
 * @param  string $alias_type  The alias type string (pfb_alias_type() value).
 * @return bool                TRUE when the alias type is allowed for this field.
 */
function pfb_alias_field_type_ok(string $field, string $alias_type): bool
{
	if ($field === 'aliasports_in' || $field === 'aliasports_out') {
		// Any port-bearing alias type (port/url_ports/urltable_ports), matching the
		// broadened Custom Port autocomplete (pfb_port_alias_types()).
		return in_array($alias_type, pfb_port_alias_types(), TRUE);
	}
	if ($field === 'aliasaddr_in' || $field === 'aliasaddr_out') {
		// Any address-bearing alias type (host/network/url/urltable), matching the
		// broadened autocomplete + the DNS-redirect exception source (pfb_exclude_alias_types()).
		return in_array($alias_type, pfb_exclude_alias_types(), TRUE);
	}
	return FALSE;
}

/**
 * pfb_adv_alias_field_errors — validate the Advanced Inbound/Outbound alias
 * fields of a save of the group editor, a GeoIP page or the DNSBL page (issue #356, #636, #676).
 *
 * Each non-empty field must name an EXISTING firewall alias whose type the field
 * accepts (port fields -> a port alias; address fields -> an address-bearing alias).
 *
 * Existence AND type are resolved from pfb_alias_type(), which reads the
 * 'aliases/alias' configuration directly — the same source the page builds its
 * alias dropdowns/autocomplete from and the same resolver the DNS-redirect
 * exception path uses. This deliberately replaces BOTH pfSense helpers:
 *   - is_alias() consults the in-memory $aliastable cache, populated only by
 *     alias_make_table() during filter generation, so on the category-edit page
 *     that cache is empty and every existing alias is reported missing (#636);
 *   - alias_get_type() gives reserved system table names (bogons, virusprot, ...)
 *     precedence over the configuration, so a reserved name passes save-time
 *     validation here although it names no alias of the user's: an address limit
 *     would be a system table. Reserved names must be rejected at save.
 *
 * A pfBlockerNG-managed (pfB_) alias is refused like a name that does not exist, though it is listed under Firewall > Aliases:
 * the fields do not take one, as their help says, and the autocomplete never offers it.
 *
 * @param  array $post           The submitted form ($_POST).
 * @return array<int, string>    Human-readable input-error strings (empty when valid).
 */
function pfb_adv_alias_field_errors(array $post): array
{
	$adv_alias_fields = [
		'aliasports_in'  => ['dir' => 'Port In',         'type_label' => 'Port-type'],
		'aliasports_out' => ['dir' => 'Port Out',        'type_label' => 'Port-type'],
		'aliasaddr_in'   => ['dir' => 'Destination In',  'type_label' => 'Host, Network, URL or URL-Table-type'],
		'aliasaddr_out'  => ['dir' => 'Source Out',      'type_label' => 'Host, Network, URL or URL-Table-type'],
	];

	$errors = [];
	foreach ($adv_alias_fields as $field => $meta) {
		$name = $post[$field] ?? '';
		if ($name === '') {
			continue;
		}
		// A crafted request can submit the field as an array (aliasaddr_in[]=...);
		// pfb_alias_type() is string-typed, so a non-string would TypeError. Treat
		// it as non-existent — same verdict the untyped resolver reached.
		// So is a pfB_ alias: the fields do not take one, and the autocomplete never offers it.
		$alias_type = is_string($name) && !str_starts_with($name, PFB_MANAGED_FILTER_PFX) ? (pfb_alias_type($name) ?? '') : '';
		if ($alias_type === '') {
			$errors[] = "Settings: Advanced {$meta['dir']}bound Alias error - Must use an existing Alias";
		} elseif (!pfb_alias_field_type_ok($field, $alias_type)) {
			$errors[] = "Settings: Advanced {$meta['dir']}bound Alias error - Must use a {$meta['type_label']} alias";
		}
	}
	return $errors;
}

/**
 * The regex-description length the Regex List help text documents, and the
 * width the Alerts tab column is sized for (issue #1868). Advisory: exceeded
 * descriptions are flagged in the editor, never rejected at save.
 */
const PFB_REGEX_DESCRIPTION_MAX = 15;

/**
 * pfb_split_regex_line — split a regex-list line at the first UNESCAPED '#'.
 *
 * issue #1867: a '#' preceded by an ODD number of backslashes is escaped and
 * belongs to the pattern; an EVEN run (none included) leaves it as the
 * description marker. The escaped form needs no unescaping — Python's re reads
 * "\#" as a literal '#' already — so the pattern half travels verbatim all the
 * way to re.compile().
 *
 * Twins that must agree, each with its own tests: pfb_split_regex_line() in
 * pfb_dnsbl_regex_rules.py (the ONE Python copy -- the resolver imports it and this
 * file's validator probe runs it), and the Pattern/Comment token pair in
 * tools/webassets/lezer-pfb-regex-list/src/pfb-regex-list.grammar (the editor).
 *
 * @return array{0: string, 1: ?string} [pattern, description]; description NULL
 *     when the line carries no marker at all (distinct from an empty one).
 */
function pfb_split_regex_line(string $line): array
{
	$backslashes = 0;
	$length = strlen($line);
	for ($index = 0; $index < $length; $index++) {
		$character = $line[$index];
		if ($character === '\\') {
			$backslashes++;
			continue;
		}
		if ($character === '#' && $backslashes % 2 === 0) {
			return [substr($line, 0, $index), substr($line, $index + 1)];
		}
		$backslashes = 0;
	}
	return [$line, NULL];
}

/**
 * pfb_dnsbl_regex_description_warnings — advisory notes about over-long regex
 * descriptions (issue #1868).
 *
 * The Regex List help text caps a description at 15 characters because the
 * Alerts tab shows it, but the cap was never checked anywhere the admin could
 * see it. This is deliberately NOT wired into
 * pfb_dnsbl_regex_validation_errors(): a config that already carries a longer
 * description must keep saving, so the note reaches the admin through the lint
 * gutter instead and never blocks a save.
 *
 * @return array<int, array{line: int, message: string, severity: string}>
 */
function pfb_dnsbl_regex_description_warnings(string $contents): array
{
	$warnings = [];
	$lines = preg_split('/\R/', $contents);
	if ($lines === FALSE) {
		return [];
	}
	foreach ($lines as $offset => $line) {
		$trimmed = trim($line);
		if ($trimmed === '' || str_starts_with($trimmed, '#')) {
			continue;
		}
		[$pattern, $description] = pfb_split_regex_line($line);
		if ($description === NULL || trim($pattern) === '') {
			continue;
		}
		// A second '#' ends the description, matching what the resolver keeps
		// as the Alerts name.
		$description = trim(pfb_split_regex_line($description)[0]);
		if ($description === '' || strlen($description) <= PFB_REGEX_DESCRIPTION_MAX) {
			continue;
		}
		$warnings[] = [
			'line' => $offset + 1,
			'message' => sprintf(
				'description is %d characters; keep it to %d or fewer — the Alerts tab shows it',
				strlen($description),
				PFB_REGEX_DESCRIPTION_MAX
			),
			'severity' => 'warning',
		];
	}
	return $warnings;
}

/**
 * pfb_dnsbl_regex_validation_errors — validate the DNSBL regex form in one
 * bounded Python pass, preserving source line numbers and resolver semantics.
 * Runs pfb_dnsbl_regex_rules.py (issue #1765) as the save-time probe -- the
 * SAME module pfb_unbound.py imports, not a duplicated nowdoc.
 *
 * @param bool $regex_cap Mirrors the "Limit regex length to 200 characters" toggle: gates the
 *     save-time length-cap diagnostic so it agrees with the resolver's load-time drop.
 * @param ?string $script Test seam, like $python and $timeout_bin: NULL resolves the
 *     shipped module beside this file, which is what production always uses.
 * @return array<int, string> Non-empty validation or infrastructure diagnostics.
 */
function pfb_dnsbl_regex_validation_errors(string $contents, string $python, bool $regex_cap, string $timeout_bin = '/usr/bin/timeout', ?string $script = NULL): array
{
	if ($contents === '') {
		return [];
	}
	if ($python === '' || !is_executable($python)) {
		return ['Python regex validator: interpreter unavailable'];
	}
	if ($timeout_bin === '' || !is_executable($timeout_bin)) {
		return ['Python regex validator: timeout launcher unavailable'];
	}
	$script = $script ?? __DIR__ . '/pfb_dnsbl_regex_rules.py';
	// is_file() as well as is_readable(): a directory is readable, and handing one to
	// the interpreter would surface a generic launcher diagnostic instead of this one.
	if (!is_file($script) || !is_readable($script)) {
		return ['Python regex validator: rules module unavailable'];
	}
	$stderr = tmpfile();
	if ($stderr === FALSE) {
		return ['Python regex validator: unable to create diagnostics file'];
	}
	$stderr_path = stream_get_meta_data($stderr)['uri'];
	$command = array($timeout_bin, '-s', 'TERM', '-k', '1', '5', $python, $script, $regex_cap ? '1' : '0');
	$descriptors = array(
		0 => array('pipe', 'r'),
		1 => array('file', '/dev/null', 'w'),
		2 => array('file', $stderr_path, 'a'),
	);
	$pipes = array();
	$process = @proc_open($command, $descriptors, $pipes);
	if (!is_resource($process)) {
		fclose($stderr);
		return ['Python regex validator: launcher failed'];
	}
	if (!isset($pipes[0]) || !is_resource($pipes[0])) {
		proc_close($process);
		fclose($stderr);
		return ['Python regex validator: stdin unavailable'];
	}
	$write_ok = TRUE;
	$offset = 0;
	$length = strlen($contents);
	while ($offset < $length) {
		$written = @fwrite($pipes[0], substr($contents, $offset, 8192));
		if ($written === FALSE || $written === 0) {
			$write_ok = FALSE;
			break;
		}
		$offset += $written;
	}
	if (isset($pipes[0]) && is_resource($pipes[0])) {
		fclose($pipes[0]);
	}
	$exit_code = proc_close($process);
	fflush($stderr);
	rewind($stderr);
	$diagnostics = (string) stream_get_contents($stderr);
	fclose($stderr);
	$diagnostics = str_replace("\0", '\\0', $diagnostics);
	$lines = array_values(array_filter(array_map('trim', preg_split('/\R/', $diagnostics)), static fn(string $line): bool => $line !== ''));
	if (!$write_ok) {
		return ['Python regex validator: stdin write failed'];
	}
	if ($exit_code === 1 && $lines !== []) {
		return $lines;
	}
	if ($exit_code !== 0) {
		$detail = $lines[0] ?? 'no diagnostic';
		return ["Python regex validator: process failed with exit {$exit_code}: {$detail}"];
	}
	return [];
}

/**
 * pfb_dnsbl_regex_upgrade_comment_out — issue #3194: on package install/upgrade,
 * comment out stored Regex List lines the save-time Python probe would reject.
 * Empty list, infrastructure-only diagnostics, and an unusable interpreter skip
 * silently. Already-`#` lines are skipped by the probe, so a second upgrade is a
 * no-op without a special case. Feed regex is not this list and is never rewritten.
 */
function pfb_dnsbl_regex_upgrade_comment_out(
	?callable $read = NULL,
	?callable $write = NULL,
	?callable $flush = NULL,
	?callable $status = NULL,
	?callable $notice = NULL,
	?callable $probe = NULL,
	?bool $regex_cap = NULL
): void {
	$read ??= static fn(): string => (string) PfbConfig::read('dnsbl/pfb_regex_list');
	$write ??= 'PfbConfig::writeSystem';
	$flush ??= 'write_config';
	$status ??= 'update_status';
	$notice ??= 'file_notice';
	$probe ??= static function (string $contents, bool $cap): array {
		return pfb_dnsbl_regex_validation_errors($contents, PFB_PYTHON_WRAPPER, $cap);
	};
	$regex_cap ??= PfbConfig::read('dnsbl/pfb_regex_cap') === PfbToggle::On;

	$text = pfb_b64_text($read());
	if ($text === '') {
		return;
	}

	$blocked = [];
	foreach (pfb_lint_parse_regex_errors($probe($text, $regex_cap)) as $diag) {
		if (($diag['severity'] ?? '') !== 'error' || $diag['line'] < 1) {
			continue;
		}
		$blocked[$diag['line']] = $diag['message'];
	}
	if ($blocked === []) {
		return;
	}

	$parts = preg_split('/(\r\n|\n|\r)/', $text, -1, PREG_SPLIT_DELIM_CAPTURE);
	$rows = [];
	$n = count($parts);
	for ($i = 0; $i < $n; $i += 2) {
		$line_text = $parts[$i];
		$nl = $parts[$i + 1] ?? '';
		if ($line_text === '' && $nl === '' && $i === $n - 1 && $rows !== []) {
			break;
		}
		$rows[] = ['text' => $line_text, 'nl' => $nl];
	}

	ksort($blocked, SORT_NUMERIC);
	// Line numbers of the "blocked" comments in the REWRITTEN list: each rejected row gets
	// a comment row above it, which moves every row below it down by one.
	$where = [];
	foreach (array_keys($blocked) as $line) {
		if (isset($rows[$line - 1])) {
			$where[] = $line + count($where);
		}
	}
	if ($where === []) {
		return;
	}

	krsort($blocked, SORT_NUMERIC);
	foreach ($blocked as $line => $message) {
		$idx = $line - 1;
		if (!isset($rows[$idx])) {
			continue;
		}
		$orig = $rows[$idx];
		$why_nl = $orig['nl'] !== '' ? $orig['nl'] : "\n";
		$why = '# blocked at package upgrade: ' . str_replace(["\r", "\n"], '', $message);
		array_splice($rows, $idx, 1, [
			['text' => $why, 'nl' => $why_nl],
			['text' => '# ' . $orig['text'], 'nl' => $orig['nl']],
		]);
	}

	$rewritten = '';
	foreach ($rows as $row) {
		$rewritten .= $row['text'] . $row['nl'];
	}
	if ($rewritten === $text) {
		return;
	}

	$write('dnsbl/pfb_regex_list', base64_encode($rewritten));
	$flush('[pfBlockerNG] commented out invalid Regex List patterns at package upgrade');

	// Line numbers only: a rejected row stays in the stored list (the admin's own text) and
	// is never echoed into the install log or the persistent notification.
	$shown = array_slice($where, 0, 10);
	$more = count($where) - count($shown);
	$summary = (count($where) === 1 ? 'comment on line ' : 'comments on lines ') . implode(', ', $shown);
	if ($more > 0) {
		$summary .= " and {$more} more";
	}
	$text_notice = "pfBlockerNG commented out invalid Regex List pattern(s) at package upgrade; see the '# blocked at package upgrade' {$summary}";
	$status($text_notice);
	$notice('pfBlockerNG', $text_notice, 'pfBlockerNG', '/pfblockerng/pfblockerng_dnsbl.php', 2);
}

/**
 * pfb_header_reserved_error — reject a source Header that collides with a
 * package-synthesized name (issue #1270): DNSBL-IP and the 9 GeoIP continent
 * aliases write to the SAME <header><vtype>.txt path a user list's Header
 * would use (pfb_determine_list_detail() folder routing), so an identical
 * Header silently collides last-writer-wins on disk. Unconditional (not
 * action-scoped) — the collision does not depend on which action/folder the
 * offending list itself routes to.
 *
 * The reserved set is read from $pfb['continents'] (its 9 VALUES) — never
 * $pfb['continent_list'], which is missing pfB_PS — so a future continent
 * addition is automatically covered.
 *
 * @param  string $header  Candidate Header value (already normalised by the
 *                          caller when judging a stored/imported value).
 * @return string          Human-readable error, or '' when not reserved.
 */
function pfb_header_reserved_error(string $header): string
{
	if ($header === '') {
		return '';
	}
	global $pfb;
	$reserved = array_merge(['DNSBLIP'], array_values($pfb['continents']));
	if (in_array($header, $reserved, TRUE)) {
		return "Header field '{$header}' is reserved by pfBlockerNG (DNSBL-IP or a GeoIP continent alias) and cannot be used.";
	}
	return '';
}

/**
 * pfb_ip_group_name_reserved_error — reject an IPv4/IPv6 group name whose alias
 * pfB_<name>_v4/_v6 is one pfBlockerNG builds itself (issue #4593): DNSBL-IP
 * (pfB_DNSBLIP_v4) or a GeoIP continent (pfB_Africa_v4). Such a group would share
 * that alias and its alias file. Also reject a name that gives the group's rule,
 * described pfB_<name>_v4/_v6, the marker of the DoT/DoQ Block or DNS Redirect
 * rules (issue #5414): DoT_Block and DoT_Block_x, but not DoT_Blocked. And reject
 * the aggregate aliases, <Type>_Aggregated (issue #4602). A DNSBL
 * group's alias is DNSBL_<name>, so this applies to IP groups only. The match is
 * case-sensitive, as pf alias names are.
 *
 * @param  string $name  Candidate IP group name.
 * @return string        Human-readable error, or '' when not reserved.
 */
function pfb_ip_group_name_reserved_error(string $name): string
{
	global $pfb;
	if ($name === 'DNSBLIP' || in_array("pfB_{$name}", $pfb['continents'], TRUE)) {
		return "Name '{$name}' is reserved by pfBlockerNG (DNSBL-IP or a GeoIP continent alias) and cannot be used for an IP group.";
	}
	$rule_descr = "pfB_{$name}_";	// 'v4' or 'v6' follows
	if (str_starts_with($rule_descr, PFB_DOT_BLOCK_DESCR_PFX) || str_starts_with($rule_descr, PFB_DNS_REDIR_DESCR_V4_PFX)) {
		return "Name '{$name}' is reserved by pfBlockerNG (DoT/DoQ Block and DNS Redirect rules) and cannot be used for an IP group.";
	}
	if (preg_match('/^(' . implode('|', PFB_AGGREGATE_TYPES) . ')_Aggregated$/D', $name) === 1) {
		return "Name '{$name}' is reserved by pfBlockerNG (Aggregated Aliases) and cannot be used for an IP group.";
	}
	return '';
}

/**
 * pfb_ip_group_name_becomes_reserved — whether a stored IP group name becomes a reserved one without its special
 * characters (issue #4608). It comes from a restore or a hand edit. An Update leaves such a group out and keeps its name,
 * so the policy sync takes it too.
 */
function pfb_ip_group_name_becomes_reserved(mixed $name): bool
{
	$plain = is_string($name) ? preg_replace('/\W/', '', $name) : $name;
	return $plain !== $name && pfb_ip_group_name_reserved_error($plain) !== '';
}

/**
 * pfb_ip_group_left_out — whether an Update leaves a stored IP group out because of its name. The settings stay as they
 * are, and the Update reports the group. A group stored under a reserved name otherwise works and is kept.
 *
 * A name that becomes a reserved one (pfb_ip_group_name_becomes_reserved()): storing it as the reserved name would make the
 * group share an alias or a rule marker with the package.
 *
 * <Type>_Aggregated (issue #4602): while that aggregate is not selected, every Update removes the alias file and the table
 * of its name, so the group's own alias is always empty. It is kept when that aggregate is selected, or the one of its
 * List Action, which holds its addresses.
 *
 * @param array<string,mixed> $list  The stored group.
 */
function pfb_ip_group_left_out(array $list): bool
{
	$name = is_string($list['aliasname'] ?? NULL) ? $list['aliasname'] : '';
	if (pfb_ip_group_name_becomes_reserved($name)) {
		return TRUE;
	}
	$types = implode('|', PFB_AGGREGATE_TYPES);
	if (preg_match("/^({$types})_Aggregated$/D", $name, $named) !== 1) {
		return FALSE;
	}
	$invert = pfb_dnsbl_toggle_enabled($list['autoaddrnot_in'] ?? '') || pfb_dnsbl_toggle_enabled($list['autoaddrnot_out'] ?? '');
	preg_match("/{$types}/", $invert ? 'Native' : (string) ($list['action'] ?? ''), $own);
	return array_intersect([$named[1], $own[0] ?? ''], explode(',', PfbConfig::read('gen/pfb_agg_types'))) === [];
}

/**
 * pfb_custom_list_header_errors — the pairs of a source and a Custom List that saving one group would create, and
 * that would use the same files (issue #5237): a Custom List is stored and parsed under the name '<group>_custom', so
 * a source with that Header, in any group of the same type, overwrites it and is overwritten by it. The state of the
 * source or of the group does not matter, as turning one on later creates no new pair. A pair that is already stored
 * is no error, so it does not stop an unrelated save.
 *
 * @param  array<int|string,mixed> $groups  Stored groups of one type (installedpackages/<type>/config).
 * @param  int|string $rowid                 Key of the group being saved; a new group's is not in $groups.
 * @param  string $name                      Its submitted Name.
 * @param  bool $has_custom                  Whether it is submitted with a Custom List.
 * @param  list<string> $headers             Its submitted Headers.
 * @return list<string>                      One message per new pair.
 */
function pfb_custom_list_header_errors(array $groups, int|string $rowid, string $name, bool $has_custom, array $headers): array
{
	$pairs = static function (array $groups): array {
		$owners = $pairs = [];
		foreach ($groups as $key => $group) {
			if ($group['custom']) {
				$owners["{$group['name']}_custom"][$key] = $group['name'];
			}
		}
		foreach ($groups as $key => $group) {
			foreach ($group['headers'] as $header) {
				foreach ($owners[$header] ?? [] as $owner_key => $owner) {
					$pairs["{$key}|{$header}|{$owner_key}"] = "The Header '{$header}' of the group '{$group['name']}' and the Custom List of the group '{$owner}' would use the same files. "
						. "Change that Header, or rename the group '{$owner}' or remove its Custom List.";
				}
			}
		}
		return $pairs;
	};

	// Names as an update writes them to disk (pfb_normalize_row_header()).
	$strip = static fn(mixed $text): string => preg_replace('/\W/', '', is_scalar($text) ? (string) $text : '');
	$before = [];
	foreach ($groups as $key => $group) {
		$rows = is_array($group['row'] ?? NULL) ? $group['row'] : [];
		$before[$key] = [
			'name'    => $strip($group['aliasname'] ?? ''),
			'custom'  => !empty($group['custom']),
			'headers' => array_map(static fn(mixed $row): string => $strip($row['header'] ?? ''), $rows),
		];
	}
	$after = [$rowid => ['name' => $strip($name), 'custom' => $has_custom, 'headers' => array_map($strip, $headers)]] + $before;

	return array_values(array_diff_key($pairs($after), $pairs($before)));
}

/**
 * pfb_same_header_file_errors — a source Header that another group already uses for a different URL or Format
 * (issue #6253). DNSBL writes that list to one file named by the Header. An IP list's file is the Header
 * plus the family, in the folder of the group's action; invert source/destination uses the native folder instead.
 * The same URL and Format are one list. A pair that is already stored is not an error.
 *
 * @param  array<int|string,mixed> $groups  Stored groups of one type.
 * @param  int|string $rowid                 Key of the group being saved.
 * @param  list<array<string,mixed>> $rows   Its submitted sources (header, url, format, state).
 * @return list<string>                      One message per new pair. Each message names both groups.
 */
function pfb_same_header_file_errors(array $groups, int|string $rowid, string $name, string $action, bool $invert, string $family, array $rows): array
{
	// Disabled has no folder, so two disabled groups do not share a file until a save gives them one.
	$folder = static function (string $action, bool $invert): string {
		$place = match ($action) {
			'Deny_Both', 'Deny_Inbound', 'Deny_Outbound', 'Alias_Deny' => 'deny',
			'Permit_Both', 'Permit_Inbound', 'Permit_Outbound', 'Alias_Permit' => 'permit',
			'Match_Both', 'Match_Inbound', 'Match_Outbound', 'Alias_Match' => 'match',
			'Alias_Native' => 'native',
			'unbound' => 'dns',
			default => '',
		};
		if ($place !== '' && $place !== 'dns' && $invert) {
			return 'native';
		}
		return $place;
	};
	$pairs = static function (array $groups) use ($folder, $family): array {
		$found = $out = [];
		foreach ($groups as $key => $group) {
			$place = $folder((string) ($group['action'] ?? ''), !empty($group['invert']));
			if ($place === '') {
				continue;
			}
			foreach ($group['rows'] as $row) {
				if ($row['header'] === '') {
					continue;
				}
				$found[$place . '|' . $family . '|' . $row['header']][] = $row + ['key' => $key, 'name' => $group['name']];
			}
		}
		foreach ($found as $entries) {
			$count = count($entries);
			for ($left = 0; $left < $count; $left++) {
				for ($right = $left + 1; $right < $count; $right++) {
					$one = $entries[$left];
					$two = $entries[$right];
					if ((string) $one['key'] === (string) $two['key'] || ($one['url'] === $two['url'] && $one['format'] === $two['format'])) {
						continue;
					}
					if ((string) $one['key'] > (string) $two['key']) {
						[$one, $two] = [$two, $one];
					}
					$out["{$one['key']}|{$two['key']}|{$one['header']}"] = "The Header '{$one['header']}' of the group '{$one['name']}' and the group '{$two['name']}' would use the same files. "
						. 'Change one of those Headers, or give both sources the same URL and Format.';
				}
			}
		}
		return $out;
	};

	$strip = static fn(mixed $text): string => preg_replace('/\W/', '', is_scalar($text) ? (string) $text : '');
	$listed = static function (array $rows) use ($strip): array {
		$out = [];
		foreach ($rows as $row) {
			// A source that is off writes no file. Turning it on is a save, which checks it.
			if (!is_array($row) || ($row['state'] ?? '') === 'Disabled') {
				continue;
			}
			$url    = is_scalar($row['url'] ?? NULL) ? (string) $row['url'] : '';
			$format = is_scalar($row['format'] ?? NULL) ? (string) $row['format'] : '';
			// The page stores the text of an ASN source encoded.
			$out[] = ['header' => $strip($row['header'] ?? ''), 'url' => $format === 'asn' ? html_entity_decode($url) : $url, 'format' => $format];
		}
		return $out;
	};
	$before = [];
	foreach ($groups as $key => $group) {
		if (!is_array($group)) {
			continue;
		}
		$before[$key] = [
			'name'   => $strip($group['aliasname'] ?? ''),
			'action' => is_scalar($group['action'] ?? NULL) ? (string) $group['action'] : '',
			'invert' => pfb_dnsbl_toggle_enabled($group['autoaddrnot_in'] ?? '') || pfb_dnsbl_toggle_enabled($group['autoaddrnot_out'] ?? ''),
			'rows'   => $listed(is_array($group['row'] ?? NULL) ? $group['row'] : []),
		];
	}
	$after = [$rowid => [
		'name'   => $strip($name),
		'action' => $action,
		'invert' => $invert,
		'rows'   => $listed($rows),
	]] + $before;

	return array_values(array_diff_key($pairs($after), $pairs($before)));
}

/**
 * pfb_custom_list_entry_errors — what pfb_custom_list_header_errors() returns for the stored group $rowid saved with a
 * Custom List, its name and Headers unchanged: the Alerts page adds entries to a Custom List itself (issue #5519).
 *
 * @param  array<int|string,mixed> $groups  Stored groups of one type (installedpackages/<type>/config).
 * @param  int|string $rowid                 Key of the group that receives the entry.
 * @return list<string>                      One message per new pair; none for a group that is not stored or whose
 *                                           Custom List is stored already.
 */
function pfb_custom_list_entry_errors(array $groups, int|string $rowid): array
{
	$group = $groups[$rowid] ?? NULL;
	if (!is_array($group)) {
		return [];
	}
	$rows = is_array($group['row'] ?? NULL) ? $group['row'] : [];
	$headers = array_map(static fn(mixed $row): string => is_array($row) && is_scalar($row['header'] ?? NULL) ? (string) $row['header'] : '', $rows);
	return pfb_custom_list_header_errors($groups, $rowid, is_scalar($group['aliasname'] ?? NULL) ? (string) $group['aliasname'] : '', TRUE, array_values($headers));
}

/**
 * pfb_normalize_row_header — apply the SAME \W-strip sync_package_pfblockerng()
 * persists onto a stored list-row Header, then judge the RESULT against
 * pfb_header_reserved_error() (issue #1270): a Header arriving via config
 * import/HA-sync (never through the GUI) can normalise onto a reserved name
 * with no save-time check ever having run.
 *
 * @param  string $header  Raw (possibly punctuated) stored Header.
 * @return array{header: string, changed: bool, reserved_error: string}
 */
function pfb_normalize_row_header(string $header): array
{
	$normalized = preg_replace('/\W/', '', $header);
	return [
		'header'         => $normalized,
		'changed'        => $normalized !== $header,
		'reserved_error' => pfb_header_reserved_error($normalized),
	];
}

/**
 * pfb_reserved_header_skip_active — TRUE iff a list-row Header collides with a
 * reserved package-owned name (issue #1270) and the row is NOT the package's
 * own synthesized entry for that name. sync_package_pfblockerng() reads
 * config independently in more than one loop (the download loop and the
 * alias/firewall-rule loop, besides the header-normalize loop); each must
 * refuse the same collision, so the check is one shared, directly-callable
 * predicate rather than re-inlined per loop.
 *
 * @param  bool   $is_reserved_owner  TRUE for the loop's OWN synthesized
 *                                     DNSBLIP row (its `isset($list['dnsblip'])`
 *                                     marker) — exempt from its own guard.
 * @param  string $header             The row's raw Header value.
 */
function pfb_reserved_header_skip_active(bool $is_reserved_owner, string $header): bool
{
	return !$is_reserved_owner && pfb_header_reserved_error($header) !== '';
}

// ---------------------------------------------------------------------------
// ADR-38: pure key=value syslog event formatters (pfb_syslog_format_ip() etc.) — the fixed
// key order, empty-value omission rules, and quoting/escaping are specified in
// legacy/ADRs/ADR_38_System_Log_Integration/ and pinned by tests/php/SyslogFormatTest.php.
// PURE — no globals, no I/O, no config reads.
// ---------------------------------------------------------------------------

/**
 * pfb_syslog_escape — escape a single value for syslog key=value emission:
 * strip newlines, then quote if needed. Shared by pfb_syslog_format_ip() and
 * pfb_syslog_format_dnsbl() (ADR-38).
 *
 * @param string $v  Raw value.
 * @return string    Escaped/quoted value.
 */
function pfb_syslog_escape(string $v): string
{
	// Strip embedded newlines to keep the message single-line.
	$v = str_replace(["\r\n", "\r", "\n"], ' ', $v);
	// Quote if the value contains space, '=', or '"'.
	if (strpos($v, ' ') !== FALSE || strpos($v, '=') !== FALSE || strpos($v, '"') !== FALSE) {
		$v = '"' . str_replace('"', '\\"', $v) . '"';
	}
	return $v;
}

/**
 * pfb_syslog_format_ip — format an IP security event as a key=value string.
 *
 * @param array<string,string> $fields  Associative array of event fields.
 *                                      Keys: act, dir, if, proto, src, dst,
 *                                      sport, dport, ipver, geoip, alias,
 *                                      feed, host, asn.
 * @return string  Space-separated "k=v ..." body; never multi-line.
 */
function pfb_syslog_format_ip(array $fields): string
{
	// Sentinels treated as "absent" for optional fields.
	static $absent_sentinels = ['', 'Unknown', 'Unk', 'null'];

	$parts = [];

	// Required fields — always emitted. Cast to string: a caller may pass a
	// non-string scalar (e.g. FALSE), and pfb_syslog_escape()'s string param
	// would silently coerce it at the call boundary anyway — cast here too
	// for uniformity with the optional-field sites below.
	$parts[] = 'act='   . pfb_syslog_escape((string) ($fields['act'] ?? ''));
	$parts[] = 'dir='   . pfb_syslog_escape((string) ($fields['dir'] ?? ''));
	$parts[] = 'if='    . pfb_syslog_escape((string) ($fields['if'] ?? ''));
	$parts[] = 'proto=' . pfb_syslog_escape((string) ($fields['proto'] ?? ''));
	$parts[] = 'src='   . pfb_syslog_escape((string) ($fields['src'] ?? ''));
	$parts[] = 'dst='   . pfb_syslog_escape((string) ($fields['dst'] ?? ''));

	// Optional integer-ish fields — omit when empty. Cast BEFORE the '' check
	// so a non-string scalar (e.g. FALSE) compares/escapes as its coerced
	// string form, not its raw type.
	$sport = (string) ($fields['sport'] ?? '');
	if ($sport !== '') {
		$parts[] = 'sport=' . pfb_syslog_escape($sport);
	}
	$dport = (string) ($fields['dport'] ?? '');
	if ($dport !== '') {
		$parts[] = 'dport=' . pfb_syslog_escape($dport);
	}

	// Required IP version.
	$parts[] = 'ipver=' . pfb_syslog_escape((string) ($fields['ipver'] ?? ''));

	// Optional enrichment fields — omit when empty or a known absent-sentinel.
	// Cast BEFORE the in_array() sentinel check: a non-string scalar (e.g.
	// FALSE) must coerce to '' first so it matches the '' sentinel, exactly
	// as the retired $get() closure's `: string` return type did.
	foreach (['geoip', 'alias', 'feed', 'host', 'asn'] as $key) {
		$val = (string) ($fields[$key] ?? '');
		if (!in_array($val, $absent_sentinels, TRUE)) {
			$parts[] = $key . '=' . pfb_syslog_escape($val);
		}
	}

	return implode(' ', $parts);
}

// ---------------------------------------------------------------------------
// ADR-38 Amendment 1 — DNSBL syslog + unified.log formatters. pfb_syslog_format_dnsbl()
// (PHP port of the retired Python syslog_format_dnsbl()) formats a DNSBL block event as
// key=value; fixed order act qname qip qtype [group] [feed] btype eval (group/feed omitted
// when ''); escaping matches pfb_syslog_format_ip. pfb_unified_format_ip/_dnsreply
// render comma-joined unified.log rows; Amendment 4 keeps the DNSBL formatter as a
// pure schema oracle while production preserves the Python writer's RFC4180 bytes.
// All four are PURE — no globals, no I/O, no config reads.
// ---------------------------------------------------------------------------

/**
 * pfb_syslog_format_dnsbl — format a DNSBL block event as a key=value string.
 *
 * PHP port of the retired Python syslog_format_dnsbl().  The escaping rule is
 * identical to pfb_syslog_format_ip: values containing a space, '=', or '"'
 * are double-quoted; internal '"' chars are backslash-escaped; newlines are
 * replaced with a space.
 *
 * Fixed key order: act qname qip qtype [group] [feed] btype eval.
 * group/feed are omitted entirely when their value is ''.
 *
 * @param array<string,string> $fields  Keys: q_name, q_ip, q_type, group,
 *                                      feed, b_type, b_eval.  Missing => ''.
 * @return string  Space-separated "k=v ..." body; never multi-line.
 */
function pfb_syslog_format_dnsbl(array $fields): string
{
	// Cast every extraction to string: a caller may pass a non-string scalar
	// (e.g. FALSE), and the '' emptiness check below must see its coerced
	// string form — exactly as the retired $get() closure's `: string`
	// return type did.
	$parts   = [];
	$parts[] = 'act=dnsbl';
	$parts[] = 'qname='  . pfb_syslog_escape((string) ($fields['q_name'] ?? ''));
	$parts[] = 'qip='    . pfb_syslog_escape((string) ($fields['q_ip'] ?? ''));
	$parts[] = 'qtype='  . pfb_syslog_escape((string) ($fields['q_type'] ?? ''));

	// Optional fields — omit the token entirely when the value is ''.
	$group = (string) ($fields['group'] ?? '');
	if ($group !== '') {
		$parts[] = 'group=' . pfb_syslog_escape($group);
	}
	$feed = (string) ($fields['feed'] ?? '');
	if ($feed !== '') {
		$parts[] = 'feed=' . pfb_syslog_escape($feed);
	}

	$parts[] = 'btype=' . pfb_syslog_escape((string) ($fields['b_type'] ?? ''));
	$parts[] = 'eval='  . pfb_syslog_escape((string) ($fields['b_eval'] ?? ''));
	if (array_key_exists('transport', $fields)) {
		$parts[] = 'transport=' . pfb_dns_transport($fields['transport']);
	}
	$listener = pfb_dns_canonical_ip($fields['listener_ip'] ?? '');
	if ($listener !== NULL) {
		$parts[] = 'listener_ip=' . pfb_syslog_escape($listener);
		$interface = $fields['listener_interface'] ?? '';
		if ($interface !== '' && pfb_dns_listener_label_valid($interface)) {
			// ASCII JSON preserves UTF-8 through FreeBSD syslogd's byte-oriented C1 escaping.
			$parts[] = 'listener_interface=' . json_encode($interface, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
		}
	}

	return implode(' ', $parts);
}

/**
 * pfb_unified_format_ip — render an IP unified.log row as a comma-joined string.
 *
 * Owns the column schema for IP rows in unified.log.  Raw passthrough — no
 * escaping applied; the caller appends "\n".
 *
 * @param array<string,string> $fields  Keys (in column order): l_type, log,
 *                                      details, dup.  Missing => ''.
 * @return string  Comma-joined, no trailing newline.
 */
function pfb_unified_format_ip(array $fields): string
{
	return implode(',', [
		$fields['l_type']   ?? '',
		$fields['log']      ?? '',
		$fields['details']  ?? '',
		$fields['dup']      ?? '',
	]);
}

/** Canonical client transport only; never infer it from an upstream resolver. */
function pfb_dns_transport(mixed $value): string
{
	return is_string($value) && in_array($value, ['TCP', 'UDP', 'DoT', 'DoH', 'DoQ'], TRUE) ? $value : 'Unknown';
}

/**
 * The inet_ntop() text of a valid, specific IP address; NULL for anything else, the IPv4-mapped unspecified ::ffff:0.0.0.0 included
 * (Reports and the gateway unmap it to 0.0.0.0). A NUL byte is refused first: inet_pton() throws on it, and `@` does not stop that.
 */
function pfb_dns_canonical_ip(mixed $ip): ?string
{
	$packed = is_string($ip) && !str_contains($ip, "\0") ? @inet_pton($ip) : FALSE;
	return $packed === FALSE || trim($packed, "\0") === '' || $packed === str_repeat("\0", 10) . "\xff\xff\0\0\0\0" ? NULL : (string) inet_ntop($packed);
}

/**
 * TRUE for a listener description safe to log, store and send: valid UTF-8 (preg_match() is FALSE on invalid UTF-8) with no control,
 * format, line- or paragraph-separator character.
 *
 * @phpstan-assert-if-true string $label
 */
function pfb_dns_listener_label_valid(mixed $label): bool
{
	return is_string($label) && preg_match('/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u', $label) === 0;
}

/**
 * pfb_unified_format_dnsbl — render plain DNSBL fields as a comma-joined string.
 *
 * Retained as the pure 11-column schema/compatibility oracle. ADR-38 Amendment 4:
 * the production daemon preserves the Python writer's RFC4180 row bytes instead,
 * because this formatter deliberately applies no escaping.
 *
 * Column order: l_type, datetime, q_name, q_ip, p_type, b_type, group,
 *               b_eval, feed, dup, q_type.
 *
 * @param array<string,string> $fields  Keys matching the column names above.
 *                                      Missing => ''.
 * @return string  Comma-joined, no trailing newline.
 */
function pfb_unified_format_dnsbl(array $fields): string
{
	return implode(',', [
		$fields['l_type']    ?? '',
		$fields['datetime']  ?? '',
		$fields['q_name']    ?? '',
		$fields['q_ip']      ?? '',
		$fields['p_type']    ?? '',
		$fields['b_type']    ?? '',
		$fields['group']     ?? '',
		$fields['b_eval']    ?? '',
		$fields['feed']      ?? '',
		$fields['dup']       ?? '',
		$fields['q_type']    ?? '',
	]);
}

// ---------------------------------------------------------------------------
// issue #1369 (ADR-38 Amendment 3) -- ASN CSV-column helpers. The internal
// pipe-delimited ASN blob (mmdblookup output flattened by pfblockerng.sh's
// iptoasn(), e.g. "|ASN:  AS50360 | domain:  4vendeta.com | name:  Tamatiya
// EOOD |") stays the wire/cache format for iptoasn()/asncache.asn/the syslog
// asn= value -- these two helpers are the ONLY place that blob is decoded
// into the three plain CSV columns (asn, asn_domain, asn_name) the IP log
// writer now emits, replacing the single blob field in ip_block/permit/
// match.log + unified.log. PURE -- no globals; pfb_asn_csv_fields()'s only
// I/O is an in-memory stream.
// ---------------------------------------------------------------------------

/**
 * pfb_asn_blob_split — split the internal ASN blob into its three labelled
 * parts. The blob is either a bare state literal ('null' when ASN reporting
 * was off at write time, 'Unknown' when the lookup found nothing, or empty)
 * or the pipe-delimited "label:  value" shape above: split on '|' into
 * segments, each segment split at its FIRST ':' into label/value. A blob
 * with no '|' or no ':' (unrecognised shape) is treated as a bare ASN state
 * literal, verbatim.
 *
 * @param string $blob Raw internal ASN value ($asn as pfb_daemon_filterlog builds it).
 * @return array{asn: string, domain: string, name: string}
 */
function pfb_asn_blob_split(string $blob): array
{
	$blob = trim($blob);

	if ($blob === '' || strpos($blob, '|') === FALSE || strpos($blob, ':') === FALSE) {
		return ['asn' => ($blob === '' ? 'Unknown' : $blob), 'domain' => '', 'name' => ''];
	}

	$parts = ['asn' => '', 'domain' => '', 'name' => ''];
	foreach (explode('|', $blob) as $segment) {
		$segment = trim($segment);
		if ($segment === '') {
			continue;
		}
		$colon = strpos($segment, ':');
		if ($colon === FALSE) {
			continue;
		}
		$label = strtolower(trim(substr($segment, 0, $colon)));
		$value = trim(substr($segment, $colon + 1));
		if (array_key_exists($label, $parts) && $value !== '') {
			$parts[$label] = $value;
		}
	}

	if ($parts['asn'] === '') {
		$parts['asn'] = 'Unknown';
	}

	return $parts;
}

/**
 * pfb_asn_csv_fields — render the 3 new ASN CSV columns (asn, asn_domain,
 * asn_name) from the internal blob (pfb_asn_blob_split()), CSV-escaped via
 * native fputcsv() with an explicit empty escape argument -- RFC4180
 * double-quote doubling, never PHP's default backslash-escape quirk -- so a
 * comma/quote/colon/Unicode value in the domain or organisation name
 * round-trips through fgetcsv() with no bespoke escaping. CR/LF is
 * normalized to a single space FIRST so the written row always stays one
 * physical line (reverse-tail readers rely on this).
 *
 * @param string $blob Raw internal ASN blob/state.
 * @return string Three comma-joined, CSV-escaped fields (no trailing newline).
 */
function pfb_asn_csv_fields(string $blob): string
{
	$split = pfb_asn_blob_split($blob);

	$row = array_map(
		static function (string $v): string {
			return str_replace(["\r\n", "\r", "\n"], ' ', $v);
		},
		[$split['asn'], $split['domain'], $split['name']]
	);

	$fh = fopen('php://temp', 'r+');
	fputcsv($fh, $row, ',', '"', '');
	rewind($fh);
	$line = (string) stream_get_contents($fh);
	fclose($fh);

	return rtrim($line, "\r\n");
}

/**
 * pfb_csv_field — one CSV field under the same issue-#1369 contract
 * pfb_asn_csv_fields() writes (fputcsv semantics, explicit empty escape,
 * CR/LF normalized to spaces): quoted ONLY when the value needs it, so
 * well-formed values serialize byte-identically to the bare join they
 * replace. issue #1784: admin-authored descr/hostname values reach the
 * comma-joined alert $details line unfiltered; quoting at the join is the
 * single guard (every reader is already fgetcsv-quote-aware).
 */
function pfb_csv_field(string $value): string
{
	$value = str_replace(["\r\n", "\r", "\n"], ' ', $value);
	if (strpbrk($value, ",\"") === FALSE) {
		return $value;
	}
	return '"' . str_replace('"', '""', $value) . '"';
}

/**
 * Aggregate enabled DNS statistics in one CSV scan; count is physical log lines.
 * With $since ('Y-m-d H:i:s', #3773) reading starts at pfb_log_window_offset() and only records with an ISO date field
 * at or after $since are aggregated or counted; NULL reads every record. The 'dnsblgpblock' category counts the group
 * of each block (#5164): IDN alerts (a b_type starting "Homoglyph_Alert") and rows without a group are not counted.
 * A table holding more than 10002 distinct values keeps the 10002 it lists first; 'distinct' (present only when a
 * table was cut) maps each cut table to the number of distinct values it held. With $since, a log
 * trimmed during the scan is read again, once.
 */
function pfb_dns_stats(string $path, array $stat_info, string $unknown, ?string $since = NULL, bool $again = TRUE): array
{
	$stats = array_fill_keys(array_keys($stat_info), []);
	// Each table counts a value under a digest keyed per call, never under the logged string, so the count cost does
	// not depend on the logged strings: 'ids' maps the digest to the frequency, in the order the values were first seen, and the
	// values themselves are kept in that order 1024 to a string ('chunks', with their end offsets packed in 'ends'),
	// the newest in 'pending'. That holds a value in fewer bytes than a key of a string-keyed table does. Each table
	// then returns at most $max_buckets values: the largest "Max table entries" (10,000) lists 10,001 and one more
	// shows the cut.
	$max_buckets = 10002;
	$tables = array_fill_keys(array_keys($stat_info), ['ids' => [], 'chunks' => [], 'ends' => [], 'pending' => []]);
	$seed = random_int(0, PHP_INT_MAX);
	$add = static function (string $type, string $value, int $frequency) use (&$tables, $seed): void {
		$table = &$tables[$type];
		$id = unpack('q', hash('xxh64', $value, TRUE, ['seed' => $seed]))[1];
		if (isset($table['ids'][$id])) {
			$table['ids'][$id] += $frequency;
			return;
		}
		$table['ids'][$id] = $frequency;
		$table['pending'][] = $value;
		if (count($table['pending']) === 1024) {
			$end = 0;
			$ends = '';
			foreach ($table['pending'] as $pending) {
				$end += strlen($pending);
				$ends .= pack('V', $end);
			}
			$table['chunks'][] = implode('', $table['pending']);
			$table['ends'][] = $ends;
			$table['pending'] = [];
		}
	};
	// Yields value => frequency for every value counted at least $least times, in the order the values were first seen.
	$each = static function (array $table, int $least = 1): iterable {
		$chunk = -1;
		$index = 1024;
		$ends = NULL;
		foreach ($table['ids'] as $frequency) {
			if ($index === 1024) {
				$chunk++;
				$index = 0;
				$ends = isset($table['chunks'][$chunk]) ? unpack('V*', $table['ends'][$chunk]) : NULL;
			}
			if ($frequency >= $least) {
				if ($ends === NULL) {
					yield $table['pending'][$index] => $frequency;
				} else {
					$start = $index === 0 ? 0 : $ends[$index];
					yield substr($table['chunks'][$chunk], $start, $ends[$index + 1] - $start) => $frequency;
				}
			}
			$index++;
		}
	};
	$chart = [];
	$total = 0;
	$tld_levels = ['dnsbltld' => 1, 'replytld' => 1, 'replytld2' => 2, 'replytld3' => 3];
	$tld_depths = array_intersect_key($stat_info, $tld_levels);
	$tld_column = $tld_depths ? (int) ($stat_info[array_key_first($tld_depths)] - 1) : 0;
	foreach ($tld_depths as $type => &$depth) {
		$depth = $tld_levels[$type];
	}
	unset($depth);
	arsort($tld_depths, SORT_NUMERIC);
	$scan_info = array_diff_key($stat_info, $tld_depths);
	$groups = [];
	$composites = [];
	$date_types = ['dnsbldate', 'replydate', 'dnsbldatehr', 'dnsbldatehrmin', 'dnsblchart', 'replychart'];
	$date_selected = array_keys(array_intersect_key($scan_info, array_flip($date_types)));
	foreach ($scan_info as $type => $column) {
		if (in_array($type, $date_types, TRUE)) {
			$groups[1] ??= [];
		} elseif (in_array($type, ['dnsbldomain', 'dnsblevald', 'replysrcipd', 'dnsblgpblock'], TRUE)) {
			$composites[$type] = $column - 1;
		} else {
			$groups[$column - 1][] = $type;
		}
	}
	if ($tld_depths) {
		$groups[$tld_column] ??= [];
	}
	$columns = array_keys($groups);
	$defaults = array_fill_keys($columns, '');
	$max_column = $columns ? max($columns) : -1;
	$negative_column = $columns && min($columns) < 0;
	$batch = [];
	$batch_bytes = 0;
	$flush = static function () use (&$batch, &$batch_bytes, $add, &$chart, $groups, $composites, $tld_depths, $tld_column, $date_selected): void {
		foreach ($groups as $column => $types) {
			foreach (array_count_values(array_column($batch, $column)) as $raw => $frequency) {
				$raw = (string) $raw;
				if ($column === 1 && $date_selected && preg_match('/^[0-9]{4}-/', $raw) === 1) {
					$date_parts = explode(':', $raw, 3);
					$hour = $date_parts[0];
					$date = explode(' ', $raw, 2)[0];
					foreach ($date_selected as $type) {
						if ($type === 'dnsblchart' || $type === 'replychart') {
							$chart[$hour] = ($chart[$hour] ?? 0) + $frequency;
							continue;
						}
						$value = $hour;
						if ($type === 'dnsbldate' || $type === 'replydate') {
							$value = $date;
						} elseif ($type === 'dnsbldatehrmin' && isset($date_parts[1])) {
							$value .= ':' . $date_parts[1];
						}
						$value = trim($value);
						if ($value === '-' || $value === '+' || str_ends_with($value, ' -') || str_ends_with($value, ' +')) {
							continue;
						}
						$add($type, $value, $frequency);
					}
				}
				foreach ($types as $type) {
					$value = $raw;
					if ($type === 'dnsblagent') {
						$agent_parts = explode('|', $raw, 4);
						$value = count($agent_parts) === 1 ? $raw : ($agent_parts[2] ?? '');
					}
					$value = trim($value);
					if ($value === '-' || $value === '+' || str_ends_with($value, ' -') || str_ends_with($value, ' +')) {
						continue;
					}
					$add($type, $value, $frequency);
				}
				if ($tld_depths && $column === $tld_column) {
					$domain_parts = explode('.', $raw);
					$label_count = count($domain_parts);
					if ($label_count >= 2) {
						foreach ($tld_depths as $type => $depth) {
							if ($label_count < $depth) {
								continue;
							}
							$value = trim(implode('.', array_slice($domain_parts, -$depth)));
							if ($value !== '-' && $value !== '+' && !str_ends_with($value, ' -') && !str_ends_with($value, ' +')) {
								$add($type, $value, $frequency);
							}
							break;
						}
					}
				}
			}
		}
		foreach ($composites as $type => $column) {
			$values = [];
			foreach ($batch as $fields) {
				$value = $fields[$column] ?? '';
				if ($type === 'dnsblgpblock') {
					if (!str_starts_with($fields[5] ?? '', 'Homoglyph_Alert') && trim($value) !== '') {
						$values[] = $value;
					}
					continue;
				}
				$values[] = $type === 'dnsblevald' ? ($fields[5] ?? '') . ',' . $value
					: $value . ',' . ($fields[$type === 'replysrcipd' ? 7 : 5] ?? '');
			}
			foreach (array_count_values($values) as $value => $frequency) {
				if ($type === 'dnsblevald' && !str_contains($value, 'TLD')) {
					continue;
				}
				$value = trim($value);
				// The duplicate-row marker test is for keys built from two columns; a group key is the group alone.
				if ($type !== 'dnsblgpblock'
				    && ($value === '-' || $value === '+' || str_ends_with($value, ' -') || str_ends_with($value, ' +'))) {
					continue;
				}
				$add($type, $value, $frequency);
			}
		}
		$batch = [];
		$batch_bytes = 0;
	};
	$handle = $stat_info ? @fopen($path, 'r') : FALSE;
	if ($handle !== FALSE) {
		$size = 0;
		if ($since !== NULL) {
			$size = pfb_log_untrimmed_size($handle);
			fseek($handle, pfb_log_window_offset($path, 1, $since));
		}
		while (($line = fgets($handle)) !== FALSE) {
			// Quoted records may span physical lines; let the native CSV reader frame them.
			if (str_contains($line, '"')) {
				$next_line = ftell($handle);
				fseek($handle, -strlen($line), SEEK_CUR);
				$fields = fgetcsv($handle, 0, ',', '"', '');
				if ($fields === FALSE) {
					break;
				}
				$lines = 1;
				// Count raw line boundaries even when EOF leaves a quoted field open.
				$record_end = ftell($handle);
				if ($next_line < $record_end) {
					fseek($handle, $next_line);
					while (ftell($handle) < $record_end && fgets($handle) !== FALSE) {
						$lines++;
					}
				}
			} else {
				$fields = explode(',', rtrim($line, "\r\n"));
				$lines = 1;
			}
			if ($since !== NULL) {
				$date = $fields[1] ?? '';
				if (preg_match('/^[0-9]{4}-/', $date) !== 1 || $date < $since) {
					continue;
				}
			}
			$total += $lines;
			$record_bytes = str_contains($line, '"') ? $record_end - $next_line + strlen($line) : strlen($line);
			if ($negative_column || count($fields) <= $max_column) {
				$fields += $defaults;
			}
			$batch[] = $fields;
			$batch_bytes += $record_bytes;
			if (count($batch) >= 1024 || $batch_bytes >= 524288) {
				$flush();
			}
		}
		if ($batch) {
			$flush();
		}
		$trimmed = $again && (fstat($handle)['size'] ?? $size) < $size;
		fclose($handle);
		if ($trimmed) {
			$tables = [];
			return pfb_dns_stats($path, $stat_info, $unknown, $since, FALSE);
		}
	}
	// Derive shallower selected levels from distinct suffixes, not every log row.
	$previous_type = NULL;
	foreach ($tld_depths as $type => $depth) {
		if ($previous_type !== NULL) {
			foreach ($each($tables[$previous_type]) as $label => $frequency) {
				$value = trim(implode('.', array_slice(explode('.', (string) $label), -$depth)));
				if ($value === '-' || $value === '+' || str_ends_with($value, ' -') || str_ends_with($value, ' +')) {
					continue;
				}
				$add($type, $value, $frequency);
			}
		}
		$previous_type = $type;
	}
	$distinct = [];
	foreach (array_keys($tables) as $type) {
		$table = $tables[$type];
		unset($tables[$type]);
		$held = count($table['ids']);
		// The rows below list empty values under $unknown, added to any value logged as $unknown. A cut ranks that one
		// row as the whole table does: under the empty value, which sorts after every other value its count ties with.
		$empty = unpack('q', hash('xxh64', '', TRUE, ['seed' => $seed]))[1];
		$named = unpack('q', hash('xxh64', $unknown, TRUE, ['seed' => $seed]))[1];
		if (isset($table['ids'][$empty], $table['ids'][$named]) && $held > $max_buckets) {
			$table['ids'][$empty] += $table['ids'][$named];
			$table['ids'][$named] = 0;
			$held--;
		}
		if ($held <= $max_buckets) {
			foreach ($each($table) as $value => $frequency) {
				$stats[$type][$value] = $frequency;
			}
			continue;
		}
		// Keep the values listed first: the most frequent, ties broken by the value in descending string order. Every
		// value above the threshold frequency is kept, and the rest are the highest values counted at the threshold,
		// picked through a list that never holds more than $room + 4096 of them.
		$distinct[$type] = $held;
		$room = $max_buckets;
		$tiers = array_count_values($table['ids']);
		unset($tiers[0]);
		krsort($tiers, SORT_NUMERIC);
		foreach ($tiers as $threshold => $at_threshold) {
			if ($at_threshold >= $room) {
				break;
			}
			$room -= $at_threshold;
		}
		$tier = [];
		$floor = NULL;
		foreach ($each($table, $threshold) as $value => $frequency) {
			$value = (string) $value;
			if ($frequency > $threshold) {
				$stats[$type][$value] = $frequency;
			} elseif ($floor === NULL || strcmp($value, $floor) > 0) {
				$tier[] = $value;
				if (count($tier) === $room + 4096) {
					rsort($tier, SORT_STRING);
					array_splice($tier, $room);
					$floor = $tier[$room - 1];
				}
			}
		}
		rsort($tier, SORT_STRING);
		foreach (array_slice($tier, 0, $room) as $value) {
			$stats[$type][$value] = $threshold;
		}
		unset($table, $tiers, $tier);
	}
	foreach ($stats as $type => &$buckets) {
		if ($type === 'dnsbldate' || $type === 'replydate') {
			krsort($buckets, SORT_STRING);
		} else {
			krsort($buckets, SORT_STRING);
			arsort($buckets, SORT_NUMERIC);
		}
		if (isset($buckets[''])) {
			$normalized = [];
			foreach ($buckets as $label => $count) {
				$label = $label === '' ? $unknown : $label;
				$normalized[$label] = ($normalized[$label] ?? 0) + $count;
			}
			arsort($normalized, SORT_NUMERIC);
			$buckets = $normalized;
		}
	}
	unset($buckets);
	ksort($chart, SORT_STRING);
	$result = ['stats' => $stats, 'count' => $total, 'chart' => $chart];
	if ($distinct) {
		$result['distinct'] = $distinct;
	}
	return $result;
}

/**
 * pfb_ip_log_row_schema_ok — exact field-count schema gate for a raw
 * (pre-timestamp-shift) IP feature-log row as delivered to convert_ip_log().
 * Only the current 23-field feature-row / 24-field Unified-row schema (see
 * legacy/ADRs/ADR_38_System_Log_Integration/ Amendment 3) is supported; ANY other
 * count -- including every pre-upgrade legacy (21-field feature / 22-field
 * Unified) row still on disk -- must be rejected BEFORE a single indexed
 * field access, so a short/garbage row never trips an "undefined array key"
 * notice downstream.
 *
 * $mode distinguishes 'Unified' (leading event-type field already stripped
 * by the caller, trailing duplicate marker still attached -- 23 raw fields)
 * from every other caller (duplicate marker already popped -- 22 raw fields).
 *
 * @param array<int,mixed> $fields Raw fgetcsv() row, before convert_ip_log()'s
 *                                 own timestamp-shift reorder.
 * @param string            $mode  'Unified' or 'non_unified'.
 * @return bool
 */
function pfb_ip_log_row_schema_ok(array $fields, string $mode): bool
{
	return count($fields) === ($mode === 'Unified' ? 23 : 22);
}

// ---------------------------------------------------------------------------
// ADR-38 — PHP syslog event emitter. pfb_syslog_event(string $body) emits ONE record with
// ident 'pfblockerng' at a FIXED facility (LOG_LOCAL6) and severity (LOG_INFO) — not
// user-configurable: the package <logging> PROGRAM-name filter routes events regardless of
// facility, and every event is the same informational-security class. Reads log_syslog FRESH
// on every call (no per-process cache) since the long-running pfb_filter daemon is the sole
// caller and the user can toggle it live; no-op when off (PfbToggle::Off / '').
// ---------------------------------------------------------------------------

/**
 * pfb_syslog_event — emit a single syslog record for one security event.
 *
 * Reads log_syslog FRESH from PfbConfig on every call. Fixed facility LOG_LOCAL6
 * and severity LOG_INFO. No-op when the toggle is off.
 *
 * TEST SEAM: when $GLOBALS['pfb_test_syslog_spy'] is set (to any non-null value),
 * the call is recorded in $GLOBALS['pfb_test_syslog_calls'] instead of hitting
 * the real built-ins. The legacy $GLOBALS['pfb_test_syslog_reset'] flag is
 * accepted but inert (there is no longer a cache to reset).
 *
 * @param  string $body  The key=value message body (output of pfb_syslog_format_ip()).
 * @return void
 */
function pfb_syslog_event(string $body): void
{
	// Legacy reset flag is a no-op now (no cache) — clear it so it cannot leak.
	unset($GLOBALS['pfb_test_syslog_reset']);

	// Fresh gate: read the current toggle on every call.
	if (PfbConfig::read('gen/log_syslog') !== PfbToggle::On) {
		return;
	}

	pfb_syslog_emit($body);
}


/**
 * pfb_syslog_emit — the raw pfblockerng-ident syslog emitter (issue #1769 B3).
 *
 * openlog('pfblockerng')/syslog/closelog is the ONLY mechanism that reaches
 * /var/log/pfblockerng_syslog.log: the syslog.d routing is program-based
 * (`!pfblockerng`), so a bare logger()/syslog() call without the ident lands
 * in NO file at all (probed live on CE 2.8 — not system.log either, since
 * user.info clears no selector there). Ungated — callers that need the
 * log_syslog toggle gate go through pfb_syslog_event().
 *
 * TEST SEAM: same spy as pfb_syslog_event() — when
 * $GLOBALS['pfb_test_syslog_spy'] is set, the call is recorded in
 * $GLOBALS['pfb_test_syslog_calls'] instead of hitting the real built-ins.
 */
function pfb_syslog_emit(string $body): void
{
	if (isset($GLOBALS['pfb_test_syslog_spy'])) {
		$GLOBALS['pfb_test_syslog_calls'][] = [
			'ident'    => 'pfblockerng',
			'facility' => LOG_LOCAL6,
			'severity' => LOG_INFO,
			'body'     => $body,
		];
		return;
	}

	openlog('pfblockerng', LOG_PID, LOG_LOCAL6);
	syslog(LOG_INFO, $body);
	closelog();
}

// issue #1780: bounded flock() acquire -- a wall-clock deadline AND an independent
// poll cap both bound the wait (a stalled/backward clock still terminates). ORs in
// LOCK_NB itself; never fclose()s -- the caller owns the handle.
//
// issue #1780: $timed_out distinguishes a genuine flock() error (would-block
// byref never reaches 1 -- not a contention signal at all) from a genuine
// deadline/poll-cap expiry, so a caller can log the correct one instead of a
// single ambiguous FALSE. Set TRUE ONLY when the wait genuinely expired; left
// FALSE on every other return (a real flock() error, or success).
function pfb_flock_bounded($fp, int $operation, float $timeout_s, ?bool &$timed_out = NULL): bool {
	$timed_out = FALSE;
	// Clamp before the poll-cap cast below: a budget whose /0.02 quotient overflows int
	// makes that cast warn and yield 0, collapsing the cap to 2 attempts (unbounding it).
	$wait_s = min(max($timeout_s, 0.0), 3600.0);
	$deadline = microtime(TRUE) + $wait_s;
	// Independent poll cap bounds the wait if the wall clock stalls or moves backward.
	$max_polls = (int) ceil($wait_s / 0.02) + 2;
	$polls = 0;
	$first_attempt = TRUE;
	do {
		$allow_expired_attempt = $first_attempt && $wait_s <= 0.0;
		$first_attempt = FALSE;
		if (!$allow_expired_attempt && microtime(TRUE) >= $deadline) {
			break;
		}
		$would_block = 0;
		if (@flock($fp, $operation | LOCK_NB, $would_block)) {
			if (!$allow_expired_attempt && microtime(TRUE) >= $deadline) {
				@flock($fp, LOCK_UN);
				break;
			}
			return TRUE;
		}
		if ($would_block !== 1) {
			// A real flock() error -- never a timeout/contention signal.
			return FALSE;
		}
		$polls++;
		$remaining_s = $deadline - microtime(TRUE);
		if ($polls >= $max_polls || $remaining_s <= 0.0) {
			break;
		}
		usleep((int) min(20000, ceil($remaining_s * 1000000)));
	} while (TRUE);

	$timed_out = TRUE;
	return FALSE;
}

// Open $path only when the name is a regular file (not a link, FIFO, directory or device)
// and the opened handle is that same file. The open does not wait: a name that is no regular
// file any more is left unused. Returns the handle, or FALSE.
function pfb_log_open_regular(string $path, string $mode = 'rn') {
	$before = @lstat($path);
	if ($before === FALSE || ($before['mode'] & 0170000) !== 0100000) {
		return FALSE;
	}
	$fh = @fopen($path, $mode);
	if ($fh === FALSE) {
		return FALSE;
	}
	$after = @fstat($fh);
	if ($after === FALSE || ($after['mode'] & 0170000) !== 0100000 ||
	    $after['ino'] !== $before['ino'] || $after['dev'] !== $before['dev']) {
		@fclose($fh);
		return FALSE;
	}
	return $fh;
}

// At most two tries, no pause. The second try is for a file renamed into place between the check and the open.
// @return resource|false
function pfb_open_plain(string $path) {
	$handle = FALSE;
	for ($try = 0; $try < 2; $try++) {
		clearstatcache(TRUE, $path);
		$handle = pfb_log_open_regular($path);
		if ($handle !== FALSE) {
			break;
		}
	}
	return $handle;
}

// Once in this process for the same path.
function pfb_file_refused(string $path, string $reason): void {
	static $told = array();
	if (isset($told[$path])) {
		return;
	}
	$told[$path] = TRUE;
	$message = "[ {$path} ] is not used: {$reason}";
	if (function_exists('pfb_logger')) {
		pfb_logger("\n" . $message, 2);
	} else {
		logger(LOG_ERR, $message, 'pfBlockerNG');
	}
}

// At most $max bytes. A second name, or a name replaced after the open, is still read.
// Longer than that is not used. A command-line run names it once; a page view does not.
function pfb_read_small(string $path, int $max): string|false {
	$handle = pfb_open_plain($path);
	if ($handle === FALSE) {
		return FALSE;
	}
	$content = @stream_get_contents($handle, $max + 1);
	@fclose($handle);
	if (!is_string($content) || strlen($content) > $max) {
		if (is_string($content) && PHP_SAPI === 'cli') {
			pfb_file_refused($path, "larger than {$max} bytes");
		}
		return FALSE;
	}
	return $content;
}

// Same digest as hash_file() for a plain file. FALSE when it cannot be opened.
function pfb_hash_plain(string $algo, string $path): string|false {
	$handle = pfb_open_plain($path);
	if ($handle === FALSE) {
		return FALSE;
	}
	$context = hash_init($algo);
	@hash_update_stream($context, $handle);
	fclose($handle);
	return hash_final($context);
}

// issue #5362: open a lock file as mode 0600, since any account that can open it can hold the lock. One an earlier
// version left readable is changed in place, never replaced: two processes could then hold two different files.
// Only a regular file is opened. Another process can make it between the look and the open: three tries.
// @return resource|false
function pfb_lock_open(string $path, string $mode = 'c') {
	$exec = str_contains($mode, 'e') ? 'e' : '';
	$umask = umask(0077);
	$handle = FALSE;
	for ($try = 0; $try < 3; $try++) {
		clearstatcache(TRUE, $path);
		if (!file_exists($path) && !is_link($path)) {
			$handle = @fopen($path, 'x' . $exec);
			if ($handle !== FALSE) {
				break;
			}
			continue;
		}
		$type = @filetype($path);
		if (is_string($type) && $type !== 'file') {
			umask($umask);
			pfb_file_refused($path, "not a regular file ({$type})");
			return FALSE;
		}
		$handle = pfb_log_open_regular($path, 'r+n' . $exec);
		if ($handle !== FALSE) {
			break;
		}
	}
	umask($umask);
	if ($handle === FALSE) {
		return FALSE;
	}
	// Corrected only when this handle is still the one at that path and has one name.
	$opened = fstat($handle);
	clearstatcache(TRUE, $path);
	$named = @lstat($path);
	if ($opened !== FALSE && $named !== FALSE && ($opened['mode'] & 0077) !== 0 &&
	    $opened['nlink'] === 1 && $opened['dev'] === $named['dev'] && $opened['ino'] === $named['ino']) {
		@chmod($path, 0600);
	}
	return $handle;
}

// ---------------------------------------------------------------------------
// ADR-43 — Due-ledger library: persisted per-job next-due ledger (pfb_due_ledger.json under
// $pfb['dbdir']) recording {last_run, next_due, jitter} so a tick decides what's due without
// per-job clock reads. Invariants (§2.C): absent/corrupt -> is_due TRUE (fail-safe, sole
// boot-stampede defence pending earlyshellcmd archival); next_due past -> TRUE, future ->
// FALSE; mark_ran sets next_due = now + interval + seeded_jitter(job, seed, max). Atomic
// writes (.tmp + LOCK_EX + rename); clock/seed INJECTABLE for PHPUnit determinism.
// Tests: tests/php/DueLedgerTest.php
// ---------------------------------------------------------------------------

/**
 * Return the first local quarter-hour occurrence strictly after a reference.
 *
 * The scan walks real instants, rather than constructing local timestamps, so
 * nonexistent spring-forward slots are skipped and repeated fall-back slots
 * remain observable.
 */
function pfb_schedule_next_occurrence(
	string $cadence,
	int    $weekday,
	int    $hour,
	int    $minute,
	int    $reference,
	DateTimeZone $timezone
): ?int {
	$valid_cadences = [
		'Never'    => 0,
		'01hour'   => 1,
		'02hours'  => 2,
		'03hours'  => 3,
		'04hours'  => 4,
		'06hours'  => 6,
		'08hours'  => 8,
		'12hours'  => 12,
		'EveryDay' => 0,
		'Weekly'   => 0,
	];
	if (!array_key_exists($cadence, $valid_cadences)) {
		throw new InvalidArgumentException('unsupported schedule cadence');
	}
	if ($weekday < 1 || $weekday > 7) {
		throw new InvalidArgumentException('schedule weekday must be 1..7');
	}
	if ($hour < 0 || $hour > 23) {
		throw new InvalidArgumentException('schedule hour must be 0..23');
	}
	if (!in_array($minute, [0, 15, 30, 45], TRUE)) {
		throw new InvalidArgumentException('schedule minute must be 0, 15, 30, or 45');
	}
	if ($cadence === 'Never') {
		return NULL;
	}

	$interval = max(1, $valid_cadences[$cadence]);
	$limit = $reference + (15 * 86400);
	$candidate = $reference + 1;
	$local = (new DateTimeImmutable('@' . $candidate))->setTimezone($timezone);
	$seconds_into_quarter = (((int) $local->format('i') % 15) * 60) + (int) $local->format('s');
	if ($seconds_into_quarter !== 0) {
		$candidate += 900 - $seconds_into_quarter;
	}
	// Historical timezone offsets can include seconds. Keep a bounded fallback for them.
	$alignment_limit = min($limit, $candidate + 900);
	while ($candidate <= $alignment_limit) {
		$local = (new DateTimeImmutable('@' . $candidate))->setTimezone($timezone);
		$parts = explode('/', $local->format('N/G/i/s'));
		if ($parts[3] === '00' && ((int) $parts[2] % 15) === 0) {
			break;
		}
		$candidate++;
	}
	while ($candidate <= $limit) {
		$local = (new DateTimeImmutable('@' . $candidate))->setTimezone($timezone);
		$parts = explode('/', $local->format('N/G/i/s'));
		$local_weekday = (int) $parts[0];
		$local_hour = (int) $parts[1];
		$local_minute = (int) $parts[2];
		$matches = match ($cadence) {
			'01hour' => $local_minute === $minute,
			'02hours', '03hours', '04hours', '06hours', '08hours', '12hours'
				=> $local_minute === $minute && (($local_hour - $hour) % $interval) === 0,
			'EveryDay' => $local_hour === $hour && $local_minute === $minute,
			'Weekly' => $local_weekday === $weekday && $local_hour === $hour && $local_minute === $minute,
			default => FALSE,
		};
		if ($matches) {
			return $candidate;
		}
		$candidate += 900;
	}
	return NULL;
}

/**
 * Select due feeds and the earliest future wake from normalized schedules.
 *
 * This is pure: callers provide all group state and both clock readings.
 */
function pfb_schedule_plan(
	array $groups,
	array $default_schedule,
	?int $since,
	int $now,
	DateTimeZone $timezone,
	?callable $next_occurrence = NULL
): array
{
	$next_occurrence ??= static fn (
		string $cadence,
		int $weekday,
		int $hour,
		int $minute,
		int $reference,
		DateTimeZone $zone
	): ?int => pfb_schedule_next_occurrence($cadence, $weekday, $hour, $minute, $reference, $zone);
	$validate_schedule = static function (mixed $schedule): void {
		if (!is_array($schedule)
			|| !array_key_exists('weekday', $schedule)
			|| !array_key_exists('hour', $schedule)
			|| !array_key_exists('minute', $schedule)
			|| !is_int($schedule['weekday'])
			|| !is_int($schedule['hour'])
			|| !is_int($schedule['minute'])
			|| $schedule['weekday'] < 1
			|| $schedule['weekday'] > 7
			|| $schedule['hour'] < 0
			|| $schedule['hour'] > 23
			|| !in_array($schedule['minute'], [0, 15, 30, 45], TRUE)) {
			throw new InvalidArgumentException('malformed normalized schedule');
		}
	};
	$validate_schedule($default_schedule);

	$latest_occurrence = static function (
		string $cadence,
		array $schedule,
		int $start,
		int $upper_bound,
		DateTimeZone $timezone,
		callable $next_occurrence
	): ?int {
		$occurrence = $next_occurrence($cadence, $schedule['weekday'], $schedule['hour'], $schedule['minute'], $start, $timezone);
		$latest = NULL;
		while ($occurrence !== NULL && $occurrence <= $upper_bound) {
			$latest = $occurrence;
			$next_reference = $occurrence;
			$occurrence = $next_occurrence(
				$cadence,
				$schedule['weekday'],
				$schedule['hour'],
				$schedule['minute'],
				$next_reference,
				$timezone
			);
		}
		return $latest;
	};
	$due_occurrence = static function (
		string $cadence,
		array $schedule,
		?int $cursor,
		int $now,
		DateTimeZone $timezone,
		callable $next_occurrence
	) use ($latest_occurrence): ?int {
		if ($cursor === NULL) {
			return $latest_occurrence($cadence, $schedule, $now - (15 * 86400) - 1, $now, $timezone, $next_occurrence);
		}
		$search_start = max($cursor, $now - (15 * 86400) - 1);
		$occurrence = $next_occurrence(
			$cadence,
			$schedule['weekday'],
			$schedule['hour'],
			$schedule['minute'],
			$search_start,
			$timezone
		);
		$latest = NULL;
		while ($occurrence !== NULL && $occurrence <= $now) {
			$latest = $occurrence;
			$occurrence = $next_occurrence(
				$cadence,
				$schedule['weekday'],
				$schedule['hour'],
				$schedule['minute'],
				$latest,
				$timezone
			);
		}
		return $latest;
	};
	$due = [];
	$occurrences = [];
	$next_due = NULL;
	$next_cache = [];
	$due_cache = [];
	foreach ($groups as $key => $group) {
		if (!is_string($key) || $key === ''
			|| !is_array($group)
			|| !array_key_exists('cadence', $group)
			|| !array_key_exists('enabled', $group)
			|| !array_key_exists('has_active_rows', $group)
			|| !array_key_exists('override', $group)
			|| !is_string($group['cadence'])
			|| !is_bool($group['enabled'])
			|| !is_bool($group['has_active_rows'])) {
			throw new InvalidArgumentException('malformed normalized feed group');
		}
		$allowed_group_keys = ['cadence', 'enabled', 'has_active_rows', 'override', 'last_completed_occurrence'];
		if (array_diff_key($group, array_fill_keys($allowed_group_keys, TRUE)) !== []) {
			throw new InvalidArgumentException('malformed normalized feed group');
		}
		if (array_key_exists('last_completed_occurrence', $group)
			&& $group['last_completed_occurrence'] !== NULL
			&& (!is_int($group['last_completed_occurrence']) || $group['last_completed_occurrence'] < 0)) {
			throw new InvalidArgumentException('malformed normalized feed group');
		}
		if ($group['override'] !== NULL) {
			$validate_schedule($group['override']);
		}
		$effective = $group['override'] ?? $default_schedule;
		$schedule_key = implode(':', [
			$group['cadence'], $effective['weekday'], $effective['hour'], $effective['minute'],
		]);
		if (!array_key_exists($schedule_key, $next_cache)) {
			$next_cache[$schedule_key] = $next_occurrence(
				$group['cadence'],
				$effective['weekday'],
				$effective['hour'],
				$effective['minute'],
				$now,
				$timezone
			);
		}
		$occurrence = $next_cache[$schedule_key];
		$eligible = $group['enabled'] && $group['has_active_rows'] && $group['cadence'] !== 'Never';
		if (!$eligible) {
			continue;
		}
		$cursor = array_key_exists('last_completed_occurrence', $group)
			? $group['last_completed_occurrence']
			: $since;
		$due_key = $schedule_key . ':' . ($cursor === NULL ? 'none' : $cursor);
		if (!array_key_exists($due_key, $due_cache)) {
			$due_cache[$due_key] = $due_occurrence(
				$group['cadence'], $effective, $cursor, $now, $timezone, $next_occurrence
			);
		}
		$latest_due = $due_cache[$due_key];
		if ($latest_due !== NULL) {
			$due[] = $key;
			$occurrences[$key] = $latest_due;
		}
		if ($occurrence !== NULL && ($next_due === NULL || $occurrence < $next_due)) {
			$next_due = $occurrence;
		}
	}

	return ['due' => $due, 'next_due' => $next_due, 'occurrences' => $occurrences];
}

/**
 * pfb_due_ledger_seeded_jitter — deterministic jitter offset for a job/seed pair.
 *
 * Returns a stable offset in [1, $max] for $max > 0, or 0 for $max === 0.
 * The result is identical for the same ($job_key, $seed, $max) triple on every
 * call, so the schedule is stable across reboots once the ledger is restored.
 * Different $job_key values with the same $seed produce different offsets (with
 * high probability for typical $max values), spreading concurrent jobs across
 * time and preventing upstream stampedes that today's rand(0,23) jitter prevents.
 *
 * PURE — no I/O, no globals, never calls rand() or time().
 *
 * @param string $job_key  Job identifier (e.g. 'dcc', 'bl').
 * @param string $seed     Per-install seed (e.g. derived from hostname or config).
 * @param int    $max      Maximum jitter (seconds or any unit). 0 disables jitter.
 * @return int             Jitter in [1, $max] when $max > 0; else 0.
 */
function pfb_due_ledger_seeded_jitter(string $job_key, string $seed, int $max): int
{
	if ($max <= 0) {
		return 0;
	}
	// crc32() returns a signed 32-bit int stored as 64-bit on PHP 8 / 64-bit FreeBSD.
	// abs() maps to [0, 2^31-1]; % $max gives [0, max-1]; +1 shifts to [1, max].
	// Guarantees non-zero: every job gets a spread offset, preventing stampedes.
	return (abs(crc32($seed . ':' . $job_key)) % $max) + 1;
}

/**
 * pfb_due_ledger_is_due_from_entry — decide due/not-due from a pre-read entry.
 *
 * Separating the I/O from the decision enables deterministic unit tests:
 * the caller reads the entry (or passes null for absent), this function decides.
 *
 * PURE — no I/O, no globals, no side effects.
 *
 * @param array|null $entry  {last_run: int, next_due: int, jitter: int} or NULL.
 * @param int        $now    Current epoch timestamp (injectable in tests).
 * @return bool              TRUE iff the job is due or the entry is absent.
 */
function pfb_due_ledger_is_due_from_entry(?array $entry, int $now): bool
{
	if ($entry === NULL) {
		// Absent (new install, wiped RAM-disk) ⇒ due now; jitter applied on mark_ran.
		return TRUE;
	}
	return $entry['next_due'] <= $now || pfb_schedule_recorded_ahead($entry['last_run'], $now);
}

/**
 * pfb_due_ledger_read_entry — read one job entry from the on-disk ledger.
 *
 * Returns NULL on an absent file, an I/O error, corruption, or a missing or
 * malformed entry. pfb_due_ledger_is_due_from_entry treats that NULL as due now.
 *
 * @param string $job_key     Job identifier (e.g. 'dcc', 'bl').
 * @param string $ledger_dir  Directory that contains pfb_due_ledger.json.
 * @return array|null         {last_run: int, next_due: int, jitter: int} or NULL.
 */
function pfb_due_ledger_read_entry(string $job_key, string $ledger_dir): ?array
{
	$path = $ledger_dir . '/pfb_due_ledger.json';
	if (!is_file($path)) {
		return NULL;
	}
	$raw = @file_get_contents($path);
	if ($raw === FALSE || $raw === '') {
		return NULL;
	}
	$data = json_decode($raw, TRUE);
	if (!is_array($data)) {
		return NULL;	// corrupt or not a JSON object
	}
	$entry = $data[$job_key] ?? NULL;
	if (!is_array($entry)) {
		return NULL;	// key absent
	}
	if (!pfb_due_ledger_entry_valid($entry)) {
		return NULL;	// malformed entry — fail-safe
	}
	return $entry;
}

/**
 * Publish validated schedule JSON through a same-directory staging rename.
 *
 * @param string $path Target JSON path.
 * @param array|callable $document Document or lazy read-modify-write producer.
 * @param callable $validator Validation callback for the staged decoded document.
 * @param array $io Test-only failure switches and pre-document callback.
 * @param float $timeout_s Bounded sidecar-lock budget.
 */
function pfb_schedule_atomic_json_publish(
	string $path,
	array|callable $document,
	callable $validator,
	array $io = [],
	float $timeout_s = 5.0
): bool {
	$lock_path = $path . '.lock';
	$lock_fp = pfb_lock_open($lock_path);
	if ($lock_fp === FALSE || !pfb_flock_bounded($lock_fp, LOCK_EX, $timeout_s)) {
		if (is_resource($lock_fp)) {
			fclose($lock_fp);
		}
		return FALSE;
	}
	$tmp = NULL;
	try {
		if (isset($io['before_document']) && is_callable($io['before_document'])) {
			$io['before_document']();
		}
		if (is_callable($document)) {
			$document = $document();
		}
		if (!is_array($document)) {
			return FALSE;
		}
		$json = json_encode($document, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
		if (!is_string($json)) {
			return FALSE;
		}
		if (($io['fail_temp'] ?? FALSE) === TRUE) {
			return FALSE;
		}
		$tmp = @tempnam(dirname($path), '.pfb_schedule.');
		if ($tmp === FALSE) {
			return FALSE;
		}
		if (($io['fail_write'] ?? FALSE) === TRUE) {
			return FALSE;
		}
		$fp = @fopen($tmp, 'wb');
		if ($fp === FALSE) {
			return FALSE;
		}
		$written = 0;
		$length = strlen($json);
		while ($written < $length) {
			$count = @fwrite($fp, substr($json, $written));
			if ($count === FALSE || $count === 0) {
				fclose($fp);
				return FALSE;
			}
			$written += $count;
		}
		if (!@fflush($fp) || (function_exists('fsync') && !@fsync($fp))) {
			fclose($fp);
			return FALSE;
		}
		fclose($fp);
		if (($io['fail_read'] ?? FALSE) === TRUE) {
			return FALSE;
		}
		$staged = @file_get_contents($tmp);
		if ($staged === FALSE || $staged !== $json) {
			return FALSE;
		}
		$decoded = json_decode($staged, TRUE);
		if (($io['fail_validate'] ?? FALSE) === TRUE || !$validator($decoded)) {
			return FALSE;
		}
		if (($io['fail_rename'] ?? FALSE) === TRUE || !@rename($tmp, $path)) {
			return FALSE;
		}
		$tmp = NULL;
		return TRUE;
	} catch (Throwable $error) {
		return FALSE;
	} finally {
		if (is_string($tmp)) {
			@unlink($tmp);
		}
		@flock($lock_fp, LOCK_UN);
		fclose($lock_fp);
	}
}

function pfb_due_ledger_entry_valid(mixed $entry): bool
{
	return is_array($entry)
		&& isset($entry['last_run'], $entry['next_due'], $entry['jitter'])
		&& is_int($entry['last_run'])
		&& is_int($entry['next_due'])
		&& is_int($entry['jitter'])
		&& (!array_key_exists('pending_apply', $entry) || is_bool($entry['pending_apply']))
		&& count(array_diff(array_keys($entry), ['last_run', 'next_due', 'jitter', 'pending_apply'])) === 0;
}

function pfb_due_ledger_cache_valid(mixed $document, ?string $expected_hash = NULL): bool
{
	if (!is_array($document)
		|| !isset($document['_meta'])
		|| !is_array($document['_meta'])
		|| ($document['_meta']['schema'] ?? NULL) !== 1
		|| !is_string($document['_meta']['config_hash'] ?? NULL)
		|| !preg_match('/^[0-9a-f]{64}$/D', $document['_meta']['config_hash'])) {
		return FALSE;
	}
	if ($expected_hash !== NULL && $document['_meta']['config_hash'] !== $expected_hash) {
		return FALSE;
	}
	if (count(array_diff(array_keys($document['_meta']), ['schema', 'config_hash'])) !== 0) {
		return FALSE;
	}
	foreach ($document as $key => $entry) {
		if ($key === '_meta' || !is_string($key) || $key === '' || !pfb_due_ledger_entry_valid($entry)) {
			if ($key !== '_meta') {
				return FALSE;
			}
		}
	}
	return TRUE;
}

function pfb_due_ledger_document_valid(mixed $document): bool
{
	if (!is_array($document)) {
		return FALSE;
	}
	if (array_key_exists('_meta', $document)) {
		return pfb_due_ledger_cache_valid($document);
	}
	foreach ($document as $key => $entry) {
		if (!is_string($key) || $key === '' || !pfb_due_ledger_entry_valid($entry)) {
			return FALSE;
		}
	}
	return TRUE;
}

/**
 * Read-modify-write one job row, stamping the document for the cache reader.
 *
 * issue #2598: pfb_due_ledger_cache_valid() requires `_meta`, so stamp the current
 * resolvable generation when the document carries none; preserve any existing stamp, so
 * a stale generation stays detectable. No resolvable generation, no stamp.
 */
function pfb_due_ledger_update_entry(
	string $job_key,
	callable $update,
	string $ledger_dir,
	array $io = [],
	float $timeout_s = 5.0
): bool {
	if ($job_key === '') {
		return FALSE;
	}
	$path = $ledger_dir . '/pfb_due_ledger.json';
	return pfb_schedule_atomic_json_publish(
		$path,
		static function () use ($path, $job_key, $update, $ledger_dir): array {
			$current = pfb_due_ledger_read_entry($job_key, $ledger_dir);
			$data = [];
			if (is_file($path)) {
				$raw = @file_get_contents($path);
				if ($raw !== FALSE && $raw !== '') {
					$decoded = json_decode($raw, TRUE);
					if (is_array($decoded)) {
						$data = $decoded;
					}
				}
			}
			$data[$job_key] = $update($current);
			if (!array_key_exists('_meta', $data)) {
				$config_hash = pfb_schedule_runtime_config()['config_hash'] ?? NULL;
				if (is_string($config_hash)) {
					$data = ['_meta' => ['schema' => 1, 'config_hash' => $config_hash]] + $data;
				}
			}
			return $data;
		},
		static fn (mixed $value): bool => pfb_due_ledger_document_valid($value),
		$io,
		$timeout_s
	);
}

function pfb_due_ledger_write_entry(
	string $job_key,
	array $entry,
	string $ledger_dir,
	array $io = [],
	float $timeout_s = 5.0
): bool {
	if ($job_key === '' || !pfb_due_ledger_entry_valid($entry)) {
		return FALSE;
	}
	return pfb_due_ledger_update_entry(
		$job_key,
		static fn (?array $current): array => $entry,
		$ledger_dir,
		$io,
		$timeout_s
	);
}

function pfb_due_ledger_read_cache(string $ledger_dir, string $config_hash): ?array
{
	if (!preg_match('/^[0-9a-f]{64}$/D', $config_hash)) {
		return NULL;
	}
	$path = $ledger_dir . '/pfb_due_ledger.json';
	if (!is_file($path)) {
		return NULL;
	}
	$raw = @file_get_contents($path);
	if (!is_string($raw) || $raw === '') {
		return NULL;
	}
	$decoded = json_decode($raw, TRUE);
	return pfb_due_ledger_cache_valid($decoded, $config_hash) ? $decoded : NULL;
}

function pfb_due_ledger_write_cache(
	array $entries,
	string $config_hash,
	string $ledger_dir,
	array $io = [],
	float $timeout_s = 5.0
): bool {
	if (!preg_match('/^[0-9a-f]{64}$/D', $config_hash)) {
		return FALSE;
	}
	$document = ['_meta' => ['schema' => 1, 'config_hash' => $config_hash]] + $entries;
	if (!pfb_due_ledger_cache_valid($document, $config_hash)) {
		return FALSE;
	}
	return pfb_schedule_atomic_json_publish(
		$ledger_dir . '/pfb_due_ledger.json',
		$document,
		static fn (mixed $value): bool => pfb_due_ledger_cache_valid($value, $config_hash),
		$io,
		$timeout_s
	);
}

function pfb_schedule_state_valid(mixed $state): bool
{
	if (!is_array($state) || ($state['schema'] ?? NULL) !== 1 || !is_array($state['items'] ?? NULL)
		|| count(array_diff(array_keys($state), ['schema', 'items'])) !== 0) {
		return FALSE;
	}
	foreach ($state['items'] as $id => $item) {
		if (!is_string($id) || $id === '' || is_numeric($id) || !is_array($item) || $item === '') {
			return FALSE;
		}
		$allowed = [
			'last_successful_check', 'last_completed_occurrence', 'completion_outcome',
			'pending_occurrence', 'pending_attempted',
		];
		if (count(array_diff(array_keys($item), $allowed)) !== 0 || count($item) === 0) {
			return FALSE;
		}
		foreach (['last_successful_check', 'last_completed_occurrence', 'pending_occurrence'] as $field) {
			if (array_key_exists($field, $item) && (!is_int($item[$field]) || $item[$field] < 0)) {
				return FALSE;
			}
		}
		if (array_key_exists('pending_attempted', $item)
			&& ($item['pending_attempted'] !== TRUE || !array_key_exists('pending_occurrence', $item))) {
			return FALSE;
		}
		$has_occurrence = array_key_exists('last_completed_occurrence', $item);
		$has_outcome = array_key_exists('completion_outcome', $item);
		if ($has_occurrence !== $has_outcome || ($has_outcome && !in_array($item['completion_outcome'], ['success', 'retry-cap-reached'], TRUE))) {
			return FALSE;
		}
		if ($has_occurrence && array_key_exists('pending_occurrence', $item)
		    && $item['pending_occurrence'] <= $item['last_completed_occurrence']) {
			return FALSE;
		}
	}
	return TRUE;
}

/**
 * TRUE when a time was recorded while the clock was ahead: it is more than five minutes later than now (issue #4098). Never in the
 * first 30 minutes after a boot: a box without a battery starts with its clock behind, until NTP sets it.
 */
function pfb_schedule_recorded_ahead(int $time, int $now): bool
{
	global $pfb;

	// hrtime() counts from the boot; $pfb['uptime'] (seconds) stands in for it in the tests.
	return $time > $now + 300 && ($pfb['uptime'] ?? hrtime(TRUE) / 1e9) >= 1800;
}

/** The state without the times recorded while the clock was ahead: they would hold back every check until that time. */
function pfb_schedule_state_drop_future(array $state, int $now): array
{
	$with = ['last_successful_check' => [], 'last_completed_occurrence' => ['completion_outcome'], 'pending_occurrence' => ['pending_attempted']];
	foreach ($state['items'] as $id => $item) {
		foreach ($with as $time => $fields) {
			if (pfb_schedule_recorded_ahead($item[$time] ?? 0, $now)) {
				$item = array_diff_key($item, array_flip([$time, ...$fields]));
			}
		}
		$state['items'][$id] = $item;
	}
	$state['items'] = array_filter($state['items']);
	return $state;
}

function pfb_schedule_state_read(string $ledger_dir, float $timeout_s = 5.0): ?array
{
	$empty = ['schema' => 1, 'items' => []];
	$path = $ledger_dir . '/pfb_schedule_state.json';
	if (!is_file($path)) {
		return $empty;
	}
	$raw = @file_get_contents($path);
	if ($raw === FALSE || $raw === '') {
		return NULL;
	}
	$decoded = json_decode($raw, TRUE);
	return pfb_schedule_state_valid($decoded) ? $decoded : NULL;
}

function pfb_schedule_state_write(
	array $state,
	string $ledger_dir,
	array $io = [],
	float $timeout_s = 5.0
): bool {
	if (!pfb_schedule_state_valid($state)) {
		return FALSE;
	}
	$path = $ledger_dir . '/pfb_schedule_state.json';
	return pfb_schedule_atomic_json_publish(
		$path,
		$state,
		static fn (mixed $value): bool => pfb_schedule_state_valid($value),
		$io,
		$timeout_s
	);
}

function pfb_schedule_runtime_hash_projection(array $model): array
{
	$entries = [];
	foreach ($model['entries'] as $id => $entry) {
		$entries[$id] = [
			'cadence' => $entry['cadence'],
			'enabled' => $entry['enabled'],
			'override' => $entry['override'],
		];
	}
	ksort($entries, SORT_STRING);
	return [
		'scheduled' => $model['scheduled'],
		'default' => $model['default'],
		'entries' => $entries,
	];
}

/** Build the strict, secret-free schedule image consumed by the tick planner. */
function pfb_schedule_runtime_model(
	array $general,
	array $sections,
	array $extras = [],
	?string &$reason = NULL
): ?array {
	$reason = NULL;
	// issue #2855: every rejection names its check and its alias.
	$reject = static function (string $why) use (&$reason): ?array {
		$reason = $why;
		return NULL;
	};
	$token = static function (mixed $value, int $min, int $max): ?int {
		if (!is_string($value) || !preg_match('/^(?:0|[1-9][0-9]*)$/D', $value)) {
			return NULL;
		}
		$number = (int) $value;
		return $number >= $min && $number <= $max ? $number : NULL;
	};
	$minute = static function (mixed $value) use ($token): ?int {
		$value = $token($value, 0, 45);
		return $value !== NULL && in_array($value, [0, 15, 30, 45], TRUE) ? $value : NULL;
	};
	$read_schedule = static function (array $source) use ($token, $minute): ?array {
		$weekday = $token($source['schedule_weekday'] ?? NULL, 1, 7);
		$hour = $token($source['schedule_hour'] ?? NULL, 0, 23);
		$minute_value = $minute($source['schedule_minute'] ?? NULL);
		return $weekday === NULL || $hour === NULL || $minute_value === NULL
			? NULL
			: ['weekday' => $weekday, 'hour' => $hour, 'minute' => $minute_value];
	};
	if (count(array_diff(array_keys($sections), ['ipv4', 'ipv6', 'dnsbl'])) !== 0
		|| count($sections) !== 3) {
		return $reject('sections: expected exactly the ipv4, ipv6 and dnsbl sections');
	}
	if (!is_string($general['pfb_scheduled_feed_updates'] ?? NULL)
		|| !in_array($general['pfb_scheduled_feed_updates'], ['on', ''], TRUE)) {
		return $reject('general: pfb_scheduled_feed_updates is neither "on" nor empty');
	}
	$default = [
		'weekday' => $token($general['pfb_schedule_weekday'] ?? NULL, 1, 7),
		'hour' => $token($general['pfb_schedule_hour'] ?? NULL, 0, 23),
		'minute' => $minute($general['pfb_schedule_minute'] ?? NULL),
	];
	if (in_array(NULL, $default, TRUE)) {
		return $reject('general: default schedule weekday/hour/minute is out of range');
	}
	$cadences = ['Never', '01hour', '02hours', '03hours', '04hours', '06hours', '08hours', '12hours', 'EveryDay', 'Weekly'];
	$entries = [];
	$hash_projection = [
		'scheduled' => $general['pfb_scheduled_feed_updates'] === 'on',
		'default' => $default,
		'entries' => [],
	];
	foreach (['ipv4', 'ipv6', 'dnsbl'] as $family) {
		if (!is_array($sections[$family])) {
			return $reject("{$family}: section is not a list of groups");
		}
		$suffix = $family === 'dnsbl' ? '' : ($family === 'ipv4' ? '_v4' : '_v6');
		foreach ($sections[$family] as $index => $group) {
			if (!is_array($group)) {
				return $reject("{$family} group #{$index}: not an array");
			}
			$alias = $group['aliasname'] ?? '';
			// 64 is a deliberate log-safety ceiling, not the alias field's own cap; an
			// off-charset or over-long name degrades to the positional label.
			$label = is_string($alias) && preg_match('/^[A-Za-z0-9_]{1,64}$/D', $alias)
				? "{$family} alias \"{$alias}\"" : "{$family} group #{$index}";
			// issue #2855: an ABSENT 'row' means "no feed rows", not corrupt config -- one
			// such group used to void schedule-cache generation for the entire install.
			// Present-but-not-a-list stays corrupt, NULL included.
			$rows = array_key_exists('row', $group) ? $group['row'] : [];
			if (!is_string($group['action'] ?? NULL)) {
				return $reject("{$label}: 'action' is missing or not a string");
			}
			if (!array_key_exists('cron', $group) || !is_string($group['cron'])
				|| !in_array($group['cron'], $cadences, TRUE)) {
				return $reject("{$label}: 'cron' is not one of the known cadences");
			}
			if (!is_array($rows)) {
				return $reject("{$label}: 'row' is present but is not a list");
			}
			if (array_key_exists('srcint', $group) && !is_string($group['srcint'])) {
				return $reject("{$label}: 'srcint' is not a string");
			}
			$override_token = $group['schedule_override'] ?? '';
			if (!is_string($override_token) || !in_array($override_token, ['on', ''], TRUE)) {
				return $reject("{$label}: 'schedule_override' is neither \"on\" nor empty");
			}
			$override = NULL;
			if ($override_token === 'on') {
				$override = $read_schedule($group);
				if ($override === NULL) {
					return $reject("{$label}: schedule override weekday/hour/minute is out of range");
				}
			}
			$enabled = $general['pfb_scheduled_feed_updates'] === 'on'
				&& pfb_group_action_valid($group['action'], $family)
				&& $group['action'] !== 'Disabled'
				&& $group['cron'] !== 'Never';
			foreach ($rows as $row_index => $row) {
				$at = "{$label} row #{$row_index}";
				if (!is_array($row)) {
					return $reject("{$at}: not an array");
				}
				if (array_key_exists('format', $row) && !is_string($row['format'])) {
					return $reject("{$at}: 'format' is not a string");
				}
				if (array_key_exists('url', $row) && !is_string($row['url'])) {
					return $reject("{$at}: 'url' is not a string");
				}
				$url = $row['url'] ?? NULL;
				if (!is_string($url) || $url === '') {
					continue;
				}
				if (array_key_exists('state', $row)) {
					if (!is_string($row['state']) || !in_array($row['state'], ['Enabled', 'Flex', 'Hold', 'Disabled'], TRUE)) {
						return $reject("{$at}: 'state' is not one of Enabled/Flex/Hold/Disabled");
					}
					if ($row['state'] === 'Disabled') {
						continue;
					}
				}
				$header = $row['header'] ?? NULL;
				if (!is_string($header) || $header === '' || !preg_match('/^[A-Za-z0-9_]+$/D', $header)) {
					return $reject("{$at}: 'header' is missing or is not [A-Za-z0-9_]");
				}
				$id = $family . ':' . (string) $header . $suffix;
				if (array_key_exists($id, $entries)) {
					return $reject("{$at}: duplicate feed id \"{$id}\"");
				}
				$entry = [
					'cadence' => $group['cron'],
					'enabled' => $enabled,
					'has_active_rows' => TRUE,
					'override' => $override,
				];
				$entries[$id] = $entry;
				$hash_projection['entries'][$id] = [
					'cadence' => $entry['cadence'],
					'enabled' => $entry['enabled'],
					'override' => $entry['override'],
				];
			}
		}
	}
	if ($extras !== []) {
		if (!array_key_exists('dcc', $extras) || !is_bool($extras['dcc'])) {
			return $reject("extras: 'dcc' is missing or is not a bool");
		}
		$entries['extra:dcc'] = [
			'cadence' => 'EveryDay',
			'enabled' => $extras['dcc'],
			'has_active_rows' => TRUE,
			'override' => NULL,
		];
		$bl = $extras['bl'] ?? NULL;
		if (!is_array($bl)
			|| !is_bool($bl['enabled'] ?? NULL)
			|| !is_string($bl['cadence'] ?? NULL)
			|| !in_array($bl['cadence'], ['EveryDay', 'Weekly'], TRUE)) {
			return $reject("extras: 'bl' enabled/cadence is missing or invalid");
		}
		$entries['extra:bl'] = [
			'cadence' => $bl['cadence'],
			'enabled' => $bl['enabled'],
			'has_active_rows' => TRUE,
			'override' => NULL,
		];
		$hash_projection['entries']['extra:dcc'] = [
			'cadence' => 'EveryDay', 'enabled' => $extras['dcc'], 'override' => NULL,
		];
		$hash_projection['entries']['extra:bl'] = [
			'cadence' => $bl['cadence'], 'enabled' => $bl['enabled'], 'override' => NULL,
		];
	}
	ksort($hash_projection['entries'], SORT_STRING);
	$encoded = json_encode($hash_projection, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
	return [
		'config_hash' => hash('sha256', $encoded),
		'scheduled' => $hash_projection['scheduled'],
		'default' => $default,
		'entries' => $entries,
	];
}

/**
 * pfb_blacklist_identity_valid -- the repo's blacklist identity rule: a non-empty token of
 * [A-Za-z0-9,_-] that is not '0'. Used for the comma-joined blacklist_selected list and, with
 * the comma additionally excluded, for each item `xml` (schedule runtime, sync receive merge).
 */
function pfb_blacklist_identity_valid(mixed $value): bool
{
	return is_string($value) && $value !== '' && $value !== '0'
		&& preg_match('/^[a-zA-Z0-9,_-]+$/D', $value) === 1;
}

/** Build the scheduled-feed runtime image from the config gateway. */
function pfb_schedule_runtime_config(): ?array
{
	// issue #2855: every caller inherits the detail through this one log line.
	$reject = static function (string $why): ?array {
		logger(LOG_NOTICE, localize_text('Schedule: runtime model rejected - %s', $why),
			LOG_PREFIX_PKG_PFBLOCKERNG);
		return NULL;
	};
	$scheduled = PfbConfig::read('gen/pfb_scheduled_feed_updates');
	if ($scheduled instanceof PfbToggle) {
		$scheduled = $scheduled->toStored();
	}
	$general = [
		'pfb_scheduled_feed_updates' => $scheduled,
		'pfb_schedule_weekday'       => PfbConfig::read('gen/pfb_schedule_weekday'),
		'pfb_schedule_hour'          => PfbConfig::read('gen/pfb_schedule_hour'),
		'pfb_schedule_minute'        => PfbConfig::read('gen/pfb_schedule_minute'),
	];
	// A group an Update leaves out has no feed to schedule. Anything that is not a group is for the model to refuse.
	$used = static fn(array $groups): array => array_filter($groups, static fn(mixed $group): bool => !is_array($group) || !pfb_ip_group_left_out($group));
	$sections = [
		'ipv4'  => $used(PfbConfig::readSection('installedpackages/pfblockernglistsv4/config')),
		'ipv6'  => $used(PfbConfig::readSection('installedpackages/pfblockernglistsv6/config')),
		'dnsbl' => PfbConfig::readSection('installedpackages/pfblockerngdnsbl/config'),
	];
	$blacklist = PfbConfig::readSection('installedpackages/pfblockerngblacklist');
	$blacklist_frequency = $blacklist['blacklist_freq'] ?? 'Never';
	$blacklist_selected = $blacklist['blacklist_selected'] ?? '';
	if (!is_string($blacklist_selected)
		|| ($blacklist_selected !== '' && !pfb_blacklist_identity_valid($blacklist_selected))) {
		return $reject('blacklist: blacklist_selected is not a valid identity list');
	}
	$selected = array_flip(explode(',', $blacklist_selected));
	if (is_array($blacklist['item'] ?? NULL)) {
		foreach ($blacklist['item'] as $item) {
			$xml = $item['xml'] ?? NULL;
			if (!is_array($item)
				|| !is_string($xml) || $xml === '' || str_contains($xml, ',')
				|| !pfb_blacklist_identity_valid($xml)
				|| !is_string($item['title'] ?? NULL)
				|| !is_string($item['feed'] ?? NULL)) {
				return $reject('blacklist: an item carries an invalid xml/title/feed field');
			}
		}
	}
	$bl_enabled = !empty($blacklist['blacklist_enable'])
		&& $blacklist['blacklist_enable'] !== 'Disable'
		&& is_array($blacklist['item'] ?? NULL);
	if ($bl_enabled) {
		$bl_enabled = FALSE;
		foreach ($blacklist['item'] as $item) {
			if (isset($selected[$item['xml']]) && !empty($item['selected'])
				&& $item['title'] !== 'Shallalist' && $item['feed'] !== '') {
				$bl_enabled = TRUE;
				break;
			}
		}
	}
	if (!in_array($blacklist_frequency, ['EveryDay', 'Weekly'], TRUE)) {
		$bl_enabled = FALSE;
	}
	$reason = NULL;
	$model = pfb_schedule_runtime_model($general, $sections, [
		'dcc' => TRUE,
		'bl' => [
			'enabled' => $bl_enabled,
			'cadence' => $blacklist_frequency === 'Weekly' ? 'Weekly' : 'EveryDay',
		],
	], $reason);
	return $model ?? $reject((string) $reason);
}

function pfb_schedule_state_update(
	callable $update,
	string $ledger_dir,
	array $io = [],
	float $timeout_s = 5.0
): bool {
	$path = $ledger_dir . '/pfb_schedule_state.json';
	return pfb_schedule_atomic_json_publish(
		$path,
		static function () use ($path, $update): array {
			$state = ['schema' => 1, 'items' => []];
			if (is_file($path)) {
				$raw = @file_get_contents($path);
				if ($raw === FALSE || $raw === '') {
					throw new RuntimeException('schedule state unreadable');
				}
				$decoded = json_decode($raw, TRUE);
				if (!pfb_schedule_state_valid($decoded)) {
					throw new RuntimeException('schedule state malformed');
				}
				$state = $decoded;
			}
			$result = $update($state);
			if (!is_array($result) || !pfb_schedule_state_valid($result)) {
				throw new RuntimeException('schedule state update invalid');
			}
			return $result;
		},
		static fn (mixed $value): bool => pfb_schedule_state_valid($value),
		$io,
		$timeout_s
	);
}

function pfb_schedule_state_set_pending(
	array $occurrences,
	string $ledger_dir,
	array $io = [],
	float $timeout_s = 5.0
): bool {
	if ($occurrences === []) {
		return TRUE;
	}
	foreach ($occurrences as $id => $occurrence) {
		if (!is_string($id) || $id === '' || is_numeric($id) || !is_int($occurrence) || $occurrence < 0) {
			return FALSE;
		}
	}
	return pfb_schedule_state_update(
		static function (array $state) use ($occurrences): array {
			foreach ($occurrences as $id => $occurrence) {
				$item = $state['items'][$id] ?? [];
				$completed = $item['last_completed_occurrence'] ?? NULL;
				if (!array_key_exists('pending_occurrence', $item)
				    && (!is_int($completed) || $occurrence > $completed)) {
					$item['pending_occurrence'] = $occurrence;
				}
				$state['items'][$id] = $item;
			}
			return $state;
		},
		$ledger_dir,
		$io,
		$timeout_s
	);
}

/** Stable feed identity shared by scheduler and synchronous apply loops. */
function pfb_schedule_feed_id(string $family, string $header): ?string
{
	if ($family === 'dnsbl' && preg_match('/^[A-Za-z0-9_]+$/D', $header)) {
		return "dnsbl:{$header}";
	}
	if ($family === 'ipv4' && preg_match('/^[A-Za-z0-9_]+_v4$/D', $header)) {
		return "ipv4:{$header}";
	}
	if ($family === 'ipv6' && preg_match('/^[A-Za-z0-9_]+_v6$/D', $header)) {
		return "ipv6:{$header}";
	}
	return NULL;
}

/** Whether this row belongs to the current scheduled pass. */
function pfb_schedule_feed_selected(string $family, string $header): bool
{
	global $pfb;
	if (empty($pfb['scheduled_runtime_cron'])) {
		return TRUE;
	}
	if (in_array($header, ['DNSBLIP_v4', 'DNSBLIP_v6'], TRUE)) {
		return TRUE;
	}
	$id = pfb_schedule_feed_id($family, $header);
	return $id !== NULL && isset($pfb['scheduled_selected_ids'][$id]);
}

/** Record a terminal source check without inventing completion for an unreserved item. */
function pfb_schedule_state_record_outcome(
	string $id,
	PfbScheduleTerminalResult $outcome,
	string $ledger_dir,
	?int $now = NULL,
	array $io = [],
	?int $expected_occurrence = NULL
): bool {
	if (!preg_match('/^(?:ipv4:[A-Za-z0-9_]+_v4|ipv6:[A-Za-z0-9_]+_v6|dnsbl:[A-Za-z0-9_]+|extra:(?:dcc|bl))$/D', $id)) {
		return FALSE;
	}
	$now ??= time();
	$ok = pfb_schedule_state_update(
		static function (array $state) use ($id, $outcome, $now, $expected_occurrence): array {
			$item = $state['items'][$id] ?? [];
			if ($expected_occurrence !== NULL
				&& (($item['pending_occurrence'] ?? NULL) !== $expected_occurrence)) {
				return $state;
			}
			if ($outcome === PfbScheduleTerminalResult::RetryCapReached
			    && !array_key_exists('pending_occurrence', $item)) {
				return $state;
			}
			if ($outcome === PfbScheduleTerminalResult::Success) {
				$item['last_successful_check'] = $now;
			}
			if (array_key_exists('pending_occurrence', $item)) {
				$item['last_completed_occurrence'] = $item['pending_occurrence'];
				$item['completion_outcome'] = $outcome->value;
				unset($item['pending_occurrence'], $item['pending_attempted']);
			}
			$state['items'][$id] = $item;
			return $state;
		},
		$ledger_dir,
		$io
	);
	if (!$ok && function_exists('logger')) {
		logger(LOG_WARNING, localize_text("Scheduled feed outcome publication failed [ {$id} ]"), LOG_PREFIX_PKG_PFBLOCKERNG);
	}
	return $ok;
}

function pfb_schedule_runtime_model_valid(mixed $model): bool
{
	if (!is_array($model) || count(array_diff(array_keys($model), ['config_hash', 'scheduled', 'default', 'entries'])) !== 0
		|| count(array_diff(['config_hash', 'scheduled', 'default', 'entries'], array_keys($model))) !== 0
		|| !preg_match('/^[0-9a-f]{64}$/D', (string) ($model['config_hash'] ?? ''))
		|| !is_bool($model['scheduled'] ?? NULL)
		|| !is_array($model['default'] ?? NULL) || !is_array($model['entries'] ?? NULL)) {
		return FALSE;
	}
	$default = $model['default'];
	if (count(array_diff(array_keys($default), ['weekday', 'hour', 'minute'])) !== 0
		|| !is_int($default['weekday'] ?? NULL) || $default['weekday'] < 1 || $default['weekday'] > 7
		|| !is_int($default['hour'] ?? NULL) || $default['hour'] < 0 || $default['hour'] > 23
		|| !is_int($default['minute'] ?? NULL) || !in_array($default['minute'], [0, 15, 30, 45], TRUE)) {
		return FALSE;
	}
	foreach ($model['entries'] as $id => $entry) {
		$valid_id = preg_match('/^ipv4:[A-Za-z0-9_]+_v4$/D', (string) $id)
			|| preg_match('/^ipv6:[A-Za-z0-9_]+_v6$/D', (string) $id)
			|| preg_match('/^dnsbl:[A-Za-z0-9_]+$/D', (string) $id)
			|| preg_match('/^extra:(?:dcc|bl)$/D', (string) $id);
		if (!is_string($id) || !$valid_id || !is_array($entry)
			|| count(array_diff(array_keys($entry), ['cadence', 'enabled', 'has_active_rows', 'override'])) !== 0
			|| count(array_diff(['cadence', 'enabled', 'has_active_rows', 'override'], array_keys($entry))) !== 0
			|| !is_string($entry['cadence'] ?? NULL)
			|| !in_array($entry['cadence'], ['Never', '01hour', '02hours', '03hours', '04hours', '06hours', '08hours', '12hours', 'EveryDay', 'Weekly'], TRUE)
			|| !is_bool($entry['enabled'] ?? NULL) || ($entry['has_active_rows'] ?? NULL) !== TRUE) {
			return FALSE;
		}
		if ($entry['override'] !== NULL && (!is_array($entry['override'])
			|| count(array_diff(array_keys($entry['override']), ['weekday', 'hour', 'minute'])) !== 0
			|| !is_int($entry['override']['weekday'] ?? NULL) || $entry['override']['weekday'] < 1 || $entry['override']['weekday'] > 7
			|| !is_int($entry['override']['hour'] ?? NULL) || $entry['override']['hour'] < 0 || $entry['override']['hour'] > 23
			|| !is_int($entry['override']['minute'] ?? NULL) || !in_array($entry['override']['minute'], [0, 15, 30, 45], TRUE))) {
			return FALSE;
		}
	}
	try {
		$encoded = json_encode(pfb_schedule_runtime_hash_projection($model), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
	} catch (Throwable) {
		return FALSE;
	}
	return hash('sha256', $encoded) === $model['config_hash'];
}

function pfb_schedule_cache_refresh(
	array $model,
	array $state,
	int $now,
	DateTimeZone $timezone,
	string $ledger_dir,
	array $io = [],
	float $timeout_s = 5.0
): bool {
	if (!pfb_schedule_runtime_model_valid($model) || !pfb_schedule_state_valid($state)) {
		return FALSE;
	}
	$groups = array_filter(
		$model['entries'],
		static fn (mixed $_entry, string $id): bool => !str_starts_with($id, 'extra:'),
		ARRAY_FILTER_USE_BOTH
	);
	foreach ($groups as $id => &$entry) {
		$item = $state['items'][$id] ?? NULL;
		if (is_array($item) && array_key_exists('last_completed_occurrence', $item)) {
			$entry['last_completed_occurrence'] = $item['last_completed_occurrence'];
		}
		if (is_array($item) && ($item['pending_attempted'] ?? FALSE) === TRUE
			&& is_int($item['pending_occurrence'] ?? NULL)
			&& (!array_key_exists('last_completed_occurrence', $entry)
				|| $item['pending_occurrence'] > $entry['last_completed_occurrence'])) {
			$entry['last_completed_occurrence'] = $item['pending_occurrence'];
		}
	}
	unset($entry);
	$plan = pfb_schedule_plan($groups, $model['default'], NULL, $now, $timezone);
	$extra_groups = array_filter(
		$model['entries'],
		static fn (mixed $_entry, string $id): bool => str_starts_with($id, 'extra:'),
		ARRAY_FILTER_USE_BOTH
	);
	foreach ($extra_groups as $id => &$entry) {
		$item = $state['items'][$id] ?? NULL;
		if (is_array($item) && array_key_exists('last_completed_occurrence', $item)) {
			$entry['last_completed_occurrence'] = $item['last_completed_occurrence'];
		}
		if (is_array($item) && is_int($item['pending_occurrence'] ?? NULL)
			&& (!array_key_exists('last_completed_occurrence', $entry)
				|| $item['pending_occurrence'] > $entry['last_completed_occurrence'])) {
			$entry['last_completed_occurrence'] = $item['pending_occurrence'];
		}
	}
	unset($entry);
	$extra_plan = pfb_schedule_plan($extra_groups, $model['default'], NULL, $now, $timezone);
	$extra_due = array_fill_keys($extra_plan['due'], TRUE);
	$extra_entries = [];
	foreach ($extra_groups as $id => $entry) {
		if (!$entry['enabled']) {
			continue;
		}
		$item = $state['items'][$id] ?? [];
		$pending_attempted = ($item['pending_attempted'] ?? FALSE) === TRUE;
		$reference = $pending_attempted && is_int($item['pending_occurrence'] ?? NULL)
			? max($now, $item['pending_occurrence']) : $now;
		$next_due = is_int($item['pending_occurrence'] ?? NULL) && !$pending_attempted
			? $now
			: (isset($extra_due[$id])
			? $now
			: pfb_schedule_next_occurrence(
				$entry['cadence'],
				$model['default']['weekday'],
				$model['default']['hour'],
				$model['default']['minute'],
				$reference,
				$timezone
			));
		if ($next_due !== NULL) {
			$last_run = $item['last_successful_check'] ?? $item['last_completed_occurrence'] ?? 0;
			$extra_entries[$id] = ['last_run' => $last_run, 'next_due' => $next_due, 'jitter' => 0];
		}
	}
	$cron_last_run = 0;
	foreach ($groups as $id => $entry) {
		if (!$entry['enabled']) {
			continue;
		}
		$item = $state['items'][$id] ?? [];
		$cron_last_run = max($cron_last_run, $item['last_successful_check'] ?? $item['last_completed_occurrence'] ?? 0);
	}
	$pending = FALSE;
	foreach ($groups as $id => $entry) {
		if ($entry['enabled'] && array_key_exists($id, $state['items'])
			&& array_key_exists('pending_occurrence', $state['items'][$id])) {
			$pending = TRUE;
			break;
		}
	}
	$due = $pending || $plan['due'] !== [];
	$next_due = $due ? $now : $plan['next_due'];
	$path = $ledger_dir . '/pfb_due_ledger.json';
	$has_extras = array_key_exists('extra:dcc', $model['entries']) || array_key_exists('extra:bl', $model['entries']);
	$document = static function () use ($path, $next_due, $cron_last_run, $model, $extra_entries, $has_extras): array {
		$existing = [];
		$pending_apply = FALSE;
		$pending_entry = NULL;
		if (is_file($path)) {
			$raw = @file_get_contents($path);
			$decoded = $raw === FALSE || $raw === '' ? NULL : json_decode($raw, TRUE);
			if (pfb_due_ledger_document_valid($decoded)) {
				$pending_apply = is_array($decoded['cron'] ?? NULL)
					&& (($decoded['cron']['pending_apply'] ?? FALSE) === TRUE);
				$pending_entry = $pending_apply ? $decoded['cron'] : NULL;
				foreach ($decoded as $key => $value) {
					if ($key !== '_meta' && $key !== 'cron'
						&& (!$has_extras || !in_array($key, ['dcc', 'bl'], TRUE))) {
						$existing[$key] = $value;
					}
				}
			}
		}
		foreach ($extra_entries as $key => $value) {
			$existing[$key] = $value;
		}
		if ($model['scheduled'] && $next_due !== NULL) {
			$existing['cron'] = ['last_run' => $cron_last_run, 'next_due' => $next_due, 'jitter' => 0];
			if ($pending_apply) {
				$existing['cron']['pending_apply'] = TRUE;
			}
		} elseif ($pending_entry !== NULL) {
			$existing['cron'] = $pending_entry;
		}
		return ['_meta' => ['schema' => 1, 'config_hash' => $model['config_hash']]] + $existing;
	};
	return pfb_schedule_atomic_json_publish(
		$path,
		$document,
		static fn (mixed $value): bool => pfb_due_ledger_cache_valid($value, $model['config_hash']),
		$io,
		$timeout_s
	);
}

/**
 * Name the schedule-cache stage that failed, or '' when the candidate published cleanly.
 *
 * Publication and read-back run here rather than through injected callables: the caller
 * then has no argument pair it can transpose, and a test drives the real path.
 *
 * @param array{config_hash: string, scheduled: bool, default: array<string, int>, entries: array<string, mixed>}|null $model
 * @param array{schema: int, items: array<string, mixed>}|null $state
 */
function pfb_schedule_cache_stage(
	?array $model,
	?array $state,
	mixed $timezone,
	string $candidate_dir,
	?int $now = NULL,
	array $io = []
): string {
	// Shape-check rather than null-check: both are nullable arrays, so nothing in the
	// type system stops a caller transposing them. A transpose then names a stage.
	if (!pfb_schedule_runtime_model_valid($model)) {
		return 'config';
	}
	if (!pfb_schedule_state_valid($state)) {
		return 'state';
	}
	if (!$timezone instanceof DateTimeZone) {
		return 'timezone';
	}
	if ($candidate_dir === '') {
		return 'workdir';
	}
	if (!pfb_schedule_cache_refresh($model, $state, $now ?? time(), $timezone, $candidate_dir, $io)) {
		return 'refresh';
	}
	return pfb_due_ledger_read_cache($candidate_dir, $model['config_hash']) === NULL ? 'readback' : '';
}

/** Label the schedule-cache stage that failed; unknown tokens degrade to the generic one. */
function pfb_schedule_cache_stage_label(string $stage): string
{
	return match ($stage) {
		'config'   => gettext('the saved schedule configuration was rejected'),
		'state'    => gettext('the schedule state file could not be read'),
		'timezone' => gettext('the system timezone is not usable'),
		'workdir'  => gettext('no private work directory could be created'),
		'refresh'  => gettext('the candidate cache could not be published'),
		'readback' => gettext('the published cache did not read back'),
		default    => gettext('the failing stage was not recorded'),
	};
}

function pfb_general_schedule_save_redirect(
	bool $cache_ok,
	string $failure_redirect = '/pfblockerng/pfblockerng_general.php?schcache=failed'
): string
{
	return $cache_ok ? '/pfblockerng/pfblockerng_general.php' : $failure_redirect;
}

/**
 * Name the stage that failed while validating a disposable candidate, or '' when it
 * published cleanly. Owns the temporary directory; the checks themselves belong to
 * pfb_schedule_cache_stage(), so both pages report the same vocabulary.
 */
function pfb_schedule_cache_candidate_stage(
	?array $model,
	?array $state,
	mixed $timezone,
	?int $now = NULL,
	array $io = []
): string {
	// A bad timezone is passed through rather than reported here, so the shared helper
	// decides the order and both pages name the same stage for the same input.
	if (is_string($timezone)) {
		try {
			$timezone = new DateTimeZone($timezone);
		} catch (Throwable) {
			$timezone = NULL;
		}
	}
	// $io['temp_dir'] (tests only) replaces the system temp dir, which concurrent runs share.
	$temp_base = is_string($io['temp_dir'] ?? NULL) ? $io['temp_dir'] : sys_get_temp_dir();
	$candidate_file = @tempnam($temp_base, 'pfb_sched_');
	$candidate_dir = $candidate_file === FALSE ? '' : $candidate_file . '.d';
	if ($candidate_file !== FALSE) {
		@unlink($candidate_file);
		if (!@mkdir($candidate_dir, 0700)) {
			$candidate_dir = '';
		}
	}
	// Never stage into the active cache: a collision would publish over it.
	$active_dir = is_string($io['active_dir'] ?? NULL) ? rtrim($io['active_dir'], '/') : '';
	if ($active_dir !== '' && $candidate_dir === $active_dir) {
		$candidate_dir = '';
	}
	try {
		$stage = pfb_schedule_cache_stage($model, $state, $timezone, $candidate_dir, $now, $io);
	} catch (Throwable) {
		$stage = 'refresh';
	} finally {
		if ($candidate_dir !== '') {
			foreach (scandir($candidate_dir) ?: [] as $artifact) {
				if ($artifact !== '.' && $artifact !== '..') {
					@unlink("{$candidate_dir}/{$artifact}");
				}
			}
			@rmdir($candidate_dir);
		}
	}
	if ($stage !== '') {
		logger(LOG_NOTICE, localize_text('Schedule: candidate cache generation failed - %s',
			pfb_schedule_cache_stage_label($stage)), LOG_PREFIX_PKG_PFBLOCKERNG);
	}
	return $stage;
}

/** Validate a disposable schedule-cache candidate without touching the active cache. */
function pfb_schedule_cache_candidate_validate(
	?array $model,
	?array $state,
	mixed $timezone,
	?int $now = NULL,
	array $io = []
): bool {
	return pfb_schedule_cache_candidate_stage($model, $state, $timezone, $now, $io) === '';
}

/** Regenerate the disposable schedule cache without starting update work. */
function pfb_schedule_cache_refresh_locked(): bool
{
	global $pfb;
	try {
		$state_dir = (string) ($pfb['schedule_state_dir'] ?? '/usr/local/etc');
		$model = pfb_schedule_runtime_config();
		$state = pfb_schedule_state_read($state_dir);
		$timezone = new DateTimeZone(date_default_timezone_get());
		return $model !== NULL && $state !== NULL
			&& pfb_schedule_cache_refresh($model, $state, time(), $timezone, $pfb['dbdir']);
	} catch (Throwable) {
		return FALSE;
	}
}

/** Acquire the scheduler dispatcher lock, reusing this process's existing hold. */
function pfb_schedule_dispatch_begin(float $timeout_s = 0.1, ?bool &$contended = NULL): bool
{
	global $pfb;
	$contended = FALSE;
	if (isset($GLOBALS['pfb_schedule_dispatch_lock'])
		&& is_resource($GLOBALS['pfb_schedule_dispatch_lock'])) {
		return TRUE;
	}
	$state_dir = (string) ($pfb['schedule_state_dir'] ?? '/usr/local/etc');
	$lockpath = $state_dir . '/pfb_schedule_dispatch.lock';
	$lock = pfb_lock_open($lockpath);
	if (!is_resource($lock)) {
		logger(LOG_ERR, localize_text('Scheduler dispatcher lock open failed [ %s ]; feed pass aborted.', $lockpath),
			LOG_PREFIX_PKG_PFBLOCKERNG);
		return FALSE;
	}
	if (!pfb_flock_bounded($lock, LOCK_EX, $timeout_s, $contended)) {
		@fclose($lock);
		if (!$contended) {
			logger(LOG_ERR, localize_text('Scheduler dispatcher lock acquire failed [ %s ]; feed pass aborted.', $lockpath),
				LOG_PREFIX_PKG_PFBLOCKERNG);
		}
		return FALSE;
	}
	$GLOBALS['pfb_schedule_dispatch_lock'] = $lock;
	if (empty($GLOBALS['pfb_schedule_dispatch_shutdown_registered'])) {
		register_shutdown_function('pfb_schedule_dispatch_release');
		$GLOBALS['pfb_schedule_dispatch_shutdown_registered'] = TRUE;
	}
	return TRUE;
}

/** Release this process's scheduler dispatcher lock. */
function pfb_schedule_dispatch_release(): void
{
	if (!isset($GLOBALS['pfb_schedule_dispatch_lock'])
		|| !is_resource($GLOBALS['pfb_schedule_dispatch_lock'])) {
		return;
	}
	@flock($GLOBALS['pfb_schedule_dispatch_lock'], LOCK_UN);
	@fclose($GLOBALS['pfb_schedule_dispatch_lock']);
	unset($GLOBALS['pfb_schedule_dispatch_lock']);
}

/** Regenerate the disposable schedule cache without starting update work. */
function pfb_schedule_cache_regenerate(): bool
{
	global $pfb;
	$dispatch_owner = !isset($GLOBALS['pfb_schedule_dispatch_lock'])
		|| !is_resource($GLOBALS['pfb_schedule_dispatch_lock']);
	$contended = FALSE;
	if (!pfb_schedule_dispatch_begin(0.1, $contended)) {
		pfb_logger($contended
			? "\n Schedule cache regeneration skipped: the scheduler dispatcher lock is contended.\n"
			: "\n Schedule cache regeneration skipped: the scheduler dispatcher lock could not be acquired; see the pfBlockerNG log.\n", 1);
		return FALSE;
	}
	$feed_pass_owner = !isset($GLOBALS['pfb_feed_pass_lock'])
		|| !is_resource($GLOBALS['pfb_feed_pass_lock']);
	$contended = FALSE;
	if (!pfb_feed_pass_begin('schedule-cache', $contended)) {
		// issue #3012: begin() logs its own skip line only for contention, so an
		// acquisition error would otherwise leave no record naming schedule cache regeneration.
		if (!$contended) {
			pfb_logger("\n Schedule cache regeneration skipped: the feed pass lock could not be acquired.\n", 1);
		}
		if ($dispatch_owner) {
			pfb_schedule_dispatch_release();
		}
		return FALSE;
	}
	try {
		return pfb_schedule_cache_refresh_locked();
	} catch (Throwable) {
		return FALSE;
	} finally {
		if ($feed_pass_owner) {
			pfb_feed_pass_release();
		}
		if ($dispatch_owner) {
			pfb_schedule_dispatch_release();
		}
	}
}

/** Hold scheduler and feed locks through a standalone Extras process. */
function pfb_extras_process_begin(): bool
{
	$dispatch_owner = !isset($GLOBALS['pfb_schedule_dispatch_lock'])
		|| !is_resource($GLOBALS['pfb_schedule_dispatch_lock']);
	if (!pfb_schedule_dispatch_begin()) {
		// issue #2592: name the guard (#2496) + feed-pass syslog parity (#2505); rc deliberately unchanged.
		pfb_logger("\n Extras process deferred: dispatcher lock unavailable.\n", 1);
		logger(LOG_NOTICE, localize_text('Feed pass [ extras ] deferred - the scheduler dispatcher lock is unavailable.'),
			LOG_PREFIX_PKG_PFBLOCKERNG);
		return FALSE;
	}
	$contended = FALSE;
	if (!pfb_feed_pass_begin('extras', $contended)) {
		// issue #3012: begin() logs its own skip line only for contention, so an
		// acquisition error would otherwise leave no record naming extras processing.
		if (!$contended) {
			pfb_logger("\n Extras processing skipped: the feed pass lock could not be acquired.\n", 1);
		}
		if ($dispatch_owner) {
			pfb_schedule_dispatch_release();
		}
		return FALSE;
	}
	return TRUE;
}

/**
 * pfb_due_ledger_is_due — is the named job due to run on this tick?
 *
 * Reads the persisted entry for $job_key and applies the due rule. The $interval,
 * $seed, and $jitter_max parameters are accepted for API parity with mark_ran but
 * do not affect the is_due decision (the decision is based solely on next_due vs now).
 *
 * Absent or corrupt entry ⇒ TRUE (fail-safe: run now, jitter applied on mark_ran).
 * next_due ≤ $now         ⇒ TRUE (catch-up: missed window runs on the next tick).
 * next_due >  $now        ⇒ FALSE (not yet due).
 *
 * @param string $job_key     Job identifier (e.g. 'dcc', 'bl_weekly').
 * @param int    $interval    Job cadence in seconds (for API parity; not used here).
 * @param int    $now         Current epoch timestamp (injectable in tests).
 * @param string $seed        Per-install seed (for API parity; not used here).
 * @param int    $jitter_max  Max jitter in seconds (for API parity; not used here).
 * @param string $ledger_dir  Directory that contains pfb_due_ledger.json.
 * @return bool               TRUE iff the job should run this tick.
 */
function pfb_due_ledger_is_due(
	string $job_key,
	int    $interval,
	int    $now,
	string $seed,
	int    $jitter_max,
	string $ledger_dir
): bool {
	$entry = pfb_due_ledger_read_entry($job_key, $ledger_dir);
	return pfb_due_ledger_is_due_from_entry($entry, $now);
}

/**
 * pfb_due_ledger_mark_ran — record that the job ran and schedule the next run.
 *
 * Persists {last_run: $now, next_due: $now+$interval+jitter, jitter: jitter}
 * where jitter = pfb_due_ledger_seeded_jitter($job_key, $seed, $jitter_max).
 * The same (job_key, seed, max) triple always produces the same jitter, so the
 * per-job schedule spread is stable across reboots (given a stable install seed).
 *
 * @param string $job_key     Job identifier (e.g. 'dcc', 'bl').
 * @param int    $interval    Job cadence in seconds.
 * @param int    $now         Current epoch timestamp (injectable in tests).
 * @param string $seed        Per-install seed.
 * @param int    $jitter_max  Max jitter in seconds (0 = no jitter).
 * @param string $ledger_dir  Directory that contains pfb_due_ledger.json.
 * @return void
 */
function pfb_due_ledger_mark_ran(
	string $job_key,
	int    $interval,
	int    $now,
	string $seed,
	int    $jitter_max,
	string $ledger_dir
): void {
	$jitter = pfb_due_ledger_seeded_jitter($job_key, $seed, $jitter_max);
	pfb_due_ledger_write_entry($job_key, [
		'last_run' => $now,
		'next_due' => $now + $interval + $jitter,
		'jitter'   => $jitter,
	], $ledger_dir);
}

/**
 * pfb_due_ledger_mark_ran_anchored — record a run and schedule the next occurrence,
 * anchored to the PREVIOUS next_due instead of "now" (issue #573: cron phase creep).
 *
 * pfb_due_ledger_mark_ran() anchors on $now (tick-start wall clock), so
 * next_due = tick_start + interval. Whenever the NEXT tick happens to start even a
 * fraction of a second faster than the previous one did, next_due misses it by that
 * fraction and the pass slips a full tick interval late. Repeated across ticks the
 * phase creeps monotonically forward; once it crosses a calendar-hour boundary, any
 * per-feed EveryDay/Weekly schedule whose configured hour lands on the now-skipped
 * hour silently misses its window (their gates in pfblockerng_sync_cron() are
 * hour-equality checks, so a skipped hour is a skipped run, not a late one).
 *
 * This variant re-anchors on the entry's PREVIOUS next_due instead of $now whenever
 * that base represents an on-time (or barely-missed) occurrence, so the cadence
 * locks to its original phase with zero cumulative slip. Falls back to plain
 * catch-up-from-now in every other case:
 *   - entry NULL (no prior run), or next_due == 0 (a set_pending placeholder with
 *     nothing meaningful to anchor to)             ⇒ base = $now.
 *   - next_due in the future relative to $now (clock skew, or an already-pending
 *     future entry)                                ⇒ base = $now (never anchor
 *     forward).
 *   - next_due more than one $interval in the past (a real catch-up: offline box,
 *     or the schedule was gated off for a long stretch) ⇒ base = $now, so the
 *     schedule re-phases from this catch-up run rather than firing every tick
 *     until a stale anchor drags current.
 *   - otherwise — 0 ≤ ($now - next_due) < $interval, the ordinary "missed the
 *     boundary by a fraction of a tick" case this fix targets ⇒ base = the entry's
 *     next_due, so the new next_due advances by exactly $interval every cycle.
 *
 * Its own read is a best-effort ANCHOR lookup: an absent entry falls through to
 * the base = $now branch above.
 *
 * @param string $job_key     Job identifier (e.g. 'cron').
 * @param int    $interval    Job cadence in seconds.
 * @param int    $now         Current epoch timestamp (injectable in tests).
 * @param string $seed        Per-install seed.
 * @param int    $jitter_max  Max jitter in seconds (0 = no jitter).
 * @param string $ledger_dir  Directory that contains pfb_due_ledger.json.
 * @return void
 */
function pfb_due_ledger_mark_ran_anchored(
	string $job_key,
	int    $interval,
	int    $now,
	string $seed,
	int    $jitter_max,
	string $ledger_dir
): void {
	$entry = pfb_due_ledger_read_entry($job_key, $ledger_dir);

	$base = $now;
	if ($entry !== NULL
		&& $entry['next_due'] > 0
		&& $now >= $entry['next_due']
		&& ($now - $entry['next_due']) < $interval) {
		$base = $entry['next_due'];
	}

	$jitter = pfb_due_ledger_seeded_jitter($job_key, $seed, $jitter_max);
	pfb_due_ledger_write_entry($job_key, [
		'last_run' => $now,
		'next_due' => $base + $interval + $jitter,
		'jitter'   => $jitter,
	], $ledger_dir);
}

/**
 * pfb_next_tick_boundary — when does the next cron tick fire?
 *
 * The ADR-43 scheduler is one cron tick that fires every $tick_min minutes (the cron minute
 * field is "star-slash-N"), so it runs at each minute-of-hour that is a multiple of $tick_min,
 * rolling to :00 of the next hour. Given the current wall-clock, returns the next boundary so
 * the Update page can show "next run at" and "time remaining" for the actual scheduled cron
 * (not the legacy per-feed interval cadence).
 *
 * @param int $tick_min  Tick interval in minutes (the scheduler passes fixed 15).
 * @param int $cur_hour  Current hour (0–23).
 * @param int $cur_min   Current minute (0–59).
 * @param int $cur_sec   Current second (0–59).
 * @return array{0:int,1:int,2:int}  [next_hour (0–23), next_min (0–59), seconds_remaining].
 */
function pfb_next_tick_boundary(int $tick_min, int $cur_hour, int $cur_min, int $cur_sec): array
{
	$tick_min = max(1, $tick_min);
	$cur_hour_sec = ($cur_min * 60) + $cur_sec;

	$next_min = (intdiv($cur_min, $tick_min) + 1) * $tick_min;
	if ($next_min >= 60) {
		// The minute field never fires past :59, so it rolls to :00 of the next hour.
		return [($cur_hour + 1) % 24, 0, 3600 - $cur_hour_sec];
	}
	return [$cur_hour, $next_min, ($next_min * 60) - $cur_hour_sec];
}

/**
 * pfb_tick_seed — stable per-install seed for the due-ledger jitter.
 *
 * Uses the system hostname (stable across reboots unless the admin changes it).
 *
 * @return string  Non-empty seed string.
 */
function pfb_tick_seed(): string
{
	$h = php_uname('n');
	return ($h !== '') ? $h : 'pfblockerng';
}

/**
 * pfb_tick_due_jobs — which scheduled jobs are due this tick?
 *
 * Delegates to the due-ledger API for feed cron, SafeSearch, and apply reconciliation.
 * The $now, $seed, and $dbdir are injectable so PHPUnit can verify cadence without
 * filesystem or wall-clock dependencies; all three entries use zero jitter.
 *
 * @param int    $now            Current epoch timestamp.
 * @param string $seed           Per-install seed for seeded_jitter.
 * @param string $dbdir          Ledger directory (live = $pfb['dbdir']).
 * @param int    $cron_interval  Feed cron interval in seconds.
 * @param int    $bl_interval    Retained for caller compatibility; calendar BL ignores it.
 * @return array<string,bool>    Map of feed/apply job keys to due flags.
 */
function pfb_tick_due_jobs(
	int    $now,
	string $seed,
	string $dbdir,
	int    $cron_interval,
	int    $bl_interval
): array {
	$ss_refresh_due = pfb_due_ledger_is_due('ss_refresh', 900, $now, $seed, 0, $dbdir);

	return [
		'cron'       => pfb_due_ledger_is_due('cron',       $cron_interval, $now, $seed, 0,          $dbdir),
		'ss_refresh' => $ss_refresh_due,
		'apply_reconcile' => pfb_due_ledger_is_due('apply_reconcile', 900, $now, $seed, 0, $dbdir),
	];
}

/** Return due synthetic Extras entries, advancing only at scheduled occurrences. */
function pfb_schedule_extra_plan(array $model, array $state, int $now, DateTimeZone $timezone, ?array $cache = NULL): array
{
	$groups = array_filter(
		$model['entries'],
		static fn (mixed $_entry, string $id): bool => str_starts_with($id, 'extra:'),
		ARRAY_FILTER_USE_BOTH
	);
	foreach ($groups as $id => &$entry) {
		$item = $state['items'][$id] ?? NULL;
		if (is_array($item) && array_key_exists('last_completed_occurrence', $item)) {
			$entry['last_completed_occurrence'] = $item['last_completed_occurrence'];
		}
	}
	unset($entry);
	$plan = pfb_schedule_plan($groups, $model['default'], NULL, $now, $timezone);
	$due = [];
	if ($cache !== NULL) {
		$planner_due = array_fill_keys($plan['due'], TRUE);
		foreach ($groups as $id => $_entry) {
			$item = $state['items'][$id] ?? [];
			$unattempted = is_int($item['pending_occurrence'] ?? NULL)
				&& ($item['pending_attempted'] ?? FALSE) !== TRUE;
			if (($unattempted || isset($planner_due[$id]))
				&& is_array($cache[$id] ?? NULL)
				&& ($cache[$id]['next_due'] ?? PHP_INT_MAX) <= $now) {
				$due[$id] = TRUE;
			}
		}
	} else {
		$due = array_fill_keys($plan['due'], TRUE);
	}
	if (($groups['extra:dcc']['enabled'] ?? FALSE) && !pfb_geoip_generation_ready()) {
		$due['extra:dcc'] = TRUE;
	}
	return ['due' => array_keys($due), 'occurrences' => $plan['occurrences']];
}

/** Foreground production runner used while the dispatch lock is held. */
function pfb_schedule_extra_run(string $job, string $argument = '', bool &$changed = FALSE): bool
{
	global $pfb;
	$args = [];
	if ($job === 'dcc' || $job === 'bl') {
		$args[] = 'scheduled';
	}
	if ($argument !== '') {
		$args[] = $argument;
	}
	$status = pfb_reentry_exec($job, $args, $pfb['extraslog']);
	$changed = $status === 2 || $status === 3;
	return $status === 0 || $status === 2;
}

// ---------------------------------------------------------------------------
// ADR-43 — pending-apply helpers
// ---------------------------------------------------------------------------

/**
 * pfb_due_ledger_set_pending — mark a job as pending-apply.
 *
 * Reads and updates the existing entry while holding the ledger sidecar lock.
 * If no entry exists, creates a "due-now" placeholder with pending_apply=TRUE.
 *
 * The pending flag is cleared implicitly when pfb_due_ledger_mark_ran() writes a clean
 * {last_run, next_due, jitter} entry (no pending_apply key).
 *
 * @param string $job_key    Job identifier (e.g. 'cron', 'dcc', 'bl').
 * @param string $ledger_dir Directory that contains pfb_due_ledger.json.
 * @param float  $timeout_s  Bounded lock-acquire budget in seconds (issue #1780; injectable for tests).
 * @param array  $io         Test-only publication controls.
 * @return bool              TRUE only when the durable marker was published.
 */
function pfb_due_ledger_set_pending(string $job_key, string $ledger_dir, float $timeout_s = 5.0, array $io = []): bool
{
	return pfb_due_ledger_update_entry(
		$job_key,
		static function (?array $entry): array {
			$entry ??= ['last_run' => 0, 'next_due' => 0, 'jitter' => 0];
			$entry['pending_apply'] = TRUE;
			return $entry;
		},
		$ledger_dir,
		$io,
		$timeout_s
	);
}

/**
 * pfb_due_ledger_is_pending — is there a deferred apply pending for this job?
 *
 * Returns TRUE iff pfb_due_ledger_set_pending() has been called for this job and
 * pfb_due_ledger_mark_ran() has not yet cleared it.
 *
 * @param string $job_key    Job identifier (e.g. 'cron', 'dcc', 'bl').
 * @param string $ledger_dir Directory that contains pfb_due_ledger.json.
 * @return bool              TRUE when pending_apply is set and not yet cleared.
 */
function pfb_due_ledger_is_pending(string $job_key, string $ledger_dir): bool
{
	$entry = pfb_due_ledger_read_entry($job_key, $ledger_dir);
	return $entry !== NULL && !empty($entry['pending_apply']);
}

// When the entry is there and still ahead, the next check of a missing file is due now.
function pfb_dnsbl_files_allow_again(int $now, string $ledger_dir): void
{
	$entry = pfb_due_ledger_read_entry('dnsbl_files', $ledger_dir);
	if ($entry === NULL || $entry['next_due'] <= $now) {
		return;
	}
	$entry['next_due'] = $now;
	pfb_due_ledger_write_entry('dnsbl_files', $entry, $ledger_dir);
}

/**
 * pfblockerng_tick — ADR-43: apply-on-change due-ledger tick dispatcher.
 *
 * Reads the runtime schedule and handles synchronous Extras before separate-process feed
 * dispatch. SafeSearch and apply reconciliation run when their own due-ledger entries are due;
 * scheduled log maintenance (pfb_log_mgmt) runs only on an idle tick (see below).
 *
 * Lives here (not in the www/ dispatcher script) rather than the reverse so the
 * PHPUnit bootstrap can load and call the real entrypoint off-appliance: the www
 * script is never require()'d by the test suite, so before this move the tick had
 * zero off-box coverage (review finding ADR43-5). Both www dispatch verbs -- the direct
 * `pfblockerng.php tick` and the crontab's `cron-tick` (gated by .pfb_cron_disable) -- just
 * call this function.
 *
 * Apply-on-change (ADR-40 IP / ADR-10 DNSBL): a due job dispatches pfb_trigger, which
 * calls sync_package_pfblockerng() — ADR-40 gates alias apply on pfb_alias_set_different()
 * and ADR-10 uses zero-downtime swap for DNSBL; no apply happens when nothing changed.
 *
 * Calendar Extras use the General schedule directly: dcc is daily, and bl is daily or weekly;
 * neither job has independent jitter.
 *
 * Scheduled log maintenance (pfb_log_mgmt) runs after synchronous scheduled work finishes.
 * It remains deferred while a manual background pass or an earlier pass is still running,
 * because pfb_log_mgmt() rewrites the same logs those processes append to.
 *
 * $ps_lines is injectable for hermetic off-appliance tests; NULL preserves the
 * appliance's host process-table scan. $ss_refresh is an optional test seam; NULL calls
 * the production SafeSearch refresher. $ss_lock_opener and $ss_lock_timeout are test seams
 * for the bounded refresh lock; defaults use fopen() and a 5-second budget. The apply
 * reconciliation callable, lock opener, and timeout are equivalent test seams.
 */
function pfblockerng_tick(
	?array $ps_lines = NULL,
	?callable $ss_refresh = NULL,
	?callable $ss_lock_opener = NULL,
	float $ss_lock_timeout = 5.0,
	?callable $apply_reconcile = NULL,
	?callable $apply_lock_opener = NULL,
	float $apply_lock_timeout = 5.0,
	?callable $extra_runner = NULL,
	?callable $feed_runner = NULL,
	?callable $manual_runner = NULL
): void
{
	global $pfb;

	// issue #3515: a DNS Resolver disabled under pfB-DNS must not wait for the next apply; a pass that is running does it itself
	// issue #3538: so does the check of a pfB-DNS start (a listener the gateway did not bind, a start that never became ready), which the
	// tick reports as a notice while pfB-DNS is meant to serve and closes once a start is healthy; it also changes the proxy's listeners
	// live for an address that now binds or is gone (below)
	$pass_running = pfb_update_pass_running($ps_lines);
	if (!$pass_running) {
		pfb_dns_proxy_stand_down();
	}

	// issue #3515: a renewed Resolver certificate reaches the running gateway between applies, pushed on its control socket
	pfb_dns_proxy_certificate_sync();

	// issue #3556: a proxy that does not become ready within the budget is rolled back as a failed apply is, unless it is still starting
	// (issue #4671: judged by the gateway child its start recorded); with no gateway process alive
	// nothing is waited for or rolled back: a stopped service, or a restart between its stop and its launch, is no failed start
	if (!$pass_running && pfb_dns_proxy_saved() !== NULL && (pfb_dns_proxy_running() || isvalidpid(PFB_DNS_PROXY_DAEMON_PIDFILE))) {
		// issues #3598, #3599: an address the gateway's start could not assign yet is added live once it can be bound, and a listener the
		// command no longer names is removed live; the pair restarts only when the gateway does not take it. Every other restart stays with
		// the update pass (pfb_dns_proxy_ensure_running())
		$since = NULL;
		if (pfb_dns_proxy_ready() && !pfb_dns_proxy_restart_deferred() && ($why = pfb_dns_proxy_listeners_sync(pfb_dns_proxy_listener_list())) !== NULL) {
			pfb_logger("\nRestarting the DNS proxy: {$why}", 1);
			$since = pfb_dns_proxy_log_size();
			restart_service('pfb_dns_proxy');
		}
		pfb_dns_proxy_confirm_ready($since);
	}

	$now   = time();
	$seed  = pfb_tick_seed();
	$dbdir = $pfb['dbdir'];
	$runtime_model = NULL;
	$runtime_state = NULL;
	$runtime_cache = NULL;
	$runtime_ready = FALSE;
	$cache_ready = FALSE;
	$state_dir = (string) ($pfb['schedule_state_dir'] ?? '/usr/local/etc');
	$timezone = $pfb['schedule_timezone'] ?? date_default_timezone_get();
	if (!$timezone instanceof DateTimeZone) {
		try {
			$timezone = new DateTimeZone((string) $timezone);
		} catch (Throwable) {
			$timezone = NULL;
		}
	}
	if ($timezone instanceof DateTimeZone) {
		$runtime_model = pfb_schedule_runtime_config();
		$runtime_state = pfb_schedule_state_read($state_dir);
		$runtime_ready = $runtime_model !== NULL && $runtime_state !== NULL;
		if ($runtime_ready) {
			$runtime_cache = pfb_due_ledger_read_cache($dbdir, $runtime_model['config_hash']);
			if ($runtime_cache !== NULL) {
				$feed_wakeup_expected = FALSE;
				foreach ($runtime_model['entries'] as $id => $entry) {
					if (str_starts_with($id, 'extra:')) {
						if ($entry['enabled'] && !array_key_exists($id, $runtime_cache)) {
							$runtime_cache = NULL;
							break;
						}
						continue;
					}
					$feed_wakeup_expected = $feed_wakeup_expected || ($entry['enabled'] && $entry['has_active_rows']);
				}
				if ($runtime_cache !== NULL && $runtime_model['scheduled'] && $feed_wakeup_expected
					&& !array_key_exists('cron', $runtime_cache)) {
					$runtime_cache = NULL;
				}
			}
			$cache_ready = $runtime_cache !== NULL;
		}
	}
	if (!$runtime_ready || !$cache_ready) {
		logger(LOG_NOTICE, localize_text('Tick: scheduled feed runtime unavailable; cron selection suppressed.'), LOG_PREFIX_PKG_PFBLOCKERNG);
	}
	$clock_was_ahead = $runtime_ready && pfb_schedule_state_drop_future($runtime_state, $now) !== $runtime_state;
	// Set only when this tick backgrounds a manual pass that can still be writing logs.
	$dispatched = FALSE;

	// --- Due check ---
	$due = pfb_tick_due_jobs($now, $seed, $dbdir, 0, 0);
	$extra_plan = ($runtime_ready && $runtime_model !== NULL && $timezone instanceof DateTimeZone)
		? pfb_schedule_extra_plan($runtime_model, $runtime_state, $now, $timezone, $runtime_cache)
		: ['due' => [], 'occurrences' => []];

	// --- Dispatch manual pending apply and scheduled runtime work ---

	// The legacy ledger is consulted only for pending manual apply. Scheduled
	// selection uses the refreshed runtime cache and durable schedule state.
	$cron_entry = NULL;
	$cron_pending = FALSE;
	$cron_due = FALSE;
	$legacy_cron = pfb_due_ledger_read_entry('cron', $dbdir);
	if (is_array($legacy_cron) && (($legacy_cron['pending_apply'] ?? FALSE) === TRUE)) {
		$cron_entry = $legacy_cron;
		$cron_pending = TRUE;
	}
	if (pfb_pending_changes()) {
		$cron_pending = TRUE;
		$cron_entry ??= ['last_run' => 0, 'next_due' => 0, 'jitter' => 0, 'pending_apply' => TRUE];
	}
	if ($runtime_ready && $cache_ready && $runtime_model !== NULL) {
		$cache = pfb_due_ledger_read_cache($dbdir, $runtime_model['config_hash']);
		$schedule_entry = is_array($cache['cron'] ?? NULL) ? $cache['cron'] : NULL;
		if (!$cron_pending) {
			$cron_entry = $schedule_entry;
			$cron_pending = is_array($cron_entry) && !empty($cron_entry['pending_apply']);
		}
		$cron_due = is_array($schedule_entry) && (($schedule_entry['next_due'] ?? PHP_INT_MAX) <= $now);
	}
	$enabled_fail_headers = [];
	if ($runtime_model !== NULL) {
		foreach ($runtime_model['entries'] as $id => $entry) {
			if ($entry['enabled'] && !str_starts_with($id, 'extra:')) {
				$enabled_fail_headers[substr($id, strpos($id, ':') + 1)] = TRUE;
			}
		}
	}
	$fail_due = FALSE;
	foreach (['denydir', 'permitdir', 'matchdir', 'nativedir', 'dnsdir'] as $folder_key) {
		if (!empty($pfb[$folder_key])) {
			foreach (glob($pfb[$folder_key] . '/*.fail') ?: [] as $fail_file) {
				if (isset($enabled_fail_headers[basename($fail_file, '.fail')])) {
					$fail_due = TRUE;
					break 2;
				}
			}
		}
	}
	// A missing manifest, its TOP1M list, or the module settings dispatches like a *.fail
	// marker, behind the same scheduled-updates gate (issue #2607). The hour ledger keeps
	// a pass that does not put the files back from running on every check.
	$manifest_path = (string) ($pfb['unbound_py_sources'] ?? '');
	// An empty path is a broken setting, not a missing file, and would retry every tick forever.
	$module_gone = pfb_dnsbl_module_file_gone($pfb);
	if (!$module_gone) {
		pfb_dnsbl_files_allow_again($now, $dbdir);
	}
	$manifest_due = $runtime_ready && $runtime_model !== NULL && $runtime_model['scheduled']
		&& $manifest_path !== '' && $module_gone
		&& pfb_due_ledger_is_due('dnsbl_files', 3600, $now, $seed, 0, $dbdir);
	$scheduled_due = $runtime_ready && $cache_ready && $runtime_model !== NULL
		&& $runtime_model['scheduled'] && $cron_due;
	$scheduled_due = $scheduled_due || ($runtime_ready && $runtime_model !== NULL
		&& $runtime_model['scheduled'] && $fail_due);
	$runtime_pending = FALSE;
	if ($runtime_ready && $runtime_model !== NULL && is_array($runtime_state)) {
		foreach ($runtime_model['entries'] as $id => $entry) {
			if ($entry['enabled'] && !str_starts_with($id, 'extra:')
				&& is_int($runtime_state['items'][$id]['pending_occurrence'] ?? NULL)) {
				$runtime_pending = TRUE;
				break;
			}
		}
	}
	$extras_due = $runtime_ready && $extra_plan['due'] !== [];

	// Active schedule cache and durable markers have one owner: the scheduled process.
	// Hold both locks through Extras, feed checks, apply work, and final cache publication.
	if ($cron_pending || $scheduled_due || $extras_due || $runtime_pending || $manifest_due
		|| ($runtime_ready && !$cache_ready) || $clock_was_ahead) {
		$dispatch_owner = !isset($GLOBALS['pfb_schedule_dispatch_lock'])
			|| !is_resource($GLOBALS['pfb_schedule_dispatch_lock']);
		$feed_pass_owner = !isset($GLOBALS['pfb_feed_pass_lock'])
			|| !is_resource($GLOBALS['pfb_feed_pass_lock']);
		$pfb_tick_contended = FALSE;
		if (!pfb_schedule_dispatch_begin(0.1, $pfb_tick_contended)) {
			logger(LOG_INFO, $pfb_tick_contended
				? localize_text('Tick: scheduled work deferred (another tick is running).')
				: localize_text('Tick: scheduled work skipped -- the scheduler dispatcher lock could not be acquired; see the pfBlockerNG log.'),
				LOG_PREFIX_PKG_PFBLOCKERNG);
		} elseif (!pfb_feed_pass_begin('scheduled', $pfb_tick_contended)) {
			logger(LOG_INFO, $pfb_tick_contended
				? localize_text('Tick: scheduled work deferred (another feed pass is running).')
				: localize_text('Tick: scheduled work skipped -- the feed-pass lock could not be acquired; see the pfBlockerNG log.'),
				LOG_PREFIX_PKG_PFBLOCKERNG);
			if ($dispatch_owner) {
				pfb_schedule_dispatch_release();
			}
		} else {
			try {
				do {
				$dcc_changed = $bl_changed = FALSE;
				if ($clock_was_ahead && pfb_schedule_state_update(static fn (array $state): array => pfb_schedule_state_drop_future($state, $now), $state_dir)) {
					logger(LOG_WARNING, localize_text('Tick: times recorded for scheduled checks lie in the future and were dropped.'), LOG_PREFIX_PKG_PFBLOCKERNG);
				}
				$runtime_model = pfb_schedule_runtime_config();
				$runtime_state = pfb_schedule_state_read($state_dir);
				$runtime_ready = $runtime_model !== NULL && $runtime_state !== NULL;
				$cache_ready = $runtime_ready && pfb_schedule_cache_refresh(
					$runtime_model,
					$runtime_state,
					$now,
					$timezone,
					$dbdir,
					is_array($pfb['schedule_cache_io'] ?? NULL) ? $pfb['schedule_cache_io'] : []
				);
				$runtime_cache = $runtime_ready && $cache_ready
					? pfb_due_ledger_read_cache($dbdir, $runtime_model['config_hash']) : NULL;
				if (!$runtime_ready || !$cache_ready || !is_array($runtime_cache)) {
					logger(LOG_NOTICE, localize_text('Tick: schedule-cache generation failed; scheduled work suppressed.'), LOG_PREFIX_PKG_PFBLOCKERNG);
					break;
				}

				$extra_plan = pfb_schedule_extra_plan($runtime_model, $runtime_state, $now, $timezone, $runtime_cache);
				$groups = array_filter(
					$runtime_model['entries'],
					static fn (mixed $_entry, string $id): bool => !str_starts_with($id, 'extra:'),
					ARRAY_FILTER_USE_BOTH
				);
				foreach ($groups as $id => &$entry) {
					$item = $runtime_state['items'][$id] ?? NULL;
					if (is_array($item) && array_key_exists('last_completed_occurrence', $item)) {
						$entry['last_completed_occurrence'] = $item['last_completed_occurrence'];
					}
				}
				unset($entry);
				$feed_plan = $runtime_model['scheduled']
					? pfb_schedule_plan($groups, $runtime_model['default'], NULL, $now, $timezone)
					: ['due' => [], 'occurrences' => []];
				$occurrences = $extra_plan['occurrences'] + $feed_plan['occurrences'];
				$state_published = $occurrences === [] || pfb_schedule_state_set_pending(
					$occurrences,
					$state_dir,
					is_array($pfb['schedule_state_io'] ?? NULL) ? $pfb['schedule_state_io'] : []
				);
				if ($state_published && $occurrences !== []) {
					$state_published = pfb_schedule_state_update(
						static function (array $state) use ($occurrences): array {
							foreach ($occurrences as $id => $occurrence) {
								$item = $state['items'][$id] ?? [];
								if (($item['pending_occurrence'] ?? -1) < $occurrence) {
									$item['pending_occurrence'] = $occurrence;
									unset($item['pending_attempted']);
									$state['items'][$id] = $item;
								}
							}
							return $state;
						},
						$state_dir,
						is_array($pfb['schedule_state_io'] ?? NULL) ? $pfb['schedule_state_io'] : []
					);
				}
				$runtime_state = $state_published ? pfb_schedule_state_read($state_dir) : NULL;
				if (!is_array($runtime_state)) {
					logger(LOG_NOTICE, localize_text('Tick: scheduled work reservation failed; pass suppressed.'), LOG_PREFIX_PKG_PFBLOCKERNG);
					break;
				}

				$extra_ids = array_fill_keys($extra_plan['due'], TRUE);
				$runner = $extra_runner ?? static function (string $job, string $argument = '', bool &$changed = FALSE): bool {
					return pfb_schedule_extra_run($job, $argument, $changed);
				};
				foreach (['extra:dcc', 'extra:bl'] as $id) {
					if (!isset($extra_ids[$id])) {
						continue;
					}
					$argument = '';
					if ($id === 'extra:bl') {
						$blconfig = PfbConfig::readSection('installedpackages/pfblockerngblacklist');
						$selected = array_flip(explode(',', (string) ($blconfig['blacklist_selected'] ?? '')));
						$names = [];
						foreach (($blconfig['item'] ?? []) as $item) {
							if (is_array($item) && isset($selected[$item['xml'] ?? '']) && !empty($item['selected'])) {
								$names[] = $item['xml'];
							}
						}
						$argument = pfb_filter(implode(',', $names), PFB_FILTER_CSV, 'Tick bl dispatch');
						if ($pfb['enable'] !== PfbToggle::On || $argument === '') {
							continue;
						}
					}
					try {
						$changed = FALSE;
						$ok = $runner($id === 'extra:dcc' ? 'dcc' : 'bl', $argument, $changed);
						$dcc_changed = $dcc_changed || ($id === 'extra:dcc' && $changed);
					} catch (Throwable $error) {
						$ok = FALSE;
						logger(LOG_WARNING, localize_text("Scheduled Extra failed [ {$id} ]: {$error->getMessage()}"), LOG_PREFIX_PKG_PFBLOCKERNG);
					}
					$occurrence = $runtime_state['items'][$id]['pending_occurrence'] ?? NULL;
					if ($ok && is_int($occurrence)) {
						pfb_schedule_state_record_outcome($id, PfbScheduleTerminalResult::Success, $state_dir, $now, [], $occurrence);
					} elseif (!$ok && is_int($occurrence)) {
						pfb_schedule_state_update(
							static function (array $state) use ($id, $occurrence): array {
								if (($state['items'][$id]['pending_occurrence'] ?? NULL) === $occurrence) {
									$state['items'][$id]['pending_attempted'] = TRUE;
								}
								return $state;
							},
							$state_dir
						);
					}
					// issue #4101: a category database that waits to be read starts an Update; with DNSBL off nothing reads it.
					if ($id === 'extra:bl' && ($pfb['dnsbl'] ?? NULL) === PfbToggle::On) {
						foreach (explode(',', $argument) as $name) {
							$bl_changed = $bl_changed || file_exists("{$dbdir}/{$name}/{$name}.update");
						}
					}
				}
				if (!pfb_geoip_generation_ready()) {
					pfb_mark_pending_changes();
					pfb_due_ledger_set_pending('cron', $dbdir);
					break;
				}
				if ($cron_pending) {
					logger(LOG_NOTICE, localize_text('Tick: dispatching pending manual apply.'), LOG_PREFIX_PKG_PFBLOCKERNG);
					unset($cron_entry['pending_apply']);
					if (!pfb_due_ledger_write_entry('cron', $cron_entry, $dbdir)) {
						logger(LOG_NOTICE, localize_text('Tick: pending manual apply ledger update failed.'), LOG_PREFIX_PKG_PFBLOCKERNG);
						break;
					}
					$manual = $manual_runner ?? static function (): bool {
						return sync_package_pfblockerng(['scope' => 'both', 'force' => FALSE, 'trigger' => 'manual']);
					};
					$dispatched = TRUE;
					if (!$manual()) {
						pfb_mark_pending_changes();
						pfb_due_ledger_set_pending('cron', $dbdir);
						pfb_sync_apply_record('failed', 'apply failed; pending changes kept', $dbdir);
						break;
					}
				}
				if ($manifest_due && ($cron_pending || !pfb_dnsbl_module_file_gone($pfb))) {
					if ($cron_pending && pfb_dnsbl_module_file_gone($pfb)) {
						pfb_due_ledger_mark_ran('dnsbl_files', 3600, $now, $seed, 0, $dbdir);
					} else {
						pfb_dnsbl_files_allow_again($now, $dbdir);
					}
					$manifest_due = FALSE;
				}

				$runtime_state = pfb_schedule_state_read($state_dir);
				$feed_due = FALSE;
				if (is_array($runtime_state) && $runtime_model['scheduled']) {
					foreach ($groups as $id => $entry) {
						if ($entry['enabled'] && array_key_exists('pending_occurrence', $runtime_state['items'][$id] ?? [])) {
							$feed_due = TRUE;
							break;
						}
					}
				}
				$bl_changed = $bl_changed && !$cron_pending;	// the pending apply has read it
				$feed_due = $feed_due || $fail_due || $manifest_due || $bl_changed;
				if ($feed_due) {
					if ($manifest_due) {
						if (pfb_dnsbl_lists_configured() && pfb_dnsbl_lists_missing($pfb)) {
							logger(LOG_NOTICE, localize_text('Tick: DNSBL manifest absent - this pass rebuilds it.'),
								LOG_PREFIX_PKG_PFBLOCKERNG);
						} else {
							logger(LOG_NOTICE, localize_text("Tick: the module's settings are gone and are written again."),
								LOG_PREFIX_PKG_PFBLOCKERNG);
						}
					}
					logger(LOG_NOTICE, localize_text('Tick: running scheduled feed pass.'), LOG_PREFIX_PKG_PFBLOCKERNG);
					try {
						($feed_runner ?? static fn (bool $module_file_gone = FALSE): bool => pfblockerng_sync_cron(module_file_gone: $module_file_gone))($manifest_due || $bl_changed);
					} catch (Throwable $error) {
						logger(LOG_WARNING, localize_text("Scheduled feed pass failed: {$error->getMessage()}"), LOG_PREFIX_PKG_PFBLOCKERNG);
					}
					if ($manifest_due) {
						if (pfb_dnsbl_module_file_gone($pfb)) {
							pfb_due_ledger_mark_ran('dnsbl_files', 3600, $now, $seed, 0, $dbdir);
						} else {
							pfb_dnsbl_files_allow_again($now, $dbdir);
						}
					}
				}
				if ($dcc_changed && !$feed_due && !$cron_pending) {
					$apply = $manual_runner ?? static fn (): bool => sync_package_pfblockerng([
						'scope' => 'both', 'force' => FALSE, 'trigger' => 'cron',
					]);
					if (!$apply()) {
						pfb_mark_pending_changes();
						pfb_due_ledger_set_pending('cron', $dbdir);
					}
				}

				$runtime_state = pfb_schedule_state_read($state_dir);
				if (is_array($runtime_state)) {
					pfb_schedule_cache_refresh($runtime_model, $runtime_state, $now, $timezone, $dbdir);
				}
				} while (FALSE);
			} finally {
				if ($feed_pass_owner) {
					pfb_feed_pass_release();
				}
				if ($dispatch_owner) {
					pfb_schedule_dispatch_release();
				}
			}
		}
	}
	// SafeSearch CNAME freshness: independent 900-second due-ledger cadence.
	if ($due['ss_refresh']) {
		$ss_lock_path = "{$dbdir}/pfb_ss_refresh.lock";
		$ss_default_opener = ($ss_lock_opener === NULL);
		$ss_lock = $ss_default_opener ? pfb_lock_open($ss_lock_path) : $ss_lock_opener($ss_lock_path);
		if ($ss_lock === FALSE) {
			pfb_logger("\nTick: SafeSearch lock open failed [ {$ss_lock_path} ]", 2);
		} else {
			$ss_lock_timed_out = FALSE;
			if (!pfb_flock_bounded($ss_lock, LOCK_EX, $ss_lock_timeout, $ss_lock_timed_out)) {
				$reason = $ss_lock_timed_out ? 'timed out' : 'acquire failed';
				pfb_logger("\nTick: SafeSearch lock {$reason} [ {$ss_lock_path} ]", 2);
				if ($ss_default_opener) {
					@fclose($ss_lock);
				}
			} else {
				try {
					// Another tick may have completed while this one waited for the lock.
					if (pfb_due_ledger_is_due('ss_refresh', 900, $now, $seed, 0, $dbdir)) {
						if ($ss_refresh !== NULL) {
							$ss_refresh();
						} else {
							pfblockerng_ss_refresh();
						}
						pfb_due_ledger_mark_ran_anchored('ss_refresh', 900, $now, $seed, 0, $dbdir);
					}
				} finally {
					@flock($ss_lock, LOCK_UN);
					@fclose($ss_lock);
				}
			}
		}
	}

	// ADR-61: apply-stage reconciliation has its own zero-jitter 900-second
	// ledger entry, independent of feed tick cadence. Only apply entries are touched.
	if ($due['apply_reconcile']) {
		$apply_lock_path = "{$dbdir}/pfb_apply_reconcile.lock";
		$apply_default_opener = ($apply_lock_opener === NULL);
		$apply_lock = $apply_default_opener ? pfb_lock_open($apply_lock_path) : $apply_lock_opener($apply_lock_path);
		if ($apply_lock === FALSE || !is_resource($apply_lock)) {
			pfb_logger("\nTick: apply reconciliation lock open failed [ {$apply_lock_path} ]", 2);
		} else {
			$apply_lock_timed_out = FALSE;
			if (!pfb_flock_bounded($apply_lock, LOCK_EX, $apply_lock_timeout, $apply_lock_timed_out)) {
				$reason = $apply_lock_timed_out ? 'timed out' : 'acquire failed';
				pfb_logger("\nTick: apply reconciliation lock {$reason} [ {$apply_lock_path} ]", 2);
				if ($apply_default_opener) {
					@fclose($apply_lock);
				}
			} else {
				try {
					// Another tick may have completed while this one waited for the lock.
					if (pfb_due_ledger_is_due('apply_reconcile', 900, $now, $seed, 0, $dbdir)) {
						// A running feed pass rewrites the mirrors the IP retry replays: with an open IP apply entry, skip and stay
						// due while one runs (pfb_feed_pass_begin() logs the skip). One ledger read serves the lock and the loop.
						$open_entries = pfb_sync_status_list_open($dbdir);
						$has_ip_apply = FALSE;
						foreach ($open_entries as $entry) {
							if ($entry['facility'] === 'ip' && $entry['stage'] === 'apply') {
								$has_ip_apply = TRUE;
								break;
							}
						}
						$feed_owner = !isset($GLOBALS['pfb_feed_pass_lock']) || !is_resource($GLOBALS['pfb_feed_pass_lock']);
						if (!$has_ip_apply || pfb_feed_pass_begin('apply-reconcile')) {
							try {
								if ($apply_reconcile !== NULL) {
									$apply_reconcile();
								} else {
									foreach ($open_entries as $entry) {
										if ($entry['stage'] !== 'apply') {
											continue;
										}
										if ($entry['facility'] === 'ip') {
											pfb_ip_apply_retry($entry['item']);
										} elseif ($entry['facility'] === 'dnsbl') {
											pfb_dnsbl_apply_retry();
										}
									}
								}
								pfb_due_ledger_mark_ran_anchored('apply_reconcile', 900, $now, $seed, 0, $dbdir);
							} finally {
								if ($has_ip_apply && $feed_owner) {
									pfb_feed_pass_release();
								}
							}
						}
					}
				} catch (Throwable $e) {
					pfb_logger("\nTick: apply reconciliation failed: {$e->getMessage()}", 2);
				} finally {
					@flock($apply_lock, LOCK_UN);
					if ($apply_default_opener) {
						@fclose($apply_lock);
					}
				}
			}
		}
	}

	// Scheduled log maintenance (issue #573) runs after synchronous scheduled work.
	// pfb_log_mgmt() self-gates by its configured per-log line/age caps, so most calls
	// are a no-op. It is skipped when THIS tick backgrounded a manual pass ($dispatched)
	// or an earlier pass is still running
	// (pfb_update_pass_running()) -- both append to the same log files pfb_log_mgmt()'s
	// tail-to-temp-then-cat-over trim reads/truncates/rewrites, and racing that window
	// against a live writer loses whatever it appends meanwhile.
	if (!$dispatched && !pfb_update_pass_running($ps_lines)) {
		pfb_log_mgmt();
	} elseif ($dispatched) {
		// Skip is observable on the pfblockerng_syslog.log surface (issue #1769
		// B3/B4: pfb_syslog_emit is the only mechanism that reaches it) -- never
		// $pfb['log'], whose byte-identity on a dispatching tick is pinned and
		// which pfb_log_mgmt() itself trims.
		pfb_syslog_emit(localize_text('Tick: log maintenance skipped (this tick dispatched an update pass).'));
	} else {
		// Same surface as the $dispatched arm (issue #1769 B4): writing this to
		// $pfb['log'] would grow the very file whose trim is being deferred.
		pfb_syslog_emit(localize_text('Tick: log maintenance deferred (an update pass is running).'));
	}
}

// ---------------------------------------------------------------------------
// ADR-61 — Sync-status ledger: a general-purpose open-issues ledger recording
// {facility, item, stage} -> {message, first_seen, last_seen} in
// pfb_sync_status.json under a ledger dir, mirroring pfb_due_ledger_*'s pure,
// clock-injectable, atomic-write idiom above. Writers/clearers live in
// pfblockerng.inc; pfblockerng_tick() (above) retries open stage=apply entries
// when apply_reconcile is due. Tests: tests/php/PfbSyncStatusLedgerTest.php
// ---------------------------------------------------------------------------

/**
 * pfb_sync_status_read_all — read the full ledger as a nested array.
 *
 * The file is only replaced whole by rename(), so this read takes no lock.
 * An absent file, an empty file, an unreadable file, or damaged JSON reads as
 * an empty ledger and never throws. $corrupt is TRUE only when the path exists
 * but is not a readable object ledger: a non-file, an unreadable file, or JSON
 * that is not an object. An absent or empty file is an empty ledger.
 *
 * @param string    $ledger_dir Directory that contains pfb_sync_status.json.
 * @param bool|null $corrupt    Out param: TRUE iff the file exists but is unreadable, not JSON, or not an object.
 *                              The return value is unchanged (fail-open); a caller that must tell damage from an
 *                              empty ledger (the metrics export) reads this instead.
 * @return array<string,array<string,array<string,array{message:string,first_seen:int,last_seen:int}>>>
 */
function pfb_sync_status_read_all(string $ledger_dir, ?bool &$corrupt = NULL): array
{
	$corrupt = FALSE;
	$path = $ledger_dir . '/pfb_sync_status.json';
	if (!is_file($path)) {
		$corrupt = file_exists($path);	// a directory at the path is damage; a missing file is just an empty ledger
		return [];
	}
	$raw = @file_get_contents($path);
	if ($raw === FALSE) {
		$corrupt = TRUE;
		return [];
	}
	if ($raw === '') {
		return [];
	}
	$data = json_decode($raw, TRUE);
	$corrupt = !is_array($data) || ($data !== [] && array_is_list($data));
	return is_array($data) ? $data : [];	// corrupt/non-object -> empty, fail-open
}

/**
 * pfb_sync_status_write_all — atomically persist the full ledger.
 *
 * Silent no-op when the folder is missing or not writable. Stages a unique
 * file in that folder (mode 0600) and renames it over the ledger. A stage
 * created in another folder, a short write, or a failed rename is removed.
 *
 * @param array  $data       Full ledger structure (see pfb_sync_status_read_all()).
 * @param string $ledger_dir Directory that contains pfb_sync_status.json.
 * @return void
 */
function pfb_sync_status_write_all(array $data, string $ledger_dir): void
{
	$path = $ledger_dir . '/pfb_sync_status.json';
	$json = json_encode($data, JSON_PRETTY_PRINT);
	if ($json === FALSE) {
		// Invalid UTF-8 makes json_encode() return FALSE. Writing that would replace the ledger with an empty file.
		return;
	}
	// tempnam() falls back to another folder and warns when this folder is missing or not writable.
	$tmp = @tempnam($ledger_dir, '.pfb_sync_status.');
	if ($tmp === FALSE || realpath(dirname($tmp)) !== realpath($ledger_dir)) {
		if (is_string($tmp)) {
			@unlink($tmp);
		}
		return;
	}
	if (@file_put_contents($tmp, $json) !== strlen($json) || !@rename($tmp, $path)) {
		@unlink($tmp);
	}
}

/**
 * pfb_sync_status_locked — run $fn with an exclusive cross-process lock held for the
 * WHOLE read-modify-write span, not just the final write. Closes the TOCTOU window
 * between pfb_sync_status_read_all() and pfb_sync_status_write_all() that would
 * otherwise let two concurrent writers (e.g. the tick's synchronous apply-retry step
 * racing a still-running backgrounded sync pass) silently discard one another's update.
 *
 * @param string   $ledger_dir Directory that contains pfb_sync_status.json.
 * @param callable $fn         The read-modify-write body to run under the lock.
 * @param float    $timeout_s  Bounded EX-acquire budget in seconds (issue #1780).
 * @return void
 */
function pfb_sync_status_locked(string $ledger_dir, callable $fn, float $timeout_s = 5.0): void
{
	$lock_path = $ledger_dir . '/pfb_sync_status.json.lock';
	$fp        = pfb_lock_open($lock_path);
	if ($fp === FALSE) {
		$fn();	// can't open (unwritable dir) -- degrade to best-effort, same fail-open contract as write_all()
		return;
	}
	if (!pfb_flock_bounded($fp, LOCK_EX, $timeout_s)) {
		fclose($fp);
		// issue #1780: the acquire timed out -- log it loudly (observable, was
		// silent) before degrading to the same fail-open contract as above.
		$message = "\nADR-61: sync-status ledger lock timed out [ {$lock_path} ] -- proceeding unlocked";
		if (function_exists('pfb_logger')) {
			pfb_logger($message, 2);
		} else {
			logger(LOG_ERR, $message);
		}
		$fn();
		return;
	}
	try {
		// Staged files of writes that were interrupted, an earlier version's included. By age: a writer whose lock wait ran out stages without the lock.
		foreach ([...(glob("{$ledger_dir}/.pfb_sync_status.*") ?: []), "{$ledger_dir}/pfb_sync_status.json.tmp"] as $stale) {
			if (is_file($stale) && time() - (int) @filemtime($stale) > 3600) {
				@unlink($stale);
			}
		}
		$fn();
	} finally {
		flock($fp, LOCK_UN);
		fclose($fp);
	}
}

/**
 * pfb_sync_status_open — open (or refresh) one {facility,item,stage} entry.
 *
 * Idempotent by key: opening an already-open key updates message/last_seen in
 * place and preserves the original first_seen — it never duplicates the entry.
 *
 * @param string        $facility   'ip' | 'dnsbl'.
 * @param string        $item       The alias/group/feed name the entry is about.
 * @param string        $stage      'download' | 'script' | 'parse' | 'publish' | 'apply' | 'dedup' | 'limit'.
 * @param string        $message    Human-readable failure description.
 * @param string        $ledger_dir Directory that contains pfb_sync_status.json.
 * @param callable|null $clock_fn   Returns the current epoch timestamp; defaults to time().
 * @param float         $timeout_s  Bounded acquire budget for the sidecar lock.
 * @return void
 */
function pfb_sync_status_open(
	string    $facility,
	string    $item,
	string    $stage,
	string    $message,
	string    $ledger_dir,
	?callable $clock_fn = null,
	float     $timeout_s = 5.0
): void {
	$now = ($clock_fn !== NULL) ? $clock_fn() : time();
	pfb_sync_status_locked($ledger_dir, function () use ($facility, $item, $stage, $message, $now, $ledger_dir) {
		$data = pfb_sync_status_read_all($ledger_dir);
		$existing   = $data[$facility][$item][$stage] ?? NULL;
		$first_seen = (is_array($existing) && isset($existing['first_seen'])) ? $existing['first_seen'] : $now;

		$data[$facility][$item][$stage] = [
			'message'    => $message,
			'first_seen' => $first_seen,
			'last_seen'  => $now,
		];
		pfb_sync_status_write_all($data, $ledger_dir);
	}, $timeout_s);
}

/**
 * pfb_sync_status_close — clear one {facility,item,stage} entry, if open.
 *
 * Closing an absent key is a safe no-op — no write, no exception.
 *
 * @param string $facility   'ip' | 'dnsbl'.
 * @param string $item       The alias/group/feed name the entry is about.
 * @param string $stage      'download' | 'script' | 'parse' | 'publish' | 'apply' | 'dedup' | 'limit'.
 * @param string $ledger_dir Directory that contains pfb_sync_status.json.
 * @param float  $timeout_s  Bounded acquire budget for the sidecar lock.
 * @return void
 */
function pfb_sync_status_close(string $facility, string $item, string $stage, string $ledger_dir, float $timeout_s = 5.0): void
{
	pfb_sync_status_locked($ledger_dir, function () use ($facility, $item, $stage, $ledger_dir) {
		$data = pfb_sync_status_read_all($ledger_dir);
		if (!isset($data[$facility][$item][$stage])) {
			return;	// absent key -- safe no-op
		}
		unset($data[$facility][$item][$stage]);
		if (empty($data[$facility][$item])) {
			unset($data[$facility][$item]);
		}
		if (empty($data[$facility])) {
			unset($data[$facility]);
		}
		pfb_sync_status_write_all($data, $ledger_dir);
	}, $timeout_s);
}

/**
 * pfb_sync_status_list_open — enumerate open entries, optionally filtered by facility.
 *
 * @param string      $ledger_dir Directory that contains pfb_sync_status.json.
 * @param string|null $facility   'ip' | 'dnsbl' | NULL for every facility.
 * @return list<array{facility:string,item:string,stage:string,message:string,first_seen:int,last_seen:int}>
 */
function pfb_sync_status_list_open(string $ledger_dir, ?string $facility = null): array
{
	return pfb_sync_status_flatten(pfb_sync_status_read_all($ledger_dir), $facility);
}

/**
 * pfb_sync_status_flatten — the open entries of an already-read ledger snapshot.
 *
 * @param array<mixed> $data     A pfb_sync_status_read_all() result.
 * @param string|null  $facility 'ip' | 'dnsbl' | NULL for every facility.
 * @return list<array{facility:string,item:string,stage:string,message:string,first_seen:int,last_seen:int}>
 */
function pfb_sync_status_flatten(array $data, ?string $facility = null): array
{
	$out  = [];
	foreach ($data as $fac => $items) {
		if ($facility !== NULL && $fac !== $facility) {
			continue;
		}
		if (!is_array($items)) {
			continue;	// corrupt shape -- skip, never throw
		}
		foreach ($items as $item => $stages) {
			if (!is_array($stages)) {
				continue;
			}
			foreach ($stages as $stage => $entry) {
				if (!is_array($entry)) {
					continue;
				}
				$out[] = [
					'facility'   => (string) $fac,
					'item'       => (string) $item,
					'stage'      => (string) $stage,
					'message'    => (string) ($entry['message'] ?? ''),
					'first_seen' => (int) ($entry['first_seen'] ?? 0),
					'last_seen'  => (int) ($entry['last_seen'] ?? 0),
				];
			}
		}
	}
	return $out;
}

/**
 * pfb_ip_download_ledger_update — translate one IP feed's download result into the
 * sync-status ledger. FALSE opens facility=ip stage=download for $item; TRUE closes
 * the same key. Extracted from the download loop so the ledger write is unit-testable
 * without invoking the full sync_package_pfblockerng() pass.
 *
 * @param bool   $download_ok TRUE when pfb_download() succeeded for this item.
 * @param string $item        The alias/feed header identifying this download.
 * @param string $message     Human-readable failure text (ignored on success).
 * @param string $ledger_dir  Directory that contains pfb_sync_status.json.
 * @return void
 */
function pfb_ip_download_ledger_update(bool $download_ok, string $item, string $message, string $ledger_dir): void
{
	if ($download_ok) {
		pfb_sync_status_close('ip', $item, 'download', $ledger_dir);
	} else {
		pfb_sync_status_open('ip', $item, 'download', $message, $ledger_dir);
	}
}

/**
 * pfb_dnsbl_download_ledger_update — translate one DNSBL feed's download result into
 * the sync-status ledger. FALSE opens facility=dnsbl stage=download for $item; TRUE
 * closes the same key. Mirrors pfb_ip_download_ledger_update() (issue #998).
 *
 * @param bool   $download_ok TRUE when pfb_download() succeeded for this item.
 * @param string $item        The pfB_/DNSBL_-prefixed alias, NOT the per-row $header --
 *                             the widget's deep-link match depends on the prefix.
 * @param string $message     Human-readable failure text (ignored on success).
 * @param string $ledger_dir  Directory that contains pfb_sync_status.json.
 * @return void
 */
function pfb_dnsbl_download_ledger_update(bool $download_ok, string $item, string $message, string $ledger_dir): void
{
	if ($download_ok) {
		pfb_sync_status_close('dnsbl', $item, 'download', $ledger_dir);
	} else {
		pfb_sync_status_open('dnsbl', $item, 'download', $message, $ledger_dir);
	}
}

/**
 * pfb_sync_status_dedup_check — mirror the shell's "Sanity check" line (pfblockerng.sh's
 * closingprocess(), 'Database Sanity check [ PASSED / FAILED ]') into the IP dedup ledger
 * key.
 * FAILED opens facility=ip item=dedup stage=dedup; PASSED closes it. No line recorded yet
 * (dedup never run) is left untouched -- nothing known to report either way.
 *
 * @param string $log_path   Absolute path to pfblockerng.log.
 * @param string $ledger_dir Directory that contains pfb_sync_status.json.
 * @return void
 */
function pfb_sync_status_dedup_check(string $log_path, string $ledger_dir): void
{
	// issue #1052: bounded tail read, not @file() of the WHOLE log -- a 'nolimit'
	// log has no size cap. The sanity line is written every dedup pass, so the
	// last match always sits within this trailing window.
	$tail_bytes = 65536;

	$fh = @fopen($log_path, 'rb');
	if ($fh === FALSE) {
		return;
	}
	$stat   = fstat($fh);
	$size   = ($stat !== FALSE) ? $stat['size'] : 0;
	$offset = ($size > $tail_bytes) ? $size - $tail_bytes : 0;
	if (fseek($fh, $offset) === -1) {
		fclose($fh);
		return;
	}
	$tail = stream_get_contents($fh);
	fclose($fh);
	if ($tail === FALSE) {
		return;
	}

	$last = '';
	foreach (explode("\n", $tail) as $line) {
		if (strpos($line, 'Sanity check') !== FALSE) {
			$last = $line;
		}
	}
	if ($last === '') {
		return;
	}

	if (strpos($last, 'PASSED') !== FALSE) {
		pfb_sync_status_close('ip', 'dedup', 'dedup', $ledger_dir);
	} else {
		pfb_sync_status_open('ip', 'dedup', 'dedup', trim($last), $ledger_dir);
	}
}

/**
 * pfb_sync_status_close_removed_alias — close the ALIAS-PASS-managed ledger entries for
 * an IP/DNSBL alias removed by our own WebUI (renamed or deleted). $gtype selects the
 * key shape (pfb_ip/dnsbl_download_ledger_update's own prefix/suffix rules); an empty
 * $aliasname or an unrecognized $gtype (e.g. 'geoip') is a no-op.
 *
 * 'download', 'script' and 'limit' close: they are alias-pass-managed, and a removed alias
 * never gets another pass to run their paired clears (issue #1014/#1019, #2060). 'apply'
 * is tick-managed and 'parse' Python-managed -- both reconcile without the alias; 'dedup'
 * is not alias-keyed at all (item='dedup'), so no $aliasname reaches it (ADR-61 §2.2).
 *
 * @param string $gtype     'ipv4' | 'ipv6' | 'dnsbl' (any other value is a no-op).
 * @param string $aliasname The REMOVED alias's raw aliasname (empty = no-op).
 * @param string $ledger_dir Directory that contains pfb_sync_status.json.
 * @return void
 */
function pfb_sync_status_close_removed_alias(string $gtype, string $aliasname, string $ledger_dir): void
{
	if ($aliasname === '') {
		return;
	}

	switch ($gtype) {
		case 'ipv4':
			$facility = 'ip';
			$item     = "pfB_{$aliasname}_v4";
			break;
		case 'ipv6':
			$facility = 'ip';
			$item     = "pfB_{$aliasname}_v6";
			break;
		case 'dnsbl':
			$facility = 'dnsbl';
			$item     = "DNSBL_{$aliasname}";
			break;
		default:
			// unknown gtype (e.g. 'geoip') -- no ledger key shape defined, no-op
			return;
	}

	pfb_sync_status_close($facility, $item, 'download', $ledger_dir);
	pfb_sync_status_close($facility, $item, 'script', $ledger_dir);
	pfb_sync_status_close($facility, $item, 'limit', $ledger_dir);
}

/**
 * pfb_py_sync_status_list_open — read-only reader for Python's OWN status ledger
 * (pfb_py_status.json, written EXCLUSIVELY by pfb_unbound.py -- this function never
 * writes it), returning entries in the SAME shape as pfb_sync_status_list_open() so
 * the widget can merge both sources. Every degenerate input (absent/unreadable file,
 * non-array JSON, a malformed entry) reads as "no open Python-side entries" -- never
 * a PHP warning/exception.
 *
 * @param string $status_dir Directory that contains pfb_py_status.json (the Unbound
 *                            chroot dir, e.g. $pfb['dnsbldir']).
 * @return list<array{facility:string,item:string,stage:string,message:string,first_seen:int,last_seen:int}>
 */
function pfb_py_sync_status_list_open(string $status_dir): array
{
	$path = $status_dir . '/pfb_py_status.json';
	$raw = pfb_read_small($path, 1048576);
	if ($raw === FALSE || $raw === '') {
		return [];
	}
	$data = json_decode($raw, TRUE);
	if (!is_array($data) || !array_is_list($data)) {
		return [];	// wrong top-level type (object/scalar) -- fail-open, never throw
	}

	$out = [];
	foreach ($data as $entry) {
		if (!is_array($entry) || !isset($entry['facility'], $entry['item'], $entry['stage'])) {
			continue;	// malformed entry -- skip it, never abort the whole read
		}
		$out[] = [
			'facility'   => (string) $entry['facility'],
			'item'       => (string) $entry['item'],
			'stage'      => (string) $entry['stage'],
			'message'    => (string) ($entry['message'] ?? ''),
			'first_seen' => (int) ($entry['first_seen'] ?? 0),
			'last_seen'  => (int) ($entry['last_seen'] ?? 0),
		];
	}
	return $out;
}

// ---------------------------------------------------------------------------
// ADR-53 — pure suppression-line validator (v4 mask lift /8-/32)
// ---------------------------------------------------------------------------

/**
 * pfb_validate_suppression_line — validate one line of a v4/v6 suppression textarea.
 *
 * Mirrors the tolerant textarea shape the page already accepts: a line starting
 * with '#', or blank, is a no-op (skip, no error); an inline comment introduced
 * by '#' (e.g. "10.0.0.1/32 # example.com") is stripped before validating the
 * address/mask. IPv4 accepts masks /8-/32, IPv6 accepts masks /32-/128 (ADR-53 §2.3
 * fork 1 — pure fail-open-typo guards; both carve engines are themselves mask-agnostic).
 *
 * PURE — no config access, no I/O; only the pfSense is_subnetv4()/is_subnetv6()
 * predicates.
 *
 * @param  string $line   One raw textarea line (as split on "\n" post-ingestion-sanitize, issue #1723), untrimmed.
 * @param  string $family 'ipv4' or 'ipv6'.
 * @return string|null    NULL when the line is valid (or a comment/blank no-op);
 *                         otherwise the input_errors message for this line.
 */
function pfb_validate_suppression_line(string $line, string $family): ?string
{
	// Blank/comment no-op: judge by the first NONBLANK character, so an
	// indented '#' (ASCII or Unicode whitespace) is still a comment.
	$stripped = pfb_strip($line);
	if (pfb_is_empty($stripped) || str_starts_with($stripped, '#')) {
		return NULL;
	}

	$host  = array_map('trim', preg_split('/(?=#)/', $line));
	$entry = $host[0];

	if ($family === 'ipv6') {
		// Mask-range check runs BEFORE the general subnet-shape check so an
		// out-of-range-but-otherwise-well-formed mask (/31, /129) gets the message
		// naming the accepted range, rather than the generic malformed-input one.
		$mask = strstr($entry, '/', FALSE);
		if ($mask !== FALSE && ctype_digit(substr($mask, 1))) {
			$mask_num = (int) substr($mask, 1);
			if ($mask_num < 32 || $mask_num > 128) {
				return "IPv6 Suppression: Invalid mask [ {$entry} ]. Mask must be between /32 and /128.";
			}
		}

		if (!is_subnetv6($entry)) {
			return "IPv6 Suppression: Invalid IPv6 subnet address defined [ {$entry} ]";
		}

		return NULL;
	}

	// Mask-range check runs BEFORE the general subnet-shape check so an
	// out-of-range-but-otherwise-well-formed mask (/7, /33) gets the message
	// naming the accepted range, rather than the generic malformed-input one.
	$mask = strstr($entry, '/', FALSE);
	if ($mask !== FALSE && ctype_digit(substr($mask, 1))) {
		$mask_num = (int) substr($mask, 1);
		if ($mask_num < 8 || $mask_num > 32) {
			return "IPv4 Suppression: Invalid mask [ {$entry} ]. Mask must be between /8 and /32.";
		}
	}

	if (!is_subnetv4($entry)) {
		return "IPv4 Suppression: Invalid IPv4 subnet address defined [ {$entry} ]";
	}

	return NULL;
}

// ---------------------------------------------------------------------------
// ADR-53 — pure IPv6 CIDR set-subtraction engine. IPv6 suppression can't carve by host
// enumeration (a /64 minus a /128 hole is 2^64 hosts -- ADR-53 §1.2) and `iprange` mangles v6
// input outright (parses a v6 literal as a hostname); unlike the v4 engine's `iprange --except`,
// this is pure-PHP set subtraction over fixed-width 128-bit binary-string ranges, emitting the
// minimal covering-CIDR remainder via pfSense's REAL ip_range_to_subnet_array() (never
// redefined here; a faithful double stands in under PHPUnit, tests/php/pfsense_doubles.php).
// Every binary-string comparison uses strcmp(), NEVER bare <, >, <=, >=, min(), max(): a 128-char
// '0'/'1' string is a PHP "numeric string" and normal comparison risks silent float coercion.
// ---------------------------------------------------------------------------

/**
 * pfb_v6_cidr_to_range — parse one IPv6 CIDR token ('addr/bits') into its
 * [start, end] 128-bit binary-string range (fixed-width '0'/'1' strings,
 * lexically ordered exactly like the address's numeric value).
 *
 * A blank line or a '#'-led comment (the same tolerance
 * pfb_validate_suppression_line() applies to the persisted suppression file)
 * parses to NULL with $is_blank = TRUE -- a silent no-op, never an error. Any
 * other syntactically invalid token (no '/', out-of-range mask, unparseable
 * address) also returns NULL, but with $is_blank = FALSE so the caller
 * reports it.
 *
 * PURE.
 *
 * @param  string     $token     One raw CIDR line, untrimmed.
 * @param  bool|null &$is_blank  Set TRUE for a comment/blank no-op, FALSE otherwise.
 * @return array{0:string,1:string}|null [start_bin, end_bin], or NULL when unparseable.
 */
function pfb_v6_cidr_to_range(string $token, ?bool &$is_blank = null): ?array
{
	$is_blank = FALSE;
	$token = trim($token);
	if ($token === '' || str_starts_with($token, '#')) {
		$is_blank = TRUE;
		return NULL;
	}

	// A bare address (no /mask) is the dominant member-file shape a feed
	// emits -- treat it as its own /128, never as a malformed token (dropping
	// it would silently UNBLOCK the host; caught live by the ADR-53 v6 smoke).
	if (strpos($token, '/') === FALSE) {
		if (!is_ipaddrv6($token)) {
			return NULL;
		}
		$addr = $token;
		$bits = 128;
	} elseif (!is_subnetv6($token)) {
		return NULL;
	} else {
		[$addr, $bits_raw] = explode('/', $token, 2);
		$bits = (int) $bits_raw;
	}

	$packed = @inet_pton($addr);
	if ($packed === FALSE || strlen($packed) !== 16) {
		return NULL;
	}
	$addr_bin = '';
	foreach (str_split($packed) as $byte) {
		$addr_bin .= sprintf('%08b', ord($byte));
	}

	$host_len = 128 - $bits;
	$start    = substr($addr_bin, 0, $bits) . str_repeat('0', $host_len);
	$end      = substr($addr_bin, 0, $bits) . str_repeat('1', $host_len);

	return [$start, $end];
}

/**
 * pfb_v6_bin_inc — increment a 128-bit binary string by one address.
 *
 * PURE.
 *
 * @return string|null The incremented string, or NULL on overflow (input was
 *                      all '1's -- ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff).
 */
function pfb_v6_bin_inc(string $bin): ?string
{
	$pos = strrpos($bin, '0');
	if ($pos === FALSE) {
		return NULL;
	}
	return substr($bin, 0, $pos) . '1' . str_repeat('0', strlen($bin) - $pos - 1);
}

/**
 * pfb_v6_bin_dec — decrement a 128-bit binary string by one address.
 *
 * PURE.
 *
 * @return string|null The decremented string, or NULL on underflow (input was
 *                      all '0's -- ::).
 */
function pfb_v6_bin_dec(string $bin): ?string
{
	$pos = strrpos($bin, '1');
	if ($pos === FALSE) {
		return NULL;
	}
	return substr($bin, 0, $pos) . '0' . str_repeat('1', strlen($bin) - $pos - 1);
}

/**
 * pfb_v6_bin_to_addr — pack a 128-bit binary string back into a textual IPv6
 * address: inet_ntop()'s text, or with $hex eight hex groups. pfSense's
 * ip6_to_bin() reads the dotted IPv4 tail inet_ntop() writes for an address in
 * ::/96 or ::ffff:0:0/96 as one hex group, so ip_range_to_subnet_array() gets
 * the hex groups (issue #5650).
 *
 * PURE.
 */
function pfb_v6_bin_to_addr(string $bin, bool $hex = FALSE): string
{
	$bin    = str_pad($bin, 128, '0', STR_PAD_LEFT);
	$packed = '';
	foreach (str_split($bin, 8) as $byte_bin) {
		$packed .= chr(bindec($byte_bin));
	}
	return $hex ? implode(':', str_split(bin2hex($packed), 4)) : inet_ntop($packed);
}

/**
 * pfb_v6_emit_covering_cidrs — the minimal covering-CIDR set for one
 * [start, end] binary-string range, via pfSense's ip_range_to_subnet_array().
 * One address is written as inet_ntop() writes it, as ip_range_to_subnet_array()
 * gives back the text it got for one address.
 *
 * @return string[] CIDR strings ('addr/bits').
 */
function pfb_v6_emit_covering_cidrs(string $start_bin, string $end_bin): array
{
	if ($start_bin === $end_bin) {
		return [pfb_v6_bin_to_addr($start_bin) . '/128'];
	}
	return ip_range_to_subnet_array(pfb_v6_bin_to_addr($start_bin, TRUE), pfb_v6_bin_to_addr($end_bin, TRUE));
}

/**
 * pfb_cidr_subtract_v6 — set-subtract $holes from $cidrs (both IPv6 CIDR
 * arrays), returning the minimal covering-CIDR remainder (ADR-53 §2.1 v6
 * engine).
 *
 * Each entry in $cidrs is carved independently: every hole that intersects it
 * is removed (fully, partially, or not at all), so a hole spanning multiple
 * entries subtracts from each in turn; a hole containing an entry removes it
 * entirely; an entry with no intersecting hole re-emits unchanged (still
 * routed through ip_range_to_subnet_array() so notation/merging stays
 * consistent with the carved path -- ADR-53 §2.3 fork 4). An entry that
 * names a network already carved (issue #5625: same network, other host bits)
 * emits nothing more. An entirely-suppressed input legitimately returns []
 * (ADR-53 §2.2 empty-is-legit).
 *
 * A malformed token in EITHER array is skipped -- never a throw that aborts
 * the whole file -- and appended to $errors verbatim; a blank/'#'-comment
 * line is a silent no-op and never reported.
 *
 * PURE -- no config access, no I/O.
 *
 * @param  string[]       $cidrs    Feed/member CIDR lines to carve.
 * @param  string[]       $holes    Suppression CIDR lines to carve out.
 * @param  string[]|null &$errors   By-ref out param: the raw malformed tokens
 *                                  skipped from either array (both sides pooled).
 * @return string[] The covering-CIDR remainder (no particular guaranteed order).
 */
function pfb_cidr_subtract_v6(array $cidrs, array $holes, ?array &$errors = null): array
{
	$errors  = [];
	$ranges  = pfb_v6_hole_ranges($holes, $errors);
	$carved  = [];
	return pfb_v6_carve_entries($cidrs, $ranges, $errors, $carved);
}

/**
 * pfb_v6_hole_ranges — parse suppression CIDR lines into binary-string ranges,
 * sorted by start. A malformed token is appended to $errors; blank and
 * '#'-comment lines are skipped silently.
 *
 * @return array<int,array{string,string}>
 */
function pfb_v6_hole_ranges(array $holes, array &$errors): array
{
	$hole_ranges = [];
	foreach ($holes as $token) {
		$is_blank = FALSE;
		$range    = pfb_v6_cidr_to_range((string) $token, $is_blank);
		if ($range === NULL) {
			if (!$is_blank) {
				$errors[] = (string) $token;
			}
			continue;
		}
		$hole_ranges[] = $range;
	}

	// Sort once, up front (not per entry): the per-entry filter in
	// pfb_v6_carve_entries() preserves this order.
	usort($hole_ranges, static function (array $a, array $b): int {
		return strcmp($a[0], $b[0]);
	});
	return $hole_ranges;
}

/**
 * pfb_v6_carve_entries — carve the sorted $hole_ranges out of each member
 * line in $cidrs (see pfb_cidr_subtract_v6()). $carved holds the networks
 * already carved across calls: CIDRs nest or are disjoint, so only a network
 * that contains a hole is recorded, at most 128 per hole.
 *
 * @param  array<string,true> &$carved
 * @return string[]
 */
function pfb_v6_carve_entries(array $cidrs, array $hole_ranges, array &$errors, array &$carved): array
{
	$out = [];
	foreach ($cidrs as $token) {
		$is_blank = FALSE;
		$range    = pfb_v6_cidr_to_range((string) $token, $is_blank);
		if ($range === NULL) {
			if (!$is_blank) {
				$errors[] = (string) $token;
			}
			continue;
		}
		[$estart, $eend] = $range;

		// Clip every hole that intersects this entry to the entry's own bounds.
		$intersecting = [];
		$covered      = FALSE;
		foreach ($hole_ranges as [$hstart, $hend]) {
			if (strcmp($hstart, $eend) > 0 || strcmp($hend, $estart) < 0) {
				continue; // no overlap with this entry
			}
			if (strcmp($hstart, $estart) <= 0 && strcmp($hend, $eend) >= 0) {
				$covered = TRUE; // the hole holds the whole entry
				break;
			}
			$intersecting[] = [
				strcmp($hstart, $estart) > 0 ? $hstart : $estart, // clipped start
				strcmp($hend, $eend) < 0 ? $hend : $eend,         // clipped end
			];
		}
		if ($covered) {
			continue;
		}

		if (empty($intersecting)) {
			// array_push(...$x) appends in place (amortised O(k) for k new
			// elements) -- NEVER `$out = array_merge($out, $x)` here, which would
			// recopy the whole accumulated $out on every one of up to ~100k
			// entries (an O(n^2) blowup measured at 22s for a 100k-line file;
			// this form measured well under a second for the same input).
			array_push($out, ...pfb_v6_emit_covering_cidrs($estart, $eend));
			continue;
		}

		$key = "{$estart}/{$eend}";
		if (isset($carved[$key])) {
			continue;
		}
		$carved[$key] = TRUE;

		// Walk the (already sorted) intersecting holes, emitting the gap before
		// each one, then advancing the cursor past it; a final gap after the
		// last hole (if any) closes out the entry.
		$cursor = $estart;
		foreach ($intersecting as [$hstart, $hend]) {
			if ($cursor === NULL) {
				break; // already carved to the top of the address space
			}
			if (strcmp($hstart, $cursor) > 0) {
				$gap_end = pfb_v6_bin_dec($hstart);
				if ($gap_end !== NULL) {
					array_push($out, ...pfb_v6_emit_covering_cidrs($cursor, $gap_end));
				}
			}
			if (strcmp($hend, $cursor) >= 0) {
				$cursor = pfb_v6_bin_inc($hend);
			}
		}
		if ($cursor !== NULL && strcmp($cursor, $eend) <= 0) {
			array_push($out, ...pfb_v6_emit_covering_cidrs($cursor, $eend));
		}
	}

	return $out;
}

// issue #5625: member lines pfb_suppress_file_v6() reads and carves at a time.
define('PFB_SUPPRESS_V6_BATCH', 4096);
// issue #5625: a pass's temp file is "<member>.pfbv6.<16 hex>"; one older than this many
// seconds is a leftover of a pass that was stopped, and the next pass removes it.
define('PFB_SUPPRESS_V6_TMP_AGE', 3600);

/**
 * pfb_suppress_file_v6 — set-subtract $suppfile's IPv6 suppression entries
 * from $file's member-list CIDR lines and publish the covering-CIDR
 * remainder, atomically.
 *
 * Fail-safe (ADR-53 §2.2): either input missing/unreadable -> FALSE, $file is
 * left untouched -- never a truncated publish on error. On success, publishes
 * via a same-directory tmp+rename (an atomic POSIX rename, so no reader ever
 * observes a partial file); a legitimately-empty remainder (everything
 * suppressed) still publishes an empty file, never a stale one. A byte-identical
 * remainder is left in place (issue #3158). A non-CIDR
 * line in either input is dropped and logged (pfb_logger), never fatal.
 * $file is read PFB_SUPPRESS_V6_BATCH lines at a time and the remainder is
 * written to the tmp file as it is carved (issue #5625). Each pass writes its
 * own tmp file, "<member>.pfbv6.<16 hex>" beside $file, and removes only that
 * file, plus this member's tmp files older than PFB_SUPPRESS_V6_TMP_AGE; it
 * never touches another file. It publishes only when $file was read to its
 * end and the tmp file was written, flushed and closed in full.
 *
 * PURE aside from the single target-file write (+ its companion log lines).
 *
 * @param  string   $file     Member/deny CIDR list to carve (rewritten in place).
 * @param  string   $suppfile Suppression CIDR list (the holes).
 * @param  int|null &$pre     Non-empty lines read from $file (set on TRUE).
 * @param  int|null &$post    Lines in the published remainder (set on TRUE).
 * @return bool TRUE on a successful publish (including an empty one), FALSE
 *              on any fail-safe path (previous $file left intact).
 */
function pfb_suppress_file_v6(string $file, string $suppfile, ?int &$pre = null, ?int &$post = null): bool
{
	// A directory is readable and file() yields an empty array: that is not an empty list.
	if (!is_file($file) || !is_file($suppfile) || !is_readable($file) || !is_readable($suppfile)) {
		return FALSE;
	}

	$holes = @file($suppfile, FILE_IGNORE_NEW_LINES);
	$in    = @fopen($file, 'rb');
	if ($holes === FALSE || $in === FALSE) {
		if ($in !== FALSE) {
			fclose($in);
		}
		return FALSE;
	}

	$errors      = [];
	$hole_ranges = pfb_v6_hole_ranges($holes, $errors);
	unset($holes);

	$mark = $file . '.pfbv6.';
	foreach (glob(addcslashes($mark, '\\*?[') . '*', GLOB_NOSORT) ?: [] as $left) {
		$mtime = @filemtime($left);
		if (preg_match('/^[0-9a-f]{16}$/', substr($left, strlen($mark))) === 1
		    && $mtime !== FALSE && $mtime < time() - PFB_SUPPRESS_V6_TMP_AGE) {
			@unlink($left);
		}
	}

	// 'x' creates the file or fails, so a pass only ever writes a file it made.
	$tmp = $mark . bin2hex(random_bytes(8));
	$out = @fopen($tmp, 'xb');
	if ($out === FALSE) {
		fclose($in);
		return FALSE;
	}

	$carved   = [];
	$read     = 0;
	$written  = 0;
	$write_ok = TRUE;
	$done     = FALSE;
	while (!$done && $write_ok) {
		$batch = [];
		while (count($batch) < PFB_SUPPRESS_V6_BATCH) {
			$line = fgets($in);
			if ($line === FALSE) {
				$done = TRUE;
				break;
			}
			$line = rtrim($line, "\r\n");
			if ($line !== '') {
				$read++;
			}
			$batch[] = $line;
		}
		$result = pfb_v6_carve_entries($batch, $hole_ranges, $errors, $carved);
		if (!empty($result)) {
			// Only a full-length write counts: a short (disk-full) one must not publish.
			$chunk    = implode(PHP_EOL, $result) . PHP_EOL;
			$write_ok = @fwrite($out, $chunk) === strlen($chunk);
			$written += count($result);
		}
		foreach ($errors as $bad_token) {
			pfb_logger("IPv6 Suppression: dropping malformed entry [ {$bad_token} ]", 2);
		}
		$errors = [];
	}
	// PHP also reports end of file after a failed read: the position must be the file's size.
	$stat     = fstat($in);
	$read_ok  = feof($in) && $stat !== FALSE && ftell($in) === $stat['size'];
	fclose($in);
	$write_ok = $write_ok && fflush($out);
	$write_ok = fclose($out) && $write_ok;
	if (!$read_ok || !$write_ok) {
		@unlink($tmp);
		return FALSE;
	}

	// issue #3158: identical remainder must not move mtime.
	$tmp_hash  = @hash_file('sha256', $tmp);
	$identical = $tmp_hash !== FALSE && @filesize($tmp) === @filesize($file)
	    && $tmp_hash === @hash_file('sha256', $file);
	if ($identical) {
		@unlink($tmp);
	} elseif (!@rename($tmp, $file)) {
		@unlink($tmp);
		return FALSE;
	}

	$pre  = $read;
	$post = $written;
	return TRUE;
}

// ---------------------------------------------------------------------------
// ADR-53 — prefix-aware killstates suppression exclusion
// ---------------------------------------------------------------------------

/**
 * pfb_ip_suppressed — TRUE iff $ip falls inside any suppression CIDR in
 * $entries (ADR-53 §2.2 killstates contract).
 *
 * Replaces the old exact-IP hashmap + subnetv4_expand() '/24' materialisation
 * in pfb_remove_states(), which could only express a bare host or an exact
 * '/24' entry -- any other containing mask (e.g. a v4 '/16', or any v6 mask)
 * silently stayed unsuppressed (ADR-53 §1.2). Uses the same ip_in_subnet()
 * loop shape pfb_local_ip() already applies to local subnets, so any mask is
 * honoured natively -- no materialisation, no per-family branching needed
 * here (ip_in_subnet() itself returns FALSE on a family mismatch).
 *
 * $entries are raw suppression-textarea lines (untrimmed; may carry a
 * trailing '#' comment or be entirely blank/comment) -- the same tolerance
 * pfb_validate_suppression_line() applies. A malformed entry (no '/', bad
 * address) is silently skipped, never fatal.
 *
 * PURE -- no config reads; the caller passes the already-decoded suppression
 * list(s).
 *
 * Cost: a linear scan of $entries per call. Suppression lists are small and
 * user-authored, so this is fine at this scale.
 * ponytail: an interval tree would be overkill here — revisit only if a
 * suppression list ever grows into the thousands of entries.
 *
 * @param  string   $ip      The firewall-state IP to test (v4 or v6).
 * @param  string[] $entries Decoded suppression lines (one family or mixed).
 * @return bool TRUE when $ip is covered by any entry.
 */
function pfb_ip_suppressed(string $ip, array $entries): bool
{
	return pfb_ip_suppressed_match($ip, $entries) !== NULL;
}

/**
 * pfb_ip_suppressed_match — same coverage test as pfb_ip_suppressed(), but
 * returns the MOST SPECIFIC (longest-prefix) covering entry instead of a
 * bool (issue #422, follow-up to ADR-53). Feeds two Alerts surfaces
 * that need to act on the actual customlist line, not just a yes/no: the
 * un-suppress ('delete_ip') handler (which entry to remove) and the
 * suppressed-row icon detection in the Alerts render loop.
 *
 * Skip/strip rules are identical to the pre-#422 pfb_ip_suppressed() (that
 * function is now a one-line wrapper around this one). One deliberate
 * tolerance on top: a bare host (no '/') is normalised to /32 (v4) or /128
 * (v6) before the ip_in_subnet() containment test -- ip_in_subnet() itself
 * requires a mask (a bare token never matches anything), while BOTH carve
 * engines treat a bare suppression hole as a single host (iprange for v4;
 * pfb_v6_cidr_to_range() for v6), so without the normalisation a hand-edited
 * bare entry would suppress at update time yet read as "not suppressed"
 * here (killstates would keep cutting the host's states; the Alerts
 * un-suppress could never resolve it). When both a host-exact and a broader
 * containing CIDR cover $ip, the host-specific entry wins (mirrors the old
 * /32-before-/24 precedence); a tie in prefix length keeps the first-seen
 * entry.
 *
 * PURE -- no config access, no I/O.
 *
 * @param  string   $ip      The IP to test (v4 or v6).
 * @param  string[] $entries Decoded suppression lines (one family or mixed).
 * @return string|null The RAW entry (as passed in $entries, comment intact)
 *                      with the longest prefix, or NULL when none covers $ip.
 */
function pfb_ip_suppressed_match(string $ip, array $entries): ?string
{
	$best      = NULL;
	$best_bits = -1;

	foreach ($entries as $raw) {
		$entry = trim((string) $raw);
		if ($entry === '' || str_starts_with($entry, '#')) {
			continue;
		}
		// Strip a trailing inline '#' comment, same as pfb_text_area_decode().
		$stripped = trim(strstr($entry, '#', TRUE) ?: $entry);

		// Bare host -> exact single-host CIDR BEFORE the containment test:
		// ip_in_subnet() requires a mask, but the carve engines suppress a
		// bare hole as a single host -- the predicate must agree with them.
		if (!str_contains($stripped, '/')) {
			$stripped .= str_contains($stripped, ':') ? '/128' : '/32';
		}

		if (!ip_in_subnet($ip, $stripped)) {
			continue;
		}

		$bits = (int) substr(strrchr($stripped, '/'), 1);

		if ($bits > $best_bits) {
			$best      = $raw;
			$best_bits = $bits;
		}
	}

	return $best;
}

// ---------------------------------------------------------------------------
// ADR-53 -- Alerts "+" / widget live-punch plan (any mask + v6). The Alerts "+" button
// (and the dashboard widget, sharing its stats read) used to punch a hole in a live pf table
// by deleting an exact '/24' and re-adding 254 sibling hosts, refusing anything "blocked by a
// CIDR other than /24" (ADR-53 §1.2). This replaces that with the same covering-CIDR
// set-subtraction already proven for the persisted engines (the v4 `iprange --except` pass,
// the v6 PHP pass): locate the table entr(y/ies) that actually contain the host, delete them,
// and re-add only the covering-CIDR remainder -- any mask, both families.
// ---------------------------------------------------------------------------

/**
 * pfb_live_table_snapshot -- stream a live pf table's current membership via
 * `pfctl -T show`, the SOLE source (issue #1467: the ADR-40 mirror file is
 * never read here -- a live punch never rewrites the mirror, so a second
 * punch inside the same containing entry would read a stale set and
 * silently revert the first punch). Extracted from the Alerts "+"
 * (addsuppress) handler (issue #1412) so the temporary Unlock icon's live
 * punch shares the exact same read instead of re-deriving it.
 *
 * Issue #1471: streamed as a \Generator (yielded line-by-line via fgets),
 * never slurped whole -- a Deny table can hold millions of entries, and
 * materialising them all as a PHP string array would exhaust the web-UI PHP
 * process's memory.
 *
 * A capture failure (scratch file, pfctl exit, or reopen) throws
 * \RuntimeException rather than yielding an empty result -- an empty result
 * is otherwise indistinguishable from a genuinely empty table, and a caller
 * (pfb_live_punch_run()) acting on that false "empty" would misreport a
 * capture failure as "not currently blocked". The throw fires lazily, on the
 * generator's first iteration.
 *
 * Issue #1852 -- ONE exception to the above: a table absent from the loaded
 * ruleset (a fresh alias not yet referenced by any rule/reload -- verified
 * on pfSense CE 2.8 / PHP 8.3: `pfctl -t <absent> -T show` exits rc=255,
 * stderr "pfctl: Table does not exist.") yields EMPTY rather than throwing --
 * that condition genuinely means "no live members", not a capture failure,
 * and a user clicking Alerts "+" on such a host must not fatal. Distinguished
 * by classifying `pfctl`'s own stderr (captured to a SEPARATE temp file, per
 * ADR-53 below, never merged into the stdout membership parse); any other
 * non-zero exit still throws.
 *
 * NOT pure -- execs pfctl.
 *
 * @param  string $pfctl    Absolute path to the pfctl binary ($pfb['pfctl']).
 * @param  string $aliasdir Unused since #1467 -- the mirror is never read;
 *                           kept for call-site signature compatibility.
 * @param  string $dbdir    Scratch-file directory for the pfctl-show capture ($pfb['dbdir']).
 * @param  string $table    The pf table name (caller-validated, e.g. via PFB_FILTER_WORD).
 * @return \Generator<string> Raw membership lines (bare host or CIDR tokens; blank/'#'-comment lines tolerated).
 * @throws \RuntimeException On a scratch-file, pfctl-exit, or reopen failure.
 */
function pfb_live_table_snapshot(string $pfctl, string $aliasdir, string $dbdir, string $table): \Generator
{
	$table_esc = escapeshellarg($table);
	$scan_tmp  = tempnam($dbdir, 'pfb_punch_');
	if ($scan_tmp === FALSE) {
		throw new \RuntimeException("table={$table}: tempnam() failed in dbdir={$dbdir}");
	}
	$err_tmp = tempnam($dbdir, 'pfb_punch_err_');
	if ($err_tmp === FALSE) {
		@unlink($scan_tmp);
		throw new \RuntimeException("table={$table}: tempnam() failed in dbdir={$dbdir}");
	}

	// ADR-53/#1852: stdout and stderr capture to SEPARATE temp files -- NOT
	// 2>&1 -- the stdout file is parsed line-by-line as membership entries
	// below; merging stderr into it would feed any pfctl diagnostic line
	// into that parse as if it were a table member. stderr is classified
	// below on a non-zero exit, to tell an absent table (benign) from a
	// genuine pfctl failure (loud).
	$exec_out = [];
	$rc       = 0;
	exec(
		"{$pfctl} -t {$table_esc} -T show > " . escapeshellarg($scan_tmp) . ' 2>' . escapeshellarg($err_tmp),
		$exec_out,
		$rc
	);
	if ($rc !== 0) {
		$stderr_text = (string) @file_get_contents($err_tmp);
		@unlink($scan_tmp);
		@unlink($err_tmp);
		// pfctl's own wording for a table absent from the loaded ruleset
		// (probed on pfSense CE 2.8 / PHP 8.3.19: rc=255, stderr
		// "pfctl: Table does not exist."). A fresh alias not yet referenced
		// by any rule/reload is "no live members", not a capture failure --
		// yield nothing rather than throw. Any other non-zero exit (a
		// genuine pfctl failure) still throws loudly.
		if (str_contains($stderr_text, 'Table does not exist')) {
			return;
		}
		throw new \RuntimeException("table={$table}: pfctl -T show exited rc={$rc}: " . trim($stderr_text));
	}
	@unlink($err_tmp);

	$handle = @fopen($scan_tmp, 'r');
	if ($handle === FALSE) {
		@unlink($scan_tmp);
		throw new \RuntimeException("table={$table}: fopen() failed on the pfctl-show capture");
	}
	try {
		while (($line = @fgets($handle)) !== FALSE) {
			yield trim($line);
		}
	} finally {
		// Issue #1852: an abandoned (never-fully-drained) generator's finally
		// only runs at the tail of request shutdown (bugs.php.net #76006), by
		// which point $handle can already be an invalid resource -- guard
		// instead of a bare fclose(). @unlink() still runs unconditionally so
		// the scratch file is never leaked either way.
		if (is_resource($handle)) {
			fclose($handle);
		}
		@unlink($scan_tmp);
	}
}

/**
 * pfb_v4_carve_single -- the covering-CIDR remainder of one IPv4 CIDR (or
 * bare host, normalised to '/32') with a single host removed. The IPv4
 * sibling of pfb_cidr_subtract_v6(), scoped to the one-entry/one-hole shape
 * the live punch actually needs -- pfb_cidr_subtract_v6() stays the only
 * general multi-hole engine (the v4 persisted engine already has its own for
 * that, `iprange --except`). A v4 range fits a plain PHP int (32 bits,
 * ip2long32() already returns it unsigned on 64-bit PHP), so no
 * binary-string arithmetic is needed here.
 *
 * PURE.
 *
 * @param  string $cidr    The containing table entry ('addr/bits' or bare host).
 * @param  string $host_ip The single IPv4 host to carve out (assumed to fall
 *                          inside $cidr -- the caller establishes containment
 *                          via ip_in_subnet() before calling).
 * @return string[] Covering CIDRs for $cidr minus $host_ip (empty when $cidr
 *                    IS $host_ip -- an exact host match, nothing left to add back).
 */
function pfb_v4_carve_single(string $cidr, string $host_ip): array
{
	$cidr  = str_contains($cidr, '/') ? $cidr : "{$cidr}/32";
	[$addr, $bits] = explode('/', $cidr, 2);
	$bits  = (int) $bits;
	$mask  = $bits === 0 ? 0 : ((0xFFFFFFFF << (32 - $bits)) & 0xFFFFFFFF);
	$start = ip2long32($addr) & $mask;
	$end   = $start | ((~$mask) & 0xFFFFFFFF);
	$hole  = ip2long32($host_ip);

	$out = [];
	if ($hole > $start) {
		array_push($out, ...ip_range_to_subnet_array(long2ip32($start), long2ip32($hole - 1)));
	}
	if ($hole < $end) {
		array_push($out, ...ip_range_to_subnet_array(long2ip32($hole + 1), long2ip32($end)));
	}
	return $out;
}

/**
 * pfb_live_punch_plan -- compute the live pf-table punch for the Alerts "+"
 * / widget suppression action (ADR-53 §2.1 fork 3): which existing table
 * entries contain $ip (to `pfctl -T delete`) and which covering CIDRs
 * replace them (to `pfctl -T add`) -- a genuine set-subtraction, replacing
 * the retired /24-only 254-host re-add loop.
 *
 * $table_entries are raw lines from the table's live membership snapshot
 * (pfb_live_table_snapshot(), issue #1467: `pfctl -T show`, the sole
 * source) -- bare host tokens ("1.2.3.4") or CIDR tokens ("1.2.3.0/24"),
 * either family; blank/'#'-comment lines are tolerated (skipped). A bare
 * host token is treated as an exact /32 or /128 -- containing ONLY itself,
 * so punching it needs no covering-CIDR add (delete only, same as the old
 * exact-/32-match case).
 *
 * PURE -- no pfctl/pf-table access; the caller supplies the already-read
 * membership snapshot (issue #1471: any iterable, including the streamed
 * \Generator pfb_live_table_snapshot() returns -- see the alerts page call
 * site) and applies the returned plan.
 *
 * Two containing entries whose remainders overlap near the punched host
 * (e.g. a /16 and a nested /24, both containing it) can each carve the same
 * near-host covering CIDR -- the returned lists are deduplicated so a
 * duplicate remainder never costs a wasted exec in pfb_live_punch_apply().
 *
 * @param  string            $ip             The host to carve out (v4 or v6).
 * @param  iterable<string>  $table_entries  Raw table membership lines.
 * @return array{delete: string[], add: string[]} 'delete' = every containing
 *         entry to remove; 'add' = the covering-CIDR remainder to re-add
 *         (empty when every containing entry was an exact host match);
 *         both deduplicated.
 */
function pfb_live_punch_plan(string $ip, iterable $table_entries): array
{
	$delete    = [];
	$add       = [];
	$is_v6     = str_contains($ip, ':');
	$host_cidr = $ip . ($is_v6 ? '/128' : '/32');

	foreach ($table_entries as $entry) {
		$entry = trim((string) $entry);
		if ($entry === '' || str_starts_with($entry, '#')) {
			continue;
		}
		$cidr = str_contains($entry, '/') ? $entry : $entry . ($is_v6 ? '/128' : '/32');

		if (!ip_in_subnet($ip, $cidr)) {
			continue;
		}

		$delete[] = $entry;

		if ($cidr === $host_cidr) {
			continue; // exact host match -- nothing to re-add
		}

		if ($is_v6) {
			array_push($add, ...pfb_cidr_subtract_v6([$cidr], [$host_cidr]));
		} else {
			array_push($add, ...pfb_v4_carve_single($cidr, $ip));
		}
	}

	return ['delete' => array_values(array_unique($delete)), 'add' => array_values(array_unique($add))];
}

/**
 * pfb_live_punch_apply -- issue #1470: fail-closed executor for a
 * pfb_live_punch_plan() plan. Order is INVERTED vs the naive shape: every
 * $plan['add'] remainder execs FIRST, every $plan['delete'] containing entry
 * LAST. Every remainder is a covering-CIDR SUBSET of a still-present
 * containing entry (the plan's contract), so adding it first never changes
 * live match behaviour; deleting the containing entr(y/ies) only once every
 * remainder is already in place means no intermediate state ever unblocks
 * the host or a sibling.
 *
 * On an add failure: stop (no further adds, no deletes), best-effort
 * `-T delete` every remainder THIS call already added (its own rc is
 * ignored -- those leftovers are subsets of the still-present containing
 * entry), and return ok=FALSE. An add pfctl tallied as changing nothing
 * ("0/1 addresses added.") is not deleted: the table held that entry
 * before this call. On a delete failure: stop at the
 * first failure (no rollback -- entries already deleted had their remainder
 * carved in the add phase; the failed entry still blocks the host, which is
 * the fail-closed outcome).
 *
 * NEVER routes through pfb_pfctl_table_op(): that opens an ADR-61
 * sync-status 'apply' ledger entry on failure, and the tick's retry sweep
 * (pfb_ip_apply_retry() -> `-T replace` from the aliasdir mirror) would
 * revert OTHER valid live punches whose stores still claim carved.
 *
 * NOT pure -- execs pfctl.
 *
 * @param  string $pfctl Absolute path to the pfctl binary ($pfb['pfctl']).
 * @param  string $table The pf table name (caller-validated).
 * @param  array{delete: string[], add: string[]} $plan pfb_live_punch_plan()'s output.
 * @return array{ok: bool, fail: ?string, noop: list<string>} ok=TRUE iff every op
 *         succeeded (or the plan was empty, zero execs); 'fail' names the first
 *         failing op as "<op> <entry>", NULL when ok; 'noop' lists the entries
 *         pfctl tallied as changing nothing ("0/1 addresses added.").
 */
function pfb_live_punch_apply(string $pfctl, string $table, array $plan): array {
	$table_esc = escapeshellarg($table);
	$applied   = [];
	$noop      = [];

	foreach ($plan['add'] as $entry) {
		$out = [];
		$rc  = 0;
		exec("{$pfctl} -t {$table_esc} -T add " . escapeshellarg($entry) . ' 2>&1', $out, $rc);
		if (pfb_pfctl_op_failed('add', $rc, implode(' ', $out))) {
			foreach (array_diff($applied, $noop) as $rollback_entry) {
				exec("{$pfctl} -t {$table_esc} -T delete " . escapeshellarg($rollback_entry) . ' 2>&1');
			}
			pfb_logger('[pfb_live_punch_apply] ' . pfb_pfctl_error_message($table, 'add', $rc, implode(' ', $out)) . " entry={$entry}\n", 2);
			return ['ok' => FALSE, 'fail' => "add {$entry}", 'noop' => $noop];
		}
		$applied[] = $entry;
		if (preg_match('~\b0/\d+ addresses added~', implode(' ', $out))) {
			$noop[] = $entry;
		}
	}

	foreach ($plan['delete'] as $entry) {
		$out = [];
		$rc  = 0;
		exec("{$pfctl} -t {$table_esc} -T delete " . escapeshellarg($entry) . ' 2>&1', $out, $rc);
		if (pfb_pfctl_op_failed('delete', $rc, implode(' ', $out))) {
			pfb_logger('[pfb_live_punch_apply] ' . pfb_pfctl_error_message($table, 'delete', $rc, implode(' ', $out)) . " entry={$entry}\n", 2);
			return ['ok' => FALSE, 'fail' => "delete {$entry}", 'noop' => $noop];
		}
		if (preg_match('~\b0/\d+ addresses deleted~', implode(' ', $out))) {
			$noop[] = $entry;
		}
	}

	return ['ok' => TRUE, 'fail' => NULL, 'noop' => $noop];
}

/**
 * pfb_pfctl_checked_op -- issue #1505: fail-closed single-entry `pfctl -T
 * add|delete` for the four Alerts page mutation sites (delete_ip,
 * delete_ipwhitelist, ip_remove=lock, ip_white) that used to ignore exec()'s
 * status outright. Builds a one-entry plan and runs it through the SAME
 * fail-closed executor pfb_live_punch_apply() -- never pfb_pfctl_table_op():
 * see that function's docblock (ADR-61 ledger).
 *
 * $op is a fixed caller literal 'add'|'delete', never request-supplied
 * (mirrors pfb_pfctl_table_op()'s $op contract).
 *
 * @param  string $pfctl Absolute path to the pfctl binary ($pfb['pfctl']).
 * @param  string $table The pf table name (caller-validated, unescaped).
 * @param  string $op    'add' or 'delete' -- a fixed caller literal.
 * @param  string $entry The single table entry to add/delete.
 * @return array{ok: bool, fail: ?string, noop: list<string>} see pfb_live_punch_apply().
 * @throws InvalidArgumentException on an $op outside add|delete -- a plan keyed
 *         by any other verb would silently succeed with zero execs.
 */
function pfb_pfctl_checked_op(string $pfctl, string $table, string $op, string $entry): array {
	if (!in_array($op, ['add', 'delete'], TRUE)) {
		throw new InvalidArgumentException("pfb_pfctl_checked_op: op must be 'add' or 'delete', got [ {$op} ]");
	}
	$plan = ['delete' => [], 'add' => []];
	$plan[$op][] = $entry;
	return pfb_live_punch_apply($pfctl, $table, $plan);
}

/**
 * Put back a pfb_pfctl_checked_op() whose config.xml write was refused or failed, so the live
 * table matches what is stored again. The caller still holds the feed-pass lock it held for the
 * op. An op pfctl tallied as changing nothing is left alone: the table already held that state.
 *
 * @param  array{ok: bool, fail: ?string, noop?: list<string>} $done the op's own answer
 * @return bool TRUE when the table is as it was before the op
 */
function pfb_pfctl_checked_undo(string $pfctl, string $table, string $op, string $entry, array $done): bool {
	if (in_array($entry, $done['noop'] ?? [], TRUE)) {
		return TRUE;
	}
	return pfb_pfctl_checked_op($pfctl, $table, $op === 'add' ? 'delete' : 'add', $entry)['ok'];
}

/** The query field that carries a page's $message across its redirect; pfb_savemsg_read() returns it on the next load. */
function pfb_savemsg_query(string $message): string
{
	return 'savemsg=' . urlencode($message);
}

/** The message a redirect sent with pfb_savemsg_query(), escaped for HTML; '' when there is none or it is no text. */
function pfb_savemsg_read(): string
{
	$message = $_REQUEST['savemsg'] ?? '';
	return is_string($message) ? htmlspecialchars($message) : '';
}

/** The page's answer when config.xml did not take an Alerts change: what was not done, and what the live table holds. */
function pfb_alerts_write_refused_msg(string $what, string $table, bool $restored): string {
	return "{$what}: the configuration could not be saved. "
		. ($restored ? "Table [ {$table} ] was left as it was."
			: "Table [ {$table} ] could not be put back and differs from the configuration; "
				. 'run Update > Force Reload (IP) to restore it, and see the pfBlockerNG log.');
}

/**
 * pfb_live_punch_run -- issue #1467 (CWE-362): orchestrates one Alerts "+" /
 * Unlock live punch (snapshot -> plan -> apply) under the feed-pass lock
 * (pfblockerng.inc's pfb_feed_pass_acquire()/_release()), so a concurrent
 * ADR-40 replace can never interleave mid-punch -- a replace between our
 * adds and our delete would wipe the adds (restoring the canonical set) and
 * leave the delete alone to open the WHOLE containing entry until the next
 * reload.
 *
 * $was_held is captured BEFORE acquiring: pfb_feed_pass_acquire() is
 * reentrant (a nested call while this process already holds the lock is a
 * no-op success), so an unconditional release here would drop an OUTER
 * caller's hold. This call releases only when IT was the one that
 * transitioned the lock from free to held.
 *
 * The snapshot and its consumption by pfb_live_punch_plan() both happen
 * inside the lock scope (the plan call fully drains the generator before
 * returning) -- a plan computed before a concurrent replace must never be
 * applied after one.
 *
 * NOT pure -- execs pfctl, touches the feed-pass lock.
 *
 * @param  string $pfctl    Absolute path to the pfctl binary ($pfb['pfctl']).
 * @param  string $aliasdir Passed through to pfb_live_table_snapshot() (unused there).
 * @param  string $dbdir    Scratch-file directory ($pfb['dbdir']).
 * @param  string $table    The pf table name (caller-validated).
 * @param  string $ip       The host to carve out (v4 or v6).
 * @return array{status: string, fail: ?string, del_cnt: int, add_cnt: int}
 *         status is one of 'applied'|'not_blocked'|'busy'|'lock_error'|'failed';
 *         'busy' is contention (another pass holds the feed lock) while
 *         'lock_error' is an acquisition failure that retrying will not clear
 *         (issue #3012); 'fail'
 *         names the cause for 'failed' (NULL otherwise, prefixed
 *         "snapshot: " for a capture failure); the counts are 0 outside
 *         'applied'.
 */
function pfb_live_punch_run(string $pfctl, string $aliasdir, string $dbdir, string $table, string $ip): array {
	$was_held = isset($GLOBALS['pfb_feed_pass_lock']) && is_resource($GLOBALS['pfb_feed_pass_lock']);

	$contended = FALSE;
	if (!pfb_feed_pass_acquire($contended)) {
		// issue #3012: contention and an acquisition error are different outcomes.
		// Only the first is worth retrying, and only the caller can word that.
		return ['status' => $contended ? 'busy' : 'lock_error',
			'fail' => NULL, 'del_cnt' => 0, 'add_cnt' => 0];
	}

	try {
		$plan = pfb_live_punch_plan($ip, pfb_live_table_snapshot($pfctl, $aliasdir, $dbdir, $table));

		if (empty($plan['delete'])) {
			return ['status' => 'not_blocked', 'fail' => NULL, 'del_cnt' => 0, 'add_cnt' => 0];
		}

		$apply = pfb_live_punch_apply($pfctl, $table, $plan);
		if (!$apply['ok']) {
			return ['status' => 'failed', 'fail' => $apply['fail'], 'del_cnt' => 0, 'add_cnt' => 0];
		}

		return ['status' => 'applied', 'fail' => NULL, 'del_cnt' => count($plan['delete']), 'add_cnt' => count($plan['add'])];
	} catch (\RuntimeException $e) {
		pfb_logger("[pfb_live_punch_run] snapshot: {$e->getMessage()}\n", 2);
		return ['status' => 'failed', 'fail' => 'snapshot: ' . $e->getMessage(), 'del_cnt' => 0, 'add_cnt' => 0];
	} finally {
		if (!$was_held) {
			pfb_feed_pass_release();
		}
	}
}

/**
 * Drop Alerts unlock-store tokens.
 *
 * pfb_unlock('lock') rewrites the file from the in-memory array and does not
 * unset; a later lock of another token would restore an earlier one unless
 * this unsets between writes (issue #2670 www. sibling).
 *
 * @param array<string, string> $store
 * @param list<string> $tokens
 * @return array<string, string>
 */
function pfb_alerts_unlock_drop(string $type, array $store, array $tokens): array
{
	$seen = array();
	foreach ($tokens as $token) {
		if ($token === '' || isset($seen[$token])) {
			continue;
		}
		$seen[$token] = TRUE;
		pfb_unlock('lock', $type, $store, $token, '');
		unset($store[$token]);
	}
	return $store;
}

/**
 * The domain an Alerts whitelist or Lock/Unlock POST acts on: $value when PFB_FILTER_DOMAIN accepts it, otherwise ''. Also ''
 * for a leading '.' (the filter's wildcard form, which admits a bare public suffix such as '.com'; the wildcard whitelist
 * has its own flag) or a leading '-' (no host name starts with one).
 */
function pfb_alerts_post_domain($value, string $context): string
{
	$domain = (string) pfb_filter($value, PFB_FILTER_DOMAIN, $context);
	return ($domain === '' || $domain[0] === '.' || $domain[0] === '-') ? '' : $domain;
}

/**
 * The domain a DNSBL Lock/Unlock POST acts on, by direction ($mode from pfb_dnsbl_unlock_action()). Adding to the set of
 * temporary unlocks ('unlock') takes the pfb_alerts_post_domain() gate. Removing ('lock') takes any domain
 * PFB_FILTER_DOMAIN accepts, so an entry already in the set stays removable whatever its leading character.
 */
function pfb_alerts_unlock_post_domain($value, string $mode, string $context): string
{
	if ($mode === 'lock') {
		return (string) pfb_filter($value, PFB_FILTER_DOMAIN, $context);
	}
	return pfb_alerts_post_domain($value, $context);
}

/**
 * The public-suffix rules of the shipped Public Suffix List ($psl_file, default $pfb['dnsbl_psl']), as a set of
 * its rule lines: the ICANN section, and the PRIVATE section when $include_private (default: the DNSBL setting
 * pfb_psl_include_private). NULL when the list cannot be read or is read with no ICANN section (logged, saying which),
 * so a caller can refuse.
 *
 * @return array<string, int>|null
 */
function pfb_psl_suffix_rules(?string $psl_file = NULL, ?bool $include_private = NULL): ?array
{
	static $sections = [];
	$psl_file ??= (string) ($GLOBALS['pfb']['dnsbl_psl'] ?? '');
	$include_private ??= PfbConfig::read('dnsbl/pfb_psl_include_private') === PfbToggle::On;
	if (!array_key_exists($psl_file, $sections)) {
		$lines = @file($psl_file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
		$found = array('ICANN' => array(), 'PRIVATE' => array());
		$section = '';
		foreach ($lines ?: array() as $line) {
			$line = trim($line);
			if (preg_match('#^// ===(BEGIN|END) (ICANN|PRIVATE) DOMAINS===$#', $line, $m)) {
				$section = $m[1] === 'BEGIN' ? $m[2] : '';
			} elseif ($section !== '' && $line !== '' && !str_starts_with($line, '//')) {
				$found[$section][] = $line;
			}
		}
		if (empty($found['ICANN'])) {
			$why = $lines === FALSE ? "cannot read the Public Suffix List [ {$psl_file} ]"
				: "the Public Suffix List [ {$psl_file} ] has no ICANN section";
			pfb_logger("\n[pfb_psl_suffix_rules] {$why}\n", 2);
			$sections[$psl_file] = NULL;
		} else {
			$sections[$psl_file] = array('ICANN' => array_flip($found['ICANN']),
				'ALL' => array_flip(array_merge($found['ICANN'], $found['PRIVATE'])));
		}
	}
	if ($sections[$psl_file] === NULL) {
		return NULL;
	}
	return $sections[$psl_file][$include_private ? 'ALL' : 'ICANN'];
}

/**
 * $name as the Public Suffix List spells its rules: no trailing dot, lower case, punycode for an IDN (converted as
 * PFB_FILTER_DOMAIN validates). NULL when an IDN has no punycode form.
 */
function pfb_psl_rule_name(string $name): ?string
{
	$name = rtrim($name, '.');
	if (preg_match('/[^\x00-\x7F]/', $name)) {
		$name = pfb_idn_to_ascii($name, IDNA_CHECK_CONTEXTJ | IDNA_NONTRANSITIONAL_TO_ASCII);
		if ($name === FALSE || $name === '') {
			return NULL;
		}
	}
	return strtolower($name);
}

/**
 * Whether $name is a public suffix under pfb_psl_suffix_rules() (same $psl_file and $include_private): an exact rule names
 * it, or a wildcard rule ('*.' + its parent) covers it and no exception rule ('!' + name) lifts it. NULL when the list
 * cannot be read or $name has no punycode form (pfb_psl_rule_name()), so it cannot be checked.
 */
function pfb_psl_is_public_suffix(string $name, ?string $psl_file = NULL, ?bool $include_private = NULL): ?bool
{
	$set = pfb_psl_suffix_rules($psl_file, $include_private);
	if ($set === NULL) {
		return NULL;
	}

	$name = pfb_psl_rule_name($name);
	if ($name === NULL) {
		return NULL;
	}
	if (isset($set[$name])) {
		return TRUE;
	}
	$dot = strpos($name, '.');
	return $dot !== FALSE && isset($set['*' . substr($name, $dot)]) && !isset($set["!{$name}"]);
}

/**
 * The names with a public suffix under pfb_psl_suffix_rules() (same $psl_file and $include_private) at or below them, as
 * a set: each exact rule's name and every name above it, and each wildcard rule's parent ('*.' + parent, whose every
 * child is a public suffix) and every name above that. An exception rule ('!' + name) adds none. NULL when the list
 * cannot be read. Built once per list and section choice.
 *
 * @return array<string, bool>|null
 */
function pfb_psl_suffix_ancestors(?string $psl_file = NULL, ?bool $include_private = NULL): ?array
{
	static $sets = [];
	$psl_file ??= (string) ($GLOBALS['pfb']['dnsbl_psl'] ?? '');
	$include_private ??= PfbConfig::read('dnsbl/pfb_psl_include_private') === PfbToggle::On;
	$rules = pfb_psl_suffix_rules($psl_file, $include_private);
	if ($rules === NULL) {
		return NULL;
	}
	$key = ($include_private ? 'ALL:' : 'ICANN:') . $psl_file;
	if (!isset($sets[$key])) {
		$names = array();
		foreach ($rules as $rule => $unused) {
			$rule = (string) $rule;
			if ($rule === '' || $rule[0] === '!') {
				continue;
			}
			$name = str_starts_with($rule, '*.') ? substr($rule, 2) : $rule;
			// A name already in the set has every name above it there too.
			while ($name !== '' && !isset($names[$name])) {
				$names[$name] = TRUE;
				$dot = strpos($name, '.');
				$name = $dot === FALSE ? '' : substr($name, $dot + 1);
			}
		}
		$sets[$key] = $names;
	}
	return $sets[$key];
}

/**
 * Whether a wildcard entry for $name ('.' + $name, which covers the name and everything under it) would cover a whole
 * public suffix: TRUE when $name has no dot, is a public suffix (pfb_psl_is_public_suffix()), or has any counted public
 * suffix below it (pfb_psl_suffix_ancestors(): an exact rule such as 's3.amazonaws.com' under 'amazonaws.com', or the
 * children of a wildcard rule such as '*.kawasaki.jp' under 'kawasaki.jp'). NULL when it has a dot and cannot be checked.
 * An exact entry takes pfb_psl_is_public_suffix() instead: only the name itself counts there.
 */
function pfb_alerts_wildcard_covers_suffix(string $name, ?string $psl_file = NULL, ?bool $include_private = NULL): ?bool
{
	if (!str_contains(rtrim($name, '.'), '.')) {
		return TRUE;
	}
	$suffix = pfb_psl_is_public_suffix($name, $psl_file, $include_private);
	if ($suffix !== FALSE) {
		return $suffix;
	}
	return isset(pfb_psl_suffix_ancestors($psl_file, $include_private)[pfb_psl_rule_name($name)]);
}

/**
 * Whether an exact entry for $name (the single name it is: an exact whitelist entry, a CNAME target, or a TLD Exclusion
 * entry) would be for a whole public suffix: TRUE when $name has no dot (a top-level label) or is a public suffix
 * (pfb_psl_is_public_suffix()). A suffix below the name does not count: the entry does not cover it. NULL when it has a
 * dot and cannot be checked.
 */
function pfb_alerts_exact_is_suffix(string $name, ?string $psl_file = NULL, ?bool $include_private = NULL): ?bool
{
	if (!str_contains(rtrim($name, '.'), '.')) {
		return TRUE;
	}
	return pfb_psl_is_public_suffix($name, $psl_file, $include_private);
}

/**
 * Whether $target, a CNAME target that PFB_FILTER_DOMAIN rejects, is still name text: ASCII letters, digits, '_', '-' and
 * '.', and valid UTF-8 letters, marks, numbers and symbols (plus the two joiners). Such a target still takes
 * pfb_alerts_exact_is_suffix(), so the Alerts page can name it: a single label is a whole public suffix, and a name with no
 * punycode form cannot be checked. Anything else is not a usable name (pfb_alerts_cname_target()).
 */
function pfb_alerts_cname_is_name_text(string $target): bool
{
	return preg_match('/^(?:[a-zA-Z0-9_.\-]|[^\x00-\x7F\p{C}\p{Z}]|[\x{200C}\x{200D}])+$/u', $target) === 1;
}

/**
 * A CNAME target as drill prints it ($presented, RFC 1035 presentation format: a byte outside printable ASCII as '\DDD', three
 * decimal digits, and a special character as '\X'), read back as the name it is. Each label's escapes decode to its bytes. A
 * Unicode name (valid UTF-8) is given in punycode, converted as PFB_FILTER_DOMAIN validates, the form the whitelist and the TLD
 * Exclusion list hold once read; one with no punycode form stays Unicode, for the suffix check to name. Plain ASCII is unchanged.
 *
 * 'name' is NULL when the target is not a usable name: an escape is malformed, a label holds a '.' (escaped, or one the punycode
 * conversion maps a Unicode full stop to), the bytes are not UTF-8, the text is not name text (pfb_alerts_cname_is_name_text()),
 * or its punycode form holds anything but ASCII letters, digits, '_', '-' and '.' (a fullwidth '<' maps to '<').
 * 'shown' is the form the page and the log name it by: its bytes, each one other than an ASCII letter, digit, '_' or '-' written
 * as '\DDD', and its labels joined by '.'.
 *
 * @return array{name: ?string, shown: string}
 */
function pfb_alerts_cname_target(string $presented): array
{
	$labels = array('');
	$length = strlen($presented);
	for ($i = 0; $i < $length; $i++) {
		$char = $presented[$i];
		$last = count($labels) - 1;
		if ($char === '.') {
			$labels[] = '';
		} elseif ($char !== '\\') {
			$labels[$last] .= $char;
		} elseif (preg_match('/\G[0-9]{3}/', $presented, $digits, 0, $i + 1) === 1 && (int) $digits[0] <= 255) {
			$labels[$last] .= chr((int) $digits[0]);
			$i += 3;
		} elseif ($i + 1 < $length && !ctype_digit($presented[$i + 1])) {
			$labels[$last] .= $presented[++$i];
		} else {
			$labels[$last] .= '\\';	// a malformed escape: kept as a byte, which is not name text
		}
	}

	$shown = implode('.', array_map(static fn(string $label): string => (string) preg_replace_callback('/[^A-Za-z0-9_\-]/',
		static fn(array $byte): string => sprintf('\\%03d', ord($byte[0])), $label), $labels));

	// A '.' inside a label is not a separator, so the name it would read as is not this one. Name text is valid UTF-8.
	$name = implode('.', $labels);
	if (substr_count($name, '.') !== count($labels) - 1 || !pfb_alerts_cname_is_name_text($name)) {
		return array('name' => NULL, 'shown' => $shown);
	}
	if (preg_match('/[^\x00-\x7F]/', $name)) {
		$ascii = pfb_idn_to_ascii($name, IDNA_CHECK_CONTEXTJ | IDNA_NONTRANSITIONAL_TO_ASCII);
		if (is_string($ascii) && $ascii !== '') {
			// The conversion maps a fullwidth '.', '<', '&', '"', '#' or '=' to ASCII: such a name is not one.
			if (substr_count($ascii, '.') !== count($labels) - 1 || preg_match('/^[A-Za-z0-9_.\-]+$/', $ascii) !== 1) {
				return array('name' => NULL, 'shown' => $shown);
			}
			$name = $ascii;
		}
	}
	return array('name' => $name, 'shown' => $shown);
}

/**
 * The name the Alerts whitelist stores for posted $domain: $domain without a leading 'www.'.
 */
function pfb_alerts_whitelist_name(string $domain): string
{
	return str_starts_with($domain, 'www.') ? substr($domain, 4) : $domain;
}

/**
 * Why the Alerts whitelist refuses a wildcard entry for $name (posted as $posted), or '' when it takes it. A posted
 * 'www.com' or 'co.uk' never becomes '.com' or '.co.uk' (pfb_alerts_wildcard_covers_suffix()); when the list cannot be
 * read, the name cannot be checked and the wildcard is refused too.
 */
function pfb_alerts_wildcard_refusal(string $posted, string $name, ?string $psl_file = NULL, ?bool $include_private = NULL): string
{
	$covers = pfb_alerts_wildcard_covers_suffix($name, $psl_file, $include_private);
	if ($covers === TRUE) {
		return sprintf(gettext('Cannot Wildcard Whitelist [ %s ]: it would cover a whole public suffix.'), $posted);
	}
	if ($covers === NULL) {
		return sprintf(gettext('Cannot Wildcard Whitelist [ %s ]: the Public Suffix List cannot be read, so it cannot be checked.'),
			$posted);
	}
	return '';
}

/**
 * Why the Alerts whitelist refuses an exact entry for $name (posted as $posted), or '' when it takes it. The entry is the
 * single name it is (pfb_alerts_exact_is_suffix()): a name that is itself a whole public suffix is refused, and so is
 * every name while it cannot be checked. A name with public suffixes below it is taken.
 */
function pfb_alerts_exact_refusal(string $posted, string $name, ?string $psl_file = NULL, ?bool $include_private = NULL): string
{
	$suffix = pfb_alerts_exact_is_suffix($name, $psl_file, $include_private);
	if ($suffix === TRUE) {
		return sprintf(gettext('Cannot Whitelist [ %s ]: it is a whole public suffix.'), $posted);
	}
	if ($suffix === NULL) {
		return sprintf(gettext('Cannot Whitelist [ %s ]: the Public Suffix List cannot be read, so it cannot be checked.'), $posted);
	}
	return '';
}

/**
 * Why the Alerts page refuses to add $name (posted as $posted) to the TLD Exclusion customlist, or '' when it takes it.
 * An exclusion entry acts only on the name itself (as a public suffix, a TLD or the one domain), but for a public suffix
 * it turns wildcard blocking off for every zone under it: a name that is itself a public suffix (pfb_alerts_exact_is_suffix())
 * is refused, and so is a name that cannot be checked. A name with suffixes below it is taken.
 */
function pfb_alerts_exclude_refusal(string $posted, string $name, ?string $psl_file = NULL, ?bool $include_private = NULL): string
{
	$covers = pfb_alerts_exact_is_suffix($name, $psl_file, $include_private);
	if ($covers === TRUE) {
		return sprintf(gettext('Cannot add [ %s ] to the TLD Exclusion customlist: it is a whole public suffix.'), $posted);
	}
	if ($covers === NULL) {
		return sprintf(gettext('Cannot add [ %s ] to the TLD Exclusion customlist: the Public Suffix List cannot be read, '
			. 'so it cannot be checked.'), $posted);
	}
	return '';
}

/**
 * Whether Reports/Alerts addwhitelistdom must append to the DNSBL whitelist.
 *
 * Decode keys are the line host: exact "example.com" vs wildcard ".example.com".
 * A wildcard write must not be skipped just because the exact apex is already
 * listed — TLD/zone children stay blocked until the leading-dot line exists.
 *
 * @param array<string, string> $data
 */
function pfb_alerts_whitelist_needs_write(array $data, string $domain, bool $wildcard): bool
{
	if ($domain === '') {
		return FALSE;
	}
	if (isset($data['.' . $domain])) {
		return FALSE;
	}
	if ($wildcard) {
		return TRUE;
	}
	return !isset($data[$domain]);
}

/**
 * The associated CNAMEs of $qname for the Alerts whitelist: the targets of the CNAME chain that starts at $qname,
 * in chain order. $records are the ANSWER-section CNAME records as "owner target" lines. A record is taken only
 * when its owner is $qname or the previous target (names compare without case or trailing dot), and a name met
 * again ends the chain, so records for other owners never become whitelist entries.
 *
 * @param array<int, string> $records
 * @return list<string>
 */
function pfb_alerts_cname_chain(array $records, string $qname): array
{
	$next = array();
	foreach ($records as $record) {
		$fields = preg_split('/\s+/', trim((string) $record));
		if (count($fields) !== 2) {
			continue;
		}
		$owner = strtolower(rtrim($fields[0], '.'));
		$next[$owner] ??= rtrim($fields[1], '.');
	}

	$chain = array();
	$name  = strtolower(rtrim($qname, '.'));
	$seen  = array($name => TRUE);
	while (isset($next[$name])) {
		$target = $next[$name];
		$name   = strtolower($target);
		if (isset($seen[$name])) {
			break;
		}
		$seen[$name] = TRUE;
		$chain[]     = $target;
	}
	return $chain;
}

/**
 * The associated CNAMEs of $domain for the Alerts whitelist, as the external DNS server $server answers them
 * (pfb_alerts_cname_chain()). A lookup that fails or takes longer than 30 seconds is logged and answers none.
 *
 * @return list<string>
 */
function pfb_alerts_cname_lookup(string $domain, string $server): array
{
	global $g, $pfb;

	$cname_list = array();
	if (!empty(pfb_filter($server, PFB_FILTER_IP, 'alerts cname lookup'))) {
		$domain_esc	= escapeshellarg($domain);
		$ext_dns 	= escapeshellarg("@{$server}");
		$drill_esc	= escapeshellarg($pfb['drill'] ?? '/usr/bin/drill');
		$timeout_esc	= escapeshellarg($pfb['timeout'] ?? '/usr/bin/timeout');
		// 30s DNS ceiling matches the established SafeSearch and whoisconvert lookups (#2014/#2015).
		$cname_lookup_timeout = 30;
		$cname_lookup_kill_grace = 5;
		$cname_lookup_prefix = "{$g['tmp_path']}/pfb_alerts_cname_" . getmypid() . '_' . bin2hex(random_bytes(8));
		$cname_lookup_file = "{$cname_lookup_prefix}_result";
		$cname_lookup_raw_file = "{$cname_lookup_prefix}_raw";
		// '--': a domain that starts with '-' is looked up as a name, never read as a drill option.
		$cname_lookup_pipeline = "{$drill_esc} -- {$domain_esc} {$ext_dns} > " . escapeshellarg($cname_lookup_raw_file) .
			" 2>&1 && /usr/bin/awk '/^;; ANSWER SECTION:/ {a = 1; next} /^;;/ || /^\$/ {a = 0} a && \$4 == \"CNAME\" {print \$1, \$5}' " .
			escapeshellarg($cname_lookup_raw_file);
		$cname_lookup_cmd = "{$timeout_esc} -s TERM -k {$cname_lookup_kill_grace} {$cname_lookup_timeout} /bin/sh -c " .
			escapeshellarg($cname_lookup_pipeline) . ' > ' . escapeshellarg($cname_lookup_file) . " 2>&1 < /dev/null";
		$cname_lookup_output = array();
		$cname_lookup_status = 0;
		exec($cname_lookup_cmd, $cname_lookup_output, $cname_lookup_status);
		if ($cname_lookup_status === 124) {
			pfb_logger("\npfblockerng_alerts: CNAME lookup TIMED OUT (killed); discarding partial output\n", 2);
		} elseif ($cname_lookup_status !== 0) {
			pfb_logger("\npfblockerng_alerts: CNAME lookup FAILED (exit {$cname_lookup_status}); discarding output\n", 2);
		} elseif (!is_file($cname_lookup_file)) {
			pfb_logger("\npfblockerng_alerts: CNAME lookup FAILED (capture missing); discarding output\n", 2);
		} else {
			// The associated CNAMEs are the answer's chain from the looked-up name, not every CNAME record.
			$cname_list = pfb_alerts_cname_chain(file($cname_lookup_file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: array(), $domain);
		}
		@unlink($cname_lookup_file);
		@unlink($cname_lookup_raw_file);
	}
	return $cname_list;
}

/**
 * Unlock-store tokens that match what addwhitelistdom actually wrote.
 *
 * For every written token, also drop www.<token> — the whitelist matcher
 * strips a leading www. unconditionally. TLD exclusion is the exception:
 * classify is exact-string, so the drop-set starts as stripped + cnames
 * (the pre-strip posted form is not added).
 *
 * @param array<int, string> $cnames
 * @return list<string>
 */
function pfb_alerts_whitelist_unlock_tokens(string $posted, string $stripped, bool $exclude, array $cnames): array
{
	$tokens = $exclude ? array($stripped) : array($posted, $stripped);
	foreach (array_values($cnames) as $cname) {
		$cname = trim((string) $cname);
		if ($cname === '') {
			continue;
		}
		$tokens[] = $cname;
	}
	if (!$exclude) {
		foreach ($tokens as $token) {
			if ($token === '' || str_starts_with($token, 'www.')) {
				continue;
			}
			$tokens[] = 'www.'.$token;
		}
	}
	return $tokens;
}

/**
 * Keep $rows in $keep: written whole beside it (tempnam(): mode 0600) and renamed over it, so whatever is at that name is
 * replaced, never written through. Its folder is made when missing, and used only when it is $root's (the running user by default) and
 * no one else can write to it.
 *
 * @param list<string> $rows
 */
function pfb_ip_unlock_keep(string $keep, array $rows, ?int $root = NULL): bool
{
	$dir = dirname($keep);
	if (@lstat($dir) === FALSE) {
		@mkdir($dir, 0755, TRUE);
	}
	$seen = @lstat($dir);
	if ($seen === FALSE || ($seen['mode'] & 0170000) !== 0040000 || $seen['uid'] !== ($root ?? posix_geteuid()) ||
	    ($seen['mode'] & 0022) !== 0) {
		return FALSE;
	}
	$tmp = @tempnam($dir, '.ip_unlock.');
	if ($tmp === FALSE) {
		return FALSE;
	}
	$payload = implode("\n", $rows) . "\n";
	if (@file_put_contents($tmp, $payload) !== strlen($payload) || !@rename($tmp, $keep)) {
		@unlink($tmp);
		return FALSE;
	}
	return TRUE;
}

/**
 * The rows of an unlock store at $path, read only when it is a regular file of $root's (the running user by default) with no other
 * name, checked on the file opened (a link is never followed); none otherwise.
 *
 * @return list<string>
 */
function pfb_ip_unlock_store_rows(string $path, ?int $root = NULL): array
{
	$root ??= posix_geteuid();
	$seen = @lstat($path);
	if ($seen === FALSE || ($seen['mode'] & 0170000) !== 0100000 || $seen['uid'] !== $root) {
		return [];
	}
	$fh = @fopen($path, 'rb');
	if ($fh === FALSE) {
		return [];
	}
	$opened = fstat($fh);
	$body = ($opened !== FALSE && $opened['dev'] === $seen['dev'] && $opened['ino'] === $seen['ino'] && $opened['nlink'] === 1)
	    ? (string) stream_get_contents($fh) : '';
	fclose($fh);
	return array_values(array_filter(array_map('trim', explode("\n", $body)), static fn (string $row): bool => $row !== ''));
}

/**
 * TRUE when $table is a pfBlockerNG feed alias table: the package's 'pfB_' prefix and a urltable
 * alias of that name in config.xml. The Alerts actions change only these tables, never another
 * subsystem's, and never pfBlockerNG's own DNSBL VIP (host) or port aliases.
 */
function pfb_alerts_table_owned(string $table): bool
{
	return str_starts_with($table, PFB_MANAGED_FILTER_PFX) && pfb_alias_type($table) === 'urltable';
}

/**
 * TRUE when $table is one of the Permit lists the Alerts page offers in $clists[$list_key], which the
 * page builds from pfBlockerNG's own Permit rows ("pfB_<alias name>_v4" or "_v6"). A new or empty
 * Permit group has no alias until an update pass registers one, and Whitelist from Alerts is how it
 * gets its first entry, so Whitelist and its delete accept such a list. The other actions take their
 * table from the alert row. The prefix keeps an offered list inside pfBlockerNG's namespace whatever
 * builds the keys.
 */
function pfb_alerts_permit_table_offered(string $table, array $clists, string $list_key): bool
{
	return str_starts_with($table, PFB_MANAGED_FILTER_PFX) && isset($clists[$list_key][$table]['base64_idx']);
}

/** The message for a posted table that pfb_alerts_table_owned() refuses. */
function pfb_alerts_table_refused_msg(string $table): string
{
	return "Table [ {$table} ] is not a pfBlockerNG alias table; nothing was changed.";
}

/**
 * TRUE when the logged-in user has "User - Config: Deny Config Write", by the same test pfSense's
 * write_config() applies. Unlock and Lock change a live table without a config write, so they check it, and
 * so do Suppress and Whitelist of an address already stored, which write no config either.
 */
function pfb_alerts_user_config_readonly(): bool
{
	$name = $_SESSION['Username'] ?? '';
	if ($name === '' || $name === 'admin') {
		return FALSE;
	}
	$user = getUserEntry($name)['item'] ?? NULL;
	return is_array($user) && userHasPrivilege($user, 'user-config-readonly');
}

/** The page's answer to a user with "Deny Config Write" for an Alerts action: $what is named as not changed. */
function pfb_alerts_config_readonly_msg(string $what): string
{
	return "Your account has 'Deny Config Write': {$what} was not changed.";
}

/**
 * Store one Alerts change in config.xml with one write_config(), whose Config History entry names each part of it
 * ($history, in order). TRUE when config.xml took it; otherwise none of it is stored, this process's copy is read again,
 * and the caller changes nothing else (no Unbound data, no reload, no unlock row).
 *
 * @param list<string> $history
 */
function pfb_alerts_config_save(array $history): bool
{
	return !pfb_dns_config_write_failed(write_config('pfBlockerNG: ' . implode('; ', $history), FALSE));
}

/** The page's answer when config.xml did not take an Alerts DNSBL change: $what was not done, and nothing else changed. */
function pfb_alerts_not_saved_msg(string $what): string
{
	return "{$what}: the configuration could not be saved, so nothing was changed.";
}

/**
 * The member lists of a Deny alias in which an Alerts Suppress also takes out the clicked host: its feeds' lists and a
 * Custom List that Enable Domain/AS resolved. The folder is the one pfb_determine_list_detail() returns (native when
 * Advanced Invert is on). NULL for any other table, or while Suppression is off. An empty member list is not NULL:
 * no file was found there, so the lists do not agree.
 *
 * @return array{folder:string,members:list<string>}|null
 */
function pfb_alerts_suppress_members(string $table): ?array
{
	global $pfb;
	$vtype = substr($table, -3);
	if (($pfb['supp'] ?? NULL) !== PfbToggle::On || ($vtype !== '_v4' && $vtype !== '_v6')) {
		return NULL;
	}
	$section = 'pfblockernglistsv' . $vtype[2];
	foreach (PfbConfig::readSection("installedpackages/{$section}/config") as $key => $list) {
		if (!is_array($list) || "pfB_{$list['aliasname']}{$vtype}" !== $table
		    || !in_array($list['action'] ?? '', ['Deny_Both', 'Deny_Inbound', 'Deny_Outbound', 'Alias_Deny'], TRUE)) {
			continue;
		}
		// pfb_determine_list_detail() reads $pfb['reuse']; only an Update sets it.
		$pfb['reuse'] ??= '';
		$detail = pfb_determine_list_detail((string) ($list['action'] ?? ''), '', $section, (string) $key);
		$folder = (string) ($detail['folder'] ?? '');
		if ($folder === '') {
			$folder = $pfb['denydir'];
		}
		$members = [];
		foreach ($list['row'] ?? [] as $row) {
			if (!empty($row['url']) && ($row['state'] ?? '') !== 'Disabled' && !empty(pfb_filter("{$row['header']}{$vtype}", PFB_FILTER_WORD, 'pfb_alerts_suppress_members'))) {
				$members[] = "{$row['header']}{$vtype}";
			}
		}
		if (!empty($list['custom']) && pfb_ip_custom_list_resolved($list, TRUE, TRUE)) {
			$members[] = "{$list['aliasname']}_custom{$vtype}";
		}
		$present = [];
		foreach ($members as $name) {
			if (is_file("{$folder}/{$name}.txt")) {
				$present[] = $name;
			}
		}
		return ['folder' => $folder, 'members' => $present];
	}
	return NULL;
}

/** TRUE when a member list or the alias file still holds $ip, so this click may carve it out. */
function pfb_alerts_suppress_covers(string $table, string $ip, array $members, string $folder = ''): bool
{
	global $pfb;
	if ($folder === '') {
		$folder = $pfb['denydir'];
	}
	foreach ($members as $member) {
		$lines = @file("{$folder}/{$member}.txt", FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
		if (is_array($lines) && pfb_ip_suppressed($ip, $lines)) {
			return TRUE;
		}
	}
	$lines = @file("{$pfb['aliasdir']}/{$table}.txt", FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
	return is_array($lines) && pfb_ip_suppressed($ip, $lines);
}

/** The member lists and the alias file. A click that leaves these bytes alone drops the maybe-set. */
function pfb_alerts_suppress_stamp(string $table, array $members, string $folder = ''): string
{
	global $pfb;
	if ($folder === '') {
		$folder = $pfb['denydir'];
	}
	$parts = array();
	foreach ($members as $member) {
		$path = "{$folder}/{$member}.txt";
		$parts[] = is_file($path) ? (string) file_get_contents($path) : '';
	}
	$mirror = "{$pfb['aliasdir']}/{$table}.txt";
	$parts[] = is_file($mirror) ? (string) file_get_contents($mirror) : '';
	return implode("\0", $parts);
}

/**
 * Note this host before a list changes. The rest of the Suppression list waits for the next Update.
 *
 * @param list<string> $members
 * @return array{0:?string,1:string,2:bool} maybe-set bytes from before the note, the list stamp, and whether the note landed
 */
function pfb_alerts_suppress_mark(string $table, string $ip, array $members, string $folder = ''): array
{
	$prior = pfb_supp_maybe_snapshot();
	$stamp = pfb_alerts_suppress_stamp($table, $members, $folder);
	$noted = TRUE;
	if (pfb_alerts_suppress_covers($table, $ip, $members, $folder)) {
		$v6 = str_contains($ip, ':');
		$entry = strtolower($v6 ? "{$ip}/128" : "{$ip}/32");
		$noted = pfb_supp_maybe_note(array(
			'setting' => 'on',
			'v4'      => $v6 ? array() : array($entry),
			'v6'      => $v6 ? array($entry) : array(),
		));
	}
	return array($prior, $stamp, $noted);
}

/** @param list<string> $members */
function pfb_alerts_suppress_unmark(string $table, array $members, ?string $prior, string $stamp, string $folder = ''): void
{
	if (pfb_alerts_suppress_stamp($table, $members, $folder) === $stamp) {
		pfb_supp_maybe_restore($prior);
	}
}

/**
 * Lines left after pfb_live_punch_plan() takes one host out. Compared trimmed, so blanks around a line still match.
 *
 * @param list<string> $lines
 * @param array{delete:list<string>,add:list<string>} $plan
 * @return list<string>
 */
function pfb_alerts_suppress_kept(array $lines, array $plan): array
{
	$drop = array_flip($plan['delete']);
	$kept = [];
	foreach ($lines as $line) {
		$trimmed = trim((string) $line);
		if ($trimmed === '' || isset($drop[$trimmed])) {
			continue;
		}
		$kept[] = $trimmed;
	}
	foreach ($plan['add'] as $add) {
		$kept[] = $add;
	}
	return $kept;
}

/**
 * The De-Duplication masterfile step of suppress(), for this one header: when De-Duplication is on and the header
 * already has a row, replace only those rows with the carved member list and rebuild mastercat. A header the
 * masterfile does not list is not added. IPv6 has no masterfile. TRUE when the masterfile was left consistent.
 */
function pfb_alerts_suppress_masterfile(string $header, string $member_path): bool
{
	global $pfb;
	if (($pfb['dup'] ?? NULL) !== PfbToggle::On || !str_ends_with($header, '_v4')) {
		return TRUE;
	}
	$master = "{$pfb['dbdir']}/masterfile";
	if (!is_file($master)) {
		return TRUE;
	}
	$rows = @file($master, FILE_IGNORE_NEW_LINES);
	if ($rows === FALSE) {
		return FALSE;
	}
	$prefix = "{$header} ";
	$present = FALSE;
	foreach ($rows as $row) {
		if (str_starts_with($row, $prefix)) {
			$present = TRUE;
			break;
		}
	}
	if (!$present) {
		return TRUE;
	}
	$kept = [];
	foreach ($rows as $row) {
		if (!str_starts_with($row, $prefix)) {
			$kept[] = $row;
		}
	}
	$member_lines = @file($member_path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
	if ($member_lines === FALSE) {
		return FALSE;
	}
	foreach ($member_lines as $line) {
		$line = trim($line);
		if ($line !== '') {
			$kept[] = $prefix . $line;
		}
	}
	$body = $kept === [] ? '' : implode("\n", $kept) . "\n";
	$cat = [];
	foreach ($kept as $row) {
		$parts = explode(' ', $row, 3);
		$cat[] = $parts[1] ?? $row;
	}
	$cat_body = $cat === [] ? '' : implode("\n", $cat) . "\n";
	$write = static function (string $path, string $data): bool {
		return pfb_stage_publish($path, static function (string $staged) use ($data): int {
			return @file_put_contents($staged, $data, LOCK_EX) === strlen($data) ? 0 : 1;
		});
	};
	if (!$write($master, $body) || !$write("{$pfb['dbdir']}/mastercat", $cat_body)) {
		return FALSE;
	}
	pfb_logger("\n[pfb_alerts_suppress_files] De-Duplication [ {$header} ] masterfile rows now match the carved list\n", 2);
	return TRUE;
}

/**
 * Take the clicked host out of the member lists of a Deny alias and out of its alias file, the same pieces
 * pfb_live_punch_plan() gives the table. Other Suppression entries stay for the next Update. TRUE when every member
 * list and the written alias file no longer cover the host. An empty member list is not agreement. $alias_written
 * is FALSE when the alias file could not be written.
 *
 * @param list<string> $members names from pfb_alerts_suppress_members()
 */
function pfb_alerts_suppress_files(string $table, string $ip, array $members, ?bool &$alias_written = NULL, string $folder = ''): bool
{
	global $pfb;
	$pfb['dup'] ??= PfbConfig::read('ip/enable_dup');
	if ($folder === '') {
		$folder = $pfb['denydir'];
	}
	// Noted before a list changes. Put back when this click changes no file.
	$marked = pfb_alerts_suppress_mark($table, $ip, $members, $folder);
	if ($marked[2] === FALSE) {
		return FALSE;
	}
	$clean = $members !== [];
	foreach ($members as $member) {
		$path = "{$folder}/{$member}.txt";
		$lines = @file($path, FILE_IGNORE_NEW_LINES);
		if ($lines === FALSE) {
			$clean = FALSE;
			continue;
		}
		$plan = pfb_live_punch_plan($ip, $lines);
		$wrote = TRUE;
		if (!empty($plan['delete'])) {
			$kept = pfb_alerts_suppress_kept($lines, $plan);
			$body = $kept === [] ? '' : implode("\n", $kept) . "\n";
			$wrote = pfb_list_stage($path, $body, "{$path}.copy");
			if (!$wrote) {
				$clean = FALSE;
			}
		}
		if ($wrote && !pfb_alerts_suppress_masterfile($member, $path)) {
			$clean = FALSE;
		}
		$now = @file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
		if (pfb_ip_suppressed($ip, $now)) {
			pfb_logger("\n[pfb_alerts_suppress_files] [ {$member} ] still holds {$ip} after Suppression: the next Update builds [ {$table} ] again\n", 2);
			$clean = FALSE;
		}
	}
	$alias_written = TRUE;
	$mirror = "{$pfb['aliasdir']}/{$table}.txt";
	$lines = file_exists($mirror) ? @file($mirror, FILE_IGNORE_NEW_LINES) : [];
	$plan = pfb_live_punch_plan($ip, $lines ?: []);
	if ($lines === FALSE) {
		$alias_written = FALSE;
	} elseif (!empty($plan['delete'])) {
		$kept = pfb_alerts_suppress_kept($lines, $plan);
		$alias_written = pfb_write_canonical_alias($mirror, pfb_canonical_alias_set(implode("\n", $kept)));
	}
	if ($alias_written && is_file($mirror)) {
		$written = @file($mirror, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
		if ($written === FALSE || pfb_ip_suppressed($ip, $written)) {
			$clean = FALSE;
		}
	}
	pfb_alerts_suppress_unmark($table, $members, $marked[0], $marked[1], $folder);
	return $clean && $alias_written;
}

/** Take $alias off the list of aliases the next Update must replace (pfb_ip_unapplied()). */
function pfb_ip_unapplied_drop(string $alias): void
{
	global $pfb;
	$names = array_values(array_diff(pfb_ip_unapplied(), [$alias]));
	if (empty($names)) {
		unlink_if_exists("{$pfb['dbdir']}/pfb_ip_unapplied");
	} else {
		pfb_unapplied_write('pfb_ip_unapplied', implode("\n", $names) . "\n");
	}
}

/**
 * Leave the re-block marker beside the IP unlock store: the next Update replaces every alias table from its alias file
 * (pfb_unlock_pending()). Unlock and Re-Lock leave it once they changed a live table, and Whitelist when it drops the Unlock
 * row of a host whose table is still changed: that row alone is easily lost. Suppress leaves none. With Suppression on, it
 * takes the host out of a Deny alias file as well (pfb_alerts_suppress_files()), so the replace keeps it out; a step that
 * failed leaves the alias for the next Update to build again. Otherwise an Update lists the host again, as configured.
 * The marker is read when a pass reaches its alias tables, so a pass already running does not lose it, as it would a mark in
 * pfb_ip_unapplied(): Unlock and a Whitelist of a permitted host do not hold the feed-pass lock when they mark.
 */
function pfb_alerts_ip_reblock(): void
{
	global $pfb;
	if (!pfb_ip_unlock_keep("{$pfb['ip_unlock']}.reblock", array())) {
		pfb_logger("\n[pfb_alerts_ip_reblock] the re-block marker {$pfb['ip_unlock']}.reblock could not be written\n", 2);
	}
}

/**
 * Apply an Alerts IP mutation after the page has filtered its inputs.
 *
 * Refuses a table that is not a pfBlockerNG feed alias for every action (Whitelist also takes a
 * Permit list the page offers), and refuses Unlock, Lock and Whitelist of a new address for a user with
 * "Deny Config Write". For that user, Suppress or Whitelist of an address already stored changes no live
 * table and no unlock row.
 * Lock acts only on an address with a temporary unlock for that same table in $ip_unlock.
 *
 * @return array{redirect: bool, savemsg: string}
 */
function pfb_alerts_ip_action($action, string $ip, string $table, string $descr, array $clists, array $ip_unlock): array
{
	global $pfb;

	$result = ['redirect' => TRUE, 'savemsg' => ''];

	$offered = $action === 'ip_white'
	    && pfb_alerts_permit_table_offered($table, $clists, 'ipwhitelist' . (strpos($table, '_v4') !== FALSE ? '4' : '6'));
	if (!$offered && !pfb_alerts_table_owned($table)) {
		$result['savemsg'] = pfb_alerts_table_refused_msg($table);
		return $result;
	}

	if ($action === 'addsuppress') {
		$is_v6  = strpos($ip, ':') !== FALSE;
		$family = $is_v6 ? 6 : 4;

		$supp_key       = $is_v6 ? 'ipsuppression_v6' : 'ipsuppression';
		$cfg_key        = $is_v6 ? 'v6suppression' : 'v4suppression';	// bare -- blob index
		$cfg_key_path   = $is_v6 ? 'ip/v6suppression' : 'ip/v4suppression';	// issue #1931: gateway key
		$host_line      = $is_v6 ? "{$ip}/128" : "{$ip}/32";
		$supp_data      = isset($clists[$supp_key]['data']) && is_array($clists[$supp_key]['data'])
			? $clists[$supp_key]['data'] : [];
		$stored = isset($supp_data[$host_line]) ? 'exists' : (pfb_ip_suppressed($ip, array_keys($supp_data)) ? 'covered' : 'new');
		$stored_msg = $stored === 'exists'
			? gettext("Host IP address {$ip} already exists in the IPv{$family} Suppression customlist.")
			: gettext("Host IP address {$ip} is already covered by an existing IPv{$family} Suppression entry.");
		if ($stored !== 'new' && pfb_alerts_user_config_readonly()) {
			$result['savemsg'] = $stored_msg;
			return $result;
		}

		// An Update holds the feed-pass lock until its pass ends. While one runs, the entry is saved and the files below are left
		// to it, as before. Otherwise the table, the alias's member lists and its alias file all lose this host, so that a
		// filter reload, a reboot, a Save or an Update does not block it again. Other Suppression entries stay until that
		// Update. Until all of it is done, the next Update builds the alias again and replaces its table (pfb_ip_unapplied()).
		$was_held = isset($GLOBALS['pfb_feed_pass_lock']) && is_resource($GLOBALS['pfb_feed_pass_lock']);
		$contended = FALSE;
		$locked = pfb_feed_pass_acquire($contended);
		try {
			$listed = $locked ? pfb_alerts_suppress_members($table) : NULL;
			$members = NULL;
			$folder = '';
			if (is_array($listed)) {
				$members = $listed['members'];
				$folder = $listed['folder'];
			}
			$waiting = $members !== NULL && in_array($table, pfb_ip_unapplied(), TRUE);
			if ($members !== NULL && !$waiting) {
				pfb_ip_unapplied_mark($table);
			}

			// Store first: the live table changes only once config.xml holds the suppression.
			if ($stored === 'new') {
				$supp_dat = $host_line;
				if (!empty($descr)) {
					$supp_dat .= " # {$descr}";
				}
				$data = '';
				foreach ($supp_data as $line) {
					$data .= "{$line}";
				}
				$data .= "{$supp_dat}\r\n";
				$clists[$supp_key]['base64'] = pfb_text_area_encode($data);
				PfbConfig::write($cfg_key_path, $clists[$supp_key]['base64']);
				if (pfb_dns_config_write_failed(write_config("pfBlockerNG: Added {$ip} to the IPv{$family} Suppression customlist", FALSE))) {
					$result['savemsg'] = pfb_alerts_write_refused_msg("Host IP address {$ip} was not suppressed", $table, TRUE);
					if ($members !== NULL && !$waiting) {
						pfb_ip_unapplied_drop($table);
					}
					return $result;
				}
				// The saved entry waits for the next Update, as after a Save on the IP page.
				pfb_mark_pending_changes();
			}

			if ($stored !== 'exists' && $locked) {
				$pfb['ipconfig'][$cfg_key] = $clists[$supp_key]['base64'] ?? '';
				pfb_create_suppression_file();
			}
			$alias_written = TRUE;
			$agree = $members !== NULL && pfb_alerts_suppress_files($table, $ip, $members, $alias_written, $folder);

			$apply  = pfb_live_punch_run($pfb['pfctl'], $pfb['aliasdir'], $pfb['dbdir'], $table, $ip);

			switch ($apply['status']) {
				case 'applied':
					$savemsg2 = ' : Removed ' . $apply['del_cnt'] . ' entr' . ($apply['del_cnt'] == 1 ? 'y' : 'ies')
						. ', added ' . $apply['add_cnt'] . ' covering CIDR' . ($apply['add_cnt'] == 1 ? '' : 's');
					break;
				case 'not_blocked':
					$savemsg2 = " : Not currently blocked by Table [ {$table} ]";
					break;
				case 'busy':
					$savemsg2 = ' : An update/reload pass is currently in progress, suppression will apply at the next reload';
					break;
				case 'lock_error':
					$savemsg2 = "Host IP address {$ip} was added to the IPv{$family} Suppression customlist, "
						. 'but live suppression was deferred because the feed-pass lock could not be acquired; '
						. 'see the pfBlockerNG log. It will apply at the next reload.';
					break;
				default:
					$savemsg2 = " : Live punch failed [ {$apply['fail']} ], suppression will still apply at the next reload";
					break;
			}

			if ($stored !== 'new') {
				$result['savemsg'] = $stored_msg;
			} else {
				$result['savemsg'] = $apply['status'] === 'lock_error'
					? gettext($savemsg2)
					: gettext("Host IP address {$ip}") . gettext($savemsg2) . gettext(" and added to the IPv{$family} Suppression customlist.");
			}
			if (!$alias_written) {
				$result['savemsg'] .= " Its alias file [ {$table}.txt ] could not be updated: a filter reload may block it again until the next Update.";
			}
			if ($agree && !$waiting && in_array($apply['status'], ['applied', 'not_blocked'], TRUE)) {
				pfb_ip_unapplied_drop($table);
			}
		} finally {
			if ($locked && !$was_held) {
				pfb_feed_pass_release();
			}
		}
		// issue #2670: durable suppress replaces the temporary unlock row
		pfb_unlock('lock', 'ip', $ip_unlock, $ip, $table);
		return $result;
	}

	if (($action === 'unlock' || $action === 'lock') && pfb_alerts_user_config_readonly()) {
		$result['savemsg'] = pfb_alerts_config_readonly_msg("table [ {$table} ]");
		return $result;
	}

	if ($action === 'unlock') {
		$apply = pfb_live_punch_run($pfb['pfctl'], $pfb['aliasdir'], $pfb['dbdir'], $table, $ip);
		switch ($apply['status']) {
			case 'applied':
				pfb_alerts_ip_reblock();	// a host unlocked in another table already has its row: none is written
				pfb_unlock('unlock', 'ip', $ip_unlock, $ip, $table);
				$result['savemsg'] = "The IP [ {$ip} ] has been temporarily Unlocked from table [ {$table} ]!";
				break;
			case 'not_blocked':
				$result['savemsg'] = "The IP [ {$ip} ] is not currently blocked by table [ {$table} ] -- no unlock was recorded.";
				break;
			case 'busy':
				$result['savemsg'] = "Table [ {$table} ] is mid-update -- please retry the Unlock once the current run finishes.";
				break;
			case 'lock_error':
				$result['savemsg'] = "Table [ {$table} ] could not be updated: the feed-pass lock could not be acquired -- "
					. "see the pfBlockerNG log. Retrying will not clear this.";
				break;
			default:
				$result['savemsg'] = "The live unlock of IP [ {$ip} ] failed [ {$apply['fail']} ] -- table [ {$table} ] still blocks it; see the pfBlockerNG log.";
				break;
		}
		return $result;
	}

	if ($action === 'lock') {
		// Lock undoes an Unlock: it re-adds only an address the unlock list holds for this same table.
		if (($ip_unlock[$ip] ?? NULL) !== $table) {
			$result['savemsg'] = "The IP [ {$ip} ] has no temporary unlock in table [ {$table} ]: nothing was locked.";
			return $result;
		}

		$was_held = isset($GLOBALS['pfb_feed_pass_lock']) && is_resource($GLOBALS['pfb_feed_pass_lock']);
		$contended = FALSE;
		if (!pfb_feed_pass_acquire($contended)) {
			$result['savemsg'] = $contended
				? "Table [ {$table} ] is mid-update -- please retry the re-lock once the current run finishes."
				: "Table [ {$table} ] could not be updated: the feed-pass lock could not be acquired -- "
					. "see the pfBlockerNG log. Retrying will not clear this.";
			return $result;
		}

		try {
			$apply = pfb_pfctl_checked_op($pfb['pfctl'], $table, 'add', $ip);
			if ($apply['ok']) {
				pfb_alerts_ip_reblock();	// only the host is added back: covering prefixes the Unlock added stay
				pfb_unlock('lock', 'ip', $ip_unlock, $ip, $table);
				$result['savemsg'] = "The IP [ {$ip} ] has been re-locked into table [ {$table} ]!";
			} else {
				$result['savemsg'] = "The live re-lock of IP [ {$ip} ] failed [ {$apply['fail']} ] -- table [ {$table} ] does not block it; see the pfBlockerNG log.";
			}
			return $result;
		} finally {
			if (!$was_held) {
				pfb_feed_pass_release();
			}
		}
	}

	if ($action === 'ip_white') {
		$vtype = strpos($table, '_v4') !== FALSE ? '4' : '6';
		$list_key = 'ipwhitelist' . $vtype;
		$metadata = $clists[$list_key][$table] ?? NULL;
		if (!is_array($metadata) || !isset($metadata['base64_idx'])) {
			$result['savemsg'] = "Cannot Whitelist - Permit alias [ {$table} ] metadata missing.";
			return $result;
		}
		$data = isset($metadata['data']) && is_array($metadata['data']) ? $metadata['data'] : [];
		if (isset($data[$ip])) {
			// issue #2670: already permitted — still drop the stale unlock row
			if (!pfb_alerts_user_config_readonly()) {
				if (isset($ip_unlock[$ip])) {
					pfb_alerts_ip_reblock();
				}
				pfb_unlock('lock', 'ip', $ip_unlock, $ip, $table);
			}
			$result['redirect'] = FALSE;
			return $result;
		}
		// The add below comes before the write that pfSense refuses this user: refuse first, so pf is never asked.
		if (pfb_alerts_user_config_readonly()) {
			$result['savemsg'] = pfb_alerts_config_readonly_msg("table [ {$table} ]");
			return $result;
		}
		// issue #5519: the first entry must not give the group a Custom List whose name a source has as its Header.
		$pair_errors = pfb_custom_list_entry_errors(PfbConfig::readSection("installedpackages/pfblockernglistsv{$vtype}/config"), $metadata['base64_idx']);
		if (!empty($pair_errors)) {
			$result['savemsg'] = "The IP [ {$ip} ] was not added to the [ {$table} ] Permit Alias customlist: {$pair_errors[0]}";
			return $result;
		}

		$was_held = isset($GLOBALS['pfb_feed_pass_lock']) && is_resource($GLOBALS['pfb_feed_pass_lock']);
		$contended = FALSE;
		if (!pfb_feed_pass_acquire($contended)) {
			$result['savemsg'] = $contended
				? "Table [ {$table} ] is mid-update -- please retry adding [ {$ip} ] to the Permit Alias once the current run finishes."
				: "The add of [ {$ip} ] to table [ {$table} ] could not start: the feed-pass lock could not be "
					. "acquired -- see the pfBlockerNG log. Retrying will not clear this.";
			return $result;
		}

		try {
			$apply = pfb_pfctl_checked_op($pfb['pfctl'], $table, 'add', $ip);
			if (!$apply['ok']) {
				$result['savemsg'] = "The add of [ {$ip} ] to aliastable [ {$table} ] failed [ {$apply['fail']} ] -- see the pfBlockerNG log.";
				return $result;
			}

			$whitelist_string = !empty($descr) ? "{$ip} # {$descr}\r\n" : "{$ip}\r\n";
			$custom = '';
			foreach ($data as $line) {
				$custom .= "{$line}";
			}
			$custom .= $whitelist_string;
			$clists[$list_key][$table]['base64'] = pfb_text_area_encode($custom);
			$base64_idx = $metadata['base64_idx'];
			// foreign structure: pfblockernglistsv4/v6/config/{row}/custom is a dynamic per-row key, not a registered config field
			config_set_path("installedpackages/pfblockernglistsv{$vtype}/config/{$base64_idx}/custom", $clists[$list_key][$table]['base64']);
			if (pfb_dns_config_write_failed(write_config("pfBlockerNG: Added [ {$ip} ] to [ {$table} ] Whitelist", FALSE))) {
				$restored = pfb_pfctl_checked_undo($pfb['pfctl'], $table, 'add', $ip, $apply);
				$result['savemsg'] = pfb_alerts_write_refused_msg("The IP [ {$ip} ] was not added to the [ {$table} ] Permit Alias customlist", $table, $restored);
				return $result;
			}
			// issue #4200: the alias file is the table's last-applied mirror, which the alias URL serves to a filter reload. Add the
			// IP to it: a missing mirror is an empty set, and one that exists but cannot be read is left for the next update pass.
			$mirror = "{$pfb['aliasdir']}/{$table}.txt";
			$applied = file_exists($mirror) ? @file_get_contents($mirror) : '';
			$mirrored = $applied !== FALSE && pfb_write_canonical_alias($mirror, pfb_canonical_alias_set("{$applied}\n{$ip}"));
			$aname = substr(substr($table, 4), 0, -3);
			touch("{$pfb['permitdir']}/{$aname}_custom_v{$vtype}.update");
			$result['savemsg'] = "The IP [ {$ip} ] has been added to the [ {$table} ] Permit Alias customlist.";
			if (!$mirrored) {
				$result['savemsg'] .= " Its alias file [ {$table}.txt ] could not be updated: run an Update (Run Scope: IP) before a filter reload drops the IP.";
			}
			if (isset($ip_unlock[$ip])) {
				pfb_alerts_ip_reblock();	// the row goes while the table the host was unlocked from is still changed
			}
			// issue #2670: durable permit replaces the temporary unlock row
			pfb_unlock('lock', 'ip', $ip_unlock, $ip, $table);
			return $result;
		} finally {
			if (!$was_held) {
				pfb_feed_pass_release();
			}
		}
	}

	$result['savemsg'] = gettext('Cannot Lock/Unlock - Invalid action.');
	return $result;
}

/**
 * ADR-65 SS2.1: ask the live DNSBL matcher whether $domain is blocked, via the
 * read-only query channel (pfb_py_query / pfb_py_query.reply) -- no counter/
 * log/cache sink is touched, only the decision-cache LRU may warm.
 *
 * @param string $domain    Domain to query (trailing dot stripped; PFBL-01 validated).
 * @param string $qtype     Informational only -- the matcher's decision ignores it.
 * @param float  $timeout_s Bounded-wait budget in seconds (a deadline AND a hard poll
 *                          cap both bound the wait -- CLAUDE.md "No orphaned waits").
 * @param callable|null $now Monotonic clock seam for deterministic wait tests.
 * @param callable|null $sleep Wait between two looks for the reply, in microseconds; the other seam for those tests.
 * @return array{blocked:bool,b_type:string,group:string,b_eval:string,feed:string,p_type:string,group_owner:string,group_origin:string,group_epoch:string}|null
 *         The matcher's verdict, or NULL when none was obtained (invalid domain,
 *         request-encode, lock open/acquire, or write failure; timeout; or a malformed reply)
 *         -- callers must treat NULL and blocked=false identically ("no block"),
 *         never distinguish them.
 */
function pfb_dnsbl_query(string $domain, string $qtype = 'A', float $timeout_s = 5.0, ?callable $now = NULL, ?callable $sleep = NULL): ?array {
	global $pfb;
	$now ??= static fn (): float => microtime(TRUE);
	$sleep ??= usleep(...);

	$channel    = "{$pfb['dnsbldir']}/pfb_py_query";
	$reply_path = "{$pfb['dnsbldir']}/pfb_py_query.reply";

	$domain = rtrim(pfb_idn_root_dot(rtrim($domain, '.')), '.');
	$clean  = pfb_filter($domain, PFB_FILTER_DOMAIN, 'pfb_dnsbl_query');
	if (empty($clean)) {
		pfb_logger("\nADR-65: pfb_dnsbl_query rejected an invalid domain [ " . pfb_log_value($domain) . " ]", 2);
		return NULL;
	}

	$id      = uniqid('pfbq_', TRUE);
	$payload = json_encode(array('id' => $id, 'domain' => $clean, 'qtype' => $qtype));
	if ($payload === FALSE) {
		pfb_logger("\nADR-65: pfb_dnsbl_query failed to encode the request for [ {$clean} ]", 2);
		return NULL;
	}

	// The two Lighttpd hit parsers share one request/reply slot. Serialize the
	// complete transaction so neither can overwrite or clean up the other's files.
	$wait_s    = max($timeout_s, 0.0);
	$deadline  = $now() + $wait_s;
	$lock_path = "{$pfb['dnsbldir']}/pfb_py_query.lock";
	$lock = is_dir($lock_path) ? FALSE : pfb_lock_open($lock_path);
	if ($lock === FALSE) {
		pfb_logger("\nADR-65: query channel lock open failed [ {$lock_path} ]", 2);
		return NULL;
	}

	$locked = FALSE;
	$max_lock_polls = (int) ceil($wait_s / 0.02) + 2;
	$lock_polls = 0;
	$first_lock_attempt = TRUE;
	do {
		$allow_expired_attempt = $first_lock_attempt && $wait_s <= 0.0;
		$first_lock_attempt = FALSE;
		if (!$allow_expired_attempt && $now() >= $deadline) {
			break;
		}
		$would_block = 0;
		if (@flock($lock, LOCK_EX | LOCK_NB, $would_block)) {
			// A waiter can be descheduled between its deadline check and flock().
			// Never publish after that budget expires; timeout=0 still gets one
			// immediate non-blocking attempt.
			if (!$allow_expired_attempt && $now() >= $deadline) {
				@flock($lock, LOCK_UN);
				break;
			}
			$locked = TRUE;
			break;
		}
		if ($would_block !== 1) {
			@fclose($lock);
			pfb_logger("\nADR-65: query channel lock acquire failed [ {$lock_path} ]", 2);
			return NULL;
		}
		$lock_polls++;
		$remaining_s = $deadline - $now();
		if ($lock_polls >= $max_lock_polls || $remaining_s <= 0.0) {
			break;
		}
		usleep((int) min(20000, ceil($remaining_s * 1000000)));
	} while (TRUE);
	if (!$locked) {
		@fclose($lock);
		pfb_logger("\nADR-65: query channel lock timed out [ {$lock_path} ]", 2);
		return NULL;
	}

	try {
		if (!pfb_unbound_py_atomic_write($channel, $payload . "\n")) {
			// The shared writer logs the path only: name this query-channel failure here.
			pfb_logger("\nADR-65: pfb_dnsbl_query failed to publish the request for [ {$clean} ]", 2);
			return NULL;
		}
		// ADR-65 SS2.1: the query request is group-writable (0660) for the attributing
		// daemon, unlike the owner-only 0640 control-command channel.
		@chmod($channel, 0660);

		// The module answers in about 1 ms: wait 1 ms first, then twice as long each time up to 200 ms (issue #4110).
		$pause_us  = 1000;
		$max_polls = (int) ceil($wait_s / 0.2) + 2 + 8;	// 8: the pauses shorter than 200 ms
		$verdict   = NULL;
		$polls     = 0;
		$first_poll = TRUE;

		do {
			$allow_expired_poll = $first_poll && $wait_s <= 0.0;
			$first_poll = FALSE;
			if (!$allow_expired_poll && $now() >= $deadline) {
				break;
			}
			$raw = file_exists($reply_path) ? pfb_read_small($reply_path, 65536) : FALSE;
			if (is_string($raw)) {
				$rec = json_decode($raw, TRUE);
				if (
					is_array($rec)
					&& (($rec['id'] ?? NULL) === $id)
					&& is_bool($rec['blocked'] ?? NULL)
					&& is_string($rec['b_type'] ?? NULL)
					&& is_string($rec['group'] ?? NULL)
					&& is_string($rec['b_eval'] ?? NULL)
					&& is_string($rec['feed'] ?? NULL)
					&& is_string($rec['p_type'] ?? NULL)
					&& is_string($rec['group_owner'] ?? NULL)
					&& is_string($rec['group_origin'] ?? NULL)
					&& in_array($rec['group_origin'], array('', 'custom', 'builtin'), TRUE)
					&& is_string($rec['group_epoch'] ?? NULL)
					&& ($rec['group_epoch'] === '' || preg_match('/^[0-9a-f]{32}$/D', $rec['group_epoch']) === 1)
				) {
					// A reply that becomes readable after the shared deadline is
					// late even if this process was descheduled while reading it.
					if (!$allow_expired_poll && $now() >= $deadline) {
						break;
					}
					$verdict = array(
						'blocked' => $rec['blocked'],
						'b_type'  => $rec['b_type'],
						'group'   => $rec['group'],
						'b_eval'  => $rec['b_eval'],
						'feed'    => $rec['feed'],
						'p_type'  => $rec['p_type'],
						'group_epoch' => $rec['group_epoch'],
						'group_owner' => $rec['group_owner'],
						'group_origin' => $rec['group_origin'],
					);
					break;
				}
			}
			$polls++;
			$remaining_s = $deadline - $now();
			if ($polls >= $max_polls || $remaining_s <= 0.0) {
				break;
			}
			$sleep((int) min($pause_us, ceil($remaining_s * 1000000)));
			$pause_us = min(200000, $pause_us * 2);
		} while (TRUE);

		if ($verdict === NULL) {
			pfb_logger("\nADR-65: pfb_dnsbl_query timed out waiting for a verdict [ {$clean} ]", 2);
			if (file_exists($reply_path)) {
				@unlink($reply_path);
			}
			@unlink($channel);
			return NULL;
		}

		@unlink($reply_path);
		@unlink($channel);
		return $verdict;
	} finally {
		@flock($lock, LOCK_UN);
		@fclose($lock);
	}
}

// ---------------------------------------------------------------------------
// issue #1669 — pure
// decision helpers for the gated "Edit Hooks" GUI hook-script editor
// (pfblockerng_edit_hooks.php). Pure logic lives here (house precedent: the
// setup-wizard decision helpers, pfblockerng.inc:3763) so it is covered by the
// fast PHPUnit tier (tests/php/HookEditorHelpersTest.php) instead of only the
// page. The page uses ONLY these three functions for every validation/path
// decision -- it never inlines a regex or a path check of its own.
// ---------------------------------------------------------------------------

/*
 * Compose the on-disk filename for a NEW hook script from the create-flow's three
 * fields, or return NULL if any of them is invalid. Never trusts a client-supplied
 * filename -- the caller only ever gets a name THIS function built.
 *
 *   $when -- 'pre' | 'post' (the fire point / file-prefix), anything else -> NULL.
 *   $core -- the user-chosen name core, word characters only (^[A-Za-z0-9_]+$,
 *            issue #1669 design comment). Empty, containing anything outside that
 *            class (including whitespace or non-ASCII), or longer than 200 bytes
 *            -> NULL. The 200-byte bound is a sanity cap, not a filesystem limit:
 *            FreeBSD NAME_MAX is 255 bytes and the composed name's fixed overhead
 *            ('hook_pre_' + '.py') is at most 12 bytes, so 200 leaves headroom
 *            while still rejecting a pathological value.
 *   $lang -- 'sh' | 'py' (also the file extension). ADR-12 addendum: PHP is NOT
 *            offered (the owner resolved the issue #1669 language fork against
 *            widening the runner's accepted-extension contract) -- 'php' or any
 *            other value -> NULL.
 *
 * On success returns 'hook_<when>_<core>.<lang>' -- a bare basename, matching
 * exactly the hook_<when>_*.{sh,py} pattern pfb_hook_scripts()/
 * pfb_hook_script_valid() already gate on, so a composed name is always one the
 * picker will also offer once it exists on disk.
 */
function pfb_hook_editor_compose_filename(string $when, string $core, string $lang): ?string {
	if ($when !== 'pre' && $when !== 'post') {
		return NULL;
	}
	if ($lang !== 'sh' && $lang !== 'py') {
		return NULL;
	}
	// \A...\z, never bare ^...$: PCRE's bare '$' matches not only at the true end of
	// the subject but also just BEFORE a single trailing "\n" -- so a core of
	// "x\n" would pass '^[A-Za-z0-9_]+$' and compose 'hook_pre_x\n.sh', letting the
	// create flow write a basename with an embedded LF. '\A' and '\z' anchor to the
	// absolute start/end only, with no such
	// special case, so a trailing newline (or anything else outside the class) is
	// rejected outright. The length bound is folded into the same pattern via
	// {1,200} rather than a separate strlen() check, so there is exactly one
	// anchored match to reason about.
	if ($core === '' || preg_match('/\A[A-Za-z0-9_]{1,200}\z/', $core) !== 1) {
		return NULL;
	}
	return "hook_{$when}_{$core}.{$lang}";
}

/*
 * Resolve $basename to a safe absolute path inside $dir (default
 * PFB_HOOK_SCRIPT_DIR), or return NULL if it is not safe. $dir is overridable so
 * the off-appliance unit tests can point at a fixture directory (mirrors
 * pfb_hook_scripts()'s own $dir seam).
 *
 * Containment (mirrors the runner's own checks, pfblockerng.inc pfb_hook_scripts()
 * / the pfb_run_hooks() exec path):
 *   0. $basename must not carry a NUL byte -- basename() does not strip one
 *      (a NUL is not a path-separator character to basename(), so it survives
 *      step 1's equality check unchanged
 *      and would otherwise reach the filesystem calls below, where it is silently
 *      truncated -- returning a bogus non-existent-file PATH instead of NULL).
 *      Defense-in-depth only: unreachable via the page's own flows today, since
 *      pfb_hook_editor_compose_filename() and pfb_hook_script_valid() both already
 *      reject a NUL-bearing name earlier in every real call chain.
 *   1. $basename must equal basename($basename) -- rejects any path separator,
 *      '../' traversal, or an absolute path BEFORE touching the filesystem.
 *   2. $dir must resolve (realpath()) to a real directory.
 *   3. If a file already exists at the candidate path, it must realpath() to
 *      something that is STILL directly inside the resolved directory
 *      (dirname($real) === $real_dir) and be a regular file -- a symlink that
 *      escapes the directory resolves elsewhere and is rejected. A candidate that
 *      does not exist yet (the create flow, writing a brand-new file) has nothing
 *      on disk to walk a symlink through, so step 1's basename-equality check is
 *      the only defence needed there, and the not-yet-existing path is returned.
 */
function pfb_hook_editor_path(string $basename, ?string $dir = null): ?string {
	if ($basename === '' || str_contains($basename, "\0") || basename($basename) !== $basename) {
		return NULL;
	}
	if ($dir === NULL) {
		$dir = PFB_HOOK_SCRIPT_DIR;
	}
	$real_dir = realpath($dir);
	if ($real_dir === FALSE) {
		return NULL;
	}
	$candidate = $real_dir . '/' . $basename;
	if (!file_exists($candidate)) {
		return $candidate;
	}
	$real = realpath($candidate);
	if ($real === FALSE || dirname($real) !== $real_dir || !is_file($real)) {
		return NULL;
	}
	return $real;
}

/*
 * The PFB_* env-var names pfb_run_hooks() exports, as pinned by the runner source
 * (pfblockerng.inc pfb_run_hooks() + pfb_hook_lifecycle_ctx() + the pre/post call
 * sites in pfblockerng_apply.inc) and documented verbatim on the Hooks tab
 * (pfblockerng_hooks.php "Environment" help section). Fired on EVERY hook (pre and
 * post): WHEN, TRIGGER, POST_INSTALL, PRE_UNINSTALL, PKG_OP. Fired on POST hooks
 * only (nothing has changed yet when a pre hook runs): IP_CHANGED, DNSBL_CHANGED,
 * STATUS, CHANGED_IP_ALIASES, CHANGED_DNSBL_GROUPS. Kept as one flat list here (the
 * template does not need the pre/post split) -- do NOT touch the runner to make
 * this "generated"; it is a pinned enumeration reviewed against the source above.
 */
const PFB_HOOK_EDITOR_ENV_VARS = [
	'PFB_WHEN', 'PFB_TRIGGER', 'PFB_POST_INSTALL', 'PFB_PRE_UNINSTALL', 'PFB_PKG_OP',
	'PFB_IP_CHANGED', 'PFB_DNSBL_CHANGED', 'PFB_STATUS', 'PFB_CHANGED_IP_ALIASES', 'PFB_CHANGED_DNSBL_GROUPS',
];

/*
 * Pre-filled template body for a NEW hook script, language-appropriate ($lang
 * 'sh' | 'py'; an unrecognised value falls back to the 'sh' shape so this never
 * throws). Documents the hook contract (env vars + failure semantics) as a
 * reminder, then a hello-world body that fires the log using one of the vars
 * (issue #1669 design comment). $when is folded into the header text only (which
 * fire point this particular file is being created as); it does not change which
 * vars are documented -- the full contract applies to every hook file.
 */
function pfb_hook_editor_template(string $when, string $lang): string {
	$when_label = ($when === 'pre' || $when === 'post') ? $when : 'pre|post';

	$contract = "pfBlockerNG update hook (ADR-12) -- created as a '{$when_label}' hook.\n" .
		"\n" .
		"Fires as root during the pfBlockerNG update pass. A non-zero exit OR a timeout\n" .
		"is LOGGED and the update CONTINUES -- a hook can never abort or stall an\n" .
		"update. A hook that hangs is SIGTERM'd at its configured timeout, then\n" .
		"SIGKILL'd after a short grace period.\n" .
		"\n" .
		"Environment (set on every hook):\n" .
		"  PFB_WHEN               -- fire point: pre | post\n" .
		"  PFB_TRIGGER            -- cron | update | force-reload\n" .
		"  PFB_POST_INSTALL       -- 1 on the post-install/upgrade resync, else 0\n" .
		"  PFB_PRE_UNINSTALL      -- 1 on the pre-deinstall teardown, else 0\n" .
		"  PFB_PKG_OP             -- install|upgrade|reinstall|delete, or '' outside a pkg op\n" .
		"\n" .
		"Set on 'post' hooks only (nothing has changed yet when 'pre' runs):\n" .
		"  PFB_IP_CHANGED         -- 1 if the IP/firewall side changed this pass, else 0\n" .
		"  PFB_DNSBL_CHANGED      -- 1 if the DNSBL side changed this pass, else 0\n" .
		"  PFB_STATUS             -- overall pass status (currently always 'ok')\n" .
		"  PFB_CHANGED_IP_ALIASES   -- space-separated pfB_* aliases updated this pass\n" .
		"  PFB_CHANGED_DNSBL_GROUPS -- space-separated DNSBL_* groups updated this pass\n";

	if ($lang === 'py') {
		// The hook runner invokes the package wrapper explicitly; this shebang keeps
		// direct execution on the same resolver path.
		$header = "#!/usr/local/pkg/pfblockerng/pfb_python.sh\n" .
			"# The package wrapper resolves this box's installed Python dependency.\n";
		$comment = "#\n# " . str_replace("\n", "\n# ", rtrim($contract)) . "\n#\n";
		$body = "import os\n" .
			"\n" .
			"print(\"Firing {} hook (trigger: {})\".format(os.environ.get('PFB_WHEN'), os.environ.get('PFB_TRIGGER')))\n";
		return $header . $comment . "\n" . $body;
	}

	$header = "#!/bin/sh\n";
	$comment = "#\n# " . str_replace("\n", "\n# ", rtrim($contract)) . "\n#\n";
	$body = "echo \"Firing \${PFB_WHEN} hook (trigger: \${PFB_TRIGGER})\"\n";
	return $header . $comment . "\n" . $body;
}

/*
 * Picks the CodeMirror 6 hook-editor mode ('py' | 'sh', issue #1669 --
 * python + shell only, no PHP per the ADR-12 addendum) from $script's own extension --
 * the same basename pfb_hook_scripts()/pfb_hook_script_valid() already gate to
 * hook_<when>_*.{sh,py}. $fallback (itself coerced to 'py'|'sh', default 'sh') is used
 * when $script is empty (nothing loaded yet -- a fresh page load or a failed create
 * POST) or carries an unrecognised extension, so this never returns anything outside
 * {'py', 'sh'} for the page to echo into the JS init.
 */
function pfb_hook_editor_lang_for(string $script, string $fallback): string {
	if ($script !== '') {
		$ext = strtolower(pathinfo($script, PATHINFO_EXTENSION));
		if ($ext === 'py' || $ext === 'sh') {
			return $ext;
		}
	}
	return ($fallback === 'py') ? 'py' : 'sh';
}

/** Return the shared Update sub-tabs with the requested tab active. */
function pfb_edit_hooks_tabs(string $active): array
{
	return [
		[gettext('Run'), $active === 'run', '/pfblockerng/pfblockerng_update.php'],
		[gettext('Hooks'), $active === 'hooks', '/pfblockerng/pfblockerng_hooks.php'],
		[gettext('Edit Hooks'), $active === 'edit', '/pfblockerng/pfblockerng_edit_hooks.php'],
	];
}

/** Build the default Edit Hooks request state, with an optional redirect. */
function pfb_edit_hooks_default_state(?string $redirect = NULL): array
{
	return [
		'errors' => [], 'sel_when' => '', 'sel_script' => '', 'content' => '',
		'new_core' => '', 'new_lang' => 'sh', 'new_when' => '', 'notice' => NULL,
		'redirect' => $redirect,
	];
}

/** Shared warning content for the root-equivalent Edit Hooks surface. */
function pfb_edit_hooks_warning(): array
{
	return [
		'style' => 'danger',
		'title' => gettext('Advanced Users Only'),
		'message' => gettext('The capabilities offered here can be dangerous. No support is available. Scripts selected and enabled on <strong>Hooks</strong> run <strong>as root</strong> during updates. Saving a script here does not enable it. Edit only scripts you trust.'),
	];
}

/** Return the redirect used when the page's secondary privilege gate refuses access. */
function pfb_edit_hooks_access(bool $allowed): ?string
{
	return $allowed ? NULL : '/index.php';
}

/** Preserve form values exactly; Form_Input/Form_Textarea escape at render. */
function pfb_edit_hooks_form_value(mixed $value): mixed
{
	return $value;
}

/** Native submit-field names used by the create/save buttons. */
function pfb_edit_hooks_submit_field(string $action): string
{
	return in_array($action, ['create', 'save'], TRUE) ? 'pfb_eh_' . $action : '';
}

/*
 * issue #1732: the lint endpoint's sh stderr extractor. Mirrors
 * tests/smoke/test_smoke_lint_probe.py's _SH_DIAG_RE (`/bin/sh -n /dev/stdin` on the
 * appliance emits "/dev/stdin: <line>: Syntax error: <detail>") -- keep the two in
 * sync. A non-empty stderr that matches nothing degrades to one line-1 diagnostic
 * carrying the raw text rather than being dropped silently.
 */
function pfb_lint_parse_sh_stderr(string $stderr): array {
	if ($stderr === '') {
		return [];
	}
	$diagnostics = [];
	foreach (preg_split('/\R/', $stderr) as $line) {
		if ($line === '' || preg_match('/(\d+): Syntax error: (.+)$/', $line, $match) !== 1) {
			continue;
		}
		$diagnostics[] = ['line' => (int) $match[1], 'message' => 'Syntax error: ' . $match[2], 'severity' => 'error'];
	}
	if ($diagnostics === []) {
		return [['line' => 1, 'message' => trim($stderr), 'severity' => 'error']];
	}
	return $diagnostics;
}

/*
 * issue #1732: the lint endpoint's Python stderr extractor. Mirrors the
 * compile-probe's own "line N: msg" format (SyntaxError.lineno/.msg, kept in sync with
 * tests/smoke/test_smoke_lint_probe.py's _PY_PROBE). Same unmatched-line degradation as
 * pfb_lint_parse_sh_stderr().
 */
function pfb_lint_parse_py_stderr(string $stderr): array {
	if ($stderr === '') {
		return [];
	}
	$diagnostics = [];
	foreach (preg_split('/\R/', $stderr) as $line) {
		if ($line === '' || preg_match('/^line (\d+): (.*)$/', $line, $match) !== 1) {
			continue;
		}
		$diagnostics[] = ['line' => (int) $match[1], 'message' => $match[2], 'severity' => 'error'];
	}
	if ($diagnostics === []) {
		return [['line' => 1, 'message' => trim($stderr), 'severity' => 'error']];
	}
	return $diagnostics;
}

/*
 * issue #1732: reshapes pfb_dnsbl_regex_validation_errors()'s return (each entry either
 * a "line N: ..." content diagnostic or a bare infra-failure string) into the lint
 * endpoint's line-mapped diagnostic shape. An infra string carries no line of its own,
 * so it surfaces as a line-1 warning rather than a false line-1 error.
 */
function pfb_lint_parse_regex_errors(array $errors): array {
	$diagnostics = [];
	foreach ($errors as $error) {
		if (preg_match('/^line (\d+): (.*)$/s', $error, $match) === 1) {
			$diagnostics[] = ['line' => (int) $match[1], 'message' => $match[2], 'severity' => 'error'];
		} else {
			$diagnostics[] = ['line' => 1, 'message' => $error, 'severity' => 'warning'];
		}
	}
	return $diagnostics;
}

/*
 * issue #1732: the shared no-shell launcher for the sh/py lint probes -- same argv-array
 * proc_open() shape as pfb_dnsbl_regex_validation_errors() (tmpfile stderr, 8192-byte
 * stdin write loop, NUL-scrubbed stderr), generalised to an arbitrary $command so both
 * probes share one launch path. Content is piped on stdin only -- never written to disk,
 * never executed by a shell (proc_open() with an argv array never spawns one). Returns
 * ['exit' => int, 'stderr' => string, 'failure' => string], failure '' on a clean launch.
 */
function pfb_lint_probe_run(array $command, string $content): array {
	$stderr = tmpfile();
	if ($stderr === FALSE) {
		return ['exit' => -1, 'stderr' => '', 'failure' => 'unable to create diagnostics file'];
	}
	$stderr_path = stream_get_meta_data($stderr)['uri'];
	$descriptors = array(
		0 => array('pipe', 'r'),
		1 => array('file', '/dev/null', 'w'),
		2 => array('file', $stderr_path, 'a'),
	);
	$pipes = array();
	$process = @proc_open($command, $descriptors, $pipes);
	if (!is_resource($process)) {
		fclose($stderr);
		return ['exit' => -1, 'stderr' => '', 'failure' => 'launcher failed'];
	}
	if (!isset($pipes[0]) || !is_resource($pipes[0])) {
		proc_close($process);
		fclose($stderr);
		return ['exit' => -1, 'stderr' => '', 'failure' => 'stdin unavailable'];
	}
	$write_ok = TRUE;
	$offset = 0;
	$length = strlen($content);
	while ($offset < $length) {
		$written = @fwrite($pipes[0], substr($content, $offset, 8192));
		if ($written === FALSE || $written === 0) {
			$write_ok = FALSE;
			break;
		}
		$offset += $written;
	}
	if (isset($pipes[0]) && is_resource($pipes[0])) {
		fclose($pipes[0]);
	}
	$exit_code = proc_close($process);
	fflush($stderr);
	rewind($stderr);
	$stderr_contents = (string) stream_get_contents($stderr);
	fclose($stderr);
	$stderr_contents = str_replace("\0", '\\0', $stderr_contents);
	if (!$write_ok) {
		return ['exit' => $exit_code, 'stderr' => $stderr_contents, 'failure' => 'stdin write failed'];
	}
	return ['exit' => $exit_code, 'stderr' => $stderr_contents, 'failure' => ''];
}

/*
 * issue #1732: `[$timeout_bin] $sh -n /dev/stdin` lint runner -- the /dev/stdin operand
 * is load-bearing (tests/smoke/test_smoke_lint_probe.py: bare stdin loses the line
 * number on the appliance). '' content and a missing/non-executable interpreter/timeout
 * short-circuit before any process is launched; a nonzero exit with empty stderr (e.g. a
 * timeout SIGTERM) degrades to a line-1 warning naming the exit code instead of silently
 * reporting nothing.
 */
function pfb_lint_sh_diagnostics(string $content, string $sh = '/bin/sh', string $timeout_bin = '/usr/bin/timeout'): array {
	if ($content === '') {
		return [];
	}
	if ($sh === '' || !is_executable($sh) || $timeout_bin === '' || !is_executable($timeout_bin)) {
		return [['line' => 1, 'message' => 'sh syntax checker unavailable', 'severity' => 'warning']];
	}
	$command = array($timeout_bin, '-s', 'TERM', '-k', '1', '5', $sh, '-n', '/dev/stdin');
	$result = pfb_lint_probe_run($command, $content);
	if ($result['failure'] !== '') {
		// sh exits at the FIRST syntax error -- an over-pipe-buffer body can EPIPE the
		// stdin write loop (failure = 'stdin write failed') while stderr already holds a
		// real line-mapped diagnostic; prefer that over the generic launch-failed warning.
		if (!pfb_is_blank($result['stderr'])) {
			return pfb_lint_parse_sh_stderr($result['stderr']);
		}
		return [['line' => 1, 'message' => 'sh syntax checker launch failed: ' . $result['failure'], 'severity' => 'warning']];
	}
	if ($result['exit'] === 0) {
		return [];
	}
	if (pfb_is_blank($result['stderr'])) {
		return [['line' => 1, 'message' => "sh syntax checker exited {$result['exit']} with no diagnostic", 'severity' => 'warning']];
	}
	return pfb_lint_parse_sh_stderr($result['stderr']);
}

/*
 * issue #1732: `[$timeout_bin] $python -c PROBE` lint runner. PROBE below MUST stay
 * byte-identical to _PY_PROBE in tests/smoke/test_smoke_lint_probe.py -- that smoke test
 * pins the live appliance's SyntaxError.lineno/.msg semantics for this exact script.
 * Same short-circuit/degradation shape as pfb_lint_sh_diagnostics().
 */
function pfb_lint_py_diagnostics(string $content, string $python, string $timeout_bin = '/usr/bin/timeout'): array {
	if ($content === '') {
		return [];
	}
	if ($python === '' || !is_executable($python) || $timeout_bin === '' || !is_executable($timeout_bin)) {
		return [['line' => 1, 'message' => 'python syntax checker unavailable', 'severity' => 'warning']];
	}
	$probe = <<<'PYTHON'
import sys
try:
    compile(sys.stdin.read(), '<hook>', 'exec')
except SyntaxError as error:
    print('line {}: {}'.format(error.lineno or 1, error.msg), file=sys.stderr)
    raise SystemExit(1)
raise SystemExit(0)
PYTHON;
	$command = array($timeout_bin, '-s', 'TERM', '-k', '1', '5', $python, '-c', $probe);
	$result = pfb_lint_probe_run($command, $content);
	if ($result['failure'] !== '') {
		// The probe compiles what it reads -- an over-pipe-buffer body can EPIPE the stdin
		// write loop (failure = 'stdin write failed') while stderr already holds a real
		// line-mapped SyntaxError; prefer that over the generic launch-failed warning.
		if (!pfb_is_blank($result['stderr'])) {
			return pfb_lint_parse_py_stderr($result['stderr']);
		}
		return [['line' => 1, 'message' => 'python syntax checker launch failed: ' . $result['failure'], 'severity' => 'warning']];
	}
	if ($result['exit'] === 0) {
		return [];
	}
	if ($result['exit'] === 1 && !pfb_is_blank($result['stderr'])) {
		return pfb_lint_parse_py_stderr($result['stderr']);
	}
	return [['line' => 1, 'message' => "python syntax checker exited {$result['exit']} with no diagnostic", 'severity' => 'warning']];
}

/*
 * issue #1732: the pfblockerng_lint.php dispatcher -- one lang-keyed entry point over
 * the three validators above. Sanitizes via the shared pfb_sanitize_text_area() (issue
 * #1723) helper first, the same idiom pfblockerng_dnsbl.php and
 * pfblockerng_edit_hooks.php's save handlers run at ingestion -- lint must judge what
 * save would persist, not the raw POST. $python/$sh/$timeout_bin default to the live
 * appliance paths (null) and exist as parameters only so tests can substitute fixture
 * interpreters.
 */
function pfb_lint_diagnostics(
	string $lang,
	string $content,
	bool $cap,
	?string $python = null,
	?string $sh = null,
	?string $timeout_bin = null
): array {
	$content = pfb_sanitize_text_area($content);
	$timeout_bin ??= '/usr/bin/timeout';
	return match ($lang) {
		// issue #1868: the advisory description-length notes ride the lint path
		// only — pfb_dnsbl_regex_validation_errors() (what save consults) never
		// sees them, so a long description warns without blocking a save.
		'regex' => array_merge(
			pfb_lint_parse_regex_errors(
				pfb_dnsbl_regex_validation_errors($content, $python ?? PFB_PYTHON_WRAPPER, $cap, $timeout_bin)
			),
			pfb_dnsbl_regex_description_warnings($content)
		),
		'sh' => pfb_lint_sh_diagnostics($content, $sh ?? '/bin/sh', $timeout_bin),
		'py' => pfb_lint_py_diagnostics($content, $python ?? PFB_PYTHON_WRAPPER, $timeout_bin),
		default => [],
	};
}

// logger() and localize_text() are pfSense-core helpers (src/etc/inc/util.inc)
// on pfSense Plus / master, but absent from released pfSense CE <= 2.8.1. Define
// fallbacks ONLY when core does not provide them, so this package runs on both:
// where core has them (Plus/master) these definitions are skipped and core wins
// unchanged; on CE 2.8.1 they fill the gap. Behaviour mirrors the core versions.
if (!function_exists('localize_text')) {
	function localize_text(...$args) {
		$arg0_len = strlen($args[0]);
		if (($arg0_len > 0) && ($arg0_len < 4096)) {
			$args[0] = gettext($args[0]);
		}
		return (count($args) == 1) ? $args[0] : sprintf(...$args);
	}
}

if (!function_exists('logger')) {
	function logger(int $priority, mixed $message, ?string $prefix = null, ?int $facilities = null): void {
		$log_prefix = match ($priority) {
			LOG_EMERG	=> 'EMERGENCY',
			LOG_ALERT	=> 'ALERT',
			LOG_CRIT	=> 'CRITICAL',
			LOG_ERR		=> 'ERROR',
			LOG_WARNING	=> 'WARNING',
			LOG_NOTICE	=> 'NOTICE',
			LOG_INFO	=> 'INFO',
			LOG_DEBUG	=> 'DEBUG',
			default		=> 'DEBUG'
		};
		if (isset($prefix)) {
			$log_prefix .= ' [' . gettext($prefix) . ']';
		}
		$pri = isset($facilities) ? ($priority | $facilities) : $priority;
		if (is_string($message)) {
			$message = str_replace(PHP_EOL, '', $message);
			$log_string = (strlen($message) > 0) ? "{$log_prefix} {$message}" : $log_prefix;
		} else {
			$log_string = $log_prefix . ' ' . str_replace(PHP_EOL, '', var_export($message, TRUE));
		}
		syslog($pri, $log_string);
	}
}

// pfSense 26.10 replaced resolve_host_addresses() with resolve_host(), which has
// another signature. This mirrors the earlier core version, so feed-host checks
// run unchanged where core no longer has it (#4505).
if (!function_exists('resolve_host_addresses')) {
	function resolve_host_addresses($host, $recordtypes = array(DNS_A, DNS_AAAA, DNS_CNAME), $index = TRUE) {
		$resolved = array();
		foreach ($recordtypes as $recordtype) {
			// dns_get_record() warns on resolver errors (timeouts, SERVFAIL).
			foreach (@dns_get_record($host, $recordtype) ?: array() as $item) {
				$key = match ($item['type']) {
					'CNAME'	=> 'target',
					'A'	=> 'ip',
					'AAAA'	=> 'ipv6',
					default	=> null
				};
				if ($key !== null) {
					$resolved[] = array('type' => $item['type'], 'data' => $item[$key]);
				}
			}
		}
		return $index ? $resolved : array_column($resolved, 'data');
	}
}
?>
