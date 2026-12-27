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
// this enum only; the gateway's build enforces the stored policy.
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
// The DNSBL page reads it (pfb_top1m_active_provider(), the token toggle). Core downloads and
// parses TOP1M from its own copy of this table (top1mProviders, go/pfb_core/feedfetch/extras_top1m.go),
// which keeps the two must-agree rules: 'container' is INFORMATIONAL ONLY (the download branches on
// the detected MIME type, and a mismatch such as a zip provider serving an HTML error page is caught
// by the domain-validity guard, #892), and 'domain_col' is 0-indexed: Tranco/Cisco/OpenPageRank -> 1,
// Majestic -> 2, Cloudflare's single 'domain' column (no rank) -> 0. 'auth' is 'none' or
// {header, scheme} (Cloudflare's Bearer token).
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
		//     by Core's download (top1mAuthHeaders, go/pfb_core/feedfetch/extras_top1m.go).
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

/**
 * A picker of names with only $chosen selected (issues #5748 and #5806). pfSense's Form_Select compares loosely, so the names `1` and
 * `01` are one value to it: each name carries a prefix while it compares, and the page gets the names as they are.
 *
 * @param string|list<string> $chosen a list makes it a picker of several names
 * @param array<int|string> $options label by name; PHP makes both an int for a name such as `1`
 */
function pfb_name_select(string $field, ?string $title, string|array $chosen, array $options): Form_Select
{
	return new class($field, $title, substr_replace($chosen, 'name:', 0, 0),
	    array_combine(substr_replace(array_keys($options), 'name:', 0, 0), $options), is_array($chosen)) extends Form_Select {
		public function __toString(): string {
			return str_replace('<option value="name:', '<option value="', parent::__toString());
		}
	};
}

/**
 * The text of $key in the files of $dir, `<locale>.json`: in the language of the UI, else in its base language (`pt` for `pt_BR`), else
 * in English; NULL when none has it. Each file is read at most once per request.
 */
function pfb_text_find(string $dir, string $key): ?string
{
	static $files = [];
	$language = (string) config_get_path('system/language', '');
	foreach ([$language, explode('_', $language)[0], 'en'] as $locale) {
		if (preg_match('/^[A-Za-z_]+$/D', $locale) === 1) {
			$file = "{$dir}/{$locale}.json";
			$files[$file] ??= json_decode((string) @file_get_contents($file), TRUE) ?? [];
			$text = $files[$file][$key] ?? '';
			if (is_string($text) && $text !== '') {
				return $text;
			}
		}
	}
	return NULL;
}

/** $text with each `{name}` replaced by $values['name']. */
function pfb_text_fill(string $text, array $values): string
{
	return strtr($text, array_combine(array_map(static fn(string $name): string => "{{$name}}", array_keys($values)), $values));
}

/**
 * An interface text of i18n/ (docs/misc/interface-texts.md) as plain text, for what escapes it itself: pfSense's form labels, choices,
 * placeholders and input errors. A key without a text is shown itself.
 */
function pfb_text(string $key, array $values = []): string
{
	return pfb_text_fill(pfb_text_find(__DIR__ . '/i18n', $key) ?? $key, $values);
}

/**
 * The same text as HTML: the text and $values escaped, `**bold**` as <strong> and `code` in backticks as <code>. $html holds the values
 * that are markup the page built, such as a link.
 */
function pfb_text_html(string $key, array $values = [], array $html = []): string
{
	$text = htmlspecialchars(pfb_text_find(__DIR__ . '/i18n', $key) ?? $key);
	$text = preg_replace(['/`([^`]+)`/', '/\*\*(.+?)\*\*/'], ['<code>$1</code>', '<strong>$1</strong>'], $text);
	return pfb_text_fill($text, array_map('htmlspecialchars', $values) + $html);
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

	// issue #4365: CodeMirror has no Starlark mode; .star is highlighted as Python, and the Python lint would misjudge it
	$star = $language === 'star';
	$language = json_encode($star ? 'py' : $language, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_THROW_ON_ERROR);
	$options = $star ? '{}' : "{\n\t\tlintUrl: '/pfblockerng/pfblockerng_lint.php'\n\t}";
	return "var pfbHookEditorEl = document.getElementById('pfb_hook_editor_content');\n"
		. "if (pfbHookEditorEl && window.pfbHooksCM) {\n"
		. "\twindow.pfbHooksCM.fromTextarea(pfbHookEditorEl, {$language}, {$options});\n"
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
		. '<li>Patterns use <a target="_blank" rel="noopener noreferrer" href="https://github.com/google/re2/wiki/Syntax">RE2 syntax</a> and match names without regard to case. <strong>Limit regex length to 200 characters</strong> refuses longer patterns.</li>'
		. '<li>RE2 does not support lookarounds or backreferences.</li>'
		. '<li>Each rule is judged on its own, never against the rules before it. A rule is not used when it is longer than 1,024 bytes, compiles to more than 5,000 instructions, holds more than 32,768 character-range entries (a Unicode class such as <code>\pL</code> holds many), holds more than 4 <code>\p</code> or <code>\P</code> escapes, or holds more than 2,048 characters to case-fold in its character ranges and classes.</li>'
		. '<li>The save check names such a rule, and the resolver log reports it. A stored rule is never commented out for its size. This list has no limit on the number of rules.</li>'
		. '<li>Every lookup checks every regex rule in use. A feed download is refused whole, and the feed keeps its previous version, when it holds more than 10,000 regex rules or regex rules of more than 50,000 instructions in all.</li>'
		. '<li>A feed that uses more than 1,000 regex rules or 10,000 instructions is reported in the update log and as a notice. All of its rules are still used.</li>'
		. '</ul>'
		. '<p>Descriptions should be 15 characters or fewer. Invalid patterns are rejected when saved; editor warnings are advisory.</p>';
}

/** Whether regex validation must run for a save request: always while the check can run, else only while the Regex List is on. */
function pfb_dnsbl_regex_validation_required(bool $checkUsable, mixed $featureToggle): bool
{
	return $checkUsable || $featureToggle === 'on';
}

/** Whether the Regex List check can run (#4322): the package's pfb-core is installed. */
function pfb_dnsbl_regex_check_usable(string $coreDir = PFB_CORE_DIR): bool
{
	return pfb_core_binary($coreDir) !== NULL;
}

/**
 * The category editor's help on the list scripts of a feed (issue #5976): `guide`, entries of its Guidelines list, and `warning`, shown
 * without opening them, '' for none.
 *
 * @return array{guide: string, warning: string}
 */
function pfb_category_script_help(string $listPrefix): array
{
	$languages = static fn(string $stage, string $starlark, string $other): string => '<ul>'
		. "<li><strong>Starlark</strong> (<code>.star</code>): its <code>transform(text, family)</code> {$starlark}.</li>"
		. "<li><strong>Shell</strong> (<code>.sh</code>) and <strong>Python</strong> (<code>.py</code>), deprecated: the script {$other}.</li>"
		. '</ul>'
		. "Its name starts with <code>ip_{$stage}_</code> for IP lists and with <code>dnsbl_{$stage}_</code> for DNSBL groups.";

	return [
		'guide' => '<dt>Pre-process Script:</dt>
		<dd>Script that changes the downloaded feed before it is parsed. Default: none. It gets the feed as UTF-8 text without control characters or trailing spaces.'
			. $languages('pre', 'returns the lines to keep', 'changes the file it is given') . '</dd>
	<dt>Post-process Script:</dt>
		<dd>Script that runs after the feed is parsed, for example to report on it. Default: none. It cannot add or remove entries: it gets a copy of the downloaded feed, which is discarded afterwards.'
			. $languages('post', 'gets the text of that copy and returns its rows', 'runs on that copy') . '</dd>
	<dt>Scripts:</dt>
		<dd>Create and edit scripts on <strong>Update &gt; Edit List Scripts</strong>; the ones pfBlockerNG ships are listed here too. The choices show once there is a script for this type of list. No script runs on the <strong>Custom List</strong>.</dd>',
		'warning' => $listPrefix === 'dnsbl' ? '<p><span class="text-danger"><strong>Warning:</strong></span> A pre-process script must not remove lines with IP addresses or Adblock rules: '
			. '<strong>DNSBL IP</strong> is built from the addresses in domain feeds, and silently shrinks without them.</p>' : '',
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
		'lists' => pfb_editor_mount_lists(['pfb_noaaaa_list', 'whitelist', 'tld_wildcard_exclusion', 'tld_wildcard_blacklist'], $enabled),
	];
}

function pfb_dnsbl_regex_help_render(): string
{
	return pfb_dnsbl_regex_help_text();
}

function pfb_dnsbl_regex_validation_required_page(bool $checkUsable, mixed $featureToggle): bool
{
	return pfb_dnsbl_regex_validation_required($checkUsable, $featureToggle);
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

/** What Core does with a new feeds catalog (issue #5692): one of the three options; anything else 'notify'. */
function pfb_cfg_feeds_catalog_updates(mixed $stored): string
{
	return is_string($stored) && array_key_exists($stored, pfb_feeds_catalog_update_options()) ? $stored : 'notify';
}

/** @return array<string, string> the values of gen/pfb_feeds_catalog_updates, with their names */
function pfb_feeds_catalog_update_options(): array
{
	return ['notify' => gettext('Notify'), 'auto' => gettext('Automatic'), 'off' => gettext('Off')];
}

/** pfB-DNS's System transport (issue #4410): one of the five options; anything else 'normal'. */
function pfb_cfg_dns_transport(mixed $stored): string
{
	return is_string($stored) && array_key_exists($stored, pfb_dns_transport_options()) ? $stored : 'normal';
}

/**
 * issue #4410: the transport options of a DNS server row and of the System servers, as stored, with their names; here, beside
 * pfb_cfg_dns_transport(), because the config hooks load this file alone.
 *
 * @return array<string, string>
 */
function pfb_dns_transport_options(): array
{
	return ['normal' => gettext('Normal'), 'auto' => gettext('Encrypted (Auto)'), 'doq' => gettext('Encrypted (DoQ)'),
		'doh' => gettext('Encrypted (DoH)'), 'dot' => gettext('Encrypted (DoT)')];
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
	// issue #3515: pfB-DNS, the DNS proxy (settings on DNS > General). Its own section, so the DNSBL page's section save cannot touch
	// the pfB-DNS settings kept beside the toggle; only the enable syncs (#3770, a settings section of pfb_sync_policy_sections()).
	'dns'    => 'installedpackages/pfblockerngdns/config/0',
	// issue #3649: shared transport settings.
	'dns_shared' => 'installedpackages/pfblockerngdnssettings/config/0',
	// issue #4071: the Settings of IP > CrowdSec (docs/specs/crowdsec-integration.md, D2); a settings section of pfb_sync_policy_sections()
	'crowdsec' => 'installedpackages/pfblockerngcrowdsec/config/0',
	// issue #4983: the credential sets feeds name, a list of sets; each HA node keeps its own, so no scope of the sync lists the section
	'credentials' => 'installedpackages/pfblockerngcredentials/config',
	// issue #5290: what an apply records about this node; no scope of the sync lists the section, so no peer's record replaces it
	'apply' => 'installedpackages/pfblockerngapply/config/0',
];

const PFB_DNS_SHARED_FIELDS = [
	'pfb_dns_dot', 'pfb_dns_doh', 'pfb_dns_doq',
	'pfb_dns_dot_port', 'pfb_dns_doh_port', 'pfb_dns_doq_port',
	'pfb_dns_doh_trusted', 'pfb_dns_ddr',
	'pfb_dns_dot_port6', 'pfb_dns_doh_port6', 'pfb_dns_doq_port6',
];

// Listener policy uses the existing policy-settings section.
const PFB_DNS_POLICY_FIELDS = [
	'pfb_dns_listen_vip', 'pfb_dns_listen_vip_only', 'pfb_dns_listen_vip4', 'pfb_dns_listen_vip6',
	'pfb_dns_listen_auto4', 'pfb_dns_listen_auto6',
];

/** The registered home of a pfB-DNS field on the DNS General page (issue #3649). */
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

		// issue #5136: a feed whose download is no plain text fails unless a pre-script runs. Checkbox 'on'|''(off).
		// Absent is off, so that no feed stops updating; pfb_install_converter_scripts_seed() and the wizard store a fresh install's on.
		'gen/pfb_require_converter_scripts' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'new #5136 field; \'\' = off = prior behaviour, a fresh install is seeded on',
		],

		// issue #5692: how Core follows the feeds repository, one of pfb_feeds_catalog_update_options()
		'gen/pfb_feeds_catalog_updates' => [
			'default'       => 'notify',
			'read_adapter'  => 'pfb_cfg_feeds_catalog_updates',
			'write_adapter' => 'pfb_cfg_feeds_catalog_updates',
			'sync'          => 'policy',
			'no_grandfather' => 'new #5692 field; notify = no new catalog is used before the administrator accepts it',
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
		// Core's TOP1M download (top1mAuthHeaders, go/pfb_core/feedfetch/extras_top1m.go).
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

		// issue #3288: the selected CONCRETE mechanism -- one of the six tokens;
		// never '' or 'default' (that's dnsbl/global_log_mode below). Default
		// 'disabled_log', for fresh and existing installs alike.
		'dnsbl/global_log' => [
			'default'       => 'disabled_log',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'grandfather'   => [PFB_GF_ABSENT => 'disabled_log', '' => 'disabled_log'],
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
		// grandfathered for existing ones). The gateway's build enforces the policy.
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

		// issue #1621: the Users, User Groups and Group Policies, one JSON document (base64) that Core's settings
		// projection policy/clients reads and writes. Default '' = none.
		'dnsbl/pfb_client_policies' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'new key; absent reads \'\' = no User, User Group or Group Policy',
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
		// Core's log port — events route to the dedicated pfblockerng_syslog.log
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

		// issue #5290: the table entries limit pfBlockerNG set itself (integer as string), '' = none. A setting that differs from it is
		// the administrator's. In config.xml, so that a backup carries it with the limit.
		'apply/pfb_table_limit' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new #5290 record; \'\' = pfBlockerNG set no limit but its default of 2000000, which it knows without it',
		],

		// -------------------------------------------------------------------
		// XMLRPC sync section (pfblockerngsync/config/0)
		// -------------------------------------------------------------------

		// issue #3452: XMLRPC send scope, PFB_SYNC_POLICY | 'all' | 'lists' (replaces the issue #2123
		// "Sync interfaces" checkbox). Transports read the stored leaf, never this default.
		// The section's dynamic destination row blob (row/*) and its credentials stay foreign.
		'sync/syncscope' => [
			'default'       => PFB_SYNC_POLICY,
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			// Same gate as the Sync page Save: a scope change widens what the targets receive.
			'write_priv'    => 'system_hasync.php',
			'no_grandfather' => 'migration issue3452 runs before the registry pass; absent with no sync section = fresh/never-saved = PFB_SYNC_POLICY; pfb_feeds_convert_stored() replaces a stored policy',
		],

		// -------------------------------------------------------------------
		// pfB-DNS local state (dns, #3515) and legacy-shared transport settings (dns_shared, #3649).
		// -------------------------------------------------------------------

		// pfB-DNS front end of the Resolver; DNSBL runs only through it, so DNSBL on requires it. Default off. Syncs with the
		// DNSBL enable (#3770); the rest of this section (listener lists, transports) stays node-local.
		'dns/pfb_dns' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => '#3770 cross-section migration issue3770-pfb-dns-for-dnsbl turns it on once, on its first run where DNSBL is on, which a per-section grandfather map cannot see; absent with DNSBL off reads Off = no proxy',
		],

		// issue #3770: the run-once record of that migration on this node. A later reinstall or upgrade then never turns back on a
		// pfB-DNS the administrator saved off. Written only by the migration and the setup wizard's reset; '' = it has not run.
		'dns/pfb_dns_dnsbl_migrated' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'local',
			'no_grandfather' => '#3770 run-once record of migration issue3770-pfb-dns-for-dnsbl; absent reads Off = not run yet; a per-node marker, never synced',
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
			'no_grandfather' => 'new key; \'\' = not seeded yet, and pfb_dns_proxy_seed() fills it from the Resolver\'s interfaces, \'all\' when it had none; shared explicit DoT choices survive reseeding',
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
		// issue #3694: DDR's target name and the name pfB-DNS answers A and AAAA for, entered on the DNS General page beside the certificate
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
		// issue #5744: pfB-ZTA (Mode and alias on DNS > DNSBL, interfaces on DNS > General): off, tag, monitor or enforce, the interfaces whose clients it protects, and the alias of what is never
		// denied: a connection is tagged by whether pfB-DNS gave the client's device that address
		'dns/pfb_zta_mode' => [
			'default'       => 'off',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads off = nothing is tagged',
		],
		'dns/pfb_zta_interfaces' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; \'\' = none; per node like the pinholes, which only the node that answered knows',
		],
		'dns/pfb_zta_exempt' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; \'\' = no alias; per node like the interfaces it goes with',
		],
		// issue #4298: pfB-DNS's forwarding (DNS > General): Unbound or Standalone mode, the servers, the transport and the reply cache
		'dns/pfb_dns_mode' => [
			'default'       => 'unbound',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads unbound = pfB-DNS sends what it does not answer to Unbound, as before',
		],
		'dns/pfb_dns_servers' => [
			'default'       => 'system',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads system = the System > General Setup servers',
		],
		'dns/pfb_dns_custom_servers' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads \'\' = no custom server (issue #4410: base64 JSON rows of transport, Hostname, IP Address and description)',
		],
		// issue #4410: the System transport, one of Normal, Encrypted (Auto), (DoQ), (DoH) and (DoT)
		'dns/pfb_dns_transport' => [
			'default'       => 'normal',
			'read_adapter'  => 'pfb_cfg_dns_transport',
			'write_adapter' => 'pfb_cfg_dns_transport',
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads normal = plain DNS to the System servers',
		],
		'dns/pfb_dns_cache_max' => [
			'default'       => '3600',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads 3600 seconds, the longest a reply is cached',
		],
		'dns/pfb_dns_cache_size' => [
			'default'       => '10000',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads 10000 replies cached at most',
		],
		// issue #5728: how much pfB-DNS serves at once; pfb_dns_limits() holds the ranges
		'dns/pfb_dns_max_udp_queries' => [
			'default'       => '512',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads 512 UDP queries served at once, as before the setting',
		],
		'dns/pfb_dns_max_tcp_queries' => [
			'default'       => '512',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads 512 TCP and DoT queries served at once, as before the setting',
		],
		'dns/pfb_dns_max_doh_doq_queries' => [
			'default'       => '512',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads 512 DoH and DoQ queries served at once, as before the setting',
		],
		'dns/pfb_dns_max_tcp_conns' => [
			'default'       => '128',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads 128 TCP and DoT connections, as before the setting',
		],
		'dns/pfb_dns_max_doh_conns' => [
			'default'       => '128',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads 128 DoH connections, as before the setting',
		],
		'dns/pfb_dns_max_doq_conns' => [
			'default'       => '128',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads 128 DoQ connections, as before the setting',
		],
		'dns/pfb_dns_max_conn_queries' => [
			'default'       => '32',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads 32 queries at once on one connection, as before the setting',
		],
		'dns/pfb_dns_idle_timeout' => [
			'default'       => '30',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads 30 seconds before an idle connection is closed, as before the setting',
		],

		// -------------------------------------------------------------------
		// issue #4071: the CrowdSec bouncer (crowdsec, docs/specs/crowdsec-integration.md D2). New section: absent reads the
		// defaults below, which keep the bouncer off. Each node registers its own bouncer, so the key never leaves it.
		// -------------------------------------------------------------------
		'crowdsec/enable' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'new key; absent reads Off = no bouncer (pre-feature behaviour)',
		],
		'crowdsec/lapi_url' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'new key; absent reads \'\' = no engine configured',
		],
		'crowdsec/api_key' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads \'\' = no key on this node, so the bouncer does not run; a credential, never synced',
		],
		'crowdsec/log_level' => [
			'default'       => 'info',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads info, the bouncer\'s own default level',
		],
		'crowdsec/rules_all_interfaces' => [
			'default'       => 'on',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads On = the rules apply on every interface',
		],
		'crowdsec/rules_interfaces' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads \'\' = no interface chosen, which only matters with all interfaces off',
		],
		'crowdsec/rules_log' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'new key; absent reads Off = blocked packets are not logged',
		],
		'crowdsec/rules_tag' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'new key; absent reads \'\' = the rules carry no tag',
		],
		'crowdsec/rule_v4' => [
			'default'       => 'on',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'new key; absent reads On = the IPv4 rules are generated while the bouncer runs',
		],
		'crowdsec/rule_v6' => [
			'default'       => 'on',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'policy',
			'no_grandfather' => 'new key; absent reads On = the IPv6 rules are generated while the bouncer runs',
		],
		// issue #4309, #4303: Core's one HAProxy SPOP (SPOA) listener, for pfBlockerNG's IP lists and CrowdSec's decisions
		'ip/spoa_enable' => [
			'default'       => '',
			'read_adapter'  => 'pfb_cfg_toggle_read',
			'write_adapter' => 'pfb_cfg_toggle_write',
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads Off = no SPOA listener',
		],
		'ip/spoa_listen' => [
			'default'       => '127.0.0.1:10090',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads 127.0.0.1:10090 default loopback listen address',
		],
		'ip/spoa_aliases' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'new key; absent reads \'\' = all active Deny aliases',
		],
		'crowdsec/appsec_url' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'new key; absent reads \'\' = AppSec passthrough disabled',
		],
		'crowdsec/appsec_timeout' => [
			'default'       => '500ms',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads 500ms default AppSec HTTP timeout',
		],
		'crowdsec/appsec_failure_action' => [
			'default'       => 'passthrough',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'new key; absent reads passthrough (fail-open on AppSec outage)',
		],
		// issue #4767: captchas through Core's SPOA, as CrowdSec's own HAProxy bouncer serves them
		'crowdsec/captcha_provider' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'new key; absent reads \'\' = no provider, so a captcha decision is answered ban',
		],
		'crowdsec/captcha_site_key' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'policy',
			'no_grandfather' => 'new key; absent reads \'\' = no site key, so a captcha decision is answered ban',
		],
		'crowdsec/captcha_secret' => [
			'default'       => '',
			'read_adapter'  => NULL,
			'write_adapter' => NULL,
			'sync'          => 'local',
			'no_grandfather' => 'new key; absent reads \'\' = no secret, so a captcha decision is answered ban; a credential, never synced',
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
 * The sync scope of policy and lists, as stored and as the first leaf of its payload. It was `policy` while a group had its feeds as rows:
 * a version of that time merges `policy` as a whole snapshot and would delete the groups it does not find, and refuses any other word (issue #6119).
 */
const PFB_SYNC_POLICY = 'policy2';

/**
 * pfb_sync_local_paths — the deny-list schema for the synced sections that are NOT settings
 * sections (issue #3450; docs/specs/xmlrpc-per-field-sync.md, "Ownership classification").
 *
 * The settings sections (pfblockerng, pfblockerngipsettings, pfblockerngdnsblsettings, and pfblockerngdns for its enable, #3770) are not
 * in this schema: they are an allowlist, and a key syncs there if and only if its registry
 * entry says 'sync' => 'policy'. Every other synced section is policy except what is listed:
 *
 *   'row'         leaf keys that are local in every row `config/<N>/<key>`.
 *   'script'      leaf keys that are local there and in every entry of a group `config/<N>/item/<M>/<key>`, unless pfBlockerNG ships the script.
 *   'section'     section-relative key paths that are local; '*' matches exactly one path
 *                 segment (any list index). A matching path's whole subtree is local.
 *   'policy_only' section => key prefixes. In that section only top-level keys starting with
 *                 a listed prefix are policy ('feed_' covers 'feed_alt_'); every other key
 *                 is local.
 *
 * @return array{row:list<string>,script:list<string>,section:array<string,list<string>>,policy_only:array<string,list<string>>}
 */
function pfb_sync_local_paths(): array
{
	return [
		'row'         => ['srcint', 'agateway_in', 'agateway_out', 'infolists'],
		'script'      => PFB_FEED_SCRIPT_CELLS,
		'section'     => ['pfblockerngblacklist' => ['item/*/username', 'item/*/password']],
		'policy_only' => ['pfblockerngglobal' => ['feed_']],
	];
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
	// issue #4450 (owner, issuecomment-7585929159): the top of root's folder, where the released packages restore from
	$root = (string) ($pfb['pkgdbdir'] ?? '/var/db/pfblockerng');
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
	// issue #4450 (owner, issuecomment-7585929159): the top of root's folder, where the released packages restore from
	$root = (string) ($pfb['pkgdbdir'] ?? '/var/db/pfblockerng');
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

/**
 * issue #3955: the row index an `ids` entry of the Groups list names. The list posts `rN` and nothing else: any other value (`1`,
 * `r1r`, `rr1`, `r`, `r-1`, `r1 `, an array) is NULL, so the reorder and the identity check below read rows the same way.
 */
function pfb_category_ids_row(mixed $token): ?int {
	if (!is_string($token) || !str_starts_with($token, 'r')) {
		return NULL;
	}
	$digits = substr($token, 1);
	return ctype_digit($digits) ? (int) $digits : NULL;
}

/**
 * issue #3945: the Groups list's bulk update names, for every row it changes or reorders, the group the page showed there
 * ('aliasname-N' in postdata). The row index alone can be another group once the update has re-read config.xml under the config
 * lock (the group shown there was deleted since), so a row that carries no name, or a name that is not the group stored at that
 * index now ('aliasname' as stored: a GeoIP row is its continent), refuses the whole update. Rows the request does not mention are
 * not judged.
 *
 * @param array<mixed> $post_data parsed `postdata`: 'action-N', 'cron-N', 'logging-N' / 'aliaslog-N' fields, 'aliasname-N' names
 * @param array<mixed> $post_ids  parsed `ids`: ['ids' => [position => 'rN']]; an entry that is not `rN` is not a row here: the reorder refuses it
 * @param array<mixed> $rowdata   the groups as stored now, by row index
 * @return list<string> one error per such row, in row order
 */
function pfb_category_update_identity_errors(array $post_data, array $post_ids, array $rowdata): array {
	$rows = array();
	foreach (array_keys($post_data) as $key) {
		$field = explode('-', (string) $key);
		if (count($field) === 2 && in_array($field[0], array('action', 'cron', 'logging', 'aliaslog'), TRUE) && ctype_digit($field[1])) {
			$rows[(int) $field[1]] = TRUE;
		}
	}
	foreach (is_array($post_ids['ids'] ?? NULL) ? $post_ids['ids'] : array() as $position) {
		$row = pfb_category_ids_row($position);
		if ($row !== NULL) {
			$rows[$row] = TRUE;
		}
	}
	ksort($rows);

	$errors = array();
	foreach (array_keys($rows) as $row) {
		$posted = $post_data["aliasname-{$row}"] ?? NULL;
		if (!is_string($posted)) {
			$errors[] = "Groups: row {$row} was posted without its group name, so nothing was saved. Reload the Groups page.";
		} elseif (($rowdata[$row]['aliasname'] ?? NULL) !== $posted) {
			$errors[] = "Groups: row {$row} was changed by another save, so nothing was saved. Reload the Groups page.";
		}
	}
	return $errors;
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

/** Retire only the current DNSBL Resolver cache preferences (#3701, #3977 the flush); saved settings families stay intact. */
function pfb_resolver_cache_migrate(array $cfg): ?array
{
	$retired = array_intersect_key($cfg, ['pfb_cache' => TRUE, 'pfb_cache_flush' => TRUE]);
	if ($retired === []) {
		return NULL;
	}
	return array_diff_key($cfg, $retired);
}

/** Retire the reuse switch (#3977, owner 2026-11-23: it went with the PHP pass); the other General settings stay. */
function pfb_reuse_switch_migrate(array $cfg): ?array
{
	if (!array_key_exists('pfb_reuse', $cfg)) {
		return NULL;
	}
	unset($cfg['pfb_reuse']);
	return $cfg;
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
 * issue #4303: config.xml never records pfB-DNS's takeover any more. A Resolver an earlier version moved aside is put back: each key
 * the snapshot (dns/pfb_dns_saved: base64 JSON of active_interface, enablessl and custom_options, each {present, value}) recorded, as it
 * recorded it; with no valid snapshot, only our marked clause is cut from Custom Options. The snapshot goes; the python_script slot
 * keeps naming pfb_core, now the Resolver hook. NULL when the Resolver was never moved.
 *
 * @param array<string, array<string, mixed>> $sections the pfB-DNS section and `unbound`
 * @return array<string, array<string, mixed>>|null
 */
function pfb_dns_resolver_unmove_migrate(array $sections): ?array
{
	$dns = PFB_SECTIONS['dns'];
	$pfbdns = (array) ($sections[$dns] ?? []);
	$unbound = (array) ($sections['unbound'] ?? []);
	$custom = str_replace("\r\n", "\n", (string) base64_decode((string) ($unbound['custom_options'] ?? '')));
	$clause = '/\n?(?:^server:\n)?^' . preg_quote(PFB_DNS_PROXY_MARKER, '/') . '$.*?^' . preg_quote(PFB_DNS_PROXY_MARKER_END, '/') . '$\n?/ms';
	if (!array_key_exists('pfb_dns_saved', $pfbdns) && preg_match($clause, $custom) !== 1) {
		return NULL;
	}

	$keys = json_decode((string) base64_decode((string) ($pfbdns['pfb_dns_saved'] ?? ''), TRUE), TRUE);
	$valid = is_array($keys);
	$moved_keys = ['active_interface', 'enablessl', 'custom_options'];
	foreach ($moved_keys as $key) {
		$entry = $keys[$key] ?? NULL;
		$valid = $valid && is_array($entry) && is_bool($entry['present'] ?? NULL) && (!$entry['present'] || is_string($entry['value'] ?? NULL));
	}
	if ($valid) {
		foreach ($moved_keys as $key) {
			if ($keys[$key]['present']) {
				$unbound[$key] = $keys[$key]['value'];
			} else {
				unset($unbound[$key]);
			}
		}
	} elseif (preg_match($clause, $custom) === 1) {
		// the clause goes with the line break on one side of it: the admin's lines around it stay lines of their own
		$unbound['custom_options'] = base64_encode((string) preg_replace_callback($clause,
		    static fn (array $m): string => (str_starts_with($m[0], "\n") && str_ends_with($m[0], "\n")) ? "\n" : '', $custom));
	}
	unset($pfbdns['pfb_dns_saved']);
	return [$dns => $pfbdns, 'unbound' => $unbound];
}

/**
 * issue #4472: upstream 3.1.0_14 HTML-escaped every feed URL on each save of its group, and 3.1.0_15 stopped that without repairing
 * what was stored, so the feed server never got the query the URL meant. Each non-ASN feed URL of the IPv4, IPv6 and DNSBL groups
 * gets its `&amp;` layers decoded (pfb_feed_url_unescape_layers()); only a URL that changes is written, and each repair is logged by
 * list, group and header, never with the URL (it can hold an API key). A second run finds nothing to decode. NULL when nothing changed.
 *
 * @param array<string, mixed> $sections the IPv4, IPv6 and DNSBL group lists
 * @param ?callable(string): void $log where each repair is reported (default: the installer's update_status())
 * @return array<string, array<mixed>>|null the lists that changed
 */
function pfb_feed_url_escape_repair_migrate(array $sections, ?callable $log = NULL): ?array
{
	$log ??= 'update_status';
	$lists = [
		'installedpackages/pfblockernglistsv4/config' => 'IPv4',
		'installedpackages/pfblockernglistsv6/config' => 'IPv6',
		'installedpackages/pfblockerngdnsbl/config'   => 'DNSBL',
	];
	$changed = [];
	foreach ($lists as $path => $list) {
		$groups = $sections[$path] ?? NULL;
		if (!is_array($groups)) {
			continue;
		}
		foreach ($groups as $g => $group) {
			if (!is_array($group) || !is_array($group['row'] ?? NULL)) {
				continue;
			}
			foreach ($group['row'] as $r => $row) {
				if (!is_array($row) || !is_string($row['url'] ?? NULL)) {
					continue;
				}
				$format = is_string($row['format'] ?? NULL) ? $row['format'] : '';
				[$url, $layers] = pfb_feed_url_unescape_layers($row['url'], $format);
				if ($layers === 0) {
					continue;
				}
				$groups[$g]['row'][$r]['url'] = $url;
				$changed[$path] = $groups;
				$name = is_scalar($group['aliasname'] ?? NULL) ? (string) $group['aliasname'] : '';
				$header = is_scalar($row['header'] ?? NULL) ? (string) $row['header'] : '';
				$log("\npfBlockerNG: repaired the feed URL of [ {$list} | {$name} | {$header} ]: removed {$layers} "
				    . ($layers === 1 ? 'layer' : 'layers') . ' of HTML escaping (issue #4472)');
			}
		}
	}
	return $changed === [] ? NULL : $changed;
}

/**
 * issue #4450: Core's GeoIP moved from the shared /usr/local/share/GeoIP to its own share, and Core moves its files there on start
 * (pfb-core --geoip-from). 4.0's feed page told admins to add a country list as a local feed by its path in the old share
 * (/usr/local/share/GeoIP/cc/US_v4.txt), so each IPv4, IPv6 and DNSBL feed that names Core's file there, as a path or a file://
 * URL (file:// or file://localhost/), is pointed at the same file in Core's share. A file that is not Core's (other than cc/, GeoLite2-Country* and asn.*, the names pfb-core's moveGeoIP() moves) stays
 * in the old share, and its feed keeps its path. NULL when nothing changed, which a second run finds.
 *
 * @param array<string, mixed> $sections the IPv4, IPv6 and DNSBL group lists
 * @param ?callable(string): void $log where each move is reported (default: the installer's update_status())
 * @return array<string, array<mixed>>|null the lists that changed
 */
function pfb_geoip_share_feed_migrate(array $sections, ?callable $log = NULL): ?array
{
	return pfb_local_feed_path_migrate($sections, '~^((?:file://(?:localhost)?)?)/usr/local/share/GeoIP/((?:cc|GeoLite2-Country[^/]*|asn\.[^/]*)(?:/.*)?)$~',
		'/usr/local/share/pfb_core/geoip', 'its GeoIP file from', $log);
}

/**
 * issue #4450 (owner, issuecomment-7585929159): Core's data moved from /var/db/pfblockerng into its subfolder core/, which Core
 * moves it into at start. A local feed stored by the path of a file Core moved follows it there: a file in any folder at the top,
 * or one of the feed-like files moveCoreDB() moves (its baselines and markers are no feeds). A file at the top that is not Core's,
 * an admin's own, stays root's and keeps its path.
 *
 * @param array<string, mixed> $sections the IPv4, IPv6 and DNSBL list sections
 * @param ?callable(string): void $log where each move is reported (default: the installer's update_status())
 * @return array<string, array<mixed>>|null the lists that changed
 */
function pfb_core_db_feed_migrate(array $sections, ?callable $log = NULL): ?array
{
	return pfb_local_feed_path_migrate($sections, '~^((?:file://(?:localhost)?)?)/var/db/pfblockerng/((?!core/|\.)[^/]+/.+|' .
		'DNSBLIP_v[46]\.txt|pfbalexawhitelist\.txt|top-1m\.csv|masterfile|mastercat|(?:ut1|shallalist)\.tar(?:\.gz)?)$~',
		'/var/db/pfblockerng/core', "its file from Core's folder", $log);
}

/**
 * Points each IPv4, IPv6 and DNSBL feed whose path, or file:// URL, matches $old at the same file under $new, reporting each.
 *
 * @param array<string, mixed> $sections the IPv4, IPv6 and DNSBL group lists
 * @param string $old the old path: group 1 the URL scheme, if any; group 2 the path under the old folder
 * @param ?callable(string): void $log where each move is reported (default: the installer's update_status())
 * @return array<string, array<mixed>>|null the lists that changed
 */
function pfb_local_feed_path_migrate(array $sections, string $old, string $new, string $what, ?callable $log): ?array
{
	$log ??= 'update_status';
	$lists = [
		'installedpackages/pfblockernglistsv4/config' => 'IPv4',
		'installedpackages/pfblockernglistsv6/config' => 'IPv6',
		'installedpackages/pfblockerngdnsbl/config'   => 'DNSBL',
	];
	$changed = [];
	foreach ($lists as $path => $list) {
		$groups = $sections[$path] ?? NULL;
		if (!is_array($groups)) {
			continue;
		}
		foreach ($groups as $g => $group) {
			if (!is_array($group) || !is_array($group['row'] ?? NULL)) {
				continue;
			}
			foreach ($group['row'] as $r => $row) {
				if (!is_array($row) || !is_string($row['url'] ?? NULL) || preg_match($old, $row['url'], $m) !== 1) {
					continue;
				}
				$groups[$g]['row'][$r]['url'] = "{$m[1]}{$new}/{$m[2]}";
				$changed[$path] = $groups;
				$name = is_scalar($group['aliasname'] ?? NULL) ? (string) $group['aliasname'] : '';
				$header = is_scalar($row['header'] ?? NULL) ? (string) $row['header'] : '';
				$log("\npfBlockerNG: [ {$list} | {$name} | {$header} ] now reads {$what} {$new} (issue #4450)");
			}
		}
	}
	return $changed === [] ? NULL : $changed;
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
		// 0b. issue #4053: the WebServer/VIP response is removed; every stored VIP marker becomes
		// Null Blocking (logging). After #3288's fold, so legacy markers are already Default/Override.
		[
			'id'       => 'issue4053-remove-vip-mechanism',
			'sections' => [$dnsbl, 'installedpackages/pfblockerngdnsbl/config', 'installedpackages/pfblockerngblacklist'],
			'apply'    => 'pfb_dnsbl_vip_mechanism_migrate',
			'message'  => 'pfBlockerNG: moved DNSBL WebServer/VIP blocking to Null Blocking (logging) (issue #4053)',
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
		// 2. issue #1907: disable pfb_py_reply when inert under pre-upgrade
		// Unbound mode. MUST run immediately before adr02-dnsbl-python-mode -- it reads
		// 'dnsbl_mode' as pre-upgrade evidence that the very next entry overwrites.
		[
			'id'      => 'issue1907-python-gated-toggles',
			'section' => $dnsbl,
			'apply'   => 'pfb_python_gated_toggles_migrate',
			'message' => 'pfBlockerNG: disable DNSBL toggles that were inert under pre-upgrade Unbound mode (issue #1907)',
			'since'   => '3.2.0',
		],
		// 3. ADR-02: force DNSBL to python-only mode.
		[
			'id'      => 'adr02-dnsbl-python-mode',
			'section' => $dnsbl,
			'apply'   => 'pfb_dnsbl_python_migrate',
			'message' => 'pfBlockerNG: moved DNSBL off Unbound mode to pfB-DNS',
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
			'message' => 'pfBlockerNG: removed obsolete Resolver cache preferences (issues #3701, #3977)',
			'since'   => '4.0.0',
		],
		[
			'id'      => 'issue3977-reuse-switch-retire',
			'section' => PFB_SECTIONS['gen'],
			'apply'   => 'pfb_reuse_switch_migrate',
			'message' => 'pfBlockerNG: removed the retired reuse switch (issue #3977)',
			'since'   => '4.0.0',
		],
		// issue #3770: DNSBL runs only through pfB-DNS; the first run turns pfB-DNS on where DNSBL is on and records its marker, and rewrites no other key.
		[
			'id'       => 'issue3770-pfb-dns-for-dnsbl',
			'sections' => [$dnsbl, PFB_SECTIONS['dns']],
			'apply'    => 'pfb_dns_dnsbl_migrate',
			'message'  => 'pfBlockerNG: migrated the pfB-DNS enable, because DNSBL runs only through pfB-DNS (issue #3770)',
			'since'    => '4.1.0',
		],
		// issue #4303: pfB-DNS takes port 53 over at runtime; a Resolver an earlier version moved aside in config.xml is put back once.
		[
			'id'       => 'issue4303-resolver-runtime-takeover',
			'sections' => [PFB_SECTIONS['dns'], 'unbound'],
			'apply'    => 'pfb_dns_resolver_unmove_migrate',
			'message'  => 'pfBlockerNG: put back the DNS Resolver settings pfB-DNS had moved, as pfB-DNS now takes port 53 over at runtime (issue #4303)',
			'since'    => '4.1.0',
		],
		// issue #4472: decode the &amp; layers upstream 3.1.0_14 added to feed URLs on every save; only changed URLs are written.
		[
			'id'       => 'issue4472-feed-url-escape-repair',
			'sections' => [
				'installedpackages/pfblockernglistsv4/config',
				'installedpackages/pfblockernglistsv6/config',
				'installedpackages/pfblockerngdnsbl/config',
			],
			'apply'    => 'pfb_feed_url_escape_repair_migrate',
			'message'  => 'pfBlockerNG: repaired feed URLs an earlier release had HTML-escaped (issue #4472)',
			'since'    => '4.1.0',
		],
		// issue #4450: a local feed of Core's GeoIP in the old shared folder follows it into Core's share.
		[
			'id'       => 'issue4450-geoip-share-feeds',
			'sections' => [
				'installedpackages/pfblockernglistsv4/config',
				'installedpackages/pfblockernglistsv6/config',
				'installedpackages/pfblockerngdnsbl/config',
			],
			'apply'    => 'pfb_geoip_share_feed_migrate',
			'message'  => "pfBlockerNG: pointed local feeds of Core's GeoIP at its new folder (issue #4450)",
			'since'    => '4.1.0',
		],
		// issue #4450: a local feed of a file Core moved into its subfolder of the database folder follows it there.
		[
			'id'       => 'issue4450-core-db-feeds',
			'sections' => [
				'installedpackages/pfblockernglistsv4/config',
				'installedpackages/pfblockernglistsv6/config',
				'installedpackages/pfblockerngdnsbl/config',
			],
			'apply'    => 'pfb_core_db_feed_migrate',
			'message'  => "pfBlockerNG: pointed local feeds of Core's lists at its subfolder (issue #4450)",
			'since'    => '4.1.0',
		],
		// issue #4983: a key or login in a catalog feed's source moves to its provider's credential set. After issue #4472's URL repair.
		[
			'id'       => 'issue4983-feed-credential-sets',
			'sections' => [
				PFB_SECTIONS['credentials'],
				'installedpackages/pfblockernglistsv4/config',
				'installedpackages/pfblockernglistsv6/config',
				'installedpackages/pfblockerngdnsbl/config',
			],
			'apply'    => 'pfb_feed_credentials_migrate',
			'message'  => 'pfBlockerNG: moved feed keys to credential sets (issue #4983)',
			'since'    => '4.1.0',
		],
		// issue #5976: a list script is chosen for each feed, not for its group.
		[
			'id'       => 'issue5976-scripts-per-feed',
			'sections' => [
				'installedpackages/pfblockernglistsv4/config',
				'installedpackages/pfblockernglistsv6/config',
				'installedpackages/pfblockerngdnsbl/config',
			],
			'apply'    => 'pfb_feed_scripts_migrate',
			'message'  => 'pfBlockerNG: moved the list scripts of each group to its feeds (issue #5976)',
			'since'    => '4.1.0',
		],
		// issue #5692: a feed with exactly the source of a catalog feed takes it from the catalog. After the two steps above, which change sources and scripts.
		[
			'id'       => 'issue5692-feeds-by-catalog-id',
			'sections' => [
				'installedpackages/pfblockernglistsv4/config',
				'installedpackages/pfblockernglistsv6/config',
				'installedpackages/pfblockerngdnsbl/config',
			],
			'apply'    => 'pfb_catalog_feeds_link',
			'message'  => 'pfBlockerNG: linked the feeds that have the feeds catalog\'s source to it (issue #5692)',
			'since'    => '4.1.0',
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

/**
 * Issue #5976: the scripts of each group move to its feeds (pfb_feed_group_scripts()). No script runs on a Custom List any more: a notice
 * names each one that loses one.
 *
 * @param array<string, mixed> $sections the IPv4, IPv6 and DNSBL groups, by config path
 * @return ?array<string, mixed> NULL when nothing changed
 */
function pfb_feed_scripts_migrate(array $sections): ?array
{
	$migrated = $sections;
	$custom = [];
	foreach (PFB_CREDENTIALS_GROUPS as $kind => $section) {
		$path = "installedpackages/{$section}/config";
		foreach (is_array($sections[$path] ?? NULL) ? $sections[$path] : [] as $g => $group) {
			if (!is_array($group) || ($moved = pfb_feed_group_scripts($group)) === $group) {
				continue;
			}
			$migrated[$path][$g] = $moved;
			if (($group['custom'] ?? '') !== '') {
				$custom[] = "{$kind} | " . ($group['aliasname'] ?? '');
			}
		}
	}
	if ($migrated === $sections) {
		return NULL;
	}
	if ($custom !== []) {
		file_notice('pfBlockerNG List Script', 'pfBlockerNG: list scripts now run for each feed, and no longer for a Custom List. These groups have a Custom List that a script'
			. ' changed or read until now: ' . implode(', ', $custom) . '. Check their Custom List entries.', 'pfBlockerNG',
			'/pfblockerng/pfblockerng_category.php?type=' . strtolower(explode(' | ', $custom[0])[0]), 2);
	}
	if (in_array(config_get_path(PFB_SECTIONS['sync'] . '/varsynconchanges'), ['auto', 'manual'], TRUE)) {
		update_status("\npfBlockerNG: list scripts moved from each group to its feeds. This firewall sends its groups by HA sync, and one that receives them"
			. ' with an earlier version does not run the scripts of these feeds: install this version on it too (issue #5976)');
	}
	return $migrated;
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
 * Issue #3770: DNSBL runs only through pfB-DNS, so the FIRST run on an install base (the upgrade out of the Unbound-hosted DNSBL
 * world) turns pfB-DNS on where DNSBL is on, over any stored pfB-DNS value, and records the node-local marker
 * 'pfb_dns_dnsbl_migrated'. Every later run returns NULL: a pfB-DNS Off saved afterwards is the administrator's choice. The
 * marker, not section emptiness, is the run-once record (config-gateway.md), so a fresh install is marked too.
 * Every other pfB-DNS key stays as stored.
 *
 * @param array<string,mixed> $sections
 * @return array<string,array<string,mixed>>|null
 */
function pfb_dns_dnsbl_migrate(array $sections): ?array
{
	$dnsbl_path = PFB_SECTIONS['dnsbl'];
	$dns_path   = PFB_SECTIONS['dns'];
	$dnsbl      = is_array($sections[$dnsbl_path] ?? NULL) ? $sections[$dnsbl_path] : [];
	$dns        = is_array($sections[$dns_path] ?? NULL) ? $sections[$dns_path] : [];
	if (pfb_cfg_toggle_read($dns['pfb_dns_dnsbl_migrated'] ?? NULL) === PfbToggle::On) {
		return NULL;
	}
	if (pfb_cfg_toggle_read($dnsbl['pfb_dnsbl'] ?? NULL) === PfbToggle::On
		&& pfb_cfg_toggle_read($dns['pfb_dns'] ?? NULL) !== PfbToggle::On) {
		$dns['pfb_dns'] = pfb_cfg_toggle_write(PfbToggle::On);
	}
	$dns['pfb_dns_dnsbl_migrated'] = pfb_cfg_toggle_write(PfbToggle::On);
	return [$dns_path => $dns];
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
 * continent sections (config/0), through the PfbConfig section gateway, and
 * the alias of exempt destinations of pfB-ZTA. Does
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

	// issue #5744: the exempt destinations of pfB-ZTA; the filter reload that applies the rename tells Core
	if (PfbConfig::read('dns/pfb_zta_exempt') === $old_name) {
		PfbConfig::writeSystem('dns/pfb_zta_exempt', $new_name);
		$changed = TRUE;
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
 * fields that a group, the DNSBL page or a GeoIP page posts (issue #356, #636).
 *
 * Each non-empty field must name an EXISTING firewall alias whose type the field
 * accepts (port fields -> a port alias; address fields -> an address-bearing alias),
 * and not one that pfBlockerNG makes (pfB_).
 *
 * Existence AND type are resolved from pfb_alias_type(), which reads the
 * 'aliases/alias' configuration directly — the same source the page builds its
 * alias autocomplete from and the same resolver the DNS-redirect
 * exception path uses. This deliberately replaces BOTH pfSense helpers:
 *   - is_alias() consults the in-memory $aliastable cache, populated only by
 *     alias_make_table() during filter generation, so on the category-edit page
 *     that cache is empty and every existing alias is reported missing (#636);
 *   - alias_get_type() gives reserved system table names (bogons, virusprot, ...)
 *     precedence over the configuration, so a reserved name passes save-time
 *     validation here although it names no alias of the user's: an address limit
 *     would be a system table. Reserved names must be rejected at save.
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
		if (($post[$field] ?? '') === '') {
			continue;
		}
		// A crafted request can submit the field as an array (aliasaddr_in[]=...);
		// pfb_alias_type() is string-typed, so a non-string would TypeError. Treat
		// it as non-existent — same verdict the untyped resolver reached.
		$alias_type = is_string($post[$field]) ? (pfb_alias_type($post[$field]) ?? '') : '';
		if ($alias_type === '') {
			$errors[] = "Settings: Advanced {$meta['dir']}bound Alias error - Must use an existing Alias";
		} elseif (str_starts_with($post[$field], PFB_MANAGED_FILTER_PFX)) {
			$errors[] = "Settings: Advanced {$meta['dir']}bound Alias error - Must not use a pfB_ alias";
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
 * description marker. The escaped form needs no unescaping — RE2 reads "\#" as a
 * literal '#' already — so the pattern half travels verbatim to the compiler.
 *
 * Twins that must agree, each with its own tests: SplitRegexLine in
 * go/pfb_core/dns/decider/regexrules (what the decider and pfb-core --check-regex split with), and the Pattern/Comment
 * token pair in tools/webassets/lezer-pfb-regex-list/src/pfb-regex-list.grammar (the editor).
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
 * pfb_dnsbl_regex_validation_errors — check the DNSBL regex form as the decider serves it (#4322): the package's
 * `pfb-core --check-regex` (with `--regex-cap` while the "Limit regex length to 200 characters" toggle is on) reads the list
 * on stdin and names each pattern RE2 does not compile, `line <n>: <excerpt>: <reason>` on stderr. Bounded by timeout(1).
 *
 * @param string $coreDir the package's Core folder (a test points it at a stand-in)
 * @param bool $syntax_only ask for `--syntax-only`: report what RE2 refuses (and the cap), never a rule for the size of its program
 * @return array<int, string> one line per refused pattern, or one line saying why the check could not run; [] when the list is
 *     served whole
 */
function pfb_dnsbl_regex_validation_errors(string $contents, bool $regex_cap, string $coreDir = PFB_CORE_DIR,
    string $timeout_bin = '/usr/bin/timeout', bool $syntax_only = FALSE): array
{
	if ($contents === '') {
		return [];
	}
	$binary = pfb_core_binary($coreDir);
	if ($binary === NULL) {
		return ['The regular expressions could not be checked: a pfBlockerNG program is missing. Reinstall the package.'];
	}
	if ($timeout_bin === '' || !is_executable($timeout_bin)) {
		return ['The regular expressions could not be checked: the timeout program is missing.'];
	}
	$command = [$timeout_bin, '-s', 'TERM', '-k', '1', '5', $binary, '--check-regex'];
	if ($regex_cap) {
		$command[] = '--regex-cap';
	}
	if ($syntax_only) {
		$command[] = '--syntax-only';
	}
	$run = pfb_lint_probe_run($command, $contents);
	if ($run['failure'] !== '') {
		return ["The regular expressions could not be checked: {$run['failure']}"];
	}
	$exit_code = $run['exit'];
	$lines = array_values(array_filter(array_map('trim', preg_split('/\R/', $run['stderr'])), static fn(string $line): bool => $line !== ''));
	if ($exit_code === 1 && $lines !== []) {
		return $lines;
	}
	if ($exit_code !== 0) {
		$detail = $lines[0] ?? 'no diagnostic';
		return ["The regular expressions could not be checked (exit {$exit_code}): {$detail}"];
	}
	return [];
}

/**
 * The package upgrade's check of the stored Regex List: the syntax-only check, which never reports a rule for the size of its
 * program (the upgrade comments out what it reports).
 *
 * @return array<int, string> as pfb_dnsbl_regex_validation_errors()
 */
function pfb_dnsbl_regex_upgrade_probe(string $contents, bool $regex_cap, string $coreDir = PFB_CORE_DIR): array
{
	return pfb_dnsbl_regex_validation_errors($contents, $regex_cap, $coreDir, '/usr/bin/timeout', TRUE);
}

/**
 * pfb_dnsbl_regex_upgrade_comment_out — issue #3194: on package install/upgrade,
 * comment out stored Regex List lines the save-time check (pfb-core --check-regex)
 * would reject. Empty list, infrastructure-only diagnostics, and a missing pfb-core
 * skip silently. Already-`#` lines are skipped by the check, so a second upgrade is a
 * no-op without a special case. Feed regex is not this list and is never rewritten.
 * A rule is never commented out for the size of its program (the syntax-only check):
 * the decider logs and drops it, and the admin's text stays as written.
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
		return pfb_dnsbl_regex_upgrade_probe($contents, $cap);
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
 * The reserved set is read from $pfb['continents'] (its 9 VALUES), so a future continent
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
 * The headers of the groups of a type but the one at $rowid, each with the name of its group (issue #5832): a header names one file
 * of the type, so Core runs the first feed of a header alone. A feed that is disabled or that Core does not take has its header too.
 *
 * @return array<int|string, string>
 */
function pfb_feed_headers_elsewhere(string $conf_type, int $rowid): array
{
	$headers = [];
	foreach (PfbConfig::readSection("installedpackages/{$conf_type}/config") as $n => $group) {
		if ($n === $rowid || !is_array($group['row'] ?? NULL)) {
			continue;
		}
		foreach ($group['row'] as $row) {
			if (is_string($row['header'] ?? NULL)) {
				$headers[$row['header']] ??= "the group [ " . ($group['aliasname'] ?? '') . ' ]';
			}
		}
	}
	return $headers;
}

/**
 * pfb_ip_group_name_reserved_error — reject an IPv4/IPv6 group name whose alias
 * pfB_<name>_v4/_v6 is one pfBlockerNG builds itself (issue #4593): DNSBL-IP
 * (pfB_DNSBLIP_v4) or a GeoIP continent (pfB_Africa_v4). Such a group would share
 * that alias and its alias file. A DNSBL group's alias is DNSBL_<name>, so this
 * applies to IP groups only. The match is case-sensitive, as pf alias names are.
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
	return '';
}

/**
 * pfb_custom_list_header_errors — the pairs of a source and a Custom List that saving one group would create, and
 * that would use the same files (issue #5237): a Custom List is stored and parsed under the name '<group>_custom', so
 * a source with that Header, in any group of the same type, overwrites it and is overwritten by it. The state of the
 * source or of the group does not matter, as turning one on later creates no new pair. A pair that is already stored
 * is no error, so it does not stop an unrelated save. Core's own rule is `custom_list_header`.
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

	// Names as Core cleans them when it loads the settings, and so names the files (issue #3977).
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
 * pfb_normalize_row_header — apply the SAME \W-strip the former PHP update pass
 * persisted onto a stored list-row Header, then judge the RESULT against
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
 * own synthesized entry for that name. Each loop that walks the list rows (the
 * Outpost apply's expected-alias walk among them) must refuse the same collision,
 * so the check is one shared, directly-callable predicate rather than re-inlined
 * per loop.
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
 * Aggregate enabled DNS statistics in one CSV scan; count is physical log lines.
 * With $since ('Y-m-d H:i:s', #3773) reading starts at pfb_log_window_offset() and only records with an ISO date field
 * at or after $since are aggregated or counted; NULL reads every record. The 'dnsblgpblock' category is keyed
 * "group,b_type" like 'dnsbldomain' is "domain,b_type", so its caller can tell blocks from IDN alerts.
 * A table holding more than 10002 distinct values keeps the 10002 it lists first; 'distinct' (present only when a
 * table was cut) maps each cut table to the number of distinct values it held.
 */
function pfb_dns_stats(string $path, array $stat_info, string $unknown, ?string $since = NULL): array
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
				$values[] = $type === 'dnsblevald' ? ($fields[5] ?? '') . ',' . $value
					: $value . ',' . ($fields[$type === 'replysrcipd' ? 7 : 5] ?? '');
			}
			foreach (array_count_values($values) as $value => $frequency) {
				if ($type === 'dnsblevald' && !str_contains($value, 'TLD')) {
					continue;
				}
				$value = trim($value);
				if ($value === '-' || $value === '+' || str_ends_with($value, ' -') || str_ends_with($value, ' +')) {
					continue;
				}
				$add($type, $value, $frequency);
			}
		}
		$batch = [];
		$batch_bytes = 0;
	};
	$handle = $stat_info && $path !== '' ? @fopen($path, 'r') : FALSE;
	if ($handle !== FALSE) {
		if ($since !== NULL) {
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
		fclose($handle);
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
 * A row whose address Reputation blocked has one more, the /24, before the
 * duplicate marker (issue #5134).
 *
 * @param array<int,mixed> $fields Raw fgetcsv() row, before convert_ip_log()'s
 *                                 own timestamp-shift reorder.
 * @param string            $mode  'Unified' or 'non_unified'.
 * @return bool
 */
function pfb_ip_log_row_schema_ok(array $fields, string $mode): bool
{
	$more = count($fields) - ($mode === 'Unified' ? 23 : 22);
	return $more === 0 || ($more === 1 && pfb_ip_reputation_network($fields[22]) !== '');
}

/** The feed Core's event log and CheckListed name for an address that Reputation alone blocks (issue #5134). */
const PFB_REPUTATION_FEED = 'Reputation';

/** $column when it is the /24 that Core's event log ends the row of an address that Reputation blocked in (issue #5134), else ''. */
function pfb_ip_reputation_network(mixed $column): string
{
	return is_string($column) && preg_match('/^(\d{1,3}\.){3}0\/24$/D', $column) === 1 ? $column : '';
}

/**
 * pfb_syslog_emit — the raw pfblockerng-ident syslog emitter (issue #1769 B3).
 *
 * openlog('pfblockerng')/syslog/closelog is the ONLY mechanism that reaches
 * /var/log/pfblockerng_syslog.log: the syslog.d routing is program-based
 * (`!pfblockerng`), so a bare logger()/syslog() call without the ident lands
 * in NO file at all (probed live on CE 2.8 — not system.log either, since
 * user.info clears no selector there). Not gated by the log_syslog toggle: Core's
 * security events are.
 *
 * TEST SEAM: when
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

// ---------------------------------------------------------------------------
// ADR-43 — Due-ledger library: the per-job ledger (pfb_due_ledger.json under $pfb['outpostdir']).
// Since Core owns the schedule (issue #3941) it keeps the Outpost's pending-apply flag and the
// tick's own entries. Atomic writes (.tmp + LOCK_EX + rename).
// Tests: tests/php/DueLedgerTest.php
// ---------------------------------------------------------------------------

/**
 * pfb_due_ledger_read_entry — read one job entry from the on-disk ledger.
 *
 * Returns NULL on absent file, I/O error, any corruption, OR a lock-acquire
 * timeout. Only the timeout also sets $unavailable -- see below, and never
 * conflate the two.
 *
 * issue #1780: a bounded lock acquire can also EXPIRE -- that is NOT the
 * same as "absent" (NULL already means "absent / corrupt" to every existing
 * caller), so it is signalled out-of-band via $unavailable, never via the
 * return value (the public return type/contract is unchanged, so every www/
 * consumer keeps compiling and rendering exactly as before). $unavailable is
 * set TRUE ONLY when the lock acquire itself timed out; every other path
 * (success, absent file, corrupt JSON, unreadable file) sets it FALSE. A
 * caller that gates a dispatch or persistence decision on this read MUST
 * treat $unavailable===TRUE as "I do not know" -- fail closed, never write
 * back, never treat it as "due" or "absent".
 *
 * @param string    $job_key      Job identifier (e.g. 'dcc', 'bl').
 * @param string    $ledger_dir   Directory that contains pfb_due_ledger.json.
 * @param float     $timeout_s    Bounded SH-acquire budget in seconds (issue #1780).
 * @param bool|null $unavailable  Out param: TRUE iff the lock acquire expired.
 * @return array|null             {last_run: int, next_due: int, jitter: int} or NULL.
 */
function pfb_due_ledger_read_entry(string $job_key, string $ledger_dir, float $timeout_s = 5.0, ?bool &$unavailable = NULL): ?array
{
	$unavailable = FALSE;
	$path = $ledger_dir . '/pfb_due_ledger.json';
	if (!is_file($path)) {
		return NULL;
	}
	$fp = @fopen($path, 'r');
	if ($fp === FALSE) {
		return NULL;
	}
	if (!pfb_flock_bounded($fp, LOCK_SH, $timeout_s)) {
		fclose($fp);
		$message = "\nADR-43: due-ledger read lock timed out [ {$path} ]";
		if (function_exists('pfb_logger')) {
			pfb_logger($message, 2);
		} else {
			logger(LOG_ERR, $message);
		}
		$unavailable = TRUE;
		return NULL;
	}
	$raw = stream_get_contents($fp);
	flock($fp, LOCK_UN);
	fclose($fp);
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
	$lock_fp = @fopen($lock_path, 'c');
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

/** A ledger document that still carries the PHP schedule cache's `_meta` stamp (issue #3941 retires it; pfb_core_service() drops it). */
function pfb_due_ledger_cache_valid(mixed $document): bool
{
	if (!is_array($document)
		|| !isset($document['_meta'])
		|| !is_array($document['_meta'])
		|| ($document['_meta']['schema'] ?? NULL) !== 1
		|| !is_string($document['_meta']['config_hash'] ?? NULL)
		|| !preg_match('/^[0-9a-f]{64}$/D', $document['_meta']['config_hash'])) {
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

/** Read-modify-write one job row under the ledger's lock; the rest of the document stays as it is. */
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
		static function () use ($path, $job_key, $update, $ledger_dir, $timeout_s): array {
			$unavailable = FALSE;
			$current = pfb_due_ledger_read_entry($job_key, $ledger_dir, $timeout_s, $unavailable);
			if ($unavailable) {
				throw new RuntimeException('due-ledger entry unavailable');
			}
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
			return $data;
		},
		static fn (mixed $value): bool => pfb_due_ledger_document_valid($value),
		$io,
		$timeout_s
	);
}

/**
 * pfb_blacklist_identity_valid -- the repo's blacklist identity rule: a non-empty token of
 * [A-Za-z0-9,_-] that is not '0'. Its callers (the schedule projection, sync receive merge)
 * additionally exclude the comma for an item `xml`.
 */
function pfb_blacklist_identity_valid(mixed $value): bool
{
	return is_string($value) && $value !== '' && $value !== '0'
		&& preg_match('/^[a-zA-Z0-9,_-]+$/D', $value) === 1;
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
	$lock = @fopen($lockpath, 'c');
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

// ---------------------------------------------------------------------------
// ADR-43 — pending-apply helpers
// ---------------------------------------------------------------------------

/**
 * pfb_due_ledger_set_pending — mark a job as pending-apply.
 *
 * Reads and updates the existing entry while holding the ledger sidecar lock.
 * If no entry exists, creates a "due-now" placeholder with pending_apply=TRUE.
 *
 * pfb_core_update_clear_pending_apply() clears the flag.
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
 * pfb_core_update_clear_pending_apply() has not yet cleared it.
 *
 * issue #1780: a lock-acquire expiry on the underlying read must return
 * FALSE -- an unreadable ledger is not evidence of a pending deferred apply.
 *
 * @param string $job_key    Job identifier (e.g. 'cron', 'dcc', 'bl').
 * @param string $ledger_dir Directory that contains pfb_due_ledger.json.
 * @param float  $timeout_s  Bounded lock-acquire budget in seconds (issue #1780; injectable for tests).
 * @return bool              TRUE when pending_apply is set and not yet cleared.
 */
function pfb_due_ledger_is_pending(string $job_key, string $ledger_dir, float $timeout_s = 5.0): bool
{
	$unavailable = FALSE;
	$entry = pfb_due_ledger_read_entry($job_key, $ledger_dir, $timeout_s, $unavailable);
	if ($unavailable) {
		return FALSE;
	}
	return $entry !== NULL && !empty($entry['pending_apply']);
}

/**
 * pfblockerng_maintenance — the Outpost's duties in Core's quarter-hour maintenance lane (issue #4599, which retired the tick).
 *
 * Core decides and starts every Update: its scheduler starts the apply of a pending change and the
 * retry of a failed feed, and wakes pfB-DNS to read the platform again. The maintenance keeps what only the Outpost does: the
 * gateway's certificate file, pfB-DNS's Resolver hook (pfb_dns_resolver_hook_keep()), its Resolver VIPs and advertisements (pfb_dns_listen_vips_upkeep()), the notice to Core
 * that the settings moved, the move of 4.0's list scripts into Core when the resync could not make it
 * (pfb_list_scripts_import()), the notices of a feeds catalog that waits and of old country data, the DNSBL apply entry's reading and log
 * maintenance. It asks Core for no Update.
 *
 * The Resolver hook and VIP upkeep and log maintenance (pfb_log_mgmt) are skipped while an Update runs (one Core reports in GetUpdate, or a
 * pass in the process table): the Update writes config.xml too, and pfb_log_mgmt() rewrites the same logs it appends to.
 *
 * $ps_lines is injectable for hermetic off-appliance tests; NULL preserves the appliance's host process-table scan.
 * $core_settings is the test seam of the notice to Core (NULL: pfb_core_settings_changed()), $core_call that of the calls to
 * Core (NULL: pfb_core_call()).
 */
function pfblockerng_maintenance(?array $ps_lines = NULL, ?callable $core_settings = NULL, ?callable $core_call = NULL): void
{
	global $pfb;

	$core_call ??= 'pfb_core_call';
	// An Update Core reports, or a pass in the process table; asked again right before each step it gates, as it may start meanwhile
	$update_running = static fn (): bool => ($core_call('GetUpdate', [])['body']['running'] ?? FALSE) === TRUE || pfb_update_pass_running($ps_lines);

	// issue #3515: a renewed Resolver certificate reaches the running gateway between applies: the file is rewritten here, and
	// pfB-DNS hands it over when Core wakes it after this run
	pfb_dns_proxy_certificate_sync();
	pfb_dns_resolver_hook_keep($update_running);
	pfb_dns_listen_vips_upkeep($update_running);	// issue #4798: before Core is told below, so it reads the VIPs this run made

	// issue #3924: tell Core when config.xml's settings (#3937: the feed groups too) moved past what it holds (a failed notice, a restore, an HA receive), also while a pass runs
	($core_settings ?? 'pfb_core_settings_changed')();
	// issue #4454: 4.0's list scripts the resync could not move (Core answered after its wait) go to Core now
	pfb_list_scripts_import($core_call);
	pfb_feeds_catalog_notice($core_call);
	pfb_country_data_notice($core_call);

	$dbdir = $pfb['outpostdir'];
	// ADR-61: an open DNSBL apply entry closes once pfB-DNS runs. A status reading, not an apply: Core owns those (issue #4598).
	foreach (pfb_sync_status_list_open($dbdir, 'dnsbl') as $entry) {
		if ($entry['stage'] === 'apply') {
			pfb_dnsbl_apply_ledger_update();
			break;
		}
	}

	// Scheduled log maintenance (issue #573). pfb_log_mgmt() self-gates by its configured per-log line/age caps, so most calls
	// are a no-op. It is skipped while an Update runs: it appends to the log files pfb_log_mgmt()'s tail-to-temp-then-cat-over
	// trim rewrites.
	if (!$update_running()) {
		pfb_log_mgmt();
	} else {
		// issue #1769 B4: on the syslog surface; writing this to $pfb['log'] would grow the very file whose trim is deferred
		pfb_syslog_emit(localize_text('Maintenance: log maintenance deferred (an update pass is running).'));
	}
}

/** Whether the Outpost holds a change that waits for an apply: the pending marker, or the ledger's pending_apply flag. */
function pfb_core_update_pending_apply(): bool
{
	global $pfb;
	return pfb_pending_changes() || pfb_due_ledger_is_pending('cron', (string) $pfb['outpostdir']);
}

// issue #3941: the program Core runs once per Update (--update-cmd, pfb_core_update.sh, the `core_update` verb of pfblockerng.inc).
// The request is on stdin, progress goes to stdout (Core keeps it as the Update's log), the result to fd 3.
const PFB_CORE_UPDATE_MAX_REQUEST = 1048576;	// as Core takes a result back (1 MiB)

/**
 * The fields of the one JSON object on stdin: at most PFB_CORE_UPDATE_MAX_REQUEST bytes, nested at most seven levels deep, and
 * nothing after it but white space. Of keys that appear twice, the last is read.
 *
 * @return array<array-key, mixed>
 * @throws InvalidArgumentException when it is not one
 */
function pfb_core_update_object(string $stdin): array
{
	if (strlen($stdin) > PFB_CORE_UPDATE_MAX_REQUEST) {
		throw new InvalidArgumentException('the request is over ' . PFB_CORE_UPDATE_MAX_REQUEST . ' bytes');
	}
	$object = json_decode($stdin, FALSE, 8);
	if (!$object instanceof stdClass) {
		throw new InvalidArgumentException('the request is not one JSON object');
	}
	return (array) $object;
}

/**
 * The request's $field, one of $allowed; $default when it is absent or null.
 *
 * @param array<array-key, mixed> $request
 * @param list<string> $allowed
 * @throws InvalidArgumentException "<field> is not one of <allowed>"
 */
function pfb_core_update_choose(array $request, string $field, array $allowed, ?string $default): string
{
	$value = $request[$field] ?? $default;
	if (!is_string($value) || !in_array($value, $allowed, TRUE)) {
		throw new InvalidArgumentException("{$field} is not one of " . implode(', ', $allowed));
	}
	return $value;
}

// issue #4037: version 2 of the update command (docs/misc/core-api-protocol.md, "Update command, version 2"), the Outpost
// apply's contract, the only version Core's Updater writes. Contract: CoreUpdateV2ContractTest.
const PFB_CORE_UPDATE_V2_MAX_ENTRIES = 4096;	// per list: two tables per group, nine continents, eight aggregates fit many times over
const PFB_CORE_UPDATE_V2_MAX_IDS = 2048;	// ids across a request's resources and removed, a report's applied, removed and failed: each report fits a line
const PFB_CORE_UPDATE_V2_MESSAGE_BYTES = 1024;	// an issue's message as filed, a failure's as escaped on the result line
const PFB_CORE_UPDATE_V2_LINE_BYTES = 524288;	// a result line, its newline included: half of the 1 MiB Core reads back in all
const PFB_CORE_UPDATE_V2_SHORTENED = 'left out to fit the result line';	// every failure message, when the line is too long

/** Whether $id is a resource id by Core's grammar (go/pfb_core/resources ValidID): ip-set/<seg>/<family>, ip-aggregate/<seg>/<family>, geo-catalog or dnsbl/<seg>, at most 128 bytes. */
function pfb_core_resource_id(string $id): bool
{
	return strlen($id) <= 128 && preg_match('#^(?:geo-catalog|dnsbl/[A-Za-z0-9_-]+|ip-(?:set|aggregate)/[A-Za-z0-9_-]+/ipv[46])\z#', $id) === 1;
}

/** Whether $value is a generation: a string of 1 to 20 ASCII decimal digits that fits 64 bits ("007" is one). */
function pfb_core_generation(mixed $value): bool
{
	return is_string($value) && preg_match('/^[0-9]{1,20}\z/', $value) === 1
		&& (strlen($value) < 20 || strcmp($value, '18446744073709551615') <= 0);
}

/**
 * The alias of a resource id (decision 1 on #4037): ip-set/<group>/ipv4|ipv6 is pfB_<group>_v4|_v6, and ip-aggregate/<class>/<family>
 * is the ADR-11 pfB_<Class>_Aggregated_v4|_v6 of the class deny, permit, match or native. NULL for any other id, for a group of
 * anything but letters, digits and underscores (a name the apply's alias loop skips), for an alias over 31 characters (the
 * longest pf table name), and for an ip-set that would take an aggregate's alias: so distinct ids never share an alias. A
 * resource id is never used as a path or a table name; this is.
 */
function pfb_core_update_v2_alias(string $id): ?string
{
	$classes = implode('|', PFB_AGGREGATE_TYPES);
	if (preg_match('#^ip-(?:set/([A-Za-z0-9_]+)|aggregate/(' . strtolower($classes) . '))/ipv([46])\z#', $id, $m) !== 1) {
		return NULL;
	}
	if ($m[1] === '') {
		return 'pfB_' . ucfirst($m[2]) . "_Aggregated_v{$m[3]}";
	}
	$alias = "pfB_{$m[1]}_v{$m[3]}";
	return strlen($alias) <= 31 && preg_match('/^(?:' . $classes . ')_Aggregated\z/', $m[1]) !== 1 ? $alias : NULL;
}

/**
 * An issue's or a failure's message as bounded text: each run of control characters and line or paragraph separators made one
 * space, pfb_sanitize_text() (every other \p{C} character removed, white space trimmed), cut to PFB_CORE_UPDATE_V2_MESSAGE_BYTES
 * never inside a character, and trimmed again. With $escaped the bytes counted are the JSON escapes the result line writes.
 */
function pfb_core_update_v2_message(string $message, bool $escaped = FALSE): string
{
	// the contract replaces an invalid byte with "?"; mb_scrub() follows mbstring.substitute_character, which may say otherwise
	$substitute = mb_substitute_character();
	mb_substitute_character(0x3F);
	$text = mb_scrub($message, 'UTF-8');
	mb_substitute_character($substitute);
	$text = mb_strcut(pfb_sanitize_text(preg_replace('/[\p{Cc}\p{Zl}\p{Zp}]+/u', ' ', $text) ?? $text), 0, PFB_CORE_UPDATE_V2_MESSAGE_BYTES, 'UTF-8');
	$json = static fn (string $s): int => strlen(json_encode($s, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)) - 2;
	if ($escaped && $json($text) > PFB_CORE_UPDATE_V2_MESSAGE_BYTES) {
		$cut = '';
		$bytes = 0;
		foreach (mb_str_split($text, 1, 'UTF-8') as $char) {
			$bytes += $json($char);
			if ($bytes > PFB_CORE_UPDATE_V2_MESSAGE_BYTES) {
				break;
			}
			$cut .= $char;
		}
		$text = $cut;
	}
	return pfb_sanitize_text($text);
}

/**
 * Refuses the first field of $object that is not one of $known.
 *
 * @param array<array-key, mixed> $object
 * @param list<string> $known
 * @throws InvalidArgumentException "<what> has the unknown field "<name>""
 */
function pfb_core_update_v2_known(string $what, array $object, array $known): void
{
	$unknown = array_diff(array_keys($object), $known);
	if ($unknown !== []) {
		throw new InvalidArgumentException("{$what} has the unknown field " . json_encode((string) reset($unknown)));
	}
}

/**
 * $item as the object $checks describes: each field => [what it must be, the check of its value], checked in that order, a
 * field that is absent or null checked as null.
 *
 * @param array<string, array{0: string, 1: callable(mixed): bool}> $checks
 * @return array<string, mixed>
 * @throws InvalidArgumentException "<at> is not an object", "<at> has the unknown field ..." or "<at>.<field> is not <what>"
 */
function pfb_core_update_v2_object(string $at, mixed $item, array $checks): array
{
	if (!$item instanceof stdClass) {
		throw new InvalidArgumentException("{$at} is not an object");
	}
	$item = (array) $item;
	pfb_core_update_v2_known($at, $item, array_keys($checks));
	$object = [];
	foreach ($checks as $field => [$what, $check]) {
		$object[$field] = $item[$field] ?? NULL;
		if (!$check($object[$field])) {
			throw new InvalidArgumentException("{$at}.{$field} is not {$what}");
		}
	}
	return $object;
}

/**
 * $value as an array of at most $max entries, the bound checked before any entry. A JSON list, in a request: json_decode()
 * gives an object as stdClass.
 *
 * @return array<array-key, mixed>
 * @throws InvalidArgumentException when it is not
 */
function pfb_core_update_v2_list(string $field, mixed $value, int $max = PFB_CORE_UPDATE_V2_MAX_ENTRIES): array
{
	if (!is_array($value)) {
		throw new InvalidArgumentException("{$field} is not a list");
	}
	if (count($value) > $max) {
		throw new InvalidArgumentException("{$field} holds more than {$max} entries");
	}
	return $value;
}

/**
 * The version 2 request Core sends the update command on stdin, validated whole: anything it does not understand refuses it,
 * with the reason, before anything runs, except a pendingToken outside its rule, which is read as none (issue #4263). A field that is null is absent; trigger is required, scope defaults to both. Each id
 * is a resource id the apply handles (no dnsbl/*: pfB-DNS fetches those), once across resources and removed, which hold at
 * most PFB_CORE_UPDATE_V2_MAX_IDS ids together, and maps to an alias (the geo-catalog has none). scope does not constrain
 * what the lists hold: the apply honours it when it acts. The normal form gives each ip-set and ip-aggregate its alias, and
 * each issue's message as bounded text (pfb_core_update_v2_message()); generations stay the strings Core sent.
 *
 * @return array{trigger: string, scope: string, pendingToken: ?string, settings?: string, reload: bool,
 *   lifecycle: ?array{lifecycle: string, pkgOp?: string},
 *   resources: list<array{id: string, alias?: string, generation: string, action?: string, direction?: list<string>, entries?: int}>,
 *   removed: list<array{id: string, alias?: string}>,
 *   dnsbl: ?array{generation: string, groups: list<array{name: string, entries: int, changed: bool}>, regexes?: int},
 *   issues: list<array{resource: string, stage: string, code: string, message: string}>}
 * @throws InvalidArgumentException the reason, when the request is refused
 */
function pfb_core_update_v2_request(string $stdin): array
{
	$request = pfb_core_update_object($stdin);
	if (($request['version'] ?? NULL) !== 2) {
		throw new InvalidArgumentException('the request is not of version 2');
	}
	pfb_core_update_v2_known('the request', $request,
		['version', 'trigger', 'scope', 'pendingToken', 'settings', 'reload', 'lifecycle', 'resources', 'removed', 'dnsbl', 'issues']);
	$trigger = pfb_core_update_choose($request, 'trigger', ['scheduled', 'manual', 'apply', 'retry'], NULL);
	$scope = pfb_core_update_choose($request, 'scope', ['ip', 'dnsbl', 'both'], 'both');
	// issue #4263 (owner, 2026-11-23): any other token is read as none; the apply replaces the marker's token
	$token = pfb_pending_token_valid($request['pendingToken'] ?? NULL) ? $request['pendingToken'] : NULL;
	$settings = $request['settings'] ?? NULL;	// issue #5990: pfb_update_settings_export() as the Update's settings read answered it
	if ($settings !== NULL && (!is_string($settings) || preg_match('/^[A-Za-z0-9+\/]+={0,2}\z/', $settings) !== 1)) {
		throw new InvalidArgumentException('settings is not a string of base64 characters');
	}
	$reload = $request['reload'] ?? FALSE;	// issue #4598: Core asks for the firewall reload an earlier apply could not launch
	if (!is_bool($reload)) {
		throw new InvalidArgumentException('reload is not a boolean');
	}
	// issue #4599: the install lifecycle the resync recorded (#3977), which this Update carried to its hooks
	$lifecycle = $request['lifecycle'] ?? NULL;
	if ($lifecycle !== NULL && (!$lifecycle instanceof stdClass
		|| ($lifecycle = pfb_resync_lifecycle_read((string) json_encode($lifecycle))) === NULL || count((array) $request['lifecycle']) !== count($lifecycle))) {
		throw new InvalidArgumentException('lifecycle is not an install lifecycle');
	}
	$count = static fn (mixed $value): bool => is_int($value) && $value >= 0;

	$seen = [];	// id => TRUE across resources and removed; distinct ids map to distinct aliases (pfb_core_update_v2_alias())
	$claim = static function (string $at, mixed $id) use (&$seen): ?string {
		if (!is_string($id) || !pfb_core_resource_id($id)) {
			throw new InvalidArgumentException("{$at} is not a resource id");
		}
		if (str_starts_with($id, 'dnsbl/')) {
			throw new InvalidArgumentException("{$at} names a dnsbl resource, which pfB-DNS fetches itself");
		}
		$alias = pfb_core_update_v2_alias($id);
		if ($alias === NULL && $id !== 'geo-catalog') {
			throw new InvalidArgumentException("{$at} maps to no alias");
		}
		if (isset($seen[$id])) {
			throw new InvalidArgumentException("{$at} appears twice in resources and removed");
		}
		$seen[$id] = TRUE;
		return $alias;
	};

	$resourceList = pfb_core_update_v2_list('resources', $request['resources'] ?? []);
	$removedList = pfb_core_update_v2_list('removed', $request['removed'] ?? []);
	if (count($resourceList) + count($removedList) > PFB_CORE_UPDATE_V2_MAX_IDS) {
		throw new InvalidArgumentException('resources and removed hold more than ' . PFB_CORE_UPDATE_V2_MAX_IDS . ' ids together');
	}

	$resources = [];
	foreach ($resourceList as $i => $item) {
		$at = "resources[{$i}]";
		if (!$item instanceof stdClass) {
			throw new InvalidArgumentException("{$at} is not an object");
		}
		$item = (array) $item;
		pfb_core_update_v2_known($at, $item, ['id', 'generation', 'action', 'direction', 'entries']);
		$id = $item['id'] ?? NULL;
		$alias = $claim("{$at}.id", $id);
		$resource = ['id' => $id];
		if ($alias === NULL) {
			foreach (['action', 'direction', 'entries'] as $field) {
				if (isset($item[$field])) {
					throw new InvalidArgumentException("{$at} has the field \"{$field}\", which geo-catalog does not take");
				}
			}
		} else {
			$resource['alias'] = $alias;
		}
		if (!pfb_core_generation($item['generation'] ?? NULL)) {
			throw new InvalidArgumentException("{$at}.generation is not a decimal string that fits 64 bits");
		}
		$resource['generation'] = $item['generation'];
		if ($alias !== NULL) {
			$action = $item['action'] ?? NULL;
			if (!in_array($action, ['deny', 'permit', 'match', 'alias_only'], TRUE)) {
				throw new InvalidArgumentException("{$at}.action is not one of deny, permit, match, alias_only");
			}
			if ($action !== 'alias_only' && str_starts_with($id, 'ip-aggregate/')) {
				throw new InvalidArgumentException("{$at}.action is not alias_only, the action of every ip-aggregate");
			}
			$resource['action'] = $action;
			$direction = $item['direction'] ?? NULL;
			if ($action === 'alias_only') {
				if ($direction !== NULL) {
					throw new InvalidArgumentException("{$at} has the field \"direction\", which an alias_only resource does not take");
				}
			} elseif (!in_array($direction, [['ingress'], ['egress'], ['ingress', 'egress'], ['egress', 'ingress']], TRUE)) {
				throw new InvalidArgumentException("{$at}.direction is not a non-empty list of distinct ingress, egress");
			} else {
				$resource['direction'] = $direction;
			}
			if (!$count($item['entries'] ?? NULL)) {
				throw new InvalidArgumentException("{$at}.entries is not a non-negative integer");
			}
			$resource['entries'] = $item['entries'];
		}
		$resources[] = $resource;
	}

	$removed = [];
	foreach ($removedList as $i => $id) {
		$alias = $claim("removed[{$i}]", $id);
		$removed[] = $alias === NULL ? ['id' => $id] : ['id' => $id, 'alias' => $alias];
	}

	$dnsbl = NULL;
	if (isset($request['dnsbl'])) {
		$dnsbl = pfb_core_update_v2_object('dnsbl', $request['dnsbl'],
			['generation' => ['a decimal string that fits 64 bits', 'pfb_core_generation'], 'groups' => ['a list', 'is_array'],
				'regexes' => ['a non-negative integer', static fn (mixed $value): bool => $value === NULL || $count($value)]]);
		if ($dnsbl['regexes'] === NULL) {
			unset($dnsbl['regexes']);
		}
		$groups = $names = [];
		foreach (pfb_core_update_v2_list('dnsbl.groups', $dnsbl['groups']) as $i => $group) {
			$group = pfb_core_update_v2_object("dnsbl.groups[{$i}]", $group, [
				'name'    => ['a DNSBL group name', static fn (mixed $name): bool => is_string($name) && preg_match('/^[A-Za-z0-9_]{1,128}\z/', $name) === 1],
				'entries' => ['a non-negative integer', $count],
				'changed' => ['a boolean', 'is_bool'],
			]);
			if (isset($names[$group['name']])) {
				throw new InvalidArgumentException("dnsbl.groups[{$i}].name appears twice");
			}
			$names[$group['name']] = TRUE;
			$groups[] = $group;
		}
		$dnsbl['groups'] = $groups;
	}

	$issues = [];
	// printable ASCII only: Unicode classes such as \p{Cf} differ by version between PCRE and Go
	$text = ['a string of 1 to 256 printable ASCII characters',
		static fn (mixed $value): bool => is_string($value) && preg_match('/^[\x20-\x7E]{1,256}$/D', $value) === 1];
	$stages = ['download', 'script', 'parse', 'dedup', 'apply'];
	foreach (pfb_core_update_v2_list('issues', $request['issues'] ?? []) as $i => $issue) {
		$issue = pfb_core_update_v2_object("issues[{$i}]", $issue, [
			'resource' => $text,
			'stage'    => ['one of ' . implode(', ', $stages), static fn (mixed $stage): bool => in_array($stage, $stages, TRUE)],
			'code'     => $text,
			'message'  => ['a string', 'is_string'],
			'credential' => ['an object', static fn (mixed $credential): bool => TRUE],
		]);
		$issue['message'] = pfb_core_update_v2_message($issue['message']);
		if ($issue['credential'] === NULL) {
			unset($issue['credential']);
		} else {
			// issue #4983: the credential set a feed waits for, and its fields without a value
			$at = "issues[{$i}].credential";
			$issue['credential'] = pfb_core_update_v2_object($at, $issue['credential'], ['set' => $text, 'fields' => ['a list', 'is_array']]);
			foreach (pfb_core_update_v2_list("{$at}.fields", $issue['credential']['fields']) as $j => $name) {
				if (!$text[1]($name)) {
					throw new InvalidArgumentException("{$at}.fields[{$j}] is not {$text[0]}");
				}
			}
		}
		$issues[] = $issue;
	}

	return ['trigger' => $trigger, 'scope' => $scope, 'pendingToken' => $token, 'reload' => $reload, 'lifecycle' => $lifecycle,
		'resources' => $resources, 'removed' => $removed, 'dnsbl' => $dnsbl, 'issues' => $issues] + ($settings === NULL ? [] : ['settings' => $settings]);
}

/**
 * One result line of the version 2 apply, for fd 3: `{"version":2,...}` and a newline, printable ASCII, its fields in the order
 * below, each left out when $report does not hold it or holds an empty map or list. Every id is one the request takes: the
 * geo-catalog, or an id that maps to an alias. $report holds any of:
 *   applied         id => the generation string the request gave, for each resource applied
 *   removed         the ids, as the request gave them, of each removal applied (decision 3 on #4037)
 *   changedAliases  the alias of every table pushed to pf: the post hook's PFB_CHANGED_IP_ALIASES
 *   ipChanged, dnsblChanged  the post hook's PFB_IP_CHANGED and PFB_DNSBL_CHANGED
 *   reloadLaunched  whether the filter reload was launched
 *   failed          a list of {id, stage: fetch|apply, message}, each message as bounded text (pfb_core_update_v2_message())
 * applied, removed and failed name at most PFB_CORE_UPDATE_V2_MAX_IDS ids together, each once, and changedAliases as many
 * aliases, each once: so the report of every request accepted fits the line, of at most PFB_CORE_UPDATE_V2_LINE_BYTES
 * (CoreUpdateV2ContractTest). When the line would be longer, every failure message longer than PFB_CORE_UPDATE_V2_SHORTENED
 * as written becomes it; nothing else is ever shortened or left out.
 *
 * @param array<string, mixed> $report
 * @throws InvalidArgumentException the reason, when $report is not one of these or cannot fit: such a line is never written
 */
function pfb_core_update_v2_result(array $report): string
{
	$fields = ['applied', 'removed', 'changedAliases', 'ipChanged', 'dnsblChanged', 'reloadLaunched', 'failed'];
	pfb_core_update_v2_known('the report', $report, $fields);
	$refuse = static function (bool $valid, string $reason): void {
		if (!$valid) {
			throw new InvalidArgumentException($reason);
		}
	};
	$handled = static fn (mixed $id): bool => $id === 'geo-catalog' || (is_string($id) && pfb_core_update_v2_alias($id) !== NULL);
	$line = ['version' => 2];
	foreach ($fields as $field) {
		if (!array_key_exists($field, $report)) {
			continue;
		}
		$value = $report[$field];
		switch ($field) {
			case 'applied':
				$refuse(is_array($value), 'applied is not a map of resource id to generation');
				foreach (pfb_core_update_v2_list($field, $value) as $id => $generation) {
					$refuse($handled($id) && pfb_core_generation($generation), 'applied is not a map of resource id to generation');
				}
				break;
			case 'removed':
			case 'changedAliases':
				[$what, $valid, $max] = $field === 'removed' ? ['resource ids', $handled, PFB_CORE_UPDATE_V2_MAX_ENTRIES] : ['alias names',
					static fn (mixed $alias): bool => is_string($alias) && preg_match('/^pfB_[A-Za-z0-9_]{1,27}\z/', $alias) === 1,
					PFB_CORE_UPDATE_V2_MAX_IDS];
				$refuse(is_array($value) && array_is_list($value), "{$field} is not a list of {$what}");
				$refuse(array_filter(pfb_core_update_v2_list($field, $value, $max), $valid) === $value, "{$field} is not a list of {$what}");
				break;
			case 'failed':
				$refuse(is_array($value) && array_is_list($value), 'failed is not a list');
				foreach (pfb_core_update_v2_list($field, $value) as $i => $failure) {
					$entry = pfb_core_update_v2_object("failed[{$i}]", is_array($failure) ? (object) $failure : NULL, [
						'id'      => ['a resource id', $handled],
						'stage'   => ['one of fetch, apply', static fn (mixed $stage): bool => in_array($stage, ['fetch', 'apply'], TRUE)],
						'message' => ['a string', 'is_string'],
					]);
					$entry['message'] = pfb_core_update_v2_message($entry['message'], TRUE);
					$value[$i] = $entry;
				}
				break;
			default:
				$refuse(is_bool($value), "{$field} is not a boolean");
		}
		if ($value !== []) {
			$line[$field] = $value;
		}
	}
	$ids = [...array_keys($line['applied'] ?? []), ...($line['removed'] ?? []), ...array_column($line['failed'] ?? [], 'id')];
	$refuse(count($ids) <= PFB_CORE_UPDATE_V2_MAX_IDS, 'applied, removed and failed hold more than ' . PFB_CORE_UPDATE_V2_MAX_IDS . ' ids together');
	$refuse(count(array_unique($ids)) === count($ids), 'an id appears more than once in applied, removed and failed');
	$aliases = $line['changedAliases'] ?? [];
	$refuse(count(array_unique($aliases)) === count($aliases), 'changedAliases holds an alias more than once');
	$written = json_encode($line, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";
	if (strlen($written) > PFB_CORE_UPDATE_V2_LINE_BYTES && isset($line['failed'])) {
		$short = strlen(json_encode(PFB_CORE_UPDATE_V2_SHORTENED, JSON_THROW_ON_ERROR));
		$line['failed'] = array_map(static fn (array $failure): array =>
			strlen(json_encode($failure['message'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)) > $short
				? array_replace($failure, ['message' => PFB_CORE_UPDATE_V2_SHORTENED]) : $failure, $line['failed']);
		$written = json_encode($line, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";
	}
	// a defence only: a report within the bounds above always fits
	$refuse(strlen($written) <= PFB_CORE_UPDATE_V2_LINE_BYTES,
		'the report does not fit one result line of ' . PFB_CORE_UPDATE_V2_LINE_BYTES . ' bytes, even with its failure messages shortened');
	return $written;
}

// issue #5990: an Update uses the settings it read at its start until it ends. The settings read answers what the Outpost apply
// takes of them (platform.applySettings), and Core hands it back in the apply's request. No secret and no list text is among them.
// The apply runs as root and Core does not, so the settings carry a proof, made with root's key, that they are the export's.
const PFB_UPDATE_SETTINGS_KEYS = [
	'gen/enable_cb', 'gen/pfb_agg_types', 'gen/pfb_alias_delta_mode', 'gen/pfb_alias_delta_batch', 'gen/pfb_metrics_export', 'dns/pfb_dns',
	'dns/pfb_dns_mode', 'dns/pfb_dns_interface',
	'ip/inbound_deny_action', 'ip/outbound_deny_action', 'ip/enable_float', 'ip/fw_self_outbound', 'ip/pass_order', 'ip/enable_log',
	'ip/autorule_suffix', 'ip/killstates', 'ip/ip_placeholder', 'ip/inbound_interface', 'ip/outbound_interface',
	'ip/enable_dup', 'ip/enable_agg', 'rep/enable_rep', 'rep/enable_pdup', 'rep/enable_dedup',
	'dnsbl/pfb_dnsbl', 'dnsbl/action', 'dnsbl/aliaslog',
	'dnsbl/dnsbl_redir', 'dnsbl/dnsbl_redir_int', 'dnsbl/dnsbl_redir_exclude', 'dnsbl/dnsbl_dot_block', 'dnsbl/dnsbl_dot_block_int',
	'dnsbl/dnsbl_dot_block_exclude', 'dnsbl/dnsbl_dot_block_action', 'dnsbl/dnsbl_dot_block_floating',
	'dnsbl/autoproto_in', 'dnsbl/autonot_in', 'dnsbl/autoaddrnot_in', 'dnsbl/agateway_in', 'dnsbl/autoports_in', 'dnsbl/aliasports_in',
	'dnsbl/autoaddr_in', 'dnsbl/aliasaddr_in', 'dnsbl/autoproto_out', 'dnsbl/autonot_out', 'dnsbl/autoaddrnot_out', 'dnsbl/agateway_out',
	'dnsbl/autoports_out', 'dnsbl/aliasports_out', 'dnsbl/autoaddr_out', 'dnsbl/aliasaddr_out',
];

/**
 * The settings of config.xml, as loaded, that the Outpost apply uses: one string of base64 characters. A group keeps whether it
 * has a custom list and which rows have a URL, not what they are; one that is off keeps its place alone.
 * The raw stored values, which PfbConfig does not give: the apply reads them through PfbConfig once they are back in place.
 */
function pfb_update_settings_export(): string
{
	global $pfb;
	$settings = [];	// config path => stored value, NULL for none
	foreach (PFB_UPDATE_SETTINGS_KEYS as $key) {
		[$section, $name] = explode('/', $key);
		$settings[PFB_SECTIONS[$section] . "/{$name}"] = config_get_path(PFB_SECTIONS[$section] . "/{$name}");
	}
	foreach (array_keys($pfb['continents']) as $continent) {
		$path = 'installedpackages/pfblockerng' . strtolower(str_replace(' ', '', $continent)) . '/config';
		$settings[$path] = config_get_path($path);
	}
	foreach (['pfblockernglistsv4', 'pfblockernglistsv6'] as $type) {
		$path = "installedpackages/{$type}/config";
		$groups = config_get_path($path);
		foreach (is_array($groups) ? $groups : [] as $i => $group) {
			if (!is_array($group) || ($group['action'] ?? '') === 'Disabled') {
				$groups[$i] = ['action' => 'Disabled'];
				continue;
			}
			unset($groups[$i]['description']);	// free text of any length, which the apply does not use
			if (!empty($group['custom'])) {
				$groups[$i]['custom'] = 'set';
			}
			foreach (is_array($group['row'] ?? NULL) ? $group['row'] : [] as $j => $row) {
				$row = array_intersect_key((array) $row, ['url' => 0, 'state' => 0, 'header' => 0]);
				$groups[$i]['row'][$j] = empty($row['url']) ? $row : ['url' => 'set'] + $row;
			}
		}
		$settings[$path] = $groups;
	}
	$packed = (string) gzdeflate(json_encode($settings, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE));
	return base64_encode(hash_hmac('sha256', $packed, pfb_core_revision_key(), TRUE) . $packed);
}

/**
 * What pfb_update_settings_export() wrote, config path => stored value.
 *
 * @throws UnexpectedValueException when $settings is anything else
 */
function pfb_update_settings_import(string $settings): array
{
	$signed = (string) base64_decode($settings, TRUE);
	$packed = substr($signed, 32);
	if (!hash_equals(hash_hmac('sha256', $packed, pfb_core_revision_key(), TRUE), substr($signed, 0, 32))) {
		throw new UnexpectedValueException('the settings of the Update are not the ones its settings read answered');
	}
	return json_decode((string) gzinflate($packed), TRUE, 512, JSON_THROW_ON_ERROR);
}

/**
 * What $read returns with the settings of the Update's start ($pfb['update_settings']) in place of config.xml's; without them, as in
 * the disable pass, config.xml's are used. $read must neither load nor write config.xml: it would drop them, or store them over what
 * the user saved meanwhile.
 */
function pfb_update_settings_with(callable $read): mixed
{
	global $pfb;
	$put = static function (string $path, mixed $value): void {
		$value === NULL ? config_del_path($path) : config_set_path($path, $value);
	};
	$now = [];
	foreach ($pfb['update_settings'] ?? [] as $path => $value) {
		if (($current = config_get_path($path)) !== $value) {
			$now[$path] = $current;
			$put($path, $value);
		}
	}
	try {
		return $read();
	} finally {
		foreach ($now as $path => $value) {
			$put($path, $value);
		}
	}
}

/** Set what pfb_global() took from config.xml, of what the apply decides by, to the Update's start: run in pfb_update_settings_with(). */
function pfb_update_settings_globals(): void
{
	global $pfb;
	if (isset($pfb['update_settings'])) {
		$pfb['enable'] = PfbConfig::read('gen/enable_cb');
		$pfb['pfb_dns'] = PfbConfig::read('dns/pfb_dns');
		$pfb['dnsbl'] = PfbConfig::read('dnsbl/pfb_dnsbl');
		$pfb['agg_types'] = pfb_agg_types(PfbConfig::read('gen/pfb_agg_types'));
		$pfb['dnsblconfig'] = PfbConfig::readSection(PFB_SECTIONS['dnsbl']);
	}
}

// issue #4037 (slice 8e): the Outpost apply of a version 2 request. Contract: docs/misc/core-api-protocol.md, "Update command,
// version 2"; behaviour: OutpostApplyTest.
const PFB_OUTPOST_CATALOG_FILE = 'pfb_geo_catalog.jsonl';	// the geo-catalog's mirror, in the driver's folder
const PFB_OUTPOST_WORK_DIR = 'outpost_apply';	// the version 2 apply's delta parts and batch files, in the driver's folder
const PFB_OUTPOST_ISSUES_FILE = 'pfb_outpost_issues.json';	// the ledger entries the apply opened for Core's issues

/** Serve a version 2 request: validated whole (exit 2, nothing runs and no result is written when it is refused), then applied. */
function pfb_outpost_apply_serve(string $stdin, string $resultPath, array $seams = []): int
{
	try {
		$request = pfb_core_update_v2_request($stdin);
	} catch (InvalidArgumentException $e) {
		pfb_logger("\nCore Update request refused: {$e->getMessage()}\n", 2);
		return 2;
	}
	$out = @fopen($resultPath, 'wb');
	if ($out === FALSE) {
		pfb_logger("\nCore Update: the result file {$resultPath} cannot be opened\n", 2);
		return 1;
	}
	try {
		return pfb_outpost_apply($request, $out, NULL, $seams);
	} catch (Throwable $e) {
		pfb_logger("\nOutpost apply failed: {$e->getMessage()}\n", 2);
		return 1;
	} finally {
		fclose($out);
	}
}

/** Write one version 2 result line to $out; FALSE when it is refused or not written whole. */
function pfb_outpost_report($out, array $report): bool
{
	try {
		$line = pfb_core_update_v2_result($report);
	} catch (InvalidArgumentException $e) {
		pfb_logger("\nOutpost apply: the result line is refused: {$e->getMessage()}\n", 2);
		return FALSE;
	}
	return fwrite($out, $line) === strlen($line);
}

/**
 * Apply a validated version 2 request (pfb_core_update_v2_request()) under the locks the update pass takes (the scheduler
 * dispatcher lock, then the feed-pass lock as the apply lock), and write its result line to $out. Returns the exit status: 0
 * when everything was applied; PFB_EXIT_LOCKED with no result line when a lock is held, the Core API does not serve a resource
 * or, for a scheduled request, the cron-disable sentinel stops scheduled work; 1 when a resource failed, the filter reload was
 * not launched, the DNSBL accounting failed or the line could not be written. The apply trigger clears the due-ledger flag first. A failed apply (exit 1, an apply
 * that throws included) marks nothing pending and sets no due flag: Core saw the failure and owes the apply (issue #4598). A
 * deferral (exit 75) adds no pending mark. Core retries a deferred scheduled or retry Update at its next quarter hour (a deferred Update records only the
 * times of its checks, so its occurrences stay pending), and does not retry a manual one or the apply trigger: a deferral sets the due flag for a manual
 * Update, and for the apply trigger only when it cleared the flag, so Core's quarter hour starts the apply (issue #4599). The
 * install lifecycle record the request carries is dropped only once the apply succeeded (pfb_resync_lifecycle_carried()).
 *
 * @param resource $out
 * @param array<string, callable> $seams test seams, each replacing a step that reaches the host: `dns` (pfb_apply_dns()),
 *   `unbound` (pfb_update_unbound()), `fetch` (pfb_outpost_fetch()) and `report` (the last result line, pfb_outpost_report())
 */
function pfb_outpost_apply(array $request, $out, ?string $socket = NULL, array $seams = []): int
{
	global $pfb;
	$started = time();
	if ($request['trigger'] === 'scheduled' && pfb_cron_disabled()) {
		pfb_logger("\n Outpost apply: the scheduled Update is skipped: " . pfb_cron_disable_path() . " disables scheduled work.\n", 1);
		return PFB_EXIT_LOCKED;
	}
	$dispatch_owner = !isset($GLOBALS['pfb_schedule_dispatch_lock']) || !is_resource($GLOBALS['pfb_schedule_dispatch_lock']);
	$owner = !isset($GLOBALS['pfb_feed_pass_lock']);
	$contended = FALSE;
	if (!pfb_schedule_dispatch_begin(0.1, $contended)) {
		pfb_logger($contended ? "\n Outpost apply deferred: another process holds the scheduler dispatcher lock.\n"
			: "\n Outpost apply failed: the scheduler dispatcher lock could not be acquired.\n", 1);
		return $contended ? PFB_EXIT_LOCKED : 1;
	}
	if (!pfb_feed_pass_begin('apply', $contended)) {
		if ($dispatch_owner) {
			pfb_schedule_dispatch_release();
		}
		pfb_logger($contended ? "\n Outpost apply deferred: another process holds the apply lock.\n"
			: "\n Outpost apply failed: the apply lock could not be acquired.\n", 1);
		return $contended ? PFB_EXIT_LOCKED : 1;
	}
	$status = 1;	// what an apply that throws ends with
	$cleared = FALSE;	// the apply trigger found the due flag set and cleared it
	// the metrics export's update-pass timing, for an Update with feed work (the update pass skipped a settings save's), with
	// its end on every exit
	$timed = FALSE;
	$carried = FALSE;	// the apply is about to run: the lifecycle it carries is dropped once it applied
	try {
		$pfb['update_settings'] = isset($request['settings']) ? pfb_update_settings_import($request['settings']) : NULL;
		pfb_global();
		// what an earlier release left of its IP unlocks, when the install could not put it back without the lock
		pfb_ip_unlock_upgrade_retire();
		$timed = $request['trigger'] !== 'apply' && pfb_pass_status_record('last_start', $started);
		$pfb['save'] = FALSE;
		// first: the mark is written over a bad token, and its issue is filed with Core's wherever they are
		$request['issues'] = [...$request['issues'], ...pfb_outpost_repair_pending_marker()];
		$carried = $request['lifecycle'] !== NULL;
		if ($request['trigger'] === 'apply') {
			$was = pfb_due_ledger_is_pending('cron', $pfb['outpostdir']);
			if (!pfb_core_update_clear_pending_apply()) {
				pfb_logger("\n Pending apply ledger update failed; the apply was not run.\n", 2);
				return $status = 1;
			}
			$cleared = $was;
		}
		return $status = pfb_outpost_apply_run($request, $out, $socket, pfb_apply_enter(), $started, $seams);
	} finally {
		unset($pfb['update_settings']);
		if ($timed) {
			pfb_pass_status_record('last_end', time());
		}
		// issue #4599: a deferred or failed apply runs no post hook, so the next apply carries the recorded install lifecycle again
		if ($carried && $status === 0) {
			pfb_resync_lifecycle_carried($request['lifecycle']);
		}
		// a failure is Core's to retry (issue #4598). Core retries a deferred scheduled or retry Update at its next quarter hour (it records
		// nothing, so its occurrences stay pending), and not a manual one or the apply trigger: those get the due flag, so Core's
		// quarter hour starts the apply. The apply trigger puts the flag back only when it cleared one
		if ($status === PFB_EXIT_LOCKED && ($request['trigger'] === 'manual' || $cleared)) {
			pfb_due_ledger_set_pending('cron', $pfb['outpostdir']);
		}
		// the delta parts and batch files go once the tables have read them: the folder is renamed aside, then removed, so
		// no apply works in a folder part removed (a folder a stopped apply left aside goes first)
		$work = "{$pfb['outpostdir']}/" . PFB_OUTPOST_WORK_DIR;
		pfb_remove_nofollow("{$work}.old");
		if (is_dir($work) && @rename($work, "{$work}.old")) {
			pfb_remove_nofollow("{$work}.old");
		}
		if ($owner) {
			pfb_feed_pass_release();
		}
		if ($dispatch_owner) {
			pfb_schedule_dispatch_release();
		}
	}
}

/**
 * The apply's steps once it holds its locks (pfb_outpost_apply()). Every resource is fetched, its new mirror staged beside the
 * old one, before any mirror changes: a deferral part way through leaves the mirrors, tables and cursors as they were
 * (pfb_apply_enter(), pfb_apply_settings() and pfb_table_limit_apply() have already run, and the last may have raised the table
 * entries limit). Staged mirrors that were not renamed are removed whatever ends the apply. Then the staged mirrors replace the old
 * ones, and the steps run in the update pass's order.
 *
 * @param array<string, callable> $seams see pfb_outpost_apply()
 */
function pfb_outpost_apply_run(array $request, $out, ?string $socket, bool $absorb, int $started, array $seams = []): int
{
	global $pfb;
	$pfb['filter_configure'] = FALSE;
	pfb_aliastables('conf');	// the RAM-disk registrations
	pfb_syslog_logging_register();	// ADR-38: as the update pass did on every run, since a pkg add install leaves it out

	$pfb['dnsbl_publish_failed'] = $pfb['dnsbl_accounting_failed'] = FALSE;	// as the pass starts: set by this apply's accounting only
	$failed = [];
	$fail = static function (string $id, string $stage, string $message) use (&$failed): void {
		$failed[] = ['id' => $id, 'stage' => $stage, 'message' => $message];
		pfb_logger("\n Outpost apply: {$id} is not applied ({$stage}): {$message}\n", 2);
	};
	// the Update's settings decide whether an alias is removed: a group they hold is never torn down
	$held = static fn (string $alias): string => "the Update's settings still hold {$alias}";
	$expected = pfb_update_settings_with(static function (): array {
		pfb_update_settings_globals();
		pfb_apply_settings();	// the rule options the expected aliases are built from
		return pfb_outpost_expected_aliases();
	});
	$cursors = pfb_outpost_cursors_read()['cursors'];
	// issue #4598: a table whose last pfctl operation failed (its ip/<alias>/apply entry is open) is brought to its mirror
	$stuck = pfb_sync_status_read_all($pfb['outpostdir'])['ip'] ?? [];
	$work = "{$pfb['outpostdir']}/" . PFB_OUTPOST_WORK_DIR;
	$applied = $fetched = $removals = $removed = [];
	$catalog = NULL;
	if ($request['scope'] === 'dnsbl') {
		// issue #4564: a dnsbl Update acts on DNSBLIP's sets alone, which its DNSBL build's lists make
		$dnsblip = static fn (array $item): bool => str_starts_with($item['id'], 'ip-set/DNSBLIP/');
		$request['resources'] = array_values(array_filter($request['resources'], $dnsblip));
		$request['removed'] = array_values(array_filter($request['removed'], $dnsblip));
	}
	$limit = pfb_table_limit_apply(array_intersect_key(array_column($request['resources'], 'entries', 'alias'), $expected),
		array_diff_key(array_column($request['removed'], NULL, 'alias'), $expected));
	try {
		foreach ($request['resources'] as $i => $resource) {
			$id = $resource['id'];
			$alias = $resource['alias'] ?? NULL;
			if ($alias === NULL) {
				$mirror = "{$pfb['outpostdir']}/" . PFB_OUTPOST_CATALOG_FILE;
			} else {
				$want = $expected[$alias] ?? NULL;
				$direction = $resource['direction'] ?? NULL;
				if ($direction !== NULL) {
					sort($direction);
				}
				if ($want === NULL) {
					$fail($id, 'apply', "{$alias} is not an alias the configuration holds");
					continue;
				}
				// a set is never loaded behind another action's rule
				if ($want['action'] !== $resource['action'] || $want['direction'] !== $direction) {
					$fail($id, 'apply', "the action or direction of {$alias} is not the one of the Update's settings");
					continue;
				}
				if ($resource['entries'] > $limit) {
					$fail($id, 'apply', "{$resource['entries']} entries exceed the firewall's table entries limit of {$limit}");
					continue;
				}
				$mirror = "{$pfb['aliasdir']}/{$alias}.txt";
			}
			$dir = "{$work}/{$i}";
			if (!is_dir($dir) && !@mkdir($dir, 0700, TRUE)) {
				$fail($id, 'fetch', "{$dir} cannot be created");
				continue;
			}
			$got = ($seams['fetch'] ?? 'pfb_outpost_fetch')($id, $cursors[$id] ?? NULL, $mirror, $dir, $socket, stage: TRUE);
			if (!$got['ok']) {
				// a body that is unavailable once its item answered (the generation is known) is Core not serving, as a call that is
				if ($got['failure'] === 'unreachable' || $got['failure'] === 'core_unavailable'
					|| ($got['failure'] === 'unavailable' && $got['generation'] !== NULL)) {
					pfb_logger("\n Outpost apply deferred: the Core API did not serve {$id}: {$got['error']}\n", 1);
					return PFB_EXIT_LOCKED;
				}
				$fail($id, 'fetch', (string) $got['error']);
				continue;
			}
			if ($got['kind'] === 'not_found') {	// the resource left the configuration (spec section 8.2)
				if ($alias !== NULL) {	// an alias that is not expected failed above
					$fail($id, 'apply', $held($alias));
				} else {
					$removals[$id] = NULL;
				}
				continue;
			}
			$current = pfb_outpost_generation_cmp((string) $got['generation'], $resource['generation']) === 0;
			// applied echoes the request's generation string; the cursor keeps Core's
			$asked = ['id' => $id, 'current' => $current, 'asked' => $resource['generation']];
			if ($got['kind'] === 'unchanged') {
				// unchanged answers the cursor sent, so the mirror is its body: a table a failed operation left behind, or one
				// pf lost, is replaced from it (an empty IP set's, from its placeholder; an empty aggregate is never padded, so
				// its empty table is its set)
				if ($alias !== NULL && (isset($stuck[$alias]['apply'])
					|| ($cursors[$id]['entries'] > 0 || str_starts_with($id, 'ip-set/')) && pfb_pfctl_table_empty($alias))) {
					$fetched[$alias] = $asked + ['kind' => 'unchanged', 'mirror' => $mirror, 'staged' => NULL] + $cursors[$id];
				} elseif ($current) {
					$applied[$id] = $resource['generation'];
				}
			} elseif ($alias === NULL) {
				$catalog = $asked + $got;
			} elseif ($got['entries'] > $limit) {
				@unlink((string) $got['staged']);
				$fail($id, 'apply', "{$got['entries']} entries exceed the firewall's table entries limit of {$limit}");
			} else {
				$fetched[$alias] = $asked + $got;
			}
		}
		foreach ($request['removed'] as $gone) {
			$alias = $gone['alias'] ?? NULL;
			if ($alias !== NULL && isset($expected[$alias])) {
				$fail($gone['id'], 'apply', $held($alias));
				continue;
			}
			$removals[$gone['id']] = $alias;
		}

		// Every resource is fetched: the staged mirrors replace the old ones, each kept until its table is updated
		foreach ($fetched as $alias => $f) {
			if ($f['staged'] === NULL) {
				continue;
			}
			// for pfb_table_last_generation(): what pf held, so not a first load that failed (no cursor, an empty table); one that an
			// interrupted apply left is that
			$old  = "{$f['mirror']}.old";
			$held = is_file($f['mirror']) && (isset($cursors[$f['id']]) || !pfb_pfctl_table_empty($alias));
			if ($held && !is_file($old) && !@link($f['mirror'], $old) || !@rename((string) $f['staged'], $f['mirror'])) {
				@unlink((string) $f['staged']);
				unset($fetched[$alias]);
				$fail($f['id'], 'apply', "{$f['mirror']}: the new mirror cannot replace the old one");
			}
		}
		if ($catalog !== NULL && !@rename((string) $catalog['staged'], $catalog['mirror'])) {
			@unlink((string) $catalog['staged']);
			$fail($catalog['id'], 'apply', "{$catalog['mirror']}: the new mirror cannot replace the old one");
			$catalog = NULL;
		}
	} finally {
		foreach ([...array_column($fetched, 'staged'), $catalog['staged'] ?? NULL] as $staged) {
			if ($staged !== NULL) {
				@unlink((string) $staged);	// a staged mirror that was renamed is gone already
			}
		}
	}

	pfb_outpost_issues($request['issues']);
	pfb_outpost_list_script_notices($request['issues']);
	$report = [];
	$accounting = TRUE;
	if ($request['scope'] !== 'ip') {
		$reconciled = FALSE;
		$hasBody = $request['dnsbl'] !== NULL;	// without a body the apply cannot reconcile the accounting retry marker: the pass does
		if ($hasBody) {
			$reconciled = $accounting = pfb_outpost_dnsbl_stats($request['dnsbl']['groups'], $request['dnsbl']['regexes'] ?? NULL, $request['issues']);
		}
		[$mode, $update, $python] = ($seams['dns'] ?? 'pfb_apply_dns')();
		// as the pass: an accounting retry another process recorded, once this apply's accounting succeeded, reloads the
		// Resolver whatever the DNS step reports; a failed publication or statistics step does not
		$retry = @file_get_contents("{$pfb['dnsbl_file']}.reload") === 'accounting';
		// shortcut: a stored temporary unlock alone does not reload the Resolver (a reload for another reason re-locks it, as the pass does), upgrade when #4036 question 3 decides the unlock handling
		$reload = pfb_dnsbl_reload_needed(!empty($pfb['dnsbl_publish_failed']), $retry && $reconciled, $update, $python, FALSE, FALSE);
		if ($reload) {
			// a failed reload of pfb_reload_unbound() is not observed, as in the pass
			($seams['unbound'] ?? 'pfb_update_unbound')($mode, $update, $python);
			// no RAM-disk archive here: pfB-DNS writes its Core cache on its own poll, so only its stop archives it (#3977)
		}
		if ($retry && $hasBody && empty($pfb['dnsbl_publish_failed']) && ($mode === 'disabled' || ($reconciled && pfb_dnsbl_converged()))) {
			unlink_if_exists("{$pfb['dnsbl_file']}.reload");
		}
		// as the pass: a failed accounting, or an accounting retry that is still recorded, keeps the changes pending
		if (!empty($pfb['dnsbl_accounting_failed']) || ($hasBody && @file_get_contents("{$pfb['dnsbl_file']}.reload") === 'accounting')) {
			$accounting = FALSE;
		}
		$report['dnsblChanged'] = $reload || $update || $python || in_array(TRUE, array_column($request['dnsbl']['groups'] ?? [], 'changed'), TRUE);
	}

	foreach ($removals as $id => $alias) {
		if ($alias !== NULL) {
			// the mirror goes first: a kill that fails fails the removal, and Core's retry kills a table with no mirror (issue #4598)
			unlink_if_exists("{$pfb['aliasdir']}/{$alias}.txt");
			if (pfb_pfctl_table_op($alias, 'kill')['failed']) {
				$fail($id, 'apply', "the table {$alias} could not be removed");
				continue;
			}
		}
		$error = pfb_outpost_cursor_drop($id);
		if ($error !== NULL) {	// the retry finds the table gone, and a kill of no table succeeds
			$fail($id, 'apply', $error);
			continue;
		}
		$removed[] = $id;
	}

	if ($catalog !== NULL) {
		$rendered = pfb_geoip_render_catalog($catalog['mirror'], $pfb['wwwdir']);
		$error = $rendered['error'] ?? pfb_outpost_cursor_advance($catalog['id'], $catalog['generation'], $catalog['digest'], $catalog['entries']);
		if ($error !== NULL) {
			$fail($catalog['id'], 'apply', $error);
		} elseif ($catalog['current']) {
			$applied[$catalog['id']] = $catalog['asked'];
		}
	}

	pfb_update_settings_with('pfb_update_settings_globals');	// the DNS step loaded config.xml's
	// The aliases and rule templates of every expected alias that has a mirror, as the update pass registers them
	$new_aliases = $new_aliases_list = [];
	foreach ($expected as $alias => $want) {
		if (!is_file("{$pfb['aliasdir']}/{$alias}.txt")) {
			continue;
		}
		$new_aliases_list[] = $alias;
		$new_aliases[] = $want['object'];
		if ($want['rule'] !== NULL) {
			pfb_firewall_rule(...$want['rule']);
		}
	}
	pfb_outpost_mirror_sweep($expected, $pfb['aliasdir']);
	$changed = array_values(array_intersect(array_keys($fetched), $new_aliases_list));
	$pfb['remove'] = $removals !== [];
	$refused = [];	// alias => TRUE: pfb_apply_alias_delta_files() did not bring the table to its mirror
	$push = static function (string $alias, string $mode, int $batch) use ($fetched, $cursors, $work, &$refused): void {
		global $pfb;
		$f = $fetched[$alias];	// pfb_apply_objects() pushes only $changed, every one of them fetched
		// a table that leaves or reaches the empty set is replaced, so that its placeholder (issue #4196) is never kept beside
		// members, nor missing
		$force = $f['kind'] !== 'delta' || !isset($cursors[$f['id']]) || (int) $f['entries'] === 0
			|| (int) $cursors[$f['id']]['entries'] === 0 || pfb_pfctl_table_empty($alias);
		$done = pfb_apply_alias_delta_files($pfb['pfctl'], $alias, str_ends_with($alias, '_v6') ? 'ipv6' : 'ipv4', "{$pfb['aliasdir']}/{$alias}.txt",
			(string) ($f['add'] ?? ''), (int) ($f['addEntries'] ?? 0), (string) ($f['remove'] ?? ''), (int) ($f['removeEntries'] ?? 0),
			(int) ($f['entries'] ?? 0), (int) ($cursors[$f['id']]['entries'] ?? 0), $mode, $batch, $force, $work);
		if (!$done['ok']) {
			$refused[$alias] = TRUE;
			pfb_table_last_generation($alias, $f['mirror']);
		} else {
			@unlink("{$f['mirror']}.old");	// now, not after the other tables: an interruption would leave it
		}
	};
	['changedAliases' => $pushed, 'reloadUnknown' => $reload_unknown, 'tableFailed' => $replace_failed]
		= pfb_apply_objects($new_aliases, $new_aliases_list, $changed, $absorb, $push, $request['reload']);
	foreach ($fetched as $f) {
		@unlink("{$f['mirror']}.old");
	}

	// A table is at its mirror once its push or its replace (the path with a rule change) succeeded and no ip/<alias>/apply entry
	// is open: pfctl opens one for every operation that failed, a ledger it cannot write records none, and a push refused before
	// anything was sent opens none
	$open = pfb_sync_status_read_all($pfb['outpostdir'])['ip'] ?? [];
	$table_failed = static fn (string $alias): bool => isset($refused[$alias]) || in_array($alias, $replace_failed, TRUE) || isset($open[$alias]['apply']);
	// issue #4598: a table this apply failed to replace or to remove (no rule uses it) fails its resource, though
	// the resource was unchanged; Core applies it again
	$aliasOf = array_column($request['resources'], 'alias', 'id');
	foreach ($applied as $id => $generation) {
		$alias = $aliasOf[$id] ?? NULL;
		if ($alias !== NULL && (isset($refused[$alias]) || in_array($alias, $replace_failed, TRUE))) {
			unset($applied[$id]);
			$fail($id, 'apply', (string) ($open[$alias]['apply']['message'] ?? "pfctl did not bring {$alias} to its mirror"));
		}
	}
	foreach ($fetched as $alias => $f) {
		if ($table_failed($alias)) {
			$fail($f['id'], 'apply', (string) ($open[$alias]['apply']['message'] ?? "pfctl did not bring {$alias} to its mirror"));
			continue;
		}
		$error = pfb_outpost_cursor_advance($f['id'], $f['generation'], $f['digest'], $f['entries']);
		if ($error !== NULL) {
			$fail($f['id'], 'apply', $error);
		} elseif ($f['current']) {
			$applied[$f['id']] = $f['asked'];
		}
	}

	// "applied" means the pfctl operations succeeded and the reload, when one was needed, was launched (#3813); issue #4598: when
	// it was not, each resource fails, and Core asks for the reload again
	$reloaded = !empty($pfb['filter_configure']);
	if ($reloaded && $reload_unknown) {
		foreach ($applied as $id => $generation) {
			$fail($id, 'apply', 'the firewall reload could not be launched');
		}
		$applied = [];
	}
	$aliases = array_filter([...array_column($request['resources'], 'alias'), ...array_column($request['removed'], 'alias')]);
	// issue #4598: a table outside the request that pfctl failed to replace has no resource to
	// fail; the apply fails, so Core owes it, and its retry replaces the table from its mirror
	$untracked = array_diff([...array_keys($refused), ...$replace_failed], $aliases);
	foreach ($untracked as $alias) {
		pfb_logger("\n Outpost apply: {$alias}, outside the request, was not brought to its mirror\n", 2);
	}
	$report += [
		'applied'        => $applied,
		'removed'        => $removed,
		'changedAliases' => array_values(array_intersect(array_filter(array_unique($pushed), static fn (string $alias): bool => !$table_failed($alias)), $aliases)),
		'ipChanged'      => $reloaded,
		'failed'         => $failed,
	];
	if ($reloaded) {
		$report['reloadLaunched'] = !$reload_unknown;
	}
	$written = ($seams['report'] ?? 'pfb_outpost_report')($out, $report);
	// every failure is the settlement's reason, so none clears the due flag; a settlement that cannot clear it fails the apply
	$settled = pfb_apply_settle(!$accounting, $reload_unknown, $request['pendingToken'], $started, match (TRUE) {
		!$written      => 'the result line could not be written; pending changes kept',
		$reload_unknown => 'firewall reload not confirmed; pending changes kept',
		$failed !== [] => 'a resource was not applied; pending changes kept',
		$untracked !== [] => 'a table outside the request was not applied; pending changes kept',
		default        => NULL,
	}, $request['scope'] === 'both'
		// not a change marked after Core read the settings, nor one a Reload may not have built, for which it hands no token (issue #5831)
		&& (!pfb_pending_changes() || $request['pendingToken'] === @file_get_contents(pfb_pending_changes_marker())));
	return !$settled || !$written || $failed !== [] || $untracked !== [] || $reload_unknown || !$accounting ? 1 : 0;
}

const PFB_TABLE_LIMIT_DEFAULT = 2000000;	// pf's table entries limit pfBlockerNG starts from, and the least its ceiling can be

/**
 * Issue #5290: the table entries limit after $current for tables that need $needed entries, and its ceiling: the entries of 164 bytes that fit in
 * 40 % of the memory. Only pfSense's 400000, 2000000 and $own (the number pfBlockerNG set itself, or pf's own limit when the setting
 * is empty) are changed, to 2000000 at least. A filter reload fills a copy of every table, so a need of more than half of that raises
 * it further, to three times the need: the next raise comes only after the tables grew by half. It is never lowered. PURE.
 *
 * @return array{limit: int, ceiling: int}
 */
function pfb_table_limit_plan(int $current, int $own, int $needed, int $physmem): array
{
	$limit = $current;
	$ceiling = max(PFB_TABLE_LIMIT_DEFAULT, (int) ($physmem * 0.4 / 164));
	if (in_array($current, [400000, PFB_TABLE_LIMIT_DEFAULT, $own], TRUE)) {
		$limit = max($current, PFB_TABLE_LIMIT_DEFAULT);
		if ($needed > $limit / 2) {
			$limit = max($limit, min($ceiling, $needed * 3));
		}
	}
	return ['limit' => $limit, 'ceiling' => $ceiling];
}

/**
 * Raise the table entries limit where pfb_table_limit_plan() says so, before an apply loads its tables, and raise or close the notices
 * about it. Returns the limit in force. pf comes first and on its own, as tables are loaded before a filter reload, or without one;
 * when it refuses, nothing else changes and the next apply tries again. A raise that the tables needed is said once, and only the
 * newest stands. The shortage notice (issue #5240) stands while the tables need more than half of the limit or the ceiling, the lower
 * one, and keeps its numbers until the limit changes, the need passes half of the ceiling or pf refuses a raise. A listing that fails
 * changes nothing, and with pfBlockerNG off there is nothing to make room for.
 *
 * @param array<string, int> $wanted the entries of the tables this apply brings to a set, alias => entries
 * @param array<string, mixed> $gone the tables it removes, by alias
 */
function pfb_table_limit_apply(array $wanted, array $gone): int
{
	global $g, $pfb;
	$setting = (int) config_get_path('system/maximumtableentries');
	$old = $setting ?: ((int) pfsense_current_table_entries_size() ?: PFB_TABLE_LIMIT_DEFAULT);	// no setting: pf has its own default
	if ($pfb['enable'] !== PfbToggle::On) {	// this apply removes its aliases and rules, and the filter reload their tables
		pfb_core_dns_notice('', 'pfBlockerNG table entries limit');
		return $old;
	}
	$tables = pfb_pfctl_tables_parse(pfb_pfctl_tables_raw('', $rc));	// every table, pfSense's and CrowdSec's too: they share the limit
	if ($rc !== 0) {
		return $old;
	}
	$needed = array_sum(array_replace(array_map(static fn (array $table): int => $table['addresses'], array_diff_key($tables, $gone)), $wanted));
	['limit' => $limit, 'ceiling' => $ceiling] = pfb_table_limit_plan($old, $setting ? (int) PfbConfig::read('apply/pfb_table_limit') : $old, $needed,
		(int) get_single_sysctl('hw.physmem'));
	$url = '/system_advanced_firewall.php';
	$refused = '';
	if ($limit !== $setting) {
		// even with -m, pfctl resets keepcounters, the syncookies and, from FreeBSD 15 on, `set skip` when the text it loads does not name them
		exec("{ grep -E '^set (keepcounters|skip|syncookies)' " . escapeshellarg("{$g['tmp_path']}/rules.debug") .
			" 2>/dev/null; echo 'set limit table-entries {$limit}'; } | " . escapeshellarg($pfb['pfctl']) . ' -m -O -f - 2>&1', $out, $rc);
		if ($rc !== 0) {
			pfb_logger("\npf refused the table entries limit {$limit}: " . implode(' ', $out) . "\n", 2);
			$limit = $old;
			$refused = " pf refused when pfBlockerNG raised it itself; pfBlockerNG's log has the reason.";
		} else {
			// pf refuses one request with more entries than this; pfSense sets it from config.xml at boot
			if ((int) get_single_sysctl('net.pf.request_maxcount') < $limit && !set_single_sysctl('net.pf.request_maxcount', (string) $limit)) {
				pfb_logger("\nnet.pf.request_maxcount could not be set to {$limit}\n", 2);
			}
			// Reload config.xml to get any recent changes: the write below stores the whole file
			config_read_file(FALSE, TRUE);
			config_set_path('system/maximumtableentries', (string) $limit);
			PfbConfig::writeSystem('apply/pfb_table_limit', (string) $limit);
			if (in_array(write_config('pfBlockerNG: save max Firewall table entries limit', FALSE), [FALSE, -1], TRUE)) {
				pfb_logger("\npf's table entries limit is now {$limit}, but config.xml could not be saved: a filter reload can set the old one again\n", 2);
			} else {
				pfb_logger("\n Firewall Maximum Table Entries is now {$limit}\n", 1);
				if ($limit > $old && $needed > $old / 2) {	// an empty setting can take over the limit pf has
					$id = 'pfBlockerNG table entries limit raised';
					pfb_core_dns_notice('', $id);	// closes the one of an earlier raise
					pfb_dns_proxy_notify($id, "pfBlockerNG raised Firewall Maximum Table Entries from {$old} to {$limit}. " .
						"The firewall's tables need {$needed} entries, and a filter reload needs room for every table twice.", $url);
				}
			}
		}
	}

	$near = $needed > min($limit, $ceiling) / 2;
	$critical = $needed > $ceiling / 2;
	$numbers = "and the limit is {$limit}. " . ($critical ? "pfBlockerNG plans for at most {$ceiling} entries on this firewall. " : '') .
		'A filter reload needs room for every table twice, so it can fail' . ($critical ? ', and' : ' when');
	$raise = 'Raise Firewall Maximum Table Entries in System > Advanced > Firewall & NAT to ' . min($needed * 3, $ceiling);
	$id = 'pfBlockerNG table entries limit';
	foreach (get_notices() ?: [] as $key => $row) {
		if (($row['id'] ?? NULL) === $id) {
			$text = (string) ($row['notice'] ?? '');
			if ($near && str_contains($text, $numbers) && str_contains($text, htmlentities($refused))) {
				return $limit;
			}
			close_notice($key);
		}
	}
	if ($critical) {
		pfb_dns_proxy_notify($id, "Critical: the firewall's tables need {$needed} entries, {$numbers} a table that does not fit keeps the entries it had. " .
			($limit < $ceiling ? "{$raise}, and use fewer or smaller lists or add memory." : 'Use fewer or smaller lists, or add memory.') . $refused, $url);
	} elseif ($near) {
		pfb_dns_proxy_notify($id, "The firewall's tables need {$needed} entries, {$numbers} the tables need more than half of the limit. " .
			"{$raise} or more, or use fewer or smaller lists.{$refused}", $url);
	}
	return $limit;
}

/**
 * Deletes from $aliasdir every mirror no expected alias names (issue #3977, owner 2026-11-29): a pfB_<name>.txt, with an
 * aggregate's .txt.members and .txt.tmp and a kept .txt.old, of an alias the configuration no longer holds. pfSense's delayed rc.update_urltables
 * writes back the mirror of an alias an apply has just removed, which the update pass's teardown deleted on its next run.
 * Only pfBlockerNG's names go, and only from an apply that knows the expected aliases.
 *
 * @param array<string, mixed> $expected pfb_outpost_expected_aliases()
 */
function pfb_outpost_mirror_sweep(array $expected, string $aliasdir): void
{
	foreach (glob("{$aliasdir}/pfB_*.txt{,.members,.tmp,.old}", GLOB_BRACE) ?: [] as $file) {
		if (!isset($expected[(string) preg_replace('/\.txt(?:\.members|\.tmp|\.old)?$/D', '', basename($file))])) {
			unlink_if_exists($file);
		}
	}
}

/**
 * The aliases the settings expect (config.xml's, or in pfb_update_settings_with() those of the Update's start), in the order the update pass registers them (continents, IP groups with the
 * DNSBL IP group, aggregates): alias => its request action and sorted direction, its alias object, and the arguments of its
 * pfb_firewall_rule() (NULL for an aggregate, which has no rule). An enabled group whose alias the pass would skip is not one.
 *
 * @return array<string, array{action: string, direction: ?list<string>, object: array<string, string>, rule: ?list<mixed>}>
 */
function pfb_outpost_expected_aliases(): array
{
	global $pfb, $pfbarr;
	if ($pfb['enable'] !== PfbToggle::On) {
		return [];
	}
	$expected = [];
	// $vtype NULL: an aggregate, which has no rule (ADR-11)
	$add = static function (string $alias, string $action, ?string $vtype, string $descr, mixed $log) use (&$expected): void {
		global $pfb, $pfbarr;
		[$verb, $way] = explode('_', $action, 2) + [1 => ''];
		$expected[$alias] = [
			'action'    => $verb === 'Alias' ? 'alias_only' : strtolower($verb),
			'direction' => ['Inbound' => ['ingress'], 'Outbound' => ['egress'], 'Both' => ['egress', 'ingress']][$way] ?? NULL,
			'object'    => ['name' => $alias, 'url' => "{$pfb['weblocal']}?pfb={$alias}", 'updatefreq' => '32', 'address' => '',
				'descr' => $descr, 'type' => 'urltable', 'detail' => 'DO NOT EDIT THIS ALIAS'],
			'rule'      => $vtype === NULL ? NULL : [$action, $alias, $vtype, $log, $pfbarr['agateway_in'], $pfbarr['agateway_out'],
				$pfbarr['aaddrnot_in'], $pfbarr['aaddr_in'], $pfbarr['aports_in'], $pfbarr['aproto_in'], $pfbarr['anot_in'],
				$pfbarr['aaddrnot_out'], $pfbarr['aaddr_out'], $pfbarr['aports_out'], $pfbarr['aproto_out'], $pfbarr['anot_out']],
		];
	};

	foreach ($pfb['continents'] as $continent => $pfb_alias) {
		$cont_key = 'pfblockerng' . strtolower(str_replace(' ', '', $continent));
		$cc = config_get_path("installedpackages/{$cont_key}/config/0");
		if (!is_array($cc) || !pfb_group_action_valid($cc['action'] ?? NULL, 'geoip') || $cc['action'] === 'Disabled') {
			continue;
		}
		$urlvalue = '';	// as the pass builds it, the IPv6 alias's value names the IPv4 countries too
		foreach (['countries4' => '_v4', 'countries6' => '_v6'] as $c_type => $vtype) {
			if (empty($cc[$c_type])) {
				continue;
			}
			pfb_determine_list_detail($cc['action'], "{$pfb_alias}{$vtype}", $cont_key, '0');
			foreach (explode(',', $cc[$c_type]) as $iso) {
				$urlvalue .= "{$iso},";
			}
			$add("{$pfb_alias}{$vtype}", $cc['action'], $vtype, "pfBlockerNG {$pfbarr['descr']} GeoIP Alias [ {$urlvalue} ]", $cc['aliaslog'] ?? NULL);
		}
	}

	foreach (['pfblockernglistsv4' => '_v4', 'pfblockernglistsv6' => '_v6'] as $ip_type => $vtype) {
		$lists = config_get_path("installedpackages/{$ip_type}/config", []);
		$lists = is_array($lists) ? $lists : [];
		if (pfb_dnsbl_active() && pfb_group_action_valid($pfb['dnsbl_ip'] ?? NULL, 'ipv4') && $pfb['dnsbl_ip'] != 'Disabled') {
			$lists[] = ['aliasname' => 'DNSBLIP', 'vtype' => $vtype, 'key' => 0, 'dnsblip' => '', 'action' => $pfb['dnsbl_ip'],
				'aliaslog' => $pfb['dnsblconfig']['aliaslog'] ?? NULL,
				'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => "{$pfb['dbdir']}/DNSBLIP{$vtype}.txt", 'header' => 'DNSBLIP']]];
		}
		foreach ($lists as $key => $list) {
			if (!is_array($list) || !pfb_group_action_valid($list['action'] ?? NULL, 'ipv4') || $list['action'] === 'Disabled') {
				continue;
			}
			$alias = "pfB_{$list['aliasname']}{$vtype}";
			// As configuredGroups() in ipsets.go: a feed that is on, in any row, or a custom list makes the group
			if (empty(pfb_filter($alias, PFB_FILTER_WORD, 'Outpost apply')) || (!pfb_schedule_group_active_rows($list['row'] ?? NULL) && empty($list['custom']))) {
				continue;
			}
			pfb_determine_list_detail($list['action'], '', isset($list['dnsblip']) ? 'pfblockerngdnsblsettings' : $ip_type, $list['key'] ?? $key);
			$urlvalue = '';
			foreach ($list['row'] ?? [] as $row) {
				if (!empty($row['url']) && $row['state'] != 'Disabled' && !pfb_reserved_header_skip_active(isset($list['dnsblip']), $row['header'] ?? '')
					&& !empty(pfb_filter("{$row['header']}{$vtype}", PFB_FILTER_WORD, 'Outpost apply'))) {
					$urlvalue .= "{$row['header']}{$vtype},";
				}
			}
			if (!empty($list['custom'])) {
				$urlvalue .= "{$list['aliasname']}_custom{$vtype},";
			}
			$adescr = "pfBlockerNG {$pfbarr['descr']} Alias" . (($list['stateremoval'] ?? '') == 'disabled' ? ' [s]' : '');
			$add($alias, $list['action'], $vtype, "{$adescr} [ {$urlvalue} ]", $list['aliaslog'] ?? NULL);
		}
	}

	foreach (PFB_AGGREGATE_TYPES as $type) {
		if (!in_array($type, is_array($pfb['agg_types'] ?? NULL) ? $pfb['agg_types'] : [], TRUE)) {
			continue;
		}
		foreach (['v4', 'v6'] as $family) {
			$add("pfB_{$type}_Aggregated_{$family}", 'Alias', NULL, "pfBlockerNG {$type} Aggregated Alias [ {$family} ]", NULL);
		}
	}
	return $expected;
}

/**
 * Issue #4263 (owner, 2026-11-23): a pending marker whose token the apply does not take (pfb_pending_token_valid()) would make
 * every apply refuse its request. Its token is discarded: the marker is rewritten with a fresh mark (pfb_mark_pending_changes()),
 * so what was pending stays pending until an apply settles the new mark, and a save writing meanwhile writes a valid mark too,
 * so none is lost. The issue is returned for the status page, where its entry stays until the next apply (pfb_outpost_issues()
 * closes what a request no longer names; the notice stays). An empty marker is a mark to version, not a bad token.
 *
 * @return list<array{resource: string, stage: string, code: string, message: string}>
 */
function pfb_outpost_repair_pending_marker(): array
{
	$marker = pfb_pending_changes_marker();
	$held = @file_get_contents($marker);
	if (!is_string($held) || $held === '' || pfb_pending_token_valid($held) || $held === @file_get_contents("{$marker}.applied")) {
		return [];	// a mark, a mark to version, or a bad token already settled: nothing pending to repair
	}
	pfb_mark_pending_changes();
	return [['resource' => 'pending-marker', 'stage' => 'apply', 'code' => 'pending_token_invalid',
		'message' => 'the pending-changes marker held a token that is not 1 to 64 printable ASCII characters; it was replaced by a new mark']];
}

/**
 * File Core's issues: each one an ADR-61 ledger entry of its stage, `core` for Core's stage `apply` (facility dnsbl for a DNSBL
 * feed or resource, else ip, item its resource), which holds every issue of that stage, and, the first time an issue's code
 * appears for it, a notice; a credential set that feeds wait for (issue #4983) has one notice. An entry this apply opened that the request no longer names is closed. The messages are already
 * bounded text (pfb_core_update_v2_message()).
 *
 * @param list<array{resource: string, stage: string, code: string, message: string, credential?: array{set: string, fields: list<string>}}> $issues
 */
function pfb_outpost_issues(array $issues): void
{
	global $pfb;
	$path = "{$pfb['outpostdir']}/" . PFB_OUTPOST_ISSUES_FILE;
	$before = is_file($path) && !is_link($path) ? json_decode((string) @file_get_contents($path, FALSE, NULL, 0, 4194304), TRUE) : NULL;
	$before = is_array($before) ? $before : [];
	$now = [];
	$open = [];	// each status entry the request names: facility|stage|resource => [facility, resource, stage, messages]
	$missing = [];	// issue #4983: each credential set's fields without a usable value, whichever feeds wait for them
	foreach (array_column($issues, 'credential') as $credential) {
		$missing[$credential['set']] = array_unique([...$missing[$credential['set']] ?? [], ...$credential['fields']]);
	}
	foreach ($issues as $issue) {
		// a Blacklist category's feed (feed/blacklist:<provider>:<category>) and a DNSBL group's custom list
		// (feed/custom:dnsbl:<group>) are DNSBL feeds
		$facility = str_starts_with($issue['resource'], 'dnsbl/') || str_starts_with($issue['resource'], 'feed/dnsbl:')
			|| str_starts_with($issue['resource'], 'feed/blacklist:') || str_starts_with($issue['resource'], 'feed/custom:dnsbl:')
			? 'dnsbl' : 'ip';
		// an open ip or dnsbl apply entry is a table's or the Resolver's, which an apply closes: Core's is neither
		$stage = $issue['stage'] === 'apply' ? 'core' : $issue['stage'];
		// one status entry per stage of a resource holds each of its issues; each issue code has its own notice
		$entry = "{$facility}|{$stage}|{$issue['resource']}";
		$open[$entry] ??= [$facility, $issue['resource'], $stage, []];
		$open[$entry][3][] = "{$issue['code']}: {$issue['message']}";
		$key = "{$entry}|{$issue['code']}";
		$set = $issue['credential']['set'] ?? NULL;
		if ($set !== NULL) {
			$fields = $missing[$set];
			sort($fields);
			$memo = "{$issue['code']} {$set}";
			// one notice for a set, and another for a field not named yet: an Update of fewer feeds names fewer fields
			$known = $now[$memo]['fields'] ?? $before[$memo]['fields'] ?? [];
			$named = $fields === [] ? [''] : $fields;	// '' is the set itself
			if (array_diff($named, $known) !== []) {
				file_notice('pfBlockerNG', pfb_credential_missing_notice($set, $fields), 'pfBlockerNG', pfb_credential_set_url($fields === [] ? '' : $set), 2);
			}
			$now[$memo] = ['fields' => array_values(array_unique([...$known, ...$named]))];	// not a status entry: nothing to close
		// a refused list script has its own notice, raised for every Update by pfb_outpost_list_script_notices()
		} elseif (!isset($before[$key]) && !isset($now[$key]) && $issue['code'] !== 'list_script_refused') {
			file_notice('pfBlockerNG', "pfBlockerNG Update [ {$issue['resource']} ] {$issue['stage']} {$issue['code']}: {$issue['message']}",
				'pfBlockerNG', '/pfblockerng/pfblockerng_log.php', 2);
		}
		$now[$key] = [$facility, $issue['resource'], $stage];
	}
	foreach ($open as [$facility, $item, $stage, $messages]) {
		pfb_sync_status_open($facility, $item, $stage, implode('; ', array_unique($messages)), $pfb['outpostdir']);
	}
	// an entry is closed once no issue the request names holds it (an earlier ledger's keys carry no issue code)
	foreach ($before as $key => $entry) {
		if (!isset($now[$key]) && is_array($entry) && count($entry) === 3 && array_is_list($entry)
			&& in_array($entry[0], ['ip', 'dnsbl'], TRUE) && is_string($entry[1]) && is_string($entry[2])
			&& !isset($open["{$entry[0]}|{$entry[2]}|{$entry[1]}"])) {
			pfb_sync_status_close($entry[0], $entry[1], $entry[2], $pfb['outpostdir']);
		}
	}
	$json = json_encode($now, JSON_UNESCAPED_SLASHES);
	if ($json === FALSE || @file_put_contents("{$path}.tmp", $json, LOCK_EX) === FALSE || !@rename("{$path}.tmp", $path)) {
		@unlink("{$path}.tmp");
		pfb_logger("\n Outpost apply: {$path} cannot be written; the issues filed are not remembered.\n", 2);
	}
}

/**
 * Raises a notice for each list script Core's Update refused as one the Groups editor does not offer for its group type and
 * slot (issue code list_script_refused), linked to that type's Groups tab. The notice is not local-only, so pfSense's
 * file_notice() also sends it through the box's notification channels. Core names each group and script once per Update,
 * and the apply calls this once per Update it runs, past every deferral, so the user hears of it once per Update (owner
 * decision), not once per feed.
 *
 * @param list<array{resource: string, stage: string, code: string, message: string}> $issues
 */
function pfb_outpost_list_script_notices(array $issues): void
{
	foreach ($issues as $issue) {
		if (($issue['code'] ?? '') !== 'list_script_refused') {
			continue;
		}
		// Core names a feed by its group's set (ip-set/<group>/<family>) or by its id (feed/[custom:]<kind>:<name>), as the
		// widget reads them
		$resource = (string) ($issue['resource'] ?? '');
		$type = preg_match('#^ip-set/\w+/(ipv4|ipv6)$#D', $resource, $m) || preg_match('#^feed/(?:custom:)?(ipv4|ipv6|dnsbl):#', $resource, $m)
			? $m[1] : 'ipv4';
		file_notice('pfBlockerNG List Script', "pfBlockerNG: group {$issue['message']}. Choose another script for the feed in the group's settings, or none.",
			'pfBlockerNG', "/pfblockerng/pfblockerng_category.php?type={$type}", 2);
	}
}

/**
 * The built-in DNSBL groups the settings turn on, each with its statistics count: IDN (All mode) or the homoglyph pair
 * (Confusable mode) as symbolic markers, TLD Allow as its TLD count, Regex as $regexes, the count of
 * the snapshot this Update wrote, the policies' included (issue #5667), else of the one the decider serves, else the configured
 * list's. Each enabled Group Policy in the snapshot adds its own: its IDN mode, its TLDs and its Deny rules, an entry that several have once
 * (issue #5821). Core reports each policy that it left out of the snapshot in $issues.
 * Upstream is never on: nothing detects upstream blocks until #4346 (#4303 removed the observer).
 *
 * @param list<array<string, mixed>> $issues the apply request's
 * @return array<string, int>
 */
function pfb_outpost_dnsbl_builtin_rows(?int $regexes = NULL, array $issues = []): array
{
	global $pfb;
	$rows = [];
	if ($pfb['dnsbl_idn'] === PfbIdnMode::All) {
		$rows['DNSBL_IDN'] = 1;
	} elseif ($pfb['dnsbl_idn'] === PfbIdnMode::Confusable) {
		$rows['DNSBL_Homoglyph'] = 1;
		$rows['DNSBL_Homoglyph_Suspect'] = 1;
	}
	$tlds = $denied = [];
	if ($pfb['dnsbl_tld_allow'] === PfbToggle::On) {
		$rows['DNSBL_TLD_Allow'] = 0;
		foreach (['gtld', 'cctld', 'itld', 'bgtld'] as $bucket) {
			// the page adds the firewall's own TLD as typed, or empty
			$tlds = [...$tlds, ...array_filter(explode(',', strtolower((string) ($pfb['dnsblconfig']["tld_allow_{$bucket}"] ?? ''))))];
		}
	}
	// the decider's is what Core reports it loaded (GetDNSStatus, issue #4459): the previous snapshot's, until this Update ends
	$admitted = $regexes ?? pfb_dns_core_status()['dnsbl']['regex'] ?? NULL;
	$admitted = is_int($admitted) ? $admitted : NULL;
	if ($pfb['dnsbl_regex'] === PfbToggle::On || ($admitted ?? 0) > 0) {
		$rows['DNSBL_Regex'] = $admitted ?? count(pfb_text_area_decode($pfb['dnsbl_regex_list'] ?? '', TRUE, FALSE, FALSE));
	}
	$left_out = array_column(array_filter($issues, static fn (array $issue): bool => ($issue['code'] ?? '') === 'policy_group_missing'), 'resource');
	foreach (pfb_core_policy_clients_settings()['policies'] as $policy) {
		if (!$policy['enabled'] || in_array("policy/{$policy['id']}", $left_out, TRUE)) {
			continue;
		}
		$rows += match ($policy['idnMode']) {
			'on' => ['DNSBL_IDN' => 1],
			'confusable' => ['DNSBL_Homoglyph' => 1, 'DNSBL_Homoglyph_Suspect' => 1],
			default => [],
		};
		$tlds = [...$tlds, ...($policy['tldAllow'] === 'on' ? array_column($policy['tldAllowList'], 'tld') : [])];
		$denied = [...$denied, ...array_column($policy['deny'], 'domain')];
	}
	foreach (array_filter(['DNSBL_TLD_Allow' => $tlds, 'DNSBL_Policy' => $denied]) as $group => $entries) {
		$rows[$group] = count(array_unique($entries));
	}
	return $rows;
}

/**
 * The DNSBL groups the configuration holds (DNSBL_<name>: each DNSBL group and each selected Blacklist category), as the
 * update pass proved them: NULL when the configuration is not complete enough to prove a deletion (a group without a name or
 * a valid action, a selected category that names no title), which then prunes nothing.
 *
 * @return ?list<string>
 */
function pfb_outpost_dnsbl_configured(): ?array
{
	global $pfb;
	$configured = array();
	$config_complete = TRUE;
	$source_groups = config_get_path('installedpackages/pfblockerngdnsbl/config', array());
	if (!is_array($source_groups)) {
		$config_complete = FALSE;
	} else {
		foreach ($source_groups as $source_group) {
			if (!is_array($source_group) || empty($source_group['aliasname'])
			    || !pfb_group_action_valid($source_group['action'] ?? NULL, 'dnsbl')) {
				$config_complete = FALSE;
				break;
			}
			$configured[] = 'DNSBL_' . $source_group['aliasname'];
		}
	}
	$blacklist = $pfb['blconfig'] ?? array();
	if (!is_array($blacklist)) {
		$config_complete = FALSE;
	} elseif (!empty($blacklist['blacklist_selected'])) {
		$selected = array_flip(explode(',', $blacklist['blacklist_selected']));
		if (!is_array($blacklist['item'] ?? NULL)) {
			$config_complete = FALSE;
		} else {
			foreach ($blacklist['item'] as $item) {
				if (!is_array($item) || empty($item['xml'])) {
					$config_complete = FALSE;
					break;
				}
				if (isset($selected[$item['xml']])) {
					unset($selected[$item['xml']]);
				} else {
					continue;
				}
				if (!empty($item['selected'])) {
					if (empty($item['title'])) {
						$config_complete = FALSE;
						break;
					}
					$configured[] = 'DNSBL_' . $item['title'];
				}
			}
			if ($selected !== array()) {
				$config_complete = FALSE;
			}
		}
	}
	return $config_complete ? array_values(array_unique($configured)) : NULL;
}

/**
 * Save the DNSBL statistics rows of the groups Core published, through dnsbl_save_stats() (Core writes them, issue #4449); FALSE
 * (accounting kept pending) when they cannot be saved.
 *
 * @param list<array{name: string, entries: int, changed: bool}> $groups
 * @param ?int $regexes the regexes of the snapshot this Update wrote; NULL when it wrote none
 * @param list<array<string, mixed>> $issues the apply request's
 */
function pfb_outpost_dnsbl_stats(array $groups, ?int $regexes = NULL, array $issues = []): bool
{
	global $pfb;
	$rows = array_column(array_map(static fn (array $group): array => ["DNSBL_{$group['name']}", $group['entries']], $groups), 1, 0)
		+ pfb_outpost_dnsbl_builtin_rows($regexes, $issues);
	$pfb['dnsbl_info_stats'] = array_map(static fn (string $name, int $entries): array => ['groupname' => $name,
		'timestamp' => date('Y-m-d H:i:s'), 'entries' => (string) $entries], array_keys($rows), $rows);
	$pfb['alias_dnsbl_all'] = array_keys($rows);
	// as the update pass did: a group the person disabled keeps its row and counter, which Core marks disabled since it is in
	// no alias_dnsbl_all (SaveDNSBLStats, issue #4449)
	$lists = config_get_path('installedpackages/pfblockerngdnsbl/config', []);
	foreach (is_array($lists) ? $lists : [] as $list) {
		$name = is_array($list) && !empty($list['aliasname']) ? "DNSBL_{$list['aliasname']}" : '';
		if ($name !== '' && ($list['action'] ?? '') === 'Disabled' && !isset($rows[$name])) {
			$pfb['dnsbl_info_stats'][] = ['groupname' => $name, 'timestamp' => date('Y-m-d H:i:s'), 'entries' => '0'];
		}
	}
	// a deleted group's row and metric incarnation go, as the update pass removed them: a group neither configured nor sent by
	// Core; the built-in rows are Core's (SaveDNSBLStats)
	$configured = pfb_outpost_dnsbl_configured();
	$pfb['alias_dnsbl_configured'] = $configured === NULL ? NULL : array_values(array_unique([...$configured, ...array_keys($rows)]));
	if (dnsbl_save_stats()) {
		return TRUE;
	}
	pfb_dnsbl_accounting_failure();
	return FALSE;
}

/**
 * Serve one Update's Outpost apply: Core's Updater loop runs the Update (#3977) and sends a version 2 request
 * (pfb_outpost_apply_serve()), which refuses a request of any other version: nothing runs, no result is written, and the exit
 * is 2. While it serves, pfb_logger() mirrors to stdout (the Update's log).
 *
 * @param array<string, callable> $seams test seams of pfb_outpost_apply()
 */
function pfb_core_update_serve(string $stdin, string $resultPath = 'php://fd/3', array $seams = []): int
{
	global $pfb;
	$pfb['core_update'] = TRUE;
	try {
		return pfb_outpost_apply_serve($stdin, $resultPath, $seams);
	} finally {
		unset($pfb['core_update']);
	}
}

/** Clear the due ledger's pending_apply flag; TRUE when it is clear. A ledger that cannot be read is not clear. */
function pfb_core_update_clear_pending_apply(float $timeout_s = 5.0): bool
{
	global $pfb;
	$unavailable = FALSE;
	$entry = pfb_due_ledger_read_entry('cron', $pfb['outpostdir'], $timeout_s, $unavailable);
	if ($unavailable) {
		return FALSE;
	}
	return empty($entry['pending_apply']) || pfb_due_ledger_update_entry(
		'cron',
		static function (?array $entry): array {
			$entry ??= ['last_run' => 0, 'next_due' => 0, 'jitter' => 0];
			unset($entry['pending_apply']);
			return $entry;
		},
		$pfb['outpostdir']
	);
}

// ---------------------------------------------------------------------------
// ADR-61 — Sync-status ledger: a general-purpose open-issues ledger recording
// {facility, item, stage} -> {message, first_seen, last_seen} in
// pfb_sync_status.json under a ledger dir, mirroring pfb_due_ledger_*'s pure,
// clock-injectable, atomic-write idiom above. Writers/clearers live in
// pfblockerng.inc; nothing retries from it (issue #4598: Core's Updater owns
// apply retries). Tests: tests/php/PfbSyncStatusLedgerTest.php
// ---------------------------------------------------------------------------

/**
 * pfb_sync_status_read_all — read the full ledger as a nested array.
 *
 * Absent file, unreadable file, corrupt/non-object JSON, or a lock-acquire
 * timeout all read as an empty ledger (fail-open for display), never throws.
 * Only the timeout also sets $unavailable -- see below, and never conflate the
 * two: [] alone cannot tell a caller which happened.
 *
 * issue #1780: a bounded lock acquire can also EXPIRE -- that is NOT the
 * same as "empty" ([] already means "empty ledger" to every existing caller),
 * so it is signalled out-of-band via $unavailable, never via the return value
 * (the public return type/contract is unchanged, so every www/ consumer keeps
 * compiling and rendering exactly as before). $unavailable is set TRUE ONLY
 * when the lock acquire itself timed out; every other path (success, absent
 * file, corrupt JSON, unreadable file) sets it FALSE. A caller that performs a
 * read-modify-write on this data (open/close, below) MUST treat
 * $unavailable===TRUE as "I do not know" -- abort, never write back an
 * apparently-empty (in truth just-unreadable) ledger over intact data.
 *
 * @param string    $ledger_dir   Directory that contains pfb_sync_status.json.
 * @param float     $timeout_s    Bounded SH-acquire budget in seconds (issue #1780).
 * @param bool|null $unavailable  Out param: TRUE iff the lock acquire expired.
 * @param bool|null $corrupt      Out param: TRUE iff the file exists but is unreadable, not JSON, or not an object.
 *                                The return value is unchanged (fail-open); a caller that must tell damage from an
 *                                empty ledger (the metrics export) reads this instead.
 * @return array<string,array<string,array<string,array{message:string,first_seen:int,last_seen:int}>>>
 */
function pfb_sync_status_read_all(string $ledger_dir, float $timeout_s = 5.0, ?bool &$unavailable = NULL, ?bool &$corrupt = NULL): array
{
	$unavailable = FALSE;
	$corrupt = FALSE;
	$path = $ledger_dir . '/pfb_sync_status.json';
	if (!is_file($path)) {
		$corrupt = file_exists($path);	// a directory at the path is damage; a missing file is just an empty ledger
		return [];
	}
	$fp = @fopen($path, 'r');
	if ($fp === FALSE) {
		$corrupt = TRUE;
		return [];
	}
	if (!pfb_flock_bounded($fp, LOCK_SH, $timeout_s)) {
		fclose($fp);
		$message = "\nADR-61: sync-status ledger read lock timed out [ {$path} ]";
		if (function_exists('pfb_logger')) {
			pfb_logger($message, 2);
		} else {
			logger(LOG_ERR, $message);
		}
		$unavailable = TRUE;
		return [];
	}
	$raw = stream_get_contents($fp);
	flock($fp, LOCK_UN);
	fclose($fp);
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
 * Silent no-op on an unwritable directory (@-suppressed): the ledger is a
 * display-only signal, never worth crashing the caller's pipeline over.
 * Stages a .tmp file then renames it into place (atomic on a same-filesystem
 * POSIX rename), matching pfb_due_ledger_update_entry()'s idiom.
 *
 * @param array  $data       Full ledger structure (see pfb_sync_status_read_all()).
 * @param string $ledger_dir Directory that contains pfb_sync_status.json.
 * @return void
 */
function pfb_sync_status_write_all(array $data, string $ledger_dir): void
{
	$path = $ledger_dir . '/pfb_sync_status.json';
	$tmp  = $path . '.tmp';
	$json = json_encode($data, JSON_PRETTY_PRINT);
	if ($json === FALSE) {
		// e.g. invalid UTF-8 in a message (raw exec() stderr) -- file_put_contents(FALSE)
		// casts to "" and succeeds, which would silently rename an EMPTY ledger over the
		// real one; bail before touching the tmp file at all.
		return;
	}
	if (@file_put_contents($tmp, $json, LOCK_EX) === FALSE) {
		return;	// unwritable dir -- fail safe, never throws to the caller
	}
	@rename($tmp, $path);
}

/**
 * pfb_sync_status_locked — run $fn with an exclusive cross-process lock held for the
 * WHOLE read-modify-write span, not just the final write. Closes the TOCTOU window
 * between pfb_sync_status_read_all() and pfb_sync_status_write_all() that would
 * otherwise let two concurrent writers (e.g. the maintenance's DNSBL convergence check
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
	$fp        = @fopen($lock_path, 'c');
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
 * issue #1780: if the read-modify-write's own read of the ledger
 * (pfb_sync_status_read_all(), a SEPARATE lock from this function's outer EX
 * span below) expires, this call ABORTS -- it never persists an
 * apparently-empty (in truth just-unreadable) ledger over intact data, and
 * never adds the new key it was asked to open either.
 *
 * @param string        $facility   'ip' | 'dnsbl'.
 * @param string        $item       The alias/group/feed name the entry is about.
 * @param string        $stage      'download' | 'script' | 'parse' | 'apply' | 'dedup'.
 * @param string        $message    Human-readable failure description.
 * @param string        $ledger_dir Directory that contains pfb_sync_status.json.
 * @param callable|null $clock_fn   Returns the current epoch timestamp; defaults to time().
 * @param float         $timeout_s  Bounded lock-acquire budget in seconds (issue #1780; injectable for tests).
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
	pfb_sync_status_locked($ledger_dir, function () use ($facility, $item, $stage, $message, $now, $ledger_dir, $timeout_s) {
		$unavailable = FALSE;
		$data = pfb_sync_status_read_all($ledger_dir, $timeout_s, $unavailable);
		if ($unavailable) {
			// The read already logged the expiry loudly -- abort the read-modify-write
			// rather than risk persisting an empty-looking ledger over intact data.
			return;
		}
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
 * issue #1780: if the read-modify-write's own read of the ledger
 * expires, this call ABORTS -- same rationale as pfb_sync_status_open() above.
 *
 * @param string $facility   'ip' | 'dnsbl'.
 * @param string $item       The alias/group/feed name the entry is about.
 * @param string $stage      'download' | 'script' | 'parse' | 'apply' | 'dedup'.
 * @param string $ledger_dir Directory that contains pfb_sync_status.json.
 * @param float  $timeout_s  Bounded lock-acquire budget in seconds (issue #1780; injectable for tests).
 * @return void
 */
function pfb_sync_status_close(string $facility, string $item, string $stage, string $ledger_dir, float $timeout_s = 5.0): void
{
	pfb_sync_status_locked($ledger_dir, function () use ($facility, $item, $stage, $ledger_dir, $timeout_s) {
		$unavailable = FALSE;
		$data = pfb_sync_status_read_all($ledger_dir, $timeout_s, $unavailable);
		if ($unavailable) {
			return;
		}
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
 * pfb_sync_status_close_removed_alias — close the ALIAS-PASS-managed ledger entries for
 * an IP/DNSBL alias removed by our own WebUI (renamed or deleted). $gtype selects the
 * key shape (pfb_ip/dnsbl_download_ledger_update's own prefix/suffix rules); an empty
 * $aliasname or an unrecognized $gtype (e.g. 'geoip') is a no-op.
 *
 * 'download' and 'script' both close: both are alias-pass-managed, and a removed alias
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
}

/**
 * pfb_py_sync_status_list_open — the decider's OWN status ledger, as Core reports it in GetDNSStatus's dnsbl.ledger (issue #4459),
 * returned in the SAME shape as pfb_sync_status_list_open() so the widget can merge both sources. Every degenerate input (no ledger,
 * not a list, a malformed entry) reads as "no open decider-side entries" -- never a PHP warning/exception.
 *
 * @param mixed $ledger GetDNSStatus's dnsbl.ledger as pfb_core_call() decodes it
 * @return list<array{facility:string,item:string,stage:string,message:string,first_seen:int,last_seen:int}>
 */
function pfb_py_sync_status_list_open(mixed $ledger): array
{
	if (!is_array($ledger) || !array_is_list($ledger)) {
		return [];
	}
	$out = [];
	foreach ($ledger as $entry) {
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
 * Judges with the pfSense is_subnetv4()/is_subnetv6() predicates alone; only the
 * message of a refused line reads the config (its language) and a file (pfb_text()).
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
				return pfb_text('ip.suppression_list.ipv6.error.mask', ['entry' => $entry]);
			}
		}

		if (!is_subnetv6($entry)) {
			return pfb_text('ip.suppression_list.ipv6.error.subnet', ['entry' => $entry]);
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
			return pfb_text('ip.suppression_list.ipv4.error.mask', ['entry' => $entry]);
		}
	}

	if (!is_subnetv4($entry)) {
		return pfb_text('ip.suppression_list.ipv4.error.subnet', ['entry' => $entry]);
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
 * address. Any valid textual form works: ip_range_to_subnet_array() re-derives
 * its own binary representation from whatever is passed in, so the specific
 * notation returned here is not load-bearing.
 *
 * PURE.
 */
function pfb_v6_bin_to_addr(string $bin): string
{
	$bin    = str_pad($bin, 128, '0', STR_PAD_LEFT);
	$packed = '';
	foreach (str_split($bin, 8) as $byte_bin) {
		$packed .= chr(bindec($byte_bin));
	}
	return inet_ntop($packed);
}

/**
 * pfb_v6_emit_covering_cidrs — the minimal covering-CIDR set for one
 * [start, end] binary-string range, via pfSense's ip_range_to_subnet_array().
 *
 * @return string[] CIDR strings ('addr/bits').
 */
function pfb_v6_emit_covering_cidrs(string $start_bin, string $end_bin): array
{
	return ip_range_to_subnet_array(pfb_v6_bin_to_addr($start_bin), pfb_v6_bin_to_addr($end_bin));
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
 * consistent with the carved path -- ADR-53 §2.3 fork 4). An
 * entirely-suppressed input legitimately returns [] (ADR-53 §2.2
 * empty-is-legit).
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
	$errors = [];

	$entries = [];
	foreach ($cidrs as $token) {
		$is_blank = FALSE;
		$range    = pfb_v6_cidr_to_range((string) $token, $is_blank);
		if ($range === NULL) {
			if (!$is_blank) {
				$errors[] = (string) $token;
			}
			continue;
		}
		$entries[] = $range;
	}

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

	// Sort once, up front (not per entry): the per-entry filter below preserves
	// this order, so no repeated sort is needed.
	usort($hole_ranges, static function (array $a, array $b): int {
		return strcmp($a[0], $b[0]);
	});

	$out = [];
	foreach ($entries as [$estart, $eend]) {
		// Clip every hole that intersects this entry to the entry's own bounds.
		$intersecting = [];
		foreach ($hole_ranges as [$hstart, $hend]) {
			if (strcmp($hstart, $eend) > 0 || strcmp($hend, $estart) < 0) {
				continue; // no overlap with this entry
			}
			$intersecting[] = [
				strcmp($hstart, $estart) > 0 ? $hstart : $estart, // clipped start
				strcmp($hend, $eend) < 0 ? $hend : $eend,         // clipped end
			];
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
 * @param  string $dbdir    Scratch-file directory for the pfctl-show capture ($pfb['outpostdir']).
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
 * entry, harmless), and return ok=FALSE. On a delete failure: stop at the
 * first failure (no rollback -- entries already deleted had their remainder
 * carved in the add phase; the failed entry still blocks the host, which is
 * the fail-closed outcome).
 *
 * NEVER routes through pfb_pfctl_table_op(): that opens an ADR-61
 * sync-status 'apply' ledger entry on failure, and the next apply's forced
 * `-T replace` from the aliasdir mirror would revert OTHER valid live
 * punches whose stores still claim carved.
 *
 * Rollback neutrality: the best-effort rollback above may delete a remainder
 * that happens to coincide with an independent, pre-existing table member --
 * harmless, since rollback only ever runs before any delete, so a still-
 * present containing entry still covers that member until the next reload
 * restores the canonical set.
 *
 * NOT pure -- execs pfctl.
 *
 * @param  string $pfctl Absolute path to the pfctl binary ($pfb['pfctl']).
 * @param  string $table The pf table name (caller-validated).
 * @param  array{delete: string[], add: string[]} $plan pfb_live_punch_plan()'s output.
 * @return array{ok: bool, fail: ?string} ok=TRUE iff every op succeeded (or the
 *         plan was empty, zero execs); 'fail' names the first failing op as
 *         "<op> <entry>", NULL when ok.
 */
function pfb_live_punch_apply(string $pfctl, string $table, array $plan): array {
	$table_esc = escapeshellarg($table);
	$applied   = [];

	foreach ($plan['add'] as $entry) {
		$out = [];
		$rc  = 0;
		exec("{$pfctl} -t {$table_esc} -T add " . escapeshellarg($entry) . ' 2>&1', $out, $rc);
		if (pfb_pfctl_op_failed('add', $rc, implode(' ', $out))) {
			foreach ($applied as $rollback_entry) {
				exec("{$pfctl} -t {$table_esc} -T delete " . escapeshellarg($rollback_entry) . ' 2>&1');
			}
			pfb_logger('[pfb_live_punch_apply] ' . pfb_pfctl_error_message($table, 'add', $rc, implode(' ', $out)) . " entry={$entry}\n", 2);
			return ['ok' => FALSE, 'fail' => "add {$entry}"];
		}
		$applied[] = $entry;
	}

	foreach ($plan['delete'] as $entry) {
		$out = [];
		$rc  = 0;
		exec("{$pfctl} -t {$table_esc} -T delete " . escapeshellarg($entry) . ' 2>&1', $out, $rc);
		if (pfb_pfctl_op_failed('delete', $rc, implode(' ', $out))) {
			pfb_logger('[pfb_live_punch_apply] ' . pfb_pfctl_error_message($table, 'delete', $rc, implode(' ', $out)) . " entry={$entry}\n", 2);
			return ['ok' => FALSE, 'fail' => "delete {$entry}"];
		}
	}

	return ['ok' => TRUE, 'fail' => NULL];
}

/**
 * pfb_pfctl_checked_op -- issue #1505: fail-closed single-entry `pfctl -T
 * add|delete`, which used to ignore exec()'s status outright (now Core's
 * iphole job restore). Builds a one-entry plan and runs it through the SAME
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
 * @return array{ok: bool, fail: ?string} see pfb_live_punch_apply().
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
 * pfb_live_punch_run -- issue #1467 (CWE-362): orchestrates one temporary IP
 * Unlock live punch (Core's iphole job) (snapshot -> plan -> apply) under the feed-pass lock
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
 * @param  string $dbdir    Scratch-file directory ($pfb['outpostdir']).
 * @param  string $table    The pf table name (caller-validated).
 * @param  string $ip       The host to carve out (v4 or v6).
 * @return array{status: string, fail: ?string, del_cnt: int, add_cnt: int, plan?: array{delete: string[], add: string[]}}
 *         status is one of 'applied'|'not_blocked'|'busy'|'lock_error'|'failed'; 'plan', on 'applied' only, is the plan
 *         applied, for pfb_live_punch_undo();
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

		return ['status' => 'applied', 'fail' => NULL, 'del_cnt' => count($plan['delete']), 'add_cnt' => count($plan['add']), 'plan' => $plan];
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
 * The inverse of an applied pfb_live_punch_plan() plan: each containing entry the punch deleted is
 * added back first, then each remainder it added is deleted, except one $keep holds as an entry of its own. The live table is
 * then what it was before the punch, entry for entry, so a later delta computed against the alias file ($keep) finds every
 * entry it deletes: putting back the address alone would leave the rest of a containing entry behind it.
 *
 * NOT pure -- execs pfctl.
 *
 * @param  array{delete: string[], add: string[]} $plan the punch's plan
 * @param  string[] $keep the alias file's rows
 * @return array{ok: bool, fail: ?string} see pfb_live_punch_apply()
 */
function pfb_live_punch_undo(string $pfctl, string $table, array $plan, array $keep): array {
	return pfb_live_punch_apply($pfctl, $table, ['add' => $plan['delete'], 'delete' => array_values(array_diff($plan['add'], $keep))]);
}

/**
 * Core's iphole job (issue #1508, owner 2026-12-14): Core decides when an address leaves or re-enters a table, and this carries
 * it out, changing the live pf table and the table's alias file (the mirror a filter reload serves) together under the
 * feed-pass lock. 'punch' takes $ip out of both (pfb_live_punch_run(): the rest of each containing entry is added first, the
 * entry deleted last; the mirror is carved the same way); 'restore' adds $ip to both (pfb_pfctl_checked_op()). Each is done
 * once it holds, so Core may send it again: a punch of an address neither holds changes nothing. A punch whose mirror cannot
 * be written puts the live table back as it was (pfb_live_punch_undo()) before it fails. A table with no alias file has only
 * its live table changed: none is made, which a filter reload would load. Nothing here decides whether to act: a failure is
 * the exit status, which Core retries, reports or undoes.
 *
 * A restore adds the address alone, beside the rest a punch left of its containing entry. That mirror is no longer the body
 * the Outpost's cursor records, so the next apply of the table fetches the full body and replaces the table from it
 * (pfb_outpost_fetch(), pfb_outpost_apply_run()): the table is Core's set again, entry for entry.
 *
 * NOT pure -- execs pfctl, writes the mirror, takes the feed-pass lock.
 *
 * @return int 0 done; 1 pf or the mirror refused, as stderr says; 2 arguments outside the job (nothing was changed); 75
 *             another pass holds the feed-pass lock (EX_TEMPFAIL)
 */
function pfb_ip_hole_run(string $pfctl, string $aliasdir, string $dbdir, string $op, string $table, string $ip): int
{
	if (($op !== 'punch' && $op !== 'restore') || preg_match('/^pfB_\w{1,24}_v[46]$/D', $table) !== 1
	    || filter_var($ip, FILTER_VALIDATE_IP) === FALSE) {
		fwrite(STDERR, "iphole: give punch or restore, a pfBlockerNG table and an address.\n");
		return 2;
	}
	$was_held  = isset($GLOBALS['pfb_feed_pass_lock']) && is_resource($GLOBALS['pfb_feed_pass_lock']);
	$contended = FALSE;
	if (!pfb_feed_pass_acquire($contended)) {
		fwrite(STDERR, $contended ? "iphole: another pass holds the feed-pass lock.\n" : "iphole: the feed-pass lock cannot be taken.\n");
		return $contended ? 75 : 1;
	}
	try {
		$mirror     = "{$aliasdir}/{$table}.txt";
		$has_mirror = file_exists($mirror);
		$applied    = $has_mirror ? @file_get_contents($mirror) : '';
		if ($applied === FALSE) {
			fwrite(STDERR, "iphole: the alias file {$mirror} cannot be read.\n");
			return 1;
		}
		$rows = $before = pfb_canonical_alias_set($applied);
		if ($op === 'punch') {
			$live = pfb_live_punch_run($pfctl, $aliasdir, $dbdir, $table, $ip);
			if ($live['status'] !== 'applied' && $live['status'] !== 'not_blocked') {
				fwrite(STDERR, "iphole: the punch of {$ip} in {$table} failed: {$live['status']} {$live['fail']}\n");
				return 1;
			}
			$plan = pfb_live_punch_plan($ip, $rows);
			$rows = array_merge(array_diff($rows, $plan['delete']), $plan['add']);
		} else {
			$live = pfb_pfctl_checked_op($pfctl, $table, 'add', $ip);
			if (!$live['ok']) {
				fwrite(STDERR, "iphole: the add of {$ip} to {$table} failed: {$live['fail']}\n");
				return 1;
			}
			$rows[] = $ip;
		}
		if (!$has_mirror) {
			return 0;
		}
		if (!pfb_write_canonical_alias($mirror, pfb_canonical_alias_set(implode("\n", $rows)))) {
			if ($op === 'punch' && $live['status'] === 'applied') {
				pfb_live_punch_undo($pfctl, $table, $live['plan'], $before);	// the live table blocks it again, as the mirror does
			}
			fwrite(STDERR, "iphole: the alias file {$mirror} cannot be written.\n");
			return 1;
		}
		return 0;
	} finally {
		if (!$was_held) {
			pfb_feed_pass_release();
		}
	}
}

/**
 * The upgrade's end of the IP unlocks a release before issue #1508 kept in $path ("address,table" rows: /tmp/ip_unlock, or the
 * package's database folder on 4.0; one path or a list): they took the address out of the live table alone, and that release's
 * next Update put each back. Core holds none of them, so where the table's alias file still holds the address, the live table
 * gets back the alias file's containing entries in place of the rest the punch left (pfb_live_punch_undo()), and $path is
 * removed. Run under the feed-pass lock (pfb_ip_unlock_upgrade_retire()).
 *
 * Each $path is read only when it is a regular file of $root's (the running user by default) with no other name: /tmp is shared,
 * so a name there may already exist. An unlock whose put-back fails is kept in $keep, in the package's own folder, and tried again from there;
 * $path is removed only once that is written, and stays as it was when it cannot be.
 *
 * NOT pure -- execs pfctl, removes $path, writes $keep.
 *
 * @param string|list<string> $path
 */
function pfb_ip_unlock_retire(string $pfctl, string $aliasdir, string|array $path, string $keep, ?int $root = NULL): void
{
	$failed = [];
	$paths = (array) $path;
	$stored = array_unique(array_merge(...array_map(static fn (string $p): array => pfb_ip_unlock_store_rows($p, $root),
	    [...$paths, $keep])));
	foreach ($stored as $row) {
		[$ip, $table] = array_map('trim', explode(',', (string) $row, 2)) + [1 => ''];
		$mirror = "{$aliasdir}/{$table}.txt";
		if (filter_var($ip, FILTER_VALIDATE_IP) === FALSE || preg_match('/^pfB_\w{1,24}_v[46]$/D', $table) !== 1 || !is_file($mirror)) {
			continue;
		}
		$rows = pfb_canonical_alias_set((string) @file_get_contents($mirror));
		$plan = pfb_live_punch_plan($ip, $rows);
		// A failed put-back keeps its record: Core never learns of it, and the unchanged alias file makes no later Update
		// replace the table, so the next install or Update apply tries it again (a reboot loads the table from the alias file anyway).
		if ($plan['delete'] !== [] && !pfb_live_punch_undo($pfctl, $table, $plan, $rows)['ok']) {
			$failed[] = "{$ip},{$table}";
		}
	}
	// The old store goes only once what failed is kept in $keep: if it cannot be kept, the old store stays for the next try
	if ($failed === []) {
		@unlink($keep);
	} elseif (!pfb_ip_unlock_keep($keep, $failed, $root)) {
		pfb_logger("\nThe IP unlocks of an earlier release that could not be blocked again were not kept for the next install: " .
		    implode(' ', $failed), 2);
		return;
	}
	foreach ($paths as $old) {
		if (!is_dir($old) || is_link($old)) {
			@unlink($old);
		}
	}
}

/**
 * The re-block marker a 4.0 release leaves at $marker ("{store}.reblock") when it could not trust an old IP unlock store:
 * some unknown addresses may be out of any of its tables. Each loaded pfB table with an alias file in $aliasdir gets the alias
 * file back whole (pfctl -T replace -f; Core's own holes are carved into the alias file as well, so they stay). The marker's
 * content is never read, and the put-back runs for one that is not a regular file of $root's (the running user by default) all
 * the same. The marker goes (by name, never through a link) once every table is put back; otherwise (a table failed, or the
 * loaded tables could not be listed) it stays for the next try, written anew as $root's own file when it was not, and what
 * failed is logged. A marker that cannot be written anew stays as it was, and that is logged. Run under the feed-pass lock.
 *
 * NOT pure -- execs pfctl, removes or writes $marker.
 */
function pfb_ip_unlock_reblock_retire(string $pfctl, string $aliasdir, string $marker, ?int $root = NULL): void
{
	$seen = @lstat($marker);
	if ($seen === FALSE) {
		return;
	}
	$trusted = ($seen['mode'] & 0170000) === 0100000 && $seen['uid'] === ($root ?? posix_geteuid());
	$live = [];
	$list_rc = 0;
	exec("{$pfctl} -s Tables 2>/dev/null", $live, $list_rc);
	$live = array_flip(array_map('trim', $live));
	$failed = [];
	foreach ($list_rc === 0 ? (glob("{$aliasdir}/pfB_*.txt") ?: []) : [] as $file) {
		$table = basename($file, '.txt');
		if (preg_match('/^pfB_\w{1,24}_v[46]$/D', $table) !== 1 || !isset($live[$table]) || !is_file($file)) {
			continue;
		}
		$out = [];
		$rc = 0;
		exec("{$pfctl} -t " . escapeshellarg($table) . ' -T replace -f ' . escapeshellarg($file) . ' 2>&1', $out, $rc);
		if ($rc !== 0) {
			$failed[] = $table;
		}
	}
	if ($list_rc === 0 && $failed === []) {
		($seen['mode'] & 0170000) === 0040000 ? @rmdir($marker) : @unlink($marker);
		return;
	}
	if ($list_rc !== 0) {
		pfb_logger("\nThe re-block marker of an earlier release stays: the loaded tables could not be listed (pfctl exit {$list_rc})", 2);
	} else {
		pfb_logger("\nThe tables an earlier release's re-block marker stands for were not put back from their alias files: " .
		    implode(' ', $failed), 2);
	}
	if (!$trusted && !pfb_ip_unlock_keep($marker, [], $root)) {
		pfb_logger("\nThe re-block marker could not be written again as root's own file, so it stays as it was: {$marker}", 2);
	}
}

/**
 * The upgrade's put-back of what an earlier release left of its IP unlocks: the old stores (pfb_ip_unlock_retire()) and 4.0's
 * re-block marker (pfb_ip_unlock_reblock_retire()). Both change live pf tables from their alias files, which a feed pass writes
 * too, so they run only while this process holds the feed-pass lock. Without it nothing is changed and one line says the put-back
 * waits: the next Update's apply holds the lock and calls this again (pfb_outpost_apply()). TRUE when it ran.
 *
 * NOT pure -- execs pfctl, removes or writes the stores and the marker.
 */
function pfb_ip_unlock_upgrade_retire(): bool
{
	global $pfb;
	if (!isset($GLOBALS['pfb_feed_pass_lock']) || !is_resource($GLOBALS['pfb_feed_pass_lock'])) {
		pfb_logger("\nThe put-back of an earlier release's IP unlocks is deferred to the next Update: the feed-pass lock is not held.\n", 1);
		return FALSE;
	}
	pfb_ip_unlock_retire($pfb['pfctl'], $pfb['aliasdir'], [$pfb['ip_unlock_tmp'], "{$pfb['pkgdbdir']}/ip_unlock"],
	    "{$pfb['pkgdbdir']}/ip_unlock.pending");
	pfb_ip_unlock_reblock_retire($pfb['pfctl'], $pfb['aliasdir'], "{$pfb['pkgdbdir']}/ip_unlock.reblock");
	return TRUE;
}

/**
 * The DNSBL unlock files a 4.0 release keeps in its database folder $dir: Core holds the DNSBL unlocks now, so the upgrade
 * removes them (each name itself, never through a link).
 *
 * NOT pure -- removes files.
 */
function pfb_dnsbl_unlock_retire(string $dir): void
{
	foreach (['dnsbl_unlock', 'dnsbl_unlock.data', 'dnsbl_unlock.reblock'] as $name) {
		if (!is_dir("{$dir}/{$name}") || is_link("{$dir}/{$name}")) {
			@unlink("{$dir}/{$name}");
		}
	}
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
 * The public-suffix rules of the shipped Public Suffix List ($psl_file, default $pfb['dnsbl_psl'], Core's share), as a set of
 * its rule lines: the ICANN section, and the PRIVATE section when $include_private (default: the DNSBL setting
 * pfb_psl_include_private). NULL when the list cannot be read or has no ICANN section (logged), so a caller can refuse.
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
			$why = $lines === FALSE ? 'cannot read the Public Suffix List' : 'the Public Suffix List has no ICANN section';
			pfb_logger("
[pfb_psl_suffix_rules] {$why} [ {$psl_file} ]
", 2);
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
 * The names a wildcard entry may not be on under pfb_psl_suffix_rules() (same $psl_file and $include_private): each exact
 * rule and each '*.' rule's parent (every name one label under it is a public suffix), with every ancestor of theirs, as a
 * set. A wildcard on any of them covers a public suffix. Exception rules ('!' + name) add nothing: the name is not a suffix.
 * Built once per list and section. NULL when the list cannot be read or has no ICANN section.
 *
 * @return array<string, true>|null
 */
function pfb_psl_suffix_ancestors(?string $psl_file = NULL, ?bool $include_private = NULL): ?array
{
	static $indexes = [];
	$psl_file ??= (string) ($GLOBALS['pfb']['dnsbl_psl'] ?? '');
	$include_private ??= PfbConfig::read('dnsbl/pfb_psl_include_private') === PfbToggle::On;
	$set = pfb_psl_suffix_rules($psl_file, $include_private);
	if ($set === NULL) {
		return NULL;
	}
	$key = ($include_private ? 'ALL:' : 'ICANN:') . $psl_file;
	if (!isset($indexes[$key])) {
		$index = array();
		foreach (array_keys($set) as $rule) {
			$rule = (string) $rule;
			if ($rule[0] === '!') {
				continue;
			}
			$name = str_starts_with($rule, '*.') ? substr($rule, 2) : $rule;
			while ($name !== '' && !isset($index[$name])) {
				$index[$name] = TRUE;
				$dot = strpos($name, '.');
				$name = $dot === FALSE ? '' : substr($name, $dot + 1);
			}
		}
		$indexes[$key] = $index;
	}
	return $indexes[$key];
}

/**
 * $name as the Public Suffix List spells its rules: no trailing dot, lower case, and a Unicode name in punycode (converted as
 * PFB_FILTER_DOMAIN validates). NULL when the name has no punycode form.
 */
function pfb_psl_rule_name(string $name): ?string
{
	$name = rtrim($name, '.');
	if (preg_match('/[^\x00-\x7F]/', $name)) {
		$name = idn_to_ascii($name, IDNA_CHECK_CONTEXTJ | IDNA_NONTRANSITIONAL_TO_ASCII);
		if ($name === FALSE || $name === '') {
			return NULL;
		}
	}
	return strtolower($name);
}

/**
 * Whether $name is a public suffix under pfb_psl_suffix_rules() (same $psl_file and $include_private): an exact rule names
 * it, or a wildcard rule ('*.' + its parent) covers it and no exception rule ('!' + name) lifts it. NULL when the list
 * cannot be read or $name has no punycode form (pfb_psl_rule_name()): a name that cannot be checked is never "not a suffix".
 */
function pfb_psl_is_public_suffix(string $name, ?string $psl_file = NULL, ?bool $include_private = NULL): ?bool
{
	$set = pfb_psl_suffix_rules($psl_file, $include_private);
	if ($set === NULL) {
		return NULL;
	}

	$name = pfb_psl_rule_name($name);
	if ($name === NULL) {
		pfb_logger("\n[pfb_psl_is_public_suffix] a name with no punycode form cannot be checked\n", 2);
		return NULL;
	}
	if (isset($set[$name])) {
		return TRUE;
	}
	$dot = strpos($name, '.');
	return $dot !== FALSE && isset($set['*' . substr($name, $dot)]) && !isset($set["!{$name}"]);
}

/**
 * Whether a wildcard whitelist entry for $name ('.' + $name, which covers the name and everything under it) would cover a
 * whole public suffix: TRUE when $name has no dot (a TLD), is a public suffix (pfb_psl_is_public_suffix()), or has a public
 * suffix under it (pfb_psl_suffix_ancestors()); NULL when it has a dot and cannot be checked (the list cannot be read, or
 * the name has no punycode form).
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
	$ancestors = pfb_psl_suffix_ancestors($psl_file, $include_private);
	return isset($ancestors[pfb_psl_rule_name($name)]);
}

/**
 * Whether an exact entry for $name (the single name it is: a whitelist CNAME target, or any TLD Exclusion entry) would be
 * for a whole public suffix: TRUE when $name has no dot (a TLD) or is a public suffix (pfb_psl_is_public_suffix()). A suffix under the
 * name does not count: the entry does not cover it. NULL when it has a dot and cannot be checked.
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
		$ascii = idn_to_ascii($name, IDNA_CHECK_CONTEXTJ | IDNA_NONTRANSITIONAL_TO_ASCII);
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
 * read, the name cannot be checked and the wildcard is refused too (as an exact entry is: pfb_alerts_exact_refusal()).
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
 * Why the Alerts whitelist refuses an exact entry for $name (posted as $posted), or '' when it takes it. An exact entry acts
 * on the name only, so it is refused when the name is itself a whole public suffix (no dot, or pfb_psl_is_public_suffix())
 * and when it cannot be checked; a name with public suffixes below it is taken.
 */
function pfb_alerts_exact_refusal(string $posted, string $name, ?string $psl_file = NULL, ?bool $include_private = NULL): string
{
	$suffix = str_contains(rtrim($name, '.'), '.') ? pfb_psl_is_public_suffix($name, $psl_file, $include_private) : TRUE;
	if ($suffix === TRUE) {
		return sprintf(gettext('Cannot Whitelist [ %s ]: it is a whole public suffix.'), $posted);
	}
	if ($suffix === NULL) {
		return sprintf(gettext('Cannot Whitelist [ %s ]: the Public Suffix List cannot be read, so it cannot be checked.'), $posted);
	}
	return '';
}

/**
 * Why the Alerts TLD Exclusion choice refuses $name (posted as $posted), or '' when it takes it. The resolver matches an
 * exclusion entry against the name it classifies, that name's public suffix and its top-level label, so an entry for a
 * public suffix turns TLD-wildcard blocking off for every name under it, and any other entry acts on its one name. It
 * takes the exact-entry check (pfb_alerts_exact_is_suffix()): a name that is itself a whole public suffix is refused, and
 * so is every name while it cannot be checked. A name with public suffixes below it is taken.
 */
function pfb_alerts_exclude_refusal(string $posted, string $name, ?string $psl_file = NULL, ?bool $include_private = NULL): string
{
	$suffix = pfb_alerts_exact_is_suffix($name, $psl_file, $include_private);
	if ($suffix === TRUE) {
		return sprintf(gettext('Cannot add [ %s ] to the TLD Exclusion customlist: it is a whole public suffix.'), $posted);
	}
	if ($suffix === NULL) {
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
 * The end of $ip's temporary unlock because a suppression or a permit now covers it (issue #2670, #1508): '' once Core ended it
 * (or held none), otherwise a sentence to add to the page's message.
 *
 * @param callable(string, array, ?string, int): array{status: int, body: ?array, error: ?string} $call pfb_core_call()
 */
function pfb_alerts_ip_exempt(callable $call, string $ip, string $table): string
{
	if (pfb_alerts_user_config_readonly()) {	// ending an unlock writes no config.xml: Core is not asked
		return '';
	}
	$end = pfb_ip_unlock_toggle($call, 'exempt', $ip, $table);
	// only an unlock Core named (sent) is one the page knows of: a Core that gave no set may hold none
	return $end['error'] === NULL || !$end['sent'] ? '' : " Its temporary unlock stays listed until it ends: it could not be ended now ({$end['error']}).";
}

/** What the Alerts page says after storing a settings change: a suppression, a Permit entry or a DNSBL entry (issue #4706, #4770). */
const PFB_ALERTS_NEXT_UPDATE = ' It takes effect at the next Update.';

/** What the Alerts page says when config.xml did not take a change (a "Deny Config Write" user, or a failed write): none of it is kept. */
const PFB_ALERTS_NOT_SAVED = ' The configuration could not be written, so nothing was saved.';

/**
 * The end of an Alerts change to a setting (issue #4706, #4770): a suppression, a Permit entry, or a DNSBL Whitelist, TLD Exclusion
 * or Custom_List entry. Once config.xml holds it, it is marked pending and Core told, as the field's own page does on save, and the
 * next Update applies it. No pf table and no DNSBL data changes before.
 *
 * @param callable(string, array, ?string, int): array{status: int, body: ?array, error: ?string} $call pfb_core_call()
 */
function pfb_alerts_setting_saved(callable $call): void
{
	pfb_mark_pending_changes();
	pfb_core_settings_changed($call, TRUE);	// a failure never undoes the save
}

/**
 * TRUE when the logged-in user has "User - Config: Deny Config Write", by the same test pfSense's write_config() applies; the admin
 * account is exempt there too. An IP or domain Unlock or Lock, and the end of an IP's temporary unlock, write no config.xml, so
 * write_config() never refuses them: they check this. So does the acceptance of a feeds catalog.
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

/** What the Alerts page says when it refuses an Unlock or a Lock to a user with "Deny Config Write". */
const PFB_ALERTS_CONFIG_READONLY = "Your account has 'Deny Config Write', so it cannot change a temporary unlock.";

/**
 * Apply an Alerts IP mutation after the page has filtered its inputs. Issue #1508: Core holds the temporary IP unlocks and is
 * their only writer, so an Unlock (until $expires, Unix seconds) and a Lock only ask Core ($call, pfb_core_call()), which has the
 * Outpost punch or restore the live table and its alias file. A Suppress and a Whitelist store their customlist entry for the next
 * Update (pfb_alerts_setting_saved()) and end the address's unlock as exempt.
 *
 * @param callable(string, array, ?string, int): array{status: int, body: ?array, error: ?string} $call pfb_core_call()
 * @return array{redirect: bool, savemsg: string}
 */
function pfb_alerts_ip_action($action, string $ip, string $table, string $descr, array $clists, callable $call, int $expires = 0): array
{
	$result = ['redirect' => TRUE, 'savemsg' => ''];

	if ($action === 'addsuppress') {
		$is_v6  = strpos($ip, ':') !== FALSE;
		$family = $is_v6 ? 6 : 4;

		$supp_key       = $is_v6 ? 'ipsuppression_v6' : 'ipsuppression';
		$cfg_key_path   = $is_v6 ? 'ip/v6suppression' : 'ip/v4suppression';	// issue #1931: gateway key
		$host_line      = $is_v6 ? "{$ip}/128" : "{$ip}/32";
		$supp_data      = isset($clists[$supp_key]['data']) && is_array($clists[$supp_key]['data'])
			? $clists[$supp_key]['data'] : [];
		if (isset($supp_data[$host_line])) {
			$result['savemsg'] = gettext("Host IP address {$ip} already exists in the IPv{$family} Suppression customlist.");
		} elseif (pfb_ip_suppressed($ip, array_keys($supp_data))) {
			$result['savemsg'] = gettext("Host IP address {$ip} is already covered by an existing IPv{$family} Suppression entry.");
		} else {
			$supp_dat = $host_line;
			if (!empty($descr)) {
				$supp_dat .= " # {$descr}";
			}
			$result['savemsg'] = gettext("Host IP address {$ip} was added to the IPv{$family} Suppression customlist.") . PFB_ALERTS_NEXT_UPDATE;
			$data = '';
			foreach ($supp_data as $line) {
				$data .= "{$line}";
			}
			$data .= "{$supp_dat}\r\n";
			$clists[$supp_key]['base64'] = pfb_text_area_encode($data);
			PfbConfig::write($cfg_key_path, $clists[$supp_key]['base64']);
			if (pfb_dns_config_write_failed(write_config("pfBlockerNG: Added {$ip} to the IPv{$family} Suppression customlist", FALSE))) {
				// not stored: nothing is pending and the address's temporary unlock stays
				$result['savemsg'] = gettext("Host IP address {$ip} was not added to the IPv{$family} Suppression customlist.") . PFB_ALERTS_NOT_SAVED;
				return $result;
			}
			pfb_alerts_setting_saved($call);
		}
		// issue #2670: durable suppress replaces the temporary unlock
		$result['savemsg'] .= pfb_alerts_ip_exempt($call, $ip, $table);
		return $result;
	}

	if (($action === 'unlock' || $action === 'lock') && pfb_alerts_user_config_readonly()) {
		$result['savemsg'] = "The IP [ {$ip} ] was not changed: " . PFB_ALERTS_CONFIG_READONLY;
		return $result;
	}

	if ($action === 'unlock') {
		$r = pfb_ip_unlock_toggle($call, 'unlock', $ip, $table, $expires);
		if ($r['error'] !== NULL) {
			$result['savemsg'] = "The IP [ {$ip} ] was not unlocked from every feed that blocks it: {$r['error']}.";
		} elseif ($r['queued']) {
			$result['savemsg'] = "The Unlock of IP [ {$ip} ] is queued. It takes effect once the running Update or change has ended.";
		} else {
			$result['savemsg'] = "The IP [ {$ip} ] has been temporarily Unlocked from the feeds of table [ {$table} ] and of every Deny table until " . date('Y-m-d H:i', $expires) . '!';
		}
		return $result;
	}

	if ($action === 'lock') {
		$r = pfb_ip_unlock_toggle($call, 'lock', $ip, $table);
		if ($r['error'] !== NULL) {
			$result['savemsg'] = "The IP [ {$ip} ] was not re-locked into every table that lists it: {$r['error']}.";
		} elseif (!$r['sent']) {
			$result['savemsg'] = "The IP [ {$ip} ] is not temporarily unlocked from table [ {$table} ].";
		} elseif ($r['queued']) {
			$result['savemsg'] = "The re-lock of IP [ {$ip} ] is queued. It takes effect once the running Update or change has ended.";
		} else {
			$result['savemsg'] = "The IP [ {$ip} ] has been re-locked into every table that lists it!";
		}
		return $result;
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
			// issue #2670: already permitted — still end the temporary unlock, and say when Core did not
			$result['savemsg'] = pfb_alerts_ip_exempt($call, $ip, $table);
			if ($result['savemsg'] !== '') {
				$result['savemsg'] = "The IP [ {$ip} ] is already in the Permit alias [ {$table} ]." . $result['savemsg'];
			} else {
				$result['redirect'] = FALSE;
			}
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
			// not stored: nothing is pending and the address's temporary unlock stays
			$result['savemsg'] = "The IP [ {$ip} ] was not added to the [ {$table} ] Permit Alias customlist." . PFB_ALERTS_NOT_SAVED;
			return $result;
		}
		pfb_alerts_setting_saved($call);
		$result['savemsg'] = "The IP [ {$ip} ] has been added to the [ {$table} ] Permit Alias customlist." . PFB_ALERTS_NEXT_UPDATE;
		// issue #2670: durable permit replaces the temporary unlock
		$result['savemsg'] .= pfb_alerts_ip_exempt($call, $ip, $table);
		return $result;
	}

	$result['savemsg'] = gettext('Cannot Lock/Unlock - Invalid action.');
	return $result;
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
 *            ('hook_post_' + '.star') is at most 15 bytes, so 200 leaves headroom
 *            while still rejecting a pathological value.
 *   $lang -- 'star' | 'sh' | 'py' (also the file extension). ADR-12 addendum: PHP is NOT
 *            offered (the owner resolved the issue #1669 language fork against
 *            widening the runner's accepted-extension contract) -- 'php' or any
 *            other value -> NULL.
 *
 * On success returns 'hook_<when>_<core>.<lang>' -- a bare basename, matching
 * exactly the hook_<when>_*.{sh,py,star} pattern pfb_hook_scripts()/
 * pfb_hook_script_valid() already gate on, so a composed name is always one the
 * picker will also offer once it exists on disk.
 */
function pfb_hook_editor_compose_filename(string $when, string $core, string $lang): ?string {
	if ($when !== 'pre' && $when !== 'post') {
		return NULL;
	}
	if (!array_key_exists($lang, pfb_edit_hooks_languages())) {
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
 * / Core's hook runner, go/pfb_core/hooks):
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
 * The PFB_* env-var names Core's hook runner exports, as pinned by the runner source
 * (go/pfb_core/hooks and the Core Updater's hook stages, go/pfb_core/update/stages.go)
 * and documented verbatim on the Hooks tab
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
		"  PFB_IP_CHANGED         -- 1 if a firewall rule changed this pass, else 0 (new contents: PFB_CHANGED_IP_ALIASES)\n" .
		"  PFB_DNSBL_CHANGED      -- 1 if the DNSBL side changed this pass, else 0\n" .
		"  PFB_STATUS             -- overall pass status (currently always 'ok')\n" .
		"  PFB_CHANGED_IP_ALIASES   -- space-separated pfB_* aliases updated this pass\n" .
		"  PFB_CHANGED_DNSBL_GROUPS -- space-separated DNSBL_* groups updated this pass\n";

	if ($lang === 'star') {
		return pfb_hook_editor_star_template($when_label);
	}
	// issue #4322: shell and Python hooks are deprecated in favour of Starlark (#4365).
	$deprecated = "# DEPRECATED: shell and Python hooks are deprecated.\n" .
		"# Starlark (.star) is the preferred hook language.\n";
	if ($lang === 'py') {
		// The runner execs a hook through its own #! line, and the package provides no Python for hooks:
		// the author names the interpreter on their box.
		$header = "#!/path/to/python3\n" . $deprecated .
			"# Replace the first line with the path of a Python 3 interpreter installed on this box;\n" .
			"# pfBlockerNG provides none for hooks, and the hook is skipped until it exists.\n";
		$comment = "#\n# " . str_replace("\n", "\n# ", rtrim($contract)) . "\n#\n";
		$body = "import os\n" .
			"\n" .
			"print(\"Firing {} hook (trigger: {})\".format(os.environ.get('PFB_WHEN'), os.environ.get('PFB_TRIGGER')))\n";
		return $header . $comment . "\n" . $body;
	}

	$header = "#!/bin/sh\n" . $deprecated;
	$comment = "#\n# " . str_replace("\n", "\n# ", rtrim($contract)) . "\n#\n";
	$body = "echo \"Firing \${PFB_WHEN} hook (trigger: \${PFB_TRIGGER})\"\n";
	return $header . $comment . "\n" . $body;
}

/** Template for a new Starlark hook (issue #4365): hook(ctx), its context and builtins, as starscript.Context gives them. */
function pfb_hook_editor_star_template(string $when_label): string {
	return "# pfBlockerNG update hook, created as a '{$when_label}' hook. pfBlockerNG Core runs hook(ctx)\n" .
		"# during the update pass, as the unprivileged account " . PFB_CORE_USER . ".\n" .
		"# A failure (fail(), an error) or a timeout is logged and the update continues. At its timeout the hook is stopped (SIGTERM, then SIGKILL).\n" .
		"#\n" .
		"# ctx on every hook:\n" .
		"#   ctx[\"when\"]                 \"pre\" or \"post\"\n" .
		"#   ctx[\"trigger\"]              \"cron\", \"update\" or \"force-reload\"\n" .
		"#   ctx[\"post_install\"]         True on the post-install/upgrade resync\n" .
		"#   ctx[\"pre_uninstall\"]        True on the pre-deinstall teardown\n" .
		"#   ctx[\"pkg_op\"]               \"install\", \"upgrade\", \"reinstall\", \"delete\" or \"\"\n" .
		"# ctx on 'post' hooks only:\n" .
		"#   ctx[\"ip_changed\"]           True if a firewall rule changed this pass (new contents: changed_ip_aliases)\n" .
		"#   ctx[\"dnsbl_changed\"]        True if the DNSBL side changed this pass\n" .
		"#   ctx[\"status\"]               the pass status (currently always \"ok\")\n" .
		"#   ctx[\"changed_ip_aliases\"]   list of the pfB_* aliases updated this pass\n" .
		"#   ctx[\"changed_dnsbl_groups\"] list of the DNSBL_* groups updated this pass\n" .
		"#\n" .
		"# Builtins, besides json and load() of .star files in the hook folder:\n" .
		"#   print(...)                             a line in the pfBlockerNG log\n" .
		"#   csv.read_row(line)                     the list of fields of one line of CSV: [] for an empty line,\n" .
		"#                                          and maybe fewer than the others for a damaged one\n" .
		"#   http.get(url, headers = {}, timeout = 30, follow_redirects = False)\n" .
		"#   http.post(url, body, headers = {}, timeout = 30, follow_redirects = False)\n" .
		"#                                          {\"status\", \"body\"}\n" .
		"#                                          a redirect fails the request without follow_redirects = True; one from HTTPS to HTTP always does\n" .
		"\n" .
		"def hook(ctx):\n" .
		"    print(\"Firing %s hook (trigger: %s)\" % (ctx[\"when\"], ctx[\"trigger\"]))\n";
}

/*
 * Picks the hook editor's language ('star' | 'py' | 'sh', issue #1669 and #4365 --
 * python + shell only, no PHP per the ADR-12 addendum) from $script's own extension --
 * the same basename pfb_hook_scripts()/pfb_hook_script_valid() already gate to
 * hook_<when>_*.{sh,py,star}. $fallback (itself coerced to 'star'|'py'|'sh', default 'sh') is used
 * when $script is empty (nothing loaded yet -- a fresh page load or a failed create
 * POST) or carries an unrecognised extension, so this never returns anything outside
 * {'star', 'py', 'sh'} for the page to echo into the JS init.
 */
function pfb_hook_editor_lang_for(string $script, string $fallback): string {
	$ext = ($script !== '') ? strtolower(pathinfo($script, PATHINFO_EXTENSION)) : '';
	foreach ([$ext, $fallback] as $lang) {
		if (array_key_exists($lang, pfb_edit_hooks_languages())) {
			return $lang;
		}
	}
	return 'sh';
}

/** Return the shared Update sub-tabs with the requested tab active. */
function pfb_edit_hooks_tabs(string $active): array
{
	return [
		[gettext('Run'), $active === 'run', '/pfblockerng/pfblockerng_update.php'],
		[gettext('Hooks'), $active === 'hooks', '/pfblockerng/pfblockerng_hooks.php'],
		[gettext('Edit Hooks'), $active === 'edit', '/pfblockerng/pfblockerng_edit_hooks.php'],
		[gettext('Edit List Scripts'), $active === 'lists', '/pfblockerng/pfblockerng_edit_list_scripts.php'],
	];
}

/** Build the default Edit Hooks request state, with an optional redirect. */
function pfb_edit_hooks_default_state(?string $redirect = NULL): array
{
	return [
		'errors' => [], 'sel_when' => '', 'sel_script' => '', 'content' => '',
		'new_core' => '', 'new_lang' => 'star', 'new_when' => '', 'notice' => NULL,
		'redirect' => $redirect,
	];
}

/** Shared warning content for the root-equivalent Edit Hooks surface. */
function pfb_edit_hooks_warning(): array
{
	return [
		'style' => 'danger',
		'title' => gettext('Advanced Users Only'),
		'message' => gettext('The capabilities offered here can be dangerous. No support is available. Of the scripts selected and enabled on <strong>Hooks</strong>, shell and Python scripts run <strong>as root</strong> during updates, and Starlark ones as the <code>_pfblockerng</code> account. Saving a script here does not enable it. Edit only scripts you trust.'),
	];
}

/** Return the redirect used when the page's secondary privilege gate refuses access. */
function pfb_edit_hooks_access(bool $allowed): ?string
{
	return $allowed ? NULL : '/index.php';
}

/**
 * The refusal the hook and list-script editors show for a posted script that holds a NUL byte, naming its lines (1-based,
 * any line ending); NULL when the script holds none. A script is code: removing a line silently would change what it does.
 */
function pfb_script_nul_error(string $script): ?string
{
	if (!str_contains($script, "\0")) {
		return NULL;
	}
	$lines = [];
	foreach (preg_split('/\r\n|\r|\n/', $script) as $i => $row) {
		if (str_contains($row, "\0")) {
			$lines[] = $i + 1;
		}
	}
	return sprintf(
		count($lines) === 1
			? gettext('The script has a NUL byte on line %s -- that line was removed from the editor. Review the script before saving again.')
			: gettext('The script has NUL bytes on lines %s -- those lines were removed from the editor. Review the script before saving again.'),
		implode(', ', $lines)
	);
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

/** The create flow's Language options: Starlark, then shell and Python, deprecated (issue #4322, #4365). */
function pfb_edit_hooks_languages(): array
{
	return ['star' => gettext('Starlark'), 'sh' => gettext('Shell (deprecated)'), 'py' => gettext('Python (deprecated)')];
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
 * issue #1732: the shared no-shell launcher for the sh/py lint probes and the Regex List check
 * (pfb_dnsbl_regex_validation_errors(), #4322): an argv-array proc_open() with a tmpfile stderr,
 * an 8192-byte stdin write loop and NUL-scrubbed stderr, so every probe shares one launch path. Content is piped on stdin only -- never written to disk,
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
 * issue #4322: the Python a .py hook's #! line names, for its lint: pfBlockerNG provides none. Only an absolute
 * path to a program named python* counts (any further #! arguments are dropped), so that a #! line naming anything
 * else is never run on unsaved text; otherwise '' (the checker is unavailable).
 */
function pfb_lint_py_interpreter(string $content): string {
	if (!str_starts_with($content, '#!')) {
		return '';
	}
	$fields = preg_split('/\s+/', trim(explode("\n", substr($content, 2), 2)[0]));
	$program = $fields[0] ?? '';
	return (str_starts_with($program, '/') && preg_match('/^python[0-9.]*$/', basename($program)) === 1) ? $program : '';
}

/*
 * issue #1732: the pfblockerng_lint.php dispatcher -- one lang-keyed entry point over
 * the three validators above. Sanitizes via the shared pfb_sanitize_text_area() (issue
 * #1723) helper first, the same idiom pfblockerng_dnsbl.php and
 * pfblockerng_edit_hooks.php's save handlers run at ingestion -- lint must judge what
 * a list save would persist, not the raw POST (a hook or list script with a NUL is refused, not saved).
 * $python/$sh/$timeout_bin/$coreDir default
 * to the live appliance's (null) and exist as parameters only so tests can substitute fixture
 * interpreters and a stand-in pfb-core.
 */
function pfb_lint_diagnostics(
	string $lang,
	string $content,
	bool $cap,
	?string $python = null,
	?string $sh = null,
	?string $timeout_bin = null,
	?string $coreDir = null
): array {
	$content = pfb_sanitize_text_area($content);
	$timeout_bin ??= '/usr/bin/timeout';
	return match ($lang) {
		// issue #1868: the advisory description-length notes ride the lint path
		// only — pfb_dnsbl_regex_validation_errors() (what save consults) never
		// sees them, so a long description warns without blocking a save.
		'regex' => array_merge(
			pfb_lint_parse_regex_errors(
				pfb_dnsbl_regex_validation_errors($content, $cap, $coreDir ?? PFB_CORE_DIR, $timeout_bin)
			),
			pfb_dnsbl_regex_description_warnings($content)
		),
		'sh' => pfb_lint_sh_diagnostics($content, $sh ?? '/bin/sh', $timeout_bin),
		'py' => pfb_lint_py_diagnostics($content, $python ?? pfb_lint_py_interpreter($content), $timeout_bin),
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
?>
