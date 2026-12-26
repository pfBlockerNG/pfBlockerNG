<?php
/*
 * pfblockerng_crowdsec.inc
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

// The CrowdSec bouncer, a module of pfBlockerNG Core (go/pfb_core/crowdsec, #4303): its Settings, rules and status. docs/specs/crowdsec-integration.md, D2-D7.

const PFB_CROWDSEC_PAGE = '/pfblockerng/pfblockerng_crowdsec.php';
const PFB_CROWDSEC_STATUS_PAGE = '/pfblockerng/pfblockerng_crowdsec_status.php';
// Present while the bouncer's rules are in the filter (pfb_crowdsec_apply()): a change of whether it should run reloads the filter
const PFB_CROWDSEC_RULES_MARK = '/var/db/pfb_outpost/crowdsec_rules.on';
// The status's address families (go/pfb_core/crowdsec ipTypes) and their tables (D3)
const PFB_CROWDSEC_TABLES = ['ipv4' => 'crowdsec_v4', 'ipv6' => 'crowdsec_v6'];
// Each family's inbound and outbound rule's tracker (ridentifier, #4159), which filterlog logs; fixed across reloads and upgrades.
// Nine digits: above pfSense's fixed (10000-13999) and negated-rule (10000000 + n) trackers, below its own rules' (1000000000 + n),
// every GUI rule's (its creation time) and pfBlockerNG's own (ten digits).
const PFB_CROWDSEC_TRACKERS = ['ipv4' => ['in' => 177400401, 'out' => 177400402], 'ipv6' => ['in' => 177400601, 'out' => 177400602]];
// The Status subtab's lookup (D7): the whole request's time limit, and the largest answer read
const PFB_CROWDSEC_LOOKUP_TIMEOUT = 5;
const PFB_CROWDSEC_LOOKUP_MAX = 1048576;
// The Status subtab's log: how much of the system log's end it reads
const PFB_CROWDSEC_LOG_WINDOW = 1048576;
// The compressions pfSense offers for rotated logs: the file's suffix, and what reads it
const PFB_CROWDSEC_LOG_COMPRESSION = ['.bz2' => '/usr/bin/bzcat', '.gz' => '/usr/bin/zcat', '.xz' => '/usr/bin/xzcat', '.zst' => '/usr/bin/zstdcat'];
const PFB_CROWDSEC_LOG_LEVELS = ['debug', 'info', 'warning', 'error'];
const PFB_CROWDSEC_TAG_PATTERN = '/^[A-Za-z0-9_-]{1,63}$/D';
// The bouncer key (D2): it travels in a request header, so no whitespace or control character
const PFB_CROWDSEC_KEY_PATTERN = '/^[\x21-\x7e]{1,256}$/D';
const PFB_CROWDSEC_SITE_KEY_PATTERN = '/^[A-Za-z0-9_-]{1,256}$/D';	// the captcha page holds it in an attribute as it is
// The section's fields in the spec's order, and those the generated rules depend on (the enable and the rule settings)
const PFB_CROWDSEC_FIELDS = ['enable', 'lapi_url', 'api_key', 'log_level', 'rules_all_interfaces', 'rules_interfaces', 'rules_log',
	'rules_tag', 'rule_v4', 'rule_v6', 'appsec_url', 'appsec_timeout', 'appsec_failure_action', 'captcha_provider', 'captcha_site_key',
	'captcha_secret'];
// #4767: the captcha providers Core's SPOA serves, as CrowdSec's own HAProxy bouncer does
const PFB_CROWDSEC_CAPTCHA_PROVIDERS = ['turnstile' => 'Cloudflare Turnstile', 'hcaptcha' => 'hCaptcha', 'recaptcha' => 'Google reCAPTCHA'];
const PFB_CROWDSEC_RULE_FIELDS = ['enable', 'rules_all_interfaces', 'rules_interfaces', 'rules_log', 'rules_tag', 'rule_v4', 'rule_v6'];

/**
 * The stored settings, each read through the gateway: toggles as PfbToggle, the rest as strings (an empty stored element reads '').
 *
 * @return array<string, PfbToggle|string> field => value, in PFB_CROWDSEC_FIELDS order
 */
function pfb_crowdsec_settings(): array {
	$settings = [];
	foreach (PFB_CROWDSEC_FIELDS as $field) {
		$value = PfbConfig::read("crowdsec/{$field}");
		$settings[$field] = ($value instanceof PfbToggle || is_string($value)) ? $value : '';
	}
	return $settings;
}

/**
 * Core's read-only `crowdsec` projection (#4303 slice C): what Core runs the bouncer with, from the stored settings. A value the page
 * never stores reads as its default (an unknown log level or failure action, an empty timeout), and a key the page
 * would refuse as none, so that config.xml never holds Core's settings hostage. tests/core/fixtures/settings_crowdsec_parity.json.
 *
 * @return array<string, bool|string>
 */
function pfb_core_crowdsec_settings(): array {
	$s = pfb_crowdsec_settings();
	$text = static fn(string $field, string $default): string => ($s[$field] ?? '') !== '' && is_string($s[$field]) ? $s[$field] : $default;
	$key = is_string($s['api_key']) && preg_match(PFB_CROWDSEC_KEY_PATTERN, $s['api_key']) ? $s['api_key'] : '';
	return [
		'enabled'             => $s['enable'] === PfbToggle::On,
		'lapiUrl'             => $text('lapi_url', ''),
		'apiKey'              => $key,
		'logLevel'            => in_array($s['log_level'], PFB_CROWDSEC_LOG_LEVELS, TRUE) ? $s['log_level'] : 'info',
		'spoa'                => PfbConfig::read('ip/spoa_enable') === PfbToggle::On,	// #4749: one switch for the one listener
		'appsecUrl'           => $text('appsec_url', ''),
		'appsecTimeout'       => $text('appsec_timeout', PFB_CROWDSEC_APPSEC_DEFAULT_TIMEOUT),
		'appsecFailureAction' => in_array($s['appsec_failure_action'], PFB_CROWDSEC_APPSEC_FAILURE_ACTIONS, TRUE) ? $s['appsec_failure_action'] : 'passthrough',
		'captchaProvider'     => is_string($s['captcha_provider']) && isset(PFB_CROWDSEC_CAPTCHA_PROVIDERS[$s['captcha_provider']]) ? $s['captcha_provider'] : '',
		'captchaSiteKey'      => $text('captcha_site_key', ''),
		'captchaSecret'       => $text('captcha_secret', ''),
	];
}

/** Whether Core can serve a captcha (#4767): a known provider, its site key and this node's secret, as Core's projection reads them. */
function pfb_crowdsec_captcha_configured(): bool {
	$s = pfb_core_crowdsec_settings();
	return $s['captchaProvider'] !== '' && $s['captchaSiteKey'] !== '' && $s['captchaSecret'] !== '';
}

/**
 * Why the bouncer does not run (D4, shown by D7), or NULL when it should: pfBlockerNG's master enable, the CrowdSec enable, and a key
 * stored on this node. The master enable is $pfb['enable'] once pfb_global() loaded it (a removal turns it off in its own process), else
 * the stored one: pfSense's filter reload calls the rule hook without loading pfBlockerNG's globals.
 */
function pfb_crowdsec_off_reason(): ?string {
	global $pfb;

	if (($pfb['enable'] ?? PfbConfig::read('gen/enable_cb')) !== PfbToggle::On) {
		return gettext('pfBlockerNG is disabled');
	}
	if (PfbConfig::read('crowdsec/enable') !== PfbToggle::On) {
		return gettext('CrowdSec is disabled');
	}
	// A key the Settings would refuse is none, as Core's crowdsec projection reads it (pfb_core_crowdsec_settings())
	$key = PfbConfig::read('crowdsec/api_key');
	return (is_string($key) && preg_match(PFB_CROWDSEC_KEY_PATTERN, $key)) ? NULL : gettext('no bouncer API key is stored on this node');
}

/** Should the bouncer run (D4): pfb_crowdsec_off_reason() finds no reason against it. */
function pfb_crowdsec_should_run(): bool {
	return pfb_crowdsec_off_reason() === NULL;
}

/**
 * An http:// or https:// URL with a host, and no credentials, query or fragment: what the bouncer accepts as its api_url (its
 * config check, go/pfb_core/crowdsec config.go, parses it with net/url). A character a URL never holds unencoded (ASCII space, quotes, <, >,
 * \, ^, `, {, |, }) is refused, as is a % that starts no escape and an authority net/url refuses: the host is a name without
 * brackets, colons or escapes, or a bracketed IPv6 address with an optional %25 zone, and the port, when there is a colon, is
 * digits only. The URL reaches a JSON file and curl, never a shell, so $ ' ; & ( * ! pass.
 */
function pfb_crowdsec_url_valid(string $url): bool {
	if (strlen($url) > 2048 || preg_match('/[\x00-\x20"<>\\\\^`{|}\x7f]|%(?![0-9A-Fa-f]{2})/', $url) || str_contains($url, '?')
	    || str_contains($url, '#') || !preg_match('~^https?://([^/]*)~i', $url, $m)
	    || !preg_match('~^(?:\[([0-9A-Fa-f:.]+)(?:%25[^%\]/]+)?\]|([^\[\]:%@]+))(?::[0-9]*)?$~D', $m[1], $a)) {
		return FALSE;
	}
	return ($a[2] ?? '') !== '' || filter_var($a[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== FALSE;
}

/**
 * Validate a Settings save (D2). The URL is sanitized once, here (pfb_sanitize_text(), issue #1723); the key and the tag are
 * checked as posted, so a control or format character or outer whitespace in either is refused, not stripped. A checkbox is on
 * only when posted as 'on'. An empty key field keeps $storedKey, and an empty captcha secret field $storedCaptchaSecret while the
 * provider stays $storedCaptchaProvider: another provider never gets its secret (#4767). No message names the key or the secret.
 *
 * @param array<string, mixed> $post the posted form
 * @param list<string> $interfaces this node's configured interfaces (get_configured_interface_with_descr() keys)
 * @return array{values: array<string, string>, errors: list<string>} the section's values to store (toggles 'on' or ''), and the
 *   input errors; values is to be stored only when errors is empty
 */
function pfb_crowdsec_validate(array $post, string $storedKey, array $interfaces, string $storedCaptchaSecret = '',
    string $storedCaptchaProvider = ''): array {
	$errors = [];
	// Narrower than the sanitize-at-ingestion rule: a stripped key or tag is a different value than the one typed, which D2 refuses
	$raw = static fn (string $field): ?string => is_string($value = $post[$field] ?? '') ? $value : NULL;
	$toggle = static fn (string $field): string => (($post[$field] ?? '') === 'on') ? 'on' : '';
	$values = ['enable' => $toggle('enable')];
	$enabled = $values['enable'] === 'on';

	$url = is_string($post['lapi_url'] ?? '') ? pfb_sanitize_text($post['lapi_url'] ?? '') : NULL;
	if ($url === NULL || ($url !== '' && !pfb_crowdsec_url_valid($url))) {
		$errors[] = gettext('The Remote LAPI URL must be an http:// or https:// URL with a host, without credentials, query or fragment.');
	} elseif ($url === '' && $enabled) {
		$errors[] = gettext('Enter the Remote LAPI URL to enable the bouncer.');
	}
	$values['lapi_url'] = $url ?? '';

	$key = $raw('api_key');
	$values['api_key'] = $storedKey;
	if ($key === NULL || ($key !== '' && !preg_match(PFB_CROWDSEC_KEY_PATTERN, $key))) {
		$errors[] = gettext('The Bouncer API key must be 1 to 256 printable ASCII characters, without spaces.');
	} elseif ($key !== '') {
		$values['api_key'] = $key;
	} elseif ($storedKey === '' && $enabled) {
		$errors[] = gettext('Enter the Bouncer API key to enable the bouncer.');
	}

	$level = $post['log_level'] ?? NULL;
	if (!is_string($level) || !in_array($level, PFB_CROWDSEC_LOG_LEVELS, TRUE)) {
		$errors[] = gettext('The log level must be one of debug, info, warning or error.');
		$level = 'info';
	}
	$values['log_level'] = $level;

	$values['rules_all_interfaces'] = $toggle('rules_all_interfaces');
	$chosen = $post['rules_interfaces'] ?? [];
	if (!is_array($chosen) || array_filter($chosen, static fn (mixed $i): bool => !is_string($i) || !in_array($i, $interfaces, TRUE)) !== []) {
		$errors[] = gettext('Each selected interface must be one of the configured interfaces.');
		$chosen = [];
	} elseif ($chosen === [] && $values['rules_all_interfaces'] === '') {
		$errors[] = gettext('Select at least one interface, or apply the rules to all interfaces.');
	}
	$values['rules_interfaces'] = implode(',', array_unique($chosen));

	$values['rules_log'] = $toggle('rules_log');
	$tag = $raw('rules_tag');
	if ($tag === NULL || ($tag !== '' && !preg_match(PFB_CROWDSEC_TAG_PATTERN, $tag))) {
		$errors[] = gettext('The Tag must be empty, or 1 to 63 letters, digits, _ or -.');
		$tag = '';
	}
	$values['rules_tag'] = $tag;
	$values['rule_v4'] = $toggle('rule_v4');
	$values['rule_v6'] = $toggle('rule_v6');

	$appsecUrl = is_string($post['appsec_url'] ?? '') ? pfb_sanitize_text($post['appsec_url'] ?? '') : NULL;
	if ($appsecUrl === NULL || ($appsecUrl !== '' && !pfb_crowdsec_url_valid($appsecUrl))) {
		$errors[] = gettext('The AppSec Engine URL must be an http:// or https:// URL with a host, without credentials, query or fragment.');
		$appsecUrl = '';
	}
	$values['appsec_url'] = $appsecUrl;

	$appsecTimeout = is_string($post['appsec_timeout'] ?? '') ? pfb_sanitize_text($post['appsec_timeout'] ?? '') : NULL;
	if ($appsecTimeout === '') {
		$appsecTimeout = PFB_CROWDSEC_APPSEC_DEFAULT_TIMEOUT;
	}
	if ($appsecTimeout === NULL || !pfb_spoa_timeout_valid($appsecTimeout)) {
		$errors[] = gettext('The AppSec Timeout must be between 50ms and 30s, for example 500ms or 2s.');
		$appsecTimeout = PFB_CROWDSEC_APPSEC_DEFAULT_TIMEOUT;
	}
	$values['appsec_timeout'] = $appsecTimeout;

	$appsecAction = $post['appsec_failure_action'] ?? 'passthrough';
	if (!is_string($appsecAction) || !in_array($appsecAction, PFB_CROWDSEC_APPSEC_FAILURE_ACTIONS, TRUE)) {
		$errors[] = gettext('The AppSec Failure Action must be Passthrough or Deny.');
		$appsecAction = 'passthrough';
	}
	$values['appsec_failure_action'] = $appsecAction;

	$provider = $post['captcha_provider'] ?? '';
	if (!is_string($provider) || ($provider !== '' && !isset(PFB_CROWDSEC_CAPTCHA_PROVIDERS[$provider]))) {
		$errors[] = gettext('The captcha provider must be Cloudflare Turnstile, hCaptcha or Google reCAPTCHA.');
		$provider = $storedCaptchaProvider;
	}
	$values['captcha_provider'] = $provider;
	$siteKey = $raw('captcha_site_key');
	if ($siteKey === NULL || ($siteKey !== '' && !preg_match(PFB_CROWDSEC_SITE_KEY_PATTERN, $siteKey))) {
		$errors[] = gettext('The captcha site key must be 1 to 256 letters, digits, hyphens or underscores.');
		$siteKey = '';
	}
	$values['captcha_site_key'] = $siteKey;
	$secret = $raw('captcha_secret');
	$values['captcha_secret'] = $provider === $storedCaptchaProvider ? $storedCaptchaSecret : '';
	if ($secret === NULL || ($secret !== '' && !preg_match(PFB_CROWDSEC_KEY_PATTERN, $secret))) {
		$errors[] = gettext('The captcha secret must be 1 to 256 printable ASCII characters, without spaces.');
	} elseif ($secret !== '') {
		$values['captcha_secret'] = $secret;
	}
	if ($provider !== '' && $errors === [] && ($siteKey === '' || $values['captcha_secret'] === '')) {
		$errors[] = gettext('Enter the captcha site key and secret to use a captcha provider.');
	}

	return ['values' => $values, 'errors' => $errors];
}

/**
 * Apply the "should run" decision (D4, #4303): Core runs the bouncer from its settings, so this tells Core they changed (a Core that does
 * not run reads them when it starts). Called by pfb_crowdsec_resync() (every trigger, the Settings save included), never by the update pass.
 *
 * @param bool $tellCore FALSE from the installer (#4386): the Core it has just started reads the settings itself
 * @return bool TRUE when the bouncer was turned on or off (PFB_CROWDSEC_RULES_MARK appeared or went): its rules change, so the caller
 *   reloads the filter
 */
function pfb_crowdsec_apply(bool $tellCore = TRUE): bool {
	global $pfb;

	$mark = $pfb['crowdsec_rules_mark'] ?? PFB_CROWDSEC_RULES_MARK;
	$was = is_file($mark);
	$on = pfb_crowdsec_should_run();
	if ($tellCore) {
		pfb_core_settings_changed(NULL, TRUE);
	}
	if ($on && !$was) {
		@touch($mark);
	} elseif (!$on && $was) {
		@unlink($mark);
	}
	return $on !== $was;
}

/** The settings the generated rules depend on, as read now: a save that changes one reloads the filter. */
function pfb_crowdsec_rule_state(): array {
	return array_intersect_key(pfb_crowdsec_settings(), array_flip(PFB_CROWDSEC_RULE_FIELDS));
}

/**
 * The Settings subtab's save (D4): store $values (pfb_crowdsec_validate()'s, over the section's other keys), then
 * pfb_crowdsec_resync() with whether a rule setting changed. CrowdSec is independent of Updates (issue #6100), so the save also sends the
 * change to the peers of a manual XMLRPC sync whose scope carries it; pfSense's HA sync carries it in the automatic mode.
 *
 * @param array<string, string> $values
 * @return bool FALSE when pfSense did not write config.xml (#4812): nothing is applied, and the settings read as stored again
 */
function pfb_crowdsec_save(array $values): bool {
	$section = PfbConfig::readSection(PFB_SECTIONS['crowdsec']);
	$before = pfb_crowdsec_rule_state();
	PfbConfig::writeSection(PFB_SECTIONS['crowdsec'], array_replace(is_array($section) ? $section : [], $values));
	if (pfb_dns_config_write_failed(write_config('pfBlockerNG: save the CrowdSec settings'))) {
		return FALSE;
	}
	pfb_crowdsec_resync($before !== pfb_crowdsec_rule_state());
	if (pfb_sync_manual_scope() === 'policy') {	// the legacy scopes carry no CrowdSec section
		pfblockerng_sync_on_changes(['pfblockerngcrowdsec']);	// the changes of other pages wait for the Update that sends them
	}
	return TRUE;
}

/**
 * Apply the bouncer for a trigger outside its Settings (D4): the master enable's save, the wizard, an XMLRPC receive that changed
 * the master enable or the CrowdSec section, and the installer. Writes the rule hook's registration when it is missing, applies the
 * decision, and reloads the filter when the rules changed: the bouncer was turned on or off, or the hook was registered while it
 * should run, or the caller says a rule setting changed ($rulesChanged, the Settings save). $tellCore is pfb_crowdsec_apply()'s.
 */
function pfb_crowdsec_resync(bool $rulesChanged = FALSE, bool $tellCore = TRUE): void {
	$registered = pfb_crowdsec_register_rule_hook();
	$turned = pfb_crowdsec_apply($tellCore);
	if ($turned || $rulesChanged || ($registered && pfb_crowdsec_should_run())) {
		filter_configure();
	}
}

/**
 * Print the CrowdSec pages' tab rows: pfBlockerNG's top row with IP selected, the IP row with CrowdSec selected (#4749), the row with
 * $page (PFB_CROWDSEC_PAGE or PFB_CROWDSEC_STATUS_PAGE) selected, and the pending-changes box.
 */
function pfb_crowdsec_display_tabs(string $page): void {
	$get_req = pfb_alerts_default_page();

	$tab_array	= array();
	$tab_array[]	= array(gettext('General'),	FALSE,	'/pfblockerng/pfblockerng_general.php');
	$tab_array[]	= array(gettext('IP'),		TRUE,	'/pfblockerng/pfblockerng_ip.php');
	$tab_array[]	= array(gettext('DNS'),		FALSE,	'/pfblockerng/pfblockerng_dns_general.php');
	$tab_array[]	= array(gettext('Update'),	FALSE,	'/pfblockerng/pfblockerng_update.php');
	$tab_array[]	= array(gettext('Reports'),	FALSE,	"/pfblockerng/pfblockerng_alerts.php{$get_req}");
	$tab_array[]	= array(gettext('Feeds'),	FALSE,	'/pfblockerng/pfblockerng_feeds.php');
	$tab_array[]	= array(gettext('Logs'),	FALSE,	'/pfblockerng/pfblockerng_log.php');
	$tab_array[]	= array(gettext('Diagnostics'),	FALSE,	'/pfblockerng/pfblockerng_diagnostics.php');
	$tab_array[]	= array(gettext('Sync'),	FALSE,	'/pfblockerng/pfblockerng_sync.php');
	pfb_software_add_tab($tab_array);
	display_top_tabs($tab_array, TRUE);

	$tab_array	= array();
	$tab_array[]	= array(gettext('General'),	FALSE,	'/pfblockerng/pfblockerng_ip.php');
	$tab_array[]	= array(gettext('IPv4'),	FALSE,	'/pfblockerng/pfblockerng_category.php?type=ipv4');
	$tab_array[]	= array(gettext('IPv6'),	FALSE,	'/pfblockerng/pfblockerng_category.php?type=ipv6');
	$tab_array[]	= array(gettext('GeoIP'),	FALSE,	'/pfblockerng/pfblockerng_category.php?type=geoip');
	$tab_array[]	= array(gettext('Reputation'),	FALSE,	'/pfblockerng/pfblockerng_reputation.php');
	$tab_array[]	= array(gettext('CrowdSec'),	TRUE,	PFB_CROWDSEC_PAGE);
	display_top_tabs($tab_array, TRUE);

	$tab_array = array(
		array(gettext('Settings'), $page === PFB_CROWDSEC_PAGE, PFB_CROWDSEC_PAGE),
		array(gettext('Status'), $page === PFB_CROWDSEC_STATUS_PAGE, PFB_CROWDSEC_STATUS_PAGE),
	);
	display_top_tabs($tab_array, TRUE);
	pfb_print_pending_changes_box();
}

/**
 * The running bouncer's status (D1, go/pfb_core/crowdsec status.go), as Core's CrowdSecStatus answers it, checked field by field: NULL
 * when Core does not answer, no bouncer runs, or the status is not the bouncer's shape (each count an integer from 0 up to PHP_INT_MAX,
 * a positive update frequency, both families in `banned` and `dropped`).
 *
 * @param ?callable $call pfb_core_call() by default (a test seam)
 * @return array{version: string, start_time: int, update_frequency_seconds: int, updated_at: int, last_pull: int, last_error_time: int,
 *   last_error: string, lapi_requests: int, lapi_errors: int, banned: array<string, array{total: int, origins: array<array-key, int>}>,
 *   dropped: array<string, array{packets: int, bytes: int}>}|null families keyed as PFB_CROWDSEC_TABLES; an origin may read back as an
 *   int key (PHP array keys)
 */
function pfb_crowdsec_status(?callable $call = NULL): ?array {
	$call ??= 'pfb_core_call';
	$r = $call('CrowdSecStatus', []);
	if (($r['status'] ?? 0) !== 200 || !is_array($r['body']['status'] ?? NULL)) {
		return NULL;
	}
	// Every container in the status is a map: an origins map keyed "0".."n-1" must not come back as a list
	$raw = (string) json_encode($r['body']['status'], JSON_FORCE_OBJECT);
	// Objects stay objects, so a JSON list is never taken for a map; an integer beyond PHP_INT_MAX decodes as a float and is refused
	$doc = json_decode($raw, FALSE, 8);
	$get = static fn (mixed $object, string $key): mixed => ($object instanceof stdClass && property_exists($object, $key)) ? $object->$key : NULL;
	$count = static fn (mixed $value): ?int => (is_int($value) && $value >= 0) ? $value : NULL;

	$status = array('version' => $get($doc, 'version'), 'last_error' => $get($doc, 'last_error'));
	foreach (array('start_time', 'update_frequency_seconds', 'updated_at', 'last_pull', 'last_error_time', 'lapi_requests', 'lapi_errors') as $field) {
		$status[$field] = $count($get($doc, $field));
	}
	if (!is_string($status['version']) || !is_string($status['last_error']) || in_array(NULL, $status, TRUE)
	    || $status['update_frequency_seconds'] === 0) {
		return NULL;
	}
	foreach (array_keys(PFB_CROWDSEC_TABLES) as $family) {
		$bans = $get($get($doc, 'banned'), $family);
		$origins = $get($bans, 'origins');
		// An empty JSON list is as empty as the {} Go writes for no origins
		$origins = $origins instanceof stdClass ? array_map($count, get_object_vars($origins)) : ($origins === array() ? array() : NULL);
		$dropped = $get($get($doc, 'dropped'), $family);
		$status['banned'][$family] = array('total' => $count($get($bans, 'total')), 'origins' => $origins);
		$status['dropped'][$family] = array('packets' => $count($get($dropped, 'packets')), 'bytes' => $count($get($dropped, 'bytes')));
		if ($origins === NULL || in_array(NULL, $origins, TRUE) || in_array(NULL, $status['banned'][$family], TRUE)
		    || in_array(NULL, $status['dropped'][$family], TRUE)) {
			return NULL;
		}
	}
	$spoaRaw = $get($doc, 'spoa');
	if ($spoaRaw instanceof stdClass) {
		$spoa = [
			'enabled'        => (bool) $get($spoaRaw, 'enabled'),
			'appsec_enabled' => (bool) $get($spoaRaw, 'appsec_enabled'),
		];
		foreach (['lookups', 'blocked', 'appsec_lookups', 'appsec_blocked', 'appsec_errors', 'captcha_served', 'captcha_solved', 'entries_v4', 'entries_v6'] as $sf) {
			$spoa[$sf] = $count($get($spoaRaw, $sf)) ?? 0;
		}
		$status['spoa'] = $spoa;
	}
	return $status;
}

/**
 * A status is fresh while it is at most three update intervals old (D6); older, the bouncer has stopped publishing it. One written
 * more than an interval in the future is not fresh either: after the clock steps back it would otherwise stay fresh however old it gets.
 */
function pfb_crowdsec_status_fresh(array $status, int $now): bool {
	$age = $now - $status['updated_at'];
	return $age <= 3 * $status['update_frequency_seconds'] && $age >= -$status['update_frequency_seconds'];
}

/**
 * One table's entries as `pfctl -t <table> -T show` lists them (D7), or NULL when pfctl fails, as it does for a table that does not exist.
 *
 * @return list<string>|null
 */
function pfb_crowdsec_table_entries(string $table): ?array {
	global $pfb;

	$out = array();
	exec(escapeshellarg($pfb['pfctl'] ?? '/sbin/pfctl') . ' -t ' . escapeshellarg($table) . ' -T show 2>/dev/null', $out, $rc);
	return $rc === 0 ? array_values(array_filter(array_map('trim', $out), static fn (string $entry): bool => $entry !== '')) : NULL;
}

/**
 * The last $lines lines of the system log tagged pfb_crowdsec (D7; the bouncer's syslog tag), oldest first, in either of pfSense's
 * log formats (BSD `<time> <host> pfb_crowdsec[<pid>]:`, or RFC 5424 `<pri>1 <time> <host> pfb_crowdsec`). When $log holds fewer,
 * because newsyslog has just rotated it, the newest rotated log gives the rest (issue #5131). Only the last PFB_CROWDSEC_LOG_WINDOW
 * bytes of each are read, without the partial line they start inside.
 *
 * @return list<string>
 */
function pfb_crowdsec_log_tail(string $log = '/var/log/system.log', int $lines = 50): array {
	$tagged = pfb_crowdsec_log_rows($log);
	if (count($tagged) < $lines) {
		// The uncompressed name first: it is removed only once its compressed file is complete
		foreach (array('' => '') + PFB_CROWDSEC_LOG_COMPRESSION as $suffix => $cat) {
			$older = is_file("{$log}.0{$suffix}") ? pfb_crowdsec_log_rows("{$log}.0{$suffix}", $cat) : array();
			if ($older !== array()) {
				$tagged = array_merge($older, $tagged);
				break;
			}
		}
	}
	return array_slice($tagged, -$lines);
}

/**
 * The lines tagged pfb_crowdsec in the last PFB_CROWDSEC_LOG_WINDOW bytes of $log, which $cat uncompresses ('': it is not compressed).
 *
 * @return list<string>
 */
function pfb_crowdsec_log_rows(string $log, string $cat = ''): array {
	// One byte before the window as well: up to the first newline is the line the window starts inside (or nothing, when it starts
	// a line), a fragment that could pass for a line of its own
	$read = PFB_CROWDSEC_LOG_WINDOW + 1;
	$file = escapeshellarg($log);
	$tail = "/usr/bin/tail -c {$read}";
	$text = (string) shell_exec($cat === '' ? "{$tail} {$file} 2>/dev/null" : "{$cat} {$file} 2>/dev/null | {$tail}");
	$rows = explode("\n", mb_scrub($text, 'UTF-8'));
	if (strlen($text) === $read) {
		array_shift($rows);
	}
	$tagged = preg_grep('/^(?:\S+\s+\d+\s+\d\d:\d\d:\d\d\s+\S+\s+pfb_crowdsec(?:\[\d+\])?:|<\d+>1\s+\S+\s+\S+\s+pfb_crowdsec\s)/', $rows);
	return array_values($tagged);
}

/**
 * The Status subtab's lookup (D7): the decisions the LAPI at $url holds for $ip, from `GET /v1/decisions?ip=<ip>` with the bouncer key.
 * $ip must be an IP address, else nothing is sent. The key is never part of the result.
 *
 * @param callable(string, string): array{status: int, body: string, error: string}|null $get the request (NULL: pfb_crowdsec_lapi_get())
 * @return array{error: ?string, decisions: list<array{value: string, scope: string, origin: string, scenario: string, type: string,
 *   duration: string}>}
 */
function pfb_crowdsec_lookup(string $ip, string $url, string $key, ?callable $get = NULL): array {
	$fail = static fn (string $error): array => array('error' => $error, 'decisions' => array());
	if (filter_var($ip, FILTER_VALIDATE_IP) === FALSE) {
		return $fail(gettext('The lookup address is not an IP address.'));
	}
	// Both as the Settings accept them: the URL http(s) only, the key fit for a request header. A stored value may come from elsewhere.
	if (!pfb_crowdsec_url_valid($url) || !preg_match(PFB_CROWDSEC_KEY_PATTERN, $key)) {
		return $fail(gettext('Store the Remote LAPI URL and the Bouncer API key on the Settings subtab first.'));
	}
	$answer = ($get ?? 'pfb_crowdsec_lapi_get')(rtrim($url, '/') . '/v1/decisions?ip=' . rawurlencode($ip), $key);
	if ($answer['error'] !== '') {
		return $fail(sprintf(gettext('The LAPI request failed: %s'), $answer['error']));
	}
	if ($answer['status'] !== 200) {
		return $fail(sprintf(gettext('The LAPI answered HTTP %d.'), $answer['status']));
	}
	// The LAPI answers `null` when no decision matches
	$list = json_decode($answer['body'], TRUE, 8);
	if ($list === NULL && trim($answer['body']) === 'null') {
		return array('error' => NULL, 'decisions' => array());
	}
	if (!is_array($list) || !array_is_list($list) || array_filter($list, 'is_array') !== $list) {
		return $fail(gettext('The LAPI answer is not a list of decisions.'));
	}
	$decisions = array();
	foreach ($list as $decision) {
		$row = array();
		foreach (array('value', 'scope', 'origin', 'scenario', 'type', 'duration') as $field) {
			$row[$field] = is_scalar($decision[$field] ?? NULL) ? (string) $decision[$field] : '';
		}
		$decisions[] = $row;
	}
	return array('error' => NULL, 'decisions' => $decisions);
}

/**
 * GET $url with the bouncer key, PFB_CROWDSEC_LOOKUP_TIMEOUT seconds for the whole request and no redirect (it would carry the key
 * elsewhere). An answer larger than PFB_CROWDSEC_LOOKUP_MAX is a failed request.
 *
 * @return array{status: int, body: string, error: string} error is '' on success; it never carries the key
 */
function pfb_crowdsec_lapi_get(string $url, string $key): array {
	$body = '';
	$ch = curl_init($url);
	curl_setopt_array($ch, array(
		CURLOPT_HTTPGET        => TRUE,
		CURLOPT_HTTPHEADER     => array("X-Api-Key: {$key}", 'Accept: application/json', 'User-Agent: pfBlockerNG'),
		CURLOPT_TIMEOUT        => PFB_CROWDSEC_LOOKUP_TIMEOUT,
		CURLOPT_CONNECTTIMEOUT => PFB_CROWDSEC_LOOKUP_TIMEOUT,
		CURLOPT_FOLLOWLOCATION => FALSE,
		CURLOPT_NOSIGNAL       => TRUE,
		CURLOPT_WRITEFUNCTION  => static function ($ch, string $chunk) use (&$body): int {
			if (strlen($body) + strlen($chunk) > PFB_CROWDSEC_LOOKUP_MAX) {
				return 0;
			}
			$body .= $chunk;
			return strlen($chunk);
		},
	));
	// No curl_close(): a no-op since PHP 8.0, deprecated in 8.5
	$ok = curl_exec($ch);
	return array(
		'status' => (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE),
		'body'   => $body,
		'error'  => $ok === FALSE ? (curl_error($ch) ?: gettext('no answer')) : '',
	);
}

/**
 * Name the rule hook in pfBlockerNG's installedpackages/package/<n>/filter_rule_function, which pfSense reads on every filter
 * reload (D5). pfSense's install_package_xml() sets it from <filter_rules_needed> in memory only, then runs the install command,
 * whose pfb_global() re-reads config.xml and drops it; so each trigger that applies the bouncer registers it here (D4, #4139).
 *
 * @return bool TRUE when it wrote the registration (the filter has not reloaded with the hook yet)
 */
function pfb_crowdsec_register_rule_hook(): bool {
	foreach (config_get_path('installedpackages/package', []) as $idx => $pkg) {
		if (($pkg['configurationfile'] ?? '') === 'pfblockerng.xml') {
			if (($pkg['filter_rule_function'] ?? '') === 'pfb_crowdsec_rules') {
				break;
			}
			config_set_path("installedpackages/package/{$idx}/filter_rule_function", 'pfb_crowdsec_rules');
			write_config('[pfBlockerNG] register the CrowdSec rule hook');
			return TRUE;
		}
	}
	return FALSE;
}

/**
 * The families the bouncer's rules cover (D5), as `family number => the rules' `on` clause`: each enabled family, `on` the selected
 * interfaces' real names for that family unless "all interfaces" is on, and a family with none of them left is not covered.
 *
 * @param array<string, PfbToggle|string> $s pfb_crowdsec_settings()
 * @return array<int, string> 4 / 6 => '' (every interface) or ' on { <real names> }'
 */
function pfb_crowdsec_rule_families(array $s): array {
	$selected = $s['rules_all_interfaces'] === PfbToggle::On ? NULL : explode(',', (string) $s['rules_interfaces']);
	$families = [];
	foreach (['4' => ['rule_v4', 'inet'], '6' => ['rule_v6', 'inet6']] as $n => [$field, $af]) {
		if ($s[$field] !== PfbToggle::On) {
			continue;
		}
		$on = '';
		if ($selected !== NULL) {
			// Per family: a 6rd or 6to4 WAN carries its IPv6 on <name>_stf
			$real = array_filter(array_map(static fn (string $i): ?string => get_real_interface($i, $af), $selected));
			if ($real === []) {
				continue;
			}
			$on = ' on { ' . implode(' ', $real) . ' }';
		}
		$families[$n] = $on;
	}
	return $families;
}

/**
 * pfSense's filter_rule_function (pfblockerng.xml filter_rules_needed), called for each rule type on every filter reload (D5).
 * Only `pfearly`, and only while the bouncer should run: per enabled family an inbound rule (the bouncer's counter parser reads its
 * shape) and an outbound one, `on` the selected interfaces' real names for that family unless "all interfaces" is on (a family with
 * none left gets no rules), each with its fixed tracker (#4159), `log` and `tag` when set. A rule's name is its first label, which
 * pfSense CE's firewall log shows, and again a `descr=` label, which pfSense versions with keyed labels show. A stored tag the
 * Settings would refuse is left out: it reaches the ruleset verbatim.
 * The tables are never declared: the bouncer creates them. The first call registers pfb_crowdsec_filter_reloaded() to run when this
 * process ends, whether or not the bouncer should run: the Outpost reads pf's rules again on that notice (#4723).
 */
function pfb_crowdsec_rules(string $type): string {
	static $registered = FALSE;

	if ($type !== 'pfearly') {
		return '';
	}
	if (!$registered) {
		// Only the reload's own process tells Core: a process it forks inherits the shutdown function
		$pid = getmypid();
		register_shutdown_function(static function () use ($pid): void {
			if (getmypid() === $pid) {
				pfb_crowdsec_filter_reloaded();
			}
		});
		$registered = TRUE;
	}
	if (!pfb_crowdsec_should_run()) {
		return '';
	}
	$s = pfb_crowdsec_settings();
	$log = $s['rules_log'] === PfbToggle::On ? ' log' : '';
	// Quoted: unquoted, pf reads a tag such as `123` or `quick` as a number or a keyword, and pfSense then drops every rule here
	$tag = is_string($s['rules_tag']) && preg_match(PFB_CROWDSEC_TAG_PATTERN, $s['rules_tag']) ? " tag \"{$s['rules_tag']}\"" : '';

	$rules = '';
	foreach (pfb_crowdsec_rule_families($s) as $n => $on) {
		$af = $n === 4 ? 'inet' : 'inet6';
		$table = PFB_CROWDSEC_TABLES["ipv{$n}"];
		$id = PFB_CROWDSEC_TRACKERS["ipv{$n}"];
		$in = (string) pfb_crowdsec_rule_name($id['in']);
		$out = (string) pfb_crowdsec_rule_name($id['out']);
		$rules .= "block drop in{$log} quick{$on} {$af} from <{$table}> to any label \"{$in}\" label \"descr={$in}\" ridentifier {$id['in']}{$tag}\n"
		    . "block drop out{$log} quick{$on} {$af} from any to <{$table}> label \"{$out}\" label \"descr={$out}\" ridentifier {$id['out']}{$tag}\n";
	}
	return $rules;
}

/**
 * The bouncer's rules as filter/rule rows (#4161), while it should run: per family it covers the inbound and the outbound rule, each
 * naming its table on the side it matches and carrying its tracker, so the dashboard widget counts them and their packets with
 * pfBlockerNG's own rules (pfb_rule_alias_packets()).
 *
 * @return list<array{descr: string, tracker: int, type: string, source: array{address: string}, destination: array{address: string}}>
 */
function pfb_crowdsec_widget_rules(): array {
	if (!pfb_crowdsec_should_run()) {
		return [];
	}
	$rows = [];
	foreach (array_keys(pfb_crowdsec_rule_families(pfb_crowdsec_settings())) as $n) {
		$table = PFB_CROWDSEC_TABLES["ipv{$n}"];
		$id = PFB_CROWDSEC_TRACKERS["ipv{$n}"];
		$rows[] = ['descr' => pfb_crowdsec_rule_name($id['in']), 'tracker' => $id['in'], 'type' => 'block', 'source' => ['address' => $table],
			'destination' => ['address' => 'any']];
		$rows[] = ['descr' => pfb_crowdsec_rule_name($id['out']), 'tracker' => $id['out'], 'type' => 'block', 'source' => ['address' => 'any'],
			'destination' => ['address' => $table]];
	}
	return $rows;
}

/**
 * Every one of the bouncer's rule trackers (PFB_CROWDSEC_TRACKERS), as one list.
 *
 * @return list<int>
 */
function pfb_crowdsec_tracker_ids(): array {
	return array_merge(...array_values(array_map('array_values', PFB_CROWDSEC_TRACKERS)));
}

/**
 * The name of the bouncer's rule a tracker identifies (D5): "CrowdSec IPv4", "CrowdSec IPv4 out", "CrowdSec IPv6" or "CrowdSec IPv6 out";
 * NULL for any other tracker.
 */
function pfb_crowdsec_rule_name(int $tracker): ?string {
	foreach (PFB_CROWDSEC_TRACKERS as $family => $ids) {
		if (($dir = array_search($tracker, $ids, TRUE)) !== FALSE) {
			return 'CrowdSec IPv' . substr($family, -1) . ($dir === 'out' ? ' out' : '');
		}
	}
	return NULL;
}

/**
 * After a filter reload (D5): the Outpost, which the call passes through, reads pf's rules again for the filter log's events (#4723), and
 * pfB-DNS reads the platform document again. The bouncer is not told: each of its pulls repairs a table that went missing (#4332). The
 * reload's process waits 2 s at most for Core. With an alias of exempt destinations (#5744), Core reads the settings again before that: the
 * alias may have a new name (pfb_alias_rename_followup()), which the platform document has from then on.
 *
 * @param ?callable $call pfb_core_call() by default (a test seam)
 */
function pfb_crowdsec_filter_reloaded(?callable $call = NULL): void {
	$call ??= 'pfb_core_call';
	if (PfbConfig::read('dns/pfb_zta_exempt') !== '') {
		$call('SettingsChanged', [], NULL, 2);
	}
	$call('FilterReloaded', [], NULL, 2);
}

/**
 * Package removal (D4): the bouncer stopped with Core, which keeps its tables; remove them and the rules mark.
 */
function pfb_crowdsec_teardown(): void {
	global $pfb;

	foreach (PFB_CROWDSEC_TABLES as $table) {
		mwexec(escapeshellarg($pfb['pfctl'] ?? '/sbin/pfctl') . ' -t ' . escapeshellarg($table) . ' -T kill', TRUE);
	}
	unlink_if_exists($pfb['crowdsec_rules_mark'] ?? PFB_CROWDSEC_RULES_MARK);
}
