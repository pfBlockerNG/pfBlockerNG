<?php
/*
 * pfblockerng_ip.php
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2016-2026 Rubicon Communications, LLC (Netgate)
 * Copyright (c) 2015-2024 BBcan177@gmail.com
 * All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the \"License\");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an \"AS IS\" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

require_once('guiconfig.inc');
require_once('globals.inc');
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');

global $pfb;
pfb_global();

$pfb['iconfig'] = PfbConfig::readSection('installedpackages/pfblockerngipsettings/config/0');

// issue #1875 step 2b: gate the CM6 live-highlight overlay for v4suppression/v6suppression,
// same $pfb_syntaxhl_on idiom pfblockerng_dnsbl.php establishes at its line 38.
$pfb_syntaxhl_on = pfb_editor_enabled();

$pfb_ip_editor = pfb_ip_editor_render($pfb_syntaxhl_on);

$pconfig = array();
// issue #2123: the seven checkbox defaults below are owned by the registry (ADR-29),
// not restated here; PfbConfig::read() applies each one when the key is absent and
// returns the PfbToggle the render compares. A validation-error redisplay replaces
// $pconfig with raw $_POST (see below), so the renders still run the value through
// the toggle read adapter -- that call is the POST-redisplay adapter, not a second
// declaration of the default.
$pconfig['enable_dup']		= PfbConfig::read('ip/enable_dup');
$pconfig['enable_agg']		= PfbConfig::read('ip/enable_agg');

// ADR-11: opt-in per-type aggregate ("Uber") aliases. CSV scalar, gateway-registered
// (general section); presented here beside CIDR Aggregation. Default none -> [''] selects
// nothing in the multi-select. Options defined here (before the POST handler) so the
// save-time sanitiser and the rendered select share one source of allowed values.
// Stored VALUES are Deny/Permit/Match/Native; Native's label keeps "Alias Native".
$options_pfb_agg_types		= [ 'Deny' => pfb_text('ip.aggregated_aliases.deny'), 'Permit' => pfb_text('ip.aggregated_aliases.permit'),
					'Match' => pfb_text('ip.aggregated_aliases.match'), 'Native' => pfb_text('ip.aggregated_aliases.native') ];
$pconfig['pfb_agg_types']	= explode(',', (string) PfbConfig::read('gen/pfb_agg_types'));

// ADR-40: alias-table apply mode (gateway-registered, general section).
$options_pfb_alias_delta_mode	= [ 'auto' => pfb_text('ip.table_apply_mode.auto'), 'delta' => pfb_text('ip.table_apply_mode.delta'),
					'replace' => pfb_text('ip.table_apply_mode.replace') ];
$pconfig['pfb_alias_delta_mode']	= (string) PfbConfig::read('gen/pfb_alias_delta_mode')->toStored();
$pconfig['pfb_alias_delta_batch']	= pfb_alias_delta_batch_clamp((string) PfbConfig::read('gen/pfb_alias_delta_batch'));

// Default 'on' owned by the registry (ADR-29, issue #1907); PfbConfig::read applies it
// when absent.
$pconfig['suppression']		= PfbConfig::read('ip/suppression');
// issue #3413: global Suppression CIDR Limit, absent -> Disabled by the registry default.
$pconfig['suppression_cidr']	= PfbConfig::read('ip/suppression_cidr');
$pconfig['suppression_cidr_v6']	= PfbConfig::read('ip/suppression_cidr_v6');

$pconfig['enable_log']		= PfbConfig::read('ip/enable_log');
$pconfig['enable_rdns']		= PfbConfig::read('ip/enable_rdns');
$pconfig['ip_placeholder']	= PfbConfig::read('ip/ip_placeholder');
$pconfig['geoip_provider']	= PfbConfig::read('ip/geoip_provider');
$pconfig['maxmind_locale']	= PfbConfig::read('ip/maxmind_locale');
$pconfig['asn_reporting']	= PfbConfig::read('ip/asn_reporting');
// issue #2922: asn_token is masked/write-only; never load the stored token into the form.
$pconfig['asn_token']		= $_POST['asn_token'] ?? '';
$pconfig['asn_provider']	= PfbConfig::read('ip/asn_provider');
$pconfig['ip2location_token']	= $_POST['ip2location_token'] ?? '';	// so is this one
$pconfig['maxmind_account']	= PfbConfig::read('ip/maxmind_account');
// issue #924: maxmind_key is masked/write-only -- never populate it from the stored value.
// A GET renders blank; a validation-error redisplay preserves the just-typed $_POST value
// (like every other field), never PfbConfig/iconfig.
$pconfig['maxmind_key']		= $_POST['maxmind_key'] ?? '';
$pconfig['inbound_interface']	= pfb_csv_list(PfbConfig::read('ip/inbound_interface'));
$pconfig['inbound_deny_action']	= PfbConfig::read('ip/inbound_deny_action');
$pconfig['outbound_interface']	= pfb_csv_list(PfbConfig::read('ip/outbound_interface'));
$pconfig['outbound_deny_action']= PfbConfig::read('ip/outbound_deny_action');
$pconfig['enable_float']	= PfbConfig::read('ip/enable_float');
$pconfig['fw_self_outbound']	= PfbConfig::read('ip/fw_self_outbound');
$pconfig['pass_order']		= PfbConfig::read('ip/pass_order');
$pconfig['autorule_suffix']	= PfbConfig::read('ip/autorule_suffix');
$pconfig['killstates']		= PfbConfig::read('ip/killstates');
$pconfig['v4suppression']	= pfb_b64_text(PfbConfig::read('ip/v4suppression'));
// v6suppression may remain absent until the first post-upgrade save; the registered
// empty default reaches the same decoder fallback as the former guarded section read.
$pconfig['v6suppression']	= pfb_b64_text(PfbConfig::read('ip/v6suppression'));
$pconfig['spoa_enable']		= PfbConfig::read('ip/spoa_enable');
$pconfig['spoa_listen']		= PfbConfig::read('ip/spoa_listen');
$pconfig['spoa_aliases']	= PfbConfig::read('ip/spoa_aliases');

// Select array options
$options_asn_reporting 		= [	'disabled'	=> pfb_text('common.disabled'),
					'week'		=> pfb_text('ip.asn_reporting.week'),
					'24hour'	=> pfb_text('ip.asn_reporting.24hour'),
					'12hour'	=> pfb_text('ip.asn_reporting.12hour'),
					'4hour'		=> pfb_text('ip.asn_reporting.4hour'),
					'1hour'		=> pfb_text('ip.asn_reporting.1hour') ];

$options_geoip_provider		= [	'maxmind' => pfb_text('ip.geoip_provider.maxmind'), 'ipinfo' => pfb_text('ip.geoip_provider.ipinfo'),
					'ip2location' => pfb_text('ip.geoip_provider.ip2location') ];

$options_asn_provider		= [	'ipinfo' => pfb_text('ip.asn_provider.ipinfo'), 'ip2location' => pfb_text('ip.asn_provider.ip2location') ];

$options_maxmind_locale		= [	'en' => pfb_text('ip.maxmind_locale.en'), 'fr' => pfb_text('ip.maxmind_locale.fr'),
					'pt-BR' => pfb_text('ip.maxmind_locale.pt-BR'), 'de' => pfb_text('ip.maxmind_locale.de'),
					'ja' => pfb_text('ip.maxmind_locale.ja'), 'zh-CN' => pfb_text('ip.maxmind_locale.zh-CN'),
					'es' => pfb_text('ip.maxmind_locale.es') ];

$options_inbound_interface	= $options_outbound_interface		= pfb_build_if_list(TRUE, FALSE);
$options_inbound_deny_action	= $options_outbound_deny_action		= [ 'block' => pfb_text('ip.rule_action.block'), 'reject' => pfb_text('ip.rule_action.reject') ];
$options_interface_cnt		= count($options_inbound_interface) ?: '1';

$options_pass_order		= [	'order_0' => pfb_text('ip.rule_order.order_0'),
					'order_1' => pfb_text('ip.rule_order.order_1'),
					'order_2' => pfb_text('ip.rule_order.order_2'),
					'order_3' => pfb_text('ip.rule_order.order_3'),
					'order_4' => pfb_text('ip.rule_order.order_4') ];

// 'auto rule' and 'AR' are the text put on the rules, so they are not translated
$options_autorule_suffix = [ 'autorule' => 'auto rule', 'standard' => pfb_text('ip.rule_suffix.standard'), 'ar' => 'AR' ];
$options_suppression_cidr	= [ 'Disabled' => pfb_text('common.disabled') ] + array_combine(range(1, 17, 1), range(1, 17, 1));
$options_suppression_cidr_v6	= [ 'Disabled' => pfb_text('common.disabled') ] + array_combine(range(1, 64, 1), range(1, 64, 1));

// $input_errors is read unconditionally in the render section below, so it must be
// defined on every request path (incl. a POST without 'save'). Initialise it once.
$input_errors = array();

// Validate input fields and save
if ($_POST) {
	if (isset($_POST['save'])) {

		unset($savemsg);

		// issue #1777: reject an array-valued field ('asn_token[]=x') before any
		// string sink below Array-to-string-converts on it -- same idea as
		// pfblockerng_category_edit.php (issue #1106), but NOT the same guard
		// shape: unlike category_edit, this page has genuine multi-select fields
		// -- pfSense's Form_Select(..., TRUE) appends '[]' to the POST name, so a
		// real browser legitimately posts those as arrays and a guard over every
		// $_POST key would reject and blank them on every save. Excluding the
		// multi-selects (a small, stable set this page owns) rather than listing
		// the scalar fields keeps every present and future scalar field covered:
		// beyond the #1723 sanitize loops below, pfb_alias_delta_mode reaches
		// array_key_exists(), which is a fatal TypeError on an array, and
		// pfb_alias_delta_batch reaches a (string) cast.
		$pfb_multiselect_fields = array('inbound_interface', 'outbound_interface', 'pfb_agg_types');
		foreach (array_keys($_POST) as $pfb_post_field) {
			if (!is_scalar($_POST[$pfb_post_field]) && !in_array($pfb_post_field, $pfb_multiselect_fields, TRUE)) {
				$input_errors[] = pfb_text('common.error.invalid_field', ['field' => htmlspecialchars($pfb_post_field)]);
				$_POST[$pfb_post_field] = '';
			}
		}

		// issue #1723: sanitize at ingestion -- first step, before any evaluation.
		foreach (array('ip_placeholder', 'asn_token', 'ip2location_token', 'autorule_suffix', 'maxmind_account', 'maxmind_key', 'spoa_listen', 'spoa_aliases') as $pfb_text_field) {
			$_POST[$pfb_text_field] = pfb_sanitize_text((string) ($_POST[$pfb_text_field] ?? ''));
		}
		foreach (array('v4suppression', 'v6suppression') as $pfb_text_area_field) {
			$_POST[$pfb_text_area_field] = pfb_sanitize_text_area((string) ($_POST[$pfb_text_area_field] ?? ''));
		}

		// Validate Select field options
		$select_options = array(	'asn_reporting'		=> 'disabled',
						'geoip_provider'	=> 'maxmind',
						'asn_provider'		=> 'ipinfo',
						'maxmind_locale'	=> 'en',
						'inbound_deny_action'	=> 'block',
						'outbound_deny_action'	=> 'reject',
						'pass_order'		=> 'order_0', 
						'autorule_suffix'	=> 'autorule',
						'suppression_cidr'	=> 'Disabled',
						'suppression_cidr_v6'	=> 'Disabled'
						);

		foreach ($select_options as $s_option => $s_default) {
			if (is_array($_POST[$s_option])) {
				$_POST[$s_option] = $s_default;
			}
			elseif (!array_key_exists($_POST[$s_option], ${"options_$s_option"})) {
				$_POST[$s_option] = $s_default;
			}
		}

		// Validate Placeholder IP address
		if (!is_ipaddrv4($_POST['ip_placeholder'])) {
			$input_errors[] = pfb_text('ip.placeholder.error.address');
		}
		else {
			$ip_validate = where_is_ipaddr_configured($_POST['ip_placeholder'], '' , TRUE, TRUE, '');
			if (count($ip_validate)) {
				$input_errors[] = pfb_text('ip.placeholder.error.in_use');
			}
		}

		if (!empty($_POST['maxmind_account']) && empty(pfb_filter($_POST['maxmind_account'], PFB_FILTER_WORD, 'ip'))) {
			$input_errors[] = pfb_text('ip.maxmind_account.error');
		}

		// issue #924: maxmind_key is masked/write-only -- a blank POST keeps the stored key, so
		// validate only a non-empty submission. Reference 'maxmind_key' suppresses pfb_filter()'s
		// failed-validation log line so the secret never reaches a log, even when rejected.
		// issue #1723: already sanitized by the ingestion prologue above -- plain read.
		$pfb_maxmind_key_post = (string) ($_POST['maxmind_key'] ?? '');
		if ($pfb_maxmind_key_post !== '' && empty(pfb_filter($pfb_maxmind_key_post, PFB_FILTER_WORD, 'maxmind_key'))) {
			$input_errors[] = pfb_text('ip.maxmind_key.error');
		}

		$pfb_asn_token_post = (string) ($_POST['asn_token'] ?? '');
		if ($pfb_asn_token_post !== '' && empty(pfb_filter($pfb_asn_token_post, PFB_FILTER_WORD, 'asn_token'))) {
			$input_errors[] = pfb_text('ip.asn_token.error');
		}

		$pfb_ip2location_token_post = (string) ($_POST['ip2location_token'] ?? '');
		if ($pfb_ip2location_token_post !== '' && empty(pfb_filter($pfb_ip2location_token_post, PFB_FILTER_WORD, 'ip2location_token'))) {
			$input_errors[] = pfb_text('ip.ip2location_token.error');
		}

		$pfb_spoa_listen_post = $_POST['spoa_listen'] !== '' ? $_POST['spoa_listen'] : PFB_CORE_SPOA_DEFAULT_LISTEN;
		if (!pfb_spoa_listen_valid($pfb_spoa_listen_post)) {
			$input_errors[] = pfb_text('ip.spoa_listen.error');
		}
		if (!pfb_spoa_aliases_valid($_POST['spoa_aliases'])) {
			$input_errors[] = pfb_text('ip.spoa_aliases.error');
		}

		// issue #1723: the ingestion prologue already normalized CRLF/CR to LF, so
		// per-line validation now splits on "\n" (the pre-#1723 "\r\n" split matched
		// a browser's raw CRLF submission; that separator no longer survives ingestion).
		$v4suppression = explode("\n", $_POST['v4suppression']);
		if (!empty($v4suppression)) {
			foreach ($v4suppression as $line) {
				$suppression_error = pfb_validate_suppression_line($line, 'ipv4');
				if ($suppression_error !== NULL) {
					$input_errors[] = $suppression_error;
				}
			}
		}

		// ADR-53: v6 sibling of the v4 validation above. explode() always returns a
		// non-empty array, so (unlike the v4 block above) this skips the vestigial
		// !empty() wrapper -- avoids replicating the pre-existing PHPStan
		// empty.variable finding baselined for v4suppression at the same call shape.
		foreach (explode("\n", $_POST['v6suppression']) as $line) {
			$suppression_error = pfb_validate_suppression_line($line, 'ipv6');
			if ($suppression_error !== NULL) {
				$input_errors[] = $suppression_error;
			}
		}

		// issue #3382: the firewall-traffic rules are applied on the Inbound interfaces. Validated
		// before the MaxMind block below, which starts a background conversion when no error is set.
		$pfb_fw_self_post = pfb_filter($_POST['fw_self_outbound'] ?? '', PFB_FILTER_ON_OFF, 'ip') ?: '';
		if (pfb_cfg_toggle_read($pfb_fw_self_post) === PfbToggle::On &&
		    !array_intersect((array)($_POST['inbound_interface'] ?? array()), array_keys($options_inbound_interface))) {
			$input_errors[] = pfb_text('ip.firewall_traffic.error.interface');
		}

		// #3977: a MaxMind locale change is only saved. The Core Updater records the locale it built the GeoIP lists with
		// and converts them again on the next scheduled or manual Update when the configured one differs (an apply runs no Extras).
		if (!array_key_exists($pconfig['maxmind_locale'], $options_maxmind_locale)) {
			$input_errors[] = pfb_text('ip.maxmind_locale.error');
		}

		if (!$input_errors) {

			// issue #1907/#2123: an unchecked checkbox is absent from $_POST, and the
			// owner-ruled empty token is what PFB_FILTER_ON_OFF already emits for it;
			// writeSection() then normalises every registered key below through its
			// registered adapter.
			$pfb['iconfig']['enable_dup']		= pfb_filter($_POST['enable_dup'] ?? '', PFB_FILTER_ON_OFF, 'ip') ?: '';
			$pfb['iconfig']['enable_agg']		= pfb_filter($_POST['enable_agg'] ?? '', PFB_FILTER_ON_OFF, 'ip') ?: '';
			$pfb['iconfig']['suppression']		= pfb_filter($_POST['suppression'] ?? '', PFB_FILTER_ON_OFF, 'ip') ?: '';
			$pfb['iconfig']['suppression_cidr']	= $_POST['suppression_cidr']					?: 'Disabled';
			$pfb['iconfig']['suppression_cidr_v6']	= $_POST['suppression_cidr_v6']					?: 'Disabled';
			$pfb['iconfig']['enable_log']		= pfb_filter($_POST['enable_log'] ?? '', PFB_FILTER_ON_OFF, 'ip') ?: '';
			$pfb['iconfig']['enable_rdns']		= pfb_filter($_POST['enable_rdns'] ?? '', PFB_FILTER_ON_OFF, 'ip') ?: '';
			$pfb['iconfig']['ip_placeholder']	= $_POST['ip_placeholder']					?: '127.1.7.7';
			$pfb['iconfig']['geoip_provider']	= $_POST['geoip_provider'];
			$pfb['iconfig']['asn_provider']		= $_POST['asn_provider'];
			$pfb['iconfig']['maxmind_locale']	= $_POST['maxmind_locale']					?: 'en';
			$pfb['iconfig']['maxmind_account']	= pfb_filter($_POST['maxmind_account'], PFB_FILTER_WORD, 'ip')	?: '';
			// issue #924: blank keeps the existing stored key -- only overwrite on a non-empty
			// submission, never clear it via a blank re-post ($pfb['iconfig']['maxmind_key']
			// already holds the current stored value from the readSection() above).
			if ($pfb_maxmind_key_post !== '') {
				$pfb['iconfig']['maxmind_key'] = pfb_filter($pfb_maxmind_key_post, PFB_FILTER_WORD, 'maxmind_key') ?: '';
			}
			$pfb['iconfig']['asn_reporting']	= $_POST['asn_reporting']					?: 'disabled';
			if ($pfb_asn_token_post !== '') {
				$pfb['iconfig']['asn_token'] = $pfb_asn_token_post;
			}
			if ($pfb_ip2location_token_post !== '') {
				$pfb['iconfig']['ip2location_token'] = $pfb_ip2location_token_post;
			}
			$pfb['iconfig']['inbound_interface']	= implode(',', (array)$_POST['inbound_interface'])		?: '';
			$pfb['iconfig']['inbound_deny_action']	= $_POST['inbound_deny_action']					?: '';
			$pfb['iconfig']['outbound_interface']	= implode(',', (array)$_POST['outbound_interface'])		?: '';
			$pfb['iconfig']['outbound_deny_action']	= $_POST['outbound_deny_action']				?: '';
			$pfb['iconfig']['enable_float']		= pfb_filter($_POST['enable_float'] ?? '', PFB_FILTER_ON_OFF, 'ip') ?: '';
			$pfb['iconfig']['fw_self_outbound']	= $pfb_fw_self_post;
			$pfb['iconfig']['pass_order']		= $_POST['pass_order']						?: 'order_0';
			$pfb['iconfig']['autorule_suffix']	= $_POST['autorule_suffix']					?: 'autorule';
			$pfb['iconfig']['killstates']		= pfb_filter($_POST['killstates'] ?? '', PFB_FILTER_ON_OFF, 'ip') ?: '';
			// issue #1723: already sanitized by the ingestion prologue -- plain encode.
			// #4454: what SPOA answers from (the lists, their aliases) is Core's spoa settings; its address the Outpost binds on the notice
			$pfb['iconfig']['v4suppression']	= base64_encode($_POST['v4suppression'] ?? '');
			$pfb['iconfig']['v6suppression']	= base64_encode($_POST['v6suppression'] ?? '');
			$pfb['iconfig']['spoa_enable']		= pfb_filter($_POST['spoa_enable'] ?? '', PFB_FILTER_ON_OFF, 'ip') ?: '';
			$pfb['iconfig']['spoa_listen']		= $pfb_spoa_listen_post;
			$pfb['iconfig']['spoa_aliases']		= $_POST['spoa_aliases'];

			// ADR-11: per-type aggregate aliases multi-select -> CSV scalar (sanitised to the
			// known option keys; default none). Gateway-registered in the general section, so
			// written via PfbConfig::write (not the IP section blob). array_keys() keeps the
			// allowed set in lockstep with $options_pfb_agg_types (defined above).
			$agg_types_post	= array_values(array_intersect(
						array_keys($options_pfb_agg_types),
						(array) ($_POST['pfb_agg_types'] ?? array())));
			PfbConfig::write('gen/pfb_agg_types', implode(',', $agg_types_post));

			// ADR-40: alias-table apply mode (gateway-registered scalar).
			$delta_mode_post = array_key_exists($_POST['pfb_alias_delta_mode'] ?? '', $options_pfb_alias_delta_mode)
				? $_POST['pfb_alias_delta_mode']
				: 'auto';
			PfbConfig::write('gen/pfb_alias_delta_mode', $delta_mode_post);

			// ADR-40: batch size — clamp to [64, 4096].  An empty field (user
			// cleared the value) must default to 512, not cast to 0 and clamp to 64.
			$_pfb_batch_raw = trim((string) ($_POST['pfb_alias_delta_batch'] ?? ''));
			PfbConfig::write('gen/pfb_alias_delta_batch', (string) pfb_alias_delta_batch_resolve($_pfb_batch_raw));

			PfbConfig::writeSection('installedpackages/pfblockerngipsettings/config/0', $pfb['iconfig']);
			if (!pfb_dns_config_write_failed(write_config('[pfBlockerNG] save IP settings'))) {
				pfb_mark_pending_changes();	// applies on the next Update, not on save
				pfb_core_settings_changed(NULL, TRUE);	// Core reads these settings (issue #4031); a failure never undoes the save
				$savemsg = pfb_country_saved_message($pconfig, $pfb['iconfig']);	// a blank key or token has kept the stored one
				if ($savemsg !== '') {
					header("Location: /pfblockerng/pfblockerng_ip.php?savemsg=" . urlencode($savemsg));
				} else {
					header('Location: /pfblockerng/pfblockerng_ip.php');
				}
				exit;
			}
			$input_errors[] = pfb_text('ip.save.error');
		}
		if ($input_errors) {
			$pconfig = $_POST;
			// A browser posts no key at all when nothing is selected.
			$pconfig['inbound_interface']	= (array)($_POST['inbound_interface'] ?? array());
			$pconfig['outbound_interface']	= (array)($_POST['outbound_interface'] ?? array());
		}
	}
}

$pgtitle = array(gettext('Firewall'), gettext('pfBlockerNG'), gettext('IP'), gettext('General'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '/pfblockerng/pfblockerng_ip.php', '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');

if ($input_errors) {
	print_input_errors($input_errors);
}

// Define default Alerts Tab href link (Top row)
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
$tab_array[]	= array(gettext('General'),	TRUE,	'/pfblockerng/pfblockerng_ip.php');
$tab_array[]	= array(gettext('IPv4'),	FALSE,	'/pfblockerng/pfblockerng_category.php?type=ipv4');
$tab_array[]	= array(gettext('IPv6'),	FALSE,	'/pfblockerng/pfblockerng_category.php?type=ipv6');
$tab_array[]	= array(gettext('GeoIP'),	FALSE,	'/pfblockerng/pfblockerng_category.php?type=geoip');
$tab_array[]	= array(gettext('Reputation'),	FALSE,	'/pfblockerng/pfblockerng_reputation.php');
$tab_array[]	= array(gettext('CrowdSec'),	FALSE,	'/pfblockerng/pfblockerng_crowdsec.php');
display_top_tabs($tab_array, TRUE);
pfb_print_pending_changes_box();

if (!$input_errors && isset($_REQUEST['savemsg'])) {
	$savemsg = htmlspecialchars($_REQUEST['savemsg']);
	print_info_box($savemsg);
}

$default = static fn(string $value): string => pfb_text_html('common.default', ['value' => $value]) . '<br />';
$default_off = $default(pfb_text('common.off'));
$warning = '<span class="text-danger">' . pfb_text_html('common.warning') . '</span> ';
// These links open a new tab
$external_link = static fn(string $url, string $text): string => '<a href="' . $url . '" target="_blank" rel="noopener noreferrer">' . htmlspecialchars($text) . '</a>';

$form = new Form(pfb_text('ip.save.label'));

$section = new Form_Section(pfb_text('ip.section.general'));
$section->addInput(new Form_StaticText(
	pfb_text('ip.links.label'),
	'<small>'
	. $external_link('/firewall_aliases.php', pfb_text('ip.links.aliases')) . '&emsp;'
	. $external_link('/firewall_rules.php', pfb_text('ip.links.rules')) . '&emsp;'
	. $external_link('/status_logs_filter.php', pfb_text('ip.links.logs')) . '</small>'
));

$section->addInput(new Form_Checkbox(
	'enable_dup',
	pfb_text('ip.deduplication.label'),
	pfb_text('common.enable'),
	pfb_cfg_toggle_read($pconfig['enable_dup'] ?? NULL) === PfbToggle::On,
	'on'
))->setHelp($default_off . pfb_text_html('ip.deduplication.help'));

$section->addInput(new Form_Checkbox(
	'enable_agg',
	pfb_text('ip.aggregation.label'),
	pfb_text('common.enable'),
	pfb_cfg_toggle_read($pconfig['enable_agg'] ?? NULL) === PfbToggle::On,
	'on'
))->setHelp($default_off . pfb_text_html('ip.aggregation.help'));

$section->addInput(new Form_Checkbox(
	'suppression',
	pfb_text('ip.suppression.label'),
	pfb_text('common.enable'),
	pfb_ip_suppression_enabled($pconfig['suppression'] ?? NULL),
	'on'
))->setHelp($default(pfb_text('common.enabled'))
	. pfb_text_html('ip.suppression.help') . ' '
	. pfb_list_section_help_note([pfb_text('ip.suppression_list.ipv4.label'), pfb_text('ip.suppression_list.ipv6.label')], FALSE)
	. '<div class="infoblock">'
	. '<p>' . pfb_text_html('ip.suppression.help.alerts') . '</p>'
	. '<p>' . pfb_text_html('ip.suppression.help.geoip') . '</p>'
	. '<p>' . pfb_text_html('ip.suppression.help.deny_only') . '</p>'
	. '</div>'
);

$group = new Form_Group(pfb_text('ip.suppression_cidr.label'));
$group->add(new Form_Select(
	'suppression_cidr',
	pfb_text('ip.suppression_cidr.ipv4.label'),
	$pconfig['suppression_cidr'],
	$options_suppression_cidr
))->setHelp(pfb_text_html('ip.suppression_cidr.default', ['value' => 8]) . '<br />'
	. pfb_text_html('ip.suppression_cidr.ipv4.help'))
  ->setAttribute('style', 'width: auto');

$group->add(new Form_Select(
	'suppression_cidr_v6',
	pfb_text('ip.suppression_cidr.ipv6.label'),
	$pconfig['suppression_cidr_v6'],
	$options_suppression_cidr_v6
))->setHelp(pfb_text_html('ip.suppression_cidr.default', ['value' => 32]) . '<br />'
	. pfb_text_html('ip.suppression_cidr.ipv6.help'))
  ->setAttribute('style', 'width: auto');
$section->add($group);

$section->addInput(new Form_Checkbox(
	'enable_log',
	pfb_text('ip.force_logging.label'),
	pfb_text('common.enable'),
	pfb_cfg_toggle_read($pconfig['enable_log'] ?? NULL) === PfbToggle::On,
	'on'
))->setHelp($default_off . pfb_text_html('ip.force_logging.help'));

$section->addInput(new Form_Checkbox(
	'enable_rdns',
	pfb_text('ip.reverse_dns.label'),
	pfb_text('common.enable'),
	pfb_cfg_toggle_read($pconfig['enable_rdns'] ?? NULL) === PfbToggle::On,
	'on'
))->setHelp($default_off . pfb_text_html('ip.reverse_dns.help') . '<br />'
	. pfb_text_html('ip.reverse_dns.help.queries'));

$section->addInput(new Form_Checkbox(
	'killstates',
	pfb_text('ip.kill_states.label'),
	pfb_text('common.enable'),
	pfb_cfg_toggle_read($pconfig['killstates'] ?? NULL) === PfbToggle::On,
	'on'
))->setHelp($default_off . pfb_text_html('ip.kill_states.help'));

$form->add($section);

$section = new Form_Section(pfb_text('ip.section.rules'));

$group = new Form_Group(pfb_text('ip.inbound_rules.label'));
$group->add(new Form_Select(
	'inbound_interface',
	pfb_text('ip.rule_interfaces.label'),
	$pconfig['inbound_interface'],
	$options_inbound_interface,
	TRUE
))->setHelp(pfb_text_html('ip.inbound_rules.interfaces.help'))
  ->setAttribute('size', $options_interface_cnt);

$group->add(new Form_Select(
	'inbound_deny_action',
	pfb_text('ip.rule_action.label'),
	$pconfig['inbound_deny_action'],
	$options_inbound_deny_action
))->setHelp($default(pfb_text('ip.rule_action.block'))
	. pfb_text_html('ip.inbound_rules.action.help'))
  ->setAttribute('style', 'width: auto');
$section->add($group);

$group = new Form_Group(pfb_text('ip.outbound_rules.label'));
$group->add(new Form_Select(
	'outbound_interface',
	pfb_text('ip.rule_interfaces.label'),
	$pconfig['outbound_interface'],
	$options_outbound_interface,
	TRUE
))->setHelp(pfb_text_html('ip.outbound_rules.interfaces.help') . '<br />'
	. pfb_text_html('ip.outbound_rules.interfaces.help.direction'))
  ->setAttribute('size', $options_interface_cnt);

$group->add(new Form_Select(
	'outbound_deny_action',
	pfb_text('ip.rule_action.label'),
	$pconfig['outbound_deny_action'],
	$options_outbound_deny_action
))->setHelp($default(pfb_text('ip.rule_action.reject'))
	. pfb_text_html('ip.outbound_rules.action.help'))
  ->setAttribute('style', 'width: auto');
$section->add($group);

$section->addInput(new Form_Checkbox(
	'enable_float',
	pfb_text('ip.floating_rules.label'),
	pfb_text('common.enable'),
	pfb_cfg_toggle_read($pconfig['enable_float'] ?? NULL) === PfbToggle::On,
	'on'
))->setHelp($default_off . pfb_text_html('ip.floating_rules.help.enabled') . '<br />'
	. pfb_text_html('ip.floating_rules.help.disabled'));

$section->addInput(new Form_Checkbox(
	'fw_self_outbound',
	pfb_text('ip.firewall_traffic.label'),
	pfb_text('common.enable'),
	pfb_cfg_toggle_read($pconfig['fw_self_outbound'] ?? NULL) === PfbToggle::On,
	'on'
))->setHelp('<p>' . pfb_text_html('ip.firewall_traffic.default') . '</p>'
	. '<p>' . pfb_text_html('ip.firewall_traffic.help') . '</p>'
	. '<p>' . $warning . pfb_text_html('ip.firewall_traffic.warning') . '</p>'
	. '<p>' . pfb_text_html('ip.firewall_traffic.help.direction') . '</p>'
	. '<ul>'
	. '<li>' . pfb_text_html('ip.firewall_traffic.help.ipv4') . '</li>'
	. '<li>' . pfb_text_html('ip.firewall_traffic.help.ipv6') . '</li>'
	. '</ul>'
);

$section->addInput(new Form_Select(
	'pass_order',
	pfb_text('ip.rule_order.label'),
	$pconfig['pass_order'],
	$options_pass_order
))->setHelp(pfb_text_html('ip.rule_order.default', ['value' => $options_pass_order['order_0']]) . '<br />'
	. '<p>' . $warning . pfb_text_html('ip.rule_order.warning') . '</p>'
	. '<div class="infoblock">'
	. '<p>' . pfb_text_html('ip.rule_order.help.alias_actions') . '</p>'
	. '<p>' . pfb_text_html('ip.rule_order.help.placement') . '</p>'
	. '</div>')
  ->setAttribute('style', 'width: auto; max-width: 100%');

$section->addInput(new Form_Select(
	'autorule_suffix',
	pfb_text('ip.rule_suffix.label'),
	$pconfig['autorule_suffix'],
	$options_autorule_suffix
))->setHelp($default($options_autorule_suffix['autorule'])
	. pfb_text_html('ip.rule_suffix.help'))
  ->setAttribute('style', 'width: auto');

$form->add($section);

$section = new Form_Section(pfb_text('ip.section.asn'));
$section->addInput(new Form_StaticText(
	pfb_text('ip.attribution.label'),
	'<small>'
	. pfb_asn_credit() . '<br />'
	. pfb_text_html('ip.attribution.schedule') . '</small>'
));

$section->addInput(new Form_Select(
	'asn_provider',
	pfb_text('ip.asn_provider.label'),
	$pconfig['asn_provider'],
	$options_asn_provider
))->setHelp($default($options_asn_provider['ipinfo']) . pfb_text_html('ip.asn_provider.help')
	. '<div class="infoblock">'
	. '<p>' . pfb_text_html('ip.asn_provider.help.own') . '</p>'
	. '<p>' . pfb_text_html('ip.asn_provider.help.ip2location') . '</p>'
	. '</div>')
  ->setAttribute('style', 'width: auto');

$section->addInput(new Form_Select(
	'asn_reporting',
	pfb_text('ip.asn_reporting.label'),
	$pconfig['asn_reporting'],
	$options_asn_reporting
))->setHelp($default(pfb_text('common.disabled')) . pfb_text_html('ip.asn_reporting.help'))
  ->setAttribute('style', 'width: auto');

$section->addInput(new Form_Input(
	'asn_token',
	pfb_text('ip.asn_token.label'),
	'password',
	$pconfig['asn_token'] ?? '',
	['placeholder' => pfb_text('ip.asn_token.placeholder')]
))->setHelp(pfb_text_html('ip.asn_token.help', [], ['link' => $external_link('https://ipinfo.io/signup', pfb_text('common.register_link'))]) . ' '
	. '<p>' . pfb_text_html('ip.asn_token.help.blocked') . '</p>'
	. '<p>' . pfb_text_html('ip.asn_token.help.stored') . '</p>')
  ->setAttribute('autocomplete', 'off');

$section->addInput(new Form_Input(
	'ip2location_token',
	pfb_text('ip.ip2location_token.label'),
	'password',
	$pconfig['ip2location_token'] ?? '',
	['placeholder' => pfb_text('ip.ip2location_token.placeholder')]
))->setHelp(pfb_text_html('ip.ip2location_token.help', [], ['link' => $external_link('https://www.ip2location.com/register', pfb_text('common.register_link'))]) . ' '
	. '<p>' . pfb_text_html('ip.asn_token.help.stored') . '</p>')
  ->setAttribute('autocomplete', 'off');

$form->add($section);
$section = new Form_Section(pfb_text('ip.section.geoip'));

$section->addInput(new Form_StaticText(
	pfb_text('ip.attribution.label'),
	'<small>'
	. pfb_country_credit() . '<br />'
	. pfb_text_html('ip.attribution.schedule') . '</small>'
));

$section->addInput(new Form_Select(
	'geoip_provider',
	pfb_text('ip.geoip_provider.label'),
	$pconfig['geoip_provider'],
	$options_geoip_provider
))->setHelp($default($options_geoip_provider['maxmind'])
	. pfb_text_html('ip.geoip_provider.help')
	. pfb_country_provider_help())
  ->setAttribute('style', 'width: auto');

$maxmind_register = pfb_text_html('ip.maxmind.register', [], ['link' => $external_link('https://www.maxmind.com/en/geolite2/signup', pfb_text('common.register_link'))]);
$section->addInput(new Form_Input(
	'maxmind_account',
	pfb_text('ip.maxmind_account.label'),
	'text',
	$pconfig['maxmind_account'],
	['placeholder' => pfb_text('ip.maxmind_account.placeholder')]
))->setHelp($maxmind_register)
  ->setAttribute('autocomplete', 'off');

$section->addInput(new Form_Input(
	'maxmind_key',
	pfb_text('ip.maxmind_key.label'),
	'password',
	$pconfig['maxmind_key'] ?? '',
	['placeholder' => pfb_text('ip.maxmind_key.placeholder')]
))->setHelp($maxmind_register . ' ' . pfb_text_html('ip.maxmind_key.help'))
  ->setAttribute('autocomplete', 'off');

$section->addInput(new Form_Select(
	'maxmind_locale',
	pfb_text('ip.maxmind_locale.label'),
	$pconfig['maxmind_locale'],
	$options_maxmind_locale
))->setHelp($default($options_maxmind_locale['en'])
	. pfb_text_html('ip.maxmind_locale.help') . '<br />'
	. pfb_text_html('ip.maxmind_locale.help.update'))
  ->setAttribute('style', 'width: auto');

$form->add($section);

$pfb_ip_anchor_layout = pfb_ip_anchor_layout_render();
$section = new Form_Section(pfb_text('ip.suppression_list.ipv4.label'), $pfb_ip_anchor_layout['suppression'], COLLAPSIBLE|SEC_CLOSED);
$suppression_text = '<p>' . pfb_text_html('ip.suppression_list.ipv4.help.range') . '</p>'
	. '<p>' . pfb_text_html('ip.suppression_list.ipv4.help.reserved') . '</p>'
	. '<p>' . pfb_text_html('ip.suppression_list.ipv4.help.format') . '</p>'
	. '<p>' . pfb_text_html('ip.suppression_list.ipv4.help.alerts') . '</p>'
	. '<p>' . pfb_text_html('ip.suppression_list.help.apply') . '</p>';

$section->addInput(new Form_Textarea(
	'v4suppression',
	'',
	$pconfig['v4suppression']
))->removeClass('form-control')
  ->addClass('row-fluid col-sm-12')
  ->setAttribute('columns', '90')
  ->setAttribute('rows', '15')
  ->setAttribute('wrap', 'off')
  ->setAttribute('style', 'width: 100%')
  ->setHelp($suppression_text);

$form->add($section);

$section = new Form_Section(pfb_text('ip.suppression_list.ipv6.label'), 'IPv6_Suppression_customlist', COLLAPSIBLE|SEC_CLOSED);
$suppression_text_v6 = '<p>' . pfb_text_html('ip.suppression_list.ipv6.help.range') . '</p>'
	. '<p>' . pfb_text_html('ip.suppression_list.ipv6.help.reserved') . '</p>'
	. '<p>' . pfb_text_html('ip.suppression_list.ipv6.help.format') . '</p>'
	. '<p>' . pfb_text_html('ip.suppression_list.ipv6.help.alerts') . '</p>'
	. '<p>' . pfb_text_html('ip.suppression_list.help.apply') . '</p>';

$section->addInput(new Form_Textarea(
	'v6suppression',
	'',
	$pconfig['v6suppression']
))->removeClass('form-control')
  ->addClass('row-fluid col-sm-12')
  ->setAttribute('columns', '90')
  ->setAttribute('rows', '15')
  ->setAttribute('wrap', 'off')
  ->setAttribute('style', 'width: 100%')
  ->setHelp($suppression_text_v6);

$form->add($section);

$section = new Form_Section(pfb_text('ip.section.advanced'), 'ip_advanced', COLLAPSIBLE|SEC_CLOSED);

$section->addInput(new Form_Select(
	'pfb_agg_types',
	pfb_text('ip.aggregated_aliases.label'),
	$pconfig['pfb_agg_types'],
	$options_pfb_agg_types,
	TRUE
))->setHelp(pfb_text_html('ip.aggregated_aliases.help')
	. '<div class="infoblock"><ul>'
	. '<li>' . pfb_text_html('ip.aggregated_aliases.help.union') . '</li>'
	. '<li>' . pfb_text_html('ip.aggregated_aliases.help.deny') . '</li>'
	. '<li>' . pfb_text_html('ip.aggregated_aliases.help.merged') . '</li>'
	. '<li>' . pfb_text_html('ip.aggregated_aliases.help.rules') . '</li>'
	. '</ul><p>' . pfb_text_html('ip.aggregated_aliases.help.tables') . '</p></div>')
  ->setAttribute('size', count($options_pfb_agg_types))
  ->setAttribute('style', 'width: auto');

$section->addInput(new Form_Select(
	'pfb_alias_delta_mode',
	pfb_text('ip.table_apply_mode.label'),
	$pconfig['pfb_alias_delta_mode'],
	$options_pfb_alias_delta_mode
))->setHelp(pfb_text_html('ip.table_apply_mode.help')
	. '<div class="infoblock"><ul>'
	. '<li>' . pfb_text_html('ip.table_apply_mode.help.auto') . '</li>'
	. '<li>' . pfb_text_html('ip.table_apply_mode.help.delta') . '</li>'
	. '<li>' . pfb_text_html('ip.table_apply_mode.help.replace') . '</li>'
	. '</ul></div>')
  ->setAttribute('id', 'pfb_alias_delta_mode')
  ->setAttribute('style', 'width: auto');

$section->addInput(new Form_Input(
	'pfb_alias_delta_batch',
	pfb_text('ip.table_batch_size.label'),
	'number',
	$pconfig['pfb_alias_delta_batch'],
	[ 'min' => '64', 'max' => '4096', 'placeholder' => '512' ]
))->setHelp(pfb_text_html('ip.table_batch_size.help'));

$section->addInput(new Form_Input(
	'ip_placeholder',
	pfb_text('ip.placeholder.label'),
	'text',
	$pconfig['ip_placeholder'],
	[ 'placeholder' => '127.1.7.7' ]
))->setHelp($default('127.1.7.7')
	. pfb_text_html('ip.placeholder.help') . '<br />'
	. pfb_text_html('ip.placeholder.help.ipv6') . '<br />'
	. pfb_text_html('ip.placeholder.help.range') . '<br />'
	. pfb_text_html('ip.placeholder.help.purpose')
);

$form->add($section);

$section = new Form_Section(pfb_text('ip.spoa.label'), 'ip_spoa', COLLAPSIBLE|SEC_CLOSED);
$section->addInput(new Form_Checkbox(
	'spoa_enable',
	pfb_text('ip.spoa.label'),
	pfb_text('common.enable'),
	pfb_cfg_toggle_read($pconfig['spoa_enable'] ?? NULL) === PfbToggle::On,
	'on'
))->setHelp(pfb_text_html('ip.spoa.help')
	. '<p>' . $warning . pfb_text_html('ip.spoa.warning') . '</p>'
	. '<div class="infoblock"><p>' . pfb_text_html('ip.spoa.help.variables') . '</p>'
	. '<ul>'
	. '<li>' . pfb_text_html('ip.spoa.help.remediation') . '</li>'
	. '<li>' . pfb_text_html('ip.spoa.help.lists') . '</li>'
	. '<li>' . pfb_text_html('ip.spoa.help.crowdsec') . '</li>'
	. '</ul></div>');

$section->addInput(new Form_Input(
	'spoa_listen',
	pfb_text('ip.spoa_listen.label'),
	'text',
	$pconfig['spoa_listen'] ?: PFB_CORE_SPOA_DEFAULT_LISTEN,
	['placeholder' => PFB_CORE_SPOA_DEFAULT_LISTEN]
))->setHelp(pfb_text_html('ip.spoa_listen.help'));

$section->addInput(new Form_Input(
	'spoa_aliases',
	pfb_text('ip.spoa_aliases.label'),
	'text',
	$pconfig['spoa_aliases'] ?? '',
	['placeholder' => pfb_text('ip.spoa_aliases.placeholder')]
))->setHelp(pfb_text_html('ip.spoa_aliases.help')
	. '<div class="infoblock">' . pfb_text_html('ip.spoa_aliases.help.argument') . '</div>');

// #4777: the saved address, never a refused submission the form shows again
$coreListen = (string) PfbConfig::read('ip/spoa_listen');
if (!pfb_spoa_listen_valid($coreListen)) {
	$coreListen = PFB_CORE_SPOA_DEFAULT_LISTEN;
}
$crowdsecOn = PfbConfig::read('crowdsec/enable') === PfbToggle::On;
$spoaSnippets = pfb_spoa_haproxy_snippets(
	$coreListen,
	// AppSec's arguments and the captcha only while CrowdSec answers the listener
	$crowdsecOn && (string) PfbConfig::read('crowdsec/appsec_url') !== '',
	(string) PfbConfig::read('crowdsec/appsec_timeout') ?: PFB_CROWDSEC_APPSEC_DEFAULT_TIMEOUT,
	(string) PfbConfig::read('crowdsec/appsec_failure_action') ?: 'passthrough',
	$crowdsecOn && pfb_crowdsec_captcha_configured()
);
foreach (pfb_spoa_haproxy_snippet_fields($spoaSnippets) as [$title, $html]) {
	$section->addInput(new Form_StaticText($title, $html));
}
$form->add($section);

print_callout('<p>' . pfb_text_html('common.changes_applied') . '</p>');
print ($form);

?>
<?=$pfb_ip_editor['asset']?>
<script type="text/javascript">
//<![CDATA[

var pagetype = null;

function enable_delta_batch() {
	hideInput('pfb_alias_delta_batch', $('#pfb_alias_delta_mode').val() == 'replace');
}

events.push(function(){
<?=$pfb_ip_editor['lists']?>

	$('#pfb_alias_delta_mode').change(function() {
		enable_delta_batch();
	});
	enable_delta_batch();
});

//]]>
</script>
<?=pfb_ip_js_asset_render()?>
<?php include('foot.inc');?>
