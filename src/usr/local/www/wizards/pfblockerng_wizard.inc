<?php
/*
 * pfblockerng_wizard.inc
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2004-2026 Rubicon Communications, LLC (Netgate)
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

require_once('config.inc');
require_once('util.inc');
require_once('services.inc');
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');
pfb_global();

global $pfb_wizard, $pkg;

$pfb_wizard['interface_list']		= pfb_build_if_list(TRUE, FALSE);
$pfb_wizard['interface_list_cnt']	= count($pfb_wizard['interface_list']) ?: '1';
$pkg['step'] = pfb_wizard_texts($pkg['step']);

// pfSense's wizard.php shows the texts it finds in $pkg, the steps it read from the XML file. It loads this file before it shows a step.
// The buttons have their texts in the XML file: wizard.php makes the name of a button's field from its text, and pfSense translates it.
function pfb_wizard_texts(array $steps): array {
	$warning = !pfb_wizard_settings_stored() ? '' : '
		<div class="alert alert-danger" role="alert">
			<i class="fa-solid fa-triangle-exclamation"></i> ' . pfb_text_html('wizard.warning.start') . '
		</div>';
	// Next on the first page forgets the answers of an earlier run, unless Back led there
	$back = empty($_POST['back']) ? '' : '<input type="hidden" name="pfb_wizard_back" value="1">';
	$texts = array(
		array('title' => pfb_text('wizard.start.title'), 'description' => $back . $warning . '
		<div class="row">
		<div class="col-sm-9">
			<h4>' . pfb_text_html('wizard.start.welcome') . '</h4>
			<p>' . pfb_text_html('wizard.start.intro') . '</p>
			<p>' . pfb_text_html('general.support.authors', array(), array(
				'creator' => '<a target="_blank" rel="noopener noreferrer" href="https://github.com/BBcan177">BBcan177</a>',
				'maintainer' => '<a target="_blank" rel="noopener noreferrer" href="https://github.com/andrebrait">André Brait</a>')) . '</p>

			<ul class="list-inline">
				<li class="list-inline-item"><a target="_blank" rel="noopener noreferrer" href="https://pfblockerng.com">
					<span style="color: #8B181B;" class="fa-solid fa-globe"></span> ' . pfb_text_html('general.support.homepage') . '</a></li>
				<li class="list-inline-item"><a target="_blank" rel="noopener noreferrer" href="https://twitter.com/intent/follow?screen_name=BBcan177">
					<span style="color: #8B181B;" class="fa-brands fa-twitter"></span> ' . pfb_text_html('general.support.x') . '</a></li>
				<li class="list-inline-item"><a target="_blank" rel="noopener noreferrer" href="https://www.reddit.com/r/pfBlockerNG/new/">
					<span style="color: #8B181B;" class="fa-brands fa-reddit"></span> Reddit</a></li>
				<li class="list-inline-item"><a target="_blank" rel="noopener noreferrer" href="https://infosec.exchange/@BBcan177#">
					<span style="color: #8B181B;" class="fa-solid fa-globe"></span> Mastodon</a></li>
				<li class="list-inline-item"><a target="_blank" rel="noopener noreferrer" href="https://github.com/pfBlockerNG/pfBlockerNG">
					<span style="color: #8B181B;" class="fa-brands fa-github"></span> GitHub</a></li>
				<li class="list-inline-item"><a target="_blank" rel="noopener noreferrer" href="mailto:bbcan177@gmail.com?Subject=pfBlockerNG%20Support">
					<span style="color: #8B181B;" class="fa-regular fa-envelope"></span> ' . pfb_text_html('general.support.contact') . '</a></li>
				<li class="list-inline-item"><a target="_blank" rel="noopener noreferrer" href="https://www.youtube.com/@LAWRENCESYSTEMS/search?query=pfblockerng">
					<span style="color: #8B181B;" class="fa-solid fa-globe"></span> ' . pfb_text_html('wizard.start.channel') . '</a></li>
			</ul>
		</div>
		<div class="col-sm-3" style="color-scheme: only light; text-align: center">
			<a target="_blank" rel="noopener noreferrer" href="https://pfblockerng.com">
		<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" style="display:block;margin-left:auto;margin-right:auto;width:100%;height:auto;max-width:140pt;" role="img" aria-label="pfBlockerNG">
			<rect width="256" height="256" rx="46" fill="#2b2b2b"/>
			<g transform="translate(128 128) scale(1.11) translate(-144.5 -115.5)">
				<path fill="#58585a" d="M66 43 C85 32 105 24 125 19 C158 20 195 29 223 40 L222 47 C183 29 122 31 66 50 Z"/>
				<path fill="#8b181a" d="M66 64 L109 107 L110 199 L83 168 C73 157 71 149 70 132 Z"/>
				<path fill="#8b181a" d="M184 42 C200 43 214 46 222 51 L212 127 C207 166 172 190 126 212 L117 207 L117 171.5 L143 140 L143 89 Z"/>
				<path fill="#ffffff" d="M67 55 C101 44 138 39 175 41 L135 87 L135 100 L116 122 L116 103 Z"/>
				<path fill="#58585a" d="M116.8 133.24 L135 112.39 L135 137.53 L116.8 159.51 Z"/>
			</g>
		</svg></a>
		</div>
		</div>
		'),
		array('title' => pfb_text('wizard.ip.title'), 'description' => ''),
		array('title' => pfb_text('tab.feeds'), 'description' => pfb_text_html('wizard.feeds.help', array(), array('link' => pfb_wizard_feeds_link()))),
		array('title' => pfb_text('wizard.finish.title'), 'description' => ''),	// pfb_wizard_show_finish() describes it
	);
	$fields = array(
		'pfb_wizard_disable'	=> array('displayname' => pfb_text('wizard.disable.label'), 'description' => pfb_text_html('wizard.disable.help')),
		'outbound_interface'	=> array('displayname' => pfb_text('wizard.ip.outbound.label'), 'description' => pfb_text_html('wizard.ip.outbound.help')),
		'feed_spamhaus'		=> array('description' => pfb_text_html('wizard.feeds.spamhaus.help')),
		'feed_oisd'		=> array('description' => pfb_text_html('wizard.feeds.oisd.help')),
		'feed_adguard'		=> array('description' => pfb_text_html('wizard.feeds.adguard.help')),
		'feed_referral'		=> array('description' => pfb_text_html('wizard.feeds.referral.help')),
	);
	foreach (pfb_wizard_feed_names() as $choice => $name) {
		$fields["feed_{$choice}"]['displayname'] = $name;
	}
	foreach ($texts as $step => $text) {
		$steps[$step] = $text + $steps[$step];
		foreach ($steps[$step]['fields']['field'] as $key => $field) {
			$steps[$step]['fields']['field'][$key] = ($fields[$field['name']] ?? array()) + $field;
		}
	}
	return $steps;
}

// The choices of the Feeds step, and the feeds of the catalog that each adds, by type.
const PFB_WIZARD_FEEDS = array(
	'spamhaus'	=> array('ipv4' => 'e7c19bf8-2560-4726-9d26-0dcb49c0a092', 'ipv6' => '0acbed61-9396-4696-8c1c-8bc56b6cad09'),
	'oisd'		=> array('dnsbl' => '3bec9ade-1f21-4419-8b82-7ceb9367c43c'),
	'adguard'	=> array('dnsbl' => '9f6c41d1-b25c-49a0-9e59-dafd9bf7c96e'),
	'referral'	=> array('dnsbl' => 'ef6f4f4f-9fa4-40ce-84b0-a3cc9895f80f'),	// allows, and blocks nothing
);

/**
 * What the installer stores on a new installation where it is not the default. Finish stores it again, and a different value is a setting to lose.
 *
 * @return array<string, string>
 */
function pfb_wizard_new_installation(): array {
	return array(
		PFB_SECTIONS['gen'] . '/pfb_require_converter_scripts'	=> 'on',
		PFB_SECTIONS['ip'] . '/suppression_cidr'		=> '8',
		PFB_SECTIONS['ip'] . '/suppression_cidr_v6'		=> '32',
		PFB_SECTIONS['dnsbl'] . '/pfb_psl_feed_private_policy'	=> 'apex',
		PFB_SECTIONS['dnsbl'] . '/pfb_psl_feed_icann_policy'	=> 'apex',
		PFB_SECTIONS['dns'] . '/pfb_dns_dnsbl_migrated'		=> 'on',
	);
}

/** The names of the choices of the Feeds step, as plain text. @return array<string, string> */
function pfb_wizard_feed_names(): array {
	return array('spamhaus' => pfb_text('wizard.feeds.spamhaus.label'), 'oisd' => pfb_text('wizard.feeds.oisd.label'),
		'adguard' => pfb_text('wizard.feeds.adguard.label'), 'referral' => pfb_text('wizard.feeds.referral.label'));
}

function pfb_wizard_feeds_link(): string {
	return '<a target="_blank" rel="noopener noreferrer" href="/pfblockerng/pfblockerng_feeds.php">' . pfb_text_html('tab.feeds') . '</a>';
}

/** The choices of the Feeds step as it was last left; before that, those checked at the start. @return list<string> */
function pfb_wizard_chosen(): array {
	return array_values(array_intersect(array_keys(PFB_WIZARD_FEEDS), explode(',', config_get_path('pfblockerng_wizard/step3/feeds') ?? 'spamhaus,oisd')));
}

/** Whether the answers are stored that Finish needs. Finish deletes them, so it resets nothing when it is posted again (issue #3576). */
function pfb_wizard_answered(): bool {
	return !empty(config_get_path('pfblockerng_wizard/step2/outbound_interface')) && config_get_path('pfblockerng_wizard/step3/feeds') !== NULL;
}

/** Whether more settings are stored than the installer writes on a new installation. In doubt they are: the wizard then warns that it deletes them. */
function pfb_wizard_settings_stored(): bool {
	$leaves = static function (mixed $value, string $path) use (&$leaves): array {
		if (!is_array($value)) {
			return array($path => (string) $value);
		}
		$found = array();
		foreach ($value as $key => $one) {
			$found += $leaves($one, "{$path}/{$key}");
		}
		return $found;
	};
	$default = array();
	foreach (pfb_registry_pass(array()) as $section => $values) {
		$default += $leaves($values, $section);
	}
	$stored = $leaves(pfb_settings_family_owned_sections(), 'installedpackages');
	unset($stored[PFB_SECTIONS['gen'] . '/settings_family'], $stored['installedpackages/pfblockerng/pfb_wizard_skip']);
	// the installer draws the time of the updates (issue #6620), and Finish keeps it
	unset($stored[PFB_SECTIONS['gen'] . '/pfb_schedule_hour'], $stored[PFB_SECTIONS['gen'] . '/pfb_schedule_minute']);
	$new = pfb_wizard_new_installation();
	foreach ($stored as $path => $value) {
		if ($value !== ($new[$path] ?? $default[$path] ?? '')) {
			return TRUE;
		}
	}
	return FALSE;
}

// Persist the 'Do Not Show This Again' choice ('disable' only; 'skip' is
// session-only) so the setup wizard never auto-launches again. Stored outside
// config/0 so a fresh, unconfigured install still reads as unconfigured
// (config/0 == null) for the upgrade-migration paths in pfblockerng_install.inc.
// Called only from pfb_wizard_skip_check(), inside the wizard's csrf-magic-
// validated POST — the ?wizard= GET on pfblockerng_general.php must never
// write config (issue #1651: csrf-magic validates POSTs only, so a
// state-changing GET is CSRF-forgeable).
function pfb_wizard_persist_disable(?string $action): bool {
	if ($action !== 'disable') {
		return TRUE;
	}
	config_del_path('pfblockerng_wizard');
	// foreign key — out of ADR-29 gateway scope (pfb_wizard_skip is not a /config/0 scalar)
	config_set_path('installedpackages/pfblockerng/pfb_wizard_skip', 'on');
	// issue #5330: a write config.xml did not take is no disable: the copy goes back, and the caller skips for this session
	return !pfb_dns_config_write_failed(write_config('[pfBlockerNG] Disable setup wizard auto-launch'));
}

// Exit the wizard when the 'Skip' button is pressed on any step. If the
// 'Do Not Show This Again' checkbox is ticked, persist the choice HERE — in
// the csrf-magic-validated POST — so the wizard never auto-launches again
// ('disable'); otherwise skip for this session only ('skip'). The redirect is
// a plain GET and stays state-free (issue #1651); pfblockerng_general.php
// only reads ?wizard= to suppress the auto-launch for that request.
function pfb_wizard_skip_check() {
	$action = pfb_wizard_skip_action($_POST ?: array());
	if ($action === null) {
		return;
	}

	if (!pfb_wizard_persist_disable($action)) {
		$action = 'skip';
	}

	header("Location: /pfblockerng/pfblockerng_general.php?wizard={$action}");
	exit;
}

function step1_submitphpaction() {
	pfb_wizard_skip_check();
	if (empty($_POST['pfb_wizard_back'])) {
		// foreign section: pfblockerng_wizard is a wizard temp section, not in registry
		config_del_path('pfblockerng_wizard');
	}
}

// wizard.php calls the functions named pfb_wizard_show_* before it shows their step
function pfb_wizard_show_interfaces() {
	global $pkg, $stepid, $pfb_wizard;

	$field = &$pkg['step'][$stepid]['fields']['field'][0];
	$field['options']['option'] = array();
	foreach ($pfb_wizard['interface_list'] as $value => $name) {
		$field['options']['option'][] = array('name' => $name, 'value' => $value);
	}
	$field['size'] = $pfb_wizard['interface_list_cnt'];
}

// Checks the chosen feeds, and adds the license of each to its text, as the Feeds page shows it.
function pfb_wizard_show_feeds() {
	global $pkg, $stepid;

	$chosen = pfb_wizard_chosen();
	foreach ($pkg['step'][$stepid]['fields']['field'] as &$field) {
		if (!str_starts_with($field['name'], 'feed_')) {
			continue;
		}
		$choice = substr($field['name'], strlen('feed_'));
		if (in_array($choice, $chosen, TRUE)) {
			$field['value'] = 'on';
		}
		$gtype = array_key_first(PFB_WIZARD_FEEDS[$choice]);
		$feed = array_column(pfb_catalog_offers($gtype), NULL, 'id')[PFB_WIZARD_FEEDS[$choice][$gtype]] ?? NULL;
		if ($feed !== NULL) {
			$field['description'] .= '<br />' . pfb_text_html('feeds.license.label') . ' ' . pfb_feed_license_html($feed) . ' &middot; ' . pfb_text_html('feeds.filter.commercial') . ' ' . pfb_feed_commercial_html($feed);
		}
	}
}

function pfb_wizard_show_finish() {
	global $description;

	$chosen = pfb_wizard_chosen();
	if ($chosen === array()) {
		$description = '<p>' . pfb_text_html('wizard.finish.nothing') . '</p>';
	} else {
		$dns = array_column(array_intersect_key(PFB_WIZARD_FEEDS, array_flip($chosen)), 'dnsbl') !== array();
		$names = array_map('htmlspecialchars', array_intersect_key(pfb_wizard_feed_names(), array_flip($chosen)));
		$description = '<p>' . pfb_text_html('wizard.finish.adds') . '</p><ul><li>' . implode('</li><li>', $names) . '</li></ul>'
			. '<p>' . ($dns ? pfb_text_html('wizard.finish.whitelist') : pfb_text_html('wizard.finish.no_domains')) . '</p>'
			. ($chosen === array('referral') ? '<p>' . pfb_text_html('wizard.finish.only_allows') . '</p>' : '');
	}
	if (pfb_wizard_settings_stored()) {
		$description .= '
		<div class="alert alert-danger" role="alert">
			<i class="fa-solid fa-triangle-exclamation"></i> ' . pfb_text_html('wizard.warning.finish') . '
		</div><input type="hidden" name="pfb_wizard_warned" value="1">';
	}
}

function step2_submitphpaction() {
	global $stepid, $input_errors, $pfb_wizard;

	pfb_wizard_skip_check();

	if ($_POST) {
		if (!empty($_POST['back'])) {	// pfSense posts the translated label of the button
			$stepid = -1;
			return;
		}

		// issue #6449: a browser sends no field for a list with nothing selected
		$chosen = (array) ($_POST['outbound_interface'] ?? array());
		if ($chosen === array()) {
			$input_errors['missing'] = pfb_text('wizard.ip.error.missing');
		} elseif (array_diff($chosen, array_keys($pfb_wizard['interface_list'])) !== array()) {
			$input_errors[] = pfb_text('wizard.ip.error.invalid');
		}
		if ($input_errors) {
			$stepid = 0;
		}
	}
}

// issue #3539: the DNSBL settings section the wizard writes (slice order is config order). The wizard sets up a fresh
// install, so it stores the fresh-install policy, and its groups follow it.
function pfb_wizard_dnsbl_section(bool $on): array {
	$registry = pfb_cfg_registry();
	return array('pfb_dnsbl' => $on ? 'on' : '',
		'pfb_psl_feed_private_policy' => 'apex', 'pfb_psl_feed_icann_policy' => 'apex',	// issue #2371: the registry defaults are for an upgrade
		'pfb_dnsbl_parse_mode' => $registry['dnsbl/pfb_dnsbl_parse_mode']['default'],	// without the key the next upgrade takes the mode of 3.2
		'global_log_mode' => $registry['dnsbl/global_log_mode']['default'], 'block_response' => $registry['dnsbl/block_response']['default'],
		'block_log' => $registry['dnsbl/block_log']['default']);
}

/**
 * The feeds and groups that the choices $chosen of the Feeds step add, by type. Each feed is in the group of its first category, as on the Feeds page.
 *
 * @param list<string> $chosen
 * @return ?array<string, array{feeds: list<array<string, mixed>>, groups: list<array<string, mixed>>}> NULL when the catalog lacks one of the feeds
 */
function pfb_wizard_groups(array $chosen): ?array {
	$added = array();
	foreach ($chosen as $choice) {
		foreach (PFB_WIZARD_FEEDS[$choice] as $gtype => $id) {
			$entry = array_column(pfb_catalog_offers($gtype), NULL, 'id')[$id] ?? NULL;
			if ($entry === NULL) {
				return NULL;
			}
			$dnsbl = $gtype === 'dnsbl';
			$category = $entry['categories'][0] ?? '';
			$name = pfb_category_group_name($category);
			$added[$gtype]['feeds'][] = pfb_feed_of_catalog($entry, pfb_catalog_frequencies($gtype)[$id] ?? '', array_column($added[$gtype]['feeds'] ?? array(), 'name'));
			$added[$gtype]['groups'][$name] ??= array('aliasname' => $name, 'description' => pfb_catalog_categories($gtype)[$category]['description'] ?? '')
				+ ($dnsbl ? array('action' => 'unbound', 'block_response' => 'default', 'block_log' => 'default', 'order' => 'default') : array('action' => 'Deny_Outbound', 'aliaslog' => 'enabled'))
				+ array('item' => array());
			$added[$gtype]['groups'][$name]['item'][] = array('kind' => 'feed', 'state' => 'Enabled', 'feed' => $id) + ($dnsbl ? array('action' => $entry['permit'] ? 'Permit' : 'Deny') : array());
		}
	}
	return array_map(static fn(array $a): array => array('feeds' => $a['feeds'], 'groups' => array_values($a['groups'])), $added);
}

function step3_submitphpaction() {
	global $stepid;

	pfb_wizard_skip_check();

	// foreign section: pfblockerng_wizard is a wizard temp section, not in registry. Not a bound field: wizard.php forgets one that is not checked
	config_set_path('pfblockerng_wizard/step3/feeds',
		implode(',', array_filter(array_keys(PFB_WIZARD_FEEDS), static fn(string $choice): bool => !empty($_POST["feed_{$choice}"]))));
	if (!empty($_POST['back'])) {	// pfSense posts the translated label of the button
		$stepid = 0;
	}
}

function step4_submitphpaction() {
	global $pfb, $input_errors, $stepid;
	// wizard.php increments $stepid after this action: Back sets 1, and a refusal 2, so that the last page (3) is shown again.

	pfb_wizard_skip_check();
	if (!empty($_POST['back'])) {
		$stepid = 1;
		return;
	}
	if (!pfb_wizard_answered()) {
		if (pfb_alerts_user_config_readonly()) {	// pfSense stored none of this user's answers, and would not store the settings
			$input_errors[] = pfb_text('wizard.finish.error.not_written');
			$stepid = 2;
			return;
		}
		if (config_get_path('pfblockerng_wizard/step3/feeds') !== NULL) {	// the browser's Back after a Finish led to the feeds again
			$input_errors[] = pfb_text('wizard.ip.error.missing');
			$stepid = 0;
			return;
		}
		// a second click on Finish: the first one has saved everything
		header('Location: /pfblockerng/pfblockerng_update.php?wizard=reload&token=' . pfb_wizard_reload_token_issue());
		exit;
	}

	$added = pfb_wizard_groups(pfb_wizard_chosen());
	if ($added === NULL) {
		$input_errors[] = pfb_text('wizard.finish.error.feeds');
		$stepid = 2;
		return;
	}
	// The page had no warning, and settings were saved after it was shown: show it again, now with the warning
	if (empty($_POST['pfb_wizard_warned']) && pfb_wizard_settings_stored()) {
		$stepid = 2;
		return;
	}
	$dns = isset($added['dnsbl']);

	$pfb_general_schedule = PfbConfig::readSection('installedpackages/pfblockerng/config/0');

	// Remove any pfBlockerNG settings (file/folder contents go after the write)
	pfb_remove_config_settings();

	// Add default pfBlockerNG configuration
	// foreign structure: bulk wizard init reads the whole installedpackages blob for re-write; not routed per-key
	$new_config = config_get_path('installedpackages');
	$new_config['pfblockerng']['config'][0]['settings_family']			= pfb_settings_family_from_version((string) pfb_pkg_ver()) ?? PFB_NIGHTLY_SETTINGS_FAMILY;	// issue #4095: without it the next upgrade restores older settings
	$new_config['pfblockerng']['config'][0]['enable_cb']				= 'on';
	$new_config['pfblockerng']['config'][0]['pfb_keep']				= 'on';
	$new_config['pfblockerng']['config'][0]['pfb_require_converter_scripts']	= 'on';	// a fresh install's value (issue #5136): the registry default is off
	$new_config['pfblockerng']['config'][0]['pfb_scheduled_feed_updates']	= pfb_cfg_toggle_write(pfb_cfg_toggle_read($pfb_general_schedule['pfb_scheduled_feed_updates'] ?? 'on'));
	$new_config['pfblockerng']['config'][0]['pfb_schedule_weekday']		= pfb_schedule_numeric_token($pfb_general_schedule['pfb_schedule_weekday'] ?? NULL, 1, 7) ?? '7';
	$new_config['pfblockerng']['config'][0]['pfb_schedule_hour']		= pfb_schedule_numeric_token($pfb_general_schedule['pfb_schedule_hour'] ?? NULL, 0, 23) ?? '0';
	$new_config['pfblockerng']['config'][0]['pfb_schedule_minute']		= pfb_schedule_minute_token($pfb_general_schedule['pfb_schedule_minute'] ?? NULL) ?? '0';
	$new_config['pfblockerng']['config'][0]['pfb_alias_delta_mode']			= pfb_cfg_registry()['gen/pfb_alias_delta_mode']['default'];	// without the key the next upgrade takes the mode of 3.2
	$new_config['pfblockerng']['config'][0]['skipfeed']				= pfb_schedule_numeric_token($pfb_general_schedule['skipfeed'] ?? NULL, 0, 6) ?? '3';

	$new_config['pfblockerngipsettings']['config'][0]['enable_dup']			= 'on';
	$new_config['pfblockerngipsettings']['config'][0]['suppression']		= 'on';
	$new_config['pfblockerngipsettings']['config'][0]['inbound_interface']		= 'wan';	// the wizard makes no inbound rule
	$new_config['pfblockerngipsettings']['config'][0]['inbound_deny_action']	= 'block';
	$new_config['pfblockerngipsettings']['config'][0]['outbound_interface']		= config_get_path('pfblockerng_wizard/step2/outbound_interface'); 
	$new_config['pfblockerngipsettings']['config'][0]['outbound_deny_action']	= 'reject';	
	$new_config['pfblockerngipsettings']['config'][0]['pass_order']			= 'order_0';
	$new_config['pfblockerngipsettings']['config'][0]['autorule_suffix']		= 'autorule';	// the registry fresh-install default, written so the upgrade grandfather pass cannot flip it
	$new_config['pfblockerngipsettings']['config'][0]['suppression_cidr']		= '8';	// the fresh-install limits (issue #3413): the wizard rebuilds this section after the installer seeded them
	$new_config['pfblockerngipsettings']['config'][0]['suppression_cidr_v6']	= '32';
	$new_config['pfblockerngipsettings']['config'][0]['enable_rdns']		= '';	// off, as on a new installation: without the key the next upgrade turns it on

	$dnsbl_section = pfb_wizard_dnsbl_section($dns);
	foreach ($dnsbl_section as $pfb_dnsbl_key => $pfb_dnsbl_val) {
		$new_config['pfblockerngdnsblsettings']['config'][0][$pfb_dnsbl_key] = $pfb_dnsbl_val;
	}
	// DNSBL runs only through pfB-DNS: both are on with a DNS feed (the Update that follows moves the Resolver); the sweep cleared the #3770 migration marker, stored again so a later pfB-DNS Off is kept
	$new_config['pfblockerngdns']['config'][0]['pfb_dns']				= $dns ? 'on' : '';
	$new_config['pfblockerngdns']['config'][0]['pfb_dns_dnsbl_migrated']		= 'on';

	// The chosen feeds and their groups
	foreach ($added as $gtype => $rows) {
		$new_config[PFB_FEEDS_SECTIONS[$gtype]]['config'] = $rows['feeds'];
		$new_config[PFB_GROUPS_SECTIONS[$gtype]]['config'] = $rows['groups'];
	}

	// Default DNSBL Whitelist
	if ($dns) {

		$whitelist =

"czMuYW1hem9uYXdzLmNvbQ0KczMtMS5hbWF6b25hd3MuY29tICMgQ05BTUUgZm9yIChzMy5hbWF6
b25hd3MuY29tKQ0KLmdpdGh1Yi5jb20NCi5naXRodWJ1c2VyY29udGVudC5jb20gDQpnaXRodWIu
bWFwLmZhc3RseS5uZXQgIyBDTkFNRSBmb3IgKHJhdy5naXRodWJ1c2VyY29udGVudC5jb20pDQou
Z2l0bGFiLmNvbQ0KLnNvdXJjZWZvcmdlLm5ldA0KLmZscy1uYS5hbWF6b24uY29tICMgYWxleGEN
Ci5jb250cm9sLmtvY2hhdmEuY29tICMgYWxleGEgMg0KLmRldmljZS1tZXRyaWNzLXVzLTIuYW1h
em9uLmNvbSAjIGFsZXhhIDMNCi5hbWF6b24tYWRzeXN0ZW0uY29tICMgYW1hem9uIGFwcCBhZHMN
Ci5weC5tb2F0YWRzLmNvbSAjIGFtYXpvbiBhcHAgMg0KLndpbGRjYXJkLm1vYXRhZHMuY29tLmVk
Z2VrZXkubmV0ICMgQ05BTUUgZm9yIChweC5tb2F0YWRzLmNvbSkNCi5lMTMxMzYuZy5ha2FtYWll
ZGdlLm5ldCAjIENOQU1FIGZvciAocHgubW9hdGFkcy5jb20pDQouc2VjdXJlLWdsLmltcndvcmxk
d2lkZS5jb20gIyBhbWF6b24gYXBwIDMNCi5waXhlbC5hZHNhZmVwcm90ZWN0ZWQuY29tICMgYW1h
em9uIGFwcCA0DQouYW55Y2FzdC5waXhlbC5hZHNhZmVwcm90ZWN0ZWQuY29tICMgQ05BTUUgZm9y
IChwaXhlbC5hZHNhZmVwcm90ZWN0ZWQuY29tKQ0KLmJzLnNlcnZpbmctc3lzLmNvbSAjIGFtYXpv
biBhcHAgNQ0KLmJzLmV5ZWJsYXN0ZXIuYWthZG5zLm5ldCAjIENOQU1FIGZvciAoYnMuc2Vydmlu
Zy1zeXMuY29tKQ0KLmJzbGEuZXllYmxhc3Rlci5ha2FkbnMubmV0ICMgQ05BTUUgZm9yIChicy5z
ZXJ2aW5nLXN5cy5jb20pDQouYWRzYWZlcHJvdGVjdGVkLmNvbSAjIGFtYXpvbiBhcHAgNg0KLmFu
eWNhc3Quc3RhdGljLmFkc2FmZXByb3RlY3RlZC5jb20gIyBDTkFNRSBmb3IgKHN0YXRpYy5hZHNh
ZmVwcm90ZWN0ZWQuY29tKQ0KZ29vZ2xlLmNvbQ0Kd3d3Lmdvb2dsZS5jb20NCnlvdXR1YmUuY29t
DQp3d3cueW91dHViZS5jb20NCnlvdXR1YmUtdWkubC5nb29nbGUuY29tICMgQ05BTUUgZm9yICh5
b3V0dWJlLmNvbSkNCnN0YWNrb3ZlcmZsb3cuY29tDQp3d3cuc3RhY2tvdmVyZmxvdy5jb20NCmRy
b3Bib3guY29tDQp3d3cuZHJvcGJveC5jb20NCnd3dy5kcm9wYm94LWRucy5jb20gIyBDTkFNRSBm
b3IgKGRyb3Bib3guY29tKQ0KLmFkc2FmZXByb3RlY3RlZC5jb20NCmNvbnRyb2wua29jaGF2YS5j
b20NCnNlY3VyZS1nbC5pbXJ3b3JsZHdpZGUuY29tDQpwYnMudHdpbWcuY29tICMgdHdpdHRlciBp
bWFnZXMNCnd3dy5wYnMudHdpbWcuY29tICMgdHdpdHRlciBpbWFnZXMNCmNzMTk2LndhYy5lZGdl
Y2FzdGNkbi5uZXQgIyBDTkFNRSBmb3IgKHBicy50d2ltZy5jb20pDQpjczItd2FjLmFwci04MzE1
LmVkZ2VjYXN0ZG5zLm5ldCAjIENOQU1FIGZvciAocGJzLnR3aW1nLmNvbSkNCmNzMi13YWMtdXMu
ODMxNS5lY2Rucy5uZXQgIyBDTkFNRSBmb3IgKHBicy50d2ltZy5jb20pDQpjczQ1LndhYy5lZGdl
Y2FzdGNkbi5uZXQgIyBDTkFNRSBmb3IgKHBicy50d2ltZy5jb20pDQpjczItd2FjLmFwci04MzE1
LmVkZ2VjYXN0ZG5zLm5ldCAjIENOQU1FIGZvciAocGJzLnR3aW1nLmNvbSkNCmNzMi13YWMtdXMu
ODMxNS5lY2Rucy5uZXQgIyBDTkFNRSBmb3IgKHBicy50d2ltZy5jb20pDQpjczQ1LndhYy5lZGdl
Y2FzdGNkbi5uZXQgIyBDTkFNRSBmb3IgKHBicy50d2ltZy5jb20pDQoucGZzZW5zZS5vcmcNCi5u
ZXRnYXRlLmNvbQ0K
";
		$made = pfb_user_list_made(base64_decode($whitelist), TRUE, 'User_DNSBL_Whitelist', $new_config[PFB_FEEDS_SECTIONS['dnsbl']]['config'], $new_config[PFB_GROUPS_SECTIONS['dnsbl']]['config'], []);
		$new_config[PFB_FEEDS_SECTIONS['dnsbl']]['config'] = $made['feeds'];
		$new_config[PFB_GROUPS_SECTIONS['dnsbl']]['config'] = $made['groups'];
	}

	// foreign structure: bulk wizard init writes the whole installedpackages blob; not routed per-key
	config_set_path('installedpackages', $new_config);
	// foreign section: pfblockerng_wizard is a wizard temp section, not in registry
	config_del_path('pfblockerng_wizard');

	if (pfb_dns_config_write_failed(write_config('pfBlockerNG: Default Wizard configuration saved'))) {
		$input_errors[] = pfb_text('wizard.finish.error.not_written');
		$stepid = 2;
		return;
	}
	pfb_clear_contents();
	pfb_global();
	// issue #4139: the reset removed the CrowdSec settings and turned pfBlockerNG on: the bouncer follows at once
	pfb_crowdsec_resync();

	// pfB-DNS that served until now holds port 53, and gives it back only when Core is told: the Resolver could not take it below
	if (!$dns) {
		pfb_core_service();
		pfb_core_settings_changed(NULL, TRUE, $generation, $instance);
		pfb_dns_proxy_await_applied($generation, (string) $instance);
	}

	// Restart Unbound - Code from services_unbound.php 'apply'
	pfb_unbound_dnsbl('disabled');
	$retval = services_unbound_configure();
	if ($retval == 0) {
		clear_subsystem_dirty('unbound');
	}
	system_resolvconf_generate();   // Update resolv.conf
	system_dhcpleases_configure();  // Start or restart dhcpleases

	// Load Update page to download IP/DNSBL Feeds and finish the installation
	header('Location: /pfblockerng/pfblockerng_update.php?wizard=reload&token=' . pfb_wizard_reload_token_issue());
	exit;
}
?>
