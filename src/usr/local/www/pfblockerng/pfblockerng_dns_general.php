<?php
/*
 * pfblockerng_dns_general.php
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2016-2026 Rubicon Communications, LLC (Netgate)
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

require_once('guiconfig.inc');
require_once('globals.inc');
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');

global $pfb;
pfb_global();

// issue #4410: the live check of one custom server row as it is typed (transport, host, address)
if (($_GET['ajax'] ?? '') === 'dnsrow') {
	header('Cache-Control: no-store');
	if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
		header('Allow: POST');
		http_response_code(405);
		exit;
	}
	session_write_close();
	header('Content-Type: application/json');
	echo json_encode(pfb_dns_custom_row_check($_POST));
	exit;
}

// issue #3538: the first load takes pfB-DNS's listener settings from the Resolver once, so a box that is already moved has
// them without a save.
if (pfb_dns_proxy_seed()) {
	// issue #5330: a seed config.xml did not take leaves the copy as stored; the next load seeds again
	pfb_dns_config_write_failed(write_config('[pfBlockerNG] pfB-DNS took its listener settings from the DNS Resolver'));
}

$pconfig = array();
$pconfig['pfb_dns'] = PfbConfig::read('dns/pfb_dns');
// issues #3513, #3538: pfB-DNS's listener and certificate settings. A setting not seeded yet shows the value the seed will write;
// an interface list is split into the tokens the proxy reads from it (issue #3557: spaces too, as a hand edit may leave)
$pconfig['pfb_dns_interface']		= pfb_dns_proxy_tokens((string) pfb_dns_proxy_setting('pfb_dns_interface'));
$pconfig['pfb_dns_sslcertref']		= pfb_dns_proxy_setting('pfb_dns_sslcertref');
$pconfig['pfb_dns_name']		= PfbConfig::read('dns/pfb_dns_name');	// issue #3694: DDR's target and the name pfB-DNS answers for; never seeded
$pconfig['pfb_dns_dot']			= pfb_dns_proxy_setting('pfb_dns_dot');
$pconfig['pfb_dns_dot_port']		= pfb_dns_proxy_setting('pfb_dns_dot_port');
$pconfig['pfb_dns_dot_port6']		= PfbConfig::read('dns_shared/pfb_dns_dot_port6');
$pconfig['pfb_dns_dot_interface']	= pfb_dns_proxy_tokens((string) pfb_dns_proxy_setting('pfb_dns_dot_interface'));
$pconfig['pfb_dns_doh']			= PfbConfig::read('dns_shared/pfb_dns_doh');
$pconfig['pfb_dns_doh_port']		= PfbConfig::read('dns_shared/pfb_dns_doh_port');
$pconfig['pfb_dns_doh_port6']		= PfbConfig::read('dns_shared/pfb_dns_doh_port6');
$pconfig['pfb_dns_doh_interface']	= pfb_dns_proxy_tokens((string) pfb_dns_proxy_setting('pfb_dns_doh_interface'));
$pconfig['pfb_dns_doh_trusted']		= PfbConfig::read('dns_shared/pfb_dns_doh_trusted');
$pconfig['pfb_dns_doq']			= PfbConfig::read('dns_shared/pfb_dns_doq');
$pconfig['pfb_dns_doq_port']		= PfbConfig::read('dns_shared/pfb_dns_doq_port');
$pconfig['pfb_dns_doq_port6']		= PfbConfig::read('dns_shared/pfb_dns_doq_port6');
$pconfig['pfb_dns_doq_interface']	= pfb_dns_proxy_tokens((string) pfb_dns_proxy_setting('pfb_dns_doq_interface'));
// issue #3583: DDR (RFC 9462) answers
$pconfig['pfb_dns_ddr']			= PfbConfig::read('dns_shared/pfb_dns_ddr');
$pconfig['pfb_dns_ddr_doh_443_interfaces'] = pfb_dns_proxy_tokens((string) PfbConfig::read('dns/pfb_dns_ddr_doh_443_interfaces'));	// issue #3694: where DDR advertises DoH on port 443
// Resolver interface choices and unavailable stored tokens, excluding package-owned VIPs.
$options_dns_interface = pfb_dns_proxy_interface_options();
// The certificates the Resolver offers: the same call, so the same list and descriptions
$options_dns_cert = cert_build_list('cert', 'IPsec');

// issue #4298: pfB-DNS's forwarding
$pconfig['pfb_dns_mode']		= PfbConfig::read('dns/pfb_dns_mode');
$pconfig['pfb_dns_servers']		= PfbConfig::read('dns/pfb_dns_servers');
$pconfig['pfb_dns_custom_rows']		= pfb_dns_custom_rows((string) PfbConfig::read('dns/pfb_dns_custom_servers'));	// issue #4410: transport, Hostname, IP Address, description
$pconfig['pfb_dns_transport']		= PfbConfig::read('dns/pfb_dns_transport');
$pconfig['pfb_dns_second_server_delay']	= PfbConfig::read('dns/pfb_dns_second_server_delay');
$pconfig['pfb_dns_cache_max']		= PfbConfig::read('dns/pfb_dns_cache_max');
$pconfig['pfb_dns_cache_size']		= PfbConfig::read('dns/pfb_dns_cache_size');
$pconfig = array_merge($pconfig, pfb_dns_limits_read());	// issue #5728
// issue #5744: pfB-ZTA. A stored interface that is disabled now stays on offer, so that a save does not end its protection
$pconfig['pfb_zta_interfaces']		= pfb_dns_proxy_tokens((string) PfbConfig::read('dns/pfb_zta_interfaces'));
$options_zta_interfaces = array_diff_key(get_configured_interface_with_descr(), ['wan' => TRUE]);
foreach ($pconfig['pfb_zta_interfaces'] as $pfb_zta_interface) {
	$options_zta_interfaces[$pfb_zta_interface] ??= pfb_text('dns.interface.unavailable', array('interface' => $pfb_zta_interface));
}

$pconfig['pfb_py_reply'] = PfbConfig::read('dnsbl/pfb_py_reply');
$pconfig['pfb_dns_listen_vip'] = PfbConfig::read('gen/pfb_dns_listen_vip');
$pconfig['pfb_dns_listen_vip_only'] = PfbConfig::read('gen/pfb_dns_listen_vip_only');
$pconfig['pfb_dns_listen_vip4'] = PfbConfig::read('gen/pfb_dns_listen_vip4') ?: 'none';
$pconfig['pfb_dns_listen_vip6'] = PfbConfig::read('gen/pfb_dns_listen_vip6') ?: 'none';
$pconfig['pfb_dns_listen_interface'] = PfbConfig::read('gen/pfb_dns_listen_interface');
$options_dns_listen_interface = array_merge(array('lo0' => pfb_text('common.localhost')), pfb_build_if_list(FALSE, FALSE));
$options_dns_listen_vip4 = array_merge(pfb_get_vip_options(AF_INET), array('auto' => pfb_text('dns.listen_vip.auto')));
$options_dns_listen_vip6 = array_merge(pfb_get_vip_options(AF_INET6), array('auto' => pfb_text('dns.listen_vip.auto')));
$input_errors = array();

if ($_POST && isset($_POST['save'])) {
	// issue #1723: sanitize at ingestion -- first step, before any evaluation.
	foreach (array('pfb_dns_dot_port', 'pfb_dns_dot_port6', 'pfb_dns_doh_port', 'pfb_dns_doh_port6', 'pfb_dns_doq_port', 'pfb_dns_doq_port6', 'pfb_dns_doh_trusted') as $pfb_text_field) {
		$_POST[$pfb_text_field] = pfb_sanitize_text((string) ($_POST[$pfb_text_field] ?? ''));
	}
	// issue #3694: a name that is not text (an array post) stays as posted, for the validator to refuse; casting it would warn
	if (is_string($_POST['pfb_dns_name'] ?? '')) {
		$_POST['pfb_dns_name'] = pfb_sanitize_text((string) ($_POST['pfb_dns_name'] ?? ''));
	}

	$pfb_dns = pfb_filter($_POST['pfb_dns'] ?? '', PFB_FILTER_ON_OFF, 'pfb_dns') ?: '';

	// issue #4298: the forwarding settings (sanitized at ingestion, then validated); issue #4410: the custom servers are rows
	$pfb_dns_rows = pfb_dns_custom_rows_post($_POST);
	$_POST['pfb_dns_second_server_delay'] ??= (string) PfbConfig::read('dns/pfb_dns_second_server_delay');
	$pfb_dns_text_fields = ['pfb_dns_mode', 'pfb_dns_servers', 'pfb_dns_transport', 'pfb_dns_second_server_delay', 'pfb_dns_cache_max', 'pfb_dns_cache_size', ...array_keys(pfb_dns_limits())];
	foreach ($pfb_dns_text_fields as $pfb_text_field) {
		$_POST[$pfb_text_field] = pfb_sanitize_text((string) (is_string($_POST[$pfb_text_field] ?? NULL) ? $_POST[$pfb_text_field] : ''));
	}
	$input_errors = array_merge($input_errors, pfb_validate_dns_forwarding_post($_POST), pfb_validate_dns_limits_post($_POST));
	$input_errors = array_merge($input_errors, pfb_validate_dns_proxy_listeners_post(
		$_POST,
		array_map('strval', array_keys($options_dns_interface)),
		array_map('strval', array_keys($options_dns_cert))
	));

	foreach (array('pfb_dns_listen_vip4', 'pfb_dns_listen_vip6', 'pfb_dns_listen_interface') as $field) {
		$value = $_POST[$field] ?? '';
		if (!is_string($value)) {
			$input_errors[] = pfb_text('dns.error.selection');
			$value = '';
		}
		$pconfig[$field] = pfb_sanitize_text($value);
	}
	$input_errors = array_merge($input_errors, pfb_validate_zta_interfaces_post($_POST, array_map('strval', array_keys($options_zta_interfaces))));
	$pconfig['pfb_py_reply'] = pfb_filter($_POST['pfb_py_reply'] ?? '', PFB_FILTER_ON_OFF, 'dnsbl') ?: '';
	$pconfig['pfb_dns_listen_vip'] = pfb_filter($_POST['pfb_dns_listen_vip'] ?? '', PFB_FILTER_ON_OFF, 'gen') ?: '';
	$pconfig['pfb_dns_listen_vip_only'] = pfb_filter($_POST['pfb_dns_listen_vip_only'] ?? '', PFB_FILTER_ON_OFF, 'gen') ?: '';
	$pconfig['pfb_dns_listen_interface'] = pfb_filter($pconfig['pfb_dns_listen_interface'], PFB_FILTER_WORD, 'gen') ?: 'lo0';
	foreach (array('pfb_dns_listen_vip4' => $options_dns_listen_vip4, 'pfb_dns_listen_vip6' => $options_dns_listen_vip6,
		'pfb_dns_listen_interface' => $options_dns_listen_interface) as $field => $options) {
		if (!array_key_exists($pconfig[$field], $options)) {
			$input_errors[] = pfb_text('dns.error.vip');
		}
	}

	if (!$input_errors) {
		$pfb_update_before = pfb_dns_update_settings();	// issue #4798: what the Update built with, before this save writes
		$pfb_dns_serves = pfb_dns_on() ? pfb_dns_served() : NULL;	// issue #6100: a changed Mode or interface list waits while pfB-DNS serves
		// The pfB-DNS enable goes into memory first: the VIP-only check judges the configuration this save leaves.
		foreach (pfb_dns_proxy_listeners_stored($_POST) as $pfb_dns_key => $pfb_dns_value) {
			PfbConfig::write(pfb_dns_config_key($pfb_dns_key), $pfb_dns_value);
		}
		PfbConfig::write('dns/pfb_dns', $pfb_dns);
		$input_errors = pfb_validate_dns_listen_vip_only_post($pconfig);
		$pfb_written = $pfb_applied = FALSE;
		if (!$input_errors) {
			// only what the form changed, so that a save leaves a setting it did not change as stored
			$pfb_dns_values = ['dns/pfb_dns_mode' => $_POST['pfb_dns_mode'], 'dns/pfb_dns_servers' => $_POST['pfb_dns_servers'],
			    'dns/pfb_dns_custom_servers' => pfb_dns_custom_rows_stored($pfb_dns_rows), 'dns/pfb_dns_transport' => $_POST['pfb_dns_transport'],
			    'dns/pfb_dns_second_server_delay' => (string) (int) $_POST['pfb_dns_second_server_delay'],
			    'dns/pfb_dns_cache_max' => (string) (int) $_POST['pfb_dns_cache_max'], 'dns/pfb_dns_cache_size' => (string) (int) $_POST['pfb_dns_cache_size'],
			    'dns/pfb_zta_interfaces' => implode(',', $_POST['pfb_zta_interfaces'] ?? [])];
			foreach (array_keys(pfb_dns_limits()) as $pfb_dns_field) {
				$pfb_dns_values["dns/{$pfb_dns_field}"] = (string) (int) $_POST[$pfb_dns_field];
			}
			foreach ($pfb_dns_values as $pfb_key => $pfb_value) {
				if ((string) PfbConfig::read($pfb_key) !== $pfb_value) {
					PfbConfig::write($pfb_key, $pfb_value);
				}
			}
			PfbConfig::write('dnsbl/pfb_py_reply', $pconfig['pfb_py_reply']);
			PfbConfig::write('gen/pfb_dns_listen_vip', $pconfig['pfb_dns_listen_vip']);
			PfbConfig::write('gen/pfb_dns_listen_vip_only', $pconfig['pfb_dns_listen_vip_only']);
			PfbConfig::write('gen/pfb_dns_listen_vip4', $pconfig['pfb_dns_listen_vip4'] === 'none' ? '' : $pconfig['pfb_dns_listen_vip4']);
			PfbConfig::write('gen/pfb_dns_listen_vip6', $pconfig['pfb_dns_listen_vip6'] === 'none' ? '' : $pconfig['pfb_dns_listen_vip6']);
			PfbConfig::write('gen/pfb_dns_listen_interface', $pconfig['pfb_dns_listen_interface']);
			// Core's dry run judges the settings as this save leaves them in memory; a refusal saves nothing
			$input_errors = pfb_core_settings_validate();
		}
		if (!$input_errors) {
			// The page write goes first: a refused apply write re-reads config.xml, which would drop these unsaved settings.
			// issue #4798: Core takes over when it is told below, and needs the Resolver hook named by then. Not pfb_global(): it reads
			// config.xml again, which drops these unsaved settings
			$pfb['pfb_dns'] = PfbConfig::read('dns/pfb_dns');
			pfb_dns_resolver_hook_set();
			pfb_dns_hold(pfb_dns_on() ? $pfb_dns_serves : NULL);	// first: Core may read the settings as soon as they are written
			$pfb_written = write_config('[pfBlockerNG] save DNS settings');
			if ($pfb_written !== FALSE && $pfb_written !== -1) {
				$pfb_applied = pfb_dns_listen_vips_apply();
			}
		}
		// pfSense's write_config() answers FALSE when it refuses the write and -1 when config.xml was not written: nothing was
		// saved, so the save is an input error and the form comes back as submitted. A written save whose Resolver VIP or
		// advertisement write failed stays saved: the quarter-hour maintenance or the next save retries the apply.
		if ($pfb_written !== FALSE && $pfb_written !== -1) {
			// issues #4798, #6100: how the pfB-DNS service runs, which no Update builds, takes effect now: Core's rc script and certificate
			// file follow (no restart) and Core is told, judged by the saved settings. Its Mode and DNS Interfaces are held for the Update,
			// and Core holds the other settings that wait. A failure never undoes the save, and the maintenance tells Core again.
			pfb_global();
			if (pfb_dns_proxy_unbound_serves() || pfb_dns_proxy_standalone_serves()) {
				pfb_dns_proxy_ensure_running();	// also waits for Core's reconfigure and files the startup notice
			} else {
				pfb_core_service();
				pfb_core_settings_changed(NULL, TRUE);
			}
			// issue #6100: the pfB-DNS switch starts the apply Update now; any other setting the Update builds from, or sends to the HA
			// peers, waits for one
			$savemsg = NULL;
			$pfb_update_after = pfb_dns_update_settings();
			if ($pfb_update_after['dns/pfb_dns'] !== $pfb_update_before['dns/pfb_dns']) {
				$savemsg = pfb_apply_update_start('pfb_core_call');
			} elseif ($pfb_update_after !== $pfb_update_before) {
				pfb_mark_pending_changes();
			}
			if ($pfb_applied && $savemsg === NULL) {
				// issue #4410: with an encrypted server, the page a save returns to points to DNS > Status, which checks the servers
				$pfb_dns_encrypted = array_diff(array_merge([$_POST['pfb_dns_transport']], array_column($pfb_dns_rows, 'transport')), ['normal']) !== [];
				header('Location: /pfblockerng/pfblockerng_dns_general.php' . ($pfb_dns_encrypted ? '?checkservers=1' : ''));
				exit;
			}
			if (!$pfb_applied) {
				$input_errors[] = pfb_text('dns.error.vip_not_written');
			}
		} elseif (!$input_errors) {
			pfb_dns_config_write_failed($pfb_written);
			pfb_dns_hold($pfb_dns_serves);
			$input_errors[] = pfb_text('dns.error.not_written');
		}
	}

	$pconfig['pfb_dns'] = $_POST['pfb_dns'] ?? '';	// Restore the submitted state on input errors
	foreach (array('pfb_dns_dot', 'pfb_dns_dot_port', 'pfb_dns_dot_port6', 'pfb_dns_doh', 'pfb_dns_doh_port', 'pfb_dns_doh_port6', 'pfb_dns_doh_trusted', 'pfb_dns_doq', 'pfb_dns_doq_port', 'pfb_dns_doq_port6', 'pfb_dns_ddr', 'pfb_dns_sslcertref', 'pfb_dns_name') as $pfb_dns_field) {
		$pconfig[$pfb_dns_field] = $_POST[$pfb_dns_field] ?? '';
	}
	foreach (array('pfb_dns_interface', 'pfb_dns_dot_interface', 'pfb_dns_doh_interface', 'pfb_dns_doq_interface', 'pfb_dns_ddr_doh_443_interfaces', 'pfb_zta_interfaces') as $pfb_dns_field) {
		$pconfig[$pfb_dns_field] = array_filter((array) ($_POST[$pfb_dns_field] ?? array()), 'is_string');
	}
	if (!is_string($pconfig['pfb_dns_name'])) {
		$pconfig['pfb_dns_name'] = '';	// the validator refused a non-text name: the form cannot show it
	}
	foreach ($pfb_dns_text_fields as $pfb_dns_field) {
		$pconfig[$pfb_dns_field] = $_POST[$pfb_dns_field];
	}
	$pconfig['pfb_dns_custom_rows'] = $pfb_dns_rows;
}

$pgtitle = array(gettext('Firewall'), 'pfBlockerNG', pfb_text('tab.dns'), pfb_text('tab.general'));
$pglinks = array('', '/pfblockerng/pfblockerng_general.php', '/pfblockerng/pfblockerng_dns_general.php', '@self');
$shortcut_section = 'pfblockerng';
include_once('head.inc');
if ($input_errors) {
	print_input_errors($input_errors);
}
pfb_display_dns_tabs('general');
if (!$input_errors && ($_GET['checkservers'] ?? '') === '1') {
	print_info_box(pfb_text_html('dns.saved', array(), array('link' => '<a href="/pfblockerng/pfblockerng_dns_status.php">' . pfb_text_html('dns.saved.link') . '</a>')), 'success', FALSE);
}
if (is_file($pfb['core_settings_failed'])) {
	print_info_box(pfb_text_html('dns.not_in_use', array('reason' => (string) file_get_contents($pfb['core_settings_failed']))), 'warning', FALSE);
}
// #3977: a save whose apply Update Core did not start says why (the change stays pending)
if (!empty($savemsg)) {
	print_info_box(htmlspecialchars($savemsg), 'warning');
}
pfb_print_pending_changes_box();
foreach (pfb_dns_proxy_ddr_warnings() as $pfb_ddr_warning) {
	print_info_box($pfb_ddr_warning, 'warning', FALSE);
}

foreach (pfb_dns_listen_foreign_warnings() as $pfb_foreign_warning) {
	print_info_box($pfb_foreign_warning, 'warning', FALSE);
}

$form = new Form(pfb_text('dns.save'));

$section = new Form_Section(pfb_text('dns.section.settings'));
$section->addInput(new Form_Checkbox(
	'pfb_dns',
	'pfB-DNS',
	pfb_text('common.enable'),
	pfb_cfg_toggle_read($pconfig['pfb_dns']) === PfbToggle::On,
	'on'
))->setHelp(pfb_text_html('dns.pfb_dns.help')
		. '<div class="infoblock"><p>' . pfb_text_html('dns.pfb_dns.help.dnsbl') . '</p>'
		. '<p>' . pfb_text_html('dns.pfb_dns.help.when') . '</p>'
		. '<p>' . pfb_text_html('dns.pfb_dns.help.when.switch') . '</p>'
		. '<p>' . pfb_text_html('dns.pfb_dns.help.when.waits') . '</p>'
		. '<ul>'
		. '<li>' . pfb_text_html('dns.pfb_dns.help.when.waits.mode') . '</li>'
		. '<li>' . pfb_text_html('dns.pfb_dns.help.when.waits.vips') . '</li>'
		. '<li>' . pfb_text_html('dns.pfb_dns.help.when.waits.sync') . '</li>'
		. '</ul>'
		. '<p>' . pfb_text_html('dns.pfb_dns.help.when.saved') . '</p>'
		. '<p>' . pfb_text_html('dns.pfb_dns.help.resolver') . '</p>'
		. '<ul>'
		. '<li>' . pfb_text_html('dns.pfb_dns.help.resolver.unbound') . '</li>'
		. '<li>' . pfb_text_html('dns.pfb_dns.help.resolver.ports') . '</li>'
		. '<li>' . pfb_text_html('dns.pfb_dns.help.resolver.standalone') . '</li>'
		. '<li>' . pfb_text_html('dns.pfb_dns.help.resolver.settings') . '</li>'
		. '<li>' . pfb_text_html('dns.pfb_dns.help.resolver.fallback') . '</li>'
		. '</ul>'
		. '<p>' . pfb_text_html('dns.pfb_dns.help.refused') . '</p>'
		. '<ul>'
		. '<li>' . pfb_text_html('dns.pfb_dns.help.refused.port') . '</li>'
		. '<li>' . pfb_text_html('dns.pfb_dns.help.refused.options') . '</li>'
		. '<li>' . pfb_text_html('dns.pfb_dns.help.refused.quote') . '</li>'
		. '</ul>'
		. '<p>' . pfb_text_html('dns.pfb_dns.help.copied') . '</p>'
		. '<ul>'
		. '<li>' . pfb_text_html('dns.pfb_dns.help.copied.interfaces') . '</li>'
		. '<li>' . pfb_text_html('dns.pfb_dns.help.copied.dot') . '</li>'
		. '<li>' . pfb_text_html('dns.pfb_dns.help.copied.certificate') . '</li>'
		. '</ul>'
		. '<p>' . pfb_text_html('dns.pfb_dns.help.copied.once') . '</p>'
		. '<p>' . pfb_text_html('dns.pfb_dns.help.ha') . '</p>'
		. '<ul>'
		. '<li>' . pfb_text_html('dns.pfb_dns.help.ha.both') . '</li>'
		. '<li>' . pfb_text_html('dns.pfb_dns.help.ha.scope') . '</li>'
		. '<li>' . pfb_text_html('dns.pfb_dns.help.ha.local') . '</li>'
		. '<li>' . pfb_text_html('dns.pfb_dns.help.ha.local_sections') . '</li>'
		. '</ul></div>');

$section->addInput(new Form_Select(
	'pfb_dns_interface',
	pfb_text('dns.interface.label'),
	$pconfig['pfb_dns_interface'] ?? [],
	$options_dns_interface,
	TRUE
))->setAttribute('style', 'width: auto')
  ->setAttribute('size', count($options_dns_interface) ?: '1')
  ->setAttribute('aria-label', pfb_text('dns.interface.label'))
  ->setHelp(pfb_text_html('dns.interface.help')
		. '<div class="infoblock"><ul>'
		. '<li>' . pfb_text_html('dns.interface.help.localhost') . '</li>'
		. '<li>' . pfb_text_html('dns.interface.help.all') . '</li>'
		. '<li>' . pfb_text_html('dns.interface.help.vips') . '</li>'
		. '</ul></div>');

// None first: with no stored certificate the select must not preselect (and a whole-form save then store) the first certificate.
if ($options_dns_cert) {
	$section->addInput(new Form_Select(
		'pfb_dns_sslcertref',
		pfb_text('dns.certificate.label'),
		$pconfig['pfb_dns_sslcertref'] ?? '',
		['' => pfb_text('dns.certificate.none')] + $options_dns_cert
	))->setHelp(pfb_text_html('dns.certificate.help'));
} else {
	$section->addInput(new Form_StaticText(
		pfb_text('dns.certificate.label'),
		pfb_text_html('dns.certificate.missing', array(), array('link' => '<a href="/system_certmanager.php">' . pfb_text_html('dns.certificate.missing.link') . '</a>'))
	));
}

$section->addInput(new Form_Input(
	'pfb_dns_name',
	pfb_text('dns.name.label'),
	'text',
	$pconfig['pfb_dns_name'],
	[ 'placeholder' => 'fw.example.lan' ]
))->setAttribute('aria-label', pfb_text('dns.name.label'))
  ->setHelp(pfb_text_html('dns.name.help')
		. '<div class="infoblock"><ul>'
		. '<li>' . pfb_text_html('dns.name.help.san') . '</li>'
		. '<li>' . pfb_text_html('dns.name.help.ddr') . '</li>'
		. '<li>' . pfb_text_html('dns.name.help.answers') . '</li>'
		. '<li>' . pfb_text_html('dns.name.help.vip_only') . '</li>'
		. '<li>' . pfb_text_html('dns.name.help.blank') . '</li>'
		. '</ul></div>');
$form->add($section);

// issue #4298: where pfB-DNS sends what it does not answer itself
$section = new Form_Section(pfb_text('dns.section.forwarding'));
$section->addInput(new Form_Select(
	'pfb_dns_mode',
	pfb_text('dns.mode.label'),
	$pconfig['pfb_dns_mode'] ?: 'unbound',
	['unbound' => pfb_text('dns.mode.unbound'), 'standalone' => pfb_text('dns.mode.standalone')]
))->setHelp(pfb_text_html('dns.mode.help')
		. '<div class="infoblock"><ul>'
		. '<li>' . pfb_text_html('dns.mode.help.unbound') . '</li>'
		. '<li>' . pfb_text_html('dns.mode.help.standalone') . '</li>'
		. '</ul>'
		. '<p>' . pfb_text_html('dns.mode.help.fallback') . '</p>'
		. '<ol>'
		. '<li>' . pfb_text_html('dns.mode.help.fallback.system') . '</li>'
		. '<li>' . pfb_text_html('dns.mode.help.fallback.learned') . '</li>'
		. '<li>' . pfb_text_html('dns.mode.help.fallback.public') . '</li>'
		. '</ol>'
		. '<p>' . pfb_text_html('dns.mode.help.local') . '</p>'
		. '<ul>'
		. '<li>' . pfb_text_html('dns.mode.help.local.hosts') . '</li>'
		. '<li>' . pfb_text_html('dns.mode.help.local.leases') . '</li>'
		. '<li>' . pfb_text_html('dns.mode.help.local.firewall') . '</li>'
		. '</ul></div>');
$section->addInput(new Form_Select(
	'pfb_dns_servers',
	pfb_text('dns.servers.label'),
	$pconfig['pfb_dns_servers'] ?: 'system',
	['system' => pfb_text('dns.servers.system'), 'custom' => pfb_text('dns.servers.custom')]
))->setHelp(pfb_text_html('dns.servers.help')
		. '<div class="infoblock"><ul>'
		. '<li>' . pfb_text_html('dns.servers.help.system') . '</li>'
		. '<li>' . pfb_text_html('dns.servers.help.custom') . '</li>'
		. '</ul></div>');
// issue #4410: the System servers share one transport; each custom server row has its own
$pfb_dns_transports = pfb_dns_transport_options();
$section->addInput(new Form_Select(
	'pfb_dns_transport',
	pfb_text('dns.transport.label'),
	$pconfig['pfb_dns_transport'] ?: 'normal',
	$pfb_dns_transports
))->setHelp(pfb_text_html('dns.transport.help')
		. '<div class="infoblock"><ul>'
		. '<li>' . pfb_text_html('dns.transport.help.normal') . '</li>'
		. '<li>' . pfb_text_html('dns.transport.help.auto') . '</li>'
		. '<li>' . pfb_text_html('dns.transport.help.single') . '</li>'
		. '<li>' . pfb_text_html('dns.transport.help.doh') . '</li>'
		. '</ul>'
		. '<p>' . pfb_text_html('dns.transport.help.no_fallback') . '</p>'
		. '<p>' . pfb_text_html('dns.transport.help.custom') . '</p></div>');
// Custom servers use a hostname and/or an address, or a DNS server hostname and relay for ODoH.
$pfb_dns_custom_transports = pfb_dns_custom_transport_options();
$pfb_dns_rows = $pconfig['pfb_dns_custom_rows'] ?: [['transport' => 'normal', 'host' => '', 'address' => '', 'descr' => '']];
$pfb_dns_last = count($pfb_dns_rows) - 1;
foreach ($pfb_dns_rows as $pfb_dns_i => $pfb_dns_row) {
	$group = new Form_Group($pfb_dns_i === 0 ? pfb_text('dns.server.label') : NULL);
	$group->addClass('repeatable');
	$pfb_dns_n = $pfb_dns_i + 1;	// the placeholders follow the row's transport; the page's script keeps them so
	$pfb_dns_odoh = $pfb_dns_row['transport'] === 'odoh';
	$group->add(new Form_Select("pfb_dns_server_transport-{$pfb_dns_i}", NULL, $pfb_dns_row['transport'], $pfb_dns_custom_transports))
	    ->setHelp($pfb_dns_i === $pfb_dns_last ? pfb_text_html('dns.server.transport') : NULL)->setWidth($pfb_dns_odoh ? 3 : 2)
	    ->setAttribute('aria-label', pfb_text('dns.server.transport.aria', array('number' => $pfb_dns_n)));
	$pfb_dns_host = new Form_Input("pfb_dns_server_host-{$pfb_dns_i}", NULL, 'text', $pfb_dns_row['host'], ['placeholder' => in_array($pfb_dns_row['transport'],
	    ['auto', 'doh'], TRUE) ? pfb_text('dns.server.host.placeholder') : ($pfb_dns_odoh ? 'odoh.cloudflare-dns.com' : 'dns.quad9.net'),
	    'aria-label' => $pfb_dns_odoh ? pfb_text('dns.server.odoh.hostname.aria', array('number' => $pfb_dns_n))
	        : pfb_text('dns.server.host.aria', array('number' => $pfb_dns_n))]);
	if ($pfb_dns_row['transport'] === 'normal') {
		$pfb_dns_host->addClass('hidden');	// a Normal server is its IP Address alone; the script shows a dash in its place
	}
	$group->add($pfb_dns_host)->setHelp(($pfb_dns_i === $pfb_dns_last ? ($pfb_dns_odoh ? '<span class="pfb-dns-host-help hidden">' : '<span class="pfb-dns-host-help">')
	    . pfb_text_html('dns.server.host') . '</span>' : '') . ($pfb_dns_odoh ? '<span class="pfb-dns-odoh-host-help">' : '<span class="pfb-dns-odoh-host-help hidden">') . '<strong>'
	    . pfb_text_html('dns.server.odoh.hostname') . '</strong><br>' . pfb_text_html('dns.server.odoh.hostname.help') . '</span>')->setWidth(3);
	$pfb_dns_address = $group->add(new Form_Input("pfb_dns_server_address-{$pfb_dns_i}", NULL, 'text', $pfb_dns_row['address'], ['placeholder' => $pfb_dns_row['transport'] === 'normal'
	    ? '9.9.9.9' : pfb_text('dns.server.address.placeholder'), 'aria-label' => pfb_text('dns.server.address.aria', array('number' => $pfb_dns_n))]))
	    ->setHelp($pfb_dns_i === $pfb_dns_last ? pfb_text_html('dns.server.address') : NULL)->setWidth(2);
	if ($pfb_dns_odoh) {
		$pfb_dns_address->column->addClass('hidden');
	}
	$group->add(new Form_Input("pfb_dns_server_descr-{$pfb_dns_i}", NULL, 'text', $pfb_dns_row['descr'], ['placeholder' => pfb_text('dns.server.descr'),
	    'aria-label' => pfb_text('dns.server.descr.aria', array('number' => $pfb_dns_n))]))
	    ->setHelp($pfb_dns_i === $pfb_dns_last ? pfb_text_html('dns.server.descr') : NULL)->setWidth(2);
	$group->add(pfb_row_delete($pfb_dns_i, pfb_text_html('dns.server.delete.aria', array('number' => $pfb_dns_n))))->setWidth(1);
	$pfb_dns_relay = $group->add(new Form_Input("pfb_dns_server_relay-{$pfb_dns_i}", NULL, 'url', $pfb_dns_row['relay'] ?? '',
	    ['placeholder' => 'https://relay.example.net/proxy', 'aria-label' => pfb_text('dns.server.odoh.relay.aria', array('number' => $pfb_dns_n))]))
	    ->setHelp('<strong>' . pfb_text_html('dns.server.odoh.relay') . '</strong><br>' . pfb_text_html('dns.server.odoh.relay.help'))->setWidth(10);
	$pfb_dns_relay->column->addClass('col-sm-offset-2');
	if (!$pfb_dns_odoh) {
		$pfb_dns_relay->column->addClass('hidden');
		$pfb_dns_relay->setAttribute('disabled', 'disabled');
	}
	$section->add($group);
}
$pfb_dns_add = new Form_Button('addrow', pfb_text('dns.server.add'), NULL, 'fa-solid fa-plus');
$pfb_dns_add->removeClass('btn-primary')->addClass('btn-success btn-xs')->setAttribute('type', 'button');
$group = new Form_Group(NULL);
$group->add(new Form_StaticText(NULL, $pfb_dns_add))->setHelp(pfb_text_html('dns.server.help')
		. '<div id="pfb-dns-odoh-help" class="hidden"><p>' . pfb_text_html('dns.server.odoh.key') . '</p></div>'
		. '<div class="infoblock"><ul>'
		. '<li>' . pfb_text_html('dns.server.help.transport') . '</li>'
		. '<li>' . pfb_text_html('dns.server.help.host') . '</li>'
		. '<li>' . pfb_text_html('dns.server.help.address') . '</li>'
		. '</ul>'
		. '<p>' . pfb_text_html('dns.server.help.ports') . '</p>'
		. '<p>' . pfb_text_html('dns.server.help.example') . '</p>'
		. '<p>' . pfb_text_html('dns.server.odoh.privacy') . '</p>'
		. '<p>' . pfb_text_html('dns.server.odoh.fallback') . '</p></div>');
$section->add($group);
$section->addInput(new Form_Input(
	'pfb_dns_second_server_delay',
	pfb_text('dns.second_server_delay.label'),
	'number',
	$pconfig['pfb_dns_second_server_delay'],
	['min' => 0, 'max' => PFB_DNS_SECOND_SERVER_DELAY_MAX, 'step' => 1]
))->setAttribute('aria-label', pfb_text('dns.second_server_delay.label'))
  ->setHelp(pfb_text_html('dns.second_server_delay.help'));
$section->addInput(new Form_Input(
	'pfb_dns_cache_max',
	pfb_text('dns.cache_max.label'),
	'number',
	$pconfig['pfb_dns_cache_max'],
	['min' => 0, 'max' => 604800]
))->setHelp(pfb_text_html('dns.cache_max.help')
		. '<div class="infoblock">' . pfb_text_html('dns.cache_max.help.ttl') . '</div>');
$section->addInput(new Form_Input(
	'pfb_dns_cache_size',
	pfb_text('dns.cache_size.label'),
	'number',
	$pconfig['pfb_dns_cache_size'],
	['min' => 0, 'max' => 1000000]
))->setHelp(pfb_text_html('dns.cache_size.help'));
$form->add($section);

$section = new Form_Section(pfb_text('dns.section.dot'));
$section->addInput(new Form_Checkbox(
	'pfb_dns_dot',
	'DoT',
	pfb_text('common.enable'),
	pfb_cfg_toggle_read($pconfig['pfb_dns_dot'] ?? NULL) === PfbToggle::On,
	'on'
))->setHelp(pfb_text_html('dns.dot.help')
		. '<div class="infoblock"><ul>'
		. '<li>' . pfb_text_html('dns.encrypted.help.pfb_dns') . '</li>'
		. '<li>' . pfb_text_html('dns.encrypted.help.name') . '</li>'
		. '<li>' . pfb_text_html('dns.encrypted.help.dnsbl') . '</li>'
		. '</ul></div>');

$section->addInput(new Form_Input(
	'pfb_dns_dot_port',
	pfb_text('dns.dot_port.label'),
	'number',
	$pconfig['pfb_dns_dot_port'],
	[ 'min' => 1, 'max' => 65535, 'placeholder' => pfb_text('dns.dot_port.placeholder') ]
))->setHelp(pfb_text_html('dns.dot_port.help'));

$section->addInput(new Form_Input(
	'pfb_dns_dot_port6',
	pfb_text('dns.dot_port6.label'),
	'number',
	$pconfig['pfb_dns_dot_port6'],
	[ 'min' => 1, 'max' => 65535 ]
))->setHelp(pfb_text_html('dns.port6.help'));

$section->addInput(new Form_Select(
	'pfb_dns_dot_interface',
	pfb_text('dns.dot_interface.label'),
	$pconfig['pfb_dns_dot_interface'] ?? [],
	$options_dns_interface,
	TRUE
))->setAttribute('style', 'width: auto')
  ->setAttribute('size', count($options_dns_interface) ?: '1')
  ->setAttribute('aria-label', pfb_text('dns.dot_interface.label'))
  ->setHelp(pfb_text_html('dns.dot_interface.help'));
$form->add($section);

$section = new Form_Section(pfb_text('dns.section.doh'));
$section->addInput(new Form_Checkbox(
	'pfb_dns_doh',
	'DoH',
	pfb_text('common.enable'),
	pfb_cfg_toggle_read($pconfig['pfb_dns_doh'] ?? NULL) === PfbToggle::On,
	'on'
))->setHelp(pfb_text_html('dns.doh.help')
		. '<div class="infoblock"><ul>'
		. '<li>' . pfb_text_html('dns.encrypted.help.pfb_dns') . '</li>'
		. '<li>' . pfb_text_html('dns.encrypted.help.name') . '</li>'
		. '<li>' . pfb_text_html('dns.encrypted.help.dnsbl') . '</li>'
		. '<li>' . pfb_text_html('dns.doh.help.trusted') . '</li>'
		. '</ul></div>');

$section->addInput(new Form_Input(
	'pfb_dns_doh_port',
	pfb_text('dns.doh_port.label'),
	'number',
	$pconfig['pfb_dns_doh_port'],
	[ 'min' => 1, 'max' => 65535, 'placeholder' => pfb_text('dns.doh_port.placeholder') ]
))->setHelp(pfb_text_html('dns.doh_port.help'));

$section->addInput(new Form_Input(
	'pfb_dns_doh_port6',
	pfb_text('dns.doh_port6.label'),
	'number',
	$pconfig['pfb_dns_doh_port6'],
	[ 'min' => 1, 'max' => 65535 ]
))->setHelp(pfb_text_html('dns.port6.help'));

$section->addInput(new Form_Select(
	'pfb_dns_doh_interface',
	pfb_text('dns.doh_interface.label'),
	$pconfig['pfb_dns_doh_interface'] ?? [],
	$options_dns_interface,
	TRUE
))->setAttribute('style', 'width: auto')
  ->setAttribute('size', count($options_dns_interface) ?: '1')
  ->setAttribute('aria-label', pfb_text('dns.doh_interface.label'))
  ->setHelp(pfb_text_html('dns.doh_interface.help'));

$section->addInput(new Form_Input(
	'pfb_dns_doh_trusted',
	pfb_text('dns.doh_trusted.label'),
	'text',
	$pconfig['pfb_dns_doh_trusted'] ?? '',
	['placeholder' => pfb_text('dns.doh_trusted.placeholder')]
))->setHelp(pfb_text_html('dns.doh_trusted.help')
		. '<div class="infoblock"><p>' . pfb_text_html('dns.doh_trusted.help.read') . '</p>'
		. '<ul>'
		. '<li>' . pfb_text_html('dns.doh_trusted.help.read.proxy') . '</li>'
		. '<li>' . pfb_text_html('dns.doh_trusted.help.read.header') . '</li>'
		. '</ul>'
		. '<p>' . pfb_text_html('dns.doh_trusted.help.other') . '</p></div>');
$form->add($section);

$section = new Form_Section(pfb_text('dns.section.doq'));
$section->addInput(new Form_Checkbox(
	'pfb_dns_doq',
	'DoQ',
	pfb_text('common.enable'),
	pfb_cfg_toggle_read($pconfig['pfb_dns_doq'] ?? NULL) === PfbToggle::On,
	'on'
))->setHelp(pfb_text_html('dns.doq.help')
		. '<div class="infoblock"><ul>'
		. '<li>' . pfb_text_html('dns.encrypted.help.pfb_dns') . '</li>'
		. '<li>' . pfb_text_html('dns.encrypted.help.name') . '</li>'
		. '<li>' . pfb_text_html('dns.encrypted.help.dnsbl') . '</li>'
		. '</ul></div>');

$section->addInput(new Form_Input(
	'pfb_dns_doq_port',
	pfb_text('dns.doq_port.label'),
	'number',
	$pconfig['pfb_dns_doq_port'],
	[ 'min' => 1, 'max' => 65535, 'placeholder' => pfb_text('dns.doq_port.placeholder') ]
))->setHelp(pfb_text_html('dns.doq_port.help'));

$section->addInput(new Form_Input(
	'pfb_dns_doq_port6',
	pfb_text('dns.doq_port6.label'),
	'number',
	$pconfig['pfb_dns_doq_port6'],
	[ 'min' => 1, 'max' => 65535 ]
))->setHelp(pfb_text_html('dns.port6.help'));

$section->addInput(new Form_Select(
	'pfb_dns_doq_interface',
	pfb_text('dns.doq_interface.label'),
	$pconfig['pfb_dns_doq_interface'] ?? [],
	$options_dns_interface,
	TRUE
))->setAttribute('style', 'width: auto')
  ->setAttribute('size', count($options_dns_interface) ?: '1')
  ->setAttribute('aria-label', pfb_text('dns.doq_interface.label'))
  ->setHelp(pfb_text_html('dns.doq_interface.help'));
$form->add($section);

$section = new Form_Section(pfb_text('dns.section.ddr'));
$section->addInput(new Form_Checkbox(
	'pfb_dns_ddr',
	'DDR',
	pfb_text('common.enable'),
	pfb_cfg_toggle_read($pconfig['pfb_dns_ddr'] ?? NULL) === PfbToggle::On,
	'on'
))->setAttribute('aria-label', 'DDR')
  ->setHelp(pfb_text_html('dns.ddr.help')
		. '<div class="infoblock"><ul>'
		. '<li>' . pfb_text_html('dns.ddr.help.pfb_dns') . '</li>'
		. '<li>' . pfb_text_html('dns.ddr.help.services') . '</li>'
		. '<li>' . pfb_text_html('dns.ddr.help.listeners') . '</li>'
		. '<li>' . pfb_text_html('dns.ddr.help.certificate') . '</li>'
		. '</ul><p>' . pfb_text_html('dns.ddr.help.off') . '</p></div>');

// issue #3694: where DDR advertises DoH on port 443, chosen among the DoH interfaces of the form (and the Resolver VIPs the operator chose)
$options_ddr_doh_443 = pfb_dns_proxy_ddr_doh_443_options($pconfig['pfb_dns_doh_interface'] ?? array());
$section->addInput(new Form_Select(
	'pfb_dns_ddr_doh_443_interfaces',
	pfb_text('dns.ddr_doh_443.label'),
	$pconfig['pfb_dns_ddr_doh_443_interfaces'] ?? [],
	$options_ddr_doh_443,
	TRUE
))->setAttribute('style', 'width: auto')
  ->setAttribute('size', count($options_ddr_doh_443) ?: '1')
  ->setAttribute('aria-label', pfb_text('dns.ddr_doh_443.label'))
  ->setHelp(pfb_text_html('dns.ddr_doh_443.help')
		. '<div class="infoblock"><ul>'
		. '<li>' . pfb_text_html('dns.ddr_doh_443.help.requires') . '</li>'
		. '<li>' . pfb_text_html('dns.ddr_doh_443.help.proxy') . '</li>'
		. '<li>' . pfb_text_html('dns.ddr_doh_443.help.ports') . '</li>'
		. '<li>' . pfb_text_html('dns.ddr_doh_443.help.vips') . '</li>'
		. '</ul><p>' . pfb_text_html('dns.ddr_doh_443.help.clients') . '</p></div>');
$form->add($section);

$section = new Form_Section(pfb_text('dns.reply_log.label'));
$section->addInput(new Form_Checkbox(
	'pfb_py_reply',
	pfb_text('dns.reply_log.label'),
	pfb_text('common.enable'),
	pfb_dnsbl_toggle_enabled($pconfig['pfb_py_reply'] ?? NULL),
	'on'
))->setHelp(pfb_text_html('dns.reply_log.help') . '<p>' . pfb_text_html('dns.reply_log.help.privacy') . '</p>'
		. '<div class="infoblock"><p>' . pfb_text_html('dns.reply_log.help.holds') . '</p>'
		. '<ul>'
		. '<li>' . pfb_text_html('dns.reply_log.help.holds.client') . '</li>'
		. '<li>' . pfb_text_html('dns.reply_log.help.holds.answer') . '</li>'
		. '<li>' . pfb_text_html('dns.reply_log.help.holds.country') . '</li>'
		. '</ul></div>');
$form->add($section);

$section = new Form_Section(pfb_text('dns.listen_vip.label'));
$section->addInput(new Form_Checkbox(
	'pfb_dns_listen_vip',
	pfb_text('dns.listen_vip.label'),
	pfb_text('common.enable'),
	pfb_cfg_toggle_read($pconfig['pfb_dns_listen_vip'] ?? NULL) === PfbToggle::On,
	'on'
))->setAttribute('aria-label', pfb_text('dns.listen_vip.label'))
  ->setHelp(pfb_text_html('dns.listen_vip.help')
		. '<div class="infoblock"><p>' . pfb_text_html('dns.listen_vip.help.uses') . '</p><ul>'
		. '<li>' . pfb_text_html('dns.listen_vip.help.uses.resolver') . '</li>'
		. '<li>' . pfb_text_html('dns.listen_vip.help.uses.dhcp4') . '</li>'
		. '<li>' . pfb_text_html('dns.listen_vip.help.uses.dhcp6') . '</li>'
		. '<li>' . pfb_text_html('dns.listen_vip.help.uses.ra') . '</li>'
		. '</ul><p>' . pfb_text_html('dns.listen_vip.help.kept') . '</p></div>');
$group = new Form_Group(pfb_text('dns.listen_vips.label'));
$group->add(new Form_Select(
	'pfb_dns_listen_vip4',
	pfb_text('dns.listen_vip4.label'),
	$pconfig['pfb_dns_listen_vip4'],
	$options_dns_listen_vip4
))->setWidth(4)->setHelp(pfb_text_html('dns.listen_vip4.help'));
$group->add(new Form_Select(
	'pfb_dns_listen_vip6',
	pfb_text('dns.listen_vip6.label'),
	$pconfig['pfb_dns_listen_vip6'],
	$options_dns_listen_vip6
))->setWidth(4)->setHelp(pfb_text_html('dns.listen_vip6.help'));
$group->setHelp(pfb_text_html('dns.listen_vips.help'));
$section->add($group);
$section->addInput(new Form_Select(
	'pfb_dns_listen_interface',
	pfb_text('dns.listen_interface.label'),
	$pconfig['pfb_dns_listen_interface'],
	$options_dns_listen_interface
))->setHelp(pfb_text_html('dns.listen_interface.help'));
$section->addInput(new Form_Checkbox(
	'pfb_dns_listen_vip_only',
	pfb_text('dns.vip_only.label'),
	pfb_text('common.enable'),
	pfb_cfg_toggle_read($pconfig['pfb_dns_listen_vip_only'] ?? NULL) === PfbToggle::On,
	'on'
))->setAttribute('aria-label', pfb_text('dns.vip_only.label'))
  ->setHelp(pfb_text_html('dns.vip_only.help')
		. '<p><span class="text-danger">' . pfb_text_html('common.warning') . '</span> ' . pfb_text_html('dns.vip_only.help.warning') . '</p>'
		. '<div class="infoblock"><ul>'
		. '<li>' . pfb_text_html('dns.vip_only.help.requires') . '</li>'
		. '<li>' . pfb_text_html('dns.vip_only.help.removes') . '</li>'
		. '<li>' . pfb_text_html('dns.vip_only.help.name') . '</li>'
		. '<li>' . pfb_text_html('dns.vip_only.help.missing') . '</li>'
		. '</ul><p>' . pfb_text_html('dns.vip_only.help.forwards') . '</p>'
		. '<p>' . pfb_text_html('dns.vip_only.help.resolver') . '</p></div>');
$form->add($section);

// issue #5744
$section = new Form_Section(pfb_text('dns.section.zta'));
$section->addInput(new Form_Select(
	'pfb_zta_interfaces',
	pfb_text('dns.zta_interfaces.label'),
	$pconfig['pfb_zta_interfaces'],
	$options_zta_interfaces,
	TRUE
))->setAttribute('style', 'width: auto')
  ->setAttribute('size', count($options_zta_interfaces) ?: '1')
  ->setAttribute('aria-label', pfb_text('dns.zta_interfaces.label'))
  ->setHelp(pfb_text_html('dns.zta_interfaces.help', array(), array(
	'dnsbl' => '<a href="/pfblockerng/pfblockerng_dnsbl.php#dnsbl_zta">' . pfb_text_html('tab.dnsbl') . '</a>',
	'policy' => '<a href="/pfblockerng/pfblockerng_group_policies.php">' . pfb_text_html('dns.zta_interfaces.help.policy') . '</a>'
  )));
$form->add($section);

// issue #5728
$section = new Form_Section(pfb_text('dns.section.advanced'), 'dns_advanced', COLLAPSIBLE|SEC_CLOSED);
$section->addInput(new Form_StaticText(
	pfb_text('dns.limits.label'),
	pfb_text_html('dns.limits.help')
		. '<p><span class="text-danger">' . pfb_text_html('common.warning') . '</span> ' . pfb_text_html('dns.limits.help.warning') . '</p>'
		. '<div class="infoblock"><p>' . pfb_text_html('dns.limits.help.raise') . '</p>'
		. '<p>' . pfb_text_html('dns.limits.help.lower') . '</p>'
		. '<p>' . pfb_text_html('dns.limits.help.restart') . '</p></div>'
));
foreach (pfb_dns_limits() as $pfb_dns_field => $pfb_dns_limit) {
	$section->addInput(new Form_Input(
		$pfb_dns_field,
		$pfb_dns_limit['label'],
		'number',
		$pconfig[$pfb_dns_field],
		['min' => $pfb_dns_limit['min'], 'max' => $pfb_dns_limit['max']]
	))->setHelp(htmlspecialchars($pfb_dns_limit['help']) . ' ' . pfb_text_html('dns.limits.range',
		array('default' => pfb_cfg_registry()["dns/{$pfb_dns_field}"]['default'], 'min' => $pfb_dns_limit['min'], 'max' => $pfb_dns_limit['max'])));
}
$form->add($section);
print pfb_dns_server_check_style();
print ($form);

include('foot.inc');
?>
<script>
// issue #4410: a Normal custom server row shows a dash for its Hostname; the placeholders follow each row's transport; a row the user
// edits is checked 750 ms after the last key, its previous result kept, dimmed, until the answer. Saved rows are not checked on load.
// Each row's labels name its place, after Add and Delete too.
events.push(function() {
	const texts = <?=json_encode(array(
		'hostPort' => pfb_text('dns.server.host.placeholder'),
		'addressOptional' => pfb_text('dns.server.address.placeholder'),
		'checking' => pfb_text('dns.server.checking'),
		'noAnswer' => pfb_text('dns.server.check.no_answer'),
		'delete' => pfb_text('dns.server.delete.aria', array('number' => '{n}')),
		'aria' => array(
			'transport' => pfb_text('dns.server.transport.aria', array('number' => '{n}')),
			'host' => pfb_text('dns.server.host.aria', array('number' => '{n}')),
			'odohHost' => pfb_text('dns.server.odoh.hostname.aria', array('number' => '{n}')),
			'address' => pfb_text('dns.server.address.aria', array('number' => '{n}')),
			'relay' => pfb_text('dns.server.odoh.relay.aria', array('number' => '{n}')),
			'descr' => pfb_text('dns.server.descr.aria', array('number' => '{n}'))
		)
	), JSON_HEX_TAG | JSON_HEX_AMP)?>;

	// issue #5728: a browser cannot show what is wrong with a field of a closed section, and stops the save without a word: open it,
	// and have the browser point at the field again once it is where it stays
	document.getElementById('dns_advanced_panel-body').addEventListener('invalid', function(event) {
		const form = event.target.form;
		if (!$(this).is('.in, .collapsing')) {
			$(this).one('shown.bs.collapse', function() { form.reportValidity(); }).collapse('show');
		}
	}, true);

	const timers = new WeakMap();
	const pending = new WeakMap();
	const field = function(group, name) { return $(group).find('[id^="pfb_dns_server_' + name + '-"]'); };

	function rowOf(control) {
		return $(control).closest('.form-group')[0];
	}

	function showFields(group) {
		const select = field(group, 'transport');
		const transport = select.val();
		const odoh = transport === 'odoh';
		const host = field(group, 'host');
		let dash = host.siblings('.pfb-dns-host-none');
		if (!dash.length) {
			dash = $('<p class="form-control-static text-muted pfb-dns-host-none hidden-xs" aria-hidden="true">—</p>').insertAfter(host);
		}
		host.toggleClass('hidden', transport === 'normal').attr('placeholder', transport === 'auto' || transport === 'doh'
		    ? texts.hostPort : odoh ? 'odoh.cloudflare-dns.com' : 'dns.quad9.net');
		select.parent().toggleClass('col-sm-2', !odoh).toggleClass('col-sm-3', odoh);
		$(group).find('.pfb-dns-host-help').toggleClass('hidden', odoh);
		$(group).find('.pfb-dns-odoh-host-help').toggleClass('hidden', !odoh);
		field(group, 'address').prop('disabled', odoh).parent().toggleClass('hidden', odoh);
		field(group, 'relay').prop('disabled', !odoh).parent().toggleClass('hidden', !odoh);
		dash.toggleClass('hidden', transport !== 'normal');
		field(group, 'address').attr('placeholder', transport === 'normal' ? '9.9.9.9' : texts.addressOptional);
	}

	function showPrivacyHelp() {
		$('#pfb-dns-odoh-help').toggleClass('hidden', !$('select[id^="pfb_dns_server_transport-"]').toArray()
		    .some((select) => select.value === 'odoh'));
	}

	function result(group) {
		let out = $(group).children('.pfb-dns-row-check');
		if (!out.length) {
			out = $('<div class="pfb-dns-row-check col-sm-offset-2 col-sm-10" role="status" aria-live="polite"></div>').appendTo(group);
		}
		return out;
	}

	function abortPending(group) {
		const previous = pending.get(group);
		if (previous) {
			previous.abort();
		}
		pending.delete(group);
	}

	function clear(group) {
		abortPending(group);
		result(group).empty().attr('aria-busy', 'false');
		$(group).removeClass('has-error');
	}

	function check(group) {
		if (!document.contains(group)) {
			return;	// the row was deleted while its check waited
		}
		const data = {transport: field(group, 'transport').val(), host: field(group, 'host').val(), address: field(group, 'address').val(),
		    descr: field(group, 'descr').val()};
		if (data.transport === 'normal') {
			data.host = '';	// a Normal row has no Hostname
		}
		if (data.transport === 'odoh') {
			data.address = '';
			data.relay = field(group, 'relay').val();
		}
		if (!data.host.trim() && !data.address.trim() && !data.descr.trim() && !data.relay?.trim()) {
			clear(group);
			return;
		}
		abortPending(group);
		const out = result(group).attr('aria-busy', 'true');
		out.children('.pfb-dns-row-failed').remove();
		if (out.children().length) {
			out.children().css('opacity', 0.55);	// the previous result stays where it is, dimmed: the row does not move
		} else {
			out.append($('<p class="pfb-dns-row-busy text-muted"><i class="fa-solid fa-spinner fa-spin" aria-hidden="true"></i> </p>').append(document.createTextNode(texts.checking)));
		}
		const request = $.ajax({type: 'post', url: 'pfblockerng_dns_general.php?ajax=dnsrow', dataType: 'json', data: data, timeout: 20000});
		pending.set(group, request);	// the next check aborts it, so an older reply never lands over a newer one
		request.done(function(reply) {
			if (reply && reply.ok === false && typeof reply.html === 'string') {	// nothing was checked: the previous result stays
				out.children('.pfb-dns-row-busy').remove();
				out.prepend($(reply.html).addClass('pfb-dns-row-failed'));
			} else if (reply && typeof reply.html === 'string') {
				out.html(reply.html);
				$(group).toggleClass('has-error', Array.isArray(reply.errors) && reply.errors.length > 0);
			}
		}).fail(function(xhr, status) {
			if (status !== 'abort') {
				out.children('.pfb-dns-row-busy').remove();
				out.prepend($('<div class="alert alert-warning pfb-dns-row-failed"></div>')
				    .text(texts.noAnswer));
			}
		}).always(function() {
			if (pending.get(group) === request) {
				pending.delete(group);
				out.attr('aria-busy', 'false').children('.pfb-dns-row-busy').remove();
				out.children().css('opacity', '');
			}
		});
	}

	function schedule(control) {
		const group = rowOf(control);
		abortPending(group);	// the check under way is of the row before this edit: its answer must not land
		result(group).children().css('opacity', 0.55);
		clearTimeout(timers.get(group));
		timers.set(group, setTimeout(function() { check(group); }, 750));
	}

	function relabel() {
		$('.repeatable').each(function(i) {
			const n = i + 1;
			const odoh = field(this, 'transport').val() === 'odoh';
			['transport', 'host', 'address', 'descr', 'relay'].forEach(function(name) {
				const key = name === 'host' && odoh ? 'odohHost' : name;
				field(this, name).attr('aria-label', texts.aria[key].replaceAll('{n}', n));
			}, this);
			const remove = texts.delete.replaceAll('{n}', n);
			$(this).find('[id^="deleterow"]').attr({title: remove, 'aria-label': remove});
		});
		showPrivacyHelp();
	}

	$(document).on('change', 'select[id^="pfb_dns_server_transport-"]', function() {
		const group = rowOf(this);
		showFields(group);
		relabel();
		if ($(this).val() === 'normal') {
			field(group, 'host').val('');	// a Normal server is its IP Address alone
			clear(group);	// an encrypted result says nothing of the Normal server
		}
		schedule(this);
	});
	$(document).on('input', 'input[id^="pfb_dns_server_host-"], input[id^="pfb_dns_server_address-"], input[id^="pfb_dns_server_descr-"], input[id^="pfb_dns_server_relay-"]', function() {
		schedule(this);
	});
	$('select[id^="pfb_dns_server_transport-"]').each(function() {
		showFields(rowOf(this));
		result(rowOf(this));
	});
	showPrivacyHelp();
	$('#addrow').on('click', function() {	// after pfSense's add_row, which cloned the last row, its result and error included
		const added = $('.repeatable').last();
		added.removeClass('has-error').children('.pfb-dns-row-check').empty().attr('aria-busy', 'false');
		showFields(added[0]);
		relabel();
	});
	$(document).on('click', '[id^="deleterow"]', function() {
		setTimeout(relabel, 0);	// once pfSense's delete_row removed the row
	});
});
</script>
